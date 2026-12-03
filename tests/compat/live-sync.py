#!/usr/bin/env python3
"""Exercise a real Vaultwarden notification through an isolated TLS relay."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import ssl
import tempfile
from urllib.parse import urlsplit
from uuid import uuid4


async def scenario(args, config, state):
    opened = asyncio.Event()
    initial_sync = asyncio.Event()
    reconnected = asyncio.Event()
    closed_after_lock = asyncio.Event()
    connections = set()
    trace = []
    unexpected_request = False
    lock_marker = state / "lock-marker"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(config["leafCertificate"], args.configuration.parent / "fixture.key")

    async def relay(source, client):
        nonlocal unexpected_request
        connections.add(asyncio.current_task())
        backend = None
        closes_after_lock = False
        try:
            upstream, backend = await asyncio.open_connection("127.0.0.1", args.backend_port)
            request = await asyncio.wait_for(source.readuntil(b"\r\n\r\n"), 12)
            first = request.split(b"\r\n", 1)[0].split(b" ")
            if len(first) != 3 or first[:2] not in (
                [b"POST", b"/identity/accounts/prelogin"], [b"POST", b"/identity/connect/token"],
                [b"GET", b"/api/sync"], [b"GET", b"/notifications/hub"],
            ):
                unexpected_request = True
                return
            if first[1] != b"/notifications/hub":
                headers = [line for line in request[:-4].split(b"\r\n") if not line.lower().startswith(b"connection:")]
                request = b"\r\n".join([*headers, b"Connection: close", b"", b""])
            backend.write(request)
            await backend.drain()

            async def pump(reader, writer):
                while chunk := await reader.read(16384):
                    writer.write(chunk)
                    await writer.drain()

            request_body = asyncio.create_task(pump(source, backend))
            try:
                header = await asyncio.wait_for(upstream.readuntil(b"\r\n\r\n"), 12)
                status = int(header.split(b" ", 2)[1])
                trace.append((first[1], status))
                client.write(header)
                await client.drain()
                if first[1] == b"/api/sync" and status == 200:
                    initial_sync.set()
                if first[1] == b"/notifications/hub" and status == 101:
                    if opened.is_set():
                        closes_after_lock = True
                        reconnected.set()
                        if not args.menu_probe:
                            lock_marker.touch()
                    else:
                        opened.set()
                response_body = asyncio.create_task(pump(upstream, client))
                try:
                    await asyncio.wait((request_body, response_body), return_when=asyncio.FIRST_COMPLETED)
                finally:
                    response_body.cancel()
                    await asyncio.gather(response_body, return_exceptions=True)
            finally:
                request_body.cancel()
                await asyncio.gather(request_body, return_exceptions=True)
        except (OSError, asyncio.IncompleteReadError, TimeoutError):
            pass
        finally:
            if backend:
                backend.close()
            client.close()
            connections.discard(asyncio.current_task())
            if closes_after_lock:
                closed_after_lock.set()

    gateway = await asyncio.start_server(relay, "127.0.0.1", 0, ssl=tls)
    local = gateway.sockets[0].getsockname()[1]
    endpoint = state / "fixture-config.json"
    endpoint.write_text(json.dumps({**config, "url": f"https://localhost:{local}"}))
    cli_env = {**os.environ, "BITWARDENCLI_APPDATA_DIR": str(state / "official"),
               "NODE_EXTRA_CA_CERTS": config["certificate"], "CLAVIGER_FIXTURE_PASSWORD": config["password"]}
    cli_env.pop("BW_SESSION", None)

    async def bw(*options, payload=None):
        native = await asyncio.create_subprocess_exec(cli_env.get("CLAVIGER_BW_BIN", "bw"),
            *options, "--nointeraction", env=cli_env, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            stdout, _ = await asyncio.wait_for(native.communicate(payload), 30)
        finally:
            if native.returncode is None:
                native.kill()
                await native.wait()
        if native.returncode:
            raise RuntimeError(f"Official CLI failed at {options[0]}.")
        return stdout

    app = None

    async def probe(action, title):
        child = await asyncio.create_subprocess_exec(str(args.menu_probe), str(app.pid), action, title)
        try:
            if await asyncio.wait_for(child.wait(), 13):
                raise RuntimeError(f"The installed fixture failed the {action} accessibility check.")
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()

    try:
        await bw("config", "server", config["url"])
        cli_env["BW_SESSION"] = (await bw("login", config["primaryEmail"], "--passwordenv",
                                         "CLAVIGER_FIXTURE_PASSWORD", "--raw")).decode().strip()
        title = f"Claviger live sync fixture {uuid4().hex}"
        launch = ["--fixture-config", str(endpoint), "--fixture-state", str(state / "native")]
        if args.menu_probe:
            launch += ["--fixture-auto-sign-in", "-vaultLiveSync", "NO"]
        else:
            launch += ["--fixture-run", "live-sync", "--fixture-title", title, "--fixture-lock-marker", str(lock_marker)]
        app = await asyncio.create_subprocess_exec(str(args.app / "Contents/MacOS/Claviger"), *launch,
                                                   stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        if args.menu_probe:
            await asyncio.wait_for(initial_sync.wait(), 18)
            if opened.is_set():
                raise RuntimeError("The Live Sync listener opened while the menu preference was off.")
            await probe("press", "Live Sync")
        await asyncio.wait_for(opened.wait(), 18)
        template = json.loads(await bw("get", "template", "item"))
        template.update({"name": title, "type": 2, "secureNote": {"type": 0}})
        encoded = (await bw("encode", payload=json.dumps(template).encode())).decode().strip()
        await bw("create", "item", encoded)
        if args.menu_probe:
            await probe("find", title)
            await asyncio.wait_for(reconnected.wait(), 18)
            if closed_after_lock.is_set():
                raise RuntimeError("The second listener closed before the lock action.")
            await probe("press", "Lock Vault")
            await asyncio.wait_for(closed_after_lock.wait(), 10)
            await probe("find", "Unlock")
            await probe("press", "Live Sync")
        else:
            stdout, _ = await asyncio.wait_for(app.communicate(), 25)
            if app.returncode or b"Live sync matched the new vault item" not in stdout:
                raise RuntimeError("The native fixture did not reconcile the server notification.")
        expected = [(b"/identity/accounts/prelogin", 200), (b"/identity/connect/token", 200), (b"/api/sync", 200),
                    (b"/notifications/hub", 101), (b"/api/sync", 200), (b"/notifications/hub", 101)]
        if unexpected_request or trace != expected:
            raise RuntimeError("The native request sequence differed from the authenticated read-only contract.")
        if args.menu_probe:
            print("The installed Vault menu enabled Live Sync, displayed the official CLI's new item, and closed the authenticated listener on lock.")
        else:
            print(stdout.decode().strip())
    finally:
        if app is not None and app.returncode is None:
            app.kill()
            await app.wait()
        gateway.close()
        await gateway.wait_closed()
        active = tuple(connections)
        for connection in active:
            connection.cancel()
        await asyncio.gather(*active, return_exceptions=True)
        if cli_env.get("BW_SESSION"):
            await bw("logout")


def main():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    import test_host
    test_host.require("Claviger live-sync macOS UI/app-launch test")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--backend-port", required=True, type=int)
    parser.add_argument("--menu-probe", type=Path, help="Compiled live-sync-menu.swift accessibility probe")
    args = parser.parse_args()
    args.configuration = args.configuration.resolve()
    args.app = args.app.resolve()
    if args.menu_probe:
        args.menu_probe = args.menu_probe.resolve(strict=True)
    config = json.loads(args.configuration.read_text())
    source = urlsplit(config["url"])
    if (source.scheme != "https" or source.netloc != f"localhost:{source.port}"
            or source.path or source.query or source.fragment
            or not re.fullmatch(r"[A-Za-z0-9._+-]+@claviger\.invalid", config["primaryEmail"])
            or not 1024 < args.backend_port <= 65535 or args.configuration.parent.stat().st_mode & 0o077):
        parser.error("Use a private loopback fixture configuration and its disposable backend port.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="claviger-live-sync-") as directory:
        asyncio.run(scenario(args, config, Path(directory)))


if __name__ == "__main__":
    main()
