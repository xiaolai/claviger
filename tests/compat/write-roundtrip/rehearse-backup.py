#!/usr/bin/env python3
"""Restore a disposable Vaultwarden snapshot into a second loopback server."""

import argparse
from contextlib import closing
import io
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import urlsplit


FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
DOCKER = ("docker", "--context", "colima-claviger-test")


def run(*args, env=None):
    result = subprocess.run(args, env=env, capture_output=True, timeout=45)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} {args[1]} exited {result.returncode}")
    return result.stdout


def login(config, origin, profile):
    profile.mkdir(mode=0o700)
    env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=str(profile),
               NODE_EXTRA_CA_CERTS=config["certificate"], CLAVIGER_FIXTURE_PASSWORD=config["password"])
    env.pop("BW_SESSION", None)

    def bw(*args):
        return run(os.environ.get("CLAVIGER_BW_BIN", "bw"), *args, "--nointeraction", env=env)

    bw("config", "server", origin)
    env["BW_SESSION"] = bw("login", config["primaryEmail"], "--passwordenv",
                           "CLAVIGER_FIXTURE_PASSWORD", "--raw").decode().strip()
    return bw


def vault_items(bw):
    bw("sync", "--force")
    return {item["id"]: item for item in json.loads(bw("list", "items"))}


def restore(image, label, args, config_path, config, root, snapshot, items, item_id, attachment_id, content):
    receiver = f"claviger-restore-{args.port}-{secrets.token_hex(4)}"
    origin = f"https://localhost:{args.port}"
    # The image declares /data as a VOLUME. Import into a separate
    # disposable path so its implicit volume cannot shadow the restore.
    run(*DOCKER, "create", "--name", receiver, "--publish", f"127.0.0.1:{args.backend_port}:80",
        "--env", f"DOMAIN={origin}", "--env", "SIGNUPS_ALLOWED=false",
        "--env", "IP_HEADER=none", "--env", "PUSH_ENABLED=false",
        "--env", "DATA_FOLDER=/restored-data",
        "--env", "I_REALLY_WANT_VOLATILE_STORAGE=true", image)
    try:
        run(*DOCKER, "cp", str(snapshot), f"{receiver}:/restored-data")
        run(*DOCKER, "start", receiver)
        run(*DOCKER, "exec", receiver, "test", "-s", "/restored-data/db.sqlite3")
        with subprocess.Popen(
            ["python3", str(FIXTURES / "proxy.py"), "--port", str(args.port), "--backend-port",
             str(args.backend_port), "--certificate", config["leafCertificate"],
             "--key", str(config_path.parent / "fixture.key")],
            stdout=(root / f"{label}-trace.ndjson").open("wb"), stderr=subprocess.DEVNULL,
        ) as proxy:
            try:
                for _ in range(80):
                    try:
                        run("curl", "--fail", "--silent", "--max-time", "1",
                            "--cacert", config["certificate"], origin + "/api/config")
                        break
                    except RuntimeError:
                        if proxy.poll() is not None:
                            raise RuntimeError("Restore proxy stopped before it became ready.")
                        time.sleep(0.25)
                else:
                    status = run(*DOCKER, "inspect", "-f", "{{.State.Status}}", receiver).decode().strip()
                    logs = subprocess.run((*DOCKER, "logs", "--tail", "15", receiver), capture_output=True, timeout=5)
                    print(logs.stdout.decode(errors="replace"))
                    print(logs.stderr.decode(errors="replace"))
                    raise RuntimeError(f"The isolated restore never became ready. Receiver state: {status}.")
                restored = login(config, origin, root / f"{label}-cli")
                recovered = vault_items(restored)
                fields = ("name", "type", "notes", "login", "card", "identity", "secureNote",
                          "folderId", "fields", "favorite", "reprompt")
                if recovered.keys() != items.keys() or any(
                    recovered[record_id].get(key) != item.get(key)
                    for record_id, item in items.items() for key in fields
                ):
                    raise RuntimeError("The restored item identities and decrypted fields differed.")
                if restored("get", "attachment", attachment_id, "--itemid", item_id, "--raw") != content:
                    raise RuntimeError("The restored attachment did not match its original bytes.")
                restored("logout")
                if args.claviger_cli:
                    product = subprocess.run([str(args.claviger_cli.resolve()), "list",
                        "--server", origin, "--email", config["primaryEmail"], "--credentials-stdin",
                        "--fixture-ca", config["certificate"]],
                        input=json.dumps({"password": config["password"]}), capture_output=True, text=True, timeout=40)
                    if product.returncode or product.stderr or {entry["id"] for entry in json.loads(product.stdout)} != set(items):
                        raise RuntimeError("Claviger did not list the same records as the official CLI.")
                print(f"{label} verified {len(recovered)} item IDs and decrypted fields, plus the original attachment bytes.")
            finally:
                proxy.terminate()
    finally:
        run(*DOCKER, "rm", "--force", "--volumes", receiver)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture_config", type=Path)
    parser.add_argument("--port", type=int, default=18460)
    parser.add_argument("--verify-rollback", action="store_true",
                        help="Also restore the original snapshot under the running baseline image")
    parser.add_argument("--claviger-cli", type=Path, help="Also verify listing with the portable Claviger fixture binary")
    parser.add_argument("--backend-port", type=int, default=18150)
    args = parser.parse_args()
    os.umask(0o077)
    config_path = args.fixture_config.resolve()
    config = json.loads(config_path.read_text())
    source = urlsplit(config["url"])
    if (source.scheme != "https" or source.hostname != "localhost" or
            source.netloc != f"localhost:{source.port}" or source.path or source.query or source.fragment or
            not config["primaryEmail"].endswith("@claviger.invalid") or
            config_path.parent.stat().st_mode & 0o077 or source.port == args.port):
        raise ValueError("Use a private disposable localhost fixture and a separate receiver port.")

    candidates = run(*DOCKER, "ps", "--format", "{{.Names}}").decode().splitlines()
    names = [name for name in candidates if re.fullmatch(fr"claviger-fixture-{source.port}-[0-9a-f]{{8}}", name)]
    if len(names) != 1 or "/data" not in (json.loads(run(
            *DOCKER, "inspect", "-f", "{{json .HostConfig.Tmpfs}}", names[0])) or {}):
        raise ValueError("The source must be the disposable tmpfs Vaultwarden container.")
    source_name = names[0]
    image = json.loads((FIXTURES / "fixture-manifest.json").read_text())["serverImage"]
    baseline_image = run(*DOCKER, "inspect", "-f", "{{.Config.Image}}", source_name).decode().strip()
    if args.verify_rollback and not re.fullmatch(r"vaultwarden/server:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}",
                                                baseline_image):
        raise ValueError("Rollback requires a digest-pinned Vaultwarden source image.")

    with tempfile.TemporaryDirectory(prefix="claviger-restore-") as temporary:
        root = Path(temporary)
        before = login(config, config["url"], root / "source-cli")
        attachment_file = root / f"claviger-restore-{secrets.token_hex(4)}.bin"
        content = secrets.token_bytes(512)
        attachment_file.write_bytes(content)
        items = vault_items(before)
        item = next(item for item in items.values() if item["name"] == "Claviger exact fill fixture")
        before("create", "attachment", "--file", str(attachment_file), "--itemid", item["id"])
        items = vault_items(before)
        attachment, = [file for file in items[item["id"]]["attachments"] if file["fileName"] == attachment_file.name]
        if before("get", "attachment", attachment["id"], "--itemid", item["id"], "--raw") != content:
            raise RuntimeError("The source fixture attachment did not match its original bytes.")
        before("logout")

        snapshot = root / "snapshot"
        snapshot.mkdir()
        run(*DOCKER, "exec", source_name, "/vaultwarden", "backup")
        backup = run(*DOCKER, "exec", source_name, "sh", "-c",
                     "ls -1 /data/db_*.sqlite3 | tail -n 1").decode().strip()
        if not re.fullmatch(r"/data/db_[0-9_]+\.sqlite3", backup):
            raise RuntimeError("Vaultwarden did not create its SQLite backup.")
        database_path = snapshot / "db.sqlite3"
        database_path.write_bytes(run(*DOCKER, "exec", source_name, "cat", backup))
        files = run(*DOCKER, "exec", source_name, "tar", "-C", "/data", "-cf", "-", "attachments", "rsa_key.pem")
        with tarfile.open(fileobj=io.BytesIO(files), mode="r:") as archive:
            archive.extractall(snapshot, filter="data")
        with closing(sqlite3.connect(database_path)) as database:
            if database.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("The copied SQLite snapshot failed integrity_check.")
            users, = database.execute("SELECT COUNT(*) FROM users").fetchone()
            if users != 2:
                raise RuntimeError("The snapshot did not contain the two disposable accounts.")

        restore(image, "candidate restore", args, config_path, config, root, snapshot, items,
                item["id"], attachment["id"], content)
        if args.verify_rollback:
            restore(baseline_image, "baseline rollback", args, config_path, config, root, snapshot, items,
                    item["id"], attachment["id"], content)



if __name__ == "__main__":
    main()
