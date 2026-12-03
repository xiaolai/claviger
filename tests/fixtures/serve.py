#!/usr/bin/env python3
"""Run a disposable, loopback-only Vaultwarden fixture instance."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def make_certificate(directory):
    ca_key = directory / "fixture-ca.key"
    ca_cert = directory / "fixture-ca.crt"
    key = directory / "fixture.key"
    cert = directory / "fixture.crt"
    request = directory / "fixture.csr"
    extensions = directory / "fixture-extensions.cnf"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "7",
        "-subj", "/CN=Claviger Fixture Root",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
        "-keyout", str(ca_key), "-out", str(ca_cert), **quiet)
    run("openssl", "req", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=localhost",
        "-keyout", str(key), "-out", str(request), **quiet)
    run("openssl", "x509", "-req", "-in", str(request), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-set_serial", f"0x{secrets.token_hex(16)}", "-days", "3", "-sha256", "-extfile", str(extensions),
        "-out", str(cert), **quiet)
    return ca_cert, cert, key


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--port", type=int, default=18443)
    parser.add_argument("--backend-port", type=int, default=18137)
    parser.add_argument("--server-image", help="Override the pinned Vaultwarden image for compatibility tests")
    parser.add_argument("--allow-test-redirect-header", action="store_true")
    parser.add_argument("--allow-test-write-fault", action="store_true")
    parser.add_argument("--parallel-login-tests", action="store_true",
                        help="Allow a burst of isolated test profiles in this disposable fixture")
    args = parser.parse_args()
    if args.server_image and not re.fullmatch(r"vaultwarden/server:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}",
                                              args.server_image):
        parser.error("Provide a versioned Vaultwarden server image with its SHA-256 digest.")
    directory = args.directory.resolve()
    os.umask(0o077)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.stat().st_mode & 0o077:
        raise SystemExit("Fixture directory must be private (mode 0700).")
    manifest = json.loads((HERE / "fixture-manifest.json").read_text())
    config = directory / "fixture-config.json"
    if config.exists():
        raise SystemExit("Use a fresh directory for deterministic fresh-instance provisioning.")
    ca_cert, cert, key = make_certificate(directory)
    base = f"https://localhost:{args.port}"
    config.write_text(json.dumps({
        "url": base, "certificate": str(ca_cert), "leafCertificate": str(cert), "password": f"Fixture only {secrets.token_hex(16)}!",
        "primaryEmail": manifest["accounts"]["primary"], "mfaEmail": manifest["accounts"]["mfa"],
    }) + "\n")
    docker = ("docker", "--context", args.context)
    name = f"claviger-fixture-{args.port}-{secrets.token_hex(4)}"
    image = args.server_image or manifest["serverImage"]
    login_rate = ["--env", "LOGIN_RATELIMIT_MAX_BURST=40"] if args.parallel_login_tests else []
    container_id = run(*docker, "run", "--detach", "--rm", "--name", name,
        "--publish", f"127.0.0.1:{args.backend_port}:80", "--tmpfs", "/data",
        "--env", f"DOMAIN={base}", "--env", "SIGNUPS_ALLOWED=true",
        "--env", "IP_HEADER=none", "--env", "PUSH_ENABLED=false", *login_rate, image,
        capture_output=True, text=True).stdout.strip()
    try:
        with (directory / "requests.ndjson").open("w") as log:
            proxy_command = [sys.executable, str(HERE / "proxy.py"),
                "--port", str(args.port), "--backend-port", str(args.backend_port),
                "--certificate", str(cert), "--key", str(key)]
            if args.allow_test_redirect_header:
                proxy_command.append("--allow-test-redirect-header")
            if args.allow_test_write_fault:
                proxy_command.append("--allow-test-write-fault")
            service = subprocess.Popen(proxy_command, stdout=log)
            signal.signal(signal.SIGTERM, lambda *_: service.terminate())
            try:
                for _ in range(100):
                    health = subprocess.run(["curl", "--silent", "--fail", "--max-time", "1",
                        "--cacert", str(ca_cert), f"{base}/api/config"], capture_output=True)
                    if health.returncode == 0:
                        break
                    if service.poll() is not None:
                        raise SystemExit("Fixture proxy exited before it became ready.")
                    time.sleep(0.1)
                else:
                    raise SystemExit("Fixture server never returned /api/config.")
                print(f"Fixture server is ready at {base}; configuration path: {config}", flush=True)
                raise SystemExit(service.wait())
            finally:
                if service.poll() is None:
                    service.terminate()
                    service.wait(timeout=5)
    finally:
        subprocess.run([*docker, "stop", container_id], stdout=subprocess.DEVNULL, check=False)


if __name__ == "__main__":
    main()
