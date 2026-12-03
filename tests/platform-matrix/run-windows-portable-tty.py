#!/usr/bin/env python3
"""Verify hidden Windows CLI prompts through the provisioned host's ConPTY."""

import argparse
import base64
import errno
import json
import os
from pathlib import Path
import pty
import re
import runpy
import select
import signal
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4
from zipfile import ZIP_DEFLATED, ZipFile


ESCAPE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def terminal(command, prompts):
    child, descriptor = pty.fork()
    if child == 0:
        os.execvp(command[0], command)
    raw = bytearray()
    supplied = []
    marker = 0
    complete = False
    display = b""
    try:
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            if not select.select([descriptor], [], [], 0.5)[0]:
                continue
            try:
                chunk = os.read(descriptor, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                complete = True
                break
            raw.extend(chunk)
            display = ESCAPE.sub(b"", raw)
            if len(supplied) < len(prompts):
                label, value = prompts[len(supplied)]
                offset = display.find(label, marker)
                if offset >= 0:
                    time.sleep(0.25)
                    secret = value() if callable(value) else value
                    os.write(descriptor, secret.encode() + b"\r")
                    supplied.append(secret)
                    marker = offset + len(label)
    finally:
        os.close(descriptor)
        if not complete:
            os.kill(child, signal.SIGTERM)
        _, status = os.waitpid(child, 0)
    if not complete or len(supplied) != len(prompts):
        raise RuntimeError(f"Windows terminal completed {len(supplied)} of {len(prompts)} expected prompts.")
    if any(secret.encode() in display for secret in supplied):
        raise RuntimeError("Windows terminal echoed a synthetic credential.")
    if os.waitstatus_to_exitcode(status):
        raise RuntimeError("The Windows CLI returned an error.")
    return display


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("protected_otp", type=UUID)
    args = parser.parse_args()
    config = json.loads(args.configuration.read_bytes())
    endpoint = urlsplit(config["url"])
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", args.host)
            or endpoint.scheme != "https" or not endpoint.port or endpoint.netloc != f"localhost:{endpoint.port}"
            or endpoint.path or endpoint.query or endpoint.fragment
            or not all(re.fullmatch(r"[A-Za-z0-9._+-]+@claviger\.invalid", config[key])
                       for key in ("primaryEmail", "mfaEmail"))):
        parser.error("Use a configured host and disposable loopback fixture accounts.")

    directory = "claviger-cli-tty-" + uuid4().hex
    options = ["-q", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8"]

    def powershell(body):
        script = ("$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; "
                  f"$d=Join-Path $env:USERPROFILE '{directory}'; " + body)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode()
        return [args.host, "powershell.exe", "-NoLogo", "-NoProfile", "-EncodedCommand", encoded]

    def invoke(body):
        result = subprocess.run(["ssh", *options, "-n", "-T", *powershell(body)],
                                capture_output=True, check=True, timeout=23)
        return result.stdout.decode().strip()

    def check(mode, account, prompts):
        script = (f"& (Join-Path $d 'cli-fixture.exe') {mode} --server '{config['url']}' "
                  f"--email '{account}' --fixture-ca (Join-Path $d 'fixture-ca.crt'); exit $LASTEXITCODE")
        return terminal(["ssh", *options, "-tt", "-R", f"127.0.0.1:{endpoint.port}:127.0.0.1:{endpoint.port}",
                         "-o", "ExitOnForwardFailure=yes", *powershell(script)], prompts)

    otp = runpy.run_path(str(Path(__file__).with_name("cli-read-only.py")))["otp_at"]
    remote = invoke("if (Test-Path -LiteralPath $d) {exit 2}; [void][IO.Directory]::CreateDirectory($d); $d")
    try:
        if not re.fullmatch(rf"[A-Za-z]:\\[^\r\n]+\\{directory}", remote):
            raise RuntimeError("Could not verify the isolated Windows directory.")
        with tempfile.TemporaryDirectory(prefix="claviger-tty-package-") as temporary:
            archive = Path(temporary) / "input.zip"
            with ZipFile(archive, "w", ZIP_DEFLATED) as zipped:
                zipped.write(args.fixture, "cli-fixture.exe")
                zipped.write(config["certificate"], "fixture-ca.crt")
            sftp = "/" + remote.replace("\\", "/") + "/"
            subprocess.run(["scp", "-l", "4000", *options, str(archive), f"{args.host}:{sftp}"],
                           check=True, timeout=70)
        invoke("Expand-Archive (Join-Path $d 'input.zip') -DestinationPath $d; exit 0")

        first = (b"Master password: ", config["password"])
        before = time.time()
        output = check(f"totp {args.protected_otp}", config["primaryEmail"], [
            first, (b"Master password for this protected item: ", config["password"]),
        ])
        expected = {otp(moment).encode() for moment in range(int(before), int(time.time()) + 1)}
        if not expected.intersection(re.findall(rb"(?<!\d)[0-9]{8}(?!\d)", output)):
            raise RuntimeError("The protected OTP did not match the independent oracle.")
        print("Windows protected OTP matched the independent oracle after the second hidden prompt.")

        output = check("list", config["mfaEmail"], [
            first, (b"Authenticator code: ", lambda: otp(time.time(), config["mfaSecret"], digits=6)),
        ])
        if b"[]" not in output:
            raise RuntimeError("Windows CLI did not return the separate MFA account's empty vault.")
        print("Windows completed the hidden authenticator challenge for a separate fixture account.")
    finally:
        invoke("Remove-Item -LiteralPath $d -Recurse -Force; if (Test-Path -LiteralPath $d) {exit 1}")


if __name__ == "__main__":
    main()
