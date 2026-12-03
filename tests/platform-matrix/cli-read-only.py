#!/usr/bin/env python3
"""Exercise the Claviger CLI with a disposable Vaultwarden and separate binaries."""

import argparse
import base64
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import termios
import time
from urllib.parse import urlsplit


def otp_at(timestamp, encoded_seed="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", digits=8):
    seed = base64.b32decode(encoded_seed.upper() + "=" * (-len(encoded_seed) % 8))
    digest = hmac.new(seed, struct.pack(">Q", int(timestamp) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % (10 ** digits):0{digits}}"


def execute(binary, *args, credentials=None):
    return subprocess.run(
        [binary, *args], input=json.dumps(credentials) if credentials is not None else "",
        capture_output=True, text=True, timeout=40,
    )


def terminal_response(binary, arguments, prompts, expected_status=0):
    child, terminal = pty.fork()
    if child == 0:
        os.execv(binary, [binary, *arguments])
    output = bytearray()
    sent = 0
    after_prompt = 0
    finished = False
    try:
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            ready, _, _ = select.select([terminal], [], [], 0.5)
            if not ready:
                continue
            try:
                chunk = os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                finished = True
                break
            output.extend(chunk)
            if sent < len(prompts):
                prompt, secret = prompts[sent]
                index = output.find(prompt, after_prompt)
                if index != -1:
                    while termios.tcgetattr(terminal)[3] & termios.ECHO:
                        assert time.monotonic() < deadline, "Terminal password echo was not disabled"
                        time.sleep(0.01)
                    os.write(terminal, secret.encode() + b"\n")
                    after_prompt = index + len(prompt)
                    sent += 1
        assert sent == len(prompts) and finished, "Interactive CLI did not complete its prompts"
    finally:
        os.close(terminal)
        if not finished:
            os.kill(child, signal.SIGKILL)
        _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == expected_status
    assert all(secret.encode() not in output for _, secret in prompts)
    return output.decode().splitlines()[-1]


def terminal_list(binary, options, password):
    return json.loads(terminal_response(binary, ["list", *options], [(b"Master password: ", password)]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture_binary")
    parser.add_argument("product_binary")
    parser.add_argument("fixture_configuration", type=Path)
    parser.add_argument("--mfa-only", action="store_true")
    parser.add_argument("--portable", action="store_true", help="Check the portable stdin interface.")
    parser.add_argument("--interactive-only", action="store_true", help="Check the portable CLI using a PTY.")
    parser.add_argument("--protected-otp", help="Exercise a separate proof for this disposable protected OTP item ID.")
    parser.add_argument("--protected-otp-stdin", help="Check JSON proof for this disposable protected OTP item ID.")
    args = parser.parse_args()
    config = json.loads(args.fixture_configuration.read_text())
    endpoint = urlsplit(config["url"])
    assert endpoint.scheme == "https" and endpoint.hostname == "localhost" and endpoint.port
    assert config["primaryEmail"].endswith("@claviger.invalid")
    if args.protected_otp_stdin:
        options = ["totp", args.protected_otp_stdin, "--server", config["url"],
                   "--email", config["primaryEmail"], "--fixture-ca", config["certificate"],
                   "--credentials-stdin"]
        password = config["password"]
        for credentials in ({"password": password},
                            {"password": password, "verificationPassword": "wrong fixture proof"}):
            denied = execute(args.fixture_binary, *options, credentials=credentials)
            assert denied.returncode == 77 and not denied.stdout
            assert "separate master-password proof" in denied.stderr
            assert all(secret not in denied.stderr for secret in credentials.values())
        before = time.time()
        allowed = execute(args.fixture_binary, *options,
                          credentials={"password": password, "verificationPassword": password})
        assert allowed.returncode == 0 and not allowed.stderr
        assert allowed.stdout.strip() in {otp_at(before), otp_at(time.time())}
        print("Protected OTP over stdin refused missing and wrong proof and matched the independent oracle after correct proof.")
        return
    if args.interactive_only or args.protected_otp:
        base = ["--server", config["url"], "--fixture-ca", config["certificate"]]
        password = config["password"]
        entered_password = (b"Master password: ", password)
        personal = [*base, "--email", config["primaryEmail"]]
        if args.protected_otp:
            protected_proof = (b"Master password for this protected item: ", password)
            before = time.time()
            result = terminal_response(args.fixture_binary, ["totp", args.protected_otp, *personal],
                                       [entered_password, protected_proof])
            assert result in {otp_at(before), otp_at(time.time())}
            print("The protected OTP matched the independent oracle after a second hidden password prompt.")
            return
        rows = terminal_list(args.fixture_binary, personal, password)
        protected = next(row["id"] for row in rows if row["name"] == "Claviger protected fixture")
        wrong = (b"Master password for this protected item: ", "wrong fixture proof")
        denied = terminal_response(args.fixture_binary, ["totp", protected, *personal],
                                    [entered_password, wrong], expected_status=77)
        assert "separate master-password proof" in denied
        mfa = [*base, "--email", config["mfaEmail"]]
        code = otp_at(time.time(), config["mfaSecret"], digits=6)
        result = terminal_response(args.fixture_binary, ["list", *mfa],
                                   [entered_password, (b"Authenticator code: ", code)])
        json.loads(result)
        print("The portable CLI completed hidden password and MFA prompts and refused an incorrect separate proof.")
        return
    if args.mfa_only:
        assert config["mfaEmail"].endswith("@claviger.invalid")
        fixture = ["--server", config["url"], "--email", config["mfaEmail"], "--credentials-stdin",
                   "--fixture-ca", config["certificate"]]
        password = {"password": config["password"]}
        required = execute(args.fixture_binary, "list", *fixture, credentials=password)
        assert required.returncode == 77 and not required.stdout and "authenticator app" in required.stderr
        # Enrollment consumes its code. Use a counter after the fixture file
        # was updated so the sign-in exercises a fresh authenticator code.
        first_fresh_code = (int(args.fixture_configuration.stat().st_mtime) // 30 + 1) * 30 + 1
        if first_fresh_code > time.time():
            time.sleep(first_fresh_code - time.time())
        code = otp_at(time.time(), config["mfaSecret"], digits=6)
        allowed = execute(args.fixture_binary, "list", *fixture,
                          credentials={**password, "authenticatorCode": code})
        assert allowed.returncode == 0 and not allowed.stderr and json.loads(allowed.stdout) == []
        print("Claviger CLI required an authenticator code and accepted the valid code for the separate account.")
        return
    common = ["--server", config["url"], "--email", config["primaryEmail"], "--credentials-stdin"]
    fixture = [*common, "--fixture-ca", config["certificate"]]
    password = {"password": config["password"]}
    release_refusal = execute(args.product_binary, "list", *fixture)
    assert release_refusal.returncode == 64 and not release_refusal.stdout and "Usage:" in release_refusal.stderr
    help_result = execute(args.product_binary, "--help")
    assert help_result.returncode == 0 and "Usage:" in help_result.stdout and not help_result.stderr
    missing = execute(args.fixture_binary, "list", *fixture, credentials={})
    assert missing.returncode == 65 and not missing.stdout and missing.stderr
    denied = execute(args.fixture_binary, "list", *fixture, credentials={"password": "incorrect simulator input"})
    assert denied.returncode == 77 and not denied.stdout and denied.stderr
    listed = execute(args.fixture_binary, "list", *fixture, credentials=password)
    assert listed.returncode == 0 and not listed.stderr, "Fixture list did not succeed"
    rows = json.loads(listed.stdout)
    manifest = json.loads((Path(__file__).resolve().parents[1] / "fixtures/fixture-manifest.json").read_text())
    assert {row["name"] for row in rows} == {item["name"] for item in manifest["items"]} and len(rows) == 6
    assert all(set(row) == {"id", "name", "type"} for row in rows)
    by_name = {row["name"]: row["id"] for row in rows}
    before = time.time()
    generated = execute(args.fixture_binary, "totp", by_name["Claviger TOTP fixture"], *fixture, credentials=password)
    assert generated.returncode == 0 and not generated.stderr
    assert generated.stdout.strip() in {otp_at(before), otp_at(time.time())}
    protected = execute(args.fixture_binary, "totp", by_name["Claviger protected fixture"], *fixture, credentials=password)
    assert protected.returncode == 77 and not protected.stdout and protected.stderr
    if not args.portable:
        terminal_options = [option for option in fixture if option != "--credentials-stdin"]
        assert terminal_list(args.fixture_binary, terminal_options, config["password"]) == rows
        print("The terminal password prompt completed with the secret hidden.")
    print("Claviger CLI passed six-item JSON parity, independent OTP, protected disclosure refusal, and exit/stdout/stderr checks.")
    print("The product executable rejected the fixture trust option.")


if __name__ == "__main__":
    main()
