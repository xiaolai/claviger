#!/usr/bin/env python3
"""Run a disposable portable CLI fixture on a provisioned Windows SSH host."""

import argparse
import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit
from uuid import uuid4


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("sdk", type=Path)
    parser.add_argument("product", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("configuration", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", args.host):
        parser.error("Provide a configured Windows SSH host alias.")
    config = json.loads(args.configuration.read_text())
    parsed = urlsplit(config["url"])
    if (parsed.scheme != "https" or parsed.netloc != f"localhost:{parsed.port}" or parsed.path
            or not config["primaryEmail"].endswith("@claviger.invalid")):
        parser.error("Use the disposable loopback fixture configuration.")

    options = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8"]
    directory = "claviger-fixture-" + uuid4().hex
    root = f"(Join-Path $env:USERPROFILE '{directory}')"

    def invoke(script, *, forwarded=False, capture=False, timeout=45):
        invocation = "$ProgressPreference='SilentlyContinue'; " + script
        encoded = base64.b64encode(invocation.encode("utf-16-le")).decode()
        forwarding = ["-o", "ExitOnForwardFailure=yes", "-R",
                      f"localhost:{parsed.port}:localhost:{parsed.port}"] if forwarded else []
        return subprocess.run(["ssh", "-n", "-T", *options, *forwarding, args.host, "powershell.exe",
                               "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                              capture_output=capture, timeout=timeout, check=False)

    create = invoke(f"$d={root}; if (Test-Path -LiteralPath $d) {{ exit 1 }}; "
                    "[void][IO.Directory]::CreateDirectory($d); [Console]::WriteLine($d); exit 0",
                    capture=True)
    remote = create.stdout.decode(errors="replace").strip()
    if create.returncode or not re.fullmatch(rf"[a-zA-Z]:\\[^\r\n]+\\{directory}", remote):
        parser.error("Could not create the isolated Windows test directory.")
    remote_sftp = "/" + remote.replace("\\", "/") + "/"
    try:
        with tempfile.TemporaryDirectory(prefix="claviger-windows-fixture-") as temporary:
            stage = Path(temporary)
            inputs = {
                "verify.ps1": Path(__file__).with_name("windows-portable-cli.ps1"),
                "sdk-probe.exe": args.sdk,
                "claviger-cli.exe": args.product,
                "claviger-cli-fixture.exe": args.fixture,
                "fixture-ca.crt": Path(config["certificate"]),
            }
            for name, item in inputs.items():
                if not 1 <= item.stat().st_size <= 32 * 1024 * 1024:
                    parser.error("A fixture file was empty or exceeded the size limit.")
                shutil.copyfile(item, stage / name)
            (stage / "fixture-config.json").write_text(json.dumps(
                {key: config[key] for key in ("url", "primaryEmail", "password")}))
            subprocess.run(["scp", "-q", *options, *map(str, stage.iterdir()),
                            f"{args.host}:{remote_sftp}"], check=True, timeout=60)
        test = invoke(f"$d={root}; $p=Join-Path $d 'verify.ps1'; "
                      "& ([scriptblock]::Create([IO.File]::ReadAllText($p))) $d",
                      forwarded=True, capture=True, timeout=150)
        if test.returncode:
            print(test.stderr.decode(errors="replace").strip())
            return test.returncode
        lines = test.stdout.decode(errors="strict").strip().splitlines()
        if len(lines) != 2 or not lines[0].startswith("Native C ABI passed"):
            parser.error("Windows fixture did not return its expected evidence.")
        otp = json.loads(lines[1])
        expected = set()
        # Independent RFC 6238 test vector oracle using the Windows sampling clock.
        for moment in (otp["before"], otp["after"]):
            tag = hmac.new(b"12345678901234567890", struct.pack(">Q", moment // 30), hashlib.sha1).digest()
            offset = tag[-1] & 15
            value = int.from_bytes(tag[offset:offset + 4], "big") & 0x7fffffff
            expected.add(f"{value % 100000000:08d}")
        if otp["otp"] not in expected:
            parser.error("The Windows CLI code did not match the independent oracle.")
        print(lines[0])
        print("Windows CLI passed native execution, six-item parity, OTP and protected refusal.")
        return 0
    finally:
        invoke(f"$d={root}; if (Test-Path -LiteralPath $d) "
               "{ Remove-Item -LiteralPath $d -Force -Recurse }; exit 0")


if __name__ == "__main__":
    raise SystemExit(main())
