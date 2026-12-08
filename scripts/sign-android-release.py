#!/usr/bin/env python3
"""Sign or verify a Claviger Android release APK with a pinned certificate."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


BUILD_TOOLS = "36.1.0"
PACKAGE = "pro.claviger.android"
STORE_PASSWORD = "CLAVIGER_ANDROID_STORE_PASSWORD"
KEY_PASSWORD = "CLAVIGER_ANDROID_KEY_PASSWORD"


def android_tools():
    sdk = os.environ.get("ANDROID_SDK_ROOT")
    if not sdk:
        raise ValueError("Set ANDROID_SDK_ROOT to the Android SDK.")
    return Path(sdk) / "build-tools" / BUILD_TOOLS


def run(tools, tool, *args):
    return subprocess.run([tools / tool, *args], check=True, text=True, stdout=subprocess.PIPE).stdout


def inspect_apk(tools, apk):
    if apk.is_symlink() or not apk.is_file():
        raise ValueError("Pass a regular APK file.")
    badging = run(tools, "aapt2", "dump", "badging", apk)
    if not badging.startswith(f"package: name='{PACKAGE}' "):
        raise ValueError(f"The APK must use package ID {PACKAGE}.")
    manifest = run(tools, "aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", apk)
    if ("application-debuggable" in badging.splitlines()
            or re.search(r"^\s*E: instrumentation\b|android:(?:debuggable|testOnly)\([^\n]*\)=true\b",
                         manifest, flags=re.MULTILINE)):
        raise ValueError("A debug, test-only, or instrumented APK is not a release APK.")
    run(tools, "zipalign", "-c", "-P", "16", "4", apk)


def verify_signature(tools, apk, certificate):
    report = run(tools, "apksigner", "verify", "--verbose", "--print-certs", apk)
    if not re.search(r"^Verified using v[23] scheme .*: true$", report, flags=re.MULTILINE):
        raise ValueError("The APK must verify with a v2 or v3 signature.")
    signers = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$", report,
                         flags=re.MULTILINE)
    if [value.lower() for value in signers] != [certificate]:
        raise ValueError("The APK must have exactly one signer with the pinned certificate.")


def sign(tools, args):
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("Choose a new output path.")
    if not all(os.environ.get(name) for name in (STORE_PASSWORD, KEY_PASSWORD)):
        raise ValueError(f"Set {STORE_PASSWORD} and {KEY_PASSWORD} in the environment.")
    with tempfile.TemporaryDirectory(prefix=".claviger-apk-", dir=args.output.parent) as scratch:
        candidate = Path(scratch) / "signed.apk"
        run(tools, "apksigner", "sign", "--ks", args.keystore, "--ks-key-alias", args.alias,
            "--ks-pass", f"env:{STORE_PASSWORD}", "--key-pass", f"env:{KEY_PASSWORD}",
            "--v4-signing-enabled", "false", "--out", candidate, args.apk)
        inspect_apk(tools, candidate)
        verify_signature(tools, candidate, args.certificate_sha256)
        os.link(candidate, args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    signer = commands.add_parser("sign")
    verifier = commands.add_parser("verify")
    for command in (signer, verifier):
        command.add_argument("apk", metavar="APK", type=Path)
        command.add_argument("--certificate-sha256", required=True, type=str.lower)
    signer.add_argument("output", metavar="OUTPUT", type=Path)
    signer.add_argument("--keystore", type=Path, required=True)
    signer.add_argument("--alias", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.certificate_sha256):
        parser.error("Provide the trusted certificate SHA-256 as 64 hexadecimal characters.")
    try:
        tools = android_tools()
        inspect_apk(tools, args.apk)
        if args.command == "sign":
            sign(tools, args)
            print(args.output)
        else:
            verify_signature(tools, args.apk, args.certificate_sha256)
            print(f"Verified the release APK and pinned signing certificate for {PACKAGE}.")
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"{Path(error.cmd[0]).name} exited with status {error.returncode}.\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
