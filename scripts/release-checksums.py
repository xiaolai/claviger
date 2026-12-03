#!/usr/bin/env python3
"""Create and verify a Cosign-authenticated desktop distribution manifest."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile


MANIFEST = "SHA256SUMS"
BUNDLE = "SHA256SUMS.sigstore.json"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def regular_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file at {path}.")
    return path


def digest(path):
    result = hashlib.sha256()
    with regular_file(path).open("rb") as source:
        while chunk := source.read(1024 * 1024):
            result.update(chunk)
    return result.hexdigest()


def artifact_names(names):
    reserved = {MANIFEST.casefold(), BUNDLE.casefold()}
    folded = [name.casefold() for name in names]
    if (not names or len(set(folded)) != len(names)
            or any(not NAME.fullmatch(name) for name in names)
            or not set(folded).isdisjoint(reserved)):
        raise ValueError("Provide distinct portable artifact names.")
    return sorted(names)


def create(directory, names):
    names = artifact_names(names)
    rows = [f"{digest(directory / name)}  {name}\n" for name in names]
    with tempfile.TemporaryDirectory(prefix=".claviger-checksums-", dir=directory) as stage:
        candidate = Path(stage) / MANIFEST
        candidate.write_bytes("".join(rows).encode("ascii"))
        os.link(candidate, directory / MANIFEST)
    print(f"Wrote {MANIFEST} for {len(names)} artifacts.")


def read_manifest(contents, expected_names):
    text = contents.decode("ascii")
    if not text.endswith("\n"):
        raise ValueError("The manifest must end with a newline.")
    rows = [row.partition("  ") for row in text[:-1].split("\n")]
    if any(separator != "  " or not SHA256.fullmatch(checksum)
           for checksum, separator, _ in rows):
        raise ValueError("The checksum manifest has an invalid entry.")
    names = [name for _, _, name in rows]
    if names != artifact_names(names) or names != artifact_names(expected_names):
        raise ValueError("The manifest does not match the expected artifact list.")
    return [(name, checksum) for checksum, _, name in rows]


def verify(args):
    contents = regular_file(args.directory / MANIFEST).read_bytes()
    entries = read_manifest(contents, args.artifact)
    key = regular_file(args.public_key).read_bytes()
    if hashlib.sha256(key).hexdigest() != args.key_sha256:
        raise ValueError("The public key did not match the pinned SHA-256.")
    bundle = regular_file(args.directory / BUNDLE).read_bytes()
    with tempfile.TemporaryDirectory(prefix="claviger-verify-") as directory:
        stage = Path(directory)
        (stage / MANIFEST).write_bytes(contents)
        (stage / BUNDLE).write_bytes(bundle)
        (stage / "signer.pub").write_bytes(key)
        command = [args.cosign, "verify-blob", "--key", str(stage / "signer.pub"),
                   "--bundle", str(stage / BUNDLE)]
        if args.local_signature:
            command.append("--insecure-ignore-tlog=true")
        result = subprocess.run([*command, str(stage / MANIFEST)], capture_output=True, timeout=90)
        if result.returncode:
            raise ValueError("Cosign could not verify the release manifest.")
    for name, checksum in entries:
        if digest(args.directory / name) != checksum:
            raise ValueError(f"The checksum did not match for {name}.")
    print(f"Verified the signed manifest and {len(entries)} artifacts.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    build = modes.add_parser("create", help="Write a new checksum manifest")
    check = modes.add_parser("verify", help="Check a signed bundle and all listed artifacts")
    for mode in (build, check):
        mode.add_argument("directory", type=Path)
        mode.add_argument("artifact", nargs="+", help="Expected artifact basenames")
    check.add_argument("--public-key", required=True, type=Path)
    check.add_argument("--key-sha256", required=True, help="SHA-256 from a trusted source")
    check.add_argument("--cosign", default="cosign")
    check.add_argument("--local-signature", action="store_true",
                       help="Verify a key signature made without a transparency log")
    args = parser.parse_args()
    try:
        if args.command == "create":
            create(args.directory, args.artifact)
        else:
            verify(args)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
