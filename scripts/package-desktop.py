#!/usr/bin/env python3
"""Package a local desktop or CLI Claviger candidate."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tarfile
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo


LINUX_ICONS = Path(__file__).resolve().parents[1] / "apps/desktop/linux/icons"
ENTRY = b"""[Desktop Entry]
Type=Application
Name=Claviger
Comment=Open your Vaultwarden password vault
Exec=claviger
Icon=org.claviger.Claviger
StartupWMClass=claviger
Terminal=false
Categories=Utility;Security;
"""


def target_of(binary):
    if binary.startswith(b"\xcf\xfa\xed\xfe") and len(binary) >= 32:
        cpu, _, file_type = struct.unpack_from("<III", binary, 4)
        if cpu == 0x0100000c and file_type == 2:
            return "macos-arm64"
    if binary.startswith(b"\x7fELF\x02\x01") and len(binary) >= 64 and struct.unpack_from("<H", binary, 18) == (183,):
        return "linux-arm64"
    if binary.startswith(b"MZ") and len(binary) >= 64:
        header, = struct.unpack_from("<I", binary, 60)
        if binary[header:header + 6] == b"PE\0\0\x64\x86":
            return "windows-x64"
    return None


def contains_build_machine_paths(binary):
    # Vaultwarden API routes include lowercase /users/.
    unix_paths = ("/Users/", "/home/", "/var/folders/", "/private/tmp/", "/tmp/claviger-")
    windows_paths = ("\\users\\", "\\appdata\\local\\temp\\", ":/users/", "/appdata/local/temp/")
    folded = binary.lower()
    return any(
        any(marker.encode(encoding) in binary for marker in unix_paths)
        or any(marker.encode(encoding) in folded for marker in windows_paths)
        for encoding in ("ascii", "utf-16-le")
    )


def windows_desktop_version(binary):
    # VS_VERSION_INFO has a UTF-16 key followed by aligned VS_FIXEDFILEINFO.
    key = "VS_VERSION_INFO\0".encode("utf-16-le")
    start = binary.find(key)
    if start < 6:
        return None
    length, value_length, value_type = struct.unpack_from("<HHH", binary, start - 6)
    fixed = (start + len(key) + 3) & ~3
    if (value_length, value_type) != (52, 0) or fixed + 52 > min(len(binary), start - 6 + length):
        return None
    magic, layout, file_major_minor, file_patch_build, product_major_minor, product_patch_build = (
        struct.unpack_from("<6I", binary, fixed)
    )
    if (magic, layout) != (0xfeef04bd, 0x10000) or (
        file_major_minor, file_patch_build
    ) != (product_major_minor, product_patch_build) or file_patch_build & 0xffff:
        return None
    return f"{file_major_minor >> 16}.{file_major_minor & 0xffff}.{file_patch_build >> 16}"


def verified_authenticode(binary, tool, fingerprint, signing_roots, timestamp_roots):
    fingerprint = fingerprint.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("Provide the trusted Windows signer fingerprint as 64 hexadecimal characters.")
    with tempfile.TemporaryDirectory(prefix="claviger-authenticode-") as directory:
        executable = Path(directory) / "release.exe"
        executable.write_bytes(binary)
        result = subprocess.run(
            [tool, "verify", "-in", str(executable), "-CAfile", signing_roots,
             "-TSA-CAfile", timestamp_roots, "-require-leaf-hash", f"SHA256:{fingerprint}"],
            capture_output=True, text=True, timeout=90,
        )
    if result.returncode:
        raise ValueError("Authenticode verification failed for the executable and supplied trust roots.")
    lines = result.stdout.splitlines()
    if (sum(line.startswith("Signature Index:") for line in lines) != 1
            or "Number of verified signatures: 1" not in lines
            or "Timestamp Server Signature verification: ok" not in lines):
        raise ValueError("Windows release packaging requires one verified signature and a trusted timestamp.")
    return {"certificateSHA256": fingerprint, "timestampVerified": True}


def verified_notices(path, target, cli):
    platform = {
        "macos-arm64": "aarch64-apple-darwin",
        "linux-arm64": "aarch64-unknown-linux-musl" if cli else "aarch64-unknown-linux-gnu",
        "windows-x64": "x86_64-pc-windows-gnu",
    }[target]
    contents = path.read_bytes()
    with ZipFile(io.BytesIO(contents)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or "notices.json" not in names:
            raise ValueError("The notice bundle index is missing or has duplicate entries.")
        manifest = json.loads(archive.read("notices.json"))
        if (manifest["package"] != "claviger-portable-cli" or manifest["platform"] != platform
                or manifest["buildMode"] != ("portable" if cli else "desktop")):
            raise ValueError("The notice bundle does not match this target and build mode.")
        files = manifest["files"]
        if not files or set(files) != set(names) - {"notices.json"}:
            raise ValueError("The notice files do not match their index.")
        for name, digest in files.items():
            if not re.fullmatch(r"texts/[a-zA-Z0-9_+.-]+/[a-zA-Z0-9_+.-]+", name) or any(
                part in {".", ".."} for part in name.split("/")
            ):
                raise ValueError("Unexpected path in the notice bundle.")
            if hashlib.sha256(archive.read(name)).hexdigest() != digest:
                raise ValueError("A notice file checksum did not match its index.")
        referenced = set()
        for package in manifest["dependencies"]:
            paths = set(package["noticeFiles"])
            first_party = package["source"] is None and package["name"] in {
                "claviger-native-sdk", "claviger-portable-cli",
            }
            if not paths and not first_party:
                raise ValueError(f"Missing upstream notice files for {package['name']}.")
            referenced.update(paths)
        if referenced != set(files):
            raise ValueError("The dependency list and notice file index differ.")
    return contents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", action="store_true", help="Package the command-line executable")
    parser.add_argument("--notices", type=Path, help="Include a verified Cargo notice bundle")
    parser.add_argument("--authenticode", nargs=3, metavar=("SIGNER_SHA256", "SIGNING_CA", "TIMESTAMP_CA"),
                        help="Verify the Windows signer, code signing trust and timestamp trust")
    parser.add_argument("--osslsigncode", default="osslsigncode", help="Authenticode verifier executable")
    parser.add_argument("target", choices=["linux-arm64", "windows-x64", "macos-arm64"])
    parser.add_argument("version")
    parser.add_argument("binary", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        parser.error("Provide an application version with three numeric components.")
    if args.target == "macos-arm64" and not args.cli:
        parser.error("The macOS target packages the command-line executable.")
    if args.authenticode and args.target != "windows-x64":
        parser.error("Authenticode verification is available for Windows packages.")
    suffix = ".zip" if args.target == "windows-x64" else ".tar.gz"
    if not args.destination.name.endswith(suffix):
        parser.error(f"The destination must end in {suffix}.")
    binary = args.binary.read_bytes()
    if target_of(binary) != args.target:
        parser.error("The executable architecture did not match the requested target.")
    if contains_build_machine_paths(binary):
        parser.error("The executable contains build-machine paths.")
    if args.target == "windows-x64" and not args.cli and windows_desktop_version(binary) != args.version:
        parser.error("The Windows executable version did not match the package version.")
    label = "Claviger CLI" if args.cli else "Claviger"
    version = f"{label.replace(' ', '-')}-{args.version}-{args.target}"
    if args.target == "windows-x64":
        name = "claviger-cli.exe" if args.cli else "Claviger.exe"
    else:
        name = "bin/claviger-cli" if args.cli else "bin/claviger"
    manifest = {
        "name": label, "version": args.version, "target": args.target,
        "executable": name, "sha256": hashlib.sha256(binary).hexdigest(),
    }
    if args.authenticode:
        try:
            manifest["authenticode"] = verified_authenticode(binary, args.osslsigncode, *args.authenticode)
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            parser.error(f"Could not verify the Windows signature. {error}")
    files = [(name, binary, 0o755)]
    if args.notices:
        try:
            notices = verified_notices(args.notices, args.target, args.cli)
        except (OSError, BadZipFile, ValueError, TypeError, KeyError) as error:
            parser.error(f"Could not include the dependency notices. {error}")
        notice_name = "dependency-notices.zip"
        manifest["dependencyNotices"] = {"file": notice_name, "sha256": hashlib.sha256(notices).hexdigest()}
        files.append((notice_name, notices, 0o644))
    files.append(("artifact.json", (json.dumps(manifest, indent=2) + "\n").encode(), 0o644))
    if args.target == "linux-arm64" and not args.cli:
        files.append(("share/applications/org.claviger.Claviger.desktop", ENTRY, 0o644))
        icons = sorted(LINUX_ICONS.glob("hicolor/*/apps/org.claviger.Claviger.*"))
        if not icons:
            parser.error("The Linux launcher artwork is missing.")
        for icon in icons:
            files.append(("share/icons/" + icon.relative_to(LINUX_ICONS).as_posix(), icon.read_bytes(), 0o644))
    with tempfile.TemporaryDirectory(prefix=".claviger-package-", dir=args.destination.parent) as directory:
        staged = Path(directory) / args.destination.name
        with staged.open("wb") as output:
            if args.target == "windows-x64":
                with ZipFile(output, "w") as archive:
                    for path, contents, mode in files:
                        entry = ZipInfo(f"{version}/{path}")
                        entry.create_system = 3
                        entry.external_attr = (stat.S_IFREG | mode) << 16
                        archive.writestr(entry, contents, compress_type=ZIP_DEFLATED)
            else:
                with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=output, mtime=0) as compressed:
                    with tarfile.open(fileobj=compressed, mode="w|") as archive:
                        for path, contents, mode in files:
                            entry = tarfile.TarInfo(f"{version}/{path}")
                            entry.size = len(contents)
                            entry.mode = mode
                            archive.addfile(entry, io.BytesIO(contents))
        os.link(staged, args.destination)
    print(args.destination)


if __name__ == "__main__":
    main()
