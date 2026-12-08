#!/usr/bin/env python3
"""Create or verify a source bundle for Claviger's native targets."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "Claviger-Native-Source/"
LOCAL_INPUTS = (
    "core/claviger-search/Cargo.toml",
    "core/claviger-search/src/frecency.rs",
    "core/claviger-search/src/fuzzy.rs",
    "core/claviger-search/src/index.rs",
    "core/claviger-search/src/lib.rs",
    "core/claviger-search/src/model.rs",
    "core/claviger-search/src/normalize.rs",
    "core/claviger-search/src/pinyin_data.rs",
    "core/claviger-search/src/query.rs",
    "core/claviger-search/src/redaction.rs",
    "core/claviger-search/src/url_alias.rs",
    "core/native-sdk/Cargo.toml",
    "core/native-sdk/src/lib.rs",
    "core/native-sdk/src/passkeys.rs",
    "core/native-sdk/src/search_ffi.rs",
    "core/native-sdk/src/tests.rs",
    "core/portable-cli/Cargo.toml",
    "core/portable-cli/src/client.rs",
    "core/portable-cli/src/client/lifecycle.rs",
    "core/portable-cli/src/client/edit.rs",
    "core/portable-cli/src/client/create.rs",
    "core/portable-cli/src/client/attachment_write.rs",
    "core/portable-cli/src/desktop.rs",
    "core/portable-cli/src/lib.rs",
    "core/portable-cli/src/main.rs",
    "core/portable-cli/src/snapshot.rs",
    "desktop/include/ClavigerDesktop.h",
    "desktop/include/ClavigerDesktopCache.h",
    "desktop/include/ClavigerDesktopFixture.h",
    "desktop/linux/cache.c",
    "desktop/linux/main.c",
    "desktop/windows/Claviger.rc",
    "desktop/windows/Claviger.ico",
    "desktop/windows/cache.c",
    "desktop/windows/main.c",
    "desktop/windows/resource.h",
    "scripts/build-linux-app.sh",
    "scripts/build-native-sdk.sh",
    "scripts/build-windows-app.sh",
    "scripts/cargo-license-inventory.py",
    "scripts/package-desktop.py",
    "scripts/release-checksums.py",
    "scripts/package-native-source.py",
    "third-party-notices/uniffi-rs/LICENSE",
)
MACOS_INPUTS = (
    "Package.swift",
    "apple/CredentialProvider/project.yml",
    "apple/CredentialProvider/Support/Core.modulemap",
    "apple/CredentialProvider/Support/Host.entitlements",
    "apple/CredentialProvider/Support/Provider.entitlements",
    "apple/README.md",
    "nsh-shell/Cargo.toml",
    "nsh-shell/Cargo.lock",
    "nsh-shell/README.md",
    "scripts/build-nsh-app.sh",
    "scripts/build-macos-credential-provider.sh",
    "scripts/sign-macos-touch-id.py",
)
MACOS_SOURCE_DIRECTORIES = (
    "apple/Claviger", "apple/ClavigerCore", "apple/ClavigerNSH", "apple/ClavigerTests",
    "apple/CredentialProvider", "apple/Support", "apple/NSHSupport", "cli/Sources", "nsh-shell/src",
)
APPLE_ICON_INPUTS = (
    "apple/Support/Claviger.icon/icon.json",
    "apple/Support/Claviger.icon/Assets/keyhole.svg",
)
MOBILE_INPUTS = (
    "android/AndroidManifest.xml",
    "android/README.md",
    "apple/Mobile/README.md",
    "apple/Mobile/project.yml",
    "apple/Mobile/provider-project.yml",
    "apple/Mobile/Support/module.modulemap",
    "apple/Mobile/Support/PasswordProvider.entitlements",
    "apple/Mobile/Support/Simulator.entitlements",
    "apple/Support/include/ClavigerNativeSDK.h",
    "scripts/build-android-app.sh",
    "scripts/sign-android-release.py",
    "scripts/build-mobile-app.sh",
    "scripts/sign-mobile-development.py",
)
MOBILE_SOURCE_DIRECTORIES = {
    "android/native": {".c", ".h"},
    "android/res": {".xml", ".png"},
    "android/src": {".java"},
    "android/tests": {".java"},
    "apple/ClavigerCore": {".swift"},
    "apple/Mobile": {".swift"},
    "third-party-notices/android-cargo": {"", ".json"},
}
WEB_INPUTS = (
    "core/web-crypto/Cargo.toml",
    "core/web-crypto/src/lib.rs",
    "scripts/build-web-vault.sh",
    "web/README.md",
    "web/app.css",
    "web/app.js",
    "web/attachment-recovery.js",
    "web/index.html",
    "web/nginx.conf.in",
    "web/render-nginx.py",
    "web/icons/apple-touch-icon.png",
    "web/icons/favicon.ico",
    "web/icons/favicon.svg",
    "web/icons/icon-192.png",
    "web/icons/icon-512.png",
    "web/icons/icon-maskable-192.png",
    "web/icons/icon-maskable-512.png",
    "web/icons/site.webmanifest",
    "third-party-notices/web-cargo/notice-sources.json",
    "third-party-notices/web-cargo/gloo/LICENSE-APACHE",
    "third-party-notices/web-cargo/gloo/LICENSE-MIT",
)
BUILD_INSTRUCTIONS = b"""# Claviger native source bundle

This archive covers the portable Rust CLI and the GTK and Win32 desktops.
The pinned upstream Bitwarden SDK archive is under .native-build. The generated
Cargo lockfile is under upstream. Cargo uses the vendored dependencies through
.cargo/config.toml. Install the required toolchains and system development
libraries before working offline.

Verify the original archive with python3 scripts/package-native-source.py
--verify /path/to/archive.tar.gz. Keep the extracted directory structure.

- macOS arm64 CLI: scripts/build-native-sdk.sh portable
- Linux arm64 CLI: CLAVIGER_NATIVE_TARGET=aarch64-unknown-linux-musl
  scripts/build-native-sdk.sh portable
- Windows x64 CLI: CLAVIGER_NATIVE_TARGET=x86_64-pc-windows-gnu
  scripts/build-native-sdk.sh portable
- Windows x64 desktop: scripts/build-windows-app.sh --version MAJOR.MINOR.PATCH Claviger.exe
  Use the application package's version in place of MAJOR.MINOR.PATCH.
- Linux arm64 desktop: set CLAVIGER_NATIVE_TARGET=aarch64-unknown-linux-gnu
  and run scripts/build-native-sdk.sh desktop. On an arm64 Linux machine
  with GTK4 and libsecret development libraries, pass the printed archive
  path and a new executable path to scripts/build-linux-app.sh.

The Linux Rust builds use Cargo Zigbuild and Zig. The Windows build uses
MinGW-w64. For Cargo builds, export CARGO_NET_OFFLINE=true to refuse network
access. The installed Rust compiler and the platform toolchains are separate
inputs.

Set CLAVIGER_CLI_WRITES=1 when building the optional portable writer.
Its archive, unarchive, trash and restore commands require a Vaultwarden server
with the Claviger conditional lifecycle endpoint. Its edit-info and edit
commands use the conditional edit endpoint and require an inspected revision.
Its create-plan and create-submit commands use the receipt-based create route.
Set CLAVIGER_DESKTOP_WRITES=1 for the Windows script or for both Linux desktop
build commands to include the same lifecycle actions in the app.
"""


MACOS_INSTRUCTIONS = b"""
## macOS NSH app

Install Xcode and the Rust toolchain selected by scripts/build-nsh-app.sh.
From the extracted archive, run:

    CARGO_NET_OFFLINE=true scripts/build-nsh-app.sh

The script builds the native SDK and NSH shell from their separate locked
vendored sources and prints the path to the signed local app. Distribution and
Touch ID signatures use separately provisioned identities and profiles.

## macOS system password AutoFill

Install XcodeGen and use a new output path for the host and its embedded
password provider:

    CARGO_NET_OFFLINE=true scripts/build-macos-credential-provider.sh ClavigerCredentialHost.app

This builds an unsigned host and extension. System AutoFill requires a signed
build with capability-enabled provisioning for each bundle. See apple/README.md.
"""


MOBILE_INSTRUCTIONS = b"""
## iOS, iPadOS, and Android

Use the Rust toolchain selected by scripts/build-native-sdk.sh and install the
target standard libraries before working offline. Apple builds also need Xcode
and XcodeGen. Run these commands on a Mac from the extracted source directory.

    CARGO_NET_OFFLINE=true scripts/build-mobile-app.sh
    CARGO_NET_OFFLINE=true scripts/build-mobile-app.sh --device
    CARGO_NET_OFFLINE=true scripts/build-mobile-app.sh --provider-device

The first command builds the arm64 simulator app for iPhone and iPad. The
second and third use the aarch64-apple-ios target and produce unsigned device
apps. The third includes the system credential-provider extension. Signed
device installation needs provisioning for the host and any bundled extension.

For the arm64 Android build, configure ANDROID_SDK_ROOT with SDK platform 36,
build tools 36.1.0 and NDK 27.2.12479018. Use a JDK supporting javac --release
11 and install the aarch64-linux-android Rust target. Pass a new output path.

    CARGO_NET_OFFLINE=true scripts/build-android-app.sh Claviger-android.apk

The APK is unsigned. Use `python3 scripts/sign-android-release.py sign --help`
to sign a release APK with the project key and independently pinned certificate.
"""


WEB_INSTRUCTIONS = b"""
## Web Vault

Install the pinned Rust toolchain's wasm32-unknown-unknown target and
wasm-bindgen 0.2.114 before working offline. Use a new output directory.

    CARGO_NET_OFFLINE=true scripts/build-web-vault.sh ./web-package
    cd web-package
    shasum -a 256 -c manifest.sha256

See web/README.md for the gateway configuration and deployment paths.
"""


def regular_source(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular source file at {path.name}.")
    return path


def vendored_config(prepared, vendor, offline, toolchain=None):
    command = ["cargo"]
    if toolchain:
        command.append(f"+{toolchain}")
    command.extend(["vendor", "--locked"])
    if offline:
        command.append("--offline")
    result = subprocess.run(
        [*command, str(vendor)], cwd=prepared, check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    config = tomllib.loads(result)
    if Path(config["source"]["vendored-sources"]["directory"]).resolve() != vendor:
        raise ValueError("Cargo returned an unexpected vendor path.")
    lines = result.splitlines()
    entries = [i for i, line in enumerate(lines) if line.startswith("directory = ")]
    if len(entries) != 1:
        raise ValueError("Cargo returned an unexpected vendor configuration.")
    lines[entries[0]] = 'directory = "vendor"'
    return ("\n".join(lines) + "\n").encode()


def add_entry(archive, name, data):
    item = tarfile.TarInfo(PREFIX + name)
    if isinstance(data, bytes):
        item.size = len(data)
        item.mode = 0o644
        archive.addfile(item, io.BytesIO(data))
        return hashlib.sha256(data).hexdigest()
    path = regular_source(data)
    info = path.stat()
    item.size = info.st_size
    item.mode = 0o755 if info.st_mode & 0o111 else 0o644
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        source.seek(0)
        archive.addfile(item, source)
    return digest


def add_vendor_files(files, stage, vendor):
    for path in vendor.rglob("*"):
        if path.is_symlink():
            raise ValueError("The vendored source contains a symbolic link.")
        if not path.is_dir():
            files[path.relative_to(stage).as_posix()] = path


def package_source(destination, offline, macos_nsh, mobile, web):
    with tempfile.TemporaryDirectory(prefix=".claviger-source-", dir=destination.parent) as stage_name:
        stage = Path(stage_name).resolve()
        prepared = stage / "prepared"
        vendor = stage / "vendor"
        sdk = Path(subprocess.check_output(
            [ROOT / "scripts/build-native-sdk.sh", "source-archive"], cwd=ROOT, text=True,
        ).strip())
        subprocess.run([ROOT / "scripts/build-native-sdk.sh", "prepare-source", prepared],
                       cwd=ROOT, check=True)
        config = vendored_config(prepared, vendor, offline)
        files = {name: ROOT / name for name in LOCAL_INPUTS}
        for icon in (ROOT / "desktop/linux/icons").glob("hicolor/*/apps/org.claviger.Claviger.*"):
            files[icon.relative_to(ROOT).as_posix()] = icon
        files.update({
            "BUILD.md": BUILD_INSTRUCTIONS + (MACOS_INSTRUCTIONS if macos_nsh else b"")
            + (MOBILE_INSTRUCTIONS if mobile else b"") + (WEB_INSTRUCTIONS if web else b""),
            ".cargo/config.toml": config,
            f".native-build/{sdk.name}": sdk,
            "upstream/native.Cargo.lock": prepared / "Cargo.lock",
        })
        add_vendor_files(files, stage, vendor)
        if macos_nsh or mobile:
            files.update({name: ROOT / name for name in APPLE_ICON_INPUTS})
        if mobile:
            files.update({name: ROOT / name for name in MOBILE_INPUTS})
            for folder, suffixes in MOBILE_SOURCE_DIRECTORIES.items():
                for path in (ROOT / folder).rglob("*"):
                    if path.is_file() and path.suffix in suffixes:
                        files[path.relative_to(ROOT).as_posix()] = path
        if macos_nsh:
            files.update({name: ROOT / name for name in MACOS_INPUTS})
            for path in (ROOT / "third-party-notices/macos-cargo").rglob("*"):
                if path.is_file() and path.suffix in {"", ".json", ".md"}:
                    files[path.relative_to(ROOT).as_posix()] = path
            for folder in MACOS_SOURCE_DIRECTORIES:
                for path in (ROOT / folder).rglob("*"):
                    if path.suffix in {".swift", ".rs", ".c", ".h"}:
                        files[path.relative_to(ROOT).as_posix()] = path
            nsh_vendor = stage / "nsh-shell/vendor"
            nsh_vendor.parent.mkdir()
            files["nsh-shell/.cargo/config.toml"] = vendored_config(
                ROOT / "nsh-shell", nsh_vendor, offline, "1.99.0",
            )
            add_vendor_files(files, stage, nsh_vendor)
        if web:
            prepared_web = stage / "prepared-web"
            subprocess.run([ROOT / "scripts/build-native-sdk.sh", "prepare-web-source", prepared_web],
                           cwd=ROOT, check=True)
            files["upstream/web.Cargo.lock"] = prepared_web / "Cargo.lock"
            files.update({name: ROOT / name for name in WEB_INPUTS})
        candidate = stage / "source.tar.gz"
        with candidate.open("wb") as output:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0, compresslevel=4) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as archive:
                    hashes = {name: add_entry(archive, name, data) for name, data in sorted(files.items())}
                    manifest = {"format": 1, "files": hashes}
                    add_entry(archive, "source.json", (json.dumps(manifest, indent=2) + "\n").encode())
        os.link(candidate, destination)


def verify_source(path):
    hashes = {}
    index = None
    with tarfile.open(path, mode="r|gz") as archive:
        for entry in archive:
            if not entry.name.startswith(PREFIX) or not entry.isfile():
                raise ValueError("The source archive contains an unexpected entry.")
            name = entry.name.removeprefix(PREFIX)
            parts = PurePosixPath(name).parts
            if not parts or ".." in parts or name != str(PurePosixPath(name)) or name.startswith("/"):
                raise ValueError("The source archive contains an unsafe path.")
            if name in hashes or index is not None:
                raise ValueError("The source archive contains a duplicate or misplaced entry.")
            with archive.extractfile(entry) as source:
                if name == "source.json":
                    index = json.load(source)
                else:
                    hashes[name] = hashlib.file_digest(source, "sha256").hexdigest()
    if index != {"format": 1, "files": hashes}:
        raise ValueError("The source archive content did not match its manifest.")
    return len(hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--verify", action="store_true")
    options.add_argument("--offline", action="store_true", help="Use only cached Cargo source during creation")
    parser.add_argument("--macos-nsh", action="store_true", help="Also include the macOS NSH app sources")
    parser.add_argument("--mobile", action="store_true", help="Also include the iOS, iPadOS, and Android sources")
    parser.add_argument("--web", action="store_true", help="Also include the Web Vault sources")
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        if args.verify:
            print(f"Verified {verify_source(args.archive)} source files.")
        else:
            if args.archive.exists() or args.archive.is_symlink():
                parser.error("Choose a new source archive path.")
            package_source(args.archive, args.offline, args.macos_nsh, args.mobile, args.web)
            print(args.archive)
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
