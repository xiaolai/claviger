#!/usr/bin/env python3
"""Create or verify a pinned browser source archive with the locked npm tarballs."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
ROOT = "Claviger-Browser-Source/"
INPUTS = (
    "build.sh", "package.sh", "package-source.py", "package-notices.py", "package-safari-fixture.sh",
    "pin.env", "source-map-inventory.py", "pilot.patch", "shared-collections.patch", "chromium-sidebar.patch",
    "firefox.patch", "firefox-sidebar.patch", "firefox-writer.patch", "firefox-create.patch",
    "safari.patch", "safari-writer.patch", "safari-create.patch", "safari-site-save-lease.patch",
    "safari-writer-fill.patch", "safari-idle-focus.patch", "safari-storage.patch", "conditional-write.patch",
    "metadata-edit.patch", "lifecycle.patch", "personal-create.patch", "typed-create.patch", "site-save-account.patch",
    "password-edit.patch", "site-password-update.patch",
    "install-attachment-writer.py", "attachment-protocol.ts", "popup-attachment.ts",
    "attachment-controls.html", "attachment-view.ts.inc",
    "website-passkey-use.patch", "website-passkey-write.patch", "website-passkey-restart.patch", "firefox-passkey.patch",
    "firefox-passkey-write.patch", "safari-passkey.patch", "safari-passkey-write.patch",
    "safari-native/SafariVaultTransport.swift", "safari-native/SafariWebExtensionHandler.swift",
    "icons/keyhole.svg", "icons/render.py",
    *(path.relative_to(HERE).as_posix() for path in sorted((HERE / "icons").glob("icon*.png"))),
)
WORKSPACE_INPUTS = (
    "scripts/sign-mobile-development.py",
    "docs/third-party-notices/aspnetcore/LICENSE.txt",
    "docs/third-party-notices/ng-select/LICENSE",
)
BUILD = br"""# Claviger browser source bundle

Use the Node and npm versions in browser/pin.env. Verify with
python3 browser/package-source.py --verify /path/to/archive.tar.gz.

For a read-only local build, run from this extracted directory:

    npm_config_cache="$PWD/npm-cache" npm_config_offline=true \
      npm_config_legacy_peer_deps=true npm_config_audit=false npm_config_fund=false \
      browser/build.sh chrome https://localhost:19443 upstream/bitwarden-clients.tar ./chrome-output

Use edge, firefox or safari in place of chrome to select another target.
The build script also accepts the explicit writer and creation flags.
Set CLAVIGER_COMPILER_INVENTORY=1 on the build to collect dependency attribution.
Then package the notices from the extracted sources and the exact extension ZIP
or Firefox XPI. The Chrome build above uses the following command.

    python3 browser/package-notices.py . chrome-output/claviger-chrome.zip \
      chrome-output/dependency-inventory.json ./Claviger-Chrome-Notices.zip

The Safari native wrapper uses browser/package-safari-fixture.sh and Xcode.
Use --ios-simulator or --ios-device for the iPhone and iPad wrapper.
Sign the device build with scripts/sign-mobile-development.py and provide the
embedded Safari extension's development profile with --extension-profile.
The npm cache contains only tarballs identified by the public upstream lockfile.
The legacy peer setting keeps npm from requesting registry metadata to reconcile
the pinned workspace's conflicting development peer ranges.
"""


def file_hash(path, algorithm="sha256"):
    with path.open("rb") as source:
        return hashlib.file_digest(source, algorithm).hexdigest()


def public_tarballs(upstream=None, *, fileobj=None):
    with tarfile.open(upstream, fileobj=fileobj) as exported:
        lock = json.load(exported.extractfile("package-lock.json"))
    tarballs = {}
    for package in lock["packages"].values():
        url = package.get("resolved")
        if not url or package.get("link"):
            continue
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.netloc != "registry.npmjs.org"
                or parsed.query or parsed.fragment):
            raise ValueError("The lockfile resolved a package outside the public npm registry.")
        match = re.fullmatch(r"(sha512|sha1)-([A-Za-z0-9+/]+={0,2})", package.get("integrity", ""))
        if not match:
            raise ValueError("The lockfile omitted a supported tarball digest.")
        algorithm, encoded = match.groups()
        digest = base64.b64decode(encoded, validate=True).hex()
        if len(digest) != hashlib.new(algorithm).digest_size * 2:
            raise ValueError("The lockfile recorded a malformed tarball digest.")
        path = f"content-v2/{algorithm}/{digest[:2]}/{digest[2:4]}/{digest[4:]}"
        tarballs.setdefault(path, (algorithm, digest, url))
    return tarballs


def write_entry(archive, path, data):
    item = tarfile.TarInfo(ROOT + path)
    if isinstance(data, bytes):
        item.size = len(data)
        archive.addfile(item, io.BytesIO(data))
        return hashlib.sha256(data).hexdigest()
    info = data.stat()
    item.size = info.st_size
    item.mode = 0o755 if info.st_mode & 0o111 and path.startswith("browser/") else 0o644
    with data.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        source.seek(0)
        archive.addfile(item, source)
    return digest


def browser_pins():
    return dict(line.split("=", 1) for line in (HERE / "pin.env").read_text().splitlines()
                if line and not line.startswith("#"))


def create(args):
    pins = browser_pins()
    with tempfile.TemporaryDirectory(prefix=".claviger-browser-source-", dir=args.archive.parent) as name:
        stage = Path(name)
        upstream = stage / "upstream.tar"
        with upstream.open("wb") as output:
            subprocess.run(["git", "-C", str(args.upstream), "archive", pins["CLAVIGER_CLIENTS_REVISION"]],
                           stdout=output, check=True)
        if file_hash(upstream) != pins["CLAVIGER_CLIENTS_TAR_SHA256"]:
            raise ValueError("The exported browser sources did not match the pinned TAR.")
        cache = Path(args.npm_cache or subprocess.check_output(
            ["npm", "config", "get", "cache"], text=True,
        ).strip()) / "_cacache"
        tarballs = public_tarballs(upstream)

        def collect(entry):
            path, (algorithm, expected, url) = entry
            local = cache / path
            if not local.is_file() or local.is_symlink():
                if args.cached_only:
                    raise ValueError(f"The npm cache is missing {url}.")
                local = stage / path
                local.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
                                "--connect-timeout", "10", "--max-time", "80", "--retry", "2",
                                "--output", str(local), url], check=True)
            if file_hash(local, algorithm) != expected:
                raise ValueError(f"The npm tarball checksum did not match {url}.")
            return f"npm-cache/_cacache/{path}", local

        files = {}
        for name in INPUTS:
            path = HERE / name
            if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(HERE):
                raise ValueError("Expected a local browser build input.")
            files[f"browser/{name}"] = path
        for name in WORKSPACE_INPUTS:
            path = HERE.parents[1] / name
            if not path.is_file() or path.resolve() != path:
                raise ValueError(f"Expected a local browser source input at {name}.")
            files[name] = path
        files.update({"BUILD.md": BUILD, "upstream/bitwarden-clients.tar": upstream})
        with ThreadPoolExecutor(max_workers=6) as workers:
            files.update(workers.map(collect, tarballs.items()))
        candidate = stage / "browser-source.tar.gz"
        with candidate.open("wb") as output:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0, compresslevel=2) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as archive:
                    hashes = {name: write_entry(archive, name, data) for name, data in sorted(files.items())}
                    manifest = {"revision": pins["CLAVIGER_CLIENTS_REVISION"],
                                "npmTarballs": len(tarballs), "files": hashes}
                    write_entry(archive, "source.json", (json.dumps(manifest, indent=2) + "\n").encode())
        os.link(candidate, args.archive)


def verify(path):
    pins = browser_pins()
    cache_prefix = "npm-cache/_cacache/"
    cache_digests = {}
    actual, manifest = {}, None
    expected_cache = None
    with tarfile.open(path, mode="r|gz") as archive:
        for item in archive:
            if not item.isfile() or not item.name.startswith(ROOT) or manifest is not None:
                raise ValueError("Unexpected source archive entry.")
            name = item.name.removeprefix(ROOT)
            if name in actual or any(part in {"", ".", ".."} for part in name.split("/")) or "\\" in name:
                raise ValueError("Unsafe or duplicate source archive entry.")
            with archive.extractfile(item) as source:
                if name == "source.json":
                    manifest = json.load(source)
                elif name == "upstream/bitwarden-clients.tar":
                    with tempfile.TemporaryFile() as upstream:
                        digest = hashlib.sha256()
                        while chunk := source.read(1024 * 1024):
                            digest.update(chunk)
                            upstream.write(chunk)
                        actual[name] = digest.hexdigest()
                        if actual[name] != pins["CLAVIGER_CLIENTS_TAR_SHA256"]:
                            raise ValueError("The browser sources did not match the pinned upstream TAR.")
                        upstream.seek(0)
                        expected_cache = public_tarballs(fileobj=upstream)
                elif name.startswith(cache_prefix):
                    relative = name.removeprefix(cache_prefix)
                    match = re.fullmatch(r"content-v2/(sha512|sha1)/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]+", relative)
                    if not match:
                        raise ValueError("Unexpected npm cache path.")
                    integrity = hashlib.new(match[1])
                    digest = hashlib.sha256()
                    while chunk := source.read(1024 * 1024):
                        digest.update(chunk)
                        integrity.update(chunk)
                    actual[name] = digest.hexdigest()
                    cache_digests[relative] = integrity.hexdigest()
                else:
                    actual[name] = hashlib.file_digest(source, "sha256").hexdigest()
    if (not manifest or manifest["files"] != actual
            or manifest["revision"] != pins["CLAVIGER_CLIENTS_REVISION"]):
        raise ValueError("The browser sources did not match their pinned manifest.")
    if (expected_cache is None or manifest["npmTarballs"] != len(expected_cache)
            or cache_digests != {name: digest for name, (_, digest, _) in expected_cache.items()}):
        raise ValueError("The browser archive did not match the pinned npm tarballs.")
    return len(expected_cache)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--upstream", type=Path)
    parser.add_argument("--npm-cache", type=Path)
    parser.add_argument("--cached-only", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    try:
        if args.verify:
            print(f"Verified browser source, overlays and {verify(args.archive)} locked npm tarballs.")
        else:
            if not args.upstream or args.archive.exists() or args.archive.is_symlink():
                parser.error("Provide an upstream checkout and a new archive path.")
            create(args)
            print(args.archive)
    except (OSError, tarfile.TarError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
