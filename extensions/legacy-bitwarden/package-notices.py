#!/usr/bin/env python3
"""Package notice files for the npm dependencies attributed to a browser artifact."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[2]
NOTICE_NAME = re.compile(r"(?:LICEN[CS]ES?|COPYING|COPYRIGHT|NOTICE|AUTHORS|UNLICENSE)(?:[._-].*)?", re.I)
ASPNET_LICENSE = (
    "aspnetcore/LICENSE.txt",
    "https://github.com/dotnet/aspnetcore/blob/7387de91234d3ef751fa50b3d1bfede4130213ff/LICENSE.txt",
    "cfc21f5e8bd655ae997eec916138b707b1d290b83272c02a95c9f821b8c87310",
)
SUPPLEMENTAL = {
    ("@microsoft/signalr", "10.0.0"): ASPNET_LICENSE,
    ("@microsoft/signalr-protocol-msgpack", "10.0.0"): ASPNET_LICENSE,
    ("@ng-select/ng-select", "21.8.2"): (
        "ng-select/LICENSE",
        "https://github.com/ng-select/ng-select/blob/fd41d662c00c14a0a7edcd226d8a60e6771cc6c1/LICENSE",
        "fcc3885581d3786b489d0fd26cc9a1cbf22353d9e9f4acf63684b9ae25edaa99",
    ),
}


def file_hash(path, algorithm="sha256"):
    with path.open("rb") as source:
        return hashlib.file_digest(source, algorithm).hexdigest()


def safe_path(path):
    if not path or any(part in {".", "..", ""} for part in path.split("/")) or "\\" in path:
        raise ValueError("An input contained an unsafe archive path.")
    return PurePosixPath(path)


def lockfile_and_packages(root, artifact, inventory):
    with ZipFile(artifact) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("The browser package contains duplicate entries.")
        javascript_and_wasm = {name for name in names if PurePosixPath(name).suffix in {".js", ".mjs", ".wasm"}}
        if javascript_and_wasm != set(inventory["assetSHA256"]):
            raise ValueError("The browser package and compiler inventory contain different executable assets.")
        assets = {"manifest.json": inventory["manifestSHA256"], **inventory["assetSHA256"]}
        for name, expected in assets.items():
            safe_path(name)
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError(f"The compiler inventory checksum differs for {name}.")
    compiler = inventory["compiler"]
    empty_scripts = sorted(
        name for name in compiler["unattributedJavaScript"]
        if inventory["assetSHA256"].get(name) == hashlib.sha256(b"").hexdigest()
    )
    if (not compiler["packages"] or set(compiler["unattributedJavaScript"]) - set(empty_scripts)
            or compiler["unattributedWebAssembly"] or compiler["unresolvedPackagePaths"]):
        raise ValueError("The compiler inventory contains unattributed output.")
    packages = {package["path"]: package for package in compiler["packages"]}
    for name, entry in inventory["sdkBinaryMatches"].items():
        package = packages.get(entry["packagePath"])
        if (not package or package["version"] != entry["version"]
                or inventory["assetSHA256"].get(name) != entry["sha256"]):
            raise ValueError("A packaged SDK binary lacks a matching npm package.")
    with tarfile.open(root / "upstream/bitwarden-clients.tar") as source:
        lock = source.extractfile("package-lock.json").read()
    if hashlib.sha256(lock).hexdigest() != inventory["lockfileSHA256"]:
        raise ValueError("The upstream npm lockfile checksum differs from the compiler inventory.")
    return json.loads(lock)["packages"], packages, empty_scripts


def collect_license(root, locked, version, declared_license):
    algorithm, encoded = locked["integrity"].split("-", 1)
    if algorithm not in {"sha1", "sha512"}:
        raise ValueError("Unsupported npm lockfile integrity algorithm.")
    expected = base64.b64decode(encoded, validate=True).hex()
    path = root / "npm-cache/_cacache/content-v2" / algorithm / expected[:2] / expected[2:4] / expected[4:]
    if file_hash(path, algorithm) != expected:
        raise ValueError("An npm tarball did not match the lockfile integrity.")
    with tarfile.open(path) as archive:
        package = json.load(archive.extractfile("package/package.json"))
        name = package["name"]
        if package["version"] != version or package.get("license") != declared_license:
            raise ValueError(f"The npm tarball metadata differed for {name}.")
        files = {}
        for entry in archive:
            if entry.isfile() and NOTICE_NAME.fullmatch(PurePosixPath(entry.name).name):
                relative = safe_path(entry.name).relative_to("package").as_posix()
                if relative in files:
                    raise ValueError("An npm tarball contains duplicate notice paths.")
                files[relative] = archive.extractfile(entry).read()
    if files:
        return files, locked["resolved"]
    if (name, version) not in SUPPLEMENTAL:
        raise ValueError(f"No pinned upstream notice files for {name} {version}.")
    path, url, expected = SUPPLEMENTAL[(name, version)]
    license_path = ROOT / "docs/third-party-notices" / path
    if file_hash(license_path) != expected:
        raise ValueError(f"The supplemental license checksum differed for {name}.")
    return {license_path.name: license_path.read_bytes()}, url


def package_notices(source, artifact, inventory_path, output):
    inventory = json.loads(inventory_path.read_bytes())
    lock, packages, empty_scripts = lockfile_and_packages(source, artifact, inventory)
    files = {}
    entries = []
    for path, package in sorted(packages.items()):
        safe_path(path).relative_to("node_modules")
        version = package["version"]
        collected, origin = collect_license(source, lock[path], version, package["license"])
        names = []
        for name, contents in sorted(collected.items()):
            location = f"texts/{path}/{name}"
            names.append(location)
            files[location] = contents
        entries.append({"packagePath": path, "version": version, "license": package["license"],
                        "origin": origin, "files": names})
    manifest = {"browserArtifactSHA256": file_hash(artifact), "compilerInventorySHA256": file_hash(inventory_path),
                "npmLockfileSHA256": inventory["lockfileSHA256"], "packages": entries,
                "files": {name: hashlib.sha256(contents).hexdigest() for name, contents in files.items()}}
    if empty_scripts:
        manifest["emptyScripts"] = empty_scripts
    files["notices.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    with tempfile.TemporaryDirectory(prefix=".claviger-browser-notices-", dir=output.parent) as stage:
        candidate = Path(stage) / "notices.zip"
        with ZipFile(candidate, "w") as archive:
            for name, contents in sorted(files.items()):
                entry = ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry, contents, compress_type=ZIP_DEFLATED)
        os.link(candidate, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Extracted browser source bundle")
    parser.add_argument("artifact", type=Path)
    parser.add_argument("compiler_inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        package_notices(args.source, args.artifact, args.compiler_inventory, args.output)
    except (OSError, ValueError, KeyError, BadZipFile, tarfile.TarError) as error:
        parser.error(str(error))
    print(args.output)


if __name__ == "__main__":
    main()
