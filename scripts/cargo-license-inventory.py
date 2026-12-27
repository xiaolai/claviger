#!/usr/bin/env python3
"""List the normal and build packages reachable from a Cargo target package."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


NOTICE_NAME = re.compile(r"(?:LICEN[CS]ES?|COPYING|COPYRIGHT|NOTICE|AUTHORS|UNLICENSE)(?:[._-].*)?", re.I)
SDK_REPOSITORY = "https://github.com/bitwarden/sdk-internal"

UNIFFI_REPOSITORY = "https://github.com/mozilla/uniffi-rs"
UNIFFI_REVISION = "5c7b73906358e1a7acdc1bdc7bf5cd86fb27e44c"
UNIFFI_LICENSE_SHA256 = "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5"


def published_revision(package, crate):
    if not package["source"] or not package["source"].startswith("registry+") or not package["repository"]:
        return None, None
    info = crate / ".cargo_vcs_info.json"
    if not info.is_file() or info.is_symlink():
        return None, None
    vcs = json.loads(info.read_bytes())
    revision = vcs.get("git", {}).get("sha1", "")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        return None, None
    relative = vcs.get("path_in_vcs")
    repository = package["repository"]
    subdirectory = re.fullmatch(r"(https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+)/tree/[^/]+/(.+)", repository)
    if subdirectory and subdirectory[2] == relative:
        repository = subdirectory[1]
    return (repository, revision, package["license"]), relative


def package_inventory(metadata, package_name):
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    roots = [identifier for identifier in metadata["workspace_members"]
             if packages[identifier]["name"] == package_name]
    if len(roots) != 1:
        raise ValueError("The workspace must contain exactly one matching package.")
    reachable = set()
    pending = roots[:]
    while pending:
        identifier = pending.pop()
        if identifier in reachable:
            continue
        reachable.add(identifier)
        pending.extend(edge["pkg"] for edge in nodes[identifier]["deps"]
                       if any(kind["kind"] in (None, "build") for kind in edge["dep_kinds"]))
    return sorted((packages[identifier] for identifier in reachable),
                  key=lambda p: (p["name"], p["version"], p["source"] or "", p["id"]))


def notice_files(folder):
    for path in sorted(folder.iterdir()):
        if NOTICE_NAME.fullmatch(path.name) and path.is_file() and not path.is_symlink():
            yield path


def archive_name(folder, path):
    if not path.name or not re.fullmatch(r"[a-zA-Z0-9._+-]+", path.name):
        raise ValueError("Unexpected name for a Cargo notice file.")
    return str(PurePosixPath(folder, path.name))


def supplemental_notices(manifest):
    if manifest is None:
        return {}, {}
    root = manifest.resolve().parent
    result = {}
    registry = {}
    for entry in json.loads(manifest.read_bytes()):
        repository, revision = entry["repository"], entry["revision"]
        if not re.fullmatch(r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repository) or not re.fullmatch(
            r"[0-9a-f]{40}", revision
        ):
            raise ValueError("Invalid supplemental notice source.")
        candidates = {}
        for file in entry["files"]:
            path = (root / file["path"]).resolve(strict=True)
            if not path.is_relative_to(root) or not path.is_file():
                raise ValueError("A supplemental notice escapes its source directory.")
            if hashlib.sha256(path.read_bytes()).hexdigest() != file["sha256"]:
                raise ValueError("A supplemental notice checksum did not match.")
            candidates[path] = f"texts/upstream-{revision[:12]}"
        if not candidates or (repository, revision) in result:
            raise ValueError("Missing or duplicate supplemental notice source.")
        result[(repository, revision)] = candidates
        for package in entry.get("registryPackages", []):
            checksum = package["checksum"]
            key = (repository, package["name"], package["version"], checksum)
            if not re.fullmatch(r"[0-9a-f]{64}", checksum) or key in registry:
                raise ValueError("Invalid or duplicate supplemental registry package.")
            registry[key] = (repository, revision)
    return result, registry


def collect_notices(packages, workspace, supplements):
    sources, registry = supplements
    checksums = {}
    if registry:
        import tomllib

        with (workspace / "Cargo.lock").open("rb") as lock:
            checksums = {(p["name"], p["version"], p.get("source")): p["checksum"]
                         for p in tomllib.load(lock)["package"] if "checksum" in p}
    files = {}
    references = []
    published = {}
    roots = {}
    for package in packages:
        crate = Path(package["manifest_path"]).resolve().parent
        identity, relative = published_revision(package, crate)
        published[crate] = identity
        if identity and relative == "":
            roots[identity] = crate
    for package in packages:
        crate = Path(package["manifest_path"]).resolve().parent
        package_folder = f"texts/{package['name']}-{package['version']}"
        if package["source"]:
            origin = hashlib.sha256(package["source"].encode()).hexdigest()[:12]
            package_folder += f"-{origin}"
        candidates = {path: package_folder for path in notice_files(crate)}
        declared = package["license_file"]
        if declared:
            path = (crate / declared).resolve(strict=True)
            if not path.is_file():
                raise ValueError(f"Invalid declared license file for {package['name']}.")
            if path.is_relative_to(crate):
                candidates[path] = package_folder
            elif package["source"] is None and path.is_relative_to(workspace):
                candidates[path] = "texts/workspace"
            else:
                raise ValueError(f"Declared license file escapes its source for {package['name']}.")
        if package["source"] is None and package["repository"] == SDK_REPOSITORY:
            if not crate.is_relative_to(workspace):
                raise ValueError(f"SDK package is outside the pinned workspace for {package['name']}.")
            for path in notice_files(workspace):
                candidates[path] = "texts/workspace"
        upstream = None
        identity = published[crate]
        if not candidates and identity in roots:
            repo, revision, _ = identity
            upstream = f"{repo}/tree/{revision}"
            for path in notice_files(roots[identity]):
                candidates[path] = f"texts/upstream-{revision[:12]}"
        if not candidates and identity == (UNIFFI_REPOSITORY, UNIFFI_REVISION, "MPL-2.0"):
            path = Path(__file__).resolve().parents[1] / "docs/third-party-notices/uniffi-rs/LICENSE"
            if hashlib.sha256(path.read_bytes()).hexdigest() != UNIFFI_LICENSE_SHA256:
                raise ValueError("The pinned UniFFI license checksum did not match.")
            candidates[path] = f"texts/upstream-{UNIFFI_REVISION[:12]}"
            upstream = f"{UNIFFI_REPOSITORY}/blob/{UNIFFI_REVISION}/LICENSE"
        if not candidates:
            key = identity[:2] if identity else (package["repository"], (package["source"] or "").partition("#")[2])
            if identity is None and (package["source"] or "").startswith("registry+"):
                name, version = package["name"], package["version"]
                checksum = checksums.get((name, version, package["source"]))
                key = registry.get((package["repository"], name, version, checksum), key)
            if key in sources:
                candidates.update(sources[key])
                upstream = f"{key[0].removesuffix('.git')}/tree/{key[1]}"
        names = sorted({archive_name(folder, path) for path, folder in candidates.items()})
        for path, folder in candidates.items():
            location = archive_name(folder, path)
            contents = path.read_bytes()
            if files.setdefault(location, contents) != contents:
                raise ValueError("Conflicting entries for a Cargo notice file.")
        references.append((names, upstream if names else None))
    return files, references


def bundle_notices(destination, manifest, files):
    files["notices.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    with tempfile.TemporaryDirectory(prefix=".claviger-notices-", dir=destination.parent) as directory:
        candidate = Path(directory) / "notices.zip"
        with ZipFile(candidate, "w") as archive:
            for name, data in sorted(files.items()):
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, data, compress_type=ZIP_DEFLATED)
        os.link(candidate, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("platform")
    parser.add_argument("--notices", type=Path)
    parser.add_argument("--supplements", type=Path)
    parser.add_argument("--build-mode", choices=["build", "test", "portable", "portable-fixture",
                                                "desktop", "desktop-fixture", "desktop-test", "web-crypto",
                                                "spina-kernel", "spina-kernel-fixture",
                                                "spina-kernel-test", "spina-kernel-test-fixture",
                                                "windows-kernel", "windows-kernel-fixture"])
    args = parser.parse_args()
    if args.notices and not args.build_mode:
        parser.error("Notice bundles require a build mode.")
    metadata = json.load(sys.stdin)
    try:
        packages = package_inventory(metadata, args.package)
        inventory = [{
            "name": package["name"], "version": package["version"], "source": package["source"],
            "license": package["license"], "licenseFile": package["license_file"],
        } for package in packages]
        report = {"package": args.package, "platform": args.platform, "dependencies": inventory}
        if args.notices:
            files, references = collect_notices(
                packages, Path(metadata["workspace_root"]).resolve(), supplemental_notices(args.supplements)
            )
            for entry, (paths, upstream) in zip(inventory, references, strict=True):
                if entry["licenseFile"] is not None:
                    entry["licenseFile"] = Path(entry["licenseFile"]).name
                entry["noticeFiles"] = paths
                if upstream:
                    entry["noticeSource"] = upstream
            bundle_notices(args.notices, {
                "buildMode": args.build_mode,
                **report,
                "files": {name: hashlib.sha256(contents).hexdigest() for name, contents in sorted(files.items())},
            }, files)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
