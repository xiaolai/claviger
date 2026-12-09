#!/usr/bin/env python3
"""Attribute JavaScript source-map modules to the pinned npm lockfile."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote


MODULE = re.compile(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/?#|!]+)")


def locked_path(source):
    source = unquote(source)
    matches = list(MODULE.finditer(source))
    return source[matches[0].start():matches[-1].end()].lstrip("/") if matches else None


def npm_sources(root, packages):
    attributed = defaultdict(set)
    unresolved = defaultdict(set)
    mapped = set()
    for path in sorted(root.rglob("*.js.map")):
        asset = path.with_suffix("")
        if not asset.is_file():
            raise ValueError(f"Source map has no packaged JavaScript asset: {path.relative_to(root)}")
        name = asset.relative_to(root).as_posix()
        mapped.add(name)
        source_map = json.loads(path.read_bytes())
        for source in source_map["sources"]:
            key = locked_path(source)
            if key is None:
                continue
            if key in packages:
                attributed[key].add(name)
            else:
                unresolved[key].add(name)
    return attributed, unresolved, mapped


def compiler_sources(root, stats):
    packages = defaultdict(set)
    emitted = set()
    filtered = 0
    observed = 0
    pending = [stats]
    while pending:
        compiler = pending.pop()
        pending.extend(compiler.get("children", []))
        chunks = {chunk["id"]: set(chunk.get("files", [])) for chunk in compiler.get("chunks", [])
                  if "id" in chunk}
        emitted.update(asset for assets in chunks.values() for asset in assets if (root / asset).is_file())
        modules = [(module, set()) for module in compiler.get("modules", [])]
        filtered += compiler.get("filteredModules", 0)
        while modules:
            module, inherited = modules.pop()
            files = inherited | {asset for ID in module.get("chunks", []) for asset in chunks.get(ID, ())}
            modules.extend((child, files) for name in ("modules", "children") for child in module.get(name, []))
            filtered += module.get("filteredModules", 0) + module.get("filteredChildren", 0)
            source = module.get("nameForCondition") or module.get("name", "")
            key = locked_path(source)
            present = {asset for asset in files if (root / asset).is_file()}
            if key is not None and present:
                observed += 1
                packages[key].update(present)
    if not observed:
        raise ValueError("The compiler report does not identify emitted npm modules. Check its module and chunk options.")
    return packages, emitted, filtered


def sdk_binaries(npm_root, packages, checksums):
    package_name = "node_modules/@bitwarden/sdk-internal"
    package_dir = npm_root / package_name
    resolved = json.loads((package_dir / "package.json").read_bytes())
    expected = packages[package_name]
    if resolved["version"] != expected["version"]:
        raise ValueError("The installed Bitwarden SDK version does not match the lockfile.")
    sources = {hashlib.sha256(path.read_bytes()).hexdigest(): path.name
               for path in sorted(package_dir.glob("*.wasm"))}
    return {path: {"packagePath": package_name, "version": expected["version"],
                   "source": sources[digest], "sha256": digest}
            for path, digest in checksums.items() if path.endswith(".wasm") and digest in sources}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("extension", type=Path)
    parser.add_argument("lockfile", type=Path)
    parser.add_argument("--compiler-stats", type=Path)
    parser.add_argument("--npm-root", type=Path, help="Match packaged WASM bytes to the installed pinned SDK")
    args = parser.parse_args()
    root = args.extension.resolve()
    if not (root / "manifest.json").is_file():
        parser.error("Provide the packaged extension directory.")
    lock_bytes = args.lockfile.read_bytes()
    packages = json.loads(lock_bytes)["packages"]
    attributed, unresolved, mapped = npm_sources(root, packages)
    if not mapped:
        parser.error("The extension contains no JavaScript source maps.")
    scripts = {asset.relative_to(root).as_posix() for asset in root.rglob("*.js")}
    binaries = {asset.relative_to(root).as_posix() for asset in root.rglob("*.wasm")}
    report = {
        "manifestSHA256": hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest(),
        "lockfileSHA256": hashlib.sha256(lock_bytes).hexdigest(),
        "assetSHA256": {path: hashlib.sha256((root / path).read_bytes()).hexdigest()
                        for path in sorted(scripts | binaries)},
        "mappedJavaScript": sorted(mapped),
        "unmappedJavaScript": sorted(scripts - mapped),
        "packages": [
            {"path": path, "version": packages[path].get("version"),
             "license": packages[path].get("license"), "assets": sorted(attributed[path])}
            for path in sorted(attributed)
        ],
        "unresolvedPackagePaths": {path: sorted(unresolved[path]) for path in sorted(unresolved)},
    }
    if args.npm_root:
        report["sdkBinaryMatches"] = sdk_binaries(args.npm_root, packages, report["assetSHA256"])
    if args.compiler_stats:
        compiled, emitted, filtered = compiler_sources(root, json.loads(args.compiler_stats.read_bytes()))
        report["compiler"] = {
            "assets": sorted(emitted),
            "unattributedJavaScript": sorted(scripts - emitted),
            "unattributedWebAssembly": sorted(binaries - emitted - report.get("sdkBinaryMatches", {}).keys()),
            "filteredModuleEntries": filtered,
            "packages": [
                {"path": path, "version": packages.get(path, {}).get("version"),
                 "license": packages.get(path, {}).get("license"), "assets": sorted(compiled[path])}
                for path in sorted(compiled)
            ],
            "unresolvedPackagePaths": sorted(compiled.keys() - packages.keys()),
        }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
