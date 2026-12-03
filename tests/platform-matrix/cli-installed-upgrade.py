#!/usr/bin/env python3
"""Replace and restore a packaged portable CLI in an isolated install prefix."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import tempfile
from uuid import UUID
from zipfile import ZipFile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def package(path, target, version):
    root = f"Claviger-CLI-{version}-{target}"
    executable = "claviger-cli.exe" if target == "windows-x64" else "bin/claviger-cli"
    if target == "windows-x64":
        with ZipFile(path) as archive:
            manifest = json.loads(archive.read(f"{root}/artifact.json"))
            binary = archive.read(f"{root}/{executable}")
    else:
        with tarfile.open(path) as archive:
            manifest = json.load(archive.extractfile(f"{root}/artifact.json"))
            binary = archive.extractfile(f"{root}/{executable}").read()
    require(
        manifest == {
            "name": "Claviger CLI",
            "target": target,
            "version": version,
            "executable": executable,
            "sha256": digest(binary),
        },
        f"Archive manifest mismatch for {version}",
    )
    return binary, {
        "version": version,
        "archiveSHA256": digest(path.read_bytes()),
        "executableSHA256": manifest["sha256"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["macos-arm64", "linux-arm64", "windows-x64"])
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("candidate_version")
    parser.add_argument("--baseline-version", default="0.1.0")
    args = parser.parse_args()
    old_binary, old_receipt = package(args.baseline, args.target, args.baseline_version)
    new_binary, new_receipt = package(args.candidate, args.target, args.candidate_version)
    require(old_binary != new_binary, "Upgrade must replace the executable")

    with tempfile.TemporaryDirectory(prefix="claviger-cli-upgrade-") as temporary:
        root = Path(temporary)
        installed = root / "bin" / ("claviger-cli.exe" if os.name == "nt" else "claviger-cli")
        installed.parent.mkdir()
        state = root / "state"
        environment = dict(os.environ, LOCALAPPDATA=str(state), XDG_STATE_HOME=str(state))
        device = state / "claviger-cli" / "device-id"

        # Hold a loopback port without listening, so HTTPS always fails locally.
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            endpoint = f"https://127.0.0.1:{reserved.getsockname()[1]}"

            def invoke(*arguments, **options):
                return subprocess.run(
                    [str(installed), *arguments], env=environment, capture_output=True,
                    timeout=15, **options,
                )

            original = None
            for binary, receipt in (
                (old_binary, old_receipt), (new_binary, new_receipt), (old_binary, old_receipt)
            ):
                stage = installed.with_suffix(".stage")
                stage.write_bytes(binary)
                stage.chmod(0o755)
                stage.replace(installed)
                require(digest(installed.read_bytes()) == receipt["executableSHA256"],
                        "Installed executable digest mismatch")
                version = invoke("--version")
                if receipt is old_receipt and args.baseline_version == "0.1.0":
                    require(version.returncode == 64, "Baseline did not retain its original behavior")
                else:
                    require(version.returncode == 0 and version.stdout.decode().strip()
                            == f"claviger-cli {receipt['version']}",
                            "Installed executable did not report its manifest version")
                require(invoke("--help").returncode == 0, "Installed executable failed help")
                refused = invoke(
                    "list", "--server", endpoint, "--email", "upgrade@claviger.invalid",
                    "--credentials-stdin", "--fixture-ca", str(root / "unused-fixture.crt"),
                    input=b'{"password":"disposable-fixture"}',
                )
                require(refused.returncode == 64 and not refused.stdout,
                        "Packaged executable accepted fixture trust")
                result = invoke(
                    "list", "--server", endpoint, "--email", "upgrade@claviger.invalid",
                    "--credentials-stdin", input=b'{"password":"disposable-fixture"}',
                )
                require(result.returncode == 69 and b"verified HTTPS" in result.stderr
                        and not result.stdout, "The offline setup did not reach verified transport")
                current = device.read_bytes()
                require(UUID(current.decode()).version == 4, "Invalid device identifier")
                if original is None:
                    original = current
                require(original == current, "The installed upgrade changed the device identifier")
                require(set(state.rglob("*")) == {device.parent, device},
                        "Unexpected CLI state files")

    print(json.dumps({
        "target": args.target,
        "baseline": old_receipt,
        "candidate": new_receipt,
        "phases": ["baseline", "upgrade", "rollback"],
        "deviceIdentifierPreserved": True,
        "stateFiles": ["claviger-cli/device-id"],
        "transport": "Loopback connection refusal",
    }))


if __name__ == "__main__":
    main()
