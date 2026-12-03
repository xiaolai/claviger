#!/usr/bin/env python3
"""Run the packaged macOS attachment writer in separate background processes."""
import argparse
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unicodedata
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def main():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    import test_host
    test_host.require("Claviger macOS attachment-writes E2E test")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--official-cli", type=Path)
    parser.add_argument("--stock", action="store_true")
    parser.add_argument("--resume-after-upload", action="store_true")
    args = parser.parse_args()
    fixture = json.loads(args.configuration.read_text())
    endpoint = urlsplit(fixture["url"])
    assert endpoint.scheme == "https" and endpoint.netloc == f"localhost:{endpoint.port}"
    assert not endpoint.path and not endpoint.query and not endpoint.fragment
    assert fixture["primaryEmail"].endswith("@claviger.invalid")
    if not args.resume_after_upload:
        args.state.mkdir(mode=0o700)
    original_name = "Claviger macOS attachment résumé.bin"
    sample = bytes([0, 17, 255, 4, 145, 0, 99, 240, 2, 10, 11, 5, 0])
    tls = ssl.create_default_context(cafile=fixture["certificate"])

    def run(command):
        result = subprocess.run([str(args.executable.resolve()), "--fixture-run", command,
                                 "--fixture-config", str(args.configuration.resolve()),
                                 "--fixture-state", str(args.state.resolve())],
                                text=True, capture_output=True, timeout=45)
        if result.returncode:
            raise RuntimeError(f"{command} failed: {result.stderr.strip() or result.stdout.strip()}")
        print(result.stdout.strip(), flush=True)

    def drop_reply():
        control = Request(f"{fixture['url']}/fixture/fault/lost-attachment-response", data=b"", method="POST")
        with urlopen(control, context=tls, timeout=10) as response:
            assert response.status == 204

    def journal_size():
        journal, = args.state.glob("attachment-recovery-*.sealed")
        data = journal.read_bytes()
        header, binary = data.split(b"\n", 1)
        assert header.startswith(b"2.") and original_name.encode() not in data and sample not in data
        assert journal.stat().st_mode & 0o777 == 0o600
        return len(binary)

    if args.stock:
        run("attachment-write-stock")
        return

    assert args.official_cli, "Provide an independent Bitwarden CLI."
    with tempfile.TemporaryDirectory(prefix="claviger-macos-attachment-readback.") as scratch:
        root = Path(scratch)
        env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=str(root / "official"),
                   NODE_EXTRA_CA_CERTS=fixture["certificate"], CLAVIGER_TEST_MASTER=fixture["password"])
        env.pop("BW_SESSION", None)

        def official(*command):
            result = subprocess.run([str(args.official_cli), *command, "--nointeraction"], env=env,
                                    text=True, capture_output=True, timeout=45)
            assert result.returncode == 0, f"Official CLI failed at {command[0]}."
            return result.stdout.strip()

        if not args.resume_after_upload:
            drop_reply()
            run("attachment-upload-loss")
            assert journal_size() == 65
            run("attachment-upload-retry")
        assert not list(args.state.glob("attachment-recovery-*.sealed"))
        changed = (args.state / "synthetic-attachment-id.txt").read_text()

        official("config", "server", fixture["url"])
        env["BW_SESSION"] = official("login", fixture["primaryEmail"], "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw")
        try:
            item, = [row for row in json.loads(official("list", "items")) if row["name"] == "Claviger conditional note contender"]
            rows = item["attachments"]
            assert len(rows) == 2
            actual = next(row for row in rows if row["id"] == changed)["fileName"]
            assert unicodedata.normalize("NFC", actual) == unicodedata.normalize("NFC", original_name)
            output = root / "native-readback.bin"
            official("get", "attachment", changed, "--itemid", item["id"], "--output", str(output))
            assert output.read_bytes() == sample

            drop_reply()
            run("attachment-remove-loss")
            assert journal_size() == 0
            run("attachment-remove-retry")
            assert not list(args.state.glob("attachment-recovery-*.sealed"))
            official("sync", "--force")
            current = json.loads(official("get", "item", item["id"]))["attachments"]
            assert {row["id"] for row in current} == {row["id"] for row in rows} - {changed}
        finally:
            official("logout")
    print("The official Bitwarden CLI verified the original UTF-8 filename, exact bytes and removal.")


if __name__ == "__main__":
    main()
