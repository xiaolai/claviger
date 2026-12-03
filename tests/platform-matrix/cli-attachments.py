#!/usr/bin/env python3
"""Exercise attachment discovery and download against a disposable HTTPS vault."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("configuration", type=Path)
    options = parser.parse_args()
    config = json.loads(options.configuration.read_text())
    endpoint = urlsplit(config["url"])
    assert (endpoint.scheme == "https" and endpoint.netloc == f"localhost:{endpoint.port}"
            and not endpoint.path and config["primaryEmail"].endswith("@claviger.invalid"))
    base = ["--server", config["url"], "--email", config["primaryEmail"], "--credentials-stdin",
            "--fixture-ca", config["certificate"]]

    def run(command, proof=None):
        credentials = {"password": config["password"]}
        if proof is not None:
            credentials["verificationPassword"] = proof
        return subprocess.run([str(options.executable.resolve()), *command, *base],
                              input=json.dumps(credentials), capture_output=True, text=True, timeout=45)

    listing = run(["list"])
    assert listing.returncode == 0, "The CLI did not list the fixture vault."
    item, = [row for row in json.loads(listing.stdout) if row["name"] == "Claviger conditional note contender"]
    attachments = run(["attachments", item["id"]])
    assert attachments.returncode == 0, "The CLI did not list attachments."
    row, = json.loads(attachments.stdout)
    assert row["name"] is None and re.fullmatch(r"[a-f0-9]{20}", row["id"])
    assert 0 < row["encryptedSize"] <= 16 * 1024 * 1024

    with tempfile.TemporaryDirectory(prefix="claviger-attachment-fixture.") as scratch:
        destination = Path(scratch) / "chosen output.txt"
        command = ["download", item["id"], row["id"], "--output", str(destination)]
        for proof in (None, "incorrect fixture proof"):
            denied = run(command, proof)
            assert denied.returncode == 77 and not denied.stdout and not destination.exists(), (
                "A missing or invalid proof produced a file or an incorrect status."
            )
        saved = run(command, config["password"])
        assert saved.returncode == 0 and saved.stdout.strip() == "Attachment saved.", "Download did not finish."
        expected = b"Claviger synthetic attachment preserved during conditional edit."
        assert destination.read_bytes() == expected
        if os.name != "nt":
            assert destination.stat().st_mode & 0o777 == 0o600
        conflict = run(command, config["password"])
        assert conflict.returncode == 73 and not conflict.stdout and destination.read_bytes() == expected
        assert list(Path(scratch).iterdir()) == [destination]
    print("CLI attachment listing, proof, exact bytes, and explicit no-overwrite export passed.")


if __name__ == "__main__":
    main()
