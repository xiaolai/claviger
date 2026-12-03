#!/usr/bin/env python3
"""Exercise the opt-in CLI against a disposable HTTPS lifecycle fixture."""

import argparse
import json
from pathlib import Path
import ssl
import subprocess
import urllib.request
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--stock", action="store_true")
    args = parser.parse_args()
    config = json.loads(args.configuration.read_text())
    url = urlsplit(config["url"])
    assert (url.scheme == "https" and url.netloc == f"localhost:{url.port}" and not url.path
            and not url.query and not url.fragment
            and config["primaryEmail"].endswith("@claviger.invalid"))
    options = ["--server", config["url"], "--email", config["primaryEmail"],
               "--credentials-stdin", "--fixture-ca", config["certificate"]]
    password = config["password"]

    def run(command, proof=None):
        credentials = {"password": password}
        if proof is not None:
            credentials["verificationPassword"] = proof
        return subprocess.run([str(args.executable.resolve()), *command, *options],
                              input=json.dumps(credentials), capture_output=True, text=True, timeout=90)

    initial = run(["list"])
    assert initial.returncode == 0, initial.stderr
    rows = json.loads(initial.stdout)
    item, = [row for row in rows if row["name"] == "Claviger protected fixture"]
    identity = item["id"]

    def reject(action, proof, code, diagnostic):
        result = run([action, identity], proof)
        assert (result.returncode, result.stdout) == (code, ""), result.stderr
        assert diagnostic in result.stderr, result.stderr

    if args.stock:
        reject("archive", password, 69, "Lifecycle changes are unavailable")
        print("Stock Vaultwarden refused the operation before a write.")
        return

    for proof in (None, "incorrect fixture proof"):
        reject("archive", proof, 77, "requires a separate master-password proof")
    reject("restore", password, 75, "state or revision changed")

    context = ssl.create_default_context(cafile=config["certificate"])
    fault = urllib.request.Request(config["url"] + "/fixture/fault/lost-lifecycle-response",
                                   data=b"", method="POST")
    with urllib.request.urlopen(fault, context=context, timeout=5) as response:
        assert response.status == 204
    for action, state in (("archive", "archived"), ("trash", "trash"),
                          ("restore", "archived"), ("unarchive", "active")):
        result = run([action, identity], password)
        assert result.returncode == 0, f"{action}: {result.stderr}"
        assert json.loads(result.stdout) == {"id": identity, "state": state}
    final = run(["list"])
    assert final.returncode == 0 and json.loads(final.stdout) == rows
    print("Separate proof, invalid transition, lost Archive response recovery, "
          "Restore to Archive, and unchanged active inventory passed.")


if __name__ == "__main__":
    main()
