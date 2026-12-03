#!/usr/bin/env python3
"""Exercise the portable writer against a disposable conditional-edit vault."""

import argparse
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import UUID


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--folder-id", type=UUID)
    parser.add_argument("--official-cli", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stock", action="store_true")
    mode.add_argument("--password-change", action="store_true")
    mode.add_argument("--legacy-password-server", action="store_true")
    args = parser.parse_args()
    if not (args.stock or args.password_change or args.legacy_password_server) and args.folder_id is None:
        parser.error("Provide the disposable vault's folder ID.")
    fixture = json.loads(args.configuration.read_bytes())
    address = urlsplit(fixture["url"])
    assert address.scheme == "https" and address.netloc == f"localhost:{address.port}"
    assert not address.path and not address.query and not address.fragment
    assert fixture["primaryEmail"].endswith("@claviger.invalid")
    base = ["--server", fixture["url"], "--email", fixture["primaryEmail"], "--credentials-stdin",
            "--fixture-ca", fixture["certificate"]]
    password = fixture["password"]

    def run(command, proof=None, change=None):
        credentials = {"password": password}
        if proof is not None:
            credentials["verificationPassword"] = proof
        if change is not None:
            credentials["change"] = change
        return subprocess.run([str(args.binary.resolve()), *command, *base],
                              input=json.dumps(credentials), text=True, capture_output=True, timeout=90)

    def output(result):
        assert result.returncode == 0 and not result.stderr, result.stderr
        return json.loads(result.stdout)

    records = output(run(["list"]))
    item, = [row for row in records if row["name"] == "Claviger protected fixture"]
    item_id = item["id"]
    if args.stock:
        refused = run(["edit", item_id, "--revision", "0" * 64], password,
                      {"field": "name", "value": "Claviger CLI stock refusal fixture"})
        assert refused.returncode == 69 and not refused.stdout
        assert "Conditional edits are unavailable" in refused.stderr
        print("Stock Vaultwarden refused conditional editing before any PATCH.")
        return
    first = output(run(["edit-info", item_id], password))
    assert first["id"] == item_id and first["metadataEdit"] is True
    initial = first["revision"]
    title = "Claviger CLI revised fixture"
    notes = "A synthetic multiline note.\nSecond line, with Unicode 世界."

    def patch(revision, proof, field, value=None):
        change = {"field": field}
        if value is not None:
            change["value"] = value
        return run(["edit", item_id, "--revision", revision], proof, change)

    trust = ssl.create_default_context(cafile=fixture["certificate"])
    if args.password_change or args.legacy_password_server:
        assert first["passwordChange"] is args.password_change
        replacement = "Synthetic CLI login password replacement"
        if args.legacy_password_server:
            refused = patch(initial, password, "changePassword", replacement)
            assert refused.returncode == 69 and not refused.stdout
            print("The earlier server advertised no password replacement and refused the edit.")
            return
        for proof in (None, "wrong fixture password"):
            refused = patch(initial, proof, "changePassword", replacement)
            assert refused.returncode == 77 and not refused.stdout
        refused = patch("0" * 64, password, "changePassword", replacement)
        assert refused.returncode == 75 and not refused.stdout
        refused = patch(initial, password, "changePassword", "")
        assert refused.returncode == 65 and not refused.stdout
        fault = Request(fixture["url"] + "/fixture/fault/gateway-edit-error", data=b"", method="POST")
        with urlopen(fault, context=trust, timeout=5) as response:
            assert response.status == 204
        saved = output(patch(initial, password, "changePassword", replacement))
        assert set(saved) == {"id", "revision"} and saved["id"] == item_id and saved["revision"] != initial
        assert output(run(["edit-info", item_id], password))["revision"] == saved["revision"]
        print("The CLI refused missing or incorrect proof and stale or empty edits, then recovered the password change after HTTP 502.")
        return

    wrong = patch(initial, "wrong fixture password", "name", title)
    assert wrong.returncode == 77 and not wrong.stdout
    unknown = patch(initial, password, "moveFolder", "00000000-0000-0000-0000-000000000001")
    assert unknown.returncode == 65 and not unknown.stdout
    fault = Request(fixture["url"] + "/fixture/fault/lost-edit-response", data=b"", method="POST")
    with urlopen(fault, context=trust, timeout=5) as response:
        assert response.status == 204

    def advance(revision, field, value=None):
        result = output(patch(revision, password, field, value))
        assert result["id"] == item_id and result["revision"] != revision
        return result["revision"]

    revision = advance(initial, "name", title)
    stale = patch(initial, password, "name", "Claviger stale fixture")
    assert stale.returncode == 75 and not stale.stdout and "revision changed" in stale.stderr
    revision = advance(revision, "notes", notes)
    revision = advance(revision, "favorite", True)
    revision = advance(revision, "moveFolder", str(args.folder_id))

    with tempfile.TemporaryDirectory(prefix="claviger-official-cli-") as directory:
        if args.official_cli:
            env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=directory, NODE_EXTRA_CA_CERTS=fixture["certificate"],
                       CLAVIGER_TEST_MASTER=password)
            env.pop("BW_SESSION", None)

            def official(*command):
                done = subprocess.run([str(args.official_cli), *command, "--nointeraction"],
                                      env=env, capture_output=True, text=True, timeout=45)
                assert done.returncode == 0, f"Official CLI failed at {command[0]}."
                return done.stdout

            official("config", "server", fixture["url"])
            env["BW_SESSION"] = official("login", fixture["primaryEmail"],
                                         "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw").strip()
            saved = json.loads(official("get", "item", item_id))
            assert saved["name"] == title and saved["notes"] == notes and saved["favorite"] is True
            assert saved["folderId"] == str(args.folder_id)
            assert saved["login"]["password"] == "fixture-protected-password"

        revision = advance(revision, "removeFolder")
        revision = advance(revision, "clearNotes")
        assert output(run(["edit-info", item_id], password))["revision"] == revision
        if args.official_cli:
            official("sync")
            saved = json.loads(official("get", "item", item_id))
            assert saved["name"] == title and not saved.get("notes") and saved.get("folderId") is None
            assert saved["favorite"] is True and saved["login"]["password"] == "fixture-protected-password"
            official("logout")
            print("The official Bitwarden CLI verified edited fields and the preserved protected password.")

    print("Conditional CLI edits passed proof, stale-revision refusal, lost-response readback, notes and metadata.")


if __name__ == "__main__":
    main()
