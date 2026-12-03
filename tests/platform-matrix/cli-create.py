#!/usr/bin/env python3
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
    parser = argparse.ArgumentParser(description="Exercise encrypted CLI create plans against a disposable vault.")
    parser.add_argument("binary", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--official-cli", type=Path)
    parser.add_argument("--stock", action="store_true")
    args = parser.parse_args()
    fixture = json.loads(args.configuration.read_text())
    address = urlsplit(fixture["url"])
    assert address.scheme == "https" and address.netloc == f"localhost:{address.port}"
    assert not address.path and not address.query and not address.fragment
    assert fixture["primaryEmail"].endswith("@claviger.invalid")
    password = fixture["password"]
    base = ["--server", fixture["url"], "--email", fixture["primaryEmail"],
            "--credentials-stdin", "--fixture-ca", fixture["certificate"]]
    drafts = [
        {"name": "CLI fixture new login", "item": {"type": "login", "fields": {
            "username": "cli-fixture-user", "password": "cli-fixture-site-password",
            "website": "https://fixture.claviger.invalid/sign-in"}}},
        {"name": "CLI fixture new note", "item": {"type": "secureNote", "fields": {
            "notes": "CLI fixture synthetic note\nsecond line"}}},
        {"name": "CLI fixture new card", "item": {"type": "card", "fields": {
            "cardholderName": "Fixture Name", "number": "4111111111111111", "expMonth": "9"}}},
        {"name": "CLI fixture new identity", "item": {"type": "identity", "fields": {
            "firstName": "Synthetic", "lastName": "Identity", "email": "new@claviger.invalid"}}},
    ]

    def run(*command, proof=password, draft=None):
        credentials = {"password": password, "verificationPassword": proof}
        if draft is not None:
            credentials["draft"] = draft
        return subprocess.run([str(args.binary.resolve()), *map(str, command), *base],
                              input=json.dumps(credentials), text=True, capture_output=True, timeout=90)

    def status(result, expected):
        assert result.returncode == expected, f"Expected exit {expected}, got {result.returncode}."
        if expected:
            assert not result.stdout
        else:
            assert not result.stderr
        return result.stdout

    def fault(name):
        route = f"{fixture['url']}/fixture/fault/{name}"
        request = Request(route, data=b"", method="POST")
        context = ssl.create_default_context(cafile=fixture["certificate"])
        with urlopen(request, context=context, timeout=10) as response:
            assert response.status == 204

    with tempfile.TemporaryDirectory(prefix="claviger-cli-create-") as temporary:
        directory = Path(temporary)
        rejected = directory / "rejected"
        status(run("create-plan", "--output", rejected, proof="incorrect", draft=drafts[0]), 77)
        assert not rejected.exists()
        invalid = {"name": "Invalid", "item": {"type": "login", "fields": {
            "username": "test", "password": "example", "website": "http://fixture.claviger.invalid"}}}
        status(run("create-plan", "--output", rejected, draft=invalid), 65)
        assert not rejected.exists()

        ids = []
        for index, draft in enumerate(drafts):
            path = directory / str(index)
            status(run("create-plan", "--output", path, draft=draft), 0)
            sealed = path.read_text()
            assert not any(value in sealed for value in (draft["name"], password, fixture["primaryEmail"]))
            if os.name != "nt":
                assert path.stat().st_mode & 0o077 == 0
            status(run("create-plan", "--output", path, draft=draft), 73)
            assert path.read_text() == sealed
            if index == 0:
                status(run("create-submit", path, proof="incorrect"), 77)
                tampered = directory / "tampered"
                position = len(sealed) // 2
                substitute = "A" if sealed[position] != "A" else "B"
                tampered.write_text(sealed[:position] + substitute + sealed[position + 1:])
                status(run("create-submit", tampered), 65)
            if args.stock:
                refused = run("create-submit", path)
                assert refused.returncode in (69, 75) and not refused.stdout
                assert "unavailable on this server" in refused.stderr or "server refused this create plan" in refused.stderr
                print("Stock Vaultwarden refused receipt-based creation and retained the encrypted plan.")
                return
            if index < 2:
                fault(["lost-create-response", "drop-create-before-commit"][index])
                uncertain = run("create-submit", path)
                status(uncertain, 75)
                assert "same encrypted plan" in uncertain.stderr
            created = json.loads(status(run("create-submit", path), 0))["id"]
            assert UUID(created) and path.read_text() == sealed
            ids.append(created)
            if index < 2:
                assert json.loads(status(run("create-submit", path), 0))["id"] == created
        assert len(set(ids)) == len(drafts)

        if args.official_cli:
            profile = directory / "official"
            env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=str(profile),
                       NODE_EXTRA_CA_CERTS=fixture["certificate"], CLAVIGER_TEST_MASTER=password)
            env.pop("BW_SESSION", None)

            def official(*command):
                result = subprocess.run([str(args.official_cli), *command, "--nointeraction"],
                                        env=env, text=True, capture_output=True, timeout=45)
                assert result.returncode == 0, f"Official CLI failed at {command[0]}."
                return result.stdout.strip()

            official("config", "server", fixture["url"])
            env["BW_SESSION"] = official("login", fixture["primaryEmail"], "--passwordenv",
                                         "CLAVIGER_TEST_MASTER", "--raw")
            records = json.loads(official("list", "items"))
            for index, draft in enumerate(drafts):
                matches = [record for record in records if record["name"] == draft["name"]]
                assert len(matches) == 1 and matches[0]["id"] == ids[index]
                item = matches[0]
                kind, fields = draft["item"]["type"], draft["item"]["fields"]
                assert item["type"] == index + 1
                if kind == "login":
                    assert item["login"]["username"] == fields["username"]
                    assert item["login"]["password"] == fields["password"]
                    assert item["login"]["uris"][0]["uri"] == fields["website"]
                    assert item["login"]["uris"][0]["match"] == 3
                elif kind == "secureNote":
                    assert item["notes"] == fields["notes"]
                else:
                    assert all(item[kind][key] == value for key, value in fields.items())
            print("Official Bitwarden CLI verified one decrypted item of each type.")
    print("Encrypted create plans passed local validation, response-loss recovery and exact receipt replay.")


if __name__ == "__main__":
    main()
