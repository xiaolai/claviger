#!/usr/bin/env python3
"""Exercise recoverable attachment writes against a disposable HTTPS vault."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--official-cli", type=Path)
    parser.add_argument("--stock", action="store_true")
    parser.add_argument("--recovery-plan", type=Path)
    parser.add_argument("--recovery-stage", choices=("prepare", "stock", "reinstall"))
    args = parser.parse_args()
    assert bool(args.recovery_plan) == bool(args.recovery_stage) and not (args.stock and args.recovery_stage)
    fixture = json.loads(args.configuration.read_text())
    endpoint = urlsplit(fixture["url"])
    assert endpoint.scheme == "https" and endpoint.netloc == f"localhost:{endpoint.port}"
    assert not endpoint.path and not endpoint.query and not endpoint.fragment
    assert fixture["primaryEmail"].endswith("@claviger.invalid")
    password = fixture["password"]
    base = ["--server", fixture["url"], "--email", fixture["primaryEmail"], "--credentials-stdin",
            "--fixture-ca", fixture["certificate"]]

    def run(*command, proof=password, status=0):
        credentials = {"password": password}
        if proof is not None:
            credentials["verificationPassword"] = proof
        result = subprocess.run([str(args.binary.resolve()), *map(str, command), *base],
                                input=json.dumps(credentials), text=True, capture_output=True, timeout=45)
        assert result.returncode == status, f"{command[0]} expected exit {status}, got {result.returncode}"
        if status:
            assert not result.stdout
            return result.stderr
        assert not result.stderr
        return result.stdout

    def drop_reply():
        request = Request(f"{fixture['url']}/fixture/fault/lost-attachment-response", data=b"", method="POST")
        context = ssl.create_default_context(cafile=fixture["certificate"])
        with urlopen(request, context=context, timeout=10) as response:
            assert response.status == 204

    items = json.loads(run("list"))
    item, = (row for row in items if row["name"] == "Claviger protected fixture")
    item_id = item["id"]
    starting = {row["id"] for row in json.loads(run("attachments", item_id))}
    with tempfile.TemporaryDirectory(prefix="claviger-cli-attachment-writer.") as scratch:
        directory = Path(scratch)
        source = directory / "Claviger résumé fixture.bin"
        initial = b"Claviger protected upload fixture\0\xff\x02" * 8
        if args.recovery_stage:
            plan = args.recovery_plan
            witness = plan.with_suffix(".receipt.json")
            if args.recovery_stage == "prepare":
                assert not witness.exists()
                source.write_bytes(initial)
                run("attachment-upload-plan", item_id, source, "--output", plan)
                saved = json.loads(run("attachment-submit", plan))["attachmentId"]
                with witness.open("x") as output:
                    json.dump({"attachmentId": saved, "previous": sorted(starting)}, output)
                print("Saved one attachment and its exact operation plan before stock rollback.")
                return
            receipt = json.loads(witness.read_text())
            saved = receipt["attachmentId"]
            assert starting == set(receipt["previous"]) | {saved}
            output = directory / "retained.bin"
            run("download", item_id, saved, "--output", output)
            assert output.read_bytes() == initial
            if args.recovery_stage == "stock":
                run("attachment-submit", plan, status=69)
                print("Stock Vaultwarden preserved the exact cas9 attachment bytes and refused conditional submission.")
            else:
                assert json.loads(run("attachment-submit", plan)) == {"attachmentId": saved}
                assert {row["id"] for row in json.loads(run("attachments", item_id))} == starting
                print("Reinstalled cas9 returned the original operation receipt without another attachment.")
            return
        source.write_bytes(initial)
        upload_plan = directory / "upload.plan"
        upload = ("attachment-upload-plan", item_id, source, "--output", upload_plan)
        run(*upload, proof=None, status=77)
        assert not upload_plan.exists()
        if args.stock:
            run(*upload, status=69)
            assert not upload_plan.exists()
            print("Stock Vaultwarden refused an attachment plan before any mutation.")
            return
        assert run(*upload).strip() == "Encrypted attachment plan saved."
        sealed = upload_plan.read_text()
        assert sealed.startswith("2.")
        assert all(value not in sealed for value in (source.name, password, base64.b64encode(initial).decode()))
        if os.name != "nt":
            assert upload_plan.stat().st_mode & 0o777 == 0o600
        run(*upload, status=73)
        stale = directory / "stale.plan"
        run("attachment-upload-plan", item_id, source, "--output", stale)
        source.unlink()
        run("attachment-submit", upload_plan, proof="wrong fixture proof", status=77)
        tampered = directory / "tampered.plan"
        offset = len(sealed) // 2
        tampered.write_text(sealed[:offset] + ("A" if sealed[offset] != "A" else "B") + sealed[offset + 1:])
        run("attachment-submit", tampered, status=65)
        drop_reply()
        assert "same encrypted plan" in run("attachment-submit", upload_plan, status=75)
        receipt = json.loads(run("attachment-submit", upload_plan))
        attachment = receipt["attachmentId"]
        assert re.fullmatch(r"[a-f0-9]{20}", attachment) and attachment not in starting
        assert upload_plan.read_text() == sealed
        assert json.loads(run("attachment-submit", upload_plan)) == receipt
        run("attachment-submit", stale, status=75)

        if args.official_cli:
            env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=str(directory / "official"),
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
            records = json.loads(official("get", "item", item_id))["attachments"]
            assert {entry["id"] for entry in records} == starting | {attachment}
            uploaded, = (entry for entry in records if entry["id"] == attachment)
            assert uploaded["fileName"] == source.name
            output = directory / "official-download.bin"
            official("get", "attachment", attachment, "--itemid", item_id, "--output", str(output))
            assert output.read_bytes() == initial
        else:
            records = json.loads(run("attachments", item_id))
            assert {entry["id"] for entry in records} == starting | {attachment}
            output = directory / "claviger-download.bin"
            run("download", item_id, attachment, "--output", output)
            assert output.read_bytes() == initial

        removal_plan = directory / "remove.plan"
        removal = ("attachment-remove-plan", item_id, attachment, "--output", removal_plan)
        run(*removal, proof="wrong fixture proof", status=77)
        assert not removal_plan.exists()
        run(*removal)
        removal_sealed = removal_plan.read_bytes()
        drop_reply()
        assert "same encrypted plan" in run("attachment-submit", removal_plan, status=75)
        assert json.loads(run("attachment-submit", removal_plan)) == receipt
        assert removal_plan.read_bytes() == removal_sealed

        if args.official_cli:
            official("sync", "--force")
            item = json.loads(official("get", "item", item_id))
            records = item.get("attachments") or []
            official("logout")
        else:
            records = json.loads(run("attachments", item_id))
        assert {entry["id"] for entry in records} == starting
    reader = "official Bitwarden CLI" if args.official_cli else "Claviger download"
    print(f"CLI attachment proof, sealed plans, stale revision and dropped replies passed with byte-exact {reader} readback.")


if __name__ == "__main__":
    main()
