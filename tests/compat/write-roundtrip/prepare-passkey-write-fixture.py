#!/usr/bin/env python3
"""Clone a disposable website-passkey fixture and prepare two encrypted save requests."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
from urllib.parse import urlsplit


def write_private(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump(value, stream)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path, help="Disposable browser passkey fixture directory")
    parser.add_argument("destination", type=Path, help="New directory for the isolated write fixture")
    parser.add_argument("--port", type=int, default=19425)
    args = parser.parse_args()
    source = args.source.resolve()
    destination = args.destination.resolve()
    config = json.loads((source / "config.json").read_text())
    origin = urlsplit(config["url"])
    if not (
        origin.scheme == "https" and origin.hostname == "localhost" and origin.port
        and origin.netloc == f"localhost:{origin.port}" and not origin.path and not origin.query
        and not origin.fragment and config["primaryEmail"].endswith("@claviger.invalid")
        and 1024 < args.port < 65536 and args.port != origin.port
    ):
        parser.error("Use a disposable loopback passkey fixture and a different fixture port.")

    destination.mkdir(mode=0o700)
    database = destination / "db"
    database.mkdir(mode=0o700)
    with closing(sqlite3.connect((source / "db/db.sqlite3").as_uri() + "?mode=ro", uri=True)) as reader:
        with closing(sqlite3.connect(database / "db.sqlite3")) as writer:
            reader.backup(writer)
            rows = writer.execute(
                """
                SELECT uuid, name, key, data
                FROM ciphers
                WHERE atype = 1 AND deleted_at IS NULL AND organization_uuid IS NULL
                  AND json_array_length(data, '$.fido2Credentials') = 1
                ORDER BY created_at DESC, uuid
                LIMIT 3
                """
            ).fetchall()
            if len(rows) != 3:
                parser.error("The source needs at least three official-client encrypted passkey logins.")
            prepared = []
            with writer:
                for uuid, name, key, stored in rows[:2]:
                    login = json.loads(stored)
                    passkey, = login.pop("fido2Credentials")
                    writer.execute("UPDATE ciphers SET data = ? WHERE uuid = ?", (json.dumps(login), uuid))
                    prepared.append({"id": uuid, "name": name, "key": key, "login": login, "passkey": passkey})

    shutil.copy2(source / "db/rsa_key.pem", database)
    config["url"] = f"https://localhost:{args.port}"
    write_private(destination / "config.json", config)
    write_private(destination / "encrypted-inputs.json", {
        "append": prepared[0], "create": prepared[1], "occupied": rows[2][0],
    })
    print("Prepared isolated SQLite, two encrypted passkey requests, and an occupied login control.")


if __name__ == "__main__":
    main()
