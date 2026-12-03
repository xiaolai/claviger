#!/usr/bin/env python3
"""Seed shared records into a disposable, stopped Vaultwarden SQLite fixture."""

import argparse
import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, hmac, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def b64(data):
    return base64.b64encode(data).decode("ascii")


def encrypted(data, key):
    iv = os.urandom(16)
    pad = padding.PKCS7(128).padder()
    padded = pad.update(data) + pad.finalize()
    encryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    tag = hmac.HMAC(key[32:], hashes.SHA256())
    tag.update(iv + ciphertext)
    return "2." + "|".join(map(b64, (iv, ciphertext, tag.finalize())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    if args.database.parent == args.fixture.parent or args.database.name != "db.sqlite3":
        parser.error("Use a copied fixture database in its own disposable directory.")
    config = json.loads(args.fixture.read_text())
    address = urlsplit(config["url"])
    email = config["primaryEmail"]
    if (address.scheme != "https" or address.hostname != "localhost" or not address.port
            or not email.endswith("@claviger.invalid") or not args.database.is_file()):
        parser.error("Use a disposable loopback fixture.")
    with sqlite3.connect(args.database) as db:
        if any(not row[0].endswith("@claviger.invalid") for row in db.execute("SELECT email FROM users")):
            parser.error("Every fixture account must use the disposable address suffix.")
        if db.execute("SELECT count(*) FROM organizations").fetchone()[0]:
            parser.error("The fixture database must have no organizations.")
        user, public, private = db.execute(
            "SELECT uuid, public_key, private_key FROM users WHERE email=?", (email,)
        ).fetchone()
        if not private:
            parser.error("The fixture user must have a legacy encrypted RSA private key.")
        public_key = serialization.load_der_public_key(base64.b64decode(public))
        organization = str(uuid4())
        organization_key = os.urandom(64)
        envelope = "4." + b64(public_key.encrypt(organization_key, rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)))
        db.execute("INSERT INTO organizations (uuid,name,billing_email) VALUES (?,?,?)",
                   (organization, "Claviger shared fixture", email))
        db.execute("""INSERT INTO users_organizations
                   (uuid,user_uuid,org_uuid,access_all,akey,status,atype)
                   VALUES (?,?,?,0,?,2,2)""", (str(uuid4()), user, organization, envelope))
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        for hidden, title, collection in (
            (False, "Claviger shared visible", "Claviger shared collection"),
            (True, "Claviger shared hidden", "Claviger restricted collection"),
        ):
            collection_id = str(uuid4())
            item_id = str(uuid4())
            db.execute("INSERT INTO collections (uuid,org_uuid,name) VALUES (?,?,?)",
                       (collection_id, organization, encrypted(collection.encode(), organization_key)))
            db.execute("""INSERT INTO users_collections
                         (user_uuid,collection_uuid,read_only,hide_passwords,manage) VALUES (?,?,1,?,0)""",
                       (user, collection_id, hidden))
            item_key = os.urandom(64)
            login = {key: encrypted(value.encode(), item_key) for key, value in {
                "username": "fixture-shared-user", "password": "fixture-shared-password",
            }.items()}
            login["uris"] = [{"uri": encrypted((config["url"] + "/fixture/shared").encode(), item_key), "match": 3}]
            db.execute("""INSERT INTO ciphers (uuid,created_at,updated_at,organization_uuid,atype,name,data,reprompt,key)
                          VALUES (?,?,?,?,1,?,?,1,?)""",
                       (item_id, now, now, organization, encrypted(title.encode(), item_key),
                        json.dumps(login), encrypted(item_key, organization_key)))
            db.execute("INSERT INTO ciphers_collections (cipher_uuid, collection_uuid) VALUES (?,?)",
                       (item_id, collection_id))
    print("Seeded two encrypted shared records and two collection grants.")


if __name__ == "__main__":
    main()
