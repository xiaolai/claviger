#!/usr/bin/env python3
"""Require a passing receipt for every applicable ledger gate."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ALL_APPS = {"macos", "chrome", "edge"}
REQUIRED = {
    "M01": {"macos"},
    **{f"M{number:02}": ALL_APPS for number in range(2, 9)},
    "M09": {"chrome", "edge"},
    "M10": ALL_APPS,
    "M11": {"production"},
}
FIELDS = {"feature", "surface", "variant", "result", "revision", "artifact", "environment", "evidence"}
DIGEST = re.compile(r"[0-9a-f]{64}")


def identity(value):
    return isinstance(value, dict) and set(value) == {"revision", "artifact"} and all(
        isinstance(part, str) and DIGEST.fullmatch(part) for part in value.values()
    )


def native_revision(bundle):
    resources = bundle / "Contents" / "Resources"
    digest = hashlib.sha256()
    for name in ("source.sha256", "native-archives.sha256"):
        manifest = (resources / name).read_bytes()
        digest.update(name.encode() + b"\0")
        digest.update(hashlib.sha256(manifest).digest())
    return digest.hexdigest()


def deployment_identity(candidates):
    def digest(value):
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    return {
        field: digest({surface: candidates[surface]["production"][field] for surface in ALL_APPS})
        for field in ("revision", "artifact")
    }


def validate(receipts, artifacts):
    expected = {(feature, surface) for feature, surfaces in REQUIRED.items() for surface in surfaces}
    seen = set()
    errors = []
    if set(artifacts) != ALL_APPS or not all(
        isinstance(candidate, dict)
        and set(candidate) == {"fixture", "production"}
        and all(identity(build) for build in candidate.values())
        and candidate["fixture"]["revision"] == candidate["production"]["revision"]
        for candidate in artifacts.values()
    ):
        return ["Expected fixture and production artifact digests with the same source revision on each surface."]
    deployment = deployment_identity(artifacts)
    for receipt in receipts:
        if not isinstance(receipt, dict) or set(receipt) != FIELDS or not all(
            isinstance(value, str) and value.strip() for value in receipt.values()
        ):
            errors.append("Invalid receipt shape.")
            continue
        feature, surface = receipt["feature"], receipt["surface"]
        pair = (feature, surface)
        if pair not in expected or pair in seen:
            errors.append(f"{feature}/{surface}: unexpected or duplicate receipt.")
            continue
        seen.add(pair)
        if receipt["result"] != "pass":
            errors.append(f"{feature}/{surface}: passing evidence required.")
        variant = "deployment" if surface == "production" else "fixture"
        nominated = deployment if variant == "deployment" else artifacts[surface][variant]
        if receipt["variant"] != variant or any(receipt[field] != identifier for field, identifier in nominated.items()):
            errors.append(f"{feature}/{surface}: evidence does not match the nominated artifact.")
    errors.extend(f"{feature}/{surface}: missing receipt." for feature, surface in sorted(expected - seen))
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("receipts", type=Path, nargs="?", help="JSON array of receipts")
    parser.add_argument("artifacts", type=Path, nargs="?", help="JSON map from surface to fixture and production identities")
    parser.add_argument("--native-revision", type=Path, metavar="APP", help="Print combined source and linker-input identity")
    args = parser.parse_args()
    if args.native_revision is not None:
        if args.receipts is not None or args.artifacts is not None:
            parser.error("--native-revision takes no receipt or artifact arguments.")
        print(native_revision(args.native_revision))
        return 0
    if args.receipts is None or args.artifacts is None:
        parser.error("Provide both the receipts and artifact map.")
    receipts = json.loads(args.receipts.read_text())
    artifacts = json.loads(args.artifacts.read_text())
    if not isinstance(receipts, list) or not isinstance(artifacts, dict):
        parser.error("Expected a receipt array and an artifact map.")
    errors = validate(receipts, artifacts)
    for issue in errors:
        print(issue)
    if not errors:
        print(f"Accepted {len(receipts)} applicable receipts across {len(REQUIRED)} Musts.")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
