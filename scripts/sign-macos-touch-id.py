#!/usr/bin/env python3
"""Sign a staged macOS app with a profile authorizing its private Keychain group."""

import argparse
from datetime import datetime, timezone
from hashlib import sha1
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile


def output(*command):
    return subprocess.check_output(command)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("identity")
    args = parser.parse_args()

    contents = args.app / "Contents"
    bundle = plistlib.loads((contents / "Info.plist").read_bytes())["CFBundleIdentifier"]
    profile = plistlib.loads(output("security", "cms", "-D", "-i", str(args.profile)))
    allowed = profile.get("Entitlements", {})
    team = allowed.get("com.apple.developer.team-identifier", "")
    group = f"{team}.{bundle}"
    expiration = profile["ExpirationDate"].replace(tzinfo=timezone.utc)
    if ("OSX" not in profile.get("Platform", ()) or expiration <= datetime.now(timezone.utc)
            or not re.fullmatch(r"[A-Z0-9]{10}", team)
            or allowed.get("com.apple.application-identifier") not in (group, f"{team}.*")
            or not ({group, f"{team}.*"} & set(allowed.get("keychain-access-groups", ())))):
        parser.error("Choose a current macOS profile authorizing the app's private Keychain group.")

    approved = {sha1(cert).hexdigest().upper() for cert in profile.get("DeveloperCertificates", ())}
    identities = output("security", "find-identity", "-v", "-p", "codesigning").decode()
    matching = [
        fingerprint for fingerprint, label in re.findall(r'([A-F0-9]{40}) "([^"]+)"', identities)
        if fingerprint in approved and args.identity in (fingerprint, label)
    ]
    if len(matching) != 1:
        parser.error("The signing identity must be present in the provisioning profile and local Keychain.")

    embedded = contents / "embedded.provisionprofile"
    if embedded.exists():
        parser.error("Choose a staged app bundle without an embedded profile.")
    shutil.copyfile(args.profile, embedded)
    with tempfile.TemporaryDirectory(prefix="claviger-touch-id-") as staging:
        entitlements = Path(staging) / "entitlements.plist"
        entitlements.write_bytes(plistlib.dumps({
            "com.apple.application-identifier": group,
            "com.apple.developer.team-identifier": team,
            "keychain-access-groups": [group],
        }))
        subprocess.run(["codesign", "--force", "--options", "runtime", "--timestamp",
                        "--sign", matching[0], "--entitlements", str(entitlements), str(args.app)], check=True)
    subprocess.run(["codesign", "--verify", "--strict", str(args.app)], check=True)


if __name__ == "__main__":
    main()
