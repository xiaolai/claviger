#!/usr/bin/env python3
"""Sign an iOS build with an existing local development provisioning profile."""

import argparse
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile


def output(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def signing_info(parser, profile_path, bundle_id, identities):
    profile = plistlib.loads(output("security", "cms", "-D", "-i", str(profile_path)))
    entitlement = profile.get("Entitlements", {})
    if (not profile.get("ProvisionedDevices") or profile["ExpirationDate"] <= datetime.now(timezone.utc).replace(tzinfo=None)
            or entitlement.get("get-task-allow") is not True or "iOS" not in profile.get("Platform", ())):
        parser.error("Choose a current iOS development profile with provisioned devices.")

    prefix, permitted_id = entitlement["application-identifier"].split(".", 1)
    if permitted_id.endswith("*"):
        permitted = bundle_id.startswith(permitted_id[:-1])
    else:
        permitted = bundle_id == permitted_id
    if not permitted:
        parser.error("The development profile does not cover the app bundle identifier.")

    cert_hashes = {hashlib.sha1(cert, usedforsecurity=False).hexdigest().upper()
                   for cert in profile["DeveloperCertificates"]}
    matching = cert_hashes.intersection(identities)
    if not matching:
        parser.error("The local keychain has no valid signing identity from this profile.")
    app_identifier = f"{prefix}.{bundle_id}"
    groups = entitlement.get("keychain-access-groups", ())
    if app_identifier not in groups and f"{prefix}.*" not in groups:
        parser.error("The profile does not permit the app's private keychain access group.")
    entitlements = {
        "application-identifier": app_identifier,
        "keychain-access-groups": [app_identifier],
        "com.apple.developer.team-identifier": entitlement["com.apple.developer.team-identifier"],
        "get-task-allow": True,
    }
    return entitlements, matching, set(profile["ProvisionedDevices"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--extension-profile", type=Path, help="Development profile for an embedded Safari Web Extension")
    args = parser.parse_args()
    if args.destination.exists() or args.destination.is_symlink():
        parser.error("Choose a new destination for the signed build.")
    if not (args.app / "Info.plist").is_file():
        parser.error("Choose a built iOS application bundle.")
    if any((args.app / name).exists() for name in ("Frameworks", "Watch", "AppClips")):
        parser.error("This signer supports iOS apps and their Safari Web Extensions.")

    bundle_id = plistlib.loads((args.app / "Info.plist").read_bytes())["CFBundleIdentifier"]
    plugin_dir = args.app / "PlugIns"
    components = [(Path(), args.profile, bundle_id)]
    if args.extension_profile:
        plugins = list(plugin_dir.iterdir()) if plugin_dir.is_dir() and not plugin_dir.is_symlink() else []
        if (len(plugins) != 1 or plugins[0].suffix != ".appex" or plugins[0].is_symlink()
                or not (plugins[0] / "Info.plist").is_file()):
            parser.error("Choose an app containing one Safari Web Extension.")
        plugin = plugins[0]
        info = plistlib.loads((plugin / "Info.plist").read_bytes())
        if (info.get("CFBundleIdentifier") != bundle_id + ".Extension"
                or info.get("NSExtension", {}).get("NSExtensionPointIdentifier") != "com.apple.Safari.web-extension"
                or any((plugin / name).exists() for name in ("Frameworks", "PlugIns", "Watch", "AppClips"))):
            parser.error("Choose an app containing the matching Safari Web Extension.")
        components.insert(0, (plugin.relative_to(args.app), args.extension_profile, info["CFBundleIdentifier"]))
    elif plugin_dir.exists() or plugin_dir.is_symlink():
        parser.error("Provide a development profile for the embedded Safari Web Extension.")

    identities = re.findall(r"(?m)^\s+\d+\) ([0-9A-F]{40}) ",
                            output("security", "find-identity", "-v", "-p", "codesigning").decode())
    details = [signing_info(parser, profile, identifier, identities) for _, profile, identifier in components]
    cert = set.intersection(*(matches for _, matches, _ in details))
    devices = set.intersection(*(devices for _, _, devices in details))
    teams = {entitlements["com.apple.developer.team-identifier"] for entitlements, _, _ in details}
    if not cert or not devices or len(teams) != 1:
        parser.error("The development profiles must share a signing identity, team, and device.")

    with tempfile.TemporaryDirectory(prefix=".claviger-mobile-sign-", dir=args.destination.parent) as stage:
        staging = Path(stage)
        app = staging / args.destination.name
        shutil.copytree(args.app, app, symlinks=True)
        plist = staging / "entitlements.plist"
        identity = sorted(cert)[0]
        for (relative, profile, _), (entitlements, _, _) in zip(components, details):
            component = app / relative
            shutil.copyfile(profile, component / "embedded.mobileprovision")
            plist.write_bytes(plistlib.dumps(entitlements))
            subprocess.run(["codesign", "--force", "--sign", identity, "--entitlements", str(plist), str(component)],
                           check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
        if args.destination.exists() or args.destination.is_symlink():
            parser.error("The destination appeared during signing.")
        app.rename(args.destination)
    print(args.destination)


if __name__ == "__main__":
    main()
