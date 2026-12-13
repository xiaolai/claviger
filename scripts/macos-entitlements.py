#!/usr/bin/env python3
"""Merge and verify macOS provisioning-profile entitlements for Developer ID builds.

Plain ``codesign --entitlements`` does not auto-inject profile-bound identity
entitlements (``com.apple.application-identifier``,
``com.apple.developer.team-identifier``) or concrete shared group identifiers
from ``embedded.provisionprofile`` the way Xcode does. When a macOS bundle
claims restricted entitlements such as
``com.apple.developer.authentication-services.autofill-credential-provider``
without matching identity entitlements, AMFI rejects launch with POSIX 163
("The application can't be opened").

This helper is strictly account-agnostic: all Team IDs, application
identifiers, and concrete shared groups are derived dynamically from the
embedded provisioning profile at build time.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha1
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
from typing import Any

TEAM_ID_RE = re.compile(r"^[A-Z0-9]{10}$")
MACRO_RE = re.compile(r"\$\([^)]+\)")

AUTOFILL_ENTITLEMENT = "com.apple.developer.authentication-services.autofill-credential-provider"
APP_ID_KEY = "com.apple.application-identifier"
TEAM_ID_KEY = "com.apple.developer.team-identifier"
APP_GROUPS_KEY = "com.apple.security.application-groups"
KEYCHAIN_GROUPS_KEY = "keychain-access-groups"

RESTRICTED_KEYS = (
    AUTOFILL_ENTITLEMENT,
    APP_ID_KEY,
    TEAM_ID_KEY,
)


class EntitlementError(RuntimeError):
    """Raised when profile parsing, entitlement merging, or verification fails."""


def decode_provisioning_profile(profile_path: Path) -> dict[str, Any]:
    """Decode a CMS-signed macOS .provisionprofile into a plist dictionary."""
    if not profile_path.is_file():
        raise EntitlementError(f"Provisioning profile not found: {profile_path}")
    try:
        raw = subprocess.check_output(
            ["security", "cms", "-D", "-i", str(profile_path)],
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode("utf-8", errors="replace").strip()
        raise EntitlementError(
            f"Failed to decode provisioning profile {profile_path}: {detail}"
        ) from exc
    try:
        parsed = plistlib.loads(raw)
    except Exception as exc:
        raise EntitlementError(
            f"Decoded provisioning profile {profile_path} is not valid plist: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise EntitlementError(f"Provisioning profile {profile_path} root must be a dict")
    return parsed


def extract_signed_entitlements(bundle_path: Path) -> dict[str, Any]:
    """Extract XML entitlements from a signed macOS .app or .appex bundle."""
    try:
        raw = subprocess.check_output(
            ["codesign", "-d", "--entitlements", "-", "--xml", str(bundle_path)],
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode("utf-8", errors="replace").strip()
        raise EntitlementError(
            f"Failed to inspect codesign entitlements for {bundle_path}: {detail}"
        ) from exc
    if not raw.strip():
        return {}
    xml_start = raw.find(b"<?xml")
    if xml_start < 0:
        xml_start = raw.find(b"<plist")
    if xml_start < 0:
        return {}
    try:
        parsed = plistlib.loads(raw[xml_start:])
    except Exception as exc:
        raise EntitlementError(
            f"Failed to parse codesign entitlements XML for {bundle_path}: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise EntitlementError(f"Entitlements for {bundle_path} must be a dict")
    return parsed


def extract_signed_team_id(bundle_path: Path) -> str | None:
    """Return TeamIdentifier reported by codesign -dvvv, or None if ad-hoc/absent."""
    proc = subprocess.run(
        ["codesign", "-dvvv", str(bundle_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise EntitlementError(
            f"Failed to inspect codesign metadata for {bundle_path}: {proc.stderr.strip()}"
        )
    for line in (proc.stderr + "\n" + proc.stdout).splitlines():
        if line.startswith("TeamIdentifier="):
            value = line.split("=", 1)[1].strip()
            return None if value in ("", "not set") else value
    return None


def extract_signed_leaf_cert_sha1(bundle_path: Path) -> str | None:
    """Return uppercase SHA-1 hex digest of the leaf signing certificate, or None if ad-hoc."""
    with tempfile.TemporaryDirectory(prefix="claviger-cert-") as tmp:
        prefix = str(Path(tmp) / "cert")
        proc = subprocess.run(
            ["codesign", "-dvvv", f"--extract-certificates={prefix}", str(bundle_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", errors="replace").strip()
            raise EntitlementError(
                f"Failed to extract signing certificate for {bundle_path}: {detail}"
            )
        leaf = Path(f"{prefix}0")
        if not leaf.is_file():
            return None
        return sha1(leaf.read_bytes()).hexdigest().upper()


def find_matching_identity_fingerprints(identity: str) -> list[tuple[str, str]]:
    """Return [(sha1_upper, label), ...] from Keychain codesigning identities matching identity."""
    raw = subprocess.check_output(
        ["security", "find-identity", "-v", "-p", "codesigning"],
        stderr=subprocess.PIPE,
        text=True,
    )
    matches: list[tuple[str, str]] = []
    for fingerprint, label in re.findall(r'([A-F0-9]{40})\s+"([^"]+)"', raw):
        if identity in (fingerprint, label):
            matches.append((fingerprint.upper(), label))
    return matches


def pattern_authorizes(value: str, allowed_patterns: list[str]) -> bool:
    """Return True if value matches an exact or prefix-wildcard entry in allowed_patterns."""
    if "*" in value:
        return False
    for pattern in allowed_patterns:
        if not isinstance(pattern, str) or not pattern:
            continue
        if pattern == value:
            return True
        if pattern.endswith("*") and value.startswith(pattern[:-1]) and len(value) > len(pattern) - 1:
            return True
    return False


def expand_macros(value: Any, *, team_id: str, bundle_id: str) -> Any:
    """Expand Xcode entitlement macros such as $(TeamIdentifierPrefix) and $(AppIdentifierPrefix)."""
    if isinstance(value, str):
        return (
            value.replace("$(TeamIdentifierPrefix)", f"{team_id}.")
            .replace("$(AppIdentifierPrefix)", f"{team_id}.")
            .replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle_id)
        )
    if isinstance(value, list):
        return [expand_macros(item, team_id=team_id, bundle_id=bundle_id) for item in value]
    if isinstance(value, dict):
        return {
            k: expand_macros(v, team_id=team_id, bundle_id=bundle_id)
            for k, v in value.items()
        }
    return value


def find_unresolved_macros(obj: Any, prefix: str = "") -> list[str]:
    """Return human-readable paths for any unresolved $(...) macro strings."""
    found: list[str] = []
    if isinstance(obj, str):
        if MACRO_RE.search(obj):
            found.append(f"{prefix}={obj!r}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(find_unresolved_macros(item, f"{prefix}[{idx}]"))
    elif isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            found.extend(find_unresolved_macros(val, path))
    return found


def default_shared_group_suffix(bundle_id: str) -> str:
    """Derive canonical shared group suffix (host bundle ID) from host or .autofill bundle ID."""
    if bundle_id.endswith(".autofill"):
        return bundle_id[: -len(".autofill")]
    return bundle_id


def validate_profile_metadata(
    profile: dict[str, Any],
    *,
    bundle_id: str,
    now: datetime | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Validate profile platform, expiry, Team ID, and application-identifier match.

    Returns ``(team_id, concrete_app_identifier, profile_entitlements)``.
    """
    platforms = profile.get("Platform") or ()
    if "OSX" not in platforms:
        raise EntitlementError(
            f"Provisioning profile Platform={list(platforms)!r} does not include 'OSX'."
        )

    expiration = profile.get("ExpirationDate")
    if not isinstance(expiration, datetime):
        raise EntitlementError("Provisioning profile is missing ExpirationDate.")
    exp_utc = (
        expiration.replace(tzinfo=timezone.utc)
        if expiration.tzinfo is None
        else expiration.astimezone(timezone.utc)
    )
    now_utc = now or datetime.now(timezone.utc)
    if exp_utc <= now_utc:
        raise EntitlementError(
            f"Provisioning profile expired on {exp_utc.isoformat()}."
        )

    entitlements = profile.get("Entitlements")
    if not isinstance(entitlements, dict):
        raise EntitlementError("Provisioning profile is missing Entitlements dictionary.")

    team_id = entitlements.get(TEAM_ID_KEY, "")
    if not isinstance(team_id, str) or not TEAM_ID_RE.fullmatch(team_id):
        raise EntitlementError(
            f"Provisioning profile has invalid {TEAM_ID_KEY!r}: {team_id!r}."
        )

    concrete_app_id = f"{team_id}.{bundle_id}"
    profile_app_id = entitlements.get(APP_ID_KEY, "")
    if not isinstance(profile_app_id, str) or not pattern_authorizes(
        concrete_app_id, [profile_app_id]
    ):
        raise EntitlementError(
            f"Provisioning profile {APP_ID_KEY}={profile_app_id!r} does not authorize {concrete_app_id!r}."
        )

    return team_id, concrete_app_id, entitlements


def resolve_group_entitlement(
    key: str,
    *,
    base_values: list[str] | None,
    allowed_patterns: list[str] | None,
    team_id: str,
    shared_group_suffix: str,
) -> list[str] | None:
    """Resolve concrete group IDs for app-groups or keychain-access-groups."""
    if allowed_patterns is None:
        if base_values:
            raise EntitlementError(
                f"Base entitlements declare {key}={base_values!r}, but provisioning profile does not authorize {key}."
            )
        return None

    allowed_list = [p for p in allowed_patterns if isinstance(p, str) and p]
    if not allowed_list:
        return None

    resolved: list[str] = []
    if base_values:
        for entry in base_values:
            if not isinstance(entry, str) or not entry:
                continue
            if "*" in entry:
                raise EntitlementError(
                    f"Wildcard entry {entry!r} is not allowed in concrete {key} entitlement."
                )
            if not pattern_authorizes(entry, allowed_list):
                raise EntitlementError(
                    f"Entitlement {key} entry {entry!r} is not authorized by profile ({allowed_list!r})."
                )
            if entry not in resolved:
                resolved.append(entry)
        if resolved:
            return resolved

    # Base entitlements did not specify concrete groups; derive from profile.
    canonical = f"{team_id}.{shared_group_suffix}"
    if pattern_authorizes(canonical, allowed_list):
        return [canonical]

    concrete_from_profile = [p for p in allowed_list if "*" not in p]
    if concrete_from_profile:
        preferred = [p for p in concrete_from_profile if "pro.claviger" in p]
        rest = [p for p in concrete_from_profile if "pro.claviger" not in p]
        return preferred + rest

    raise EntitlementError(
        f"Could not derive a concrete {key} value matching profile patterns {allowed_list!r} "
        f"for shared suffix {shared_group_suffix!r}."
    )


def merge_entitlements(
    base_entitlements: dict[str, Any],
    profile: dict[str, Any],
    *,
    bundle_id: str,
    shared_group_suffix: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Merge base entitlements plist with profile-authorized macOS identity and group keys."""
    team_id, concrete_app_id, profile_ents = validate_profile_metadata(
        profile, bundle_id=bundle_id, now=now
    )
    suffix = shared_group_suffix or default_shared_group_suffix(bundle_id)

    merged = expand_macros(dict(base_entitlements), team_id=team_id, bundle_id=bundle_id)
    unresolved = find_unresolved_macros(merged)
    if unresolved:
        raise EntitlementError(
            f"Unresolved Xcode macros in base entitlements: {', '.join(unresolved)}"
        )

    merged[APP_ID_KEY] = concrete_app_id
    merged[TEAM_ID_KEY] = team_id

    if merged.get(AUTOFILL_ENTITLEMENT) is True:
        if profile_ents.get(AUTOFILL_ENTITLEMENT) is not True:
            raise EntitlementError(
                f"Base entitlements request {AUTOFILL_ENTITLEMENT}=true, "
                "but provisioning profile does not authorize it."
            )

    for group_key in (APP_GROUPS_KEY, KEYCHAIN_GROUPS_KEY):
        base_group = merged.get(group_key)
        if base_group is not None and not isinstance(base_group, list):
            raise EntitlementError(f"Base entitlement {group_key} must be an array of strings.")
        allowed_group = profile_ents.get(group_key)
        if allowed_group is not None and not isinstance(allowed_group, list):
            raise EntitlementError(f"Profile entitlement {group_key} must be an array of strings.")
        resolved = resolve_group_entitlement(
            group_key,
            base_values=base_group,
            allowed_patterns=allowed_group,
            team_id=team_id,
            shared_group_suffix=suffix,
        )
        if resolved:
            merged[group_key] = resolved
        else:
            merged.pop(group_key, None)

    return merged


def verify_entitlements_against_profile(
    signed_entitlements: dict[str, Any],
    profile: dict[str, Any] | None,
    *,
    bundle_id: str,
    signed_team_id: str | None = None,
    signed_cert_sha1: str | None = None,
    require_autofill: bool = False,
    expected_shared_group_suffix: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate signed entitlements against an embedded provisioning profile.

    Returns a summary dictionary on success; raises ``EntitlementError`` on any mismatch.
    """
    unresolved = find_unresolved_macros(signed_entitlements)
    if unresolved:
        raise EntitlementError(
            f"Signed entitlements contain unresolved macros: {', '.join(unresolved)}"
        )

    claims_restricted = any(k in signed_entitlements for k in RESTRICTED_KEYS)
    if profile is None:
        if claims_restricted or require_autofill:
            raise EntitlementError(
                f"Bundle {bundle_id} claims restricted entitlements or --require-autofill is set, "
                "but Contents/embedded.provisionprofile is missing."
            )
        return {
            "bundle_id": bundle_id,
            "provisioned": False,
            "autofill": False,
        }

    team_id, expected_app_id, profile_ents = validate_profile_metadata(
        profile, bundle_id=bundle_id, now=now
    )

    signed_app_id = signed_entitlements.get(APP_ID_KEY)
    if signed_app_id != expected_app_id:
        raise EntitlementError(
            f"AMFI mismatch on {bundle_id}: signed {APP_ID_KEY}={signed_app_id!r}, "
            f"expected {expected_app_id!r} from embedded.provisionprofile."
        )

    signed_team_ent = signed_entitlements.get(TEAM_ID_KEY)
    if signed_team_ent != team_id:
        raise EntitlementError(
            f"AMFI mismatch on {bundle_id}: signed {TEAM_ID_KEY}={signed_team_ent!r}, "
            f"expected {team_id!r} from embedded.provisionprofile."
        )

    if signed_team_id is not None and signed_team_id != team_id:
        raise EntitlementError(
            f"Code signature TeamIdentifier={signed_team_id!r} does not match "
            f"embedded.provisionprofile Team ID {team_id!r} on {bundle_id}."
        )

    if signed_cert_sha1 is not None:
        certs = profile.get("DeveloperCertificates") or ()
        approved = {
            sha1(cert).hexdigest().upper()
            for cert in certs
            if isinstance(cert, (bytes, bytearray))
        }
        if approved and signed_cert_sha1.upper() not in approved:
            raise EntitlementError(
                f"AMFI mismatch on {bundle_id}: signing leaf certificate SHA-1 "
                f"{signed_cert_sha1.upper()} is NOT listed in embedded.provisionprofile "
                f"DeveloperCertificates ({sorted(approved)!r}). Refresh the provisioning profile "
                "or sign with an identity present in the profile."
            )

    signed_autofill = signed_entitlements.get(AUTOFILL_ENTITLEMENT) is True
    profile_autofill = profile_ents.get(AUTOFILL_ENTITLEMENT) is True
    if signed_autofill and not profile_autofill:
        raise EntitlementError(
            f"Bundle {bundle_id} claims {AUTOFILL_ENTITLEMENT}=true, "
            "which is NOT authorized by embedded.provisionprofile."
        )
    if require_autofill and not signed_autofill:
        raise EntitlementError(
            f"Bundle {bundle_id} is missing required {AUTOFILL_ENTITLEMENT}=true entitlement."
        )

    expected_suffix = expected_shared_group_suffix or default_shared_group_suffix(bundle_id)
    expected_shared = f"{team_id}.{expected_suffix}"
    resolved_groups: dict[str, list[str]] = {}
    for group_key in (APP_GROUPS_KEY, KEYCHAIN_GROUPS_KEY):
        signed_groups = signed_entitlements.get(group_key)
        allowed_groups = profile_ents.get(group_key)
        if signed_groups is not None:
            if not isinstance(signed_groups, list) or not signed_groups:
                raise EntitlementError(f"Signed {group_key} on {bundle_id} must be a non-empty array.")
            if not isinstance(allowed_groups, list) or not allowed_groups:
                raise EntitlementError(
                    f"Bundle {bundle_id} claims {group_key}={signed_groups!r}, "
                    "which is not authorized by embedded.provisionprofile."
                )
            for item in signed_groups:
                if not isinstance(item, str) or "*" in item:
                    raise EntitlementError(
                        f"Signed {group_key} on {bundle_id} contains invalid/wildcard entry {item!r}."
                    )
                if not pattern_authorizes(item, allowed_groups):
                    raise EntitlementError(
                        f"Signed {group_key} entry {item!r} on {bundle_id} is not authorized by "
                        f"embedded.provisionprofile ({allowed_groups!r})."
                    )
            resolved_groups[group_key] = list(signed_groups)
        elif isinstance(allowed_groups, list) and allowed_groups and pattern_authorizes(
            expected_shared, allowed_groups
        ):
            raise EntitlementError(
                f"Bundle {bundle_id} is missing concrete {group_key} entitlement "
                f"(expected at least {expected_shared!r} authorized by embedded.provisionprofile)."
            )

    return {
        "bundle_id": bundle_id,
        "provisioned": True,
        "team_id": team_id,
        "app_id": signed_app_id,
        "autofill": signed_autofill,
        "app_groups": resolved_groups.get(APP_GROUPS_KEY, []),
        "keychain_groups": resolved_groups.get(KEYCHAIN_GROUPS_KEY, []),
    }


def verify_certificate_in_profile(profile: dict[str, Any], identity: str) -> None:
    """Verify the chosen Keychain signing identity certificate is listed in DeveloperCertificates."""
    if not identity or identity == "-":
        return
    certs = profile.get("DeveloperCertificates") or ()
    approved = {sha1(cert).hexdigest().upper() for cert in certs if isinstance(cert, (bytes, bytearray))}
    if not approved:
        raise EntitlementError("Provisioning profile contains no DeveloperCertificates.")
    matches = find_matching_identity_fingerprints(identity)
    if not matches:
        raise EntitlementError(
            f"Signing identity {identity!r} was not found in local codesigning Keychain identities."
        )
    if not any(fp in approved for fp, _ in matches):
        raise EntitlementError(
            f"Signing identity {identity!r} certificate is NOT authorized by provisioning profile "
            f"(profile Name={profile.get('Name', '<unnamed>')!r})."
        )


def detect_identity_for_profile(profile: dict[str, Any]) -> str | None:
    """Return the Developer ID Application identity label matching profile DeveloperCertificates."""
    certs = profile.get("DeveloperCertificates") or ()
    approved = {sha1(cert).hexdigest().upper() for cert in certs if isinstance(cert, (bytes, bytearray))}
    if not approved:
        return None
    raw = subprocess.check_output(
        ["security", "find-identity", "-v", "-p", "codesigning"],
        stderr=subprocess.PIPE,
        text=True,
    )
    for fingerprint, label in re.findall(r'([A-F0-9]{40})\s+"([^"]+)"', raw):
        if fingerprint.upper() in approved and label.startswith("Developer ID Application:"):
            return label
    return None


def cmd_detect_identity(args: argparse.Namespace) -> int:
    profile = decode_provisioning_profile(args.profile)
    identity = detect_identity_for_profile(profile)
    if not identity:
        return 1
    print(identity)
    return 0


def read_bundle_info(bundle_path: Path) -> dict[str, Any]:
    info_path = bundle_path / "Contents" / "Info.plist"
    if not info_path.is_file():
        raise EntitlementError(f"Info.plist not found in bundle: {bundle_path}")
    return plistlib.loads(info_path.read_bytes())


def cmd_merge(args: argparse.Namespace) -> int:
    base_ents = plistlib.loads(args.base.read_bytes())
    profile = decode_provisioning_profile(args.profile)
    if args.identity:
        verify_certificate_in_profile(profile, args.identity)
    merged = merge_entitlements(
        base_ents,
        profile,
        bundle_id=args.bundle_id,
        shared_group_suffix=args.shared_group_suffix,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(plistlib.dumps(merged, fmt=plistlib.FMT_XML, sort_keys=True))
    return 0


def verify_single_bundle(
    bundle_path: Path,
    *,
    require_autofill: bool,
    expected_shared_group_suffix: str | None,
) -> dict[str, Any]:
    info = read_bundle_info(bundle_path)
    bundle_id = info.get("CFBundleIdentifier")
    if not isinstance(bundle_id, str) or not bundle_id:
        raise EntitlementError(f"Missing CFBundleIdentifier in {bundle_path}/Contents/Info.plist")

    signed_ents = extract_signed_entitlements(bundle_path)
    signed_team = extract_signed_team_id(bundle_path)
    signed_cert = extract_signed_leaf_cert_sha1(bundle_path)
    profile_path = bundle_path / "Contents" / "embedded.provisionprofile"
    profile = decode_provisioning_profile(profile_path) if profile_path.is_file() else None

    return verify_entitlements_against_profile(
        signed_ents,
        profile,
        bundle_id=bundle_id,
        signed_team_id=signed_team,
        signed_cert_sha1=signed_cert,
        require_autofill=require_autofill,
        expected_shared_group_suffix=expected_shared_group_suffix,
    )


def cmd_verify(args: argparse.Namespace) -> int:
    host_summary = verify_single_bundle(
        args.bundle,
        require_autofill=args.require_autofill,
        expected_shared_group_suffix=args.shared_group_suffix,
    )
    if args.appex is not None:
        host_info = read_bundle_info(args.bundle)
        host_bundle_id = host_info["CFBundleIdentifier"]
        appex_summary = verify_single_bundle(
            args.appex,
            require_autofill=args.require_autofill,
            expected_shared_group_suffix=args.shared_group_suffix or host_bundle_id,
        )
        if host_summary["provisioned"] != appex_summary["provisioned"]:
            raise EntitlementError(
                f"Provisioning mismatch: host provisioned={host_summary['provisioned']} "
                f"but appex provisioned={appex_summary['provisioned']}."
            )
        if host_summary["provisioned"]:
            if host_summary["team_id"] != appex_summary["team_id"]:
                raise EntitlementError(
                    f"Team ID mismatch between host ({host_summary['team_id']}) "
                    f"and appex ({appex_summary['team_id']})."
                )
            shared_app_groups = set(host_summary["app_groups"]) & set(appex_summary["app_groups"])
            if not shared_app_groups:
                raise EntitlementError(
                    f"Host app groups {host_summary['app_groups']!r} and appex app groups "
                    f"{appex_summary['app_groups']!r} do not share a common concrete group."
                )
            shared_kc_groups = set(host_summary["keychain_groups"]) & set(appex_summary["keychain_groups"])
            if not shared_kc_groups:
                raise EntitlementError(
                    f"Host keychain groups {host_summary['keychain_groups']!r} and appex keychain groups "
                    f"{appex_summary['keychain_groups']!r} do not share a common concrete group."
                )
            print(
                f"PASS [entitlement-doctor]: host={host_summary['app_id']} "
                f"appex={appex_summary['app_id']} team={host_summary['team_id']} "
                f"shared_groups={sorted(shared_app_groups)} "
                f"shared_keychain={sorted(shared_kc_groups)}"
            )
        else:
            print(
                f"PASS [entitlement-doctor]: AMFI-safe unprovisioned mode verified for "
                f"{host_summary['bundle_id']} + {appex_summary['bundle_id']}."
            )
    else:
        if host_summary["provisioned"]:
            print(
                f"PASS [entitlement-doctor]: bundle={host_summary['app_id']} "
                f"team={host_summary['team_id']} app_groups={host_summary['app_groups']} "
                f"keychain_groups={host_summary['keychain_groups']}"
            )
        else:
            print(
                f"PASS [entitlement-doctor]: AMFI-safe unprovisioned mode verified for "
                f"{host_summary['bundle_id']}."
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    merge_p = sub.add_parser("merge", help="Merge base entitlements with a provisioning profile")
    merge_p.add_argument("--base", type=Path, required=True, help="Base .entitlements plist")
    merge_p.add_argument("--profile", type=Path, required=True, help="macOS .provisionprofile")
    merge_p.add_argument("--bundle-id", required=True, help="Target CFBundleIdentifier")
    merge_p.add_argument(
        "--shared-group-suffix",
        default=None,
        help="Shared group suffix (default: host bundle ID)",
    )
    merge_p.add_argument(
        "--identity",
        default=None,
        help="Optional codesigning identity to verify against profile DeveloperCertificates",
    )
    merge_p.add_argument("--out", type=Path, required=True, help="Output merged .entitlements plist")
    merge_p.set_defaults(func=cmd_merge)

    verify_p = sub.add_parser(
        "verify",
        help="Verify signed entitlements match embedded.provisionprofile (AMFI/AutoFill doctor)",
    )
    verify_p.add_argument("--bundle", type=Path, required=True, help="Path to signed .app or .appex")
    verify_p.add_argument(
        "--appex",
        type=Path,
        default=None,
        help="Optional embedded .appex path to verify shared Team ID and groups against --bundle",
    )
    verify_p.add_argument(
        "--require-autofill",
        action="store_true",
        help="Fail unless AutoFill credential provider entitlement + profile are present and valid",
    )
    verify_p.add_argument(
        "--shared-group-suffix",
        default=None,
        help="Expected shared group suffix (default: host CFBundleIdentifier)",
    )
    verify_p.set_defaults(func=cmd_verify)

    detect_p = sub.add_parser(
        "detect-identity",
        help="Print Developer ID Application identity matching a provisioning profile",
    )
    detect_p.add_argument("--profile", type=Path, required=True, help="macOS .provisionprofile")
    detect_p.set_defaults(func=cmd_detect_identity)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except EntitlementError as exc:
        print(f"FAIL [entitlement-doctor]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
