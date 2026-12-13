from datetime import datetime, timedelta, timezone
from hashlib import sha1
from pathlib import Path
import plistlib
from runpy import run_path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
MOD = run_path(str(REPO_ROOT / "scripts/macos-entitlements.py"))

EntitlementError = MOD["EntitlementError"]
merge_entitlements = MOD["merge_entitlements"]
verify_entitlements_against_profile = MOD["verify_entitlements_against_profile"]

HOST_ENTITLEMENTS = REPO_ROOT / "apps/apple/CredentialProvider/Support/Host.entitlements"
PROVIDER_ENTITLEMENTS = REPO_ROOT / "apps/apple/CredentialProvider/Support/Provider.entitlements"

TEAM = "TEAM123456"
NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def make_profile(
    *,
    bundle_id: str,
    team_id: str = TEAM,
    platform: list[str] | None = None,
    expired: bool = False,
    autofill: bool = True,
    app_groups: list[str] | None = None,
    keychain_groups: list[str] | None = None,
    certs: list[bytes] | None = None,
) -> dict:
    entitlements: dict = {
        "com.apple.application-identifier": f"{team_id}.{bundle_id}",
        "com.apple.developer.team-identifier": team_id,
    }
    if autofill:
        entitlements[
            "com.apple.developer.authentication-services.autofill-credential-provider"
        ] = True
    if app_groups is not None:
        entitlements["com.apple.security.application-groups"] = app_groups
    if keychain_groups is not None:
        entitlements["keychain-access-groups"] = keychain_groups
    delta = timedelta(days=-1) if expired else timedelta(days=365)
    result = {
        "Name": f"Mac Team Direct Provisioning Profile: {bundle_id}",
        "Platform": ["OSX"] if platform is None else platform,
        "ExpirationDate": NOW + delta,
        "Entitlements": entitlements,
    }
    if certs is not None:
        result["DeveloperCertificates"] = certs
    return result


class MacOSEntitlementMergeAndVerifyTests(unittest.TestCase):
    def test_merge_host_and_provider_repo_entitlements_with_wildcard_profiles(self):
        host_base = plistlib.loads(HOST_ENTITLEMENTS.read_bytes())
        provider_base = plistlib.loads(PROVIDER_ENTITLEMENTS.read_bytes())

        host_profile = make_profile(
            bundle_id="pro.claviger.macos",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
        )
        provider_profile = make_profile(
            bundle_id="pro.claviger.macos.autofill",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
        )

        merged_host = merge_entitlements(
            host_base,
            host_profile,
            bundle_id="pro.claviger.macos",
            shared_group_suffix="pro.claviger.macos",
            now=NOW,
        )
        merged_provider = merge_entitlements(
            provider_base,
            provider_profile,
            bundle_id="pro.claviger.macos.autofill",
            shared_group_suffix="pro.claviger.macos",
            now=NOW,
        )

        self.assertEqual(merged_host["com.apple.application-identifier"], f"{TEAM}.pro.claviger.macos")
        self.assertEqual(merged_host["com.apple.developer.team-identifier"], TEAM)
        self.assertEqual(
            merged_host["com.apple.security.application-groups"],
            [f"{TEAM}.pro.claviger.macos"],
        )
        self.assertEqual(
            merged_host["keychain-access-groups"],
            [f"{TEAM}.pro.claviger.macos"],
        )
        self.assertTrue(
            merged_host["com.apple.developer.authentication-services.autofill-credential-provider"]
        )

        self.assertEqual(
            merged_provider["com.apple.application-identifier"],
            f"{TEAM}.pro.claviger.macos.autofill",
        )
        self.assertEqual(merged_provider["com.apple.developer.team-identifier"], TEAM)
        self.assertTrue(merged_provider["com.apple.security.app-sandbox"])
        self.assertTrue(merged_provider["com.apple.security.network.client"])
        self.assertEqual(
            merged_provider["com.apple.security.application-groups"],
            [f"{TEAM}.pro.claviger.macos"],
        )
        self.assertEqual(
            merged_provider["keychain-access-groups"],
            [f"{TEAM}.pro.claviger.macos"],
        )

        host_summary = verify_entitlements_against_profile(
            merged_host,
            host_profile,
            bundle_id="pro.claviger.macos",
            signed_team_id=TEAM,
            require_autofill=True,
            expected_shared_group_suffix="pro.claviger.macos",
            now=NOW,
        )
        provider_summary = verify_entitlements_against_profile(
            merged_provider,
            provider_profile,
            bundle_id="pro.claviger.macos.autofill",
            signed_team_id=TEAM,
            require_autofill=True,
            expected_shared_group_suffix="pro.claviger.macos",
            now=NOW,
        )
        self.assertEqual(host_summary["app_groups"], provider_summary["app_groups"])
        self.assertEqual(host_summary["keychain_groups"], provider_summary["keychain_groups"])

    def test_merge_derives_concrete_groups_when_base_omits_them(self):
        minimal_base = {
            "com.apple.developer.authentication-services.autofill-credential-provider": True,
            "com.apple.security.app-sandbox": True,
        }
        profile = make_profile(
            bundle_id="pro.claviger.macos.autofill",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
        )
        merged = merge_entitlements(
            minimal_base,
            profile,
            bundle_id="pro.claviger.macos.autofill",
            now=NOW,
        )
        self.assertEqual(
            merged["com.apple.security.application-groups"],
            [f"{TEAM}.pro.claviger.macos"],
        )
        self.assertEqual(
            merged["keychain-access-groups"],
            [f"{TEAM}.pro.claviger.macos"],
        )

    def test_merge_supports_explicit_non_wildcard_profile_groups(self):
        minimal_base = {
            "com.apple.developer.authentication-services.autofill-credential-provider": True,
        }
        profile = make_profile(
            bundle_id="pro.claviger.macos",
            app_groups=[f"{TEAM}.pro.claviger.app"],
            keychain_groups=[f"{TEAM}.pro.claviger.app"],
        )
        merged = merge_entitlements(
            minimal_base,
            profile,
            bundle_id="pro.claviger.macos",
            now=NOW,
        )
        self.assertEqual(
            merged["com.apple.security.application-groups"],
            [f"{TEAM}.pro.claviger.app"],
        )
        self.assertEqual(
            merged["keychain-access-groups"],
            [f"{TEAM}.pro.claviger.app"],
        )

    def test_verify_rejects_v101_missing_identity_entitlements_bug(self):
        # Exact v1.0.1 broken entitlement set that caused AMFI POSIX 163 launch failure.
        broken_v101_ents = {
            "com.apple.developer.authentication-services.autofill-credential-provider": True,
            "com.apple.security.app-sandbox": True,
        }
        profile = make_profile(
            bundle_id="pro.claviger.macos",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
        )
        with self.assertRaisesRegex(EntitlementError, "com.apple.application-identifier"):
            verify_entitlements_against_profile(
                broken_v101_ents,
                profile,
                bundle_id="pro.claviger.macos",
                signed_team_id=TEAM,
                require_autofill=True,
                now=NOW,
            )

    def test_verify_rejects_wildcard_leak_and_unresolved_macros(self):
        profile = make_profile(
            bundle_id="pro.claviger.macos",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
        )
        wildcard_ents = {
            "com.apple.application-identifier": f"{TEAM}.pro.claviger.macos",
            "com.apple.developer.team-identifier": TEAM,
            "com.apple.developer.authentication-services.autofill-credential-provider": True,
            "com.apple.security.application-groups": [f"{TEAM}.*"],
            "keychain-access-groups": [f"{TEAM}.pro.claviger.macos"],
        }
        with self.assertRaisesRegex(EntitlementError, "wildcard"):
            verify_entitlements_against_profile(
                wildcard_ents, profile, bundle_id="pro.claviger.macos", now=NOW
            )

        macro_ents = {
            "com.apple.application-identifier": f"{TEAM}.pro.claviger.macos",
            "com.apple.developer.team-identifier": TEAM,
            "com.apple.security.application-groups": ["$(TeamIdentifierPrefix)pro.claviger.macos"],
        }
        with self.assertRaisesRegex(EntitlementError, "unresolved macros"):
            verify_entitlements_against_profile(
                macro_ents, profile, bundle_id="pro.claviger.macos", now=NOW
            )

    def test_verify_rejects_team_mismatch_and_expired_or_non_osx_profile(self):
        profile = make_profile(
            bundle_id="pro.claviger.macos",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
        )
        valid_ents = merge_entitlements(
            plistlib.loads(HOST_ENTITLEMENTS.read_bytes()),
            profile,
            bundle_id="pro.claviger.macos",
            now=NOW,
        )
        with self.assertRaisesRegex(EntitlementError, "TeamIdentifier"):
            verify_entitlements_against_profile(
                valid_ents,
                profile,
                bundle_id="pro.claviger.macos",
                signed_team_id="OTHER99999",
                now=NOW,
            )

        expired_profile = make_profile(bundle_id="pro.claviger.macos", expired=True)
        with self.assertRaisesRegex(EntitlementError, "expired"):
            verify_entitlements_against_profile(
                valid_ents, expired_profile, bundle_id="pro.claviger.macos", now=NOW
            )

        ios_profile = make_profile(bundle_id="pro.claviger.macos", platform=["iOS"])
        with self.assertRaisesRegex(EntitlementError, "OSX"):
            verify_entitlements_against_profile(
                valid_ents, ios_profile, bundle_id="pro.claviger.macos", now=NOW
            )

    def test_verify_rejects_leaf_cert_not_in_profile_developer_certificates(self):
        cert_a = b"synthetic-developer-id-cert-A"
        cert_b = b"synthetic-developer-id-cert-B"
        sha1_a = sha1(cert_a).hexdigest().upper()
        sha1_b = sha1(cert_b).hexdigest().upper()
        profile = make_profile(
            bundle_id="pro.claviger.macos",
            app_groups=[f"{TEAM}.*"],
            keychain_groups=[f"{TEAM}.*"],
            certs=[cert_a],
        )
        valid_ents = merge_entitlements(
            plistlib.loads(HOST_ENTITLEMENTS.read_bytes()),
            profile,
            bundle_id="pro.claviger.macos",
            now=NOW,
        )
        summary = verify_entitlements_against_profile(
            valid_ents,
            profile,
            bundle_id="pro.claviger.macos",
            signed_team_id=TEAM,
            signed_cert_sha1=sha1_a,
            now=NOW,
        )
        self.assertTrue(summary["provisioned"])

        with self.assertRaisesRegex(EntitlementError, "DeveloperCertificates"):
            verify_entitlements_against_profile(
                valid_ents,
                profile,
                bundle_id="pro.claviger.macos",
                signed_team_id=TEAM,
                signed_cert_sha1=sha1_b,
                now=NOW,
            )

    def test_verify_unprovisioned_fallback_and_require_autofill_gate(self):
        res = verify_entitlements_against_profile(
            {},
            None,
            bundle_id="pro.claviger.macos",
            require_autofill=False,
            now=NOW,
        )
        self.assertFalse(res["provisioned"])

        with self.assertRaisesRegex(EntitlementError, "embedded.provisionprofile is missing"):
            verify_entitlements_against_profile(
                {},
                None,
                bundle_id="pro.claviger.macos",
                require_autofill=True,
                now=NOW,
            )

        with self.assertRaisesRegex(EntitlementError, "embedded.provisionprofile is missing"):
            verify_entitlements_against_profile(
                {"com.apple.developer.authentication-services.autofill-credential-provider": True},
                None,
                bundle_id="pro.claviger.macos",
                require_autofill=False,
                now=NOW,
            )


if __name__ == "__main__":
    unittest.main()
