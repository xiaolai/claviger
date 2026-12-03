import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from check_receipts import ALL_APPS, REQUIRED, deployment_identity, native_revision, validate


class PilotReceiptsTests(unittest.TestCase):
    def setUp(self):
        self.artifacts = {
            surface: {
                "fixture": {"revision": "a" * 64, "artifact": f"{index:064x}"},
                "production": {"revision": "a" * 64, "artifact": f"{index+10:064x}"},
            }
            for index, surface in enumerate(sorted(ALL_APPS))
        }
        deployment = deployment_identity(self.artifacts)
        self.receipts = [{
            "feature": feature, "surface": surface, "result": "pass",
            "variant": "deployment" if surface == "production" else "fixture",
            **(deployment if surface == "production" else self.artifacts[surface]["fixture"]),
            "environment": "unit-test",
            "evidence": "synthetic evidence entry",
        } for feature, surfaces in REQUIRED.items() for surface in surfaces]

    def test_valid_fixture_is_complete(self):
        self.assertEqual(validate(self.receipts, self.artifacts), [])

    def test_production_receipt_is_required(self):
        incomplete = [receipt for receipt in self.receipts if receipt["feature"] != "M11"]
        self.assertEqual(validate(incomplete, self.artifacts), ["M11/production: missing receipt."])

    def test_replaced_source_cannot_use_same_receipt(self):
        receipt = self.receipts[0]
        receipt["revision"] = "b" * 64
        self.assertEqual(validate(self.receipts, self.artifacts),
                         ["M01/macos: evidence does not match the nominated artifact."])

    def test_replaced_production_build_requires_new_production_receipt(self):
        self.artifacts["edge"]["production"]["artifact"] = "a" * 64
        self.assertEqual(validate(self.receipts, self.artifacts),
                         ["M11/production: evidence does not match the nominated artifact."])

    def test_fixture_build_must_correspond_to_the_production_source(self):
        self.artifacts["edge"]["fixture"]["revision"] = "b" * 64
        self.assertEqual(validate(self.receipts, self.artifacts),
                         ["Expected fixture and production artifact digests with the same source revision on each surface."])

    def test_native_revision_includes_linker_inputs(self):
        with TemporaryDirectory() as directory:
            bundle = Path(directory)
            resources = bundle / "Contents" / "Resources"
            resources.mkdir(parents=True)
            (resources / "source.sha256").write_text("same source manifest")
            archives = resources / "native-archives.sha256"
            archives.write_text("first archive manifest")
            first_revision = native_revision(bundle)
            archives.write_text("changed archive manifest")
            self.assertNotEqual(first_revision, native_revision(bundle))

    def test_failed_duplicate_or_replaced_build_cannot_be_promoted(self):
        receipt = self.receipts[0]
        receipt.update(result="fail", artifact="previous-build")
        self.receipts.append(receipt)
        self.assertEqual(len(validate(self.receipts, self.artifacts)), 3)
