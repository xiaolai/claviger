import hashlib
import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest


MODULE = Path(__file__).resolve().parents[2] / "scripts" / "release-checksums.py"
SPEC = importlib.util.spec_from_file_location("release_checksums", MODULE)
release_checksums = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release_checksums)


class ReleaseChecksumsTests(unittest.TestCase):
    def test_manifest_rejects_an_unexpected_or_ambiguous_artifact(self):
        checksum = "a" * 64
        valid = f"{checksum}  Claviger-a.zip\n".encode("ascii")
        self.assertEqual(release_checksums.read_manifest(valid, ["Claviger-a.zip"]),
                         [("Claviger-a.zip", checksum)])
        with self.assertRaisesRegex(ValueError, "expected artifact list"):
            release_checksums.read_manifest(valid, ["Claviger-b.zip"])
        for invalid in (valid + valid, valid.replace(b"Claviger-a.zip", b"../Claviger-a.zip"),
                        valid + valid.replace(b"Claviger-a.zip", b"claviger-a.zip")):
            with self.subTest(manifest=invalid):
                with self.assertRaisesRegex(ValueError, "portable artifact names"):
                    release_checksums.read_manifest(invalid, ["Claviger-a.zip"])

    def test_create_is_order_independent_and_preserves_an_existing_manifest(self):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            directory = Path(folder)
            (directory / "Claviger-b.zip").write_bytes(b"b")
            (directory / "Claviger-a.zip").write_bytes(b"a")
            release_checksums.create(directory, ["Claviger-b.zip", "Claviger-a.zip"])
            manifest = directory / release_checksums.MANIFEST
            expected = "".join(f"{hashlib.sha256(letter.encode()).hexdigest()}  Claviger-{letter}.zip\n"
                               for letter in ("a", "b"))
            self.assertEqual(manifest.read_bytes(), expected.encode("ascii"))
            with self.assertRaises(FileExistsError):
                release_checksums.create(directory, ["Claviger-a.zip"])
            self.assertEqual(manifest.read_bytes(), expected.encode("ascii"))


if __name__ == "__main__":
    unittest.main()
