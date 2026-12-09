import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


MODULE = Path(__file__).resolve().parents[2] / "extensions" / "legacy-bitwarden" / "package-source.py"
SPEC = importlib.util.spec_from_file_location("browser_source", MODULE)
browser_source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(browser_source)


class BrowserSourceTests(unittest.TestCase):
    def test_create_includes_the_packager_and_supplemental_license_inputs(self):
        upstream = io.BytesIO()
        lockfile = b'{"packages":{}}'
        with tarfile.open(fileobj=upstream, mode="w") as archive:
            entry = tarfile.TarInfo("package-lock.json")
            entry.size = len(lockfile)
            archive.addfile(entry, io.BytesIO(lockfile))
        tar_bytes = upstream.getvalue()
        pins = {"CLAVIGER_CLIENTS_REVISION": "fixture",
                "CLAVIGER_CLIENTS_TAR_SHA256": hashlib.sha256(tar_bytes).hexdigest()}

        def export_fixture(_command, *, stdout, check):
            self.assertTrue(check)
            stdout.write(tar_bytes)

        with tempfile.TemporaryDirectory() as folder, patch.object(browser_source, "browser_pins", return_value=pins):
            root = Path(folder)
            output = root / "source.tar.gz"
            args = SimpleNamespace(archive=output, upstream=root, npm_cache=root, cached_only=True)
            with patch.object(browser_source.subprocess, "run", side_effect=export_fixture):
                browser_source.create(args)
            self.assertEqual(browser_source.verify(output), 0)
            with tarfile.open(output) as source:
                for name in (
                    "browser/package-notices.py",
                    "docs/third-party-notices/aspnetcore/LICENSE.txt",
                    "docs/third-party-notices/ng-select/LICENSE",
                ):
                    with self.subTest(path=name):
                        bundled = source.extractfile(browser_source.ROOT + name).read()
                        if name.startswith("browser/"):
                            expected = (MODULE.parent / name.removeprefix("browser/")).read_bytes()
                        else:
                            expected = (MODULE.parents[2] / name).read_bytes()
                        self.assertEqual(bundled, expected)

    def test_verify_checks_cache_bytes_and_members_against_the_pinned_lockfile(self):
        packages, blobs = {}, {}
        for number, algorithm in enumerate(("sha512", "sha1")):
            payload = f"package {number}".encode()
            digest = hashlib.new(algorithm, payload)
            encoded = base64.b64encode(digest.digest()).decode("ascii")
            hex_digest = digest.hexdigest()
            packages[f"node_modules/example-{number}"] = {
                "resolved": f"https://registry.npmjs.org/example-{number}/-/example.tgz",
                "integrity": f"{algorithm}-{encoded}",
            }
            blobs[f"npm-cache/_cacache/content-v2/{algorithm}/{hex_digest[:2]}/"
                  f"{hex_digest[2:4]}/{hex_digest[4:]}"] = payload

        upstream = io.BytesIO()
        with tarfile.open(fileobj=upstream, mode="w") as archive:
            lock = json.dumps({"packages": packages}).encode()
            entry = tarfile.TarInfo("package-lock.json")
            entry.size = len(lock)
            archive.addfile(entry, io.BytesIO(lock))
        upstream_bytes = upstream.getvalue()
        pins = {"CLAVIGER_CLIENTS_REVISION": "fixture",
                "CLAVIGER_CLIENTS_TAR_SHA256": hashlib.sha256(upstream_bytes).hexdigest()}

        def write_source_archive(destination, cached_files):
            files = {"upstream/bitwarden-clients.tar": upstream_bytes, **cached_files}
            with tarfile.open(destination, mode="w:gz") as archive:
                checksums = {name: browser_source.write_entry(archive, name, value) for name, value in files.items()}
                manifest = {"revision": "fixture", "npmTarballs": len(cached_files), "files": checksums}
                browser_source.write_entry(archive, "source.json", json.dumps(manifest).encode())

        expected_name = next(iter(blobs))
        extra_digest = hashlib.sha1(b"other package").hexdigest()
        extra_name = f"npm-cache/_cacache/content-v2/sha1/{extra_digest[:2]}/{extra_digest[2:4]}/{extra_digest[4:]}"
        replacement = {name: value for name, value in blobs.items() if name != expected_name}
        replacement[extra_name] = b"other package"
        with tempfile.TemporaryDirectory() as folder, patch.object(browser_source, "browser_pins", return_value=pins):
            source = Path(folder) / "source.tar.gz"
            write_source_archive(source, blobs)
            self.assertEqual(browser_source.verify(source), 2)
            for invalid in ({**blobs, expected_name: b"changed package"}, replacement):
                with self.subTest(cache=list(invalid)):
                    write_source_archive(source, invalid)
                    with self.assertRaisesRegex(ValueError, "pinned npm tarballs"):
                        browser_source.verify(source)


if __name__ == "__main__":
    unittest.main()
