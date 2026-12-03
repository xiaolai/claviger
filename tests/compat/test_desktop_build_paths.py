from pathlib import Path
from runpy import run_path
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts/package-desktop.py"
contains_build_machine_paths = run_path(str(SCRIPT))["contains_build_machine_paths"]


class DesktopBuildPathTests(unittest.TestCase):
    def test_rejects_build_paths_in_executable_strings(self):
        for encoding in ("ascii", "utf-16-le"):
            for path in (
                "/Users/fixture/dev/src/main.rs",
                "/home/fixture/dev/src/main.rs",
                "/var/folders/fixture/build/main.rs",
                "/private/tmp/workspace/main.rs",
                "/tmp/claviger-source/main.rs",
                "C:\\UsErS\\fixture\\build\\main.rs",
                "C:/USERS/fixture/build/main.rs",
            ):
                with self.subTest(encoding=encoding, path=path):
                    self.assertTrue(contains_build_machine_paths(path.encode(encoding)))

    def test_accepts_mapped_sources_and_vaultwarden_routes(self):
        for path in ("/claviger/sdk/src/main.rs", "/cargo/registry/src/", "/users/confirm"):
            with self.subTest(path=path):
                self.assertFalse(contains_build_machine_paths(path.encode("ascii")))
