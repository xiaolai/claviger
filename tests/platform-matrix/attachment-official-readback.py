import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

configuration, mode = Path(sys.argv[1]), sys.argv[2]
fixture = json.loads(configuration.read_text())
assert fixture["primaryEmail"].endswith("@claviger.invalid") and fixture["url"].startswith("https://localhost:")
expected = b"Claviger synthetic attachment preserved during conditional edit."

with tempfile.TemporaryDirectory(prefix="claviger-apple-mobile-readback.") as scratch:
    root = Path(scratch)
    env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=str(root / "official"),
               NODE_EXTRA_CA_CERTS=fixture["certificate"], CLAVIGER_TEST_MASTER=fixture["password"])
    env.pop("BW_SESSION", None)

    def official(*arguments):
        result = subprocess.run(["bw", *arguments, "--nointeraction"], env=env,
                                text=True, capture_output=True, timeout=45)
        assert result.returncode == 0, f"Official CLI failed at {arguments[0]}."
        return result.stdout.strip()

    official("config", "server", fixture["url"])
    env["BW_SESSION"] = official("login", fixture["primaryEmail"], "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw")
    try:
        items = json.loads(official("list", "items"))
        target, = [item for item in items if item["name"] == "Claviger protected fixture"]
        previous, = [item for item in items if item["name"] == "Claviger conditional note contender"]
        assert len(previous["attachments"]) == 1
        if mode == "uploaded":
            attachment, = target["attachments"]
            assert attachment["fileName"] == "claviger-mobile-upload-proof.bin"
            output = root / "download.bin"
            official("get", "attachment", attachment["id"], "--itemid", target["id"], "--output", str(output))
            assert output.read_bytes() == expected
            print("Official Bitwarden CLI verified the filename, exact bytes and one uploaded attachment.")
        else:
            assert mode == "removed" and not target.get("attachments")
            print("Official Bitwarden CLI confirmed removal and preservation of the existing attachment.")
    finally:
        official("logout")
