#!/usr/bin/env python3
"""Measure native WebKit extension behavior with a disposable loopback site."""
import hashlib
import json
import ssl
from runpy import run_path
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


FIXTURE = Path(__file__).resolve().parent
SOURCE = FIXTURE.with_suffix(".swift")


class LoginPage(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/login", "/replacement", "/frame"):
            self.send_error(404)
            return
        body = b"<!doctype html><title>Claviger capability fixture</title>"
        if self.path != "/frame":
            body += b'<iframe src="/frame"></iframe>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def check_document(results, label, url, *, changed, previous):
    result = results[label]
    expected = {
        "contentURL": url,
        "frameURL": url,
        "injectionURL": url,
        "documentChanged": changed,
        "previousDocumentTarget": previous,
        "wrongDocumentTarget": False,
        "top": True,
        "matchingDocumentId": True,
    }
    if any(result.get(key) != value for key, value in expected.items()):
        raise SystemExit(f"Unexpected browser document targeting in {label}: {result}")


def main():
    passkeys = sys.argv[1:] == ["--passkey"]
    if sys.argv[1:] and not passkeys:
        raise SystemExit("Usage: run.py [--passkey]")
    with tempfile.TemporaryDirectory(prefix="claviger-safari-fill-") as root:
        root = Path(root)
        make_certificate = run_path(str(FIXTURE.parent.parent / "fixtures" / "serve.py"))["make_certificate"]
        ca, cert, key = make_certificate(root)
        der = root / "fixture-ca.der"
        subprocess.run(["openssl", "x509", "-in", ca, "-outform", "DER", "-out", der], check=True)
        probe = root / "probe"
        subprocess.run([
            "xcrun", "swiftc", "-swift-version", "6", "-warnings-as-errors",
            "-parse-as-library", SOURCE, "-o", probe,
        ], check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), LoginPage) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            serving = threading.Thread(target=server.serve_forever, daemon=True)
            serving.start()
            try:
                run = subprocess.run(
                    [probe, FIXTURE, der, str(server.server_port), *(["--passkey"] if passkeys else [])],
                    check=False, capture_output=True, text=True, timeout=30,
                )
            finally:
                server.shutdown()
                serving.join()
        if run.returncode != 0:
            raise SystemExit(run.stderr.strip() or run.stdout.strip() or f"Probe exited {run.returncode}")
        results = {}
        for line in run.stdout.splitlines():
            label, _, payload = line.partition(": ")
            try:
                results[label] = json.loads(payload)
            except json.JSONDecodeError:
                raise SystemExit(f"Missing browser result for {label}: {payload}") from None

        if passkeys:
            capabilities = results.get("passkey capabilities", {})
            if any(capabilities.get(key) is not True for key in ("directMain", "registered", "popupWindow")):
                raise SystemExit(f"Missing WebKit passkey capabilities: {capabilities}")
            if str(capabilities.get("reportedWorld")).lower() != "main" or any(
                results.get(key) is not True for key in ("direct page world", "registered page world")
            ):
                raise SystemExit("The passkey script did not run in the site's JavaScript context.")
            website = results.get("passkey sender", {})
            sender = website.get("sender", {})
            frame = website.get("browserFrame", {})
            origin = f"https://localhost:{server.server_port}"
            if not (
                website.get("documentMatches") is True
                and sender.get("tabBound") is True
                and sender.get("frameId") == 0
                and sender.get("documentId")
                and sender["documentId"] == frame.get("documentId")
                and sender.get("origin") == origin
                and sender.get("url") == frame.get("url") == origin + "/replacement"
            ):
                raise SystemExit(f"Unexpected WebKit website sender: {website}")
            popup = results.get("passkey window sender", {})
            if any(popup.get(key) is not True for key in ("senderIsExtension", "tabBound", "documentBound")):
                raise SystemExit(f"Unexpected WebKit confirmation window sender: {popup}")
        else:
            check_document(results, "original document", "/login", changed=False, previous=False)
            check_document(results, "same document", "/login?changed=1#changed", changed=False, previous=True)
            check_document(results, "same document original URL restored", "/login", changed=False, previous=True)
            check_document(results, "replacement document", "/replacement", changed=True, previous=False)
            navigation_labels = [
                "original document", "same document", "same document original URL restored", "replacement document",
            ]
            if results[navigation_labels[0]]["navigationAvailable"]:
                epochs = [results[label]["navigationEpoch"] for label in navigation_labels]
                if epochs != [0, 2, 4, 0]:
                    raise SystemExit(f"Unexpected same-document navigation epochs: {epochs}")
            for label in ("action popup sender", "direct extension-page sender"):
                result = results[label]
                if not result.get("senderIsExtension") or not result.get("documentBound"):
                    raise SystemExit(f"Could not measure WebKit sender identity in {label}: {result}")
            for label, expected in (
                ("action popup identity challenge", True),
                ("direct page identity challenge", False),
                ("direct page through popup realm identity challenge", False),
            ):
                if results[label] != {"accepted": expected, "attestedPopup": True}:
                    raise SystemExit(f"Unexpected popup identity for {label}: {results[label]}")
            if results["direct page callback replacement"] != {"replaced": False, "sameCallback": True}:
                raise SystemExit("A direct extension page could change the popup's identity callback")
        files = [SOURCE, *sorted(FIXTURE.iterdir())]
        print(json.dumps({
            "runtime": subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip(),
            "probeSHA256": hashlib.sha256(probe.read_bytes()).hexdigest(),
            "sourceSHA256": {
                file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in files if file.is_file()
            },
            "observations": results,
        }, indent=2))


if __name__ == "__main__":
    main()
