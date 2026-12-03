#!/usr/bin/env python3
"""Private TLS endpoint and sanitized request recorder for the disposable server."""
import argparse
from html import escape
import http.client
import http.server
import json
import re
from pathlib import Path
import ssl
import sys
import time
from threading import Lock
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 32 * 1024 * 1024
TRACE_LOCK = Lock()
PUBLIC_ROUTES = {
    "/api/accounts/keys", "/api/accounts/prelogin", "/api/accounts/prelogin/password",
    "/api/accounts/profile", "/api/accounts/revision-date", "/api/config", "/api/devices/knowndevice",
    "/api/sync", "/api/sync?excludeDomains=true", "/identity/accounts/prelogin",
    "/identity/accounts/prelogin/password", "/identity/connect/token",
}
FORM = b"""<!doctype html><html lang="en"><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>Claviger fixture sign-in</title></head>
<body><main><h1>Fixture sign-in</h1><form action="/fixture/submitted" method="post">
<label for="username">Username</label><input id="username" name="username" autocomplete="username" required>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button></form></main></body></html>"""
STEP_FORM = b"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<link rel="icon" href="data:,"><title>Two-step fixture sign-in</title></head><body><main>
<form action="/fixture/site-submitted" method="post">
<label for="username">Username</label><input id="username" name="username" autocomplete="username" required>
<button type="submit">Continue</button></form></main>
<script>
const form = document.querySelector("form");
form.addEventListener("submit", (event) => {
  event.preventDefault();
  const username = form.elements.username.value;
  form.innerHTML = '<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required><button type="submit">Sign in</button>';
  if (new URLSearchParams(location.search).has("confirm-username")) {
    const identity = document.createElement("input");
    identity.setAttribute("aria-label", "Account");
    identity.autocomplete = "username";
    identity.value = username;
    identity.readOnly = true;
    form.prepend(identity);
  }
}, { once: true });
</script></body></html>"""
DOCUMENT_STEP_FORM = b"""<!doctype html><meta charset="utf-8"><title>Account</title>
<form action="/fixture/login-document-password" method="post">
<label>Username <input id="username" name="username" autocomplete="username" required></label>
<button type="submit">Continue</button></form>"""
PASSWORD_CHANGE_FORM = b"""<!doctype html><meta charset="utf-8"><title>Change password</title>
<form action="/fixture/site-submitted" method="post">
<label>Current password <input id="old" name="old" type="password" autocomplete="current-password" required></label>
<label>New password <input id="replacement" name="replacement" type="password" autocomplete="new-password" required></label>
<label>Confirm new password <input id="confirmation" name="confirmation" type="password" autocomplete="new-password" required></label>
<button type="submit">Change website password</button></form>"""
WEB_ASSETS = {
    "": ("index.html", "text/html; charset=utf-8"),
    "app.css": ("app.css", "text/css; charset=utf-8"),
    "app.js": ("app.js", "text/javascript; charset=utf-8"),
    "attachment-recovery.js": ("attachment-recovery.js", "text/javascript; charset=utf-8"),
    "claviger_web_crypto.js": ("claviger_web_crypto.js", "text/javascript; charset=utf-8"),
    "claviger_web_crypto_bg.wasm": ("claviger_web_crypto_bg.wasm", "application/wasm"),
}
HOP_HEADERS = {"connection", "content-length", "keep-alive", "proxy-authenticate",
               "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"}


def route_category(path):
    if path.startswith("/fixture/"):
        return "fixture-page"
    if path in {"/identity/accounts/prelogin", "/identity/accounts/prelogin/password",
                "/api/accounts/prelogin", "/api/accounts/prelogin/password"}:
        return "prelogin"
    if path == "/identity/connect/token":
        return "identity-token"
    if path in {"/identity/accounts/register", "/identity/accounts/register/send-verification-email",
                "/identity/accounts/register/finish"}:
        return "fixture-account-registration"
    if path == "/api/devices/knowndevice":
        return "device-probe"
    if path.startswith("/api/devices"):
        return "device"
    if path == "/api/sync":
        return "sync"
    if path in ("/api/config", "/api/accounts/revision-date"):
        return "server-metadata"
    if re.fullmatch(r"/api/ciphers/[a-f0-9-]{36}/attachment/[a-f0-9]{20}", path):
        return "attachment-metadata"
    if re.fullmatch(r"/attachments/[a-f0-9-]{36}/[a-f0-9]{20}", path):
        return "attachment-bytes"
    if re.fullmatch(r"/api/ciphers/[a-f0-9-]{36}/claviger-attachments-v1(?:/[a-f0-9]{20})?", path):
        return "conditional-attachment"
    if path.startswith(("/api/ciphers", "/api/folders", "/api/sends", "/api/collections")):
        return "vault-record"
    if path.startswith(("/api/", "/identity/")):
        return "unknown-api"
    if path.startswith("/notifications/"):
        return "notification"
    return "web-assets"


def emit_trace(record):
    with TRACE_LOCK:
        sys.stdout.write(json.dumps(record) + "\n")
        sys.stdout.flush()


class FixtureServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(15)
            with self.tls.wrap_socket(request, server_side=True) as secured:
                self.finish_request(secured, client_address)
        except (ssl.SSLError, TimeoutError):
            emit_trace({"method": "TLS", "category": "tls-reject", "status": 0, "delivered": False})
        finally:
            self.shutdown_request(request)


class FixtureProxy(http.server.BaseHTTPRequestHandler):
    def reply(self, status, body, content_type="text/html; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for header, value in headers:
            self.send_header(header, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def dispatch(self):
        path = urlsplit(self.path).path
        category = route_category(path)
        status = 500
        delivered = False
        mfa = None
        route = self.path if self.path in PUBLIC_ROUTES else "other"
        try:
            if category == "fixture-page":
                status = self.serve_fixture(path)
                delivered = True
                return
            if self.headers.get("Upgrade"):
                status = 501
                self.reply(status, b"WebSocket relay is outside this fixture.")
                return
            if self.headers.get("Transfer-Encoding"):
                status = 411
                self.reply(status, b"Content-Length required for fixture requests.")
                delivered = True
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= MAX_BODY:
                status = 413
                self.reply(status, b"Fixture request too large.")
                return
            body = self.rfile.read(size)
            if category == "identity-token":
                form = parse_qs(body.decode("utf8", errors="replace"))
                grant = form.get("grant_type", [])
                category = {
                    "password": "identity-password",
                    "refresh_token": "identity-refresh",
                }.get(grant[0], "identity-unknown") if len(grant) == 1 else "identity-unknown"
                if category == "identity-password":
                    mfa = any(name.casefold() == "twofactortoken" for name in form)
            redirect = self.redirect_for(path)
            if redirect is not None:
                status, target = redirect
                self.send_response(status)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()
                delivered = True
                return
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in HOP_HEADERS | {"host", "accept-encoding"}}
            headers["Host"] = f"localhost:{self.server.server_port}"
            headers["X-Forwarded-Proto"] = "https"
            create_fault = None
            lost_item_response = None
            reject_sync = False
            desktop_sync = 0
            if self.command == "GET" and path == "/api/sync":
                with self.server.create_fault_lock:
                    reject_sync = self.server.reject_next_sync
                    self.server.reject_next_sync = False
                    if self.server.desktop_sync_test:
                        self.server.desktop_sync_count += 1
                        desktop_sync = self.server.desktop_sync_count
                if desktop_sync in (2, 3):
                    status = 503 if desktop_sync == 2 else 401
                    category = "fixture-desktop-sync-unavailable" if status == 503 else "fixture-desktop-sync-expired"
                    self.reply(status, b"Disposable desktop sync fault.")
                    delivered = True
                    return
            if self.command == "POST" and path in ("/api/ciphers", "/api/ciphers/create", "/api/ciphers/claviger-create-v1"):
                with self.server.create_fault_lock:
                    create_fault = self.server.create_fault
                    self.server.create_fault = None
                    if path == "/api/ciphers/claviger-create-v1" and self.server.hold_save_acknowledgements:
                        lost_item_response = "fixture-create-response-lost"
            if self.command == "PATCH" and re.fullmatch(r"/api/ciphers/[a-f0-9-]{36}/claviger-edit-v1", path):
                with self.server.create_fault_lock:
                    if self.server.hold_save_acknowledgements:
                        lost_item_response = "fixture-edit-response-lost"
                    if self.server.lose_next_edit_response:
                        lost_item_response = "fixture-edit-response-lost"
                        self.server.lose_next_edit_response -= 1
                    if self.server.fail_next_edit_at_gateway:
                        lost_item_response = "fixture-edit-gateway-error"
                        self.server.fail_next_edit_at_gateway = False
            if create_fault == "drop-before-commit":
                category = "fixture-create-unforwarded"
                status = 0
                self.close_connection = True
                return
            if create_fault in ("reject", "client-reject") or reject_sync:
                status = 422 if create_fault == "client-reject" else 503
                category = "fixture-sync-rejected" if reject_sync else "fixture-create-request-rejected"
                self.reply(status, b"Disposable request rejected before upstream.")
                delivered = True
                return
            connection = http.client.HTTPConnection("127.0.0.1", self.server.backend_port, timeout=20)
            try:
                connection.request(self.command, self.path, body, headers)
                response = connection.getresponse()
                payload = response.read()
                status = response.status
                if desktop_sync == 4 and status == 200:
                    result = json.loads(payload)
                    cipher_names = [name for name in result if name.lower() == "ciphers"]
                    if len(cipher_names) != 1 or not result[cipher_names[0]]:
                        raise ValueError("Expected a populated disposable vault.")
                    result[cipher_names[0]] = []
                    payload = json.dumps(result).encode()
                    category = "fixture-desktop-sync-empty"
                if desktop_sync == 5 and status == 200:
                    time.sleep(1.5)
                    category = "fixture-desktop-sync-delayed"
                if desktop_sync == 7 and status == 200:
                    result = json.loads(payload)
                    profile = next(value for name, value in result.items() if name.lower() == "profile")
                    stamp = next(name for name in profile if name.lower() == "securitystamp")
                    profile[stamp] = "changed-fixture-security-stamp"
                    payload = json.dumps(result).encode()
                    category = "fixture-desktop-sync-revoked"
                if (200 <= status < 300 and self.command == "PATCH"
                        and re.fullmatch(r"/api/ciphers/[a-f0-9-]{36}/claviger-lifecycle-v1", path)):
                    with self.server.create_fault_lock:
                        if self.server.lose_next_lifecycle_response:
                            lost_item_response = "fixture-lifecycle-response-lost"
                            self.server.lose_next_lifecycle_response = False
                if category == "conditional-attachment" and 200 <= status < 300 and self.command in {"POST", "DELETE"}:
                    with self.server.create_fault_lock:
                        if self.server.lose_next_attachment_response or self.server.hold_attachment_responses:
                            lost_item_response = "fixture-attachment-response-lost"
                            self.server.lose_next_attachment_response = False
                if lost_item_response and 200 <= status < 300:
                    category = lost_item_response
                    if category == "fixture-edit-gateway-error":
                        status = 502
                        self.reply(status, b"Disposable gateway lost the committed edit reply.")
                        delivered = True
                        return
                    self.close_connection = True
                    return
                if create_fault == "committed-error" and 200 <= status < 300:
                    status = 400
                    category = "fixture-create-committed-error"
                    self.reply(status, b"Disposable error after a committed create.")
                    delivered = True
                    return
                if create_fault in ("drop", "drop-and-reject-sync", "drop-and-drop-replay") and 200 <= status < 300:
                    if create_fault == "drop-and-reject-sync":
                        with self.server.create_fault_lock:
                            self.server.reject_next_sync = True
                    if create_fault == "drop-and-drop-replay":
                        with self.server.create_fault_lock:
                            self.server.create_fault = "drop"
                    category = "fixture-create-response-lost"
                    self.close_connection = True
                    return
                self.send_response(status)
                for name, value in response.getheaders():
                    if name.lower() not in HOP_HEADERS:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)
                delivered = True
            finally:
                connection.close()
        except (OSError, ValueError, http.client.HTTPException):
            if status == 500:
                status = 502
                self.reply(status, b"Fixture service unavailable.")
        finally:
            receipt = {"method": self.command, "category": category, "route": route,
                       "status": status, "delivered": delivered}
            if mfa is not None:
                receipt["mfa"] = mfa
            if category in {"attachment-metadata", "attachment-bytes"}:
                receipt["bearer"] = self.headers.get("Authorization", "").startswith("Bearer ")
            emit_trace(receipt)

    def redirect_for(self, path):
        if path == self.server.redirect_route:
            return self.server.redirect_status, self.server.redirect_target
        if self.server.allow_test_redirect and path in {"/api/config", "/identity/connect/token", "/api/sync"}:
            marker = self.headers.get("X-Claviger-Redirect", "")
            modes = {"302-same": (302, "localhost"), "302-cross": (302, "127.0.0.1"),
                     "307-same": (307, "localhost"), "307-cross": (307, "127.0.0.1")}
            if marker in modes:
                status, host = modes[marker]
                return status, f"https://{host}:{self.server.server_port}/fixture/redirect-target"
        return None

    def serve_fixture(self, path):
        prefix = "/fixture/claviger/"
        if path.startswith(prefix):
            asset = WEB_ASSETS.get(path[len(prefix):])
            if self.server.web_build is None or asset is None:
                self.reply(404, b"Unknown Web Vault fixture asset.")
                return 404
            if self.command not in {"GET", "HEAD"}:
                self.reply(405, b"The Web Vault fixture serves read-only assets.")
                return 405
            filename, content_type = asset
            self.reply(200, (self.server.web_build / filename).read_bytes(), content_type, (
                ("Content-Security-Policy", "frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
            ))
            return 200
        faults = {"/fixture/fault/lost-create-response": "drop", "/fixture/fault/reject-create": "reject",
                  "/fixture/fault/lost-create-and-replay-responses": "drop-and-drop-replay",
                  "/fixture/fault/drop-create-before-commit": "drop-before-commit",
                  "/fixture/fault/lost-create-and-next-sync": "drop-and-reject-sync",
                  "/fixture/fault/reject-create-validation": "client-reject",
                  "/fixture/fault/create-committed-error": "committed-error"}
        if path in faults and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.create_fault = faults[path]
            self.reply(204, b"")
            return 204
        acknowledgements = {"/fixture/fault/hold-save-acknowledgements": True,
                            "/fixture/fault/restore-save-acknowledgements": False}
        if path in acknowledgements and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.hold_save_acknowledgements = acknowledgements[path]
            self.reply(204, b"")
            return 204
        edit_faults = {"/fixture/fault/lost-edit-response": 1, "/fixture/fault/lost-edit-and-replay-responses": 2}
        if path in edit_faults and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.lose_next_edit_response = edit_faults[path]
            self.reply(204, b"")
            return 204
        if path == "/fixture/fault/gateway-edit-error" and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.fail_next_edit_at_gateway = True
            self.reply(204, b"")
            return 204
        if path == "/fixture/fault/lost-lifecycle-response" and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.lose_next_lifecycle_response = True
            self.reply(204, b"")
            return 204
        if path == "/fixture/fault/lost-attachment-response" and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.lose_next_attachment_response = True
            self.reply(204, b"")
            return 204
        if path in {"/fixture/fault/hold-attachment-responses", "/fixture/fault/release-attachment-responses"} \
                and self.command == "POST" and self.server.allow_test_write_fault:
            with self.server.create_fault_lock:
                self.server.hold_attachment_responses = path.endswith("hold-attachment-responses")
            self.reply(204, b"")
            return 204
        if path == "/fixture/submitted":
            self.reply(204, b"")
            return 204
        if path == "/fixture/site-submitted" and self.command == "POST":
            self.reply(200, b"<!doctype html><title>Signed in</title><h1>Fixture sign-in submitted.</h1>")
            return 200
        if path == "/fixture/iframe":
            page = ('<!doctype html><link rel="icon" href="data:,">'
                    f'<iframe title="Fixture frame" src="https://127.0.0.1:{self.server.server_port}/fixture/fill"></iframe>')
            self.reply(200, page.encode())
            return 200
        if path == "/fixture/login-steps" and self.command == "GET":
            self.reply(200, STEP_FORM)
            return 200
        if path == "/fixture/login-document" and self.command == "GET":
            self.reply(200, DOCUMENT_STEP_FORM)
            return 200
        if path == "/fixture/change-password" and self.command == "GET":
            self.reply(200, PASSWORD_CHANGE_FORM)
            return 200
        if path == "/fixture/login-document-password" and self.command == "POST":
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048:
                self.reply(400, b"Invalid fixture account.")
                return 400
            fields = parse_qs(self.rfile.read(size).decode("utf-8", errors="replace"))
            names = fields.get("username", [])
            if len(names) != 1 or len(names[0].encode()) > 256:
                self.reply(400, b"Invalid fixture account.")
                return 400
            page = ('<!doctype html><meta charset="utf-8"><title>Password</title>'
                    '<form action="/fixture/site-submitted" method="post">'
                    '<label>Account <input readonly name="username" autocomplete="username" '
                    f'value="{escape(names[0], quote=True)}"></label>'
                    '<label>Password <input id="password" name="password" type="password" '
                    'autocomplete="current-password" required></label>'
                    '<button type="submit">Sign in</button></form>')
            self.reply(200, page.encode())
            return 200
        if path in {"/fixture/fill", "/fixture/protected", "/fixture/wrong"}:
            self.reply(200, FORM)
            return 200
        self.reply(404, b"Unknown fixture page.")
        return 404

    def log_message(self, *_args):
        pass

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = dispatch


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--backend-port", type=int, required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--redirect-route", choices=["/identity/connect/token", "/api/sync"])
    parser.add_argument("--redirect-status", type=int, choices=[302, 307], default=307)
    parser.add_argument("--redirect-mode", choices=["same-origin", "cross-origin"], default="cross-origin")
    parser.add_argument("--allow-test-redirect-header", action="store_true")
    parser.add_argument("--allow-test-write-fault", action="store_true")
    parser.add_argument("--desktop-sync-test", action="store_true")
    parser.add_argument("--web-build", type=Path)
    args = parser.parse_args()
    with FixtureServer(("127.0.0.1", args.port), FixtureProxy) as server:
        server.backend_port = args.backend_port
        server.web_build = args.web_build
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(args.certificate, args.key)
        host = "localhost" if args.redirect_mode == "same-origin" else "127.0.0.1"
        server.allow_test_redirect = args.allow_test_redirect_header
        server.allow_test_write_fault = args.allow_test_write_fault
        server.create_fault_lock = Lock()
        server.create_fault = None
        server.hold_save_acknowledgements = False
        server.lose_next_edit_response = 0
        server.fail_next_edit_at_gateway = False
        server.lose_next_lifecycle_response = False
        server.lose_next_attachment_response = False
        server.hold_attachment_responses = False
        server.reject_next_sync = False
        server.desktop_sync_test = args.desktop_sync_test
        server.desktop_sync_count = 0
        server.redirect_route = args.redirect_route
        server.redirect_status = args.redirect_status
        server.redirect_target = f"https://{host}:{args.port}/fixture/redirect-target"
        server.tls = tls
        server.serve_forever()


if __name__ == "__main__":
    main()
