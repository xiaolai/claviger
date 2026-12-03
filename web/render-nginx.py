#!/usr/bin/env python3
"""Render the Claviger Web Vault HTTPS gateway."""

import argparse
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*")


CAPABILITIES = r"""
        location = /claviger-capabilities.json {
            if ($request_method != GET) { return 405; }
            if ($request_uri != /claviger-capabilities.json) { return 404; }
            default_type application/json;
            return 200 '@CAPABILITIES@';
        }
"""

ITEM_ROUTE = r"""
        location ~ "^/api/ciphers/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}/claviger-@ROUTE@-v1$" {
            if ($request_method !~ "^(GET|PATCH)$") { return 405; }
            if ($request_uri != $uri) { return 404; }
            if ($http_authorization !~ "^Bearer [!-~]+$") { return 401; }
            client_max_body_size 16k;
            proxy_next_upstream off;
            proxy_pass @UPSTREAM@;
        }
"""

CREATE_ROUTE = r"""
        location = /api/ciphers/claviger-create-v1 {
            if ($request_method != POST) { return 405; }
            if ($request_uri != $uri) { return 404; }
            if ($http_authorization !~ "^Bearer [!-~]+$") { return 401; }
            if ($http_content_type != "application/json") { return 415; }
            client_max_body_size 32k;
            proxy_next_upstream off;
            proxy_pass @UPSTREAM@/api/ciphers/claviger-create-v1;
        }
"""


SERVER_CONFIG_ROUTE = r"""
        location = /api/config {
            if ($request_method != GET) { return 405; }
            if ($request_uri != /api/config) { return 404; }
            if ($http_authorization != "") { return 400; }
            proxy_pass @UPSTREAM@/api/config;
        }
"""


ATTACHMENT_ROUTES = r"""
        location ~ "^/api/ciphers/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}/claviger-attachments-v1$" {
            if ($request_method !~ "^(GET|POST)$") { return 405; }
            if ($request_uri != $uri) { return 404; }
            if ($http_authorization !~ "^Bearer [!-~]+$") { return 401; }
            if ($claviger_attachment_content_type = denied) { return 415; }
            client_max_body_size 17m;
            proxy_next_upstream off;
            proxy_pass @UPSTREAM@;
        }
        location ~ "^/api/ciphers/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}/claviger-attachments-v1/[a-f0-9]{20}$" {
            if ($request_method != DELETE) { return 405; }
            if ($request_uri != $uri) { return 404; }
            if ($http_authorization !~ "^Bearer [!-~]+$") { return 401; }
            if ($http_content_type != "application/json") { return 415; }
            client_max_body_size 4k;
            proxy_next_upstream off;
            proxy_pass @UPSTREAM@;
        }
    """


def endpoint(value, scheme):
    parsed = urlsplit(value)
    if (parsed.scheme != scheme or not parsed.hostname or len(parsed.hostname) > 253
            or not HOST.fullmatch(parsed.hostname) or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or parsed.fragment or parsed.port == 0):
        raise ValueError(f"Use a plain {scheme} origin with a DNS hostname or IPv4 address.")
    authority = parsed.hostname if parsed.port is None else f"{parsed.hostname}:{parsed.port}"
    if parsed.netloc.lower() != authority:
        raise ValueError("Use a canonical authority.")
    if scheme == "https" and parsed.port == 443:
        raise ValueError("Omit port 443 from the HTTPS origin.")
    return parsed.hostname, authority


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="Public HTTPS origin")
    parser.add_argument("--upstream", required=True, help="Vaultwarden HTTP or HTTPS origin on the private network")
    parser.add_argument("--upstream-origin", help="Vaultwarden's canonical HTTPS origin, required for an HTTPS upstream")
    parser.add_argument("--conditional-edits", action="store_true", help="Enable the patched Vaultwarden edit route")
    parser.add_argument("--lifecycle", action="store_true", help="Enable the patched Vaultwarden Archive and Trash route")
    parser.add_argument("--personal-creates", action="store_true", help="Enable the patched Vaultwarden personal create route")
    parser.add_argument("--attachment-writes", action="store_true", help="Enable conditional attachment uploads and removals")
    args = parser.parse_args()
    try:
        host, origin = endpoint(args.origin, "https")
        scheme = "https" if args.upstream.startswith("https://") else "http"
        _, upstream = endpoint(args.upstream, scheme)
        upstream_host, upstream_authority = endpoint(args.upstream_origin or args.origin, "https")
        if scheme == "https" and not args.upstream_origin:
            raise ValueError("Supply --upstream-origin for TLS hostname verification.")
    except ValueError as error:
        parser.error(str(error))
    template = Path(__file__).with_name("nginx.conf.in").read_text()
    capabilities = {}
    if upstream_authority != origin:
        capabilities["attachmentOrigin"] = f"https://{upstream_authority}"
    routes = []
    for enabled, flag, route in (
        (args.conditional_edits, "conditionalEdits", "edit"),
        (args.lifecycle, "lifecycle", "lifecycle"),
    ):
        if enabled:
            capabilities[flag] = True
            routes.append(ITEM_ROUTE.replace("@ROUTE@", route))
    if args.personal_creates:
        capabilities["personalCreates"] = True
        routes.append(CREATE_ROUTE)
    if args.conditional_edits or args.attachment_writes:
        routes.append(SERVER_CONFIG_ROUTE)
    if args.attachment_writes:
        capabilities["attachmentWrites"] = True
        routes.append(ATTACHMENT_ROUTES)
    settings = CAPABILITIES.replace("@CAPABILITIES@", json.dumps(capabilities, separators=(",", ":"))) if capabilities else ""
    template = template.replace("@CONDITIONAL_EDITS@", settings + "".join(routes))
    upstream_tls = ""
    if scheme == "https":
        upstream_tls = f"""        proxy_ssl_server_name on;
        proxy_ssl_name {upstream_host};
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 3;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;"""
    print(template.replace("@ORIGIN_HOST@", host).replace("@ORIGIN_AUTHORITY@", origin)
          .replace("@UPSTREAM_AUTHORITY@", upstream_authority).replace("@UPSTREAM_TLS@", upstream_tls)
          .replace("@UPSTREAM@", f"{scheme}://{upstream}"), end="")


if __name__ == "__main__":
    main()
