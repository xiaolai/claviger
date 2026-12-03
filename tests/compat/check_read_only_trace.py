#!/usr/bin/env python3
"""Check an artifact's isolated fixture traffic for vault mutations."""
import argparse
from collections import Counter
import json
from pathlib import Path

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
READ_ONLY_POSTS = {"prelogin", "identity-password", "identity-refresh", "device-probe"}
IGNORED_CATEGORIES = {"fixture-page"}


def verify(records, allowed_routes=None, required_flows=()):
    violations = Counter()
    successful_syncs = 0
    successful_auth = 0
    flows = set()
    for record in records:
        method = record["method"]
        category = record["category"]
        status = record["status"]
        if category in IGNORED_CATEGORIES or (method == "TLS" and category == "tls-reject"):
            continue
        delivered = record.get("delivered", True)
        if delivered and method == "POST" and category == "prelogin" and status == 200:
            flows.add("prelogin")
        if delivered and method == "POST" and category == "identity-password" and record.get("mfa") and status == 200:
            flows.add("mfa")
        if delivered and method == "POST" and category == "identity-refresh" and status == 200:
            flows.add("refresh")
        if category == "sync" and method == "GET" and status == 200 and delivered:
            successful_syncs += 1
        if category in {"identity-password", "identity-refresh"} and status == 200 and delivered:
            successful_auth += 1
        operation_forbidden = method not in SAFE_METHODS and (method != "POST" or category not in READ_ONLY_POSTS)
        route_forbidden = allowed_routes is not None and record.get("route") not in allowed_routes.get(method, ())
        if operation_forbidden or route_forbidden:
            violations[(method, category)] += 1
    for flow in set(required_flows) - flows:
        violations[("missing", flow)] += 1
    return successful_auth, successful_syncs, violations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("trace", type=Path)
    parser.add_argument("--start-line", type=int, default=1)
    parser.add_argument("--allowed-routes", type=Path, required=True)
    parser.add_argument("--require", choices=["prelogin", "mfa", "refresh"], action="append", default=[])
    args = parser.parse_args()
    if args.start_line < 1:
        parser.error("--start-line must be at least 1")
    allowed_routes = json.loads(args.allowed_routes.read_text())
    if not isinstance(allowed_routes, dict) or not all(
        isinstance(routes, list) and all(isinstance(route, str) and route.startswith("/") for route in routes)
        for routes in allowed_routes.values()
    ):
        parser.error("Expected a method-to-path-list operation inventory.")
    with args.trace.open() as trace:
        records = (json.loads(line) for number, line in enumerate(trace, start=1) if number >= args.start_line)
        auth, syncs, violations = verify(records, allowed_routes, args.require)
    for (method, category), count in sorted(violations.items()):
        print(f"Unexpected request: {method} {category} ({count})")
    print(f"Successful auth: {auth}. Successful sync: {syncs}. Unexpected requests: {sum(violations.values())}.")
    return 0 if auth and syncs and not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
