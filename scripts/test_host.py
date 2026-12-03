#!/usr/bin/env python3
"""Host-role guard for Claviger E2E/UI/app-launch tests, read from a local marker file, never from hostnames.

A dedicated test Mac carries ~/.config/claviger/host-role naming its roles: `test`, `build`, or both (`test build`).
The user's active workstation has no marker file and is refused E2E/UI/app-launch test runs outright.
Private machine names and IPs stay out of the repository.

Python scripts import `require`; shell scripts run `python3 scripts/test_host.py [purpose]` and stop on non-zero exit.
"""
import pathlib
import sys

ROLE_FILE = ".config/claviger/host-role"
ROLES = ("test", "build")


def host_roles(home=None):
    """Return the frozenset of roles from ~/.config/claviger/host-role, or empty if absent."""
    marker = pathlib.Path(home if home is not None else pathlib.Path.home()) / ROLE_FILE
    try:
        words = marker.read_text(encoding="utf-8").split()
    except FileNotFoundError:
        return frozenset()
    if not words or any(word not in ROLES for word in words):
        sys.exit(f"{marker} must name {' and/or '.join(ROLES)}, not {' '.join(words)!r}.")
    return frozenset(words)


def is_test_host(home=None):
    return "test" in host_roles(home)


def require(purpose="E2E/UI testing", role="test"):
    found = host_roles()
    if role not in found:
        detail = f"the {' and '.join(sorted(found))} host" if found else f"not authorized (no ~/{ROLE_FILE})"
        sys.exit(
            f"Refused: run {purpose} on a dedicated {role} host only; this Mac is {detail}. "
            f"Use CLAVIGER_TEST_HOST=<alias> scripts/run-remote-e2e.sh <command>."
        )


if __name__ == "__main__":
    arguments = sys.argv[1:]
    role = "test"
    if arguments[:1] == ["--role"]:
        if len(arguments) < 2 or arguments[1] not in ROLES:
            sys.exit(f"Usage: test_host.py [--role {'|'.join(ROLES)}] [purpose]")
        role, arguments = arguments[1], arguments[2:]
    require(arguments[0] if arguments else "E2E/UI testing", role)
