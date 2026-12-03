#!/usr/bin/env bash
set -euo pipefail

# Run a Claviger E2E/UI/XCUITest/Simulator command on a dedicated remote test Mac via SSH.
# Never hardcode private host aliases or IPs here; pass CLAVIGER_TEST_HOST via env or --host.

HOST="${CLAVIGER_TEST_HOST:-}"
REMOTE_DIR="${CLAVIGER_REMOTE_DIR:-}"

usage() {
    cat <<'EOF'
Usage: CLAVIGER_TEST_HOST=<ssh-alias> scripts/run-remote-e2e.sh [--host <ssh-alias>] [--dir <remote-repo-dir>] -- <command...>

Offloads Claviger E2E/UI/XCUITest/Simulator/browser tests to a dedicated test Mac
carrying ~/.config/claviger/host-role (containing `test`).

Options:
  --host <alias>   SSH host alias of the dedicated test Mac (overrides $CLAVIGER_TEST_HOST)
  --dir <path>     Remote repository root (overrides $CLAVIGER_REMOTE_DIR)
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host)
            [[ $# -ge 2 ]] || { echo "Missing value for --host" >&2; exit 2; }
            HOST="$2"
            shift 2
            ;;
        --dir)
            [[ $# -ge 2 ]] || { echo "Missing value for --dir" >&2; exit 2; }
            REMOTE_DIR="$2"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            break
            ;;
    esac
done

if [[ -z "$HOST" ]]; then
    echo "FAIL: CLAVIGER_TEST_HOST (or --host <ssh-alias>) is required; E2E/UI tests must not run on the active Mac." >&2
    exit 2
fi

if [[ $# -eq 0 ]]; then
    echo "FAIL: missing remote command to execute." >&2
    usage >&2
    exit 2
fi

CMD_STR="$(printf '%q ' "$@")"
REMOTE_SCRIPT=""
if [[ -n "$REMOTE_DIR" ]]; then
    REMOTE_SCRIPT="cd $(printf '%q' "$REMOTE_DIR") && python3 scripts/test_host.py 'remote E2E/UI test' && $CMD_STR"
else
    REMOTE_SCRIPT="python3 -c 'import pathlib, sys; p = pathlib.Path.home() / \".config/claviger/host-role\"; words = p.read_text().split() if p.exists() else []; sys.exit(0 if \"test\" in words else f\"Refused: {p} missing test role\")' && $CMD_STR"
fi

exec ssh -o BatchMode=yes "$HOST" "bash -lc $(printf '%q' "$REMOTE_SCRIPT")"
