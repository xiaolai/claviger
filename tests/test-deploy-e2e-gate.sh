#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/deploy-personal.sh (and scripts/verify-e2e-receipt.sh) fail closed
# when the SHA-bound E2E soak receipt is missing, stale (wrong SHA), or failing,
# and succeed only when a valid matching SHA receipt is present (or with loud --skip-e2e-gate).

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD)"
TMP_RECEIPTS="$(mktemp -d "${TMPDIR:-/tmp}/claviger-e2e-gate-test.XXXXXXXX")"
trap 'rm -rf "$TMP_RECEIPTS"' EXIT

DEPLOY_SCRIPT="$ROOT/scripts/deploy-personal.sh"
if [[ ! -x "$DEPLOY_SCRIPT" ]]; then
    DEPLOY_SCRIPT="$ROOT/scripts/deploy-personal.example.sh"
    export APPLE_TEAM_ID="TESTTEAM01"
fi

assert_fails() {
    local label="$1"
    shift
    local out
    if out="$("$@" 2>&1)"; then
        echo "FAIL [$label]: expected non-zero exit, got 0. Output:" >&2
        echo "$out" >&2
        exit 1
    fi
    echo "PASS [$label]: refused as expected ($(echo "$out" | head -n1))"
}

assert_passes() {
    local label="$1"
    shift
    local out
    if ! out="$("$@" 2>&1)"; then
        echo "FAIL [$label]: expected exit 0, got non-zero. Output:" >&2
        echo "$out" >&2
        exit 1
    fi
    echo "PASS [$label]: succeeded as expected"
}

# Case 1: Missing receipt -> MUST refuse
assert_fails "missing receipt" \
    env CLAVIGER_E2E_RECEIPT_DIR="$TMP_RECEIPTS" "$DEPLOY_SCRIPT" --local-mac --dry-run

# Case 2: Stale receipt (wrong SHA inside file named <HEAD_SHA>.json) -> MUST refuse
cat > "$TMP_RECEIPTS/${HEAD_SHA}.json" <<EOF
{
  "passed": true,
  "sha": "0000000000000000000000000000000000000000",
  "timestamp": "2026-12-04T00:00:00Z",
  "host": "test-host",
  "peak_rss_mb": 120.5,
  "rss_delta_mb": 2.1,
  "crashes": 0,
  "log_faults": 0,
  "edit_ok": true,
  "copy_ok": true,
  "quick_access_cycles": 5,
  "android_apk_ok": true
}
EOF
assert_fails "stale SHA receipt" \
    env CLAVIGER_E2E_RECEIPT_DIR="$TMP_RECEIPTS" "$DEPLOY_SCRIPT" --local-mac --dry-run

# Case 3: Matching SHA but passed=false -> MUST refuse
cat > "$TMP_RECEIPTS/${HEAD_SHA}.json" <<EOF
{
  "passed": false,
  "sha": "${HEAD_SHA}",
  "timestamp": "2026-12-04T00:00:00Z",
  "host": "test-host",
  "peak_rss_mb": 340.0,
  "rss_delta_mb": 45.0,
  "crashes": 0,
  "log_faults": 1,
  "edit_ok": true,
  "copy_ok": true,
  "quick_access_cycles": 5,
  "android_apk_ok": true
}
EOF
assert_fails "failing receipt (passed=false)" \
    env CLAVIGER_E2E_RECEIPT_DIR="$TMP_RECEIPTS" "$DEPLOY_SCRIPT" --local-mac --dry-run

# Case 4: Valid matching SHA receipt with passed=true -> MUST succeed
cat > "$TMP_RECEIPTS/${HEAD_SHA}.json" <<EOF
{
  "passed": true,
  "sha": "${HEAD_SHA}",
  "timestamp": "2026-12-04T00:00:00Z",
  "host": "test-host",
  "peak_rss_mb": 120.5,
  "rss_delta_mb": 2.1,
  "crashes": 0,
  "log_faults": 0,
  "edit_ok": true,
  "copy_ok": true,
  "quick_access_cycles": 5,
  "android_apk_ok": true
}
EOF
assert_passes "valid matching SHA receipt" \
    env CLAVIGER_E2E_RECEIPT_DIR="$TMP_RECEIPTS" "$DEPLOY_SCRIPT" --local-mac --dry-run

# Case 5: Missing receipt with explicit --skip-e2e-gate -> MUST succeed with loud warning on stderr
rm -f "$TMP_RECEIPTS/${HEAD_SHA}.json"
WARN_OUT="$(env CLAVIGER_E2E_RECEIPT_DIR="$TMP_RECEIPTS" "$DEPLOY_SCRIPT" --local-mac --dry-run --skip-e2e-gate 2>&1)"
if ! echo "$WARN_OUT" | grep -q "WARNING: --skip-e2e-gate"; then
    echo "FAIL [skip-e2e-gate warning]: missing loud warning in output" >&2
    exit 1
fi
echo "PASS [skip-e2e-gate escape hatch]: bypassed with loud warning"
echo "ALL DEPLOY E2E RECEIPT GATE TESTS PASSED."
