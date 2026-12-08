#!/usr/bin/env bash
set -euo pipefail

# Fail-closed verifier for SHA-bound Hostile E2E & Soak Gate receipts.
# Usage: scripts/verify-e2e-receipt.sh [--repo <path>] [--receipt-dir <path>]

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
RECEIPT_DIR="${CLAVIGER_E2E_RECEIPT_DIR:-}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo)
            [[ $# -ge 2 ]] || { echo "Missing value for --repo" >&2; exit 2; }
            ROOT="$2"
            shift 2
            ;;
        --receipt-dir)
            [[ $# -ge 2 ]] || { echo "Missing value for --receipt-dir" >&2; exit 2; }
            RECEIPT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: scripts/verify-e2e-receipt.sh [--repo <path>] [--receipt-dir <path>]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$RECEIPT_DIR" ]]; then
    RECEIPT_DIR="$ROOT/.e2e-receipts"
fi

HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD)"
RECEIPT_PATH="$RECEIPT_DIR/${HEAD_SHA}.json"

python3 - "$HEAD_SHA" "$RECEIPT_PATH" <<'PY'
import json, os, sys

head_sha, receipt_path = sys.argv[1], sys.argv[2]

if not os.path.isfile(receipt_path):
    sys.exit(
        f"DEPLOY REFUSED: missing E2E soak receipt for HEAD {head_sha[:12]} ({receipt_path}).\n"
        f"Run CLAVIGER_TEST_HOST=<test-mac> scripts/e2e-soak-macmini.sh first "
        f"(or pass --skip-e2e-gate to bypass with warning)."
    )

try:
    with open(receipt_path, "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception as exc:
    sys.exit(f"DEPLOY REFUSED: unreadable/malformed E2E receipt {receipt_path}: {exc}")

if not isinstance(data, dict):
    sys.exit(f"DEPLOY REFUSED: E2E receipt {receipt_path} is not a JSON object.")

receipt_sha = data.get("sha")
if receipt_sha != head_sha:
    sys.exit(
        f"DEPLOY REFUSED: stale/mismatched E2E receipt SHA ({receipt_sha!r} != HEAD {head_sha!r})."
    )

if data.get("passed") is not True:
    sys.exit(
        f"DEPLOY REFUSED: E2E receipt for HEAD {head_sha[:12]} has passed={data.get('passed')!r} "
        f"(failures={data.get('failures', [])})."
    )

problems = []
if data.get("crashes", 1) != 0:
    problems.append(f"crashes={data.get('crashes')}")
if data.get("log_faults", 1) != 0:
    problems.append(f"log_faults={data.get('log_faults')}")
if data.get("edit_ok") is not True:
    problems.append(f"edit_ok={data.get('edit_ok')}")
if data.get("copy_ok") is not True:
    problems.append(f"copy_ok={data.get('copy_ok')}")
if data.get("ui_click_ok") is not True:
    problems.append(f"ui_click_ok={data.get('ui_click_ok')}")
if int(data.get("quick_access_cycles", 0)) < 5:
    problems.append(f"quick_access_cycles={data.get('quick_access_cycles')}")
if data.get("android_apk_ok") is not True:
    problems.append(f"android_apk_ok={data.get('android_apk_ok')}")

if problems:
    sys.exit(f"DEPLOY REFUSED: E2E receipt failed gate invariants: {', '.join(problems)}")

print(
    f"E2E RECEIPT VERIFIED: HEAD={head_sha[:12]} host={data.get('host', 'unknown')} "
    f"peak_rss={data.get('peak_rss_mb')}MB delta={data.get('rss_delta_mb')}MB "
    f"ui_click={data.get('ui_click_ok')} qa={data.get('quick_access_cycles')}/5 ts={data.get('timestamp')}"
)
PY
