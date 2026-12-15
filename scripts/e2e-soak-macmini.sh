#!/usr/bin/env bash
set -euo pipefail

# Permanent, fail-closed Hostile Daily-Driver E2E & Soak Gate for Claviger.
#
# Dual-mode operation:
#   1. Orchestrator mode (when run on an active workstation without ~/.config/claviger/host-role=test):
#      - NEVER launches GUI locally (enforces scripts/test_host.py off-machine guard).
#      - Builds/signs Claviger Fixture.app locally (or uses --skip-build), verifies Android APK locally,
#        rsyncs repo + app + APK to the remote test Mac ($CLAVIGER_TEST_HOST / --host),
#        runs this script remotely with --on-test-host, and pulls back .e2e-receipts/<HEAD_SHA>.json.
#   2. Test-host mode (when run directly on a dedicated test Mac, e.g. via nightly LaunchAgent or --on-test-host):
#      - Enforces scripts/test_host.py (fails closed if ~/.config/claviger/host-role lacks `test`).
#      - Executes Gates 1-5 against a 520-item (~2.5 MB) vault and writes .e2e-receipts/<HEAD_SHA>.json.
#
# Private host aliases and IPs are NEVER hardcoded here; pass --host <alias> or CLAVIGER_TEST_HOST=<alias>.

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

HOST="${CLAVIGER_TEST_HOST:-}"
REMOTE_DIR="${CLAVIGER_REMOTE_DIR:-claviger-e2e}"
SOAK_SECONDS="${CLAVIGER_SOAK_SECONDS:-120}"
SAMPLE_INTERVAL=5
MAX_RSS_MB=300
MAX_RSS_DELTA_MB=30
MAX_IDLE_CPU=5.0
ON_TEST_HOST=0
SKIP_BUILD=0
APK_PATH="${CLAVIGER_ANDROID_APK:-}"
MAC_SIGN_IDENTITY="${MAC_SIGN_IDENTITY:-}"

usage() {
    cat <<'EOF'
Usage: scripts/e2e-soak-macmini.sh [OPTIONS]

Permanent, fail-closed Hostile Daily-Driver E2E & Soak Gate.

Options:
  --host <ssh-alias>     Dedicated test Mac SSH alias (overrides $CLAVIGER_TEST_HOST)
  --remote-dir <path>    Remote repo path relative to $HOME or absolute (default: claviger-e2e -> \$HOME/claviger-e2e)
  --soak-seconds <N>     Idle soak duration in seconds (default: 120; nightly uses 600/1800)
  --apk <path>           Path to built Android APK for Gate 5 verification
  --skip-build           Reuse existing .native-build/Claviger Fixture.app if present
  --on-test-host         Force local test-host execution (still enforces scripts/test_host.py)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host)
            [[ $# -ge 2 ]] || { echo "Missing value for --host" >&2; exit 2; }
            HOST="$2"
            shift 2
            ;;
        --remote-dir)
            [[ $# -ge 2 ]] || { echo "Missing value for --remote-dir" >&2; exit 2; }
            REMOTE_DIR="$2"
            if [[ -z "$REMOTE_DIR" || "$REMOTE_DIR" == "." || "$REMOTE_DIR" == ".." || "$REMOTE_DIR" == "/" || "$REMOTE_DIR" == "~" || "$REMOTE_DIR" == *".."* ]]; then
                echo "Refusing unsafe --remote-dir '$REMOTE_DIR' for rsync --delete" >&2
                exit 2
            fi
            shift 2
            ;;
        --soak-seconds)
            [[ $# -ge 2 ]] || { echo "Missing value for --soak-seconds" >&2; exit 2; }
            SOAK_SECONDS="$2"
            shift 2
            ;;
        --apk)
            [[ $# -ge 2 ]] || { echo "Missing value for --apk" >&2; exit 2; }
            APK_PATH="$2"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --on-test-host)
            ON_TEST_HOST=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! [[ "$SOAK_SECONDS" =~ ^[0-9]+$ ]] || (( SOAK_SECONDS < 10 )); then
    echo "FAIL: --soak-seconds must be an integer >= 10 (got: $SOAK_SECONDS)" >&2
    exit 2
fi

log() {
    printf '[e2e-soak] [%s] %s\n' "$(date '+%H:%M:%S')" "$*"
}

HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD)"
SHORT_SHA="$(git -C "$ROOT" rev-parse --short HEAD)"
RECEIPT_DIR="$ROOT/.e2e-receipts"
RECEIPT_PATH="$RECEIPT_DIR/${HEAD_SHA}.json"
mkdir -p "$RECEIPT_DIR"

# Locate Android APK candidate
resolve_apk() {
    if [[ -n "$APK_PATH" && -f "$APK_PATH" ]]; then
        printf '%s\n' "$APK_PATH"
        return 0
    fi
    for candidate in \
        "$ROOT/apps/android/app/build/outputs/apk/debug/app-debug.apk" \
        "$ROOT/apps/android/app/build/outputs/apk/release/app-release.apk" \
        "$ROOT/.native-build/claviger-android.apk"
    do
        if [[ -f "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

# Gate 5: Android Clean-APK Packaging Gate (works locally and on test host)
verify_android_apk() {
    local apk="$1"
    if [[ ! -f "$apk" ]]; then
        log "GATE 5 FAIL: Android APK not found at $apk"
        return 1
    fi

    # 1. Verify ELF64 16 KB (0x4000) PT_LOAD alignment AND uncompressed 16 KB ZIP offset in Python
    python3 - "$apk" <<'PY'
import struct, sys, zipfile

apk = sys.argv[1]
target = "lib/arm64-v8a/libclaviger.so"
with zipfile.ZipFile(apk, "r") as zf:
    try:
        info = zf.getinfo(target)
    except KeyError:
        sys.exit(f"GATE 5 FAIL: {target} missing from {apk}")
    if info.compress_type != zipfile.ZIP_STORED:
        sys.exit(f"GATE 5 FAIL: {target} is compressed (type={info.compress_type}); must be uncompressed for 16 KB page alignment")
    # Compute exact local file data offset in ZIP
    with open(apk, "rb") as f:
        f.seek(info.header_offset)
        lh = f.read(30)
        sig, _, _, _, _, _, _, _, _, fname_len, extra_len = struct.unpack("<IHHHHHIIIHH", lh)
        if sig != 0x04034B50:
            sys.exit(f"GATE 5 FAIL: invalid ZIP local header signature for {target}")
        data_offset = info.header_offset + 30 + fname_len + extra_len
        if data_offset % 16384 != 0:
            sys.exit(f"GATE 5 FAIL: {target} ZIP data offset {data_offset} is not 16 KB (16384) aligned")
    data = zf.read(target)

if data[:4] != b"\x7fELF" or data[4] != 2:
    sys.exit(f"GATE 5 FAIL: {target} is not a 64-bit ELF binary")

e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
pt_loads = []
for i in range(e_phnum):
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
        "<IIQQQQQQ", data, e_phoff + i * e_phentsize
    )
    if p_type == 1:  # PT_LOAD
        pt_loads.append(p_align)
        if p_align != 0x4000:
            sys.exit(f"GATE 5 FAIL: PT_LOAD[{i}] p_align={hex(p_align)} != 0x4000 (16 KB)")

if not pt_loads:
    sys.exit("GATE 5 FAIL: no PT_LOAD segments found in libclaviger.so")

print(f"GATE 5 ELF+ZIP OK: {target} ({len(pt_loads)} PT_LOAD segments all 0x4000, ZIP offset {data_offset} % 16384 == 0)")
PY

    # 2. Verify with zipalign -c -P 16 if Android SDK build-tools are present
    local zipalign_bin=""
    if command -v zipalign >/dev/null 2>&1; then
        zipalign_bin="$(command -v zipalign)"
    else
        for candidate in \
            "${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"/build-tools/*/zipalign
        do
            if [[ -x "$candidate" ]]; then
                zipalign_bin="$candidate"
            fi
        done
    fi

    if [[ -n "$zipalign_bin" ]]; then
        "$zipalign_bin" -c -P 16 4 "$apk" >/dev/null
        log "GATE 5 zipalign -c -P 16 OK ($zipalign_bin)"
    else
        log "GATE 5 zipalign binary not present on this host; Python 16 KB ZIP+ELF verification passed."
    fi
}

# Detect whether this machine is an authorized test host
IS_TEST_HOST=0
if python3 "$ROOT/scripts/test_host.py" 'Hostile E2E & soak gate' >/dev/null 2>&1; then
    IS_TEST_HOST=1
fi

# =============================================================================
# MODE A: ORCHESTRATOR (running on active workstation -> offload to test Mac)
# =============================================================================
if [[ $ON_TEST_HOST -eq 0 && ( $IS_TEST_HOST -eq 0 || -n "$HOST" ) ]]; then
    if [[ -z "$HOST" ]]; then
        echo "REFUSED: This Mac is not an authorized test host (scripts/test_host.py)." >&2
        echo "Pass --host <ssh-alias> or set CLAVIGER_TEST_HOST=<ssh-alias> to run remotely." >&2
        exit 2
    fi

    log "Orchestrator mode: HEAD=$SHORT_SHA ($HEAD_SHA) -> offloading to $HOST (soak=${SOAK_SECONDS}s)"

    # 1. Verify SSH connectivity and remote host-role
    ssh -o BatchMode=yes "$HOST" 'python3 -c "import pathlib, sys; p = pathlib.Path.home() / \".config/claviger/host-role\"; words = p.read_text().split() if p.exists() else []; sys.exit(0 if \"test\" in words else f\"Refused: {p} missing test role\")"'

    # 2. Build (and optionally sign) Claviger Fixture.app locally so test Mac doesn't need signing certs
    FIXTURE_APP="$ROOT/.native-build/Claviger Fixture.app"
    if [[ $SKIP_BUILD -eq 0 || ! -d "$FIXTURE_APP" ]]; then
        log "Building Claviger Fixture.app for HEAD=$SHORT_SHA..."
        FIXTURE_APP="$("$ROOT/scripts/build-native-app.sh" --fixture)"
        if [[ -n "$MAC_SIGN_IDENTITY" ]]; then
            log "Signing $FIXTURE_APP with '$MAC_SIGN_IDENTITY'..."
            codesign --force --deep --options runtime --sign "$MAC_SIGN_IDENTITY" "$FIXTURE_APP"
        fi
        codesign --verify --deep --strict "$FIXTURE_APP"
        log "Built & verified: $FIXTURE_APP"
    else
        log "Reusing existing $FIXTURE_APP (--skip-build)"
        codesign --verify --deep --strict "$FIXTURE_APP"
    fi

    # 3. Verify Android APK locally (fail fast if broken before syncing)
    LOCAL_APK=""
    if LOCAL_APK="$(resolve_apk)"; then
        log "Verifying Android APK locally: $LOCAL_APK"
        verify_android_apk "$LOCAL_APK"
    else
        log "FAIL: No built Android APK found for Gate 5 (checked apps/android/app/build/outputs/apk/debug/app-debug.apk)."
        exit 1
    fi

    # 4. Sync repo checkout + signed Fixture app + APK to remote test Mac
    if [[ -z "$REMOTE_DIR" || "$REMOTE_DIR" == "." || "$REMOTE_DIR" == ".." || "$REMOTE_DIR" == "/" || "$REMOTE_DIR" == "~" || "$REMOTE_DIR" == *".."* ]]; then
        log "FAIL: Refusing unsafe REMOTE_DIR='$REMOTE_DIR' for rsync --delete."
        exit 2
    fi
    REMOTE_ABS="$(ssh -o BatchMode=yes "$HOST" "python3 -c 'import os, sys; home = os.path.realpath(os.path.expanduser(\"~\")); p = sys.argv[1]; abs_p = os.path.realpath(p if os.path.isabs(p) else os.path.join(home, p)); sys.exit(2) if (abs_p == home or abs_p == \"/\" or not abs_p.startswith(home + os.sep)) else print(abs_p)' $(printf '%q' "$REMOTE_DIR")")"
    if [[ -z "$REMOTE_ABS" ]]; then
        log "FAIL: Resolved REMOTE_ABS is outside remote \$HOME or equals \$HOME."
        exit 2
    fi
    log "Syncing checkout to ${HOST}:${REMOTE_ABS} (preserving clean git/HEAD)..."
    ssh -o BatchMode=yes "$HOST" "python3 -c '
import os, sys
target = sys.argv[1]
if os.path.exists(target):
    if not os.path.isdir(target):
        sys.exit(2)
    entries = os.listdir(target)
    has_sentinel = os.path.exists(os.path.join(target, \".claviger-soak-workspace\"))
    has_soak_script = os.path.exists(os.path.join(target, \"scripts\", \"e2e-soak-macmini.sh\"))
    if entries and not has_sentinel and not has_soak_script:
        print(f\"Refusing rsync --delete into non-soak directory: {target}\", file=sys.stderr)
        sys.exit(2)
os.makedirs(os.path.join(target, \".native-build\"), exist_ok=True)
os.makedirs(os.path.join(target, \"apps\", \"android\", \"app\", \"build\", \"outputs\", \"apk\", \"debug\"), exist_ok=True)
open(os.path.join(target, \".claviger-soak-workspace\"), \"a\").close()
' $(printf '%q' "$REMOTE_ABS")"

    rsync -az --delete \
        --exclude '.claviger-soak-workspace' \
        --exclude '.native-build/' \
        --exclude '.build/' \
        --exclude '.browser-build/' \
        --exclude '.wt/' \
        --exclude '.e2e-receipts/' \
        --exclude '.env' \
        --exclude 'apps/android/.gradle/' \
        --exclude 'apps/android/app/build/' \
        --exclude 'apps/android/build/' \
        --exclude 'core/ohos-napi/target/' \
        --exclude '__pycache__/' \
        "$ROOT/" "${HOST}:${REMOTE_ABS}/"

    log "Syncing signed Claviger Fixture.app to ${HOST}..."
    rsync -az --delete "$FIXTURE_APP/" "${HOST}:${REMOTE_ABS}/.native-build/Claviger\\ Fixture.app/"

    log "Syncing verified Android APK to ${HOST}..."
    rsync -az "$LOCAL_APK" "${HOST}:${REMOTE_ABS}/apps/android/app/build/outputs/apk/debug/app-debug.apk"

    # 5. Execute on remote test Mac
    log "Running hostile E2E & soak gates on $HOST..."
    ssh -o BatchMode=yes "$HOST" "bash -lc $(printf '%q' "cd '$REMOTE_ABS' && bash scripts/e2e-soak-macmini.sh --on-test-host --skip-build --soak-seconds '$SOAK_SECONDS'")"

    # 6. Pull back SHA-bound receipt
    log "Pulling receipt ${HEAD_SHA}.json from $HOST..."
    rsync -az "${HOST}:${REMOTE_ABS}/.e2e-receipts/${HEAD_SHA}.json" "$RECEIPT_PATH"
    rsync -az "${HOST}:${REMOTE_ABS}/.e2e-receipts/latest-inspector-gate2b.png" "$RECEIPT_DIR/latest-inspector-gate2b.png" >/dev/null 2>&1 || true
    rsync -az "${HOST}:${REMOTE_ABS}/.e2e-receipts/latest-inspector-row2.png" "$RECEIPT_DIR/latest-inspector-row2.png" >/dev/null 2>&1 || true

    log "PASS: Receipt stored at $RECEIPT_PATH"
    cat "$RECEIPT_PATH"
    exit 0
fi

# =============================================================================
# MODE B: TEST HOST (executing live GUI E2E + soak on dedicated test Mac)
# =============================================================================
python3 "$ROOT/scripts/test_host.py" 'Hostile E2E & soak gate'

log "Test-host mode on $(hostname -s): HEAD=$SHORT_SHA ($HEAD_SHA), soak=${SOAK_SECONDS}s"

FIXTURE_APP="$ROOT/.native-build/Claviger Fixture.app"
if [[ $SKIP_BUILD -eq 0 || ! -d "$FIXTURE_APP" ]]; then
    log "Building Claviger Fixture.app on test host..."
    FIXTURE_APP="$("$ROOT/scripts/build-native-app.sh" --fixture)"
fi
codesign --verify --deep --strict "$FIXTURE_APP"
APP_BIN="$FIXTURE_APP/Contents/MacOS/Claviger"
[[ -x "$APP_BIN" ]] || { log "FAIL: missing executable $APP_BIN"; exit 1; }

# Verify Gate 5 (Android APK + optional AVD smoke)
ANDROID_APK_OK=false
ANDROID_AVD_SMOKE="skipped_no_avd"
if RESOLVED_APK="$(resolve_apk)"; then
    if verify_android_apk "$RESOLVED_APK"; then
        ANDROID_APK_OK=true
    else
        log "FAIL: Gate 5 Android APK verification failed."
        exit 1
    fi
else
    log "FAIL: Gate 5 Android APK not found on test host."
    exit 1
fi

# Optional AVD smoke if an AVD is configured on test host
EMULATOR_BIN=""
if command -v emulator >/dev/null 2>&1; then
    EMULATOR_BIN="$(command -v emulator)"
elif [[ -x "${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}/emulator/emulator" ]]; then
    EMULATOR_BIN="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}/emulator/emulator"
fi
if [[ -n "$EMULATOR_BIN" ]]; then
    AVDS="$("$EMULATOR_BIN" -list-avds 2>/dev/null || true)"
    if [[ -n "$AVDS" ]]; then
        log "Gate 5: AVD detected ($AVDS); running adb smoke if device online..."
        if command -v adb >/dev/null 2>&1 && adb devices | awk 'NR>1 && $2=="device"' | grep -q .; then
            if adb install -r "$RESOLVED_APK" >/dev/null 2>&1; then
                ANDROID_AVD_SMOKE="passed"
            else
                ANDROID_AVD_SMOKE="failed"
                log "FAIL: Gate 5 AVD install smoke failed."
                exit 1
            fi
        else
            ANDROID_AVD_SMOKE="skipped_avd_offline"
        fi
    fi
fi

# Clean up any leftover Claviger processes
pkill -x Claviger >/dev/null 2>&1 || true
sleep 1

# Snapshot existing crash reports before launch
DIAG_DIR="$HOME/Library/Logs/DiagnosticReports"
BEFORE_CRASHES="$(mktemp -t claviger-crashes-before.XXXXXX)"
AFTER_CRASHES="$(mktemp -t claviger-crashes-after.XXXXXX)"
SOAK_WORK_RAW="$(mktemp -d "${TMPDIR:-/tmp}/claviger-soak.XXXXXXXX")"
SOAK_WORK="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$SOAK_WORK_RAW")"
RESULT_JSON="$SOAK_WORK/soak-result.json"
VAULT_FILE="$SOAK_WORK/soak-520.claviger"
STATE_DIR="$SOAK_WORK/state"
mkdir -p "$STATE_DIR"

APP_PID=""
CAFFEINATE_PID=""
cleanup() {
    if [[ -n "$CAFFEINATE_PID" ]] && kill -0 "$CAFFEINATE_PID" 2>/dev/null; then
        kill "$CAFFEINATE_PID" 2>/dev/null || true
    fi
    if [[ -n "$APP_PID" ]] && kill -0 "$APP_PID" 2>/dev/null; then
        kill "$APP_PID" 2>/dev/null || true
        sleep 1
        kill -9 "$APP_PID" 2>/dev/null || true
    fi
    pkill -x Claviger >/dev/null 2>&1 || true
    rm -f "$BEFORE_CRASHES" "$AFTER_CRASHES"
    rm -rf "$SOAK_WORK"
}
trap cleanup EXIT

find "$DIAG_DIR" -maxdepth 1 -name 'Claviger*.ips' 2>/dev/null | sort > "$BEFORE_CRASHES" || true

# Keep display awake on dedicated test Mac so Aqua GUI keyWindow / Quick Access focus never drops due to display sleep.
caffeinate -u -d -i -t "$((SOAK_SECONDS + 180))" >/dev/null 2>&1 &
CAFFEINATE_PID=$!
sleep 1

log "Pre-seeding 520-item (~2.7 MB) soak vault out-of-process..."
mkdir -p "$SOAK_WORK/seed-app-state"
open -n -W -a "$FIXTURE_APP" --args \
    --fixture-state "$SOAK_WORK/seed-app-state" \
    --fixture-soak-vault "$VAULT_FILE" \
    --fixture-seed-only
[[ -f "$VAULT_FILE" ]] || { log "FAIL: pre-seed did not create $VAULT_FILE"; exit 1; }

START_TS="$(date '+%Y-%m-%d %H:%M:%S')"
log "Launching $FIXTURE_APP in Aqua GUI session with pre-seeded 520-item soak vault..."

open -n -a "$FIXTURE_APP" --args \
    --fixture-state "$STATE_DIR" \
    --fixture-soak-vault "$VAULT_FILE" \
    --fixture-soak-result "$RESULT_JSON"

APP_PID=""
for _ in $(seq 1 40); do
    APP_PID="$(pgrep -n -x Claviger 2>/dev/null || true)"
    [[ -n "$APP_PID" ]] && break
    sleep 0.25
done
if [[ -z "$APP_PID" ]]; then
    log "FAIL: Claviger Fixture.app failed to spawn!"
    exit 1
fi
log "Launched Claviger PID=$APP_PID (start=$START_TS)"

# Wait up to 120s for Gates 1 & 2 (520-item seed, unlock, sync-concurrent Copy/Edit/Relock, 5x Quick Access)
READY=0
for _ in $(seq 1 240); do
    if ! kill -0 "$APP_PID" 2>/dev/null; then
        log "FAIL: Claviger PID=$APP_PID exited prematurely during Gates 1-2!"
        cat "$SOAK_WORK/app-stdout.log" || true
        exit 1
    fi
    if [[ -s "$RESULT_JSON" ]]; then
        READY=1
        break
    fi
    sleep 0.5
done

if [[ $READY -ne 1 ]]; then
    log "FAIL: Timed out waiting for soak-result.json (Gates 1-2)"
    cat "$SOAK_WORK/app-stdout.log" || true
    exit 1
fi

log "Gates 1-2 completed; verifying soak-result.json + external pbpaste..."
PBPASTE_VAL="$(pbpaste 2>/dev/null || true)"
if [[ -z "$PBPASTE_VAL" ]]; then
    PBPASTE_VAL="$(osascript -e 'the clipboard as text' 2>/dev/null || true)"
fi
log "External pbpaste='$PBPASTE_VAL'"
cat "$RESULT_JSON"

# Gate 2b: Real CGEvent UI-Click Verification (cold start, multi-item 1->2->3, search 1->2, 0ms-hover Copy, pixel non-blankness, Reveal/Hide)
UI_CLICK_JSON="$SOAK_WORK/ui-click-result.json"
ROW2_INSPECTOR_PNG="$RECEIPT_DIR/latest-inspector-row2.png"
log "Gate 2b: Running real CGEvent UI-click verification against PID=$APP_PID..."
if ! swift "$ROOT/scripts/e2e-ui-click-gate.swift" "$APP_PID" "$UI_CLICK_JSON" "$ROW2_INSPECTOR_PNG"; then
    log "GATE 2b FAIL: real CGEvent UI-click verification failed!"
    [[ -f "$UI_CLICK_JSON" ]] && cat "$UI_CLICK_JSON"
fi
if [[ -f "$UI_CLICK_JSON" ]]; then
    cat "$UI_CLICK_JSON"
else
    printf '{"ui_click_ok":false,"failures":["ui-click-result.json missing"]}\n' > "$UI_CLICK_JSON"
fi
screencapture -x "$RECEIPT_DIR/latest-inspector-gate2b.png" >/dev/null 2>&1 || true

# Gate 3: Idle Soak & Ceilings (sampling ps every 5s)
log "Gate 3: Settling 5s before ${SOAK_SECONDS}s soak (sampling every ${SAMPLE_INTERVAL}s)..."
sleep 5

SAMPLES_FILE="$SOAK_WORK/ps-samples.csv"
: > "$SAMPLES_FILE"
ELAPSED=0
while (( ELAPSED <= SOAK_SECONDS )); do
    if ! kill -0 "$APP_PID" 2>/dev/null; then
        log "GATE 3 FAIL: Claviger PID=$APP_PID died at t=${ELAPSED}s!"
        exit 1
    fi
    PS_LINE="$(ps -p "$APP_PID" -o rss=,pcpu=,state= 2>/dev/null | awk '{print $1","$2","$3}' || true)"
    if [[ -z "$PS_LINE" ]]; then
        log "GATE 3 FAIL: ps returned empty for PID=$APP_PID at t=${ELAPSED}s!"
        exit 1
    fi
    echo "${ELAPSED},${PS_LINE}" >> "$SAMPLES_FILE"
    STATE_COL="${PS_LINE##*,}"
    if [[ "$STATE_COL" == U* ]]; then
        log "GATE 3 FAIL: Claviger PID=$APP_PID entered uninterruptible state ($STATE_COL) at t=${ELAPSED}s!"
        exit 1
    fi
    if (( ELAPSED >= SOAK_SECONDS )); then
        break
    fi
    sleep "$SAMPLE_INTERVAL"
    ELAPSED=$(( ELAPSED + SAMPLE_INTERVAL ))
done

# Gracefully terminate app before Gate 4 log show
log "Soak window complete; terminating Claviger PID=$APP_PID..."
kill "$APP_PID" 2>/dev/null || true
for _ in $(seq 1 20); do
    kill -0 "$APP_PID" 2>/dev/null || break
    sleep 0.25
done
kill -9 "$APP_PID" 2>/dev/null || true
APP_PID=""

# Check crash reports
find "$DIAG_DIR" -maxdepth 1 -name 'Claviger*.ips' 2>/dev/null | sort > "$AFTER_CRASHES" || true
NEW_CRASHES="$(comm -13 "$BEFORE_CRASHES" "$AFTER_CRASHES" | wc -l | tr -d ' ')"
if (( NEW_CRASHES > 0 )); then
    log "GATE 3 FAIL: $NEW_CRASHES new Claviger*.ips crash report(s) detected:"
    comm -13 "$BEFORE_CRASHES" "$AFTER_CRASHES"
fi

# Gate 4: Unified Log Zero-Fault Gate (MUST invoke /usr/bin/log, never the bash log() helper!)
log "Gate 4: Scanning unified log since '$START_TS' for process == \"Claviger\"..."
LOG_DUMP="$SOAK_WORK/unified-log.txt"
/usr/bin/log show --style syslog --start "$START_TS" --predicate 'process == "Claviger"' > "$LOG_DUMP" 2>/dev/null || true

# Evaluate all gates & emit SHA-bound JSON receipt in Python (fail-closed)
python3 - \
    "$HEAD_SHA" \
    "$(hostname -s)" \
    "$SOAK_SECONDS" \
    "$RESULT_JSON" \
    "$UI_CLICK_JSON" \
    "$PBPASTE_VAL" \
    "$SAMPLES_FILE" \
    "$NEW_CRASHES" \
    "$LOG_DUMP" \
    "$ANDROID_APK_OK" \
    "$ANDROID_AVD_SMOKE" \
    "$MAX_RSS_MB" \
    "$MAX_RSS_DELTA_MB" \
    "$MAX_IDLE_CPU" \
    "$RECEIPT_PATH" <<'PY'
import datetime, json, re, sys

(
    head_sha,
    host,
    soak_seconds_s,
    result_json_path,
    ui_click_json_path,
    pbpaste_val,
    samples_path,
    new_crashes_s,
    log_dump_path,
    android_apk_ok_s,
    android_avd_smoke,
    max_rss_mb_s,
    max_rss_delta_mb_s,
    max_idle_cpu_s,
    receipt_path,
) = sys.argv[1:]

soak_seconds = int(soak_seconds_s)
new_crashes = int(new_crashes_s)
android_apk_ok = android_apk_ok_s == "true"
max_rss_limit = float(max_rss_mb_s)
max_delta_limit = float(max_rss_delta_mb_s)
max_idle_cpu_limit = float(max_idle_cpu_s)

with open(result_json_path, "r", encoding="utf-8") as f:
    soak = json.load(f)

with open(ui_click_json_path, "r", encoding="utf-8") as f:
    ui_click = json.load(f)

ui_click_ok = bool(ui_click.get("ui_click_ok", False))
ui_click_failures = list(ui_click.get("failures", []))

item_count = int(soak.get("itemCount", 0))
vault_bytes = int(soak.get("vaultBytes", 0))
auth_lifecycle_ok = bool(soak.get("authLifecycleOk", False))
create_ok = bool(soak.get("createOk", False))
lifecycle_crud_ok = bool(soak.get("lifecycleCrudOk", False))
copied_user_ok = bool(soak.get("copiedUsernameMatch", False))
copied_pass_ok = bool(soak.get("copiedPasswordMatch", False))
copied_totp_ok = bool(soak.get("copiedTotpMatch", False))
pbpaste_ok = pbpaste_val.startswith("soak-user-") and pbpaste_val.endswith("@claviger.invalid")
copy_ok = copied_user_ok and copied_pass_ok and copied_totp_ok and pbpaste_ok
clipboard_lease_ok = bool(soak.get("clipboardLeaseOk", False))
ui_stress_ok = bool(soak.get("uiStressOk", False))

edit_saved = bool(soak.get("editSaved", False))
edit_persisted = bool(soak.get("editPersistedAfterRelock", False))
edit_ok = edit_saved and edit_persisted

qa_cycles = int(soak.get("quickAccessCycles", 0))
qa_esc_dismiss = int(soak.get("quickAccessEscDismiss", 0))

# Parse ps samples: elapsed,rss_kb,pcpu,state
rss_mb_list = []
cpu_list = []
idle_cpu_list = []
with open(samples_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        elapsed_s, rss_kb_s, pcpu_s, state = line.split(",")
        elapsed = int(elapsed_s)
        rss_mb = round(int(rss_kb_s) / 1024.0, 2)
        pcpu = float(pcpu_s)
        rss_mb_list.append(rss_mb)
        cpu_list.append(pcpu)
        if elapsed >= 10:
            idle_cpu_list.append(pcpu)

if not rss_mb_list:
    sys.exit("GATE 3 FAIL: zero ps samples recorded")

baseline_rss_mb = rss_mb_list[0]
peak_rss_mb = max(rss_mb_list)
end_rss_mb = rss_mb_list[-1]
rss_delta_mb = round(peak_rss_mb - baseline_rss_mb, 2)
avg_idle_cpu_pct = round(sum(idle_cpu_list) / len(idle_cpu_list), 2) if idle_cpu_list else round(sum(cpu_list) / len(cpu_list), 2)
max_idle_cpu_pct = round(max(idle_cpu_list), 2) if idle_cpu_list else round(max(cpu_list), 2)

# Gate 4: Unified log fault patterns
# Hard-zero patterns across the ENTIRE run (launch through shutdown):
hard_fault_patterns = [
    re.compile(r"layoutSubtreeIfNeeded"),
    re.compile(r"updateWindowContentSizeExtremaIfNecessary"),
    re.compile(r"_NSGlassEffectWindow"),
    re.compile(r"makeKeyWindow"),
    re.compile(r"AttributeGraph"),
]
# Interactive NSTableView delegate reentrancy: must be 0 after SOAK_INTERACTIVE_BEGIN
# (macOS 27 SwiftUI NavigationSplitView emits a known OS-level one-shot mount warning when List(selection:) first mounts).
table_reentrancy_pat = re.compile(r"NSTableView.*delegate.*reentr|reentr.*NSTableView|NSTableView delegate", re.IGNORECASE)

fault_lines = []
mount_table_warnings = 0
interactive_phase = False
log_line_count = 0
with open(log_dump_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        if "Claviger[" in line:
            log_line_count += 1
        if "SOAK_INTERACTIVE_BEGIN" in line:
            interactive_phase = True
        matched_hard = False
        for pat in hard_fault_patterns:
            if pat.search(line):
                fault_lines.append(line.strip())
                matched_hard = True
                break
        if not matched_hard and table_reentrancy_pat.search(line):
            if interactive_phase:
                fault_lines.append(line.strip())
            else:
                mount_table_warnings += 1

log_faults = len(fault_lines)
if log_line_count == 0:
    fault_lines.append("GATE 4 FAIL: unified log dump contained 0 Claviger lines (/usr/bin/log show failed or empty)")
    log_faults += 1
if not interactive_phase:
    fault_lines.append("GATE 4 FAIL: missing SOAK_INTERACTIVE_BEGIN marker in unified log")
    log_faults += 1

failures = []
if soak.get("status") != "ready":
    failures.append(f"soak status={soak.get('status')!r}")
if item_count < 500:
    failures.append(f"item_count={item_count} < 500")
if vault_bytes < 2_000_000:
    failures.append(f"vault_bytes={vault_bytes} < 2000000 (~2.5 MB)")
if not auth_lifecycle_ok:
    failures.append(f"auth_lifecycle_ok=False ({soak.get('authLifecycleError', '')})")
if not create_ok:
    failures.append(f"create_ok=False ({soak.get('createError', '')})")
if not lifecycle_crud_ok:
    failures.append(
        f"lifecycle_crud_ok=False (archive={soak.get('archiveOk')}, unarchive={soak.get('unarchiveOk')}, "
        f"trash={soak.get('trashOk')}, restore={soak.get('restoreOk')}, delete={soak.get('permanentDeleteOk')}, "
        f"err={soak.get('lifecycleError', '')})"
    )
if not copy_ok:
    failures.append(
        f"copy_ok=False (user={copied_user_ok}, pass={copied_pass_ok}, totp={copied_totp_ok}, pbpaste={pbpaste_ok})"
    )
if not clipboard_lease_ok:
    failures.append(
        f"clipboard_lease_ok=False (auto_clear={soak.get('clipboardAutoClearOk')}, "
        f"ext_preserved={soak.get('clipboardExternalOverwritePreserved')})"
    )
if not edit_ok:
    failures.append(f"edit_ok=False (saved={edit_saved}, persisted={edit_persisted}, err={soak.get('editError', '')})")
if not ui_stress_ok:
    failures.append("ui_stress_ok=False")
if not ui_click_ok:
    failures.append(f"ui_click_ok=False ({'; '.join(ui_click_failures)})")
if qa_cycles < 5:
    failures.append(f"quick_access_cycles={qa_cycles} < 5")
if qa_esc_dismiss < 5:
    failures.append(f"quick_access_esc_dismiss={qa_esc_dismiss} < 5")
if new_crashes > 0:
    failures.append(f"crashes={new_crashes} > 0")
if peak_rss_mb > max_rss_limit:
    failures.append(f"peak_rss_mb={peak_rss_mb} > {max_rss_limit}")
if rss_delta_mb > max_delta_limit:
    failures.append(f"rss_delta_mb={rss_delta_mb} > {max_delta_limit}")
if avg_idle_cpu_pct > max_idle_cpu_limit:
    failures.append(f"avg_idle_cpu_pct={avg_idle_cpu_pct} > {max_idle_cpu_limit}")
if log_faults > 0:
    failures.append(f"log_faults={log_faults} > 0")
if not android_apk_ok:
    failures.append("android_apk_ok=False")

passed = len(failures) == 0

receipt = {
    "passed": passed,
    "sha": head_sha,
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "host": host,
    "soak_seconds": soak_seconds,
    "item_count": item_count,
    "vault_bytes": vault_bytes,
    "baseline_rss_mb": baseline_rss_mb,
    "peak_rss_mb": peak_rss_mb,
    "end_rss_mb": end_rss_mb,
    "rss_delta_mb": rss_delta_mb,
    "avg_idle_cpu_pct": avg_idle_cpu_pct,
    "max_idle_cpu_pct": max_idle_cpu_pct,
    "crashes": new_crashes,
    "log_faults": log_faults,
    "log_lines_scanned": log_line_count,
    "mount_table_warnings": mount_table_warnings,
    "auth_lifecycle_ok": auth_lifecycle_ok,
    "create_ok": create_ok,
    "lifecycle_crud_ok": lifecycle_crud_ok,
    "edit_ok": edit_ok,
    "copy_ok": copy_ok,
    "clipboard_lease_ok": clipboard_lease_ok,
    "ui_stress_ok": ui_stress_ok,
    "ui_click_ok": ui_click_ok,
    "ui_click_summary": {
        "cold_start_ok": bool(ui_click.get("cold_start_ok", False)),
        "no_inline_aa_ok": bool(ui_click.get("no_inline_aa_ok", False)),
        "zero_hover_copy_ok": bool(ui_click.get("zero_hover_copy_ok", False)),
        "row2_inspector_non_blank_ok": bool(ui_click.get("row2_inspector_non_blank_ok", False)),
        "row2_inspector_pixel_stddev": ui_click.get("row2_inspector_pixel_stddev", 0),
        "row2_inspector_non_mode_pct": ui_click.get("row2_inspector_non_mode_pct", 0),
        "min_hit_box_w": ui_click.get("min_hit_box_w", 0),
        "min_hit_box_h": ui_click.get("min_hit_box_h", 0),
        "password_reveal_shift_px": ui_click.get("password_reveal_shift_px", -1),
        "notes_reveal_shift_px": ui_click.get("notes_reveal_shift_px", -1),
        "row_switch_checks": ui_click.get("row_switch_checks", {}),
        "search_checks": ui_click.get("search_checks", {}),
        "copy_checks": ui_click.get("copy_checks", {}),
        "reveal_checks": ui_click.get("reveal_checks", {}),
    },
    "quick_access_cycles": qa_cycles,
    "quick_access_esc_dismiss": qa_esc_dismiss,
    "android_apk_ok": android_apk_ok,
    "android_avd_smoke": android_avd_smoke,
    "failures": failures,
}

with open(receipt_path, "w", encoding="utf-8") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")

if fault_lines:
    print("GATE 4 UNIFIED LOG FAULTS (first 20):", file=sys.stderr)
    for fl in fault_lines[:20]:
        print("  " + fl, file=sys.stderr)

if not passed:
    print("E2E SOAK GATE FAILED:", file=sys.stderr)
    for err in failures:
        print("  - " + err, file=sys.stderr)
    sys.exit(1)

print(f"E2E SOAK GATE PASSED: {receipt_path}")
PY
