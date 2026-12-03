#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf '%s\n' 'Usage: android-read-only.sh <signed fixture APK> <disposable fixture config>' >&2
    exit 2
fi
: "${CLAVIGER_ADB_SERIAL:?Set CLAVIGER_ADB_SERIAL to the provisioned test device.}"
apk=$1
configuration=$2
upgrade_apk=${CLAVIGER_ANDROID_UPGRADE_APK:-}
certificate="$(dirname "$configuration")/fixture.crt"
port=$(python3 - "$configuration" <<'PY'
from pathlib import Path
from urllib.parse import urlsplit
import json, sys
config=json.loads(Path(sys.argv[1]).read_text())
origin=urlsplit(config["url"])
assert origin.scheme=="https" and origin.netloc==f"localhost:{origin.port}" and not origin.path
assert config["primaryEmail"].endswith("@claviger.invalid")
print(origin.port)
PY
)
adb=(adb -s "$CLAVIGER_ADB_SERIAL")
package=dev.claviger.android.fixture
component="$package/dev.claviger.android.VaultInstrumentation"
credential_selector=${CLAVIGER_ANDROID_CREDENTIAL_SELECTOR_UI:-0}
case "$credential_selector" in
    0|1|passkey|register-passkey) ;;
    *) printf '%s\n' 'Set CLAVIGER_ANDROID_CREDENTIAL_SELECTOR_UI to 0, 1, passkey, or register-passkey.' >&2; exit 2 ;;
esac
if [[ $credential_selector != 0 && $CLAVIGER_ADB_SERIAL != emulator-* ]]; then
    printf '%s\n' 'Use a disposable emulator for the system credential selector test.' >&2
    exit 2
fi
if [[ -n $upgrade_apk || $credential_selector != 0 ]]; then
    : "${ANDROID_SDK_ROOT:?Set ANDROID_SDK_ROOT for APK identity checks.}"
    aapt="$ANDROID_SDK_ROOT/build-tools/36.1.0/aapt"
    for candidate in "$apk" "$upgrade_apk"; do
        [[ -n $candidate ]] || continue
        identity=$("$aapt" dump badging "$candidate" | awk '/^package:/{print}')
        if [[ $identity != "package: name='$package' "* ]]; then
            printf '%s\n' 'The APKs must have the isolated fixture application ID.' >&2
            exit 2
        fi
    done
fi
if "${adb[@]}" shell pm path "$package" | grep -q '^package:'; then
    printf '%s\n' 'The isolated fixture package is already installed. Use a separate test device.' >&2
    exit 2
fi
if "${adb[@]}" reverse --list | grep -Eq "[[:space:]]tcp:$port[[:space:]]"; then
    printf '%s\n' 'The fixture port is already forwarded.' >&2
    exit 2
fi
installed=false
forwarded=false
selector_settings_changed=false
restore_setting() {
    local name=$1 previous=$2
    if [[ $previous == null ]]; then
        "${adb[@]}" shell settings delete secure "$name" >&2
    else
        "${adb[@]}" shell settings put secure "$name" "$previous" >&2
    fi
}
cleanup() {
    if "$selector_settings_changed"; then
        restore_setting credential_service "$old_providers" || true
        restore_setting credential_service_primary "$old_primary_providers" || true
    fi
    if "$forwarded"; then "${adb[@]}" reverse --remove "tcp:$port" >&2 || true; fi
    if "$installed"; then "${adb[@]}" uninstall "$package" >&2 || true; fi
}
trap cleanup EXIT
"${adb[@]}" install "$apk" >&2
installed=true
"${adb[@]}" reverse "tcp:$port" "tcp:$port" >&2
forwarded=true
"${adb[@]}" shell -T "run-as $package sh -c 'mkdir -p files && cat > files/fixture.json'" < "$configuration"
"${adb[@]}" shell -T "run-as $package sh -c 'cat > files/fixture.crt'" < "$certificate"

cd -- "$(dirname -- "$0")/../.."
run_stage() {
    local stage=$1 expected upcoming reply
    read -r expected upcoming < <(node --input-type=module <<'JS'
import { totp } from "./tests/fixtures/totp.mjs";
const now = Math.floor(Date.now() / 1000);
const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
console.log(totp(seed, now, 8), totp(seed, now + 30, 8));
JS
)
    reply=$("${adb[@]}" shell am instrument -w -e stage "$stage" -e expectedOTP "$expected" \
        -e expectedNextOTP "$upcoming" "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS $stage six items and fixed-seed OTP"* ]]
}
if [[ $credential_selector != 0 ]]; then
    old_providers=$("${adb[@]}" shell settings get secure credential_service)
    old_primary_providers=$("${adb[@]}" shell settings get secure credential_service_primary)
    selector_settings_changed=true
    for setting in credential_service credential_service_primary; do
        "${adb[@]}" shell settings put secure "$setting" "$package/dev.claviger.android.CredentialService"
    done
    scenarios=(protected wrong-port stale missing-origin)
    if [[ $credential_selector == passkey || $credential_selector == register-passkey ]]; then
        scenarios=("$credential_selector")
    fi
    for scenario in "${scenarios[@]}"; do
        reply=$("${adb[@]}" shell am instrument -w -e stage credential-selector -e scenario "$scenario" "$component")
        printf '%s\n' "$reply"
        [[ $reply == *"claviger=PASS system credential selector $scenario"* ]]
    done
    exit
fi
if [[ ${CLAVIGER_ANDROID_GENERATOR_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage generator-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native password and passphrase generation, sensitive copy, expiry and lock"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_ATTACHMENT_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage attachment-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native attachment download, proof, collision and offline refusal"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native sign-in, protected row and lock UI"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_FILTERS_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage filters-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native folder, favorites and item types online and offline"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_CREATE_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage create-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native item creation and unconfirmed save"* ]]
    journal=$("${adb[@]}" shell run-as "$package" find no_backup -name 'create-*.v1' | tr -d '\r')
    [[ "$journal" =~ ^no_backup/create-[[:alnum:]_-]{43}\.v1$ ]]
    "${adb[@]}" exec-out run-as "$package" cat "$journal" | python3 -c '
import sys
data = sys.stdin.buffer.read()
assert data.startswith(b"\x01") and len(data) >= 29
assert all(value not in data for value in (b"Android created note", b"Retain this line", b"encryptedFor"))
print("The pending account-bound request remained encrypted on disk.")'
    "${adb[@]}" shell am force-stop "$package"
    reply=$("${adb[@]}" shell am instrument -w -e stage create-recovery-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native pending save recovery after Android process restart"* ]]
    [[ -z $("${adb[@]}" shell run-as "$package" find no_backup -name 'create-*.v1') ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_PROVIDER:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage provider "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS Credential Manager origin, port and exact-URL refusal"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_MFA:-0} == 1 ]]; then
    code=$(node --input-type=module - "$configuration" <<'JS'
import { readFileSync } from "node:fs";
import { totp } from "./tests/fixtures/totp.mjs";
const account = JSON.parse(readFileSync(process.argv[2], "utf8"));
console.log(totp(account.mfaSecret));
JS
)
    reply=$("${adb[@]}" shell am instrument -w -e stage mfa -e mfaCode "$code" "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS authenticator challenge and sign-in"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_LIFECYCLE_REPLAY_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage lifecycle-replay-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS Android lifecycle with lost Archive response"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_LIFECYCLE_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage lifecycle-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native Archive, Trash, Restore, Unarchive and password refusal"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_EDIT_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage edit-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native editor saved and reopened multiline notes"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_METADATA_UI:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage metadata-ui "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS native protected folder and favorite edits"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_METADATA_CONTRACT:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage metadata-contract "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS protected metadata edits and offline readback"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_EDIT:-0} == 1 ]]; then
    reply=$("${adb[@]}" shell am instrument -w -e stage edit "$component")
    printf '%s\n' "$reply"
    [[ $reply == *"claviger=PASS protected edit proof, stale conflict and lost-response recovery"* ]]
    exit
fi
if [[ ${CLAVIGER_ANDROID_RENEWAL:-0} == 1 ]]; then
    run_stage renewal
    exit
fi
run_stage online
"${adb[@]}" shell am force-stop "$package"
"${adb[@]}" reverse --remove "tcp:$port"
forwarded=false
if [[ -n $upgrade_apk ]]; then
    installed_version() {
        "${adb[@]}" shell dumpsys package "$package" |
            awk '/^[[:space:]]+versionCode=/ { if (!found++) { sub(/^.*versionCode=/, ""); print $1 } }'
    }
    offline_digest() {
        "${adb[@]}" shell run-as "$package" sha256sum no_backup/snapshot.v1 | awk '{ print $1 }'
    }
    baseline=$(installed_version)
    original=$(offline_digest)
    [[ $baseline =~ ^[0-9]+$ && $original =~ ^[a-f0-9]{64}$ ]]
    "${adb[@]}" install -r "$upgrade_apk" >&2
    upgraded=$(installed_version)
    [[ $upgraded =~ ^[0-9]+$ && $upgraded -gt $baseline ]]
    [[ $(offline_digest) == "$original" ]]
    run_stage offline
    "${adb[@]}" shell am force-stop "$package"
    if downgrade=$("${adb[@]}" install -r "$apk" 2>&1); then
        printf '%s\n' 'Android unexpectedly accepted an unflagged downgrade.' >&2
        exit 1
    fi
    [[ $downgrade == *INSTALL_FAILED_VERSION_DOWNGRADE* ]]
    "${adb[@]}" install -r -d "$apk" >&2
    [[ $(installed_version) == "$baseline" && $(offline_digest) == "$original" ]]
    run_stage offline
    printf 'Versions %s -> %s -> %s retained the same encrypted cache.\n' "$baseline" "$upgraded" "$baseline"
    exit
fi
run_stage offline
