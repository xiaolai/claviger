#!/usr/bin/env bash
set -euo pipefail

# Template for deploying Claviger to your own Apple devices.
# Copy to scripts/deploy-personal.sh (git-ignored) and set your own environment variables.

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

APPLE_TEAM_ID="${APPLE_TEAM_ID:?Set APPLE_TEAM_ID to your Apple Developer Team ID}"
SIGNING_IDENTITY="${SIGNING_IDENTITY:-Developer ID Application: Your Name (${APPLE_TEAM_ID})}"
IOS_BUNDLE_ID="${IOS_BUNDLE_ID:-pro.claviger.ios}"
REMOTE_MAC_HOST="${REMOTE_MAC_HOST:-}"
IOS_DEVICE_NAME="${IOS_DEVICE_NAME:-}"

DO_LOCAL_MAC=0
DO_REMOTE_MAC=0
DO_IOS=0
DRY_RUN=0
SKIP_E2E_GATE=0
NO_LAUNCH="${CLAVIGER_NO_LAUNCH:-0}"

usage() {
    cat <<'EOF'
Usage: scripts/deploy-personal.sh [OPTIONS]

Deploy Claviger to personal Apple devices (local macOS, optional remote macOS via SSH, and physical iOS devices).

Options:
  --all          Deploy to local macOS, remote macOS (if REMOTE_MAC_HOST is set), and iOS (if IOS_DEVICE_NAME is set)
  --local-mac    Build, sign, and install /Applications/Claviger.app locally
  --remote-mac   Sync signed Claviger.app to $REMOTE_MAC_HOST:/Applications/Claviger.app
  --ios          Build and install iOS app to physical device(s) matching $IOS_DEVICE_NAME
  --no-launch    Install without launching Claviger.app
  --dry-run      Print actions without modifying devices or installing apps
  --skip-e2e-gate Bypass mandatory SHA-bound E2E soak receipt check (NOT recommended; prints loud warning)
  -h, --help     Show this help message

Environment variables:
  APPLE_TEAM_ID       Required Apple Developer Team ID (10-character alphanumeric)
  SIGNING_IDENTITY    macOS Developer ID Application signing identity
  IOS_BUNDLE_ID       iOS bundle identifier (default: pro.claviger.ios)
  REMOTE_MAC_HOST     Optional SSH host alias for remote Mac
  IOS_DEVICE_NAME     Optional comma-separated physical iOS device names
  CLAVIGER_NO_LAUNCH  Set to 1 to skip launching Claviger.app after install
EOF
}

if [[ $# -eq 0 ]]; then
    DO_LOCAL_MAC=1
    [[ -n "$REMOTE_MAC_HOST" ]] && DO_REMOTE_MAC=1
    [[ -n "$IOS_DEVICE_NAME" ]] && DO_IOS=1
else
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --all)
                DO_LOCAL_MAC=1
                [[ -n "$REMOTE_MAC_HOST" ]] && DO_REMOTE_MAC=1
                [[ -n "$IOS_DEVICE_NAME" ]] && DO_IOS=1
                ;;
            --local-mac) DO_LOCAL_MAC=1 ;;
            --remote-mac) DO_REMOTE_MAC=1 ;;
            --ios) DO_IOS=1 ;;
            --no-launch) NO_LAUNCH=1 ;;
            --dry-run) DRY_RUN=1 ;;
            --skip-e2e-gate) SKIP_E2E_GATE=1 ;;
            -h|--help) usage; exit 0 ;;
            *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        esac
        shift
    done
fi

log() {
    printf '[deploy-personal] %s\n' "$*"
}

enforce_e2e_receipt_gate() {
    if [[ $SKIP_E2E_GATE -eq 1 ]]; then
        printf '[deploy-personal] WARNING: --skip-e2e-gate specified — BYPASSING mandatory SHA-bound E2E soak receipt lock! DO NOT ship unverified builds.\n' >&2
        return 0
    fi
    "$ROOT/scripts/verify-e2e-receipt.sh" --repo "$ROOT"
}

enforce_e2e_receipt_gate

MAC_APP_BUILT=0
MAC_APP_PATH="$ROOT/.native-build/Claviger.app"

build_and_sign_macos() {
    if [[ $MAC_APP_BUILT -eq 1 ]]; then
        return 0
    fi
    if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] Would run scripts/build-native-app.sh and sign with '$SIGNING_IDENTITY'"
        MAC_APP_BUILT=1
        return 0
    fi
    log "Building macOS app via scripts/build-native-app.sh..."
    MAC_APP_PATH="$("$ROOT/scripts/build-native-app.sh")"
    log "Signing $MAC_APP_PATH with '$SIGNING_IDENTITY'..."
    codesign --force --deep --options runtime --sign "$SIGNING_IDENTITY" "$MAC_APP_PATH"
    codesign --verify --deep --strict "$MAC_APP_PATH"
    MAC_APP_BUILT=1
}

deploy_local_mac() {
    build_and_sign_macos
    if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] Would install $MAC_APP_PATH -> /Applications/Claviger.app"
        return 0
    fi
    osascript -e 'tell application "Claviger" to quit' >/dev/null 2>&1 || true
    rm -rf /Applications/Claviger.app
    ditto "$MAC_APP_PATH" /Applications/Claviger.app
    touch /Applications/Claviger.app
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f /Applications/Claviger.app >/dev/null 2>&1 || true
    codesign --verify --deep --strict /Applications/Claviger.app
    if [[ "$NO_LAUNCH" != "1" ]]; then
        open -g -a /Applications/Claviger.app
    fi
    log "RESULT local-mac: OK (/Applications/Claviger.app)"
}

deploy_remote_mac() {
    : "${REMOTE_MAC_HOST:?Set REMOTE_MAC_HOST to deploy to a remote Mac}"
    build_and_sign_macos
    if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] Would rsync $MAC_APP_PATH/ -> ${REMOTE_MAC_HOST}:/Applications/Claviger.app/"
        return 0
    fi
    ssh -o BatchMode=yes "$REMOTE_MAC_HOST" true
    ssh -o BatchMode=yes "$REMOTE_MAC_HOST" 'osascript -e "tell application \"Claviger\" to quit" >/dev/null 2>&1 || true'
    rsync -az --delete "$MAC_APP_PATH/" "${REMOTE_MAC_HOST}:/Applications/Claviger.app/"
    ssh -o BatchMode=yes "$REMOTE_MAC_HOST" "touch /Applications/Claviger.app && /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f /Applications/Claviger.app >/dev/null 2>&1 || true"
    ssh -o BatchMode=yes "$REMOTE_MAC_HOST" "codesign --verify --deep --strict /Applications/Claviger.app"
    if [[ "$NO_LAUNCH" != "1" ]]; then
        ssh -o BatchMode=yes "$REMOTE_MAC_HOST" "open -g -a /Applications/Claviger.app" >/dev/null 2>&1 || true
    fi
    log "RESULT remote-mac: OK (${REMOTE_MAC_HOST}:/Applications/Claviger.app)"
}

deploy_ios() {
    : "${IOS_DEVICE_NAME:?Set IOS_DEVICE_NAME to a physical iOS device name}"
    if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] Would build iOS app (team=$APPLE_TEAM_ID, bundle=$IOS_BUNDLE_ID) for $IOS_DEVICE_NAME"
        return 0
    fi
    local mobile="$ROOT/apps/apple/Mobile"
    local output="$ROOT/.native-build/mobile-personal-device"
    mkdir -p "$output"

    local archive
    archive="$(CLAVIGER_NATIVE_TARGET=aarch64-apple-ios \
        CLAVIGER_RUST_TARGET_DIR="$output/rust-target" \
        "$ROOT/scripts/build-native-sdk.sh")"

    xcodegen generate --quiet --spec "$mobile/provider-project.yml" --project "$mobile"
    xcodebuild build -quiet \
        -project "$mobile/ClavigerMobileProvider.xcodeproj" \
        -scheme ClavigerMobile \
        -configuration Release \
        -sdk iphoneos \
        -destination 'generic/platform=iOS' \
        -derivedDataPath "$output" \
        -allowProvisioningUpdates \
        ARCHS=arm64 \
        CODE_SIGN_STYLE=Automatic \
        "DEVELOPMENT_TEAM=$APPLE_TEAM_ID" \
        "CLAVIGER_MOBILE_BUNDLE_ID=$IOS_BUNDLE_ID" \
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS=\$(inherited) CLAVIGER_WRITE_BUILD" \
        "OTHER_LDFLAGS=\$(inherited) \"$archive\""

    local ios_app="$output/Build/Products/Release-iphoneos/Claviger.app"
    xcrun devicectl device install app --device "$IOS_DEVICE_NAME" "$ios_app"
    log "RESULT ios[$IOS_DEVICE_NAME]: OK"
}

[[ $DO_LOCAL_MAC -eq 1 ]] && deploy_local_mac
[[ $DO_REMOTE_MAC -eq 1 ]] && deploy_remote_mac
[[ $DO_IOS -eq 1 ]] && deploy_ios
