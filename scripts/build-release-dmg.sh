#!/usr/bin/env bash
set -euo pipefail

# Build, sign, optionally notarize, and package a self-contained macOS Claviger.app + .dmg.
#
# Environment variables (zero hardcoded secrets or Team IDs):
#   CLAVIGER_SIGN_IDENTITY     Developer ID Application signing identity (auto-detected if unset)
#   CLAVIGER_NOTARY_PROFILE    xcrun notarytool Keychain profile name (auto-detected if unset)
#   CLAVIGER_NOTARY_KEY_FILE   Optional App Store Connect API .p8 key file (with KEY_ID + ISSUER)
#   CLAVIGER_NOTARY_KEY_ID     Optional App Store Connect API Key ID
#   CLAVIGER_NOTARY_ISSUER     Optional App Store Connect API Issuer ID

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/dist"
DEFAULT_VERSION="$(sed -n 's/.*<key>CFBundleShortVersionString<\/key><string>\([^<]*\)<\/string>.*/\1/p' "$REPO_ROOT/scripts/build-native-app.sh" | head -n 1)"
APP_VERSION="${DEFAULT_VERSION:-1.0.10}"
NO_NOTARIZE=0
REQUIRE_AUTOFILL="${CLAVIGER_REQUIRE_AUTOFILL:-0}"

usage() {
  cat <<'EOF'
Usage: scripts/build-release-dmg.sh [options]

Options:
  --no-notarize          Skip Apple notarization and stapling (dry-run / local build)
  --require-autofill     Fail if ClavigerPasswordProvider.appex lacks provisioned AutoFill/Passkey entitlements
  --out <dir>            Output directory (default: dist/)
  --version <ver>        Override release version (default: parsed from scripts/build-native-app.sh)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-notarize)
      NO_NOTARIZE=1
      shift
      ;;
    --require-autofill)
      REQUIRE_AUTOFILL=1
      shift
      ;;
    --out)
      OUT_DIR="${2:?Missing value for --out}"
      shift 2
      ;;
    --version)
      APP_VERSION="${2:?Missing value for --version}"
      shift 2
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

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    exit 1
  }
}

require_cmd swift
require_cmd codesign
require_cmd hdiutil
require_cmd ditto
require_cmd xcrun
require_cmd shasum
require_cmd spctl
require_cmd plutil
require_cmd python3
require_cmd security

detect_developer_id_identity() {
  if [[ -n "${CLAVIGER_HOST_PROFILE:-}" && -f "${CLAVIGER_HOST_PROFILE:-}" ]]; then
    local matched
    matched="$(python3 "$REPO_ROOT/scripts/macos-entitlements.py" detect-identity --profile "$CLAVIGER_HOST_PROFILE" 2>/dev/null || true)"
    if [[ -n "$matched" ]]; then
      printf '%s\n' "$matched"
      return 0
    fi
  fi
  security find-identity -v -p codesigning 2>/dev/null \
    | sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' \
    | head -n 1
}

detect_notary_profile() {
  local prof
  while IFS= read -r prof; do
    [[ -n "$prof" ]] || continue
    if xcrun notarytool history --keychain-profile "$prof" >/dev/null 2>&1; then
      printf '%s\n' "$prof"
      return 0
    fi
  done < <(
    security dump-keychain 2>/dev/null \
      | sed -n 's/.*com\.apple\.gke\.notary\.tool\.saved-creds\.\([A-Za-z0-9._-]*\).*/\1/p' \
      | sort -u
  )
  return 1
}

SIGN_IDENTITY="${CLAVIGER_SIGN_IDENTITY:-}"
if [[ -z "$SIGN_IDENTITY" ]]; then
  SIGN_IDENTITY="$(detect_developer_id_identity || true)"
fi

IS_DEVELOPER_ID=0
if [[ -n "$SIGN_IDENTITY" && "$SIGN_IDENTITY" != "-" ]]; then
  IS_DEVELOPER_ID=1
fi

NOTARY_ARGS=()
if [[ "$NO_NOTARIZE" -eq 0 ]]; then
  if [[ "$IS_DEVELOPER_ID" -eq 0 ]]; then
    echo "Notarization requires a Developer ID Application signing identity (set CLAVIGER_SIGN_IDENTITY or pass --no-notarize)." >&2
    exit 2
  fi
  if [[ -n "${CLAVIGER_NOTARY_PROFILE:-}" ]]; then
    NOTARY_ARGS=(--keychain-profile "$CLAVIGER_NOTARY_PROFILE")
  elif [[ -n "${CLAVIGER_NOTARY_KEY_FILE:-}" ]]; then
    NOTARY_ARGS=(
      --key "$CLAVIGER_NOTARY_KEY_FILE"
      --key-id "${CLAVIGER_NOTARY_KEY_ID:?Missing CLAVIGER_NOTARY_KEY_ID}"
      --issuer "${CLAVIGER_NOTARY_ISSUER:?Missing CLAVIGER_NOTARY_ISSUER}"
    )
  else
    DETECTED_PROFILE="$(detect_notary_profile || true)"
    if [[ -n "$DETECTED_PROFILE" ]]; then
      NOTARY_ARGS=(--keychain-profile "$DETECTED_PROFILE")
    else
      echo "No notarytool Keychain profile or API key configured." >&2
      echo "Set CLAVIGER_NOTARY_PROFILE (or CLAVIGER_NOTARY_KEY_FILE/KEY_ID/ISSUER), or pass --no-notarize." >&2
      exit 2
    fi
  fi
fi

if [[ -z "$SIGN_IDENTITY" ]]; then
  SIGN_IDENTITY="-"
fi

if [[ "$REQUIRE_AUTOFILL" -eq 1 ]]; then
  if [[ "$IS_DEVELOPER_ID" -eq 0 || -z "${CLAVIGER_HOST_PROFILE:-}" || -z "${CLAVIGER_EXTENSION_PROFILE:-}" || ! -f "${CLAVIGER_HOST_PROFILE:-}" || ! -f "${CLAVIGER_EXTENSION_PROFILE:-}" ]]; then
    echo "FAIL [autofill-doctor]: --require-autofill requires a Developer ID Application signing identity plus existing CLAVIGER_HOST_PROFILE and CLAVIGER_EXTENSION_PROFILE provisioning profiles." >&2
    exit 2
  fi
fi

GIT_SHA="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo "dev")"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

STAGE="$(mktemp -d "$OUT_DIR/.claviger-release.XXXXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

echo "==> Building Claviger v$APP_VERSION ($GIT_SHA)"
if [[ "$IS_DEVELOPER_ID" -eq 1 ]]; then
  echo "==> Code signing: Developer ID Application (hardened runtime + timestamp)"
else
  echo "==> Code signing: ad-hoc (-)"
fi

# 1. Build Release Claviger.app via canonical native build script
BUILT_APP="$(CLAVIGER_SIGN_IDENTITY="$SIGN_IDENTITY" "$REPO_ROOT/scripts/build-native-app.sh")"
if [[ ! -d "$BUILT_APP" ]]; then
  echo "Expected built app not found at $BUILT_APP" >&2
  exit 1
fi

# 2. Stage bundle and ensure CFBundleShortVersionString matches requested version
BUNDLE="$STAGE/Claviger.app"
ditto "$BUILT_APP" "$BUNDLE"
plutil -replace CFBundleShortVersionString -string "$APP_VERSION" "$BUNDLE/Contents/Info.plist"
APPEX_PATH="$BUNDLE/Contents/PlugIns/ClavigerPasswordProvider.appex"
if [[ -d "$APPEX_PATH" ]]; then
  plutil -replace CFBundleShortVersionString -string "$APP_VERSION" "$APPEX_PATH/Contents/Info.plist"
fi

# 3. Inside-out code signing (hardened runtime + timestamp for Developer ID)
SIGN_ARGS=(--force --sign "$SIGN_IDENTITY")
if [[ "$IS_DEVELOPER_ID" -eq 1 ]]; then
  SIGN_ARGS=(--force --sign "$SIGN_IDENTITY" --options runtime --timestamp)
fi

PROVISIONED_AUTOFILL=0
MERGED_HOST_ENTS=""
MERGED_PROVIDER_ENTS=""
if [[ "$IS_DEVELOPER_ID" -eq 1 && -n "${CLAVIGER_HOST_PROFILE:-}" && -n "${CLAVIGER_EXTENSION_PROFILE:-}" ]]; then
  if [[ ! -f "$CLAVIGER_HOST_PROFILE" || ! -f "$CLAVIGER_EXTENSION_PROFILE" ]]; then
    echo "FAIL [autofill-doctor]: CLAVIGER_HOST_PROFILE and CLAVIGER_EXTENSION_PROFILE must point to existing .provisionprofile files." >&2
    exit 1
  fi
  PROVISIONED_AUTOFILL=1
  HOST_BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$BUNDLE/Contents/Info.plist")"
  cp "$CLAVIGER_HOST_PROFILE" "$BUNDLE/Contents/embedded.provisionprofile"
  MERGED_HOST_ENTS="$STAGE/Host.merged.entitlements"
  python3 "$REPO_ROOT/scripts/macos-entitlements.py" merge \
    --base "$REPO_ROOT/apps/apple/CredentialProvider/Support/Host.entitlements" \
    --profile "$BUNDLE/Contents/embedded.provisionprofile" \
    --bundle-id "$HOST_BUNDLE_ID" \
    --shared-group-suffix "$HOST_BUNDLE_ID" \
    --identity "$SIGN_IDENTITY" \
    --out "$MERGED_HOST_ENTS"
  if [[ -d "$APPEX_PATH" ]]; then
    APPEX_BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APPEX_PATH/Contents/Info.plist")"
    cp "$CLAVIGER_EXTENSION_PROFILE" "$APPEX_PATH/Contents/embedded.provisionprofile"
    MERGED_PROVIDER_ENTS="$STAGE/Provider.merged.entitlements"
    python3 "$REPO_ROOT/scripts/macos-entitlements.py" merge \
      --base "$REPO_ROOT/apps/apple/CredentialProvider/Support/Provider.entitlements" \
      --profile "$APPEX_PATH/Contents/embedded.provisionprofile" \
      --bundle-id "$APPEX_BUNDLE_ID" \
      --shared-group-suffix "$HOST_BUNDLE_ID" \
      --identity "$SIGN_IDENTITY" \
      --out "$MERGED_PROVIDER_ENTS"
  fi
fi

echo "==> Signing nested components and Claviger.app inside-out..."
for nested_root in "$BUNDLE/Contents/Helpers" "$BUNDLE/Contents/Frameworks" "$BUNDLE/Contents/PlugIns" "$BUNDLE/Contents/XPCServices"; do
  if [[ -d "$nested_root" ]]; then
    while IFS= read -r item; do
      [[ -n "$item" ]] || continue
      if [[ "$PROVISIONED_AUTOFILL" -eq 1 && "$item" == "$APPEX_PATH" ]]; then
        codesign "${SIGN_ARGS[@]}" --entitlements "$MERGED_PROVIDER_ENTS" "$item"
      else
        codesign "${SIGN_ARGS[@]}" "$item"
      fi
    done < <(
      find "$nested_root" \( -type f -perm -111 -o -name "*.dylib" -o -name "*.so" -o -name "*.xpc" -o -name "*.appex" -o -name "*.framework" -o -name "*.app" \) \
        | awk '{ print gsub(/\//, "/"), $0 }' \
        | sort -rn \
        | cut -d' ' -f2-
    )
  fi
done

if [[ "$PROVISIONED_AUTOFILL" -eq 1 ]]; then
  codesign "${SIGN_ARGS[@]}" --entitlements "$MERGED_HOST_ENTS" "$BUNDLE"
else
  codesign "${SIGN_ARGS[@]}" "$BUNDLE"
  if [[ -d "$APPEX_PATH" ]]; then
    echo "==> Note: ClavigerPasswordProvider.appex signed without restricted AutoFill entitlements (AMFI-safe). Supply CLAVIGER_HOST_PROFILE and CLAVIGER_EXTENSION_PROFILE for System Settings AutoFill activation."
  fi
fi
echo "==> Verifying app bundle signature..."
codesign --verify --deep --strict "$BUNDLE"

# 3b. AutoFill & Passkeys .appex Entitlement Doctor (AMFI profile-match guard)
echo "==> Running AutoFill .appex entitlement doctor..."
if [[ ! -d "$APPEX_PATH" ]]; then
  echo "FAIL [autofill-doctor]: ClavigerPasswordProvider.appex is missing from $BUNDLE/Contents/PlugIns/." >&2
  exit 1
fi
HOST_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$BUNDLE/Contents/Info.plist" 2>/dev/null || true)"
HOST_BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$BUNDLE/Contents/Info.plist" 2>/dev/null || true)"
APPEX_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APPEX_PATH/Contents/Info.plist" 2>/dev/null || true)"
APPEX_BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APPEX_PATH/Contents/Info.plist" 2>/dev/null || true)"
PROVIDES_PASSKEYS="$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasskeys' "$APPEX_PATH/Contents/Info.plist" 2>/dev/null || true)"
if [[ "$HOST_VER" != "$APPEX_VER" || "$HOST_BUILD" != "$APPEX_BUILD" ]]; then
  echo "FAIL [autofill-doctor]: Version mismatch between host ($HOST_VER/$HOST_BUILD) and ClavigerPasswordProvider.appex ($APPEX_VER/$APPEX_BUILD)." >&2
  exit 1
fi
if [[ "$PROVIDES_PASSKEYS" != "true" ]]; then
  echo "FAIL [autofill-doctor]: ClavigerPasswordProvider.appex Info.plist must declare ProvidesPasskeys=true (got ${PROVIDES_PASSKEYS:-<missing>})." >&2
  exit 1
fi
DOCTOR_ARGS=(verify --bundle "$BUNDLE" --appex "$APPEX_PATH")
if [[ "$REQUIRE_AUTOFILL" -eq 1 ]]; then
  DOCTOR_ARGS+=(--require-autofill)
fi
python3 "$REPO_ROOT/scripts/macos-entitlements.py" "${DOCTOR_ARGS[@]}"
APPEX_ENTS="$(codesign -d --entitlements - --xml "$APPEX_PATH" 2>/dev/null || true)"
if printf '%s' "$APPEX_ENTS" | grep -q "com.apple.developer.authentication-services.autofill-credential-provider" && [[ -f "$APPEX_PATH/Contents/embedded.provisionprofile" ]]; then
  echo "PASS [autofill-doctor]: ClavigerPasswordProvider.appex ($APPEX_VER/$APPEX_BUILD) signed with ProvidesPasskeys=true, embedded provisioning profile, profile-matched identity/group entitlements, and AutoFill credential provider entitlement."
elif [[ "$REQUIRE_AUTOFILL" -eq 1 ]]; then
  echo "FAIL [autofill-doctor]: --require-autofill failed — com.apple.developer.authentication-services.autofill-credential-provider entitlement or embedded.provisionprofile missing on $APPEX_PATH." >&2
  exit 1
else
  echo "WARN [autofill-doctor]: AMFI-safe fallback active ($APPEX_VER/$APPEX_BUILD, ProvidesPasskeys=true) — restricted AutoFill entitlements omitted because provisioning profiles were not supplied. Pass --require-autofill with CLAVIGER_HOST_PROFILE and CLAVIGER_EXTENSION_PROFILE for production System Settings AutoFill activation." >&2
fi

# 4. Optional notarization & stapling of .app before DMG packaging
APP_SUBMISSION_ID=""
APP_STATUS=""
if [[ "$NO_NOTARIZE" -eq 0 ]]; then
  echo "==> Submitting Claviger.app archive for Apple notarization..."
  APP_ZIP="$STAGE/Claviger-$APP_VERSION.zip"
  ditto -c -k --sequesterRsrc --keepParent "$BUNDLE" "$APP_ZIP"
  xcrun notarytool submit "$APP_ZIP" "${NOTARY_ARGS[@]}" --wait --output-format json > "$STAGE/app-notary.json"
  APP_SUBMISSION_ID="$(plutil -extract id raw "$STAGE/app-notary.json" 2>/dev/null || true)"
  APP_STATUS="$(plutil -extract status raw "$STAGE/app-notary.json")"
  if [[ "$APP_STATUS" != "Accepted" ]]; then
    echo "Apple notarization failed for Claviger.app (status=$APP_STATUS, id=$APP_SUBMISSION_ID)." >&2
    exit 1
  fi
  xcrun stapler staple "$BUNDLE"
  xcrun stapler validate "$BUNDLE"
  spctl --assess --type execute --verbose=4 "$BUNDLE"
fi

# 5. Package DMG with /Applications symlink
DMG_NAME="Claviger-$APP_VERSION.dmg"
DMG_STAGE="$STAGE/dmg-root"
DMG_STAGED_PATH="$STAGE/$DMG_NAME"
mkdir -p "$DMG_STAGE"
ditto "$BUNDLE" "$DMG_STAGE/Claviger.app"
ln -s /Applications "$DMG_STAGE/Applications"

echo "==> Packaging $DMG_NAME..."
hdiutil create \
  -volname "Claviger $APP_VERSION" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_STAGED_PATH"

if [[ "$IS_DEVELOPER_ID" -eq 1 ]]; then
  echo "==> Signing $DMG_NAME..."
  codesign --force --sign "$SIGN_IDENTITY" --timestamp "$DMG_STAGED_PATH"
fi

# 6. Optional notarization & stapling of .dmg
DMG_SUBMISSION_ID=""
DMG_STATUS=""
if [[ "$NO_NOTARIZE" -eq 0 ]]; then
  echo "==> Submitting $DMG_NAME for Apple notarization..."
  xcrun notarytool submit "$DMG_STAGED_PATH" "${NOTARY_ARGS[@]}" --wait --output-format json > "$STAGE/dmg-notary.json"
  DMG_SUBMISSION_ID="$(plutil -extract id raw "$STAGE/dmg-notary.json" 2>/dev/null || true)"
  DMG_STATUS="$(plutil -extract status raw "$STAGE/dmg-notary.json")"
  if [[ "$DMG_STATUS" != "Accepted" ]]; then
    echo "Apple notarization failed for $DMG_NAME (status=$DMG_STATUS, id=$DMG_SUBMISSION_ID)." >&2
    exit 1
  fi
  xcrun stapler staple "$DMG_STAGED_PATH"
  xcrun stapler validate "$DMG_STAGED_PATH"
  spctl --assess --type open --context context:primary-signature --verbose=4 "$DMG_STAGED_PATH"
else
  echo "==> Notarization skipped (--no-notarize)."
fi

# 7. Finalize artifacts, SHA-256 checksum, and redacted notarization receipt
FINAL_DMG="$OUT_DIR/$DMG_NAME"
FINAL_SHA="$OUT_DIR/$DMG_NAME.sha256"
mv -f "$DMG_STAGED_PATH" "$FINAL_DMG"
(cd "$OUT_DIR" && shasum -a 256 "$DMG_NAME" > "$DMG_NAME.sha256")

if [[ "$NO_NOTARIZE" -eq 0 ]]; then
  FINAL_NOTARY="$OUT_DIR/notary.json"
  NOTARIZED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  python3 - "$FINAL_NOTARY" "$APP_VERSION" "$GIT_SHA" "$APP_SUBMISSION_ID" "$APP_STATUS" "$DMG_SUBMISSION_ID" "$DMG_STATUS" "$NOTARIZED_AT" <<'PY'
import json, sys
out, ver, sha, app_id, app_st, dmg_id, dmg_st, ts = sys.argv[1:]
payload = {
    "version": ver,
    "commit": sha,
    "app": {"submissionId": app_id, "status": app_st},
    "dmg": {"submissionId": dmg_id, "status": dmg_st},
    "status": dmg_st,
    "notarizedAt": ts,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
PY
fi

echo "==> Release artifacts ready:"
echo "    DMG:    $FINAL_DMG"
echo "    SHA256: $FINAL_SHA"
if [[ "$NO_NOTARIZE" -eq 0 ]]; then
  echo "    NOTARY: $OUT_DIR/notary.json (status=$DMG_STATUS, id=$DMG_SUBMISSION_ID)"
fi
