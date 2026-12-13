#!/usr/bin/env bash
set -euo pipefail

# Build, verify, archive, and export Claviger for iOS & iPadOS App Store Connect.
# Reads APPLE_TEAM_ID strictly from environment (or --team-id); never stores signing secrets in git.
#
# Usage:
#   APPLE_TEAM_ID=<TEAM_ID> scripts/archive-mobile-appstore.sh [options]
#
# Options:
#   --team-id <id>                      Apple Developer Team ID (defaults to $APPLE_TEAM_ID)
#   --version <ver>                     Override MARKETING_VERSION (default: from project.yml)
#   --build-number <n>                  Override CURRENT_PROJECT_VERSION (default: from project.yml)
#   --output <dir>                      Output directory (default: .native-build/appstore-ios)
#   --archive-only                      Stop after creating & verifying .xcarchive (skip -exportArchive)
#   --unsigned                          Build unsigned .xcarchive for local CI verification (implies --archive-only)
#   --no-writes                         Disable CLAVIGER_WRITE_BUILD (default: enabled for App Store)
#   --manual-signing <host> <ext>       Use Manual Apple Distribution signing with profile names
#   -h, --help                          Show this help

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [[ -x "${HOME:-}/.cargo/bin/cargo" ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
fi
mobile="$root/apps/apple/Mobile"
export_template="$mobile/Support/ExportOptions-AppStore.plist"
output="$root/.native-build/appstore-ios"
team_id="${APPLE_TEAM_ID:-}"
marketing_version=""
build_number=""
archive_only=0
unsigned=0
enable_writes=1
manual_host_profile=""
manual_ext_profile=""

usage() {
    sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit "${1:-2}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --team-id)
            team_id="${2:?Missing value for --team-id}"
            shift 2
            ;;
        --version)
            marketing_version="${2:?Missing value for --version}"
            shift 2
            ;;
        --build-number)
            build_number="${2:?Missing value for --build-number}"
            shift 2
            ;;
        --output)
            output="${2:?Missing value for --output}"
            shift 2
            ;;
        --archive-only)
            archive_only=1
            shift
            ;;
        --unsigned)
            unsigned=1
            archive_only=1
            shift
            ;;
        --no-writes)
            enable_writes=0
            shift
            ;;
        --manual-signing)
            manual_host_profile="${2:?Missing host profile for --manual-signing}"
            manual_ext_profile="${3:?Missing extension profile for --manual-signing}"
            shift 3
            ;;
        -h|--help)
            usage 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            usage 2
            ;;
    esac
done

if [[ "$unsigned" -eq 0 ]]; then
    if [[ -z "$team_id" ]]; then
        printf 'FAIL: APPLE_TEAM_ID is required for signed App Store archives (set APPLE_TEAM_ID or pass --team-id; or pass --unsigned for local CI dry-run).\n' >&2
        exit 2
    fi
    if [[ ! "$team_id" =~ ^[A-Z0-9]{10}$ ]]; then
        printf 'FAIL: APPLE_TEAM_ID must be a 10-character uppercase alphanumeric Apple Team ID.\n' >&2
        exit 2
    fi
fi

command -v xcodegen >/dev/null 2>&1 || { printf 'FAIL: xcodegen not found in PATH.\n' >&2; exit 1; }
command -v xcodebuild >/dev/null 2>&1 || { printf 'FAIL: xcodebuild not found in PATH.\n' >&2; exit 1; }
test -f "$export_template" || { printf 'FAIL: missing template %s\n' "$export_template" >&2; exit 1; }

mkdir -p "$output"
archive_path="$output/ClavigerMobile.xcarchive"
export_path="$output/export"
rm -rf "$archive_path" "$export_path"

printf '==> [1/4] Building Rust device static library (aarch64-apple-ios)...\n' >&2
ios_rust_lib=$(CLAVIGER_NATIVE_TARGET=aarch64-apple-ios \
    CLAVIGER_RUST_TARGET_DIR="$root/.native-build/apple-mobile" \
    "$root/scripts/build-native-sdk.sh")

lipo_info=$(lipo -info "$ios_rust_lib")
printf '    lipo -info: %s\n' "$lipo_info" >&2
if [[ "$lipo_info" != *"architecture: arm64"* ]] || [[ "$lipo_info" == *"x86_64"* ]]; then
    printf 'FAIL: Rust static library must be arm64 device-only (got: %s)\n' "$lipo_info" >&2
    exit 1
fi

printf '==> [2/4] Generating ClavigerMobileProvider.xcodeproj...\n' >&2
xcodegen generate --quiet --spec "$mobile/provider-project.yml" --project "$mobile" >&2

conditions=('$(inherited)')
if [[ "$enable_writes" -eq 1 ]]; then
    conditions+=(CLAVIGER_WRITE_BUILD)
fi

xcode_args=(
    archive
    -project "$mobile/ClavigerMobileProvider.xcodeproj"
    -scheme ClavigerMobile
    -configuration Release
    -sdk iphoneos
    -destination 'generic/platform=iOS'
    -archivePath "$archive_path"
    ARCHS=arm64
    DEAD_CODE_STRIPPING=YES
    "SWIFT_ACTIVE_COMPILATION_CONDITIONS=${conditions[*]}"
    "OTHER_LDFLAGS=\$(inherited) \"$ios_rust_lib\""
)

if [[ -n "$marketing_version" ]]; then
    xcode_args+=("MARKETING_VERSION=$marketing_version")
fi
if [[ -n "$build_number" ]]; then
    xcode_args+=("CURRENT_PROJECT_VERSION=$build_number")
fi

if [[ "$unsigned" -eq 1 ]]; then
    xcode_args+=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
elif [[ -n "$manual_host_profile" ]]; then
    xcode_args+=(
        "DEVELOPMENT_TEAM=$team_id"
        CODE_SIGN_STYLE=Manual
        "CODE_SIGN_IDENTITY=Apple Distribution"
        "CLAVIGER_HOST_PROFILE=$manual_host_profile"
        "CLAVIGER_EXTENSION_PROFILE=$manual_ext_profile"
    )
else
    xcode_args+=(
        "DEVELOPMENT_TEAM=$team_id"
        CODE_SIGN_STYLE=Automatic
        "CLAVIGER_HOST_PROFILE="
        "CLAVIGER_EXTENSION_PROFILE="
        -allowProvisioningUpdates
    )
fi

printf '==> [3/4] Archiving ClavigerMobile.xcarchive...\n' >&2
xcodebuild "${xcode_args[@]}" >&2

app_in_archive="$archive_path/Products/Applications/Claviger.app"
appex_in_archive="$app_in_archive/PlugIns/ClavigerMobilePasswordProvider.appex"

printf '==> [4/4] Verifying App Store archive invariants...\n' >&2
test -x "$app_in_archive/Claviger"
test -x "$appex_in_archive/ClavigerMobilePasswordProvider"
test -f "$app_in_archive/PrivacyInfo.xcprivacy"
test -f "$appex_in_archive/PrivacyInfo.xcprivacy"
for loc in en zh-Hans zh-Hant ja ko de fr es pt-BR it ru nl pl tr uk vi id th hi sv ar he; do
    for lfile in Localizable.strings Localizable.stringsdict InfoPlist.strings; do
        test -f "$app_in_archive/$loc.lproj/$lfile"
        test -f "$appex_in_archive/$loc.lproj/$lfile"
    done
done
plutil -lint "$app_in_archive/PrivacyInfo.xcprivacy" >/dev/null
plutil -lint "$appex_in_archive/PrivacyInfo.xcprivacy" >/dev/null
plutil -lint "$app_in_archive/Info.plist" >/dev/null
plutil -lint "$appex_in_archive/Info.plist" >/dev/null

# Verify zero simulator slices in both Mach-O executables
for bin in "$app_in_archive/Claviger" "$appex_in_archive/ClavigerMobilePasswordProvider"; do
    build_info=$(xcrun vtool -show-build "$bin")
    if ! printf '%s\n' "$build_info" | grep -q "platform IOS$"; then
        printf 'FAIL: %s does not target device platform IOS:\n%s\n' "$bin" "$build_info" >&2
        exit 1
    fi
    if printf '%s\n' "$build_info" | grep -q "IOSSIMULATOR"; then
        printf 'FAIL: simulator slice detected in %s\n' "$bin" >&2
        exit 1
    fi
done

host_enc=$(/usr/libexec/PlistBuddy -c 'Print :ITSAppUsesNonExemptEncryption' "$app_in_archive/Info.plist" 2>/dev/null || true)
ext_enc=$(/usr/libexec/PlistBuddy -c 'Print :ITSAppUsesNonExemptEncryption' "$appex_in_archive/Info.plist" 2>/dev/null || true)
host_ver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app_in_archive/Info.plist")
host_bld=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app_in_archive/Info.plist")
ext_ver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$appex_in_archive/Info.plist")
ext_bld=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$appex_in_archive/Info.plist")
passkeys=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasskeys' "$appex_in_archive/Info.plist" 2>/dev/null || true)
passwords=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasswords' "$appex_in_archive/Info.plist" 2>/dev/null || true)
otc=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesOneTimeCodes' "$appex_in_archive/Info.plist" 2>/dev/null || true)

[[ "$host_enc" == "false" ]] || { printf 'FAIL: host Info.plist missing ITSAppUsesNonExemptEncryption=false (got %s)\n' "$host_enc" >&2; exit 1; }
[[ "$ext_enc" == "false" ]] || { printf 'FAIL: extension Info.plist missing ITSAppUsesNonExemptEncryption=false (got %s)\n' "$ext_enc" >&2; exit 1; }
[[ "$passwords" == "true" ]] || { printf 'FAIL: extension Info.plist missing ProvidesPasswords=true (got %s)\n' "$passwords" >&2; exit 1; }
[[ "$passkeys" == "true" ]] || { printf 'FAIL: extension Info.plist missing ProvidesPasskeys=true (got %s)\n' "$passkeys" >&2; exit 1; }
[[ "$otc" == "true" ]] || { printf 'FAIL: extension Info.plist missing ProvidesOneTimeCodes=true (got %s)\n' "$otc" >&2; exit 1; }
[[ "$host_ver" == "$ext_ver" && "$host_bld" == "$ext_bld" ]] || {
    printf 'FAIL: version mismatch host (%s/%s) vs extension (%s/%s)\n' "$host_ver" "$host_bld" "$ext_ver" "$ext_bld" >&2
    exit 1
}

printf 'PASS: iOS archive verified (%s/%s, IOS device arm64, PrivacyInfo.xcprivacy x2, ITSAppUsesNonExemptEncryption=false, ProvidesPasskeys=true).\n' "$host_ver" "$host_bld" >&2

if [[ "$archive_only" -eq 1 ]]; then
    printf '%s\n' "$archive_path"
    exit 0
fi

tmp_export_dir=$(mktemp -d "${TMPDIR:-/tmp}/claviger-ios-export.XXXXXX")
trap 'rm -rf -- "$tmp_export_dir"' EXIT
tmp_export_plist="$tmp_export_dir/export.plist"
cp "$export_template" "$tmp_export_plist"
plutil -replace teamID -string "$team_id" "$tmp_export_plist"

export_args=(
    -exportArchive
    -archivePath "$archive_path"
    -exportPath "$export_path"
    -exportOptionsPlist "$tmp_export_plist"
)

if [[ -n "$manual_host_profile" ]]; then
    plutil -replace signingStyle -string "manual" "$tmp_export_plist"
    /usr/libexec/PlistBuddy -c "Add :provisioningProfiles dict" "$tmp_export_plist" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Add :provisioningProfiles:pro.claviger.app string $manual_host_profile" "$tmp_export_plist"
    /usr/libexec/PlistBuddy -c "Add :provisioningProfiles:pro.claviger.app.autofill string $manual_ext_profile" "$tmp_export_plist"
else
    export_args+=(-allowProvisioningUpdates)
fi

printf '==> Exporting App Store .ipa...\n' >&2
xcodebuild "${export_args[@]}" >&2

ipa_path="$export_path/Claviger.ipa"
test -f "$ipa_path"
printf 'PASS: Exported %s\n' "$ipa_path" >&2
printf 'Next steps (validate & upload via Xcode Organizer or xcrun altool with your App Store Connect API key):\n' >&2
printf '  xcrun altool --validate-app -f "%s" -t ios\n' "$ipa_path" >&2
printf '  xcrun altool --upload-app   -f "%s" -t ios\n' "$ipa_path" >&2
printf '%s\n' "$ipa_path"
