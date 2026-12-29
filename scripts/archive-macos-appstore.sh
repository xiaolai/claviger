#!/usr/bin/env bash
set -euo pipefail

# Build, verify, archive, and export Claviger for the Mac App Store (App Sandbox + embedded AutoFill).
# Keeps Developer ID DMG build (scripts/build-native-app.sh / scripts/build-release-dmg.sh) untouched.
# Reads APPLE_TEAM_ID strictly from environment (or --team-id); never stores signing secrets in git.
#
# Usage:
#   APPLE_TEAM_ID=<TEAM_ID> scripts/archive-macos-appstore.sh [options]
#
# Options:
#   --team-id <id>                      Apple Developer Team ID (defaults to $APPLE_TEAM_ID)
#   --version <ver>                     Override MARKETING_VERSION (default: 1.0.10)
#   --build-number <n>                  Override CURRENT_PROJECT_VERSION (default: git rev-list --count HEAD)
#   --output <dir>                      Output directory (default: .native-build/appstore-macos)
#   --archive-only                      Stop after creating & verifying .xcarchive (skip -exportArchive)
#   --unsigned                          Build unsigned .xcarchive for local CI verification (implies --archive-only)
#   --manual-signing <host> <ext>       Use Manual Mac App Store signing with profile names
#   -h, --help                          Show this help

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [[ -x "${HOME:-}/.cargo/bin/cargo" ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
fi
apple="$root/apps/apple"
export_template="$apple/Support/ExportOptions-AppStore-macOS.plist"
output="$root/.native-build/appstore-macos"
team_id="${APPLE_TEAM_ID:-}"
marketing_version=""
build_number=$(git -C "$root" rev-list --count HEAD 2>/dev/null || echo 1)
archive_only=0
unsigned=0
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
        printf 'FAIL: APPLE_TEAM_ID is required for signed Mac App Store archives (set APPLE_TEAM_ID or pass --team-id; or pass --unsigned for local CI dry-run).\n' >&2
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
archive_path="$output/ClavigerMac.xcarchive"
export_path="$output/export"
rm -rf "$archive_path" "$export_path"

printf '==> [1/4] Building Rust macOS static library...\n' >&2
mac_rust_lib=$("$root/scripts/build-native-sdk.sh")
lipo_info=$(lipo -info "$mac_rust_lib")
printf '    lipo -info: %s\n' "$lipo_info" >&2

printf '==> [2/4] Generating ClavigerMac.xcodeproj...\n' >&2
xcodegen generate --quiet --spec "$apple/project.yml" --project "$apple" >&2

xcode_args=(
    archive
    -project "$apple/ClavigerMac.xcodeproj"
    -scheme Claviger
    -configuration Release
    -destination 'generic/platform=macOS'
    -archivePath "$archive_path"
    CURRENT_PROJECT_VERSION="$build_number"
    DEAD_CODE_STRIPPING=YES
    'SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) CLAVIGER_WRITE_BUILD CLAVIGER_APP_STORE'
    "OTHER_LDFLAGS=\$(inherited) \"$mac_rust_lib\""
)

if [[ -n "$marketing_version" ]]; then
    xcode_args+=("MARKETING_VERSION=$marketing_version")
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

printf '==> [3/4] Archiving ClavigerMac.xcarchive...\n' >&2
xcodebuild "${xcode_args[@]}" >&2

app_in_archive="$archive_path/Products/Applications/Claviger.app"
appex_in_archive="$app_in_archive/Contents/PlugIns/ClavigerPasswordProvider.appex"

printf '==> [4/4] Verifying Mac App Store archive invariants...\n' >&2
test -x "$app_in_archive/Contents/MacOS/Claviger"
test -x "$appex_in_archive/Contents/MacOS/ClavigerPasswordProvider"
test -f "$app_in_archive/Contents/Resources/PrivacyInfo.xcprivacy"
test -f "$appex_in_archive/Contents/Resources/PrivacyInfo.xcprivacy"
test -f "$app_in_archive/Contents/Resources/MenuBarIcon.pdf"
test -f "$app_in_archive/Contents/Resources/MenuBarIcon.png"
test -f "$app_in_archive/Contents/Resources/MenuBarIcon@2x.png"
for loc in en zh-Hans zh-Hant ja ko de fr es pt-BR it ru nl pl tr uk vi id th hi sv ar he; do
    for lfile in Localizable.strings Localizable.stringsdict InfoPlist.strings; do
        test -f "$app_in_archive/Contents/Resources/$loc.lproj/$lfile"
        test -f "$appex_in_archive/Contents/Resources/$loc.lproj/$lfile"
    done
done
plutil -lint "$app_in_archive/Contents/Resources/PrivacyInfo.xcprivacy" >/dev/null
plutil -lint "$appex_in_archive/Contents/Resources/PrivacyInfo.xcprivacy" >/dev/null
plutil -lint "$app_in_archive/Contents/Info.plist" >/dev/null
plutil -lint "$appex_in_archive/Contents/Info.plist" >/dev/null

host_enc=$(/usr/libexec/PlistBuddy -c 'Print :ITSAppUsesNonExemptEncryption' "$app_in_archive/Contents/Info.plist" 2>/dev/null || true)
ext_enc=$(/usr/libexec/PlistBuddy -c 'Print :ITSAppUsesNonExemptEncryption' "$appex_in_archive/Contents/Info.plist" 2>/dev/null || true)
host_cat=$(/usr/libexec/PlistBuddy -c 'Print :LSApplicationCategoryType' "$app_in_archive/Contents/Info.plist" 2>/dev/null || true)
host_ver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app_in_archive/Contents/Info.plist")
host_bld=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app_in_archive/Contents/Info.plist")
ext_ver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$appex_in_archive/Contents/Info.plist")
ext_bld=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$appex_in_archive/Contents/Info.plist")
passkeys=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasskeys' "$appex_in_archive/Contents/Info.plist" 2>/dev/null || true)
passwords=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasswords' "$appex_in_archive/Contents/Info.plist" 2>/dev/null || true)
otc=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesOneTimeCodes' "$appex_in_archive/Contents/Info.plist" 2>/dev/null || true)

[[ "$host_enc" == "false" ]] || { printf 'FAIL: host Info.plist missing ITSAppUsesNonExemptEncryption=false (got %s)\n' "$host_enc" >&2; exit 1; }
[[ "$ext_enc" == "false" ]] || { printf 'FAIL: extension Info.plist missing ITSAppUsesNonExemptEncryption=false (got %s)\n' "$ext_enc" >&2; exit 1; }
[[ "$host_cat" == public.app-category.* ]] || { printf 'FAIL: host Info.plist missing LSApplicationCategoryType (got %s)\n' "$host_cat" >&2; exit 1; }
[[ "$passwords" == "true" ]] || { printf 'FAIL: extension Info.plist missing ProvidesPasswords=true (got %s)\n' "$passwords" >&2; exit 1; }
[[ "$passkeys" == "true" ]] || { printf 'FAIL: extension Info.plist missing ProvidesPasskeys=true (got %s)\n' "$passkeys" >&2; exit 1; }
[[ "$otc" == "true" ]] || { printf 'FAIL: extension Info.plist missing ProvidesOneTimeCodes=true (got %s)\n' "$otc" >&2; exit 1; }
[[ "$host_ver" == "$ext_ver" && "$host_bld" == "$ext_bld" ]] || {
    printf 'FAIL: version mismatch host (%s/%s) vs extension (%s/%s)\n' "$host_ver" "$host_bld" "$ext_ver" "$ext_bld" >&2
    exit 1
}

# Verify non-MAS Accessibility & CGEvent keyboard injection APIs are stripped from MAS binary
disallowed_syms=$(nm -u "$app_in_archive/Contents/MacOS/Claviger" | grep -E '_AXIsProcessTrusted|_AXUIElement|_CGEventCreateKeyboardEvent' || true)
if [[ -n "$disallowed_syms" ]]; then
    printf 'FAIL: disallowed Accessibility/CGEvent symbols linked in Mac App Store binary:\n%s\n' "$disallowed_syms" >&2
    exit 1
fi

printf 'PASS: macOS App Store archive verified (%s/%s, %s, PrivacyInfo.xcprivacy x2, ITSAppUsesNonExemptEncryption=false, ProvidesPasskeys=true, zero AX/CGEvent symbols).\n' \
    "$host_ver" "$host_bld" "$host_cat" >&2

if [[ "$archive_only" -eq 1 ]]; then
    printf '%s\n' "$archive_path"
    exit 0
fi

tmp_export_dir=$(mktemp -d "${TMPDIR:-/tmp}/claviger-macos-export.XXXXXX")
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

printf '==> Exporting Mac App Store .pkg...\n' >&2
xcodebuild "${export_args[@]}" >&2

pkg_path="$export_path/Claviger.pkg"
test -f "$pkg_path"
printf 'PASS: Exported %s\n' "$pkg_path" >&2
printf 'Next steps (validate & upload via Xcode Organizer or xcrun altool with your App Store Connect API key):\n' >&2
printf '  xcrun altool --validate-app -f "%s" -t macos\n' "$pkg_path" >&2
printf '  xcrun altool --upload-app   -f "%s" -t macos\n' "$pkg_path" >&2
printf '%s\n' "$pkg_path"
