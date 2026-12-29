#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
export CLAVIGER_WRITE_BUILD=1
if [ "${1:-}" = --fixture ]; then
    export CLAVIGER_FIXTURE_BUILD=1
    bundle_name="Claviger Fixture"
    bundle_id=pro.claviger.macos.fixture
    scratch="$root/.native-build/swift-fixture"
elif [ -z "${1:-}" ]; then
    bundle_name="Claviger"
    bundle_id=pro.claviger.macos
    scratch="$root/.native-build/swift-release"
else
    printf '%s\n' 'Usage: build-native-app.sh [--fixture]' >&2
    exit 2
fi
export CLAVIGER_NATIVE_ARCHIVE
CLAVIGER_NATIVE_ARCHIVE=$(scripts/build-native-sdk.sh)
deployment_target=14.0
sdk_version=$(xcrun --sdk macosx --show-sdk-version)
swift build --scratch-path "$scratch" --configuration release --product Claviger \
    -Xlinker -platform_version -Xlinker macos -Xlinker "$deployment_target" -Xlinker "$sdk_version" >&2
bin_dir=$(swift build --scratch-path "$scratch" --configuration release --show-bin-path)
xcrun vtool -show-build "$bin_dir/Claviger" | awk -v minimum="$deployment_target" -v sdk="$sdk_version" '
    $1 == "minos" && $2 == minimum { minimum_matches = 1 }
    $1 == "sdk" && $2 == sdk { sdk_matches = 1 }
    END { exit !(minimum_matches && sdk_matches) }
'
build_number="${CLAVIGER_BUILD_NUMBER:-$(git -C "$root" rev-list --count HEAD 2>/dev/null || echo 1)}"
git_sha=$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo dev)
app="$root/.native-build/$bundle_name.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
install -m 755 "$bin_dir/Claviger" "$app/Contents/MacOS/Claviger"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>en</string>
        <string>zh-Hans</string>
        <string>zh-Hant</string>
        <string>ja</string>
        <string>ko</string>
        <string>de</string>
        <string>fr</string>
        <string>es</string>
        <string>pt-BR</string>
        <string>it</string>
        <string>ru</string>
        <string>nl</string>
        <string>pl</string>
        <string>tr</string>
        <string>uk</string>
        <string>vi</string>
        <string>id</string>
        <string>th</string>
        <string>hi</string>
        <string>sv</string>
        <string>ar</string>
        <string>he</string>
    </array>
    <key>CFBundleDisplayName</key><string>$bundle_name</string>
    <key>CFBundleExecutable</key><string>Claviger</string>
    <key>CFBundleIdentifier</key><string>$bundle_id</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>$bundle_name</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0.10</string>
    <key>CFBundleVersion</key><string>$build_number</string>
    <key>ClavigerBuildSHA</key><string>$git_sha</string>
    <key>NSHumanReadableCopyright</key><string>© @xiaolai (https://lixiaolai.com) · ISC License</string>
    <key>LSMinimumSystemVersion</key><string>$deployment_target</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
if [ -z "${1:-}" ]; then
    plutil -insert CFBundleURLTypes -xml '<array><dict><key>CFBundleTypeRole</key><string>Viewer</string><key>CFBundleURLName</key><string>pro.claviger.otpauth</string><key>CFBundleURLSchemes</key><array><string>otpauth</string><string>apple-otpauth</string></array></dict></array>' "$app/Contents/Info.plist"
elif [ "${1:-}" = --fixture ]; then
    plutil -insert CFBundleURLTypes -xml '<array><dict><key>CFBundleTypeRole</key><string>Viewer</string><key>CFBundleURLName</key><string>pro.claviger.fixture.routes</string><key>CFBundleURLSchemes</key><array><string>otpauth</string><string>apple-otpauth</string><string>claviger</string></array></dict></array>' "$app/Contents/Info.plist"
fi
icon_plist="$scratch/icon-info.plist"
xcrun --sdk macosx actool --compile "$app/Contents/Resources" --platform macosx \
    --minimum-deployment-target "$deployment_target" --target-device mac --app-icon Claviger \
    --output-partial-info-plist "$icon_plist" "$root/apps/apple/Support/Claviger.icon" >&2
for key in CFBundleIconFile CFBundleIconName; do
    icon_value=$(plutil -extract "$key" raw -o - "$icon_plist")
    plutil -insert "$key" -string "$icon_value" "$app/Contents/Info.plist"
done
install -m 644 "$root/apps/apple/Support/MenuBarIcon.pdf" "$app/Contents/Resources/MenuBarIcon.pdf"
install -m 644 "$root/apps/apple/Support/icon18_safari.png" "$app/Contents/Resources/MenuBarIcon.png"
install -m 644 "$root/apps/apple/Support/icon18_safari@2x.png" "$app/Contents/Resources/MenuBarIcon@2x.png"
for localization in "$root/apps/apple/Support/Localization/"*.lproj; do
    lproj_dest="$app/Contents/Resources/${localization##*/}"
    install -d "$lproj_dest"
    for lproj_file in Localizable.strings Localizable.stringsdict InfoPlist.strings; do
        if [ -f "$localization/$lproj_file" ]; then
            install -m 644 "$localization/$lproj_file" "$lproj_dest/$lproj_file"
        fi
    done
done

native_host_dest="$app/Contents/Helpers/claviger-native-host"
rm -f "$native_host_dest"
if [ -z "${1:-}" ] && [ "${CLAVIGER_SKIP_NATIVE_HOST:-0}" != "1" ]; then
    if command -v cargo >/dev/null 2>&1 && [ -f "$root/core/native-messaging/Cargo.toml" ]; then
        cargo build --release --manifest-path "$root/core/native-messaging/Cargo.toml" >&2
        built_native_host="$root/core/native-messaging/target/release/claviger-native-host"
        if [ -x "$built_native_host" ]; then
            mkdir -p "$app/Contents/Helpers"
            install -m 755 "$built_native_host" "$native_host_dest"
        fi
    fi
fi

appex_dest="$app/Contents/PlugIns/ClavigerPasswordProvider.appex"
rm -rf "$appex_dest"
if [ -z "${1:-}" ] && [ "${CLAVIGER_SKIP_APPEX:-0}" != "1" ]; then
    if command -v xcodegen >/dev/null 2>&1 && command -v xcodebuild >/dev/null 2>&1; then
        appex_work=$(mktemp -d "${TMPDIR:-/tmp}/claviger-appex.XXXXXXXX")
        trap 'rm -rf -- "$appex_work"' EXIT
        for area in CredentialProvider ClavigerCore Generated Support; do
            cp -R "$root/apps/apple/$area" "$appex_work/"
        done
        appex_proj="$appex_work/CredentialProvider"
        xcodegen generate --quiet --spec "$appex_proj/project.yml" --project "$appex_proj" >&2
        xcodebuild -project "$appex_proj/ClavigerCredentialProvider.xcodeproj" \
            -scheme ClavigerCredentialHost -configuration Release -destination 'platform=macOS' \
            -derivedDataPath "$appex_work/Build" CODE_SIGNING_ALLOWED=NO \
            'SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) CLAVIGER_WRITE_BUILD' \
            "OTHER_LDFLAGS=\$(inherited) \"$CLAVIGER_NATIVE_ARCHIVE\"" build >&2
        built_appex="$appex_work/Build/Build/Products/Release/ClavigerCredentialHost.app/Contents/PlugIns/ClavigerPasswordProvider.appex"
        test -x "$built_appex/Contents/MacOS/ClavigerPasswordProvider"
        mkdir -p "$app/Contents/PlugIns"
        cp -R "$built_appex" "$appex_dest"
        plutil -replace CFBundleShortVersionString -string "1.0.10" "$appex_dest/Contents/Info.plist"
        plutil -replace CFBundleVersion -string "$build_number" "$appex_dest/Contents/Info.plist"
    else
        printf '%s\n' '[build-native-app] Warning: xcodegen/xcodebuild not found; skipping ClavigerPasswordProvider.appex embedding.' >&2
    fi
fi

sign_id="${CLAVIGER_SIGN_IDENTITY:--}"
provisioned_autofill=0
if [ "$sign_id" != "-" ] && [ -n "${CLAVIGER_HOST_PROFILE:-}" ] && [ -n "${CLAVIGER_EXTENSION_PROFILE:-}" ]; then
    provisioned_autofill=1
fi

sign_opts=(--force --sign "$sign_id")
if [ "$sign_id" != "-" ]; then
    sign_opts+=(--options runtime --timestamp)
fi

if [ -x "$native_host_dest" ]; then
    codesign "${sign_opts[@]}" "$native_host_dest" >&2
fi

if [ -d "$appex_dest" ]; then
    if [ "$provisioned_autofill" -eq 1 ]; then
        if [ ! -f "$CLAVIGER_EXTENSION_PROFILE" ] || [ ! -f "$CLAVIGER_HOST_PROFILE" ]; then
            printf '%s\n' 'FAIL [autofill-doctor]: CLAVIGER_HOST_PROFILE and CLAVIGER_EXTENSION_PROFILE must point to existing .provisionprofile files.' >&2
            exit 1
        fi
        ent_stage=$(mktemp -d "${TMPDIR:-/tmp}/claviger-ents.XXXXXXXX")
        trap 'rm -rf -- "${appex_work:-}" "$ent_stage"' EXIT
        cp "$CLAVIGER_EXTENSION_PROFILE" "$appex_dest/Contents/embedded.provisionprofile"
        cp "$CLAVIGER_HOST_PROFILE" "$app/Contents/embedded.provisionprofile"
        appex_bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$appex_dest/Contents/Info.plist")"
        python3 "$root/scripts/macos-entitlements.py" merge \
            --base "$root/apps/apple/CredentialProvider/Support/Provider.entitlements" \
            --profile "$appex_dest/Contents/embedded.provisionprofile" \
            --bundle-id "$appex_bundle_id" \
            --shared-group-suffix "$bundle_id" \
            --identity "$sign_id" \
            --out "$ent_stage/Provider.merged.entitlements" >&2
        python3 "$root/scripts/macos-entitlements.py" merge \
            --base "$root/apps/apple/CredentialProvider/Support/Host.entitlements" \
            --profile "$app/Contents/embedded.provisionprofile" \
            --bundle-id "$bundle_id" \
            --shared-group-suffix "$bundle_id" \
            --identity "$sign_id" \
            --out "$ent_stage/Host.merged.entitlements" >&2
        codesign "${sign_opts[@]}" --entitlements "$ent_stage/Provider.merged.entitlements" "$appex_dest" >&2
        codesign "${sign_opts[@]}" --entitlements "$ent_stage/Host.merged.entitlements" "$app" >&2
    else
        codesign "${sign_opts[@]}" "$appex_dest" >&2
        codesign "${sign_opts[@]}" "$app" >&2
        printf '%s\n' '[build-native-app] Note: ClavigerPasswordProvider.appex embedded and signed without restricted AutoFill entitlements (AMFI-safe). Set CLAVIGER_SIGN_IDENTITY, CLAVIGER_HOST_PROFILE, and CLAVIGER_EXTENSION_PROFILE for System Settings AutoFill activation.' >&2
    fi
else
    codesign "${sign_opts[@]}" "$app" >&2
fi
codesign --verify --deep --strict "$app"

verify_appex_autofill_doctor() {
    local host_app="$1"
    local appex="$host_app/Contents/PlugIns/ClavigerPasswordProvider.appex"
    local require_autofill="${CLAVIGER_REQUIRE_AUTOFILL:-0}"

    if [ ! -d "$appex" ]; then
        if [ "$require_autofill" = "1" ]; then
            printf '%s\n' 'FAIL [autofill-doctor]: ClavigerPasswordProvider.appex is missing from Claviger.app/Contents/PlugIns/.' >&2
            return 1
        fi
        if [ "${CLAVIGER_FIXTURE_BUILD:-0}" != "1" ] && [ "${CLAVIGER_SKIP_APPEX:-0}" != "1" ]; then
            printf '%s\n' 'WARN [autofill-doctor]: ClavigerPasswordProvider.appex not embedded.' >&2
        fi
        return 0
    fi

    local host_ver host_build appex_ver appex_build provides_passkeys
    host_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$host_app/Contents/Info.plist" 2>/dev/null || true)"
    host_build="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$host_app/Contents/Info.plist" 2>/dev/null || true)"
    appex_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$appex/Contents/Info.plist" 2>/dev/null || true)"
    appex_build="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$appex/Contents/Info.plist" 2>/dev/null || true)"
    provides_passkeys="$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasskeys' "$appex/Contents/Info.plist" 2>/dev/null || true)"

    if [ "$host_ver" != "$appex_ver" ] || [ "$host_build" != "$appex_build" ]; then
        printf 'FAIL [autofill-doctor]: Version mismatch between host (%s/%s) and ClavigerPasswordProvider.appex (%s/%s).\n' \
            "$host_ver" "$host_build" "$appex_ver" "$appex_build" >&2
        return 1
    fi
    if [ "$provides_passkeys" != "true" ]; then
        printf 'FAIL [autofill-doctor]: ClavigerPasswordProvider.appex Info.plist must declare ProvidesPasskeys=true (got %s).\n' \
            "${provides_passkeys:-<missing>}" >&2
        return 1
    fi

    local doctor_args=(verify --bundle "$host_app" --appex "$appex")
    if [ "$require_autofill" = "1" ]; then
        doctor_args+=(--require-autofill)
    fi
    python3 "$root/scripts/macos-entitlements.py" "${doctor_args[@]}" >&2

    local ents
    ents="$(codesign -d --entitlements - --xml "$appex" 2>/dev/null || true)"
    if printf '%s' "$ents" | grep -q "com.apple.developer.authentication-services.autofill-credential-provider" && [ -f "$appex/Contents/embedded.provisionprofile" ]; then
        printf 'PASS [autofill-doctor]: ClavigerPasswordProvider.appex (%s/%s) verified with ProvidesPasskeys=true, embedded provisioning profile, profile-matched identity/group entitlements, and AutoFill entitlement.\n' \
            "$appex_ver" "$appex_build" >&2
    elif [ "$require_autofill" = "1" ]; then
        printf '%s\n' 'FAIL [autofill-doctor]: --require-autofill / CLAVIGER_REQUIRE_AUTOFILL=1 requested, but com.apple.developer.authentication-services.autofill-credential-provider entitlement or embedded.provisionprofile is missing.' >&2
        printf '%s\n' '  Fix: supply CLAVIGER_SIGN_IDENTITY="Developer ID Application: ...", CLAVIGER_HOST_PROFILE=/path/to/host.provisionprofile, and CLAVIGER_EXTENSION_PROFILE=/path/to/ext.provisionprofile.' >&2
        return 1
    else
        printf 'WARN [autofill-doctor]: AMFI-safe fallback active for ClavigerPasswordProvider.appex (%s/%s, ProvidesPasskeys=true). Restricted AutoFill entitlements were omitted because provisioning profiles were not supplied; set CLAVIGER_SIGN_IDENTITY, CLAVIGER_HOST_PROFILE, and CLAVIGER_EXTENSION_PROFILE (or pass --require-autofill) for System Settings AutoFill activation.\n' \
            "$appex_ver" "$appex_build" >&2
    fi
}

if [ -z "${1:-}" ]; then
    verify_appex_autofill_doctor "$app"
fi
touch "$app"
printf '%s\n' "$app"
