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
build_number=$(git -C "$root" rev-list --count HEAD 2>/dev/null || echo 1)
git_sha=$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo dev)
app="$root/.native-build/$bundle_name.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
install -m 755 "$bin_dir/Claviger" "$app/Contents/MacOS/Claviger"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleDisplayName</key><string>$bundle_name</string>
    <key>CFBundleExecutable</key><string>Claviger</string>
    <key>CFBundleIdentifier</key><string>$bundle_id</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>$bundle_name</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>0.4.1</string>
    <key>CFBundleVersion</key><string>$build_number</string>
    <key>ClavigerBuildSHA</key><string>$git_sha</string>
    <key>NSHumanReadableCopyright</key><string>© @xiaolai (https://lixiaolai.com) · ISC License</string>
    <key>LSMinimumSystemVersion</key><string>$deployment_target</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
icon_plist="$scratch/icon-info.plist"
xcrun --sdk macosx actool --compile "$app/Contents/Resources" --platform macosx \
    --minimum-deployment-target "$deployment_target" --app-icon Claviger \
    --output-partial-info-plist "$icon_plist" "$root/apple/Support/Claviger.icon" >&2
for key in CFBundleIconFile CFBundleIconName; do
    icon_value=$(plutil -extract "$key" raw -o - "$icon_plist")
    plutil -insert "$key" -string "$icon_value" "$app/Contents/Info.plist"
done
install -m 644 "$root/browser/icons/icon18_safari.png" "$app/Contents/Resources/MenuBarIcon.png"
install -m 644 "$root/browser/icons/icon18_safari@2x.png" "$app/Contents/Resources/MenuBarIcon@2x.png"
codesign --force --sign - "$app" >&2
codesign --verify --strict "$app"
printf '%s\n' "$app"
