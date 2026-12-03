#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: package-safari-fixture.sh <Safari build output> <new Safari app> [--developer-id <identity> | --release <identity>]' >&2
  printf '%s\n' '       package-safari-fixture.sh <Safari build output> <new Safari app> --ios-simulator|--ios-device' >&2
  exit 2
}

[[ $# -ge 2 && $# -le 4 ]] || usage
[[ ! -e $2 && ! -L $2 ]] || usage
build=$(cd -- "$1" && pwd)
output=$2
configuration=Debug
identity=
product=false
platform=macos
if [[ $# -eq 3 ]]; then
  case $3 in
    --ios-simulator) platform=iphonesimulator; destination='generic/platform=iOS Simulator' ;;
    --ios-device) platform=iphoneos; destination='generic/platform=iOS' ;;
    *) usage ;;
  esac
  configuration=Release
  product=true
elif [[ $# -eq 4 ]]; then
  [[ $4 == 'Developer ID Application: '* ]] || usage
  case $3 in
    --developer-id) ;;
    --release) product=true ;;
    *) usage ;;
  esac
  configuration=Release
  identity=$4
fi
if [[ ! -f "$build/source.sha256" || ! -f "$build/safari.patch" ]]; then
  printf '%s\n' 'Use the output of browser/build.sh safari.' >&2
  exit 2
fi
(cd "$build" && shasum -a 256 -c source.sha256 >&2)

work=$(mktemp -d "${TMPDIR:-/tmp}/claviger-safari-package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
app=ClavigerSafariFixture
bundle=dev.claviger.ClavigerSafariFixture
if [[ -f "$build/safari-writer.patch" ]]; then
  app=ClavigerSafariWriterFixture
  bundle=dev.claviger.ClavigerSafariWriterFixture
fi
if "$product"; then
  app=ClavigerSafari
  display_name='Claviger for Safari'
  if [[ -f "$build/safari-writer.patch" ]]; then
    app=ClavigerSafariWriter
    display_name='Claviger Writer for Safari'
  fi
  bundle="org.claviger.$app"
  version=$(plutil -extract version raw -o - "$build/extension/manifest.json")
  [[ $version =~ ^[0-9]{1,4}\.[0-9]{1,2}\.[0-9]{1,2}$ ]] || {
    printf '%s\n' 'The Safari product requires a three-component numeric extension version.' >&2
    exit 2
  }
fi
resources="$build/extension"
local_network_usage='Claviger connects to your configured vault server when it is on your local network.'
if [[ $platform == macos ]]; then
  packager=--macos-only
else
  packager=--ios-only
  resources="$work/ios-extension"
  cp -R "$build/extension" "$resources"
  plutil -replace background.persistent -bool false "$resources/manifest.json"
  plutil -remove storage "$resources/manifest.json"
fi
xcrun safari-web-extension-packager --project-location "$work/project" --app-name "$app" \
  --bundle-identifier "$bundle" --no-open --no-prompt "$packager" --swift --copy-resources "$resources" >&2
project="$work/project/$app/$app.xcodeproj"
extension_source="$work/project/$app/$app Extension"
cat "$build/safari-native/SafariVaultTransport.swift" "$build/safari-native/SafariWebExtensionHandler.swift" \
  > "$extension_source/SafariWebExtensionHandler.swift"
if [[ $platform != macos ]]; then
  host_plist="$work/project/$app/$app/Info.plist"
  plutil -replace NSLocalNetworkUsageDescription -string "$local_network_usage" "$host_plist"
  signing=(CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual)
  if [[ $platform == iphoneos ]]; then signing=(CODE_SIGNING_ALLOWED=NO); fi
  xcodebuild -project "$project" -scheme "$app" -configuration "$configuration" -derivedDataPath "$work/build" \
    -sdk "$platform" -destination "$destination" "${signing[@]}" \
    "INFOPLIST_KEY_CFBundleDisplayName=$display_name" \
    "MARKETING_VERSION=$version" "CURRENT_PROJECT_VERSION=$version" build >&2
  built="$work/build/Build/Products/$configuration-$platform/$app.app"
  extension="$built/PlugIns/$app Extension.appex"
  if [[ $platform == iphonesimulator ]]; then codesign --verify --deep --strict "$built"; fi
  [[ $(plutil -extract CFBundleIdentifier raw -o - "$built/Info.plist") == "$bundle" ]]
  [[ $(plutil -extract CFBundleIdentifier raw -o - "$extension/Info.plist") == "$bundle.Extension" ]]
  [[ $(plutil -extract CFBundleDisplayName raw -o - "$built/Info.plist") == "$display_name" ]]
  [[ $(plutil -extract NSLocalNetworkUsageDescription raw -o - "$built/Info.plist") == "$local_network_usage" ]]
  for component in "$built" "$extension"; do
    [[ $(plutil -extract CFBundleShortVersionString raw -o - "$component/Info.plist") == "$version" ]]
    [[ $(plutil -extract CFBundleVersion raw -o - "$component/Info.plist") == "$version" ]]
  done
  for name in manifest.json background.js claviger-transport.json; do
    cmp "$resources/$name" "$extension/$name"
  done
  cp -R "$built" "$output"
  printf '%s\n' "$output"
  exit 0
fi
xcodebuild -project "$project" -scheme "$app" -configuration "$configuration" -derivedDataPath "$work/build" \
  -destination 'platform=macOS' CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual \
  ENABLE_OUTGOING_NETWORK_CONNECTIONS=YES build >&2
built="$work/build/Build/Products/$configuration/$app.app"
extension="$built/Contents/PlugIns/$app Extension.appex"
if "$product"; then
  plutil -replace NSLocalNetworkUsageDescription -string "$local_network_usage" "$built/Contents/Info.plist"
  for component in "$extension" "$built"; do
    plist="$component/Contents/Info.plist"
    plutil -replace CFBundleDisplayName -string "$display_name" "$plist"
    plutil -replace CFBundleShortVersionString -string "$version" "$plist"
    plutil -replace CFBundleVersion -string "$version" "$plist"
  done
fi
if [[ -n $identity ]]; then
  for component in "$extension" "$built"; do
    codesign -d --entitlements :- "$component" 2>/dev/null > "$work/release-entitlements.plist"
    # Xcode injects debugger access into its temporary ad hoc signature.
    /usr/libexec/PlistBuddy -c 'Delete :com.apple.security.get-task-allow' "$work/release-entitlements.plist" >/dev/null 2>&1 || :
    codesign --force --sign "$identity" --timestamp --options runtime \
      --entitlements "$work/release-entitlements.plist" "$component"
    codesign -d --entitlements :- "$component" 2>/dev/null > "$work/release-entitlements.plist"
    if /usr/libexec/PlistBuddy -c 'Print :com.apple.security.get-task-allow' "$work/release-entitlements.plist" 2>/dev/null | grep -qx true; then
      printf '%s\n' 'Release signature contains the debugger entitlement.' >&2
      exit 2
    fi
  done
fi
codesign --verify --deep --strict "$built"
codesign -d --entitlements :- "$extension" 2>/dev/null > "$work/extension-entitlements.plist"
[[ $(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.network.client' "$work/extension-entitlements.plist") == true ]]
[[ $(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$built/Contents/Info.plist") == "$bundle" ]]
[[ $(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$extension/Contents/Info.plist") == "$bundle.Extension" ]]
cmp "$build/extension/manifest.json" "$extension/Contents/Resources/manifest.json"
cmp "$build/extension/background.js" "$extension/Contents/Resources/background.js"
cmp "$build/extension/claviger-transport.json" "$extension/Contents/Resources/claviger-transport.json"
cp -R "$built" "$output"
printf '%s\n' "$output"
