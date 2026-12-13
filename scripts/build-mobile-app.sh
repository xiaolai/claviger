#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
mobile="$root/apps/apple/Mobile"
output="$root/.native-build/mobile"
options=(ARCHS=arm64)
sdk=iphonesimulator
destination='generic/platform=iOS Simulator'
target=aarch64-apple-ios-sim
project=ClavigerMobile
spec=project.yml
conditions=('$(inherited)')
mode=${1:-}
usage() {
    printf 'Usage: %s [--fixture|--device|--device-fixture|--provider-device] [--writes] [--signing TEAM HOST_PROFILE EXTENSION_PROFILE]\n' "$0" >&2
    exit 2
}
if [[ $mode == --fixture || $mode == --device || $mode == --device-fixture || $mode == --provider-device ]]; then shift; fi
case "$mode" in
    --fixture)
        output="$root/.native-build/mobile-fixture"
        conditions+=(CLAVIGER_FIXTURE_BUILD)
        options+=("CLAVIGER_MOBILE_BUNDLE_ID=pro.claviger.ios.fixture")
        ;;
    --device|--device-fixture|--provider-device)
        output="$root/.native-build/mobile-device"
        sdk=iphoneos
        destination='generic/platform=iOS'
        target=aarch64-apple-ios
        if [[ "$mode" == "--device-fixture" ]]; then
            output="$root/.native-build/mobile-device-fixture"
            conditions+=(CLAVIGER_FIXTURE_BUILD CLAVIGER_DEVICE_FIXTURE_BUILD)
            options+=("CLAVIGER_MOBILE_BUNDLE_ID=pro.claviger.ios.fixture"
                      "INFOPLIST_KEY_NSLocalNetworkUsageDescription=Connect to the disposable Claviger vault on the local network.")
        fi
        if [[ "$mode" == "--provider-device" ]]; then
            output="$root/.native-build/mobile-provider-device"
            project=ClavigerMobileProvider
            spec=provider-project.yml
        fi
        ;;
    ""|--writes) ;;
    *) usage ;;
esac
if [[ ${1:-} == --writes ]]; then
    conditions+=(CLAVIGER_WRITE_BUILD)
    output="$output-writes"
    shift
fi
signing=(CODE_SIGNING_ALLOWED=NO)
if [[ ${1:-} == --signing ]]; then
    [[ "$mode" == --provider-device && $# -eq 4 && -n $2 && -n $3 && -n $4 && $3 != "$4" ]] || usage
    output="$output-signed"
    signing=(CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="Apple Development" "DEVELOPMENT_TEAM=$2"
             "CLAVIGER_HOST_PROFILE=$3" "CLAVIGER_EXTENSION_PROFILE=$4")
    shift 4
fi
[[ $# -eq 0 ]] || usage
options+=("SWIFT_ACTIVE_COMPILATION_CONDITIONS=${conditions[*]}")
if [[ "$sdk" == iphonesimulator ]]; then
    options+=(CODE_SIGNING_ALLOWED=YES CODE_SIGNING_REQUIRED=YES CODE_SIGN_IDENTITY=-
              CODE_SIGN_ALLOW_ENTITLEMENTS_MODIFICATION=YES
              "CODE_SIGN_ENTITLEMENTS=$mobile/Support/Simulator.entitlements")
else
    options+=("${signing[@]}")
fi
mkdir -p "$output"

archive=$(CLAVIGER_NATIVE_TARGET="$target" \
    CLAVIGER_RUST_TARGET_DIR="$root/.native-build/apple-mobile" "$root/scripts/build-native-sdk.sh")
xcodegen generate --quiet --spec "$mobile/$spec" --project "$mobile" >&2
xcodebuild build -quiet -project "$mobile/$project.xcodeproj" -scheme ClavigerMobile \
    -configuration Release -sdk "$sdk" -destination "$destination" -derivedDataPath "$output" \
    "OTHER_LDFLAGS=\$(inherited) \"$archive\"" "${options[@]}" >&2

app="$output/Build/Products/Release-$sdk/Claviger.app"
test -x "$app/Claviger"
for loc in en zh-Hans zh-Hant ja ko de fr es pt-BR it ru nl pl tr uk vi id th hi sv ar he; do
    test -f "$app/$loc.lproj/Localizable.strings"
    test -f "$app/$loc.lproj/Localizable.stringsdict"
    test -f "$app/$loc.lproj/InfoPlist.strings"
done
if [[ "$spec" == "provider-project.yml" ]]; then
    test -x "$app/PlugIns/ClavigerMobilePasswordProvider.appex/ClavigerMobilePasswordProvider"
    for loc in en zh-Hans zh-Hant ja ko de fr es pt-BR it ru nl pl tr uk vi id th hi sv ar he; do
        test -f "$app/PlugIns/ClavigerMobilePasswordProvider.appex/$loc.lproj/Localizable.strings"
    done
fi
if [[ ${signing[0]} == CODE_SIGN_STYLE=Manual ]]; then
    codesign --verify --deep --strict "$app"
fi
printf '%s\n' "$app"
