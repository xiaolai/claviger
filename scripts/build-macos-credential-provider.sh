#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
usage() {
  printf '%s\n' 'Usage: build-macos-credential-provider.sh <new app bundle> [--writes] [--signing TEAM HOST_PROFILE EXTENSION_PROFILE]' >&2
  exit 2
}
[[ $# -ge 1 && ! -e $1 && ! -L $1 ]] || usage
output=$1
shift
write_options=()
if [[ ${1:-} == --writes ]]; then
  write_options=('SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) CLAVIGER_WRITE_BUILD')
  shift
fi
signing=(CODE_SIGNING_ALLOWED=NO)
if [[ ${1:-} == --signing ]]; then
  [[ $# -eq 4 && -n $2 && -n $3 && -n $4 && $3 != "$4" ]] || usage
  signing=(CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="Apple Development" "DEVELOPMENT_TEAM=$2"
           "CLAVIGER_HOST_PROFILE=$3" "CLAVIGER_EXTENSION_PROFILE=$4")
  shift 4
fi
[[ $# -eq 0 ]] || usage
work=$(mktemp -d "${TMPDIR:-/tmp}/claviger-credential-provider.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
for area in CredentialProvider ClavigerCore Generated Support; do cp -R "$root/apps/apple/$area" "$work/"; done
archive=$("$root/scripts/build-native-sdk.sh")
project="$work/CredentialProvider"
xcodegen generate --quiet --spec "$project/project.yml" --project "$project"
xcodebuild -project "$project/ClavigerCredentialProvider.xcodeproj" -scheme ClavigerCredentialHost \
  -configuration Release -destination 'platform=macOS' -derivedDataPath "$work/Build" \
  "${signing[@]}" "${write_options[@]+"${write_options[@]}"}" "OTHER_LDFLAGS=\$(inherited) \"$archive\"" build >&2
app="$work/Build/Build/Products/Release/ClavigerCredentialHost.app"
test -x "$app/Contents/PlugIns/ClavigerPasswordProvider.appex/Contents/MacOS/ClavigerPasswordProvider"
for loc in en zh-Hans zh-Hant ja ko de fr es pt-BR it ru nl pl tr uk vi id th hi sv ar he; do
    test -f "$app/Contents/PlugIns/ClavigerPasswordProvider.appex/Contents/Resources/$loc.lproj/Localizable.strings"
    test -f "$app/Contents/PlugIns/ClavigerPasswordProvider.appex/Contents/Resources/$loc.lproj/Localizable.stringsdict"
done
if [[ ${signing[0]} == CODE_SIGN_STYLE=Manual ]]; then
  codesign --verify --deep --strict "$app"
fi
cp -R "$app" "$output"
printf '%s\n' "$output"
