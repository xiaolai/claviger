#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
build="$root/.native-build/cli"
case "${1:-}" in
    "") variant=product; export CLAVIGER_FIXTURE_BUILD=0 ;;
    --fixture) variant=fixture; export CLAVIGER_FIXTURE_BUILD=1 ;;
    *) printf 'Usage: %s [--fixture]\n' "$0" >&2; exit 64 ;;
esac
if [[ $# -gt 1 ]]; then
    printf 'Usage: %s [--fixture]\n' "$0" >&2
    exit 64
fi
mkdir -p "$build"
umask 077
candidate=$(mktemp -d "$build/$variant.XXXXXX")

unset CLAVIGER_NATIVE_TARGET CLAVIGER_NSH_ARCHIVE
export MACOSX_DEPLOYMENT_TARGET=14.0
archive=$("$root/scripts/build-native-sdk.sh")
cp "$archive" "$candidate/libclaviger_native_sdk.a"
export CLAVIGER_NATIVE_ARCHIVE="$candidate/libclaviger_native_sdk.a"
swift build --package-path "$root" --scratch-path "$candidate/swift" --configuration release \
    --product claviger-cli >&2

binary="$candidate/claviger-cli"
cp "$candidate/swift/release/claviger-cli" "$binary"
codesign --force --sign - --options runtime "$binary" >&2
codesign --verify --strict "$binary"
printf '%s\n' "$binary"
