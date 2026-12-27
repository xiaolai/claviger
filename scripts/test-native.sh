#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
scripts/build-native-sdk.sh test >/dev/null
if command -v spina >/dev/null 2>&1 && ! spina abi verify --json >/dev/null 2>&1; then
    scripts/build_abi_manifest.sh >/dev/null
fi
export CLAVIGER_NATIVE_ARCHIVE
CLAVIGER_NATIVE_ARCHIVE=$(scripts/build-native-sdk.sh)
export CLAVIGER_FIXTURE_BUILD=1
export CLAVIGER_WRITE_BUILD=1
swift test --scratch-path "$root/.native-build/swift-native-tests" --configuration release
