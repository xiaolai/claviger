#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
scripts/build-native-sdk.sh test >/dev/null
export CLAVIGER_NATIVE_ARCHIVE
CLAVIGER_NATIVE_ARCHIVE=$(scripts/build-native-sdk.sh)
export CLAVIGER_FIXTURE_BUILD=1
export CLAVIGER_WRITE_BUILD=1
swift test --scratch-path "$root/.native-build/swift-native-tests" --configuration release
