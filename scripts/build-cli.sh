#!/bin/bash
set -euo pipefail

# Builds and stages the unified Rust claviger-cli (core/portable-cli) on macOS.
# Replaces the legacy 4-command Swift CLI stub in apps/cli/ (kept intact in Package.swift
# for backwards compatibility).

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
build="$root/.native-build/cli"
case "${1:-}" in
    "") variant=product; sdk_mode=portable; export CLAVIGER_FIXTURE_BUILD=0 ;;
    --fixture) variant=fixture; sdk_mode=portable-fixture; export CLAVIGER_FIXTURE_BUILD=1 ;;
    *) printf 'Usage: %s [--fixture]\n' "$0" >&2; exit 64 ;;
esac
if [[ $# -gt 1 ]]; then
    printf 'Usage: %s [--fixture]\n' "$0" >&2
    exit 64
fi
mkdir -p "$build"
umask 077
candidate=$(mktemp -d "$build/$variant.XXXXXX")

unset CLAVIGER_NATIVE_TARGET
export MACOSX_DEPLOYMENT_TARGET=14.0
built=$("$root/scripts/build-native-sdk.sh" "$sdk_mode")

binary="$candidate/claviger-cli"
cp "$built" "$binary"
chmod 755 "$binary"
codesign --force --sign - --options runtime "$binary" >&2
codesign --verify --strict "$binary"
printf '%s\n' "$binary"
