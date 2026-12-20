#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf '%s\n' 'Usage: build-android-native-lib.sh <output libclaviger.so>' >&2
    exit 2
fi

root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
output=$1

if [[ -z "${ANDROID_SDK_ROOT:-}" ]]; then
    if [[ -n "${ANDROID_HOME:-}" ]]; then
        export ANDROID_SDK_ROOT="$ANDROID_HOME"
    elif [[ -d "$HOME/Library/Android/sdk" ]]; then
        export ANDROID_SDK_ROOT="$HOME/Library/Android/sdk"
    else
        printf '%s\n' 'Set ANDROID_SDK_ROOT or ANDROID_HOME to the Android SDK.' >&2
        exit 2
    fi
fi

if [[ -z "${ANDROID_NDK_ROOT:-}" || ! -d "${ANDROID_NDK_ROOT:-}" ]]; then
    if [[ -d "$ANDROID_SDK_ROOT/ndk/27.2.12479018" ]]; then
        export ANDROID_NDK_ROOT="$ANDROID_SDK_ROOT/ndk/27.2.12479018"
    elif [[ -d "$ANDROID_SDK_ROOT/ndk" ]]; then
        latest_ndk=$(find "$ANDROID_SDK_ROOT/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)
        if [[ -n "$latest_ndk" ]]; then
            export ANDROID_NDK_ROOT="$latest_ndk"
        fi
    fi
fi

if [[ -z "${ANDROID_NDK_ROOT:-}" || ! -d "${ANDROID_NDK_ROOT:-}" ]]; then
    printf '%s\n' "Android NDK not found under $ANDROID_SDK_ROOT/ndk. Set ANDROID_NDK_ROOT." >&2
    exit 2
fi

case "$(uname -s)-$(uname -m)" in
    Darwin-*) ndk_host=darwin-x86_64 ;;
    Linux-x86_64) ndk_host=linux-x86_64 ;;
    *) printf '%s\n' 'Unsupported host platform for Android NDK.' >&2; exit 2 ;;
esac

ndk_bin="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$ndk_host/bin"
clang="$ndk_bin/aarch64-linux-android28-clang"
strip_tool="$ndk_bin/llvm-strip"
test -x "$clang"
test -x "$strip_tool"

archive="$root/.native-build/android/aarch64-linux-android/release/libclaviger_native_sdk.a"
needs_rebuild=0
if [[ "${CLAVIGER_REBUILD_NATIVE_SDK:-0}" == "1" || ! -f "$archive" ]]; then
    needs_rebuild=1
else
    for src in \
        "$root/core/native-sdk/Cargo.toml" \
        "$root/core/native-sdk/src/lib.rs" \
        "$root/core/native-sdk/src/passkeys.rs" \
        "$root/core/native-sdk/src/policy_ffi.rs" \
        "$root/core/native-sdk/src/search_ffi.rs" \
        "$root/core/claviger-policy/Cargo.toml" \
        "$root/core/claviger-policy/src/lib.rs" \
        "$root/core/claviger-search/Cargo.toml" \
        "$root/core/claviger-search/src/index.rs" \
        "$root/core/claviger-import/Cargo.toml" \
        "$root/core/claviger-import/src/lib.rs" \
        "$root/core/claviger-import/src/onepif.rs" \
        "$root/scripts/build-native-sdk.sh"
    do
        if [[ -f "$src" && "$src" -nt "$archive" ]]; then
            needs_rebuild=1
            break
        fi
    done
fi

if [[ $needs_rebuild -eq 1 ]]; then
    if [[ -d "$HOME/.cargo/bin" ]]; then
        export PATH="$HOME/.cargo/bin:$PATH"
    fi
    archive=$(CLAVIGER_NATIVE_TARGET=aarch64-linux-android \
        CLAVIGER_RUST_TARGET_DIR="$root/.native-build/android" \
        "$root/scripts/build-native-sdk.sh")
fi

mkdir -p "$(dirname -- "$output")"
tmp_output="${output}.tmp.$$"
trap 'rm -f -- "$tmp_output"' EXIT

"$clang" \
    -shared -O2 \
    -Wl,-z,max-page-size=16384 \
    -Wl,--exclude-libs,ALL \
    -I "$root/apps/apple/Support/include" \
    "$root/apps/android/native/bridge.c" \
    "$archive" \
    -ldl -llog -lm \
    -o "$tmp_output"

"$strip_tool" --strip-unneeded "$tmp_output"
mv -f "$tmp_output" "$output"
printf '%s\n' "$output"
