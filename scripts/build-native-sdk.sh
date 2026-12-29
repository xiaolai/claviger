#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
revision=c5e53d3e82ab80fdc9fd79ebd74058399a6444b6
archive_sha=f16fca291b58ad7bc4756a7cee583892601e09fbba2e71eda7dedde84cb2da2c
build="$root/.native-build"
archive="$build/sdk-$revision.tar.gz"
verify_sha256() {
    local expected="$1" file="$2"
    if command -v shasum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$file" | shasum -a 256 --check --status
    elif command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$file" | sha256sum --check --status
    else
        printf '%s\n' 'Missing required SHA-256 tool: shasum or sha256sum' >&2
        exit 1
    fi
}
mkdir -p "$build"
if [ ! -f "$archive" ]; then
    common_dir=$(git -C "$root" rev-parse --git-common-dir 2>/dev/null || true)
    if [[ -n "$common_dir" ]]; then
        [[ "$common_dir" = /* ]] || common_dir="$root/$common_dir"
        shared_archive="$common_dir/../.native-build/sdk-$revision.tar.gz"
        if [[ -f "$shared_archive" ]] && verify_sha256 "$archive_sha" "$shared_archive" 2>/dev/null; then
            cp -f "$shared_archive" "$archive"
        fi
    fi
fi
if [ ! -f "$archive" ]; then
    download=$(mktemp "$build/sdk-download.XXXXXX")
    trap 'rm -f "$download"' EXIT
    curl --fail --silent --show-error --location --proto '=https' \
        --output "$download" "https://codeload.github.com/bitwarden/sdk-internal/tar.gz/$revision"
    verify_sha256 "$archive_sha" "$download"
    mv "$download" "$archive"
fi
verify_sha256 "$archive_sha" "$archive"
if [[ "${1:-}" == source-archive ]]; then
    [[ $# -eq 1 ]] || exit 2
    printf '%s\n' "$archive"
    exit
fi
source=$(mktemp -d "$build/sdk-source.XXXXXX")
trap 'rm -rf -- "$source"' EXIT
tar -xf "$archive" -C "$source" --strip-components 1
search_crate="$source/crates/claviger-search"
mkdir -p "$search_crate/src"
cp "$root/core/claviger-search/Cargo.toml" "$search_crate/Cargo.toml"
for file in frecency.rs fuzzy.rs index.rs lib.rs model.rs normalize.rs pinyin_data.rs query.rs redaction.rs url_alias.rs; do
    cp "$root/core/claviger-search/src/$file" "$search_crate/src/$file"
done
policy_crate="$source/crates/claviger-policy"
mkdir -p "$policy_crate/src"
cp "$root/core/claviger-policy/Cargo.toml" "$policy_crate/Cargo.toml"
for file in cipher_put.rs detail_layout.rs lib.rs origin.rs quick_actions.rs; do
    cp "$root/core/claviger-policy/src/$file" "$policy_crate/src/$file"
done
import_crate="$source/crates/claviger-import"
mkdir -p "$import_crate/src"
cp "$root/core/claviger-import/Cargo.toml" "$import_crate/Cargo.toml"
for file in bitwarden.rs browser_csv.rs lib.rs model.rs onepif.rs onepux.rs zip_reader.rs; do
    cp "$root/core/claviger-import/src/$file" "$import_crate/src/$file"
done
ssh_crate="$source/crates/claviger-ssh-agent"
mkdir -p "$ssh_crate/src"
cp "$root/core/claviger-ssh-agent/Cargo.toml" "$ssh_crate/Cargo.toml"
for file in agent.rs keys.rs lib.rs; do
    cp "$root/core/claviger-ssh-agent/src/$file" "$ssh_crate/src/$file"
done
adapter="$source/crates/claviger-native-sdk"
mkdir -p "$adapter/src"
for file in Cargo.toml src/import_ffi.rs src/lib.rs src/passkeys.rs src/policy_ffi.rs src/search_ffi.rs src/tests.rs; do
    if ! cmp -s "$root/core/native-sdk/$file" "$adapter/$file"; then
        cp "$root/core/native-sdk/$file" "$adapter/$file"
    fi
done
# The only additional packages are the local adapters, using versions from the pinned lockfile.
lock="$source/Cargo.lock"
tar -xOf "$archive" "sdk-internal-$revision/Cargo.lock" > "$lock"
cat >> "$lock" <<'LOCK'

[[package]]
name = "claviger-import"
version = "1.0.10"
dependencies = [
 "csv",
 "flate2",
 "serde",
 "serde_json",
 "zeroize",
]

[[package]]
name = "claviger-ssh-agent"
version = "1.0.10"
dependencies = [
 "base64 0.22.1",
 "ring",
 "serde",
 "zeroize",
]

[[package]]
name = "claviger-policy"
version = "1.0.10"
dependencies = [
 "serde",
 "serde_json",
 "zeroize",
]

[[package]]
name = "claviger-search"
version = "1.0.10"
dependencies = [
 "serde",
 "serde_json",
 "zeroize",
]

[[package]]
name = "claviger-native-sdk"
version = "1.0.10"
dependencies = [
 "base64 0.22.1",
 "bitwarden-crypto",
 "bitwarden-random",
 "bitwarden-vault",
 "chrono",
 "ciborium",
 "claviger-import",
 "claviger-policy",
 "claviger-search",
 "claviger-ssh-agent",
 "coset",
 "p256 0.13.2",
 "rand 0.10.2",
 "serde",
 "serde_json",
 "sha2 0.11.0",
 "url",
 "uuid",
 "zeroize",
]
LOCK
case "${1:-build}" in
    web-crypto|prepare-web-source)
        web="$source/crates/claviger-web-crypto"
        mkdir -p "$web/src"
        for file in Cargo.toml src/lib.rs; do
            cp "$root/core/web-crypto/$file" "$web/$file"
        done
        cat >> "$lock" <<'LOCK'

[[package]]
name = "claviger-web-crypto"
version = "1.0.10"
dependencies = [
 "claviger-native-sdk",
 "serde_json",
 "wasm-bindgen",
 "zeroize",
]
LOCK
        ;;
    portable|portable-fixture|portable-test|desktop|desktop-fixture|desktop-test|spina-kernel|spina-kernel-fixture|windows-kernel|windows-kernel-fixture|spina-kernel-test|spina-kernel-test-fixture|prepare-source)
        portable="$source/crates/claviger-portable-cli"
        mkdir -p "$portable/src/client"
        for file in Cargo.toml src/main.rs src/client.rs src/client/lifecycle.rs src/client/edit.rs src/client/create.rs src/client/attachment_write.rs src/lib.rs src/local_vault.rs src/desktop.rs src/snapshot.rs; do
            cp "$root/core/portable-cli/$file" "$portable/$file"
        done
        cat >> "$lock" <<'LOCK'

[[package]]
name = "claviger-portable-cli"
version = "1.0.10"
dependencies = [
 "base64 0.22.1",
 "claviger-native-sdk",
 "reqwest",
 "ring",
 "rpassword",
 "rustls",
 "rustls-platform-verifier",
 "serde",
 "serde_json",
 "tokio",
 "url",
 "uuid",
 "zeroize",
]

[[package]]
name = "rpassword"
version = "7.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2501c67132bd19c3005b0111fba298907ef002c8c1cf68e25634707e38bf66fe"
dependencies = [
 "libc",
 "rtoolbox",
 "windows-sys 0.61.2",
]

[[package]]
name = "rtoolbox"
version = "0.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "50a0e551c1e27e1731aba276dbeaeac73f53c7cd34d1bda485d02bd1e0f36844"
dependencies = [
 "libc",
 "windows-sys 0.59.0",
]
LOCK
        case "${1:-build}" in
            spina-kernel|spina-kernel-fixture|windows-kernel|windows-kernel-fixture|spina-kernel-test|spina-kernel-test-fixture)
                kernel="$source/crates/spina-kernel"
                mkdir -p "$kernel/src" "$source/generated"
                cp "$root/core/generated/spina_defaults.rs" "$kernel/src/spina_defaults.rs"
                for file in Cargo.toml src/lib.rs src/ffi.rs src/fixture_state.rs; do
                    cp "$root/core/spina-kernel/$file" "$kernel/$file"
                done
                cat >> "$lock" <<'LOCK'

[[package]]
name = "spina_kernel"
version = "0.2.2"
dependencies = [
 "base64 0.22.1",
 "claviger-portable-cli",
 "serde",
 "serde_json",
 "zeroize",
]
LOCK
                ;;
        esac
        ;;
esac
case "${1:-build}" in
    web-crypto|prepare-web-source)
        if [[ -f "$root/upstream/web.Cargo.lock" ]] && ! cmp -s "$lock" "$root/upstream/web.Cargo.lock"; then
            printf '%s\n' 'The reconstructed Web Vault Cargo lockfile did not match the source bundle.' >&2
            exit 1
        fi
        ;;
    portable|portable-fixture|portable-test|desktop|desktop-fixture|desktop-test|spina-kernel|spina-kernel-fixture|windows-kernel|windows-kernel-fixture|spina-kernel-test|spina-kernel-test-fixture|prepare-source)
        if [[ -f "$root/upstream/native.Cargo.lock" ]] && ! cmp -s "$lock" "$root/upstream/native.Cargo.lock"; then
            printf '%s\n' 'The reconstructed Cargo lockfile did not match the source bundle.' >&2
            exit 1
        fi
        ;;
esac
if [[ "${1:-}" == prepare-source || "${1:-}" == prepare-web-source ]]; then
    [[ $# -eq 2 && ! -e "$2" && ! -L "$2" ]] || exit 2
    mv "$source" "$2"
    exit
fi
cd "$source"
# Ensure cross-compilation targets are installed for the pinned SDK rust-toolchain.toml
# (not just the host's default rustup toolchain).
if [[ -n "${CLAVIGER_NATIVE_TARGET:-}" ]] && command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "$CLAVIGER_NATIVE_TARGET"; then
        rustup target add "$CLAVIGER_NATIVE_TARGET" >&2
    fi
fi
export CARGO_TARGET_DIR="${CLAVIGER_RUST_TARGET_DIR:-$build/rust}"
target_args=()
builder=(cargo build)
output="$CARGO_TARGET_DIR"
# Keep panic locations useful without exposing the build workstation.
remap_build_paths() {
    remaps=("--remap-path-prefix=$root=/claviger"
            "--remap-path-prefix=$source=/claviger/sdk"
            "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
            "--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup")
    if [[ $1 == wasm32-unknown-unknown ]]; then
        # Cargo locates the same dependency differently in a checkout and an offline source bundle.
        # Give each package a stable compiler path before file! and panic locations become WASM data.
        dependency_remaps=$(cargo metadata --locked --format-version 1 --filter-platform "$1" | python3 -c '
import json
from pathlib import Path
import sys

for package in sorted(json.load(sys.stdin)["packages"], key=lambda package: package["id"]):
    if package["source"] is not None:
        manifest_dir = Path(package["manifest_path"]).parent
        name, version = package["name"], package["version"]
        print(f"--remap-path-prefix={manifest_dir}=/claviger/dependencies/{name}-{version}")
')
        while IFS= read -r flag; do
            remaps+=("$flag")
        done <<< "$dependency_remaps"
    fi
    if [[ ${CARGO_ENCODED_RUSTFLAGS+x} || ${RUSTFLAGS+x} ]]; then
        separator=$'\x1f'
        encoded_flags=${CARGO_ENCODED_RUSTFLAGS:-}
        if [[ ! ${CARGO_ENCODED_RUSTFLAGS+x} ]]; then
            read -r -a flags <<< "${RUSTFLAGS//$'\n'/ }"
            encoded_flags=$(IFS=$separator; printf '%s' "${flags[*]-}")
        fi
        remap_flags=$(IFS=$separator; printf '%s' "${remaps[*]}")
        export CARGO_ENCODED_RUSTFLAGS="${encoded_flags:+$encoded_flags$separator}$remap_flags"
    else
        # Merge these flags with the pinned SDK's target configuration.
        remap_config="$source/.claviger-paths.toml"
        python3 - "$remap_config" "$1" "${remaps[@]}" <<'PY'
import json
from pathlib import Path
import sys

flags = json.dumps(sys.argv[3:], ensure_ascii=False)
Path(sys.argv[1]).write_text(f'[target.{sys.argv[2]}]\nrustflags = {flags}\n', encoding='utf-8')
PY
        builder+=(--config "$remap_config")
    fi
}
case "${CLAVIGER_NATIVE_TARGET:-}" in
    "")
        export MACOSX_DEPLOYMENT_TARGET=14.0
        if [[ -n ${CLAVIGER_MACOS_CARGO_CONFIG:-} ]]; then
            builder+=(--config "$CLAVIGER_MACOS_CARGO_CONFIG")
        elif [[ $(uname -s) == Darwin && ${1:-} == portable* ]]; then
            remap_build_paths "'cfg(target_os = \"macos\")'"
        fi
        ;;
    wasm32-unknown-unknown)
        [[ "${1:-}" == web-crypto ]] || exit 2
        remap_build_paths wasm32-unknown-unknown
        target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    aarch64-apple-darwin|x86_64-apple-darwin)
        export MACOSX_DEPLOYMENT_TARGET=14.0
        if [[ -n ${CLAVIGER_MACOS_CARGO_CONFIG:-} ]]; then
            builder+=(--config "$CLAVIGER_MACOS_CARGO_CONFIG")
        fi
        target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    aarch64-apple-ios|aarch64-apple-ios-sim)
        export IPHONEOS_DEPLOYMENT_TARGET=17.0
        target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    aarch64-linux-android)
        remap_build_paths "'cfg(target_os = \"android\")'"
        : "${ANDROID_NDK_ROOT:?Set ANDROID_NDK_ROOT to the Android NDK directory.}"
        case "$(uname -s)-$(uname -m)" in
            Darwin-*) ndk_host=darwin-x86_64 ;;
            Linux-x86_64) ndk_host=linux-x86_64 ;;
            *) printf '%s\n' 'The Android NDK host platform is unsupported.' >&2; exit 2 ;;
        esac
        ndk_bin="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$ndk_host/bin"
        export CC_aarch64_linux_android="$ndk_bin/aarch64-linux-android28-clang"
        export CXX_aarch64_linux_android="$ndk_bin/aarch64-linux-android28-clang++"
        export AR_aarch64_linux_android="$ndk_bin/llvm-ar"
        export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
        test -x "$CC_aarch64_linux_android"
        target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    x86_64-pc-windows-gnu)
        remap_build_paths "'cfg(target_os = \"windows\")'"
        export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
        export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
        export AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar
        command -v "$CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER" >/dev/null
        target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    aarch64-pc-windows-msvc|x86_64-pc-windows-msvc)
        case "$(uname -s)" in
            MINGW*|MSYS*|CYGWIN*|Windows_NT)
                export CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static"
                export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static"
                builder=(cargo build)
                target_args=(--target "$CLAVIGER_NATIVE_TARGET")
                output="$output/$CLAVIGER_NATIVE_TARGET"
                ;;
            *)
                rust_root=$(rustc --print sysroot)
                rust_host=$(rustc -vV | awk '/^host:/ { print $2 }')
                wrap_dir="$build/msvc-bin"
                mkdir -p "$wrap_dir"
                cat > "$wrap_dir/lld-link" <<WRAP
#!/bin/sh
DYLD_LIBRARY_PATH="$rust_root/lib\${DYLD_LIBRARY_PATH:+:\$DYLD_LIBRARY_PATH}" exec "$rust_root/lib/rustlib/$rust_host/bin/rust-lld" "\$@"
WRAP
                chmod +x "$wrap_dir/lld-link"
                export PATH="$wrap_dir:/opt/homebrew/opt/llvm/bin:$PATH"
                export CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_LINKER="$wrap_dir/lld-link"
                export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="$wrap_dir/lld-link"
                export CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static"
                export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static"
                command -v cargo-xwin >/dev/null
                command -v clang-cl >/dev/null
                builder=(cargo xwin build --cross-compiler clang)
                target_args=(--target "$CLAVIGER_NATIVE_TARGET")
                output="$output/$CLAVIGER_NATIVE_TARGET"
                ;;
        esac
        ;;
    aarch64-unknown-linux-gnu)
        if [[ "$(uname -s)-$(uname -m)" == "Linux-aarch64" ]]; then
            builder=(cargo build)
            target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        else
            builder=(cargo zigbuild)
            remap_build_paths "'cfg(target_os = \"linux\")'"
            target_args=(--target "$CLAVIGER_NATIVE_TARGET.2.31")
        fi
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    x86_64-unknown-linux-gnu)
        if [[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]]; then
            builder=(cargo build)
            target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        else
            builder=(cargo zigbuild)
            remap_build_paths "'cfg(target_os = \"linux\")'"
            target_args=(--target "$CLAVIGER_NATIVE_TARGET.2.31")
        fi
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    aarch64-unknown-linux-musl)
        rust_root=$(rustc --print sysroot)
        rust_host=$(rustc -vV | awk '/^host:/ { print $2 }')
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$rust_root/lib/rustlib/$rust_host/bin/rust-lld"
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld"
        test -x "$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"
        builder=(cargo zigbuild)
        remap_build_paths "'cfg(target_os = \"linux\")'"
        target_args=(--target "$CLAVIGER_NATIVE_TARGET")
        output="$output/$CLAVIGER_NATIVE_TARGET"
        ;;
    *) printf '%s\n' 'Unsupported Native SDK target.' >&2; exit 2 ;;
esac
if [[ -n "${CLAVIGER_DEPENDENCY_INVENTORY:-}${CLAVIGER_DEPENDENCY_NOTICES:-}" ]]; then
    package=claviger-native-sdk
    features=()
    case "${1:-build}" in
        web-crypto) package=claviger-web-crypto ;;
        spina-kernel|spina-kernel-fixture|spina-kernel-test|spina-kernel-test-fixture|windows-kernel|windows-kernel-fixture)
            package=spina_kernel
            [[ "$1" != *-fixture ]] || features+=(--features "$package/fixture")
            ;;
        portable|portable-fixture|desktop|desktop-fixture|desktop-test)
            package=claviger-portable-cli
            [[ "$1" != desktop* ]] || features+=(--features "$package/desktop")
            [[ "$1" != *-fixture ]] || features+=(--features "$package/fixture")
            if [[ "$1" == portable* && ${CLAVIGER_CLI_WRITES:-0} == 1 ]]; then
                features+=(--features "$package/create,$package/attachment-write")
            fi
            if [[ "$1" == desktop* && ${CLAVIGER_DESKTOP_WRITES:-0} == 1 ]]; then
                features+=(--features "$package/create,$package/attachment-write")
            fi
            ;;
    esac
    platform="${CLAVIGER_NATIVE_TARGET:-$(rustc -vV | awk '/^host:/ { print $2 }')}"
    notice_args=()
    if [[ -n "${CLAVIGER_DEPENDENCY_NOTICES:-}" ]]; then
        notice_args=(--notices "$CLAVIGER_DEPENDENCY_NOTICES" --build-mode "${1:-build}")
        supplement=
        case "$platform" in
            aarch64-linux-android) supplement="$root/docs/third-party-notices/android-cargo/notice-sources.json" ;;
            wasm32-unknown-unknown) supplement="$root/docs/third-party-notices/web-cargo/notice-sources.json" ;;
        esac
        if [[ -n "$supplement" && -f "$supplement" ]]; then
            notice_args+=(--supplements "$supplement")
        fi
    fi
    cargo metadata --locked --format-version 1 --filter-platform "$platform" \
        ${features[@]+"${features[@]}"} | python3 "$root/scripts/cargo-license-inventory.py" "$package" "$platform" \
        ${notice_args[@]+"${notice_args[@]}"} > "${CLAVIGER_DEPENDENCY_INVENTORY:-/dev/null}"
fi
case "${1:-build}" in
    web-crypto)
        [[ "${CLAVIGER_NATIVE_TARGET:-}" == wasm32-unknown-unknown ]] || exit 2
        "${builder[@]}" --locked --release -p claviger-web-crypto "${target_args[@]}" >&2
        wasm="$output/release/claviger_web_crypto.wasm"
        test -f "$wasm"
        printf '%s\n' "$wasm"
        exit
        ;;
    desktop|desktop-fixture)
        features=desktop
        if [[ $1 == desktop-fixture ]]; then features=desktop,fixture; fi
        if [[ ${CLAVIGER_DESKTOP_WRITES:-0} == 1 ]]; then features+=,create,attachment-write; fi
        "${builder[@]}" --locked --release --lib -p claviger-portable-cli --features "$features"             ${target_args[@]+"${target_args[@]}"} >&2
        archive="$output/release/libclaviger_portable_cli.a"
        test -f "$archive"
        printf '%s\n' "$archive"
        exit
        ;;
    desktop-test)
        features=desktop
        if [[ ${CLAVIGER_DESKTOP_WRITES:-0} == 1 ]]; then features+=,create,attachment-write; fi
        cargo test --locked --release --lib -p claviger-portable-cli --features "$features"
        exit
        ;;
    spina-kernel|spina-kernel-fixture)
        features=()
        if [[ $1 == spina-kernel-fixture ]]; then
            features=(--features fixture)
        fi
        "${builder[@]}" --locked --release --lib -p spina_kernel "${features[@]+"${features[@]}"}" ${target_args[@]+"${target_args[@]}"} >&2
        case "${CLAVIGER_NATIVE_TARGET:-$(uname -s)}" in
            *windows*) lib="$output/release/spina_kernel.dll" ;;
            *apple*|Darwin) lib="$output/release/libspina_kernel.dylib" ;;
            *) lib="$output/release/libspina_kernel.so" ;;
        esac
        test -f "$lib"
        printf '%s\n' "$lib"
        exit
        ;;
    spina-kernel-test)
        cargo test --locked --release --lib -p spina_kernel
        exit
        ;;
    spina-kernel-test-fixture)
        cargo test --locked --release --lib -p spina_kernel --features fixture
        exit
        ;;
    windows-kernel|windows-kernel-fixture)
        case "${CLAVIGER_NATIVE_TARGET:-}" in
            aarch64-pc-windows-msvc) arch_dir=arm64 ;;
            x86_64-pc-windows-msvc|x86_64-pc-windows-gnu) arch_dir=x64 ;;
            *) printf '%s\n' "Unsupported Windows target for spina_kernel: ${CLAVIGER_NATIVE_TARGET:-<empty>}" >&2; exit 2 ;;
        esac
        variant=shipping
        features=()
        if [[ $1 == windows-kernel-fixture ]]; then
            variant=fixture
            features=(--features fixture)
        fi
        "${builder[@]}" --locked --release --lib -p spina_kernel "${features[@]+"${features[@]}"}" ${target_args[@]+"${target_args[@]}"} >&2
        dll="$output/release/spina_kernel.dll"
        test -f "$dll"
        mkdir -p "$build/windows-winui/$arch_dir/$variant"
        cp "$dll" "$build/windows-winui/$arch_dir/$variant/spina_kernel.dll"
        printf '%s\n' "$build/windows-winui/$arch_dir/$variant/spina_kernel.dll"
        exit
        ;;
    portable-test)
        cargo test --locked --release -p claviger-portable-cli
        exit
        ;;
    portable|portable-fixture)
        features=()
        if [[ $1 == portable-fixture ]]; then features=(--features fixture); fi
        if [[ ${CLAVIGER_CLI_WRITES:-0} == 1 ]]; then features+=(--features create,attachment-write); fi
        "${builder[@]}" --locked --release -p claviger-portable-cli             ${target_args[@]+"${target_args[@]}"} ${features[@]+"${features[@]}"} >&2
        executable="$output/release/claviger-cli"
        if [[ ${CLAVIGER_NATIVE_TARGET:-} == x86_64-pc-windows-gnu ]]; then executable+=.exe; fi
        test -x "$executable"
        printf '%s\n' "$executable"
        exit
        ;;
    build) "${builder[@]}" --locked --release -p claviger-native-sdk ${target_args[@]+"${target_args[@]}"} >&2 ;;
    test)
        if [[ "${CLAVIGER_NATIVE_TARGET:-}" == aarch64-unknown-linux-musl ]]; then
            test_binary=$(cargo zigbuild --locked --release -p claviger-native-sdk "${target_args[@]}" --tests \
                --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    event = json.loads(line)
    if event.get("reason") == "compiler-artifact" and event.get("executable") and event["target"]["name"] == "claviger_native_sdk":
        print(event["executable"])
')
            test -x "$test_binary"
            if [[ -n "${CLAVIGER_LINUX_TEST_RUNNER:-}" ]]; then
                "$CLAVIGER_LINUX_TEST_RUNNER" "$test_binary" >&2
            else
                "$test_binary" >&2
            fi
            exit
        fi
        cargo test --locked --release -p claviger-native-sdk ${target_args[@]+"${target_args[@]}"} >&2
        ;;
    *) exit 2 ;;
esac
printf '%s\n' "$output/release/libclaviger_native_sdk.a"
