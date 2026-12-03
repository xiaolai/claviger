#!/bin/bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: build-nsh-app.sh [--fixture|--write-fixture|--write]' >&2
    exit 2
}

[[ $# -le 1 ]] || usage
export CLAVIGER_WRITE_BUILD=0
case "${1:-}" in
    --fixture|--write-fixture)
        export CLAVIGER_FIXTURE_BUILD=1
        name="Claviger NSH Fixture"
        identifier=pro.claviger.macos.nsh.fixture
        if [[ "$1" == --write-fixture ]]; then export CLAVIGER_WRITE_BUILD=1; fi
        ;;
    --write)
        export CLAVIGER_FIXTURE_BUILD=0 CLAVIGER_WRITE_BUILD=1
        name="Claviger Vault"
        identifier=pro.claviger.macos.vault
        ;;
    "")
        export CLAVIGER_FIXTURE_BUILD=0
        name=Claviger
        identifier=pro.claviger.macos
        ;;
    *) usage ;;
esac

root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
build="$root/.nsh-build"
mkdir -p "$build/candidates"
candidate=$(mktemp -d "$build/candidates/build.XXXXXX")
scratch="$candidate/swift"
package_source="$root"
export MACOSX_DEPLOYMENT_TARGET=14.0

# Rust embeds source paths in panic locations, including in linked dependencies.
remaps=("--remap-path-prefix=$root=/claviger"
        "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
        "--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup")
separator=$'\x1f'
nsh_cargo_config=()
if [[ ${CARGO_ENCODED_RUSTFLAGS+x} || ${RUSTFLAGS+x} ]]; then
    encoded_flags=${CARGO_ENCODED_RUSTFLAGS:-}
    if [[ ! ${CARGO_ENCODED_RUSTFLAGS+x} ]]; then
        read -r -a flags <<< "${RUSTFLAGS//$'\n'/ }"
        encoded_flags=$(IFS=$separator; printf '%s' "${flags[*]-}")
    fi
    remap_flags=$(IFS=$separator; printf '%s' "${remaps[*]}")
    export CARGO_ENCODED_RUSTFLAGS="${encoded_flags:+$encoded_flags$separator}$remap_flags"
else
    # Merge with the SDK's pinned target flags, including its ARM64 AES configuration.
    export CLAVIGER_MACOS_CARGO_CONFIG="$candidate/path-remaps.toml"
    python3 - "$CLAVIGER_MACOS_CARGO_CONFIG" "${remaps[@]}" <<'PY'
import json
from pathlib import Path
import sys

flags = json.dumps(sys.argv[2:], ensure_ascii=False)
Path(sys.argv[1]).write_text(f'''[target.'cfg(target_os = "macos")']\nrustflags = {flags}\n''', encoding="utf-8")
PY
    nsh_cargo_config=(--config "$CLAVIGER_MACOS_CARGO_CONFIG")
fi

verify_input() {
    local archive=$1 digest=$2
    [[ $digest =~ ^[[:xdigit:]]{64}$ ]] || {
        printf '%s\n' "Archive overrides require an expected SHA-256 digest." >&2
        exit 2
    }
    printf '%s  %s\n' "$digest" "$archive" | shasum -a 256 --check --status
}

native_notices=
nsh_notices=
if [ -n "${CLAVIGER_NATIVE_ARCHIVE:-}" ]; then
    verify_input "$CLAVIGER_NATIVE_ARCHIVE" "${CLAVIGER_NATIVE_ARCHIVE_SHA256:-}"
else
    native_notices=${CLAVIGER_DEPENDENCY_NOTICES:-"$candidate/native-sdk-notices.zip"}
    CLAVIGER_NATIVE_ARCHIVE=$(CLAVIGER_DEPENDENCY_NOTICES="$native_notices" "$root/scripts/build-native-sdk.sh")
fi
if [ -n "${CLAVIGER_NSH_ARCHIVE:-}" ]; then
    verify_input "$CLAVIGER_NSH_ARCHIVE" "${CLAVIGER_NSH_ARCHIVE_SHA256:-}"
else
    nsh_notices="$candidate/nsh-shell-notices.zip"
    (
        cd "$root/nsh-shell"
        platform=$(rustc +1.99.0 -vV | awk '/^host:/ { print $2 }')
        cargo +1.99.0 metadata --locked --format-version 1 --filter-platform "$platform" |
            python3 "$root/scripts/cargo-license-inventory.py" claviger-nsh-shell "$platform" \
                --build-mode build --notices "$nsh_notices" \
                --supplements "$root/third-party-notices/macos-cargo/notice-sources.json" >/dev/null
        cargo +1.99.0 build --locked --release ${nsh_cargo_config[@]+"${nsh_cargo_config[@]}"}
    ) >&2
    CLAVIGER_NSH_ARCHIVE="$root/nsh-shell/target/release/libclaviger_nsh_shell.a"
fi
# Link the verified copies, rather than mutable external paths.
cp "$CLAVIGER_NATIVE_ARCHIVE" "$candidate/libclaviger_native_sdk.a"
cp "$CLAVIGER_NSH_ARCHIVE" "$candidate/libclaviger_nsh_shell.a"
export CLAVIGER_NATIVE_ARCHIVE="$candidate/libclaviger_native_sdk.a"
export CLAVIGER_NSH_ARCHIVE="$candidate/libclaviger_nsh_shell.a"
if [ -n "${CLAVIGER_NATIVE_ARCHIVE_SHA256:-}" ]; then
    verify_input "$CLAVIGER_NATIVE_ARCHIVE" "$CLAVIGER_NATIVE_ARCHIVE_SHA256"
fi
if [ -n "${CLAVIGER_NSH_ARCHIVE_SHA256:-}" ]; then
    verify_input "$CLAVIGER_NSH_ARCHIVE" "$CLAVIGER_NSH_ARCHIVE_SHA256"
fi

write_source_manifest() {
python3 - "$root" "$1" <<'EOF'
import hashlib, json, subprocess, sys
from pathlib import Path

root, output = map(Path, sys.argv[1:])
source_index = root / "source.json"
expected = None
if source_index.is_file():
    expected = json.loads(source_index.read_bytes())["files"]
    folders = ("apple/", "cli/Sources/", "core/", "nsh-shell/", "scripts/",
               "third-party-notices/macos-cargo/", "third-party-notices/uniffi-rs/")
    paths = {
        name for name in expected
        if (name == "Package.swift" or name.startswith(folders))
        and not name.startswith(("apple/Mobile/", "nsh-shell/vendor/"))
        and name != "scripts/build-mobile-app.sh"
    }
    if "Package.swift" not in paths or not any(name.startswith("apple/ClavigerNSH/") for name in paths):
        raise SystemExit("The source archive does not include the macOS NSH app.")
else:
    tracked = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard",
         "--", "Package.swift", "apple", "cli/Sources", "core", "nsh-shell", "scripts",
         "third-party-notices/macos-cargo", "third-party-notices/uniffi-rs",
         ":(exclude)apple/Mobile", ":(exclude)scripts/build-mobile-app.sh"]
    )
    paths = set(tracked.decode().split("\0")) - {""}
with output.open("w") as manifest:
    for path in sorted(paths):
        entry = root / path
        if expected is not None and (entry.is_symlink() or not entry.resolve().is_relative_to(root)):
            raise SystemExit("The source archive contains an unexpected build input path.")
        with entry.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if expected is not None and digest != expected[path]:
            raise SystemExit(f"The archived build input changed: {path}")
        manifest.write(f"{digest}  {path}\n")
EOF
}
write_source_manifest "$candidate/input-source.sha256"

sdk_version=$(xcrun --sdk macosx --show-sdk-version)
swift build --package-path "$package_source" --scratch-path "$scratch" --configuration release --product Claviger \
    -Xswiftc -file-prefix-map -Xswiftc "$root=/claviger" \
    -Xlinker -platform_version -Xlinker macos -Xlinker "$MACOSX_DEPLOYMENT_TARGET" -Xlinker "$sdk_version" >&2
bin_dir=$(swift build --package-path "$package_source" --scratch-path "$scratch" --configuration release --show-bin-path)
app="$candidate/$name.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
if [ -n "$native_notices" ]; then
    install -m 644 "$native_notices" "$app/Contents/Resources/native-sdk-notices.zip"
fi
if [ -n "$nsh_notices" ]; then
    install -m 644 "$nsh_notices" "$app/Contents/Resources/nsh-shell-notices.zip"
fi
install -m 755 "$bin_dir/Claviger" "$app/Contents/MacOS/Claviger"
# Darwin's linker can record original object paths in the debug symbol table.
xcrun strip -S "$app/Contents/MacOS/Claviger"
if [[ "$CLAVIGER_FIXTURE_BUILD" == 0 ]]; then
    python3 - "$app/Contents/MacOS/Claviger" <<'PY'
from pathlib import Path
import sys

binary = Path(sys.argv[1]).read_bytes()
if any(prefix in binary for prefix in (b"/Users/", b"/home/", b"/var/folders/")):
    raise SystemExit("Production executable contains build-machine paths.")
PY
fi
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleDisplayName</key><string>$name</string>
    <key>CFBundleExecutable</key><string>Claviger</string>
    <key>CFBundleIdentifier</key><string>$identifier</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>$name</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>0.3.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSMinimumSystemVersion</key><string>$MACOSX_DEPLOYMENT_TARGET</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
icon_plist="$candidate/icon-info.plist"
xcrun --sdk macosx actool --compile "$app/Contents/Resources" --platform macosx \
    --minimum-deployment-target "$MACOSX_DEPLOYMENT_TARGET" --app-icon Claviger \
    --output-partial-info-plist "$icon_plist" "$root/apple/Support/Claviger.icon" >&2
for key in CFBundleIconFile CFBundleIconName; do
    icon_value=$(plutil -extract "$key" raw -o - "$icon_plist")
    plutil -insert "$key" -string "$icon_value" "$app/Contents/Info.plist"
done
xcrun vtool -show-build "$bin_dir/Claviger" | awk -v minimum="$MACOSX_DEPLOYMENT_TARGET" -v sdk="$sdk_version" '
    $1 == "minos" && $2 == minimum { minimum_matches = 1 }
    $1 == "sdk" && $2 == sdk { sdk_matches = 1 }
    END { exit !(minimum_matches && sdk_matches) }
'
if [ "$CLAVIGER_FIXTURE_BUILD" = 0 ] &&
    LC_ALL=C strings "$bin_dir/Claviger" | /usr/bin/grep -E 'FixtureRunner|fixture-config|measureFixturePerformance|fixtureAuthorize' >&2; then
    printf '%s\n' 'Production executable contains fixture code.' >&2
    exit 1
fi
(
  cd "$candidate"
  shasum -a 256 libclaviger_native_sdk.a libclaviger_nsh_shell.a
) > "$app/Contents/Resources/native-archives.sha256"
write_source_manifest "$app/Contents/Resources/source.sha256"
cmp "$candidate/input-source.sha256" "$app/Contents/Resources/source.sha256"
if [[ -n ${CLAVIGER_TOUCH_ID_PROFILE:-} ]]; then
    : "${CLAVIGER_SIGNING_IDENTITY:?Select a signing identity from the Touch ID profile.}"
    python3 "$root/scripts/sign-macos-touch-id.py" "$app" "$CLAVIGER_TOUCH_ID_PROFILE" "$CLAVIGER_SIGNING_IDENTITY" >&2
else
    codesign --force --options runtime --sign "${CLAVIGER_SIGNING_IDENTITY:--}" "$app" >&2
fi
codesign --verify --strict "$app"
printf '%s\n' "$app"
