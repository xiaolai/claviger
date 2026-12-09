#!/bin/bash
set -euo pipefail

if [[ $# != 3 ]]; then
    printf 'Usage: %s <patched Vaultwarden checkout> <Docker context> <empty output directory>\n' "$0" >&2
    exit 2
fi

root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
source=$(cd -- "$1" && pwd)
context=$2
mkdir -p -- "$3"
output=$(cd -- "$3" && pwd)
revision=6ed6921cc2b0e03b4d74189574d2a5e71c512e97
version=1.37.5+claviger.cas1
rust=1.99.1
target=aarch64-unknown-linux-musl
profile=release-low
patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-conditional-edit.patch"
create_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-idempotent-create.patch"
typed_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-typed-create.patch"
metadata_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-metadata-edit.patch"
lifecycle_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-lifecycle.patch"
receipts_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-lifecycle-receipts.patch"
edit_receipts_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-edit-receipts.patch"
webauthn_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-passkey-write.patch"
attachment_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-attachment-write.patch"
login_field_patch="$root/extras/vaultwarden-patches/vaultwarden-1.37.5-password-change.patch"
target_dir="$root/.native-build/server-cargo"
variant=cas1
patches=("$patch")
if [[ ${CLAVIGER_SERVER_ATTACHMENT_WRITES:-0} == 1 || ${CLAVIGER_SERVER_PASSWORD_CHANGES:-0} == 1 ]]; then
    variant=cas9
    version=1.37.5+claviger.cas9
    patches+=("$create_patch" "$typed_patch" "$metadata_patch" "$lifecycle_patch" "$receipts_patch" "$edit_receipts_patch" "$webauthn_patch" "$attachment_patch")
    if [[ ${CLAVIGER_SERVER_PASSWORD_CHANGES:-0} == 1 ]]; then
        variant=cas10
        version=1.37.5+claviger.cas10
        patches+=("$login_field_patch")
    fi
elif [[ ${CLAVIGER_SERVER_PASSKEY_WRITES:-0} == 1 ]]; then
    variant=cas8
    version=1.37.5+claviger.cas8
    patches+=("$create_patch" "$typed_patch" "$metadata_patch" "$lifecycle_patch" "$receipts_patch" "$edit_receipts_patch" "$webauthn_patch")
elif [[ ${CLAVIGER_SERVER_EDIT_RECEIPTS:-0} == 1 ]]; then
    variant=cas7
    version=1.37.5+claviger.cas7
    patches+=("$create_patch" "$typed_patch" "$metadata_patch" "$lifecycle_patch" "$receipts_patch" "$edit_receipts_patch")
elif [[ ${CLAVIGER_SERVER_LIFECYCLE_RECEIPTS:-0} == 1 ]]; then
    variant=cas6
    version=1.37.5+claviger.cas6
    patches+=("$create_patch" "$typed_patch" "$metadata_patch" "$lifecycle_patch" "$receipts_patch")
elif [[ ${CLAVIGER_SERVER_LIFECYCLE:-0} == 1 ]]; then
    variant=cas5
    version=1.37.5+claviger.cas5
    patches+=("$create_patch" "$typed_patch" "$metadata_patch" "$lifecycle_patch")
elif [[ ${CLAVIGER_SERVER_METADATA_EDITS:-0} == 1 ]]; then
    variant=cas4
    version=1.37.5+claviger.cas4
    patches+=("$create_patch" "$typed_patch" "$metadata_patch")
elif [[ ${CLAVIGER_SERVER_TYPED_CREATES:-0} == 1 ]]; then
    variant=cas3
    version=1.37.5+claviger.cas3
    patches+=("$create_patch" "$typed_patch")
elif [[ ${CLAVIGER_SERVER_CREATES:-0} == 1 ]]; then
    variant=cas2
    version=1.37.5+claviger.cas2
    patches+=("$create_patch")
fi

if [[ -n "$(ls -A "$output")" ]]; then
    printf 'Use an empty output directory.\n' >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

if [[ $(git -C "$source" rev-parse HEAD) != "$revision" ]] || ! (
    export GIT_INDEX_FILE="$work/expected-index"
    cd "$source"
    git read-tree "$revision" &&
        { for source_patch in "${patches[@]}"; do git apply --cached "$source_patch" || exit 1; done; } &&
        git diff --no-ext-diff --no-textconv --quiet &&
        [[ -z "$(git ls-files --others --exclude-standard)" ]]
); then
    printf 'Expected the pinned Vaultwarden commit with exactly the Claviger patch applied.\n' >&2
    exit 2
fi

docker=(docker --context "$context")
"${docker[@]}" info >/dev/null
base=$(python3 - "$root/tests/fixtures/fixture-manifest.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as manifest:
    print(json.load(manifest)["serverImage"])
PY
)
patch_digest=$(cat "${patches[@]}" | shasum -a 256 | awk '{print $1}')
tag="claviger-vaultwarden:1.37.5-$variant-${patch_digest:0:12}"
epoch=$(git -C "$source" show -s --format=%ct "$revision")

mkdir -p "$target_dir" "$work/context"

(
    cd -- "$source"
    rust_host=$(rustc "+$rust" -vV | awk '/^host:/ {print $2}')
    rust_lld="$(rustc "+$rust" --print sysroot)/lib/rustlib/$rust_host/bin/rust-lld"
    test -x "$rust_lld"
    # Zig compiles native dependencies. Rust's LLD retains the target's Cortex-A53 link fix.
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$rust_lld" \
        CARGO_TARGET_DIR="$target_dir" VW_VERSION="$version" cargo "+$rust" zigbuild --locked \
        --features sqlite,vendored_openssl --profile "$profile" --target "$target" -j 5
)
binary="$work/context/vaultwarden"
install -m 0755 "$target_dir/$target/$profile/vaultwarden" "$binary"
cat > "$work/context/Dockerfile" <<DOCKER
FROM $base
COPY --chmod=0755 vaultwarden /vaultwarden
LABEL org.opencontainers.image.version="$version" \\
      org.opencontainers.image.revision="$revision" \\
      dev.claviger.patch.sha256="$patch_digest"
DOCKER
python3 - "$binary" "$epoch" <<'PYTIME'
import os
import sys
os.utime(sys.argv[1], (int(sys.argv[2]), int(sys.argv[2])))
PYTIME
"${docker[@]}" build --platform linux/arm64 --network none \
    --build-arg "SOURCE_DATE_EPOCH=$epoch" --tag "$tag" "$work/context"

"${docker[@]}" image save "$tag" | gzip -n > "$work/vaultwarden-linux-arm64.tar.gz"
git -C "$source" archive --prefix=vaultwarden-1.37.5/ "$revision" | gzip -n > "$work/upstream-source.tar.gz"
artifacts=(vaultwarden-linux-arm64.tar.gz upstream-source.tar.gz build-provenance.json)
for applied in "${patches[@]}"; do
    name=${applied##*/}
    name=${name#vaultwarden-1.37.5-}
    cp "$applied" "$work/$name"
    artifacts+=("$name")
done
"${docker[@]}" image inspect "$tag" > "$work/image.json"
python3 - "$work" "$tag" "$base" "$revision" "$version" "$rust" "$target" "$profile" \
    "$root/server/build-conditional-image.sh" "$source/Cargo.lock" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile

work, tag, base, revision, version, rust, target, profile, script, lock = sys.argv[1:]
root = Path(work)
image, = json.loads((root / "image.json").read_text())
assert image["Os"] == "linux" and image["Architecture"] == "arm64"
with tarfile.open(root / "vaultwarden-linux-arm64.tar.gz", "r:gz") as archive:
    manifest, = json.load(archive.extractfile("manifest.json"))
    assert tag in manifest["RepoTags"]
    config_bytes = archive.extractfile(manifest["Config"]).read()
    platform_config = json.loads(config_bytes)
    assert (platform_config["os"], platform_config["architecture"]) == ("linux", "arm64")

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

receipt = {
    "image": tag,
    "imageID": image["Id"],
    "platformConfigDigest": "sha256:" + hashlib.sha256(config_bytes).hexdigest(),
    "filesystemLayerDiffIDs": platform_config["rootfs"]["diff_ids"],
    "platform": image["Os"] + "/" + image["Architecture"],
    "stockBase": base,
    "upstreamRevision": revision,
    "serverVersion": version,
    "rust": rust,
    "zig": subprocess.check_output(["zig", "version"], text=True).strip(),
    "target": target,
    "profile": profile,
    "linker": "Rust toolchain LLD",
    "buildScriptSHA256": digest(Path(script)),
    "cargoLockSHA256": digest(Path(lock)),
    "features": ["sqlite", "vendored_openssl"],
    "binarySHA256": digest(root / "context/vaultwarden"),
    "filesSHA256": {
        path.name: digest(path) for path in sorted(root.iterdir())
        if path.suffix == ".patch" or path.name.endswith(".tar.gz")
    },
}
(root / "build-provenance.json").write_text(json.dumps(receipt, indent=2) + "\n")
PY
for artifact in "${artifacts[@]}"; do
    mv -- "$work/$artifact" "$output/$artifact"
done
printf '%s\n' "$tag"
