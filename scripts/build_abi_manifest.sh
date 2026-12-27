#!/usr/bin/env bash
# Builds `spina_kernel` cdylib for provisioned targets via `scripts/build-native-sdk.sh`,
# stages artifacts atomically under `generated/artifacts/<platform>.<ext>` (gitignored),
# and emits `generated/abi-verified.json` (manifest_version=2) validated by `spina abi verify --json`.
# Enforces target-dir consistency, pre/post source hash stability, and rollback on failure.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT"

SPINA_BIN="$(command -v spina || true)"
if [[ -z "$SPINA_BIN" && -x "$HOME/.local/bin/spina" ]]; then
  SPINA_BIN="$HOME/.local/bin/spina"
elif [[ -z "$SPINA_BIN" && -x /opt/homebrew/bin/spina ]]; then
  SPINA_BIN="/opt/homebrew/bin/spina"
fi
if [[ -z "$SPINA_BIN" ]]; then
  echo "ERR: spina CLI not found on PATH" >&2
  exit 1
fi

read_spina_hashes() {
  node --input-type=module - "$ROOT" "$SPINA_BIN" <<'EOF'
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [repoRoot, spinaBin] = process.argv.slice(2);
const realBin = fs.realpathSync(spinaBin);
const candidates = [
  path.resolve(path.dirname(realBin), 'src'),
  path.resolve(path.dirname(realBin), '..', 'src'),
  path.resolve(path.dirname(realBin), '..', 'libexec', 'src'),
  '/opt/homebrew/opt/spina/libexec/src',
];
const libSrc = candidates.find((d) => fs.existsSync(path.join(d, 'hash.mjs')));
if (!libSrc) throw new Error(`Unable to locate spina src modules from ${realBin}`);

const { loadSpinaConfig } = await import(pathToFileURL(path.join(libSrc, 'config.mjs')).href);
const { hashContractsDir, hashAbiSurface } = await import(pathToFileURL(path.join(libSrc, 'hash.mjs')).href);

const cfg = loadSpinaConfig(repoRoot);
if (!cfg.ok) throw new Error(cfg.errors.join('; '));
const { domains } = hashContractsDir(repoRoot, cfg.config);
console.log(JSON.stringify({
  abiSha: domains.abi_sha256,
  schemaSha: domains.schema_sha256,
  abiSurfaceSha: hashAbiSurface(repoRoot, cfg.config),
}));
EOF
}

PRE_HASHES="$(read_spina_hashes)"
PRE_ABI_SHA="$(node -e 'console.log(JSON.parse(process.argv[1]).abiSha)' "$PRE_HASHES")"
PRE_SCHEMA_SHA="$(node -e 'console.log(JSON.parse(process.argv[1]).schemaSha)' "$PRE_HASHES")"
PRE_ABI_SURFACE_SHA="$(node -e 'console.log(JSON.parse(process.argv[1]).abiSurfaceSha)' "$PRE_HASHES")"

# Resolve an explicit Cargo target dir (honoring CLAVIGER_RUST_TARGET_DIR / CARGO_TARGET_DIR or .native-build/rust default).
TARGET_DIR="${CLAVIGER_RUST_TARGET_DIR:-${CARGO_TARGET_DIR:-$ROOT/.native-build/rust}}"
case "$TARGET_DIR" in
  /*) ;;
  *) TARGET_DIR="$ROOT/$TARGET_DIR" ;;
esac

mkdir -p generated/artifacts
STAGE_DIR="$(mktemp -d "$ROOT/generated/artifacts/.stage.XXXXXX")"
BACKUP_DIR="$(mktemp -d "$ROOT/generated/.backup.XXXXXX")"
COMMITTED=0
MOVED_ARTIFACTS=()
HAD_MANIFEST=0
mkdir -p "$BACKUP_DIR/artifacts"
if [[ -f "$ROOT/generated/abi-verified.json" ]]; then
  HAD_MANIFEST=1
  cp -f "$ROOT/generated/abi-verified.json" "$BACKUP_DIR/abi-verified.json"
fi
for f in "$ROOT/generated/artifacts"/*; do
  [[ -f "$f" ]] && cp -f "$f" "$BACKUP_DIR/artifacts/"
done
restore_backup() {
  if [[ "$COMMITTED" -eq 0 ]]; then
    for rel in "${MOVED_ARTIFACTS[@]-}"; do
      [[ -n "$rel" && ! -f "$BACKUP_DIR/artifacts/$(basename "$rel")" ]] && rm -f "$ROOT/$rel" || true
    done
    if [[ -d "$BACKUP_DIR/artifacts" ]]; then
      for f in "$BACKUP_DIR/artifacts"/*; do
        [[ -e "$f" ]] && cp -f "$f" "$ROOT/generated/artifacts/" || true
      done
    fi
    if [[ -f "$BACKUP_DIR/abi-verified.json" ]]; then
      cp -f "$BACKUP_DIR/abi-verified.json" "$ROOT/generated/abi-verified.json" || true
    elif [[ "$HAD_MANIFEST" -eq 0 ]]; then
      rm -f "$ROOT/generated/abi-verified.json" || true
    fi
  fi
  rm -rf "$STAGE_DIR" "$BACKUP_DIR"
}
trap restore_backup EXIT

built_entries=""
add_entry() {
  local plat="$1" triple="$2" rel="$3" stage_file="$4"
  local sha
  if command -v shasum >/dev/null 2>&1; then
    sha="$(shasum -a 256 "$stage_file" | awk '{print $1}')"
  else
    sha="$(sha256sum "$stage_file" | awk '{print $1}')"
  fi
  if [[ -n "$built_entries" ]]; then built_entries+=","; fi
  built_entries+="${plat}|${triple}|${rel}|${sha}"
}

build_target() {
  local plat="$1" triple="$2" ext="$3" sdk="${4:-}" native_target="${5-$2}"
  if ! rustup target list --installed | grep -qx "$triple"; then
    echo "UNPROVISIONED: $plat ($triple not installed)" >&2
    return 0
  fi
  if [[ -n "$sdk" ]]; then
    local sdk_root
    sdk_root="$(xcrun --sdk "$sdk" --show-sdk-path 2>/dev/null || true)"
    if [[ -z "$sdk_root" ]]; then
      echo "UNPROVISIONED: $plat (SDK $sdk unavailable)" >&2
      return 0
    fi
  fi
  local src
  src="$(CLAVIGER_NATIVE_TARGET="$native_target" CLAVIGER_RUST_TARGET_DIR="$TARGET_DIR" \
    "$ROOT/scripts/build-native-sdk.sh" spina-kernel)"
  local stage_file="$STAGE_DIR/${plat}.${ext}"
  test -f "$src"
  cp -f "$src" "$stage_file"
  add_entry "$plat" "$triple" "generated/artifacts/${plat}.${ext}" "$stage_file"
  echo "BUILT: $plat -> generated/artifacts/${plat}.${ext}" >&2
}

case "$(uname -s)" in
  Darwin)
    host_arch="$(uname -m)"
    if [[ "$host_arch" == "arm64" ]]; then
      build_target macos aarch64-apple-darwin dylib macosx
    else
      build_target macos x86_64-apple-darwin dylib macosx
    fi
    build_target ios aarch64-apple-ios dylib iphoneos
    ;;
  Linux)
    host_arch="$(uname -m)"
    if [[ "$host_arch" == "aarch64" ]]; then
      build_target linux aarch64-unknown-linux-gnu so "" ""
    else
      build_target linux x86_64-unknown-linux-gnu so "" ""
    fi
    ;;
esac

if [[ -z "$built_entries" ]]; then
  echo "ERR: no provisioned targets were built for abi-verified.json" >&2
  exit 1
fi

POST_HASHES="$(read_spina_hashes)"
if [[ "$POST_HASHES" != "$PRE_HASHES" ]]; then
  echo "ERR: contracts/core sources changed during build; refusing to stamp manifest" >&2
  exit 1
fi

# Atomically move staged artifacts into place only after all targets and source-hash stability succeed.
IFS=',' read -ra _ENTRIES <<< "$built_entries"
for item in "${_ENTRIES[@]}"; do
  IFS='|' read -r _plat _triple _rel _sha <<< "$item"
  ext="${_rel##*.}"
  MOVED_ARTIFACTS+=("$_rel")
  mv -f "$STAGE_DIR/${_plat}.${ext}" "$ROOT/$_rel"
done

node --input-type=module - "$ROOT" "$SPINA_BIN" "$built_entries" "$PRE_ABI_SHA" "$PRE_SCHEMA_SHA" "$PRE_ABI_SURFACE_SHA" <<'EOF'
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [repoRoot, spinaBin, rawEntries, abiSha, schemaSha, abiSurfaceSha] = process.argv.slice(2);
const realBin = fs.realpathSync(spinaBin);
const candidates = [
  path.resolve(path.dirname(realBin), 'src'),
  path.resolve(path.dirname(realBin), '..', 'src'),
  path.resolve(path.dirname(realBin), '..', 'libexec', 'src'),
  '/opt/homebrew/opt/spina/libexec/src',
];
const libSrc = candidates.find((d) => fs.existsSync(path.join(d, 'constants.mjs')));
if (!libSrc) throw new Error(`Unable to locate spina src modules from ${realBin}`);

const { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS } = await import(pathToFileURL(path.join(libSrc, 'constants.mjs')).href);

const manifestPath = path.join(repoRoot, 'generated', 'abi-verified.json');
let prev = null;
try { prev = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch {}

// Retain previous records ONLY when hashes match AND the referenced binary exists locally.
const platforms = {};
if (prev && prev.manifest_version === 2 && prev.abi_version === CABI_BYTES_ABI_VERSION
  && prev.abi_sha256 === abiSha && prev.schema_sha256 === schemaSha && prev.abi_surface_sha256 === abiSurfaceSha
  && prev.platforms && typeof prev.platforms === 'object') {
  for (const [k, v] of Object.entries(prev.platforms)) {
    if (v && typeof v.artifact_path === 'string' && fs.existsSync(path.join(repoRoot, v.artifact_path))) {
      platforms[k] = v;
    }
  }
}

for (const item of rawEntries.split(',').filter(Boolean)) {
  const [plat, target, artifact_path, artifact_sha256] = item.split('|');
  platforms[plat] = { target, artifact_path, artifact_sha256, symbols: [...CABI_BYTES_SYMBOLS] };
}
const sorted = Object.fromEntries(Object.keys(platforms).sort().map((k) => [k, platforms[k]]));
const doc = {
  manifest_version: 2,
  abi_version: CABI_BYTES_ABI_VERSION,
  abi_sha256: abiSha,
  schema_sha256: schemaSha,
  abi_surface_sha256: abiSurfaceSha,
  platforms: sorted,
};
const tmpManifest = `${manifestPath}.tmp.${process.pid}`;
fs.writeFileSync(tmpManifest, JSON.stringify(doc, null, 2) + '\n', 'utf8');
fs.renameSync(tmpManifest, manifestPath);
console.log(`OK wrote generated/abi-verified.json (${Object.keys(sorted).join(', ')})`);
EOF

"$SPINA_BIN" abi verify --dir "$ROOT" --json
COMMITTED=1
