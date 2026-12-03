#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: browser/build.sh <chrome|edge|firefox|safari> <https://vault.example> <upstream Git checkout or pinned TAR> <new output directory>' >&2
  printf '%s\n' '       browser/build.sh --check-patches <chrome|edge|firefox|safari> <https://vault.example> <upstream Git checkout or pinned TAR>' >&2
  exit 2
}

check_patches=false
if [[ ${1:-} == --check-patches ]]; then
  check_patches=true
  shift
  [[ $# -eq 3 ]] || usage
else
  [[ $# -eq 4 ]] || usage
fi
target=$1
export CLAVIGER_PILOT_ORIGIN=$2
upstream=$3
[[ $target == chrome || $target == edge || $target == firefox || $target == safari ]] || usage
if ! $check_patches; then
  output=$4
  [[ ! -e $output ]] || { printf '%s\n' 'Choose a new output directory.' >&2; exit 2; }
fi
if [[ ${CLAVIGER_BROWSER_CREATES:-0} == 1 && ${CLAVIGER_BROWSER_WRITES:-0} != 1 ]]; then
  printf '%s\n' 'Personal item creation requires the opt-in writer.' >&2
  exit 2
fi
if [[ ${CLAVIGER_BROWSER_ATTACHMENT_WRITES:-0} == 1 && ${CLAVIGER_BROWSER_WRITES:-0} != 1 ]]; then
  printf '%s\n' 'Attachment changes require the opt-in writer.' >&2
  exit 2
fi
if [[ ${CLAVIGER_BROWSER_PASSKEY_USE:-0} == 1 ]]; then
  if [[ ${CLAVIGER_BROWSER_WRITES:-0} == 1 ]]; then
    printf '%s\n' 'Website passkey use requires the read-only build.' >&2
    exit 2
  fi
fi
if [[ ${CLAVIGER_BROWSER_PASSKEY_WRITES:-0} == 1 ]]; then
  if [[ ${CLAVIGER_BROWSER_CREATES:-0} != 1 ]]; then
    printf '%s\n' 'Website passkey registration requires the writer with creation enabled.' >&2
    exit 2
  fi
fi

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=pin.env
source "$here/pin.env"
if ! $check_patches; then
  [[ $(node --version) == "$CLAVIGER_NODE_VERSION" ]] || { printf '%s\n' "Use Node $CLAVIGER_NODE_VERSION." >&2; exit 2; }
  [[ $(npm --version) == "$CLAVIGER_NPM_VERSION" ]] || { printf '%s\n' "Use npm $CLAVIGER_NPM_VERSION." >&2; exit 2; }
fi

scratch=$(mktemp -d "${TMPDIR:-/tmp}/claviger-browser-build.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
if [[ -f $upstream ]]; then
  source_digest=$(shasum -a 256 "$upstream")
  if [[ ${source_digest%% *} != "$CLAVIGER_CLIENTS_TAR_SHA256" ]]; then
    printf '%s\n' 'The upstream browser source archive did not match its pinned checksum.' >&2
    exit 2
  fi
  tar -xf "$upstream" -C "$scratch"
else
  git -C "$upstream" cat-file -e "$CLAVIGER_CLIENTS_REVISION^{commit}"
  git -C "$upstream" archive "$CLAVIGER_CLIENTS_REVISION" | tar -x -C "$scratch"
fi
# Give patch commands their own repository root even when TMPDIR is inside a checkout.
git init --quiet "$scratch"
cp "$here/pilot.patch" "$scratch/claviger-applied.patch"
git -C "$scratch" apply --check "$scratch/claviger-applied.patch"
git -C "$scratch" apply "$scratch/claviger-applied.patch"
cp "$here/shared-collections.patch" "$scratch/claviger-shared-collections.patch"
git -C "$scratch" apply --check "$scratch/claviger-shared-collections.patch"
git -C "$scratch" apply "$scratch/claviger-shared-collections.patch"
cp "$here/branding.patch" "$scratch/claviger-branding.patch"
git -C "$scratch" apply --check "$scratch/claviger-branding.patch"
git -C "$scratch" apply "$scratch/claviger-branding.patch"
if [[ $target == chrome || $target == edge ]] && [[ ${CLAVIGER_BROWSER_WRITES:-0} != 1 ]]; then
  cp "$here/chromium-sidebar.patch" "$scratch/claviger-chromium-sidebar.patch"
  git -C "$scratch" apply --check "$scratch/claviger-chromium-sidebar.patch"
  git -C "$scratch" apply "$scratch/claviger-chromium-sidebar.patch"
fi
if [[ $target == firefox || $target == safari ]]; then
  cp "$here/firefox.patch" "$scratch/claviger-firefox.patch"
  if [[ ${CLAVIGER_BROWSER_WRITES:-0} != 1 ]]; then
    git -C "$scratch" apply --check "$scratch/claviger-firefox.patch"
    git -C "$scratch" apply "$scratch/claviger-firefox.patch"
  fi
  export MANIFEST_VERSION=3
fi
if [[ $target == firefox ]] && [[ ${CLAVIGER_BROWSER_WRITES:-0} != 1 ]]; then
  cp "$here/firefox-sidebar.patch" "$scratch/claviger-firefox-sidebar.patch"
  git -C "$scratch" apply --check "$scratch/claviger-firefox-sidebar.patch"
  git -C "$scratch" apply "$scratch/claviger-firefox-sidebar.patch"
fi
if [[ $target == safari ]]; then
  cp "$here/safari.patch" "$scratch/claviger-safari.patch"
  if [[ ${CLAVIGER_BROWSER_WRITES:-0} != 1 ]]; then
    git -C "$scratch" apply --check "$scratch/claviger-safari.patch"
    git -C "$scratch" apply "$scratch/claviger-safari.patch"
  fi
fi
if [[ ${CLAVIGER_BROWSER_WRITES:-0} == 1 ]]; then
  cp "$here/conditional-write.patch" "$scratch/claviger-conditional-write.patch"
  git -C "$scratch" apply --check "$scratch/claviger-conditional-write.patch"
  git -C "$scratch" apply "$scratch/claviger-conditional-write.patch"
fi
if [[ ${CLAVIGER_BROWSER_WRITES:-0} == 1 ]]; then
  cp "$here/metadata-edit.patch" "$scratch/claviger-metadata-edit.patch"
  git -C "$scratch" apply --check "$scratch/claviger-metadata-edit.patch"
  git -C "$scratch" apply "$scratch/claviger-metadata-edit.patch"
  cp "$here/lifecycle.patch" "$scratch/claviger-lifecycle.patch"
  git -C "$scratch" apply --check "$scratch/claviger-lifecycle.patch"
  git -C "$scratch" apply "$scratch/claviger-lifecycle.patch"
  if [[ $target == firefox || $target == safari ]]; then
    # The writer port combines Firefox's three overlapping transport and popup changes.
    firefox_common=(
      --exclude=apps/browser/src/pilot/read-only-transport.ts
      --exclude=apps/browser/src/pilot/popup-fill.ts
      --exclude=apps/browser/webpack/claviger-policy.js
    )
    git -C "$scratch" apply --check "${firefox_common[@]}" "$scratch/claviger-firefox.patch"
    git -C "$scratch" apply "${firefox_common[@]}" "$scratch/claviger-firefox.patch"
    cp "$here/firefox-writer.patch" "$scratch/claviger-firefox-writer.patch"
    git -C "$scratch" apply --check "$scratch/claviger-firefox-writer.patch"
    git -C "$scratch" apply "$scratch/claviger-firefox-writer.patch"
  fi
  if [[ $target == safari ]]; then
    cp "$here/safari-writer.patch" "$scratch/claviger-safari-writer.patch"
    git -C "$scratch" apply --check "$scratch/claviger-safari-writer.patch"
    git -C "$scratch" apply "$scratch/claviger-safari-writer.patch"
    if [[ ${CLAVIGER_SAFARI_EXPERIMENTAL_FILL:-1} == 1 ]]; then
      cp "$here/safari-writer-fill.patch" "$scratch/claviger-safari-writer-fill.patch"
      git -C "$scratch" apply --check "$scratch/claviger-safari-writer-fill.patch"
      git -C "$scratch" apply "$scratch/claviger-safari-writer-fill.patch"
    fi
  fi
fi

if [[ ${CLAVIGER_BROWSER_WRITES:-0} == 1 ]]; then
  cp "$here/password-edit.patch" "$scratch/claviger-password-edit.patch"
  git -C "$scratch" apply --check "$scratch/claviger-password-edit.patch"
  git -C "$scratch" apply "$scratch/claviger-password-edit.patch"
fi

if [[ ${CLAVIGER_BROWSER_CREATES:-0} == 1 ]]; then
  cp "$here/personal-create.patch" "$scratch/claviger-personal-create.patch"
  create_common=()
  typed_common=()
  if [[ $target == firefox || $target == safari ]]; then
    create_common=(--exclude=apps/browser/src/pilot/read-only-transport.ts
                   --exclude=apps/browser/webpack/claviger-policy.js)
    typed_common=(--exclude=apps/browser/src/pilot/read-only-transport.ts)
  fi
  if [[ $target == safari ]]; then
    create_common+=(--exclude=apps/browser/src/background/runtime.background.ts)
  fi
  git -C "$scratch" apply --check ${create_common[@]+"${create_common[@]}"} "$scratch/claviger-personal-create.patch"
  git -C "$scratch" apply ${create_common[@]+"${create_common[@]}"} "$scratch/claviger-personal-create.patch"
  if [[ $target == firefox ]]; then
    cp "$here/firefox-create.patch" "$scratch/claviger-firefox-create.patch"
    git -C "$scratch" apply --check "$scratch/claviger-firefox-create.patch"
    git -C "$scratch" apply "$scratch/claviger-firefox-create.patch"
  fi
  cp "$here/typed-create.patch" "$scratch/claviger-typed-create.patch"
  git -C "$scratch" apply --check ${typed_common[@]+"${typed_common[@]}"} "$scratch/claviger-typed-create.patch"
  git -C "$scratch" apply ${typed_common[@]+"${typed_common[@]}"} "$scratch/claviger-typed-create.patch"
  if [[ $target == safari ]]; then
    cp "$here/safari-create.patch" "$scratch/claviger-safari-create.patch"
    git -C "$scratch" apply --check "$scratch/claviger-safari-create.patch"
    git -C "$scratch" apply "$scratch/claviger-safari-create.patch"
  fi
  cp "$here/site-save-account.patch" "$scratch/claviger-site-save-account.patch"
  git -C "$scratch" apply --check "$scratch/claviger-site-save-account.patch"
  git -C "$scratch" apply "$scratch/claviger-site-save-account.patch"
  cp "$here/site-password-update.patch" "$scratch/claviger-site-password-update.patch"
  git -C "$scratch" apply --check "$scratch/claviger-site-password-update.patch"
  git -C "$scratch" apply "$scratch/claviger-site-password-update.patch"
  if [[ $target == safari ]]; then
    cp "$here/safari-site-save-lease.patch" "$scratch/claviger-safari-site-save-lease.patch"
    git -C "$scratch" apply --check "$scratch/claviger-safari-site-save-lease.patch"
    git -C "$scratch" apply "$scratch/claviger-safari-site-save-lease.patch"
  fi
fi

if [[ $target == safari ]]; then
  cp "$here/safari-idle-focus.patch" "$scratch/claviger-safari-idle-focus.patch"
  git -C "$scratch" apply --check "$scratch/claviger-safari-idle-focus.patch"
  git -C "$scratch" apply "$scratch/claviger-safari-idle-focus.patch"
  cp "$here/safari-storage.patch" "$scratch/claviger-safari-storage.patch"
  git -C "$scratch" apply --check "$scratch/claviger-safari-storage.patch"
  git -C "$scratch" apply "$scratch/claviger-safari-storage.patch"
fi
if [[ ${CLAVIGER_BROWSER_PASSKEY_USE:-0} == 1 || ${CLAVIGER_BROWSER_PASSKEY_WRITES:-0} == 1 ]]; then
  cp "$here/website-passkey-use.patch" "$scratch/claviger-website-passkey-use.patch"
  git -C "$scratch" apply --check "$scratch/claviger-website-passkey-use.patch"
  git -C "$scratch" apply "$scratch/claviger-website-passkey-use.patch"
  if [[ ${CLAVIGER_BROWSER_PASSKEY_WRITES:-0} == 1 ]]; then
    passkey_common=()
    if [[ $target == firefox || $target == safari ]]; then
      passkey_common=(--exclude=apps/browser/src/pilot/read-only-transport.ts
                      --exclude=apps/browser/src/background/main.background.ts)
    fi
    cp "$here/website-passkey-write.patch" "$scratch/claviger-website-passkey-write.patch"
    git -C "$scratch" apply --check ${passkey_common[@]+"${passkey_common[@]}"} "$scratch/claviger-website-passkey-write.patch"
    git -C "$scratch" apply ${passkey_common[@]+"${passkey_common[@]}"} "$scratch/claviger-website-passkey-write.patch"
    cp "$here/website-passkey-restart.patch" "$scratch/claviger-website-passkey-restart.patch"
    git -C "$scratch" apply --check "$scratch/claviger-website-passkey-restart.patch"
    git -C "$scratch" apply "$scratch/claviger-website-passkey-restart.patch"
  fi
  if [[ $target == firefox || $target == safari ]]; then
    browser_passkey=("$target-passkey")
    if [[ ${CLAVIGER_BROWSER_PASSKEY_WRITES:-0} == 1 ]]; then browser_passkey+=("$target-passkey-write"); fi
    for patch in "${browser_passkey[@]}"; do
      cp "$here/$patch.patch" "$scratch/claviger-$patch.patch"
      git -C "$scratch" apply --check "$scratch/claviger-$patch.patch"
      git -C "$scratch" apply "$scratch/claviger-$patch.patch"
    done
  fi
fi

if [[ ${CLAVIGER_BROWSER_ATTACHMENT_WRITES:-0} == 1 ]]; then
  python3 "$here/install-attachment-writer.py" "$scratch" "$target"
  touch "$scratch/claviger-attachment-writer.enabled"
fi

if $check_patches; then
  printf 'Verified %s patches on %s.\n' "$target" "$CLAVIGER_CLIENTS_REVISION"
  exit 0
fi

(
  cd "$scratch"
  HUSKY=0 npm ci
  if [[ ${CLAVIGER_COMPILER_INVENTORY:-0} == 1 ]]; then
    NODE_ENV=production BROWSER="$target" MANIFEST_VERSION=3 NODE_OPTIONS=--max-old-space-size=8192 \
      npm exec --workspace @bitwarden/browser -- webpack --profile --json "$scratch/claviger-webpack-stats.json"
  else
    npm run "build:prod:$target" --workspace @bitwarden/browser
  fi
)
if [[ ${CLAVIGER_COMPILER_INVENTORY:-0} == 1 ]]; then
  python3 "$here/source-map-inventory.py" "$scratch/apps/browser/build" "$scratch/package-lock.json" \
    --compiler-stats "$scratch/claviger-webpack-stats.json" --npm-root "$scratch" > "$scratch/dependency-inventory.json"
fi
"$here/package.sh" "$target" "$scratch" "$scratch/claviger-applied.patch" "$output"
if [[ ${CLAVIGER_COMPILER_INVENTORY:-0} == 1 ]]; then
  cp "$scratch/dependency-inventory.json" "$output/"
fi
