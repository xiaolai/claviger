#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
bindgen=${CLAVIGER_WASM_BINDGEN:-wasm-bindgen}
[[ $# -eq 1 && ! -e $1 ]] || { printf '%s\n' 'Usage: build-web-vault.sh <new package directory>' >&2; exit 2; }
[[ $("$bindgen" --version) == 'wasm-bindgen 0.2.114' ]] || { printf '%s\n' 'Use wasm-bindgen 0.2.114.' >&2; exit 2; }
output=$1
work=$(mktemp -d "${TMPDIR:-/tmp}/claviger-web.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
wasm=$(CLAVIGER_NATIVE_TARGET=wasm32-unknown-unknown CLAVIGER_RUST_TARGET_DIR="$root/.native-build/web" \
    "$root/scripts/build-native-sdk.sh" web-crypto)
"$bindgen" --target web --no-typescript --out-dir "$work" "$wasm"
cp "$root/apps/web/index.html" "$root/apps/web/app.css" "$root/apps/web/app.js" \
  "$root/apps/web/i18n.js" "$root/apps/web/brand-icons.js" "$root/apps/web/local-vault.js" \
  "$root/apps/web/attachment-recovery.js" "$root/apps/web/nginx.conf.in" "$root/apps/web/render-nginx.py" "$work"
mkdir -p "$work/generated"
cp "$root/apps/web/generated/spina-tokens.generated.css" \
  "$root/apps/web/generated/spina-adaptive.generated.css" "$work/generated/"
mkdir -p "$work/locales"
locale_files=(locales/en.json locales/zh-Hans.json locales/zh-Hant.json locales/ja.json
              locales/ko.json locales/de.json locales/fr.json locales/es.json
              locales/pt-BR.json locales/it.json locales/ru.json locales/nl.json
              locales/pl.json locales/tr.json locales/uk.json locales/vi.json
              locales/id.json locales/th.json locales/hi.json locales/sv.json
              locales/ar.json locales/he.json)
for lf in "${locale_files[@]}"; do
  cp "$root/apps/web/$lf" "$work/$lf"
done
icons=(favicon.ico favicon.svg apple-touch-icon.png site.webmanifest
       icon-192.png icon-512.png icon-maskable-192.png icon-maskable-512.png)
(cd "$root/apps/web/icons" && cp "${icons[@]}" "$work/")
(
    cd "$work"
    shasum -a 256 index.html app.css app.js i18n.js brand-icons.js local-vault.js claviger_web_crypto.js claviger_web_crypto_bg.wasm \
        attachment-recovery.js nginx.conf.in render-nginx.py \
        generated/spina-tokens.generated.css generated/spina-adaptive.generated.css \
        "${locale_files[@]}" "${icons[@]}" > manifest.sha256
)
mkdir -- "$output"
cp -R "$work/." "$output/"
# The unprivileged gateway worker serves these public files from a read-only mount.
find "$output" -type d -exec chmod 0755 {} +
find "$output" -type f -exec chmod 0644 {} +
printf '%s\n' "$output"
