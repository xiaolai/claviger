#!/usr/bin/env bash
set -euo pipefail

[[ $# -eq 4 ]] || { printf '%s\n' 'Usage: package.sh <chrome|edge|firefox|safari> <compiled checkout> <applied patch> <new output>' >&2; exit 2; }
target=$1
scratch=$2
applied_patch=$3
output=$4
[[ $target == chrome || $target == edge || $target == firefox || $target == safari ]] || exit 2
[[ ! -e $output ]] || { printf '%s\n' 'Choose a new output directory.' >&2; exit 2; }

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/pin.env"
cmp "$here/pilot.patch" "$applied_patch"
cmp "$here/shared-collections.patch" "$scratch/claviger-shared-collections.patch"
cmp "$here/branding.patch" "$scratch/claviger-branding.patch"
if [[ -f "$scratch/claviger-website-passkey-use.patch" ]]; then
  cmp "$here/website-passkey-use.patch" "$scratch/claviger-website-passkey-use.patch"
fi
if [[ -f "$scratch/claviger-website-passkey-write.patch" ]]; then
  cmp "$here/website-passkey-write.patch" "$scratch/claviger-website-passkey-write.patch"
  cmp "$here/website-passkey-restart.patch" "$scratch/claviger-website-passkey-restart.patch"
fi
for patch in firefox-passkey firefox-passkey-write safari-passkey safari-passkey-write; do
  if [[ -f "$scratch/claviger-$patch.patch" ]]; then cmp "$here/$patch.patch" "$scratch/claviger-$patch.patch"; fi
done
if [[ -f "$scratch/claviger-password-edit.patch" ]]; then
  cmp "$here/password-edit.patch" "$scratch/claviger-password-edit.patch"
fi
if [[ $target == chrome || $target == edge ]] && [[ ! -f "$scratch/claviger-conditional-write.patch" ]]; then
  cmp "$here/chromium-sidebar.patch" "$scratch/claviger-chromium-sidebar.patch"
fi
if [[ $target == firefox || $target == safari ]]; then
  cmp "$here/firefox.patch" "$scratch/claviger-firefox.patch"
fi
if [[ $target == firefox && ! -f "$scratch/claviger-conditional-write.patch" ]]; then
  cmp "$here/firefox-sidebar.patch" "$scratch/claviger-firefox-sidebar.patch"
fi
if [[ $target == safari ]]; then
  cmp "$here/safari.patch" "$scratch/claviger-safari.patch"
  cmp "$here/safari-idle-focus.patch" "$scratch/claviger-safari-idle-focus.patch"
  cmp "$here/safari-storage.patch" "$scratch/claviger-safari-storage.patch"
fi
if [[ -f "$scratch/claviger-conditional-write.patch" ]]; then
  cmp "$here/conditional-write.patch" "$scratch/claviger-conditional-write.patch"
  cmp "$here/metadata-edit.patch" "$scratch/claviger-metadata-edit.patch"
  cmp "$here/lifecycle.patch" "$scratch/claviger-lifecycle.patch"
  if [[ $target == firefox || $target == safari ]]; then
    cmp "$here/firefox-writer.patch" "$scratch/claviger-firefox-writer.patch"
  fi
  if [[ $target == safari ]]; then
    cmp "$here/safari-writer.patch" "$scratch/claviger-safari-writer.patch"
    if [[ -f "$scratch/claviger-safari-writer-fill.patch" ]]; then
      cmp "$here/safari-writer-fill.patch" "$scratch/claviger-safari-writer-fill.patch"
    fi
  fi
fi
if [[ -f "$scratch/claviger-personal-create.patch" ]]; then
  [[ -f "$scratch/claviger-conditional-write.patch" ]] || exit 2
  cmp "$here/personal-create.patch" "$scratch/claviger-personal-create.patch"
  cmp "$here/typed-create.patch" "$scratch/claviger-typed-create.patch"
  cmp "$here/site-save-account.patch" "$scratch/claviger-site-save-account.patch"
  cmp "$here/site-password-update.patch" "$scratch/claviger-site-password-update.patch"
  if [[ $target == firefox ]]; then
    cmp "$here/firefox-create.patch" "$scratch/claviger-firefox-create.patch"
  fi
  if [[ $target == safari ]]; then
    cmp "$here/safari-create.patch" "$scratch/claviger-safari-create.patch"
    cmp "$here/safari-site-save-lease.patch" "$scratch/claviger-safari-site-save-lease.patch"
  fi
fi
mkdir -- "$output"
if [[ -f "$scratch/claviger-attachment-writer.enabled" ]]; then
  cp "$here/install-attachment-writer.py" "$here/attachment-protocol.ts" "$here/popup-attachment.ts" \
     "$here/attachment-controls.html" "$here/attachment-view.ts.inc" "$output/"
fi
cp -R "$scratch/apps/browser/build" "$output/extension"
mkdir "$output/icon-sources"
cp "$here/icons/keyhole.svg" "$here/icons/render.py" "$here"/icons/icon*.png "$here"/icons/berry*.png "$here"/icons/logo-*@2x.png "$output/icon-sources/"
for icon in "$output"/icon-sources/icon*.png "$output"/icon-sources/berry*.png; do
  [[ -f "$output/extension/images/${icon##*/}" ]]
  cp "$icon" "$output/extension/images/${icon##*/}"
done
for logo in "$output"/icon-sources/logo-*@2x.png; do
  if [[ -f "$output/extension/popup/images/${logo##*/}" ]]; then
    cp "$logo" "$output/extension/popup/images/${logo##*/}"
  fi
done
cp "$scratch/LICENSE.txt" "$scratch/LICENSE_GPL.txt" "$scratch/LICENSE_BITWARDEN.txt" "$output/extension/"
cp "$applied_patch" "$output/pilot.patch"
if [[ -f "$scratch/claviger-password-edit.patch" ]]; then
  cp "$scratch/claviger-password-edit.patch" "$output/password-edit.patch"
fi
cp "$scratch/claviger-shared-collections.patch" "$output/shared-collections.patch"
cp "$scratch/claviger-branding.patch" "$output/branding.patch"
if [[ -f "$scratch/claviger-website-passkey-use.patch" ]]; then
  cp "$scratch/claviger-website-passkey-use.patch" "$output/website-passkey-use.patch"
fi
if [[ -f "$scratch/claviger-website-passkey-write.patch" ]]; then
  cp "$scratch/claviger-website-passkey-write.patch" "$output/website-passkey-write.patch"
  cp "$scratch/claviger-website-passkey-restart.patch" "$output/website-passkey-restart.patch"
fi
for patch in firefox-passkey firefox-passkey-write safari-passkey safari-passkey-write; do
  if [[ -f "$scratch/claviger-$patch.patch" ]]; then cp "$scratch/claviger-$patch.patch" "$output/$patch.patch"; fi
done
if [[ $target == chrome || $target == edge ]] && [[ ! -f "$scratch/claviger-conditional-write.patch" ]]; then
  cp "$scratch/claviger-chromium-sidebar.patch" "$output/chromium-sidebar.patch"
fi
if [[ -f "$scratch/claviger-conditional-write.patch" ]]; then
  cp "$scratch/claviger-conditional-write.patch" "$output/conditional-write.patch"
  cp "$scratch/claviger-metadata-edit.patch" "$output/metadata-edit.patch"
  cp "$scratch/claviger-lifecycle.patch" "$output/lifecycle.patch"
  if [[ $target == firefox || $target == safari ]]; then
    cp "$scratch/claviger-firefox-writer.patch" "$output/firefox-writer.patch"
  fi
  if [[ $target == safari ]]; then
    cp "$scratch/claviger-safari-writer.patch" "$output/safari-writer.patch"
    if [[ -f "$scratch/claviger-safari-writer-fill.patch" ]]; then
      cp "$scratch/claviger-safari-writer-fill.patch" "$output/safari-writer-fill.patch"
    fi
  fi
fi
if [[ -f "$scratch/claviger-personal-create.patch" ]]; then
  cp "$scratch/claviger-personal-create.patch" "$output/personal-create.patch"
  cp "$scratch/claviger-typed-create.patch" "$output/typed-create.patch"
  cp "$scratch/claviger-site-save-account.patch" "$output/site-save-account.patch"
  cp "$scratch/claviger-site-password-update.patch" "$output/site-password-update.patch"
  if [[ $target == firefox ]]; then
    cp "$scratch/claviger-firefox-create.patch" "$output/firefox-create.patch"
  fi
  if [[ $target == safari ]]; then
    cp "$scratch/claviger-safari-create.patch" "$output/safari-create.patch"
    cp "$scratch/claviger-safari-site-save-lease.patch" "$output/safari-site-save-lease.patch"
  fi
fi
if [[ $target == firefox || $target == safari ]]; then
  cp "$scratch/claviger-firefox.patch" "$output/firefox.patch"
fi
if [[ $target == firefox && ! -f "$scratch/claviger-conditional-write.patch" ]]; then
  cp "$scratch/claviger-firefox-sidebar.patch" "$output/firefox-sidebar.patch"
fi
if [[ $target == safari ]]; then
  cp "$scratch/claviger-safari.patch" "$output/safari.patch"
  cp "$scratch/claviger-safari-idle-focus.patch" "$output/safari-idle-focus.patch"
  cp "$scratch/claviger-safari-storage.patch" "$output/safari-storage.patch"
  mkdir "$output/safari-native"
  cp "$here/safari-native/"*.swift "$output/safari-native/"
  node - "$scratch/apps/browser/src/pilot/transport-routes.json" "$output/extension/claviger-transport.json" "$output/safari-writer.patch" "$output/safari-create.patch" "$output/safari-passkey-write.patch" "$scratch/claviger-attachment-writer.enabled" <<'JS'
const fs = require("node:fs");
const origin = new URL(process.env.CLAVIGER_PILOT_ORIGIN);
const routes = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const config = { origin: origin.origin, routes };
if (fs.existsSync(process.argv[4])) config.conditionalWrites = true;
if (fs.existsSync(process.argv[5])) config.personalCreates = true;
if (fs.existsSync(process.argv[6])) config.websitePasskeyWrites = true;
if (fs.existsSync(process.argv[7])) config.attachmentWrites = true;
fs.writeFileSync(process.argv[3], JSON.stringify(config) + "\n");
JS
fi
cp "$here/pin.env" "$output/"
cp "$here/build.sh" "$here/package.sh" "$here/source-map-inventory.py" "$output/"
printf '%s\n' "$CLAVIGER_CLIENTS_REVISION" > "$output/upstream-revision.txt"
(
  cd "$output"
  inputs=(pilot.patch shared-collections.patch branding.patch pin.env build.sh package.sh source-map-inventory.py upstream-revision.txt)
  if [[ -f install-attachment-writer.py ]]; then
    inputs+=(install-attachment-writer.py attachment-protocol.ts popup-attachment.ts attachment-controls.html attachment-view.ts.inc)
  fi
  if [[ -f chromium-sidebar.patch ]]; then inputs+=(chromium-sidebar.patch extension/manifest.json); fi
  if [[ -f password-edit.patch ]]; then inputs+=(password-edit.patch); fi
  if [[ -f website-passkey-use.patch ]]; then inputs+=(website-passkey-use.patch); fi
  if [[ -f website-passkey-write.patch ]]; then inputs+=(website-passkey-write.patch website-passkey-restart.patch); fi
  if [[ -f firefox-passkey.patch ]]; then inputs+=(firefox-passkey.patch); fi
  if [[ -f firefox-passkey-write.patch ]]; then inputs+=(firefox-passkey-write.patch); fi
  if [[ -f safari-passkey.patch ]]; then inputs+=(safari-passkey.patch); fi
  if [[ -f safari-passkey-write.patch ]]; then inputs+=(safari-passkey-write.patch); fi
  if [[ -f firefox-sidebar.patch ]]; then inputs+=(firefox-sidebar.patch extension/manifest.json); fi
  inputs+=(icon-sources/keyhole.svg icon-sources/render.py icon-sources/icon*.png icon-sources/berry*.png icon-sources/logo-*@2x.png extension/images/icon*.png extension/images/berry*.png)
  if [[ -f conditional-write.patch ]]; then inputs+=(conditional-write.patch metadata-edit.patch lifecycle.patch); fi
  if [[ -f firefox-writer.patch ]]; then inputs+=(firefox-writer.patch); fi
  if [[ -f firefox-create.patch ]]; then inputs+=(firefox-create.patch); fi
  if [[ -f safari-create.patch ]]; then inputs+=(safari-create.patch safari-site-save-lease.patch); fi
  if [[ -f safari-writer.patch ]]; then inputs+=(safari-writer.patch); fi
  if [[ -f safari-writer-fill.patch ]]; then inputs+=(safari-writer-fill.patch); fi
  if [[ -f personal-create.patch ]]; then inputs+=(personal-create.patch typed-create.patch); fi
  if [[ -f site-save-account.patch ]]; then inputs+=(site-save-account.patch site-password-update.patch); fi
  if [[ $target == firefox || $target == safari ]]; then inputs+=(firefox.patch); fi
  if [[ $target == safari ]]; then
    inputs+=(safari.patch safari-idle-focus.patch safari-storage.patch safari-native/*.swift extension/claviger-transport.json)
  fi
  shasum -a 256 "${inputs[@]}" > source.sha256
)
(
  cd "$output"
  python3 - "$target" <<'PY'
import pathlib
import sys
import zipfile

root = pathlib.Path("extension")
target = sys.argv[1]
suffix = "xpi" if target == "firefox" else "zip"
with zipfile.ZipFile(f"claviger-{target}.{suffix}", "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for entry in sorted(root.rglob("*")):
        if entry.is_file():
            info = zipfile.ZipInfo(str(entry.relative_to(root)))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, entry.read_bytes())
PY
)
printf '%s\n' "Unpacked extension and archive created in $output"
