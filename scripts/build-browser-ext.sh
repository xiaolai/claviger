#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${REPO_ROOT}/extensions/mv3"
OUT_DIR="${REPO_ROOT}/.browser-build/chrome-mv3/extension"
HOST_DIR="${REPO_ROOT}/core/native-messaging"
BUILD_HOST=1

for arg in "$@"; do
  case "$arg" in
    --skip-host) BUILD_HOST=0 ;;
    *) echo "Unknown argument: $arg" >&2; exit 1 ;;
  esac
done

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/icons"

# 1. Copy manifest, service worker modules, popup assets, and vector brand source
cp "${SRC_DIR}/manifest.json" "${OUT_DIR}/manifest.json"
cp -R "${SRC_DIR}/_locales" "${OUT_DIR}/_locales"
cp "${SRC_DIR}/src/i18n.js" "${OUT_DIR}/i18n.js"
cp "${SRC_DIR}/src/origin.js" "${OUT_DIR}/origin.js"
cp "${SRC_DIR}/src/save-offer.js" "${OUT_DIR}/save-offer.js"
cp "${SRC_DIR}/src/background.js" "${OUT_DIR}/background.js"
cp "${SRC_DIR}/src/popup.html" "${OUT_DIR}/popup.html"
cp "${SRC_DIR}/src/popup.css" "${OUT_DIR}/popup.css"
cp "${SRC_DIR}/src/brand-icons.js" "${OUT_DIR}/brand-icons.js"
cp "${SRC_DIR}/src/popup.js" "${OUT_DIR}/popup.js"
cp "${SRC_DIR}/src/webauthn-inject.js" "${OUT_DIR}/webauthn-inject.js"
cp "${SRC_DIR}/icons/claviger.svg" "${OUT_DIR}/icons/claviger.svg"

# 2. Bundle classic-script content.js (IIFE combining origin.js + dom-autofill.js + content.js)
node - "${SRC_DIR}/src" "${OUT_DIR}/content.js" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [srcDir, outFile] = process.argv.slice(2);
const stripModuleSyntax = (code) =>
  code
    .replace(/^import\s+[\s\S]*?from\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?(?:function|class|const|let|var)\b)/gm, "");

const parts = ["i18n.js", "origin.js", "dom-autofill.js", "content.js"].map((name) =>
  `// --- ${name} ---\n${stripModuleSyntax(readFileSync(join(srcDir, name), "utf8"))}`,
);

writeFileSync(outFile, `"use strict";\n(() => {\n${parts.join("\n\n")}\n})();\n`, "utf8");
NODE

# 3. Generate crisp PNG icons (16, 32, 48, 128px)
node "${SRC_DIR}/scripts/gen-icons.mjs" "${OUT_DIR}/icons"

# 4. Validate manifest.json and verify all referenced files exist
node - "${OUT_DIR}" <<'NODE'
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const outDir = process.argv[2];
const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8"));
if (manifest.manifest_version !== 3) throw new Error("Expected manifest_version 3");

const required = [
  manifest.background.service_worker,
  manifest.action.default_popup,
  "i18n.js",
  ...[
    "en", "zh_CN", "zh_TW", "ja", "ko", "de", "fr", "es",
    "pt_BR", "it", "ru", "nl", "pl", "tr", "uk", "vi",
    "id", "th", "hi", "sv", "ar", "he",
  ].map((l) => `_locales/${l}/messages.json`),
  ...Object.values(manifest.icons),
  ...manifest.content_scripts.flatMap((cs) => cs.js),
];
for (const rel of required) {
  if (!existsSync(join(outDir, rel))) {
    throw new Error(`Missing built extension asset: ${rel}`);
  }
}
for (const scriptName of ["content.js", "webauthn-inject.js"]) {
  const scriptSrc = readFileSync(join(outDir, scriptName), "utf8");
  if (/^\s*(import|export)\s/m.test(scriptSrc)) {
    throw new Error(`${scriptName} still contains ES module import/export syntax`);
  }
}
console.log(`Validated MV3 extension bundle in ${outDir} (${required.length} assets verified)`);
NODE

# 5. Package MV3 release zips (Chrome + Firefox + legacy alias) & SHA-256 checksums into dist/
DIST_DIR="${REPO_ROOT}/dist"
EXT_VERSION="$(node -e 'const fs = require("node:fs"); console.log(JSON.parse(fs.readFileSync(process.argv[1], "utf8")).version);' "${OUT_DIR}/manifest.json")"
ZIP_NAME="claviger-mv3-${EXT_VERSION}.zip"
CHROME_ZIP_NAME="claviger-browser-ext-${EXT_VERSION}-chrome.zip"
FIREFOX_ZIP_NAME="claviger-browser-ext-${EXT_VERSION}-firefox.zip"
ZIP_PATH="${DIST_DIR}/${ZIP_NAME}"
CHROME_ZIP_PATH="${DIST_DIR}/${CHROME_ZIP_NAME}"
FIREFOX_ZIP_PATH="${DIST_DIR}/${FIREFOX_ZIP_NAME}"
mkdir -p "${DIST_DIR}"
rm -f "${ZIP_PATH}" "${ZIP_PATH}.sha256" "${CHROME_ZIP_PATH}" "${CHROME_ZIP_PATH}.sha256" "${FIREFOX_ZIP_PATH}" "${FIREFOX_ZIP_PATH}.sha256"
(cd "${OUT_DIR}" && zip -q -r -X "${CHROME_ZIP_PATH}" .)
cp "${CHROME_ZIP_PATH}" "${ZIP_PATH}"

FIREFOX_OUT_DIR="${REPO_ROOT}/.browser-build/firefox-mv3/extension"
rm -rf "${FIREFOX_OUT_DIR}"
mkdir -p "$(dirname "${FIREFOX_OUT_DIR}")"
cp -R "${OUT_DIR}" "${FIREFOX_OUT_DIR}"
node - "${FIREFOX_OUT_DIR}/manifest.json" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs";
const manifestPath = process.argv[2];
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
manifest.background = { scripts: ["background.js"], type: "module" };
if (Array.isArray(manifest.permissions)) {
  manifest.permissions = manifest.permissions.filter((p) => p !== "offscreen");
}
manifest.browser_specific_settings = {
  gecko: {
    id: "claviger@claviger.pro",
    strict_min_version: "128.0",
  },
};
writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
NODE
(cd "${FIREFOX_OUT_DIR}" && zip -q -r -X "${FIREFOX_ZIP_PATH}" .)

(cd "${DIST_DIR}" && shasum -a 256 "${ZIP_NAME}" > "${ZIP_NAME}.sha256")
(cd "${DIST_DIR}" && shasum -a 256 "${CHROME_ZIP_NAME}" > "${CHROME_ZIP_NAME}.sha256")
(cd "${DIST_DIR}" && shasum -a 256 "${FIREFOX_ZIP_NAME}" > "${FIREFOX_ZIP_NAME}.sha256")
echo "Packaged MV3 release zips: ${CHROME_ZIP_PATH}, ${FIREFOX_ZIP_PATH}"
echo "Checksums: ${CHROME_ZIP_PATH}.sha256, ${FIREFOX_ZIP_PATH}.sha256"

# 6. Build Rust Native Messaging host binary if cargo is available
if [[ "${BUILD_HOST}" -eq 1 ]] && command -v cargo >/dev/null 2>&1; then
  cargo build --manifest-path "${HOST_DIR}/Cargo.toml" --release
  echo "Built native messaging host: ${HOST_DIR}/target/release/claviger-native-host"
fi
