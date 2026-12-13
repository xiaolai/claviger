#!/usr/bin/env node
/**
 * Claviger Cross-Platform Parity & Metadata Gate
 *
 * Single Source of Truth: contracts/app-metadata.json + contracts/parity-golden.json
 * Usage:
 *   node scripts/verify-parity.mjs [--wave 1|2|all] [--json]
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

const args = process.argv.slice(2);
const jsonMode = args.includes("--json");
const waveIdx = args.indexOf("--wave");
const waveArg = waveIdx >= 0 ? String(args[waveIdx + 1] || "1").toLowerCase() : "1";
const mode = waveArg === "all" ? "all" : waveArg === "2" ? "2" : "1";
const maxWave = mode === "all" ? 3 : Number(mode);

function readText(relPath) {
  const full = join(REPO_ROOT, relPath);
  if (!existsSync(full)) return null;
  return readFileSync(full, "utf8");
}

function readJson(relPath) {
  const txt = readText(relPath);
  if (txt === null) return null;
  return JSON.parse(txt);
}

const meta = readJson("contracts/app-metadata.json");
if (!meta) {
  console.error("FAIL contracts/app-metadata.json missing");
  process.exit(1);
}

const results = [];
function check(target, wave, label, ok, detail = "") {
  results.push({ target, wave, label, ok: Boolean(ok), detail });
}

// --- Wave 1: Contracts ---
check("contracts", 1, "version semver", /^\d+\.\d+\.\d+$/.test(String(meta.version || "")), String(meta.version || ""));
check("contracts", 1, "author handle", meta.author === "@xiaolai", String(meta.author || ""));
check("contracts", 1, "authorUrl", meta.authorUrl === "https://lixiaolai.com", String(meta.authorUrl || ""));
check("contracts", 1, "repoUrl", meta.repoUrl === "https://github.com/xiaolai/claviger", String(meta.repoUrl || ""));
check("contracts", 1, "license", meta.license === "ISC", String(meta.license || ""));

// --- Wave 1: Apple (existing baseline) ---
const swiftMeta = readText("apps/apple/ClavigerCore/ClavigerBuildInfo.swift") || "";
check("apple", 1, "author handle", swiftMeta.includes(meta.author));
check("apple", 1, "authorUrl", swiftMeta.includes(meta.authorUrl));
check("apple", 1, "repoUrl", swiftMeta.includes(meta.repoUrl));

// --- Wave 1: Web Vault (apps/web/) ---
const webHtml = readText("apps/web/index.html") || "";
const webJs = readText("apps/web/app.js") || "";
const webIcons = readText("apps/web/brand-icons.js");
const mv3Icons = readText("extensions/mv3/src/brand-icons.js");

check("web", 1, "version matches contract", webHtml.includes(meta.version) && webJs.includes(`"${meta.version}"`), meta.version);
check("web", 1, "About author link", webHtml.includes(meta.author) && webHtml.includes(meta.authorUrl));
check("web", 1, "About GitHub repo link", webHtml.includes(meta.repoUrl));
check("web", 1, "top-3 detail order (Username -> Password -> OTP)", /function\s+partitionDetailFields\b/.test(webJs) && webJs.includes("detail-card-primary"));
check("web", 1, "offline brand icons wired & synced with MV3", webIcons !== null && mv3Icons !== null && webIcons === mv3Icons && webJs.includes("renderBrandBadge"));

// --- Wave 1: Public Website (apps/site/) ---
const siteIndex = readText("apps/site/index.html") || "";
const sitePrivacy = readText("apps/site/privacy/index.html") || "";
const siteSupport = readText("apps/site/support/index.html") || "";
const siteHeaders = readText("apps/site/_headers") || "";
check(
  "site",
  1,
  "version, author, authorUrl, repoUrl & ISC license match contract",
  siteIndex.includes(meta.version) &&
    siteIndex.includes(meta.author) &&
    siteIndex.includes(meta.authorUrl) &&
    siteIndex.includes(meta.repoUrl) &&
    siteIndex.includes(meta.license),
  meta.version,
);
check(
  "site",
  1,
  "App Store /privacy & /support pages and strict CSP _headers present",
  sitePrivacy.includes(meta.version) &&
    siteSupport.includes(meta.version) &&
    siteHeaders.includes("connect-src 'none'"),
);

// --- Wave 1: Browser MV3 (extensions/mv3/) ---
const mv3Manifest = readJson("extensions/mv3/manifest.json") || {};
const mv3Pkg = readJson("extensions/mv3/package.json") || {};
const mv3Html = readText("extensions/mv3/src/popup.html") || "";
const mv3Js = readText("extensions/mv3/src/popup.js") || "";

check("browser-native", 1, "manifest version matches contract", mv3Manifest.version === meta.version, String(mv3Manifest.version || ""));
check("browser-native", 1, "package.json version matches contract", mv3Pkg.version === meta.version, String(mv3Pkg.version || ""));
check("browser-native", 1, "footer About author link", mv3Html.includes(meta.author) && mv3Html.includes(meta.authorUrl));
check("browser-native", 1, "footer About GitHub repo link", mv3Html.includes(meta.repoUrl));
check(
  "browser-native",
  1,
  "inline Quick Action bar (User / Pass / live OTP / Open)",
  mv3Html.includes('id="quickActionBar"') &&
    mv3Html.includes('id="qaUserBtn"') &&
    mv3Html.includes('id="qaPassBtn"') &&
    mv3Html.includes('id="qaOtpBtn"') &&
    mv3Html.includes('id="qaOpenBtn"') &&
    /export\s+function\s+buildQuickActionState\b/.test(mv3Js),
);

// --- Wave 1B / Wave 2 targets (enforced under --wave 2 and --wave all) ---
const androidGradle = readText("apps/android/app/build.gradle.kts") || "";
const androidMeta = readText("apps/android/app/src/main/kotlin/dev/claviger/android/AppVersionInfo.kt") || "";
const androidScreen = readText("apps/android/app/src/main/kotlin/dev/claviger/android/AdaptiveVaultScreen.kt") || "";
check("android", 2, "version matches contract", androidGradle.includes(meta.version));
check(
  "android",
  2,
  "About author & repo links",
  androidMeta.includes(meta.author) &&
    androidMeta.includes(meta.authorUrl) &&
    androidMeta.includes(meta.repoUrl) &&
    androidScreen.includes("AppVersionInfo.AUTHOR_URL") &&
    androidScreen.includes("AppVersionInfo.REPOSITORY_URL"),
);

const hmosApp = readText("apps/harmonyos/AppScope/app.json5") || "";
const hmosMeta = readText("apps/harmonyos/entry/src/main/ets/model/AppMetadata.ets") || "";
const hmosSettings = readText("apps/harmonyos/entry/src/main/ets/pages/SettingsPage.ets") || "";
const hmosBridge = readText("apps/harmonyos/entry/src/main/ets/bridge/ClavigerCoreBridge.ets") || "";
check("harmonyos", 2, "version matches contract", hmosApp.includes(meta.version) && hmosMeta.includes(meta.version));
check(
  "harmonyos",
  2,
  "About author & repo links",
  hmosMeta.includes(meta.author) &&
    hmosMeta.includes(meta.authorUrl) &&
    hmosMeta.includes(meta.repoUrl) &&
    hmosSettings.includes("APP_AUTHOR_URL") &&
    hmosSettings.includes("APP_REPOSITORY_URL"),
);
check("harmonyos", 2, "ClavigerCoreBridge exports searchCiphers", /export\s+function\s+searchCiphers\b/.test(hmosBridge));

// --- Wave 2: Golden Vectors + Shared Rust Policy Crate + Cross-Platform Bridges ---
const golden = readJson("contracts/parity-golden.json");
check(
  "contracts",
  2,
  "parity-golden.json present with all 5 vector suites",
  Boolean(
    golden &&
      golden.appMetadata &&
      golden.appMetadata.version === meta.version &&
      golden.appMetadata.author === meta.author &&
      golden.appMetadata.repoUrl === meta.repoUrl &&
      Array.isArray(golden.detailLayout) &&
      golden.detailLayout.length >= 4 &&
      Array.isArray(golden.quickActions) &&
      golden.quickActions.length >= 4 &&
      golden.originMatch &&
      Array.isArray(golden.originMatch.pairMatches) &&
      golden.originMatch.pairMatches.length >= 10 &&
      golden.standardCipherPut &&
      Array.isArray(golden.standardCipherPut.cases) &&
      golden.standardCipherPut.cases.length >= 3,
  ),
);

const coreCargo = readText("core/Cargo.toml") || "";
const policyCargo = readText("core/claviger-policy/Cargo.toml") || "";
const policyLib = readText("core/claviger-policy/src/lib.rs") || "";
check(
  "core-policy",
  2,
  "claviger-policy registered in core/Cargo.toml workspace",
  coreCargo.includes('"claviger-policy"') && policyCargo.includes('name = "claviger-policy"'),
);
check(
  "core-policy",
  2,
  "exports detail_layout, quick_actions, origin_match, build_standard_cipher_put_payload",
  policyLib.includes("detail_layout") &&
    policyLib.includes("quick_actions") &&
    policyLib.includes("origin_match") &&
    policyLib.includes("build_standard_cipher_put_payload"),
);

const nativeSdkPolicyFfi = readText("core/native-sdk/src/policy_ffi.rs") || "";
const nativeSdkLib = readText("core/native-sdk/src/lib.rs") || "";
check(
  "core-native-sdk",
  2,
  "exposes claviger-policy C FFI exports",
  nativeSdkLib.includes("pub mod policy_ffi;") &&
    nativeSdkPolicyFfi.includes("claviger_policy_detail_layout") &&
    nativeSdkPolicyFfi.includes("claviger_policy_quick_actions") &&
    nativeSdkPolicyFfi.includes("claviger_policy_origin_match") &&
    nativeSdkPolicyFfi.includes("claviger_policy_build_cipher_put"),
);

const webCryptoLib = readText("core/web-crypto/src/lib.rs") || "";
check(
  "core-web-crypto",
  2,
  "exposes claviger-policy WASM exports",
  webCryptoLib.includes("pub fn policy_detail_layout") &&
    webCryptoLib.includes("pub fn policy_quick_actions") &&
    webCryptoLib.includes("pub fn policy_origin_match") &&
    webCryptoLib.includes("pub fn policy_build_cipher_put"),
);

const ohosCargo = readText("core/ohos-napi/Cargo.toml") || "";
const ohosLib = readText("core/ohos-napi/src/lib.rs") || "";
check(
  "core-ohos-napi",
  2,
  "links claviger-search & claviger-policy and exports search_ciphers + policy helpers",
  ohosCargo.includes("claviger-search") &&
    ohosCargo.includes("claviger-policy") &&
    ohosLib.includes("pub fn search_ciphers") &&
    ohosLib.includes("pub fn policy_detail_layout") &&
    ohosLib.includes("pub fn policy_origin_match") &&
    ohosLib.includes("pub fn build_standard_cipher_put_payload"),
);

const mv3GoldenTest = readText("extensions/mv3/tests/parity-golden.test.mjs") || "";
check("browser-native", 2, "parity-golden cross-platform test wired", mv3GoldenTest.includes("parity-golden.json"));

// --- Wave 3: Desktop (Windows Win32 & Linux GTK4) + Shared Desktop FFI + 6-Job CI Matrix ---
const desktopMeta = readText("apps/desktop/include/ClavigerMetadata.h") || "";
check(
  "desktop-metadata",
  3,
  "ClavigerMetadata.h matches contract (version, @xiaolai, URLs, license)",
  desktopMeta.includes(`CLAVIGER_VERSION_STRING "${meta.version}"`) &&
    desktopMeta.includes(`CLAVIGER_AUTHOR_HANDLE "${meta.author}"`) &&
    desktopMeta.includes(`CLAVIGER_AUTHOR_URL "${meta.authorUrl}"`) &&
    desktopMeta.includes(`CLAVIGER_REPO_URL "${meta.repoUrl}"`) &&
    desktopMeta.includes(`CLAVIGER_LICENSE "${meta.license}"`),
);

const desktopHeader = readText("apps/desktop/include/ClavigerDesktop.h") || "";
const desktopRs = readText("core/portable-cli/src/desktop.rs") || "";
check(
  "desktop-core",
  3,
  "exposes claviger_desktop_search & claviger_desktop_detail_layout FFI",
  desktopHeader.includes("claviger_desktop_search(") &&
    desktopHeader.includes("claviger_desktop_detail_layout(") &&
    desktopRs.includes("pub unsafe extern \"C\" fn claviger_desktop_search") &&
    desktopRs.includes("pub unsafe extern \"C\" fn claviger_desktop_detail_layout"),
);

const winBuild = readText("scripts/build-windows-app.sh") || "";
const winRc = readText("apps/desktop/windows/Claviger.rc") || "";
const winMain = readText("apps/desktop/windows/main.c") || "";
check(
  "desktop-windows",
  3,
  "build script defaults to contract version (no stale 0.1.2)",
  winBuild.includes(meta.version) && !winBuild.includes("version=0.1.2"),
);
check(
  "desktop-windows",
  3,
  "Claviger.rc includes ClavigerMetadata.h with author & repo VERSIONINFO",
  winRc.includes('#include "ClavigerMetadata.h"') &&
    winRc.includes("CLAVIGER_AUTHOR_HANDLE") &&
    winRc.includes("CLAVIGER_REPO_URL"),
);
check(
  "desktop-windows",
  3,
  "main.c wires ClavigerMetadata.h About, claviger_desktop_search, and detail_layout",
  winMain.includes('#include "ClavigerMetadata.h"') &&
    winMain.includes("CLAVIGER_AUTHOR_HANDLE_WIDE") &&
    winMain.includes("CLAVIGER_REPO_URL_WIDE") &&
    winMain.includes("claviger_desktop_search(") &&
    winMain.includes("claviger_desktop_detail_layout("),
);

const linuxMain = readText("apps/desktop/linux/main.c") || "";
check(
  "desktop-linux",
  3,
  "main.c wires ClavigerMetadata.h GtkAboutDialog, claviger_desktop_search, and top-3 detail_layout",
  linuxMain.includes('#include "ClavigerMetadata.h"') &&
    linuxMain.includes("CLAVIGER_AUTHOR_HANDLE") &&
    linuxMain.includes("CLAVIGER_REPO_URL") &&
    linuxMain.includes("gtk_show_about_dialog") &&
    linuxMain.includes("claviger_desktop_search(") &&
    linuxMain.includes("claviger_desktop_detail_layout(") &&
    linuxMain.includes("detail_primary_rank"),
);

const ciWorkflow = readText(".github/workflows/compatibility.yml") || "";
const releaseWorkflow = readText(".github/workflows/release.yml") || "";
const i18nContract = readJson("contracts/i18n-locales.json");

function runSubGate(cmd, cmdArgs) {
  try {
    execFileSync(cmd, cmdArgs, { cwd: REPO_ROOT, stdio: "pipe" });
    return { ok: true, detail: "" };
  } catch (err) {
    const out = (err.stderr || err.stdout || err.message || "").toString().trim().split("\n").slice(-3).join(" | ");
    return { ok: false, detail: out.slice(0, 180) };
  }
}

check(
  "i18n-contract",
  1,
  "contracts/i18n-locales.json defines 22 locales (20 LTR + RTL ar, he)",
  Boolean(
    i18nContract &&
      Array.isArray(i18nContract.locales) &&
      i18nContract.locales.length === 22 &&
      i18nContract.locales.filter((l) => l.direction === "rtl").map((l) => l.code).sort().join(",") === "ar,he",
  ),
  String(i18nContract?.locales?.length || 0),
);

if (maxWave >= 3) {
  const i18nGate = runSubGate(process.execPath, ["scripts/verify-i18n.mjs", "--surface", "all"]);
  check("i18n-gate", 3, "verify-i18n.mjs --surface all passes (6/6 surfaces x 22/22 locales)", i18nGate.ok, i18nGate.detail);

  const siteI18nGate = runSubGate(process.execPath, ["--test", "apps/site/verify-site-i18n.test.mjs"]);
  check("site-i18n", 3, "apps/site/verify-site-i18n.test.mjs passes (22 locales + RTL + CSP)", siteI18nGate.ok, siteI18nGate.detail);
}

check(
  "ci-matrix",
  3,
  "compatibility.yml defines all 6 platform jobs and enforces verify-parity --wave all + verify-i18n --surface all",
  ["rust-core:", "apple:", "android:", "web-and-mv3:", "linux-gtk4:", "windows-win32:"].every((job) =>
    ciWorkflow.includes(job),
  ) &&
    ciWorkflow.includes("node scripts/verify-parity.mjs --wave all") &&
    ciWorkflow.includes("node scripts/verify-i18n.mjs --surface all") &&
    ciWorkflow.includes("apps/site/verify-site-i18n.test.mjs"),
);
check(
  "ci-release",
  3,
  "release.yml automates all-platform release builds + SHA256SUMS.txt",
  ["macos:", "windows:", "linux:", "android:", "web-mv3-harmony:", "publish:"].every((job) =>
    releaseWorkflow.includes(job),
  ) && releaseWorkflow.includes("SHA256SUMS.txt"),
);

// --- Cross-Platform Vault Import Parity (CTO Decision #186 / PCAK #1382) ---
const nativeImportFfi = readText("core/native-sdk/src/import_ffi.rs") || "";
const nativeHeader = readText("apps/apple/Support/include/ClavigerNativeSDK.h") || "";
const androidBridgeC = readText("apps/android/native/bridge.c") || "";
const androidNativeSdk = readText("apps/android/src/dev/claviger/android/NativeSdk.java") || "";
const androidActivity = readText("apps/android/app/src/main/kotlin/dev/claviger/android/VaultActivity.kt") || "";
const webCryptoRs = readText("core/web-crypto/src/lib.rs") || "";
const desktopApiHeader = readText("apps/desktop/include/ClavigerDesktop.h") || "";
const winMainC = readText("apps/desktop/windows/main.c") || "";
const linuxMainC = readText("apps/desktop/linux/main.c") || "";
const ohosNapiRs = readText("core/ohos-napi/src/lib.rs") || "";
const hmosVaultList = readText("apps/harmonyos/entry/src/main/ets/pages/VaultListPage.ets") || "";
const macVaultWindow = readText("apps/apple/Claviger/VaultWindow.swift") || "";
const iosMobileVault = readText("apps/apple/Mobile/MobileVault.swift") || "";

check(
  "import-core",
  3,
  "native-sdk exports shared encrypt_imported_* & import-encrypt-batch + ClavigerNativeSDK.h declarations",
  nativeImportFfi.includes("pub fn encrypt_imported_folder") &&
    nativeImportFfi.includes("pub fn encrypt_imported_cipher") &&
    nativeImportFfi.includes("invoke_import_encrypt_batch") &&
    nativeHeader.includes("claviger_import_preview_json") &&
    nativeHeader.includes("claviger_import_parse_json") &&
    nativeHeader.includes("claviger_import_request_json"),
);
check(
  "import-android",
  3,
  "Android wires JNI import symbols, NativeSdk batch encryption, Settings + Empty Vault CTA, and preview dialog",
  androidBridgeC.includes("Java_dev_claviger_android_NativeSdk_importPreview") &&
    androidBridgeC.includes("Java_dev_claviger_android_NativeSdk_importRequest") &&
    androidNativeSdk.includes("prepareEncryptedImportBatch") &&
    androidActivity.includes("importVaultDataLauncher") &&
    androidScreen.includes("VaultImportPreviewDialog") &&
    androidScreen.includes("R.string.import_title"),
);
check(
  "import-web",
  3,
  "Web Vault wires WASM import_preview/prepare_import, CSP-safe import-dialog, and Empty Vault CTA",
  webCryptoRs.includes("pub fn import_preview") &&
    webCryptoRs.includes("pub fn prepare_import") &&
    webHtml.includes('id="import-dialog"') &&
    webHtml.includes('id="import-vault"') &&
    webJs.includes("empty-vault-import") &&
    webJs.includes("prepare_import"),
);
check(
  "import-desktop",
  3,
  "Windows & Linux Desktop wire claviger_desktop_import_{preview,commit}, toolbar button, and Empty Vault CTA",
  desktopApiHeader.includes("claviger_desktop_can_import") &&
    desktopApiHeader.includes("claviger_desktop_import_preview") &&
    desktopApiHeader.includes("claviger_desktop_import_commit") &&
    winMainC.includes("claviger_desktop_import_preview") &&
    winMainC.includes("claviger_desktop_import_commit") &&
    winMainC.includes("empty_import_cta") &&
    linuxMainC.includes("claviger_desktop_import_preview") &&
    linuxMainC.includes("claviger_desktop_import_commit") &&
    linuxMainC.includes("empty_import_box"),
);
check(
  "import-harmonyos",
  3,
  "HarmonyOS wires Rust NAPI import_preview/import_commit, ArkTS bridge, Settings card, and Empty Vault CTA",
  ohosNapiRs.includes("pub fn import_preview") &&
    ohosNapiRs.includes("pub fn import_commit") &&
    hmosBridge.includes("export function importPreview") &&
    hmosBridge.includes("export function importCommit") &&
    hmosSettings.includes("import_title") &&
    hmosVaultList.includes("vault_empty_no_items"),
);
check(
  "import-apple-empty-cta",
  3,
  "Apple macOS & iOS surface Import Vault Data CTA in true Empty Vault state",
  macVaultWindow.includes("EmptyVaultImportButton") &&
    macVaultWindow.includes("model.importWizardOpen = true") &&
    iosMobileVault.includes("MobileEmptyVaultImportButton") &&
    iosMobileVault.includes("MobileImportPreviewSheet"),
);

const enforced = results.filter((r) => r.wave <= maxWave);
const failed = enforced.filter((r) => !r.ok);
const upcoming = results.filter((r) => r.wave > maxWave);

if (jsonMode) {
  console.log(
    JSON.stringify(
      {
        ok: failed.length === 0,
        wave: mode,
        metadata: meta,
        enforcedPassed: enforced.filter((r) => r.ok).length,
        enforcedTotal: enforced.length,
        upcomingPassed: upcoming.filter((r) => r.ok).length,
        upcomingTotal: upcoming.length,
        results,
      },
      null,
      2,
    ),
  );
} else {
  for (const r of enforced) {
    const tag = r.ok ? "PASS" : "FAIL";
    console.log(`[${tag}] [W${r.wave}] ${r.target}: ${r.label}${r.detail ? ` (${r.detail})` : ""}`);
  }
  if (mode !== "all" && upcoming.length > 0) {
    const upPass = upcoming.filter((r) => r.ok).length;
    console.log(`INFO upcoming waves (>${maxWave}): ${upPass}/${upcoming.length} checks currently aligned (run --wave all to enforce)`);
  }
  if (failed.length === 0) {
    console.log(`OK verify-parity (--wave ${mode}): ${enforced.length}/${enforced.length} checks passed (v${meta.version}, ${meta.author})`);
  } else {
    console.error(`FAIL verify-parity (--wave ${mode}): ${failed.length} of ${enforced.length} checks failed`);
  }
}

process.exit(failed.length === 0 ? 0 : 1);
