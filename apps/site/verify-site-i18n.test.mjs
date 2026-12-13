import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  SITE_ASSET_VERSION,
  SITE_LOCALE_LABELS,
  SITE_SUPPORTED_LOCALES,
  isSiteRtlLocale,
  normalizeSiteLocale,
} from "./js/i18n.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PAGES = [
  "index.html",
  "privacy/index.html",
  "support/index.html",
  "guide/index.html",
  "vaultwarden/index.html",
];

test("claviger.pro ships all 22 locales with 100% key, placeholder, and ES module parity", async () => {
  assert.equal(SITE_SUPPORTED_LOCALES.length, 22);
  const enJson = JSON.parse(fs.readFileSync(path.join(__dirname, "locales", "en.json"), "utf8"));
  const enKeys = Object.keys(enJson).sort();
  assert.ok(enKeys.length >= 140, `Expected comprehensive site key catalog, got ${enKeys.length}`);

  const phRx = /\{[a-zA-Z0-9_]+\}/g;
  for (const loc of SITE_SUPPORTED_LOCALES) {
    assert.ok(typeof SITE_LOCALE_LABELS[loc] === "string" && SITE_LOCALE_LABELS[loc].length > 0);
    const jsonPath = path.join(__dirname, "locales", `${loc}.json`);
    const modPath = path.join(__dirname, "js", "locales", `${loc}.js`);
    assert.ok(fs.existsSync(jsonPath), `Missing locales/${loc}.json`);
    assert.ok(fs.existsSync(modPath), `Missing js/locales/${loc}.js`);

    const data = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
    assert.deepEqual(Object.keys(data).sort(), enKeys, `${loc}.json key parity mismatch`);

    const mod = await import(`./js/locales/${loc}.js`);
    assert.deepEqual(mod.default, data, `js/locales/${loc}.js out of sync with locales/${loc}.json`);

    for (const k of enKeys) {
      assert.ok(typeof data[k] === "string" && data[k].trim().length > 0, `${loc}.${k} empty`);
      const enPh = (enJson[k].match(phRx) || []).sort();
      const locPh = (data[k].match(phRx) || []).sort();
      assert.deepEqual(locPh, enPh, `${loc}.${k} placeholder mismatch`);
    }
  }
});

test("normalizeSiteLocale and RTL detection handle BCP-47 tags and legacy codes", () => {
  assert.equal(normalizeSiteLocale("zh-CN"), "zh-Hans");
  assert.equal(normalizeSiteLocale("zh_TW"), "zh-Hant");
  assert.equal(normalizeSiteLocale("pt-PT"), "pt-BR");
  assert.equal(normalizeSiteLocale("in-ID"), "id");
  assert.equal(normalizeSiteLocale("iw-IL"), "he");
  assert.equal(normalizeSiteLocale("ar-EG"), "ar");
  assert.equal(normalizeSiteLocale("unknown-ZZ"), "en");
  assert.equal(isSiteRtlLocale("ar"), true);
  assert.equal(isSiteRtlLocale("he"), true);
  assert.equal(isSiteRtlLocale("iw"), true);
  assert.equal(isSiteRtlLocale("en"), false);
  assert.equal(isSiteRtlLocale("zh-Hans"), false);
});

test("all 5 claviger.pro HTML pages preserve strict CSP, cache-busting, Language Switcher, and valid i18n keys", () => {
  const enJson = JSON.parse(fs.readFileSync(path.join(__dirname, "locales", "en.json"), "utf8"));
  const attrRx = /data-i18n(?:-(?:aria|title|placeholder))?="([^"]+)"/g;

  for (const rel of PAGES) {
    const html = fs.readFileSync(path.join(__dirname, rel), "utf8");
    assert.ok(html.includes("connect-src 'none'"), `${rel} must preserve connect-src 'none'`);
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `${rel} must have zero inline <script>`);
    assert.ok(!/\sstyle="/i.test(html), `${rel} must have zero inline style attributes`);
    assert.ok(!/\son(?:click|load|error|change)=/i.test(html), `${rel} must have zero inline event handlers`);
    assert.ok(html.includes("data-lang-select"), `${rel} must expose Language Switcher`);
    assert.ok(
      html.includes('class="lang-select-wrap"') && html.includes('class="lang-select-chevron"'),
      `${rel} must wrap Language Switcher with custom SVG chevron`
    );
    assert.ok(
      html.includes(`?v=${SITE_ASSET_VERSION}`),
      `${rel} must carry cache-busting ?v=${SITE_ASSET_VERSION}`
    );

    const refs = [...html.matchAll(attrRx)].map((m) => m[1]);
    assert.ok(refs.length >= 20, `${rel} expected >= 20 data-i18n attributes, got ${refs.length}`);
    for (const key of refs) {
      assert.ok(Object.prototype.hasOwnProperty.call(enJson, key), `${rel} references unknown i18n key: ${key}`);
    }
  }
});

test("claviger.pro version pills, copy, and Homebrew tap command stay strictly synced with contracts/app-metadata.json", () => {
  const metaPath = path.resolve(__dirname, "..", "..", "contracts", "app-metadata.json");
  const { version } = JSON.parse(fs.readFileSync(metaPath, "utf8"));
  assert.match(version, /^\d+\.\d+\.\d+$/, `Invalid canonical version: ${version}`);

  const expectedPill = `<span class="version-pill" dir="ltr">v${version}</span>`;
  const staleVerRx = /(?<![\d.])(?:v0\.\d+\.\d+|0\.[1-9]\d*\.\d+)(?![\d.])/;
  const bareBrewRx = /brew install --cask claviger\b/;

  for (const rel of PAGES) {
    const html = fs.readFileSync(path.join(__dirname, rel), "utf8");
    assert.ok(html.includes(expectedPill), `${rel} must render canonical version pill ${expectedPill}`);
    assert.ok(!staleVerRx.test(html), `${rel} must not contain stale 0.x.y version strings`);
    assert.ok(!bareBrewRx.test(html), `${rel} must use 'brew install --cask xiaolai/tap/claviger'`);
  }

  const indexHtml = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  assert.ok(
    indexHtml.includes("brew install --cask xiaolai/tap/claviger"),
    "index.html must include tap-qualified Homebrew cask command"
  );
  assert.ok(
    indexHtml.includes(`Claviger-${version}.dmg.sha256`),
    `index.html verify snippet must reference Claviger-${version}.dmg.sha256`
  );

  const versionedKeys = [
    "footer.builtBy",
    "home.metaOpenSource",
    "home.shotCaption",
    "home.verifyCodeTitle",
    "privacy.meta",
    "support.meta",
    "guide.meta",
    "vw.meta",
  ];
  for (const loc of SITE_SUPPORTED_LOCALES) {
    const data = JSON.parse(fs.readFileSync(path.join(__dirname, "locales", `${loc}.json`), "utf8"));
    for (const key of versionedKeys) {
      assert.ok(
        data[key].includes(version),
        `locales/${loc}.json ${key} must include canonical version ${version}, got: ${data[key]}`
      );
      assert.ok(
        !staleVerRx.test(data[key]),
        `locales/${loc}.json ${key} contains stale version string: ${data[key]}`
      );
    }
  }
});
