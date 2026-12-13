import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  SITE_ASSET_VERSION,
  SITE_LINKS,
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

// Explicit tiny allowlist of static text nodes in HTML that are strictly brand names,
// version numbers, URLs, numeric table cells, or DSL search chips (not prose).
const ALLOWED_STATIC_HTML_TEXT = new Set([
  "Claviger",
  "GitHub",
  "App Store",
  "@xiaolai",
  "Argon2id · AES-256-GCM",
  "macOS",
  "macOS 14+",
  "iOS & iPadOS",
  "iOS 17+",
  "Android",
  "HarmonyOS NEXT",
  "API 12+",
  "Chrome · Brave · Edge · Arc",
  "Win32 C17 · GTK4",
  "Rust WASM",
  "claviger-cli",
  "1Password",
  "Bitwarden / Vaultwarden",
  "Apple Passwords",
  "Chrome, Edge & Brave",
  "gihub",
  "clodflare",
  "has:passkey",
  "type:login has:totp",
  "type:ssh",
  "·",
  "4",
  "5",
  "6",
  "7",
  "51.7",
  "64.6",
  "77.5",
  "90.5",
  "https://github.com/xiaolai/claviger",
  "pages.nist.gov/800-63-4",
  "eff.org/dice",
  "blog.lastpass.com",
  "haveibeenpwned.com",
  "github.com/dani-garcia/vaultwarden",
  "tailscale.com/kb/1312/serve",
  "github.com/juanfont/headscale",
  "claviger.pro/guide",
]);

// Explicit tiny allowlist of locale keys whose English value consists strictly of
// proper nouns, technical acronyms, or format identifiers that legitimately stay unchanged.
const ALLOWED_IDENTICAL_TO_EN_KEYS = new Set([
  "nav.github",
  "footer.appStore",
  "home.cardMacFoot",
  "home.fact2Val",
  "home.feat1Title",
  "home.githubReleases",
  "home.imp2Fmt",
  "home.archBox3Sub",
  "home.archBox4Sub",
  "home.archBox5Sub",
  "home.omniReasonSsh",
  "home.tblDeskName",
  "support.ch1Title",
  "support.ch3Title",
  "privacy.linkIssues",
  "vw.s1r2h",
  "guide.s1h3a",
  "guide.s2h3d",
  "guide.s2h3e",
  "guide.s4h3b",
  "guide.s4h3d",
  "guide.src4",
]);

function decodeEntities(s) {
  return s
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function extractLinkIds(s) {
  return [...s.matchAll(/\[\[([a-zA-Z0-9_-]+)\|[^\]]+\]\]/g)].map((m) => m[1]).sort();
}

function extractBacktickSpans(s) {
  return [...s.matchAll(/`([^`]+)`/g)].map((m) => m[1]).sort();
}

test("claviger.pro ships all 22 locales with 100% key, placeholder, rich-token, ES module parity, and zero English prose leaks", async () => {
  assert.equal(SITE_SUPPORTED_LOCALES.length, 22);
  const enJson = JSON.parse(fs.readFileSync(path.join(__dirname, "locales", "en.json"), "utf8"));
  const enKeys = Object.keys(enJson).sort();
  assert.ok(enKeys.length >= 550, `Expected full-site key catalog (>= 550), got ${enKeys.length}`);

  const richKeys = new Set();
  for (const rel of PAGES) {
    const html = fs.readFileSync(path.join(__dirname, rel), "utf8");
    for (const m of html.matchAll(/data-i18n-rich="([^"]+)"/g)) {
      richKeys.add(m[1]);
    }
  }
  assert.ok(richKeys.size >= 30, `Expected rich-text keys across pages, got ${richKeys.size}`);

  const phRx = /\{[a-zA-Z0-9_]+\}/g;
  const linkTokenRx = /\[\[([a-zA-Z0-9_-]+)\|([^\]]+)\]\]/g;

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

    const untranslated = [];
    for (const k of enKeys) {
      const val = data[k];
      const enVal = enJson[k];
      assert.ok(typeof val === "string" && val.trim().length > 0, `${loc}.${k} empty`);

      const enPh = (enVal.match(phRx) || []).sort();
      const locPh = (val.match(phRx) || []).sort();
      assert.deepEqual(locPh, enPh, `${loc}.${k} placeholder mismatch`);

      if (richKeys.has(k)) {
        for (const m of val.matchAll(linkTokenRx)) {
          assert.ok(
            Object.prototype.hasOwnProperty.call(SITE_LINKS, m[1]),
            `${loc}.${k} references unknown SITE_LINKS key: ${m[1]}`
          );
          assert.ok(m[2].trim().length > 0, `${loc}.${k} empty link label for ${m[1]}`);
        }
        assert.deepEqual(extractLinkIds(val), extractLinkIds(enVal), `${loc}.${k} linkId parity mismatch`);

        const tickCount = (val.match(/`/g) || []).length;
        assert.equal(tickCount % 2, 0, `${loc}.${k} has unbalanced backticks`);
        assert.deepEqual(
          extractBacktickSpans(val),
          extractBacktickSpans(enVal),
          `${loc}.${k} inline code spans diverged from en`
        );

        const boldCount = (val.match(/\*\*/g) || []).length;
        assert.equal(boldCount % 2, 0, `${loc}.${k} has unbalanced ** bold markers`);
      }

      if (
        loc !== "en" &&
        val.trim() === enVal.trim() &&
        enVal.trim().length > 14 &&
        !ALLOWED_IDENTICAL_TO_EN_KEYS.has(k)
      ) {
        untranslated.push(k);
      }
    }

    assert.deepEqual(
      untranslated,
      [],
      `locales/${loc}.json has untranslated English values copied verbatim: ${untranslated.slice(0, 15).join(", ")}`
    );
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

test("all 5 claviger.pro HTML pages have 100% i18n coverage (zero uncovered prose/meta/alt/aria/placeholder) and strict CSP", () => {
  const metaPath = path.resolve(__dirname, "..", "..", "contracts", "app-metadata.json");
  const { version } = JSON.parse(fs.readFileSync(metaPath, "utf8"));
  const allowedStatic = new Set([
    ...ALLOWED_STATIC_HTML_TEXT,
    `v${version}`,
    `claviger-mv3-${version}.zip`,
  ]);

  const enJson = JSON.parse(fs.readFileSync(path.join(__dirname, "locales", "en.json"), "utf8"));
  const i18nSrc = fs.readFileSync(path.join(__dirname, "js", "i18n.js"), "utf8");
  assert.ok(!/\.\s*innerHTML\b/.test(i18nSrc), "js/i18n.js must never use .innerHTML (strict DOM-node rendering only)");

  const cssSrc = fs.readFileSync(path.join(__dirname, "styles", "site.css"), "utf8");
  assert.ok(
    !/\[dir="rtl"\]\s+\.prose-section\s*\{\s*direction:\s*ltr/m.test(cssSrc),
    "styles/site.css must not force .prose-section to LTR in RTL locales"
  );

  const attrRx = /data-i18n(?:-(?:rich|content|alt|aria|title|placeholder))?="([^"]+)"/g;
  const voidTags = new Set(["meta", "link", "img", "input", "br", "hr", "path", "circle", "rect"]);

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
    assert.ok(refs.length >= 40, `${rel} expected >= 40 data-i18n* attributes, got ${refs.length}`);
    for (const key of refs) {
      assert.ok(Object.prototype.hasOwnProperty.call(enJson, key), `${rel} references unknown i18n key: ${key}`);
    }

    const stripped = html
      .replace(/<!--[\s\S]*?-->/g, "")
      .replace(/<script[\s\S]*?<\/script>/gi, "")
      .replace(/<style[\s\S]*?<\/style>/gi, "")
      .replace(/<pre[\s\S]*?<\/pre>/gi, "");

    const uncovered = [];
    for (const m of stripped.matchAll(/<([a-zA-Z0-9-]+)\b([^>]*)>/g)) {
      const tag = m[1].toLowerCase();
      const attrs = m[2];
      if (
        tag === "meta" &&
        /\b(?:name="description"|property="og:(?:title|description)")/i.test(attrs) &&
        !/\bdata-i18n-content="/.test(attrs)
      ) {
        uncovered.push(`meta missing data-i18n-content: ${m[0]}`);
      }
      if (tag === "img" && /\balt="[^"]+"/i.test(attrs) && !/\bdata-i18n-alt="/.test(attrs)) {
        uncovered.push(`img missing data-i18n-alt: ${m[0]}`);
      }
      if (/\baria-label="[^"]+"/i.test(attrs) && !/\bdata-i18n-aria="/.test(attrs)) {
        uncovered.push(`element missing data-i18n-aria: ${m[0]}`);
      }
      if (/\bplaceholder="[^"]+"/i.test(attrs) && !/\bdata-i18n-placeholder="/.test(attrs)) {
        uncovered.push(`element missing data-i18n-placeholder: ${m[0]}`);
      }
    }

    const tokens = stripped.split(/(<[^>]+>)/g);
    const stack = [];
    for (const tok of tokens) {
      if (!tok) continue;
      if (tok.startsWith("<")) {
        if (/^<!/.test(tok) || /^<\?/.test(tok)) continue;
        if (tok.startsWith("</")) {
          const closeTag = tok.slice(2, -1).trim().toLowerCase();
          for (let i = stack.length - 1; i >= 0; i -= 1) {
            if (stack[i].tag === closeTag) {
              stack.splice(i);
              break;
            }
          }
        } else {
          const selfClose = tok.endsWith("/>");
          const tm = tok.match(/^<([a-zA-Z0-9-]+)/);
          if (!tm) continue;
          const tag = tm[1].toLowerCase();
          const hasI18n = /\bdata-i18n(?:-rich)?="/.test(tok);
          const isCode = tag === "code" || tag === "pre";
          if (!selfClose && !voidTags.has(tag)) {
            stack.push({ tag, covered: hasI18n || isCode });
          }
        }
      } else {
        const txt = decodeEntities(tok).replace(/\s+/g, " ").trim();
        if (!txt) continue;
        const covered = stack.some((x) => x.covered);
        if (!covered && !allowedStatic.has(txt)) {
          uncovered.push(`text node <${stack.map((x) => x.tag).join(">")}>: ${JSON.stringify(txt)}`);
        }
      }
    }

    assert.deepEqual(
      uncovered,
      [],
      `${rel} has uncovered translatable text/attributes:\n  ${uncovered.slice(0, 15).join("\n  ")}`
    );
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
    "support.ch3Desc",
    "support.metaDesc",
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
