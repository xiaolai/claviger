import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { MV3_SUPPORTED_LOCALES, isMv3RtlLocale, mv3T } from "../src/i18n.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = resolve(__dirname, "..");

test("MV3 manifest declares default_locale and __MSG_*__ entries resolved in _locales/en", () => {
  const manifest = JSON.parse(readFileSync(resolve(EXT_ROOT, "manifest.json"), "utf8"));
  const en = JSON.parse(readFileSync(resolve(EXT_ROOT, "_locales/en/messages.json"), "utf8"));
  assert.equal(manifest.default_locale, "en");
  assert.equal(manifest.name, "__MSG_extName__");
  assert.equal(manifest.description, "__MSG_extDescription__");
  assert.equal(manifest.action.default_title, "__MSG_actionTitle__");
  assert.equal(manifest.commands["autofill-login"].description, "__MSG_commandAutofillLogin__");
  for (const key of ["extName", "extDescription", "actionTitle", "commandAutofillLogin"]) {
    assert.ok(en[key]?.message?.trim().length > 0, `Missing _locales/en key ${key}`);
  }
});

test("MV3 _locales ships all 22 locales with 100% key, placeholder, and RTL parity", () => {
  assert.deepEqual(MV3_SUPPORTED_LOCALES, [
    "en", "zh_CN", "zh_TW", "ja", "ko", "de", "fr", "es",
    "pt_BR", "it", "ru", "nl", "pl", "tr", "uk", "vi",
    "id", "th", "hi", "sv", "ar", "he",
  ]);
  const en = JSON.parse(readFileSync(resolve(EXT_ROOT, "_locales/en/messages.json"), "utf8"));
  const enKeys = Object.keys(en).sort();
  assert.ok(enKeys.length >= 50);
  const phRx = /\$([A-Z0-9_]+)\$/g;
  for (const loc of MV3_SUPPORTED_LOCALES) {
    const cat = JSON.parse(readFileSync(resolve(EXT_ROOT, `_locales/${loc}/messages.json`), "utf8"));
    assert.deepEqual(Object.keys(cat).sort(), enKeys, `${loc} key mismatch`);
    for (const k of enKeys) {
      assert.ok(typeof cat[k]?.message === "string" && cat[k].message.trim().length > 0, `${loc}.${k} empty`);
      const enPh = [...new Set([...en[k].message.matchAll(phRx)].map((m) => m[1]))].sort();
      const locPh = [...new Set([...cat[k].message.matchAll(phRx)].map((m) => m[1]))].sort();
      assert.deepEqual(locPh, enPh, `${loc}.${k} placeholder mismatch`);
    }
  }
  assert.equal(mv3T("missingKey", undefined, "Fallback"), "Fallback");
  assert.equal(isMv3RtlLocale("ar"), true);
  assert.equal(isMv3RtlLocale("he"), true);
  assert.equal(isMv3RtlLocale("iw_IL"), true);
  assert.equal(isMv3RtlLocale("en"), false);
  const popupHtml = readFileSync(resolve(EXT_ROOT, "src/popup.html"), "utf8");
  assert.ok(popupHtml.includes('id="detailPassword" class="field-value mono" dir="ltr"'));
  assert.ok(popupHtml.includes('id="detailTotpCode" class="totp-code" dir="ltr"'));
});
