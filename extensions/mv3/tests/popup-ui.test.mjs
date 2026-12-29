import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildHighlightedSegments,
  buildQuickActionState,
  buildRenderedVaultSections,
  computeTotpProgress,
  createClipboardAutoClear,
  evaluatePasswordStrength,
  formatExtensionVersion,
  formatTotpCode,
  generateLocalPassword,
  getExtensionVersion,
  monogramFor,
  partitionVaultItems,
  tokenizePassword,
  validatePinInput,
} from "../src/popup.js";

describe("MV3 Popup UI helpers (global search, live TOTP, generator, color tokens)", () => {
  it("partitions current-site suggestions above deduplicated global vault items and searches across name, username, and host", () => {
    const siteItems = [
      { id: "1", name: "GitHub", username: "octocat", host: "github.com", hasTOTP: true },
    ];
    const allItems = [
      { id: "1", name: "GitHub", username: "octocat", host: "github.com", hasTOTP: true },
      { id: "2", name: "Fastmail", username: "alice@example.com", host: "fastmail.com", hasTOTP: false },
      { id: "3", name: "Cloudflare", username: "ops@example.com", host: "dash.cloudflare.com", hasTOTP: true },
    ];

    const emptyQuery = partitionVaultItems(siteItems, allItems, "");
    assert.deepEqual(emptyQuery.suggested.map((i) => i.id), ["1"]);
    assert.deepEqual(emptyQuery.others.map((i) => i.id), ["2", "3"]);

    const hostQuery = partitionVaultItems([], allItems, "cloudflare");
    assert.equal(hostQuery.suggested.length, 0);
    assert.deepEqual(hostQuery.others.map((i) => i.id), ["3"]);

    const userQuery = partitionVaultItems(siteItems, allItems, "alice");
    assert.equal(userQuery.suggested.length, 0);
    assert.deepEqual(userQuery.others.map((i) => i.id), ["2"]);

    // Multi-token AND across name + username + host
    const multiToken = partitionVaultItems(siteItems, allItems, "cloudflare ops");
    assert.equal(multiToken.suggested.length, 0);
    assert.deepEqual(multiToken.others.map((i) => i.id), ["3"]);

    // Reprompt items match name ONLY (never username/host)
    const repromptItem = { id: "4", name: "Treasury", username: "hidden-cfo", host: "bank.example", reprompt: true };
    assert.equal(partitionVaultItems([], [repromptItem], "hidden-cfo").others.length, 0);
    assert.equal(partitionVaultItems([], [repromptItem], "bank.example").others.length, 0);
    assert.deepEqual(partitionVaultItems([], [repromptItem], "treasury").others.map((i) => i.id), ["4"]);

    // Server-ranked results matched on notes/secondary URIs are preserved when trustServerResults=true
    const serverMatched = [{ id: "5", name: "Prod Console", username: "ops", host: "aws.amazon.com" }];
    assert.deepEqual(
      partitionVaultItems([], serverMatched, "vpc bastion", { trustServerResults: true }).others.map((i) => i.id),
      ["5"],
    );

    // Authorized server-ranked matches in `others` retain Fill while unauthorized items stay non-fillable
    const authOther = { id: "6", name: "Authorized Portal", username: "ops", host: "portal.example.com" };
    const unauthOther = { id: "7", name: "Other Vault Item", username: "ops", host: "unrelated.example.org" };
    const rendered = buildRenderedVaultSections(
      [authOther],
      [authOther, unauthOther],
      "vpc bastion",
      { trustServerResults: true, canFill: true },
    );
    assert.equal(rendered.suggested.length, 0);
    assert.deepEqual(
      rendered.others.map((e) => ({ id: e.item.id, canFill: e.canFill })),
      [
        { id: "6", canFill: true },
        { id: "7", canFill: false },
      ],
    );
    const renderedLocked = buildRenderedVaultSections(
      [authOther],
      [authOther, unauthOther],
      "vpc bastion",
      { trustServerResults: true, canFill: false },
    );
    assert.deepEqual(
      renderedLocked.others.map((e) => ({ id: e.item.id, canFill: e.canFill })),
      [
        { id: "6", canFill: false },
        { id: "7", canFill: false },
      ],
    );
  });

  it("popup and background use debounced vault.search RPC without requiring a dot/hostname", async () => {
    const fs = await import("node:fs");
    const popupSrc = fs.readFileSync(new URL("../src/popup.js", import.meta.url), "utf8");
    const bgSrc = fs.readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
    assert.doesNotMatch(popupSrc, /val\.trim\(\)\.includes\("\."\)/);
    assert.match(popupSrc, /,\s*60\s*\)/);
    assert.match(bgSrc, /sendNativeRpc\(\s*"vault\.search"/);
    assert.doesNotMatch(bgSrc, /deriveOriginFromSearchQuery/);
  });

  it("tokenizes passwords into letter, digit, and symbol classes and evaluates strength", () => {
    const tokens = tokenizePassword("Ab3!");
    assert.deepEqual(tokens, [
      { char: "A", kind: "letter" },
      { char: "b", kind: "letter" },
      { char: "3", kind: "digit" },
      { char: "!", kind: "symbol" },
    ]);

    assert.equal(evaluatePasswordStrength("abc").level, "weak");
    assert.equal(evaluatePasswordStrength("Ab3!xY9@mN2#qR5$vT8%").level, "strong");
  });

  it("generates random and memorable passwords honoring options", () => {
    const rand = generateLocalPassword({
      mode: "password",
      length: 24,
      upper: true,
      numbers: true,
      symbols: true,
      avoidAmbiguous: true,
    });
    assert.equal(rand.length, 24);
    assert.doesNotMatch(rand, /[Il1O0o]/);

    const phrase = generateLocalPassword({
      mode: "passphrase",
      words: 5,
      separator: "_",
      capitalize: true,
    });
    const parts = phrase.split("_");
    assert.equal(parts.length, 5);
    for (const part of parts) {
      assert.match(part, /^[A-Z][a-z]+$/);
    }
  });

  it("computes 30-second TOTP countdown progress, warning window, formatting, and monograms", () => {
    const start = computeTotpProgress(30_000, 30);
    assert.equal(start.remainingSec, 30);
    assert.equal(start.warn, false);
    assert.equal(start.step, 1);

    const nearEnd = computeTotpProgress(57_000, 30);
    assert.equal(nearEnd.remainingSec, 3);
    assert.equal(nearEnd.warn, true);
    assert.equal(nearEnd.step, 1);

    assert.equal(formatTotpCode("123456"), "123 456");
    assert.equal(formatTotpCode("12345678"), "1234 5678");
    assert.equal(formatTotpCode(""), "••• •••");

    assert.equal(monogramFor({ name: "github.com" }), "G");
    assert.equal(monogramFor({ name: "  99designs" }), "9");
  });

  it("never clears clipboard when readText fails or ownership cannot be verified", async () => {
    let scheduled = null;
    const writes = [];
    const failingClipboard = {
      writeText: async (val) => { writes.push(val); },
      readText: async () => { throw new Error("permission denied"); },
    };
    const autoClear = createClipboardAutoClear({
      clipboard: failingClipboard,
      setTimeout: (fn) => { scheduled = fn; return 1; },
      clearTimeout: () => {},
      ttlMs: 1000,
    });
    assert.equal(await autoClear.copySecret("s3cr3t"), true);
    assert.deepEqual(writes, ["s3cr3t"]);
    await scheduled();
    assert.deepEqual(writes, ["s3cr3t"]);
  });

  it("validates exact digit-only PIN length (4 or 6) before submitting", () => {
    assert.equal(validatePinInput("1234", 4).ok, true);
    assert.equal(validatePinInput("123456", 4).ok, false);
    assert.equal(validatePinInput("12a4", 4).ok, false);
    assert.equal(validatePinInput("", 4).ok, false);

    assert.equal(validatePinInput("123456", 6).ok, true);
    assert.equal(validatePinInput("1234", 6).ok, false);
    assert.equal(validatePinInput("12345x", 6).ok, false);

    // Fallback when pinLength is not yet reported: allow 4 or 6 digits only
    assert.equal(validatePinInput("1234", null).ok, true);
    assert.equal(validatePinInput("123456", null).ok, true);
    assert.equal(validatePinInput("12345", null).ok, false);
    assert.equal(validatePinInput("abcd", null).ok, false);
  });

  it("wraps popup runtime messaging in safeSendMessage to avoid unhandled rejections", async () => {
    const fs = await import("node:fs");
    const src = fs.readFileSync(new URL("../src/popup.js", import.meta.url), "utf8");
    assert.match(src, /async function safeSendMessage\(/);
    assert.match(src, /safeSendMessage\(\{\s*type:\s*"popup:init"/);
    assert.match(src, /safeSendMessage\(\{\s*type:\s*"popup:unlockTouchID"/);
    assert.match(src, /safeSendMessage\(\{\s*type:\s*"popup:lock"/);
    assert.match(src, /safeSendMessage\(\{\s*type:\s*"popup:searchVault"/);
    assert.match(src, /safeSendMessage\(\{\s*type:\s*"popup:fillInTab"/);
    assert.match(src, /mv3T\("vaultLocked"/);
    assert.match(src, /mv3T\("unlockDesktopHint"/);
  });

  it("preserves localized locked-state strings under zh_CN locale override", async () => {
    const fs = await import("node:fs");
    const zhCatalog = JSON.parse(
      fs.readFileSync(new URL("../_locales/zh_CN/messages.json", import.meta.url), "utf8"),
    );
    const { initMv3I18n, mv3T } = await import("../src/i18n.js");
    const prevChrome = globalThis.chrome;
    const prevFetch = globalThis.fetch;
    globalThis.chrome = {
      storage: {
        local: {
          async get() {
            await new Promise((r) => setTimeout(r, 10));
            return { claviger_mv3_locale: "zh_CN" };
          },
        },
      },
      runtime: {
        getURL: (rel) => `chrome-extension://test/${rel}`,
      },
    };
    globalThis.fetch = async () => ({ ok: true, json: async () => zhCatalog });
    try {
      const code = await initMv3I18n();
      assert.equal(code, "zh_CN");
      assert.equal(mv3T("vaultLocked", undefined, "Vault Locked"), zhCatalog.vaultLocked.message);
      assert.equal(mv3T("unlockDesktopHint", undefined, "Unlock with Touch ID in Claviger Desktop"), zhCatalog.unlockDesktopHint.message);
    } finally {
      globalThis.chrome = prevChrome;
      globalThis.fetch = prevFetch;
    }
  });

  it("highlights exact UTF-16 Hanzi spans, filters multi-account email+service queries, and wires keyboard navigation", async () => {
    const segs = buildHighlightedSegments("中国银行信用卡", [{ utf16_start: 0, utf16_end: 4 }]);
    assert.deepEqual(segs, [
      { text: "中国银行", mark: true },
      { text: "信用卡", mark: false },
    ]);

    const multiAccounts = [
      { id: "c1", name: "Claude", username: "alice@gmail.com", host: "claude.ai" },
      { id: "c2", name: "Claude", username: "bob@gmail.com", host: "claude.ai" },
      { id: "g1", name: "Gmail", username: "alice@gmail.com", host: "mail.google.com" },
    ];
    assert.deepEqual(
      partitionVaultItems([], multiAccounts, "alice@gmail.com claude").others.map((i) => i.id),
      ["c1"],
    );

    const fs = await import("node:fs");
    const popupSrc = fs.readFileSync(new URL("../src/popup.js", import.meta.url), "utf8");
    assert.match(popupSrc, /ArrowDown/);
    assert.match(popupSrc, /ArrowUp/);
    assert.match(popupSrc, /Escape/);
    assert.match(popupSrc, /matchReason/);
  });

  it("formats manifest version cleanly and wires extension footer markup", async () => {
    assert.equal(formatExtensionVersion({ version: "0.4.0" }), "Version 0.4.0");
    assert.equal(formatExtensionVersion({ version: " 0.4.0 " }), "Version 0.4.0");
    assert.equal(formatExtensionVersion({}), "");
    assert.equal(formatExtensionVersion(null), "");
    assert.equal(
      getExtensionVersion({ getManifest: () => ({ version: "0.4.0" }) }),
      "Version 0.4.0",
    );
    assert.equal(getExtensionVersion(null), "");

    const fs = await import("node:fs");
    const manifest = JSON.parse(fs.readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
    assert.equal(formatExtensionVersion(manifest), `Version ${manifest.version}`);
    const popupHtml = fs.readFileSync(new URL("../src/popup.html", import.meta.url), "utf8");
    assert.match(popupHtml, /id="popupFooter"/);
    assert.match(popupHtml, /id="extVersion"/);
    assert.match(popupHtml, /https:\/\/lixiaolai\.com/);
    assert.match(popupHtml, /@xiaolai/);
    assert.match(popupHtml, /https:\/\/github\.com\/xiaolai\/claviger/);
  });

  it("builds inline Quick Action bar state (User / Pass / live OTP / Open) with reprompt fail-closed", async () => {
    const empty = buildQuickActionState(null);
    assert.equal(empty.visible, false);

    const withOtp = buildQuickActionState(
      { id: "gh-1", name: "GitHub", username: "octocat", hasTOTP: true, reprompt: false },
      { otpCode: "654321", totpProgress: { remainingSec: 4, warn: true } },
    );
    assert.equal(withOtp.visible, true);
    assert.equal(withOtp.label, "GitHub");
    assert.equal(withOtp.hasOtp, true);
    assert.equal(withOtp.otpDisplay, "654 321");
    assert.equal(withOtp.otpRemainingSec, 4);
    assert.equal(withOtp.otpWarn, true);
    assert.equal(withOtp.canCopyUser, true);
    assert.equal(withOtp.canCopyPass, true);
    assert.equal(withOtp.canOpen, true);

    const protectedOtp = buildQuickActionState(
      { id: "bank-1", name: "Treasury", username: "cfo", hasTOTP: true, reprompt: true },
      { otpCode: "999999", totpProgress: { remainingSec: 18, warn: false } },
    );
    assert.equal(protectedOtp.visible, true);
    assert.equal(protectedOtp.reprompt, true);
    assert.equal(protectedOtp.otpDisplay, "••• •••");

    const noOtp = buildQuickActionState({ id: "fm-1", name: "Fastmail", hasTOTP: false });
    assert.equal(noOtp.visible, true);
    assert.equal(noOtp.hasOtp, false);
    assert.equal(noOtp.otpDisplay, "");

    const fs = await import("node:fs");
    const popupHtml = fs.readFileSync(new URL("../src/popup.html", import.meta.url), "utf8");
    assert.match(popupHtml, /id="quickActionBar"/);
    assert.match(popupHtml, /id="qaUserBtn"/);
    assert.match(popupHtml, /id="qaPassBtn"/);
    assert.match(popupHtml, /id="qaOtpBtn"/);
    assert.match(popupHtml, /id="qaOpenBtn"/);
  });
});
