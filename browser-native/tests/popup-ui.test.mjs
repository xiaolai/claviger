import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  computeTotpProgress,
  createClipboardAutoClear,
  evaluatePasswordStrength,
  formatTotpCode,
  generateLocalPassword,
  monogramFor,
  partitionVaultItems,
  tokenizePassword,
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
});
