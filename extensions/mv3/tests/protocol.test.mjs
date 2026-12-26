import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { buildRpcRequest, getVaultState, handleNativeMessage } from "../src/background.js";
import { CLIPBOARD_CLEAR_MS, createClipboardAutoClear } from "../src/popup.js";

const EXT_ROOT = resolve(import.meta.dirname, "..");
const REPO_ROOT = resolve(EXT_ROOT, "../..");

describe("MV3 manifest, zero-secret storage & NativeMessagingHosts installer", () => {
  it("declares required MV3 permissions, commands, and zero-network CSP", () => {
    const manifest = JSON.parse(readFileSync(join(EXT_ROOT, "manifest.json"), "utf8"));
    assert.equal(manifest.manifest_version, 3);
    for (const perm of [
      "nativeMessaging",
      "activeTab",
      "scripting",
      "storage",
      "clipboardRead",
      "clipboardWrite",
      "alarms",
      "webNavigation",
    ]) {
      assert.ok(manifest.permissions.includes(perm), `missing permission: ${perm}`);
    }
    assert.ok(manifest.commands["autofill-login"], "missing autofill-login command");
    assert.match(manifest.content_security_policy.extension_pages, /connect-src 'none'/);
  });

  it("never persists secrets to chrome.storage or localStorage in extension source", () => {
    for (const file of ["background.js", "content.js", "popup.js", "save-offer.js"]) {
      const src = readFileSync(join(EXT_ROOT, "src", file), "utf8");
      assert.doesNotMatch(src, /chrome\.storage\.(local|sync)\.set/, `${file} must not cache secrets`);
      if (file === "background.js") {
        // Only the atomic SHA-256 clipboardState (never plaintext) may be stored in chrome.storage.session
        const sessionSetCalls = [...src.matchAll(/chrome\.storage\.session\.set\(([^)]+)\)/g)];
        assert.ok(
          sessionSetCalls.length > 0 &&
            sessionSetCalls.every((m) => m[1].includes("CLIPBOARD_STATE_SESSION_KEY")),
          "background.js may only store atomic clipboardState in chrome.storage.session",
        );
      } else {
        assert.doesNotMatch(src, /chrome\.storage\.session\.set/, `${file} must not write chrome.storage.session`);
      }
      assert.doesNotMatch(src, /localStorage\.setItem/, `${file} must not write localStorage`);
    }
  });

  it("install-hosts.sh writes valid pro.claviger.native_host.json for Chrome, Brave, Arc, and Edge", () => {
    const tmp = mkdtempSync(join(tmpdir(), "claviger-nm-hosts-"));
    try {
      const script = join(REPO_ROOT, "core/native-messaging/install-hosts.sh");
      execFileSync("bash", [
        script,
        "--target-dir", tmp,
        "--binary", "/usr/local/bin/claviger-native-host",
        "--extension-id", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      ]);

      const expectedBrowsers = [
        "Google/Chrome/NativeMessagingHosts/pro.claviger.native_host.json",
        "BraveSoftware/Brave-Browser/NativeMessagingHosts/pro.claviger.native_host.json",
        "Arc/User Data/NativeMessagingHosts/pro.claviger.native_host.json",
        "Microsoft Edge/NativeMessagingHosts/pro.claviger.native_host.json",
      ];
      for (const rel of expectedBrowsers) {
        const parsed = JSON.parse(readFileSync(join(tmp, rel), "utf8"));
        assert.equal(parsed.name, "pro.claviger.native_host");
        assert.equal(parsed.type, "stdio");
        assert.equal(parsed.path, "/usr/local/bin/claviger-native-host");
        assert.deepEqual(parsed.allowed_origins, ["chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"]);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("aligns every browser-native JSON-RPC method and event envelope with NativeMessagingServer.swift", () => {
    const bgSrc = readFileSync(join(EXT_ROOT, "src/background.js"), "utf8");
    const swiftSrc = readFileSync(join(REPO_ROOT, "apps/apple/ClavigerCore/NativeMessagingServer.swift"), "utf8");

    // Extract every sendNativeRpc("<method>", ...) call in background.js
    const rpcMethods = new Set();
    for (const match of bgSrc.matchAll(/sendNativeRpc\(\s*"([^"]+)"/g)) {
      rpcMethods.add(match[1]);
    }
    assert.ok(rpcMethods.size >= 10, `expected >= 10 RPC methods, found ${rpcMethods.size}`);

    for (const method of rpcMethods) {
      assert.ok(
        swiftSrc.includes(`"${method}"`),
        `NativeMessagingServer.swift is missing JSON-RPC handler for "${method}"`,
      );
      const req = buildRpcRequest("req_test", method, { origin: "https://github.com" });
      assert.equal(req.id, "req_test");
      assert.equal(req.method, method);
      assert.equal(typeof req.params, "object");
    }

    // Verify push event emitted by NativeMessagingServer.swift updates background.js vaultState cleanly
    assert.ok(swiftSrc.includes(`event: String = "vault.stateChanged"`));
    assert.ok(swiftSrc.includes(`self.type = "event"`));
    handleNativeMessage({
      type: "event",
      event: "vault.stateChanged",
      unlocked: true,
      phase: "open",
      isLocalVault: true,
      touchIDEnrolled: true,
      pinEnrolled: true,
      vaultLabel: "Personal",
    });
    const st = getVaultState();
    assert.equal(st.connected, true);
    assert.equal(st.phase, "open");
    assert.equal(st.touchIDEnrolled, true);
    assert.equal(st.pinEnrolled, true);
    assert.equal(st.vaultLabel, "Personal");

    handleNativeMessage({
      type: "event",
      event: "vault.stateChanged",
      unlocked: false,
      phase: "locked",
      isLocalVault: true,
      touchIDEnrolled: true,
      pinEnrolled: true,
      vaultLabel: "Personal",
    });
    assert.equal(getVaultState().phase, "locked");
  });

  it("popup clipboard helper auto-clears copied passwords and TOTP after 30s without clobbering newer clipboard text", async () => {
    assert.equal(CLIPBOARD_CLEAR_MS, 30_000);

    let clipValue = "";
    const clipboard = {
      writeText: async (v) => { clipValue = v; },
      readText: async () => clipValue,
    };
    const timers = new Map();
    let nextTimer = 1;
    let lastScheduledMs = null;

    const lease = createClipboardAutoClear({
      clipboard,
      setTimeout: (fn, ms) => {
        const id = nextTimer++;
        lastScheduledMs = ms;
        timers.set(id, fn);
        return id;
      },
      clearTimeout: (id) => {
        timers.delete(id);
      },
    });

    // 1. Copy TOTP -> clears after 30s when unchanged
    assert.equal(await lease.copySecret("123456"), true);
    assert.equal(clipValue, "123456");
    assert.equal(lastScheduledMs, 30_000);
    assert.equal(lease.hasPendingClear, true);

    const [firstFn] = timers.values();
    timers.clear();
    await firstFn();
    // Allow microtasks inside async clearIfUnchanged to flush
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(clipValue, "");
    assert.equal(lease.hasPendingClear, false);

    // 2. Copy password -> user copies unrelated text -> timer must NOT clobber user's text
    assert.equal(await lease.copySecret("s3cr3t-password!"), true);
    assert.equal(clipValue, "s3cr3t-password!");
    clipValue = "unrelated user clipboard text";

    const [secondFn] = timers.values();
    timers.clear();
    await secondFn();
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(clipValue, "unrelated user clipboard text");
  });

  it("targets frameId 0 for generated password fill and rejects fillInTab on tab origin mismatch", async () => {
    const { handleRuntimeMessage } = await import("../src/background.js");
    const sentMessages = [];
    const prevChrome = globalThis.chrome;
    let currentDocId = "doc-10";
    globalThis.chrome = {
      tabs: {
        async get(tabId) {
          if (tabId === 10) return { id: 10, url: "https://bank.example.com/login" };
          if (tabId === 11) return { id: 11, url: "https://phish.evil.org/steal" };
          throw new Error("tab not found");
        },
        async sendMessage(tabId, payload, options) {
          sentMessages.push({ tabId, payload, options });
          return { ok: true };
        },
      },
      webNavigation: {
        async getFrame({ tabId, frameId }) {
          if (tabId === 10 && frameId === 0) {
            return { url: "https://bank.example.com/login", documentId: currentDocId };
          }
          if (tabId === 11 && frameId === 0) {
            return { url: "https://phish.evil.org/steal", documentId: "doc-11" };
          }
          return null;
        },
      },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    };
    try {
      const missingOriginRes = await handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 10,
        password: "Generated#Password123",
      });
      assert.equal(missingOriginRes.ok, false);
      assert.match(missingOriginRes.error, /origin/i);

      // P0-5: Missing popupDocumentId must fail closed
      const missingDocRes = await handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 10,
        origin: "https://bank.example.com",
        password: "Generated#Password123",
      });
      assert.equal(missingDocRes.ok, false);
      assert.match(missingDocRes.error, /documentId/i);

      // P0-5: Changed documentId between popup:init and fill must fail closed
      const staleDocRes = await handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 10,
        origin: "https://bank.example.com",
        documentId: "doc-stale",
        password: "Generated#Password123",
      });
      assert.equal(staleDocRes.ok, false);
      assert.match(staleDocRes.error, /document/i);

      const genRes = await handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 10,
        origin: "https://bank.example.com",
        documentId: "doc-10",
        password: "Generated#Password123",
      });
      assert.equal(genRes.ok, true);
      assert.equal(sentMessages.length, 1);
      assert.deepEqual(sentMessages[0].options, { frameId: 0, documentId: "doc-10" });
      assert.equal(sentMessages[0].payload.expectedOrigin, "https://bank.example.com");

      // P0-5: Missing/failed getFrame must fail closed even when popupDocumentId is present
      currentDocId = "";
      const failedFrameRes = await handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 10,
        origin: "https://bank.example.com",
        documentId: "doc-10",
        password: "Generated#Password123",
      });
      assert.equal(failedFrameRes.ok, false);
      assert.match(failedFrameRes.error, /document/i);
      currentDocId = "doc-10";

      const mismatchRes = await handleRuntimeMessage({
        type: "popup:fillInTab",
        tabId: 11,
        itemId: "00000000-0000-0000-0000-000000000001",
        origin: "https://bank.example.com",
        documentId: "doc-11",
      });
      assert.equal(mismatchRes.ok, false);
      assert.match(mismatchRes.error, /origin mismatch/i);
      assert.equal(sentMessages.length, 1);

      // P0-5: Missing { ok: true } fill ACK from content.js must fail closed
      const origSendMessage = globalThis.chrome.tabs.sendMessage;
      globalThis.chrome.tabs.sendMessage = async () => undefined;
      const noAckRes = await handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 10,
        origin: "https://bank.example.com",
        documentId: "doc-10",
        password: "Generated#Password123",
      });
      globalThis.chrome.tabs.sendMessage = origSendMessage;
      assert.equal(noAckRes.ok, false);
      assert.match(noAckRes.error, /confirm autofill/i);

      const contentSrc = readFileSync(join(EXT_ROOT, "src/content.js"), "utf8");
      const topFrameGuards = contentSrc.match(/if\s*\(\s*window\s*!==\s*window\.top\s*\)\s*return;/g) || [];
      assert.ok(topFrameGuards.length >= 4, `expected >= 4 top-frame guards, found ${topFrameGuards.length}`);
      assert.match(contentSrc, /msg\.expectedOrigin/);
      assert.match(contentSrc, /window\.location\.origin/);
    } finally {
      globalThis.chrome = prevChrome;
    }
  });

  it("persists clipboardGeneration monotonically and retains digest on failed lock clear (P1-8..P1-11)", async () => {
    const { handleRuntimeMessage, handleNativeMessage } = await import("../src/background.js");
    const sessionStore = new Map();
    const alarms = new Map();
    const prevChrome = globalThis.chrome;
    globalThis.chrome = {
      storage: {
        session: {
          async set(obj) {
            for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
          },
          async get(keys) {
            const list = Array.isArray(keys) ? keys : [keys];
            const out = {};
            for (const k of list) {
              if (sessionStore.has(k)) out[k] = sessionStore.get(k);
            }
            return out;
          },
          async remove(key) {
            sessionStore.delete(key);
          },
        },
      },
      alarms: {
        create(name, opts) { alarms.set(name, opts); },
        async get(name) { return alarms.get(name) || null; },
        async clear(name) { return alarms.delete(name); },
      },
      offscreen: {
        async hasDocument() { return false; },
        async createDocument() {},
        async closeDocument() {},
      },
      runtime: {
        async sendMessage() {
          // Simulate offscreen clear failure
          return { ok: false, reason: "clipboard_verify_paste_failed" };
        },
      },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    };
    try {
      await handleRuntimeMessage({
        type: "popup:scheduleClipboardClear",
        ttlMs: 30_000,
        expectedDigest: "digest-1",
      });
      const state1 = sessionStore.get("claviger:clipboardState");
      assert.ok(state1?.generation >= 1, "clipboardState.generation should increment");
      assert.equal(state1?.digest, "digest-1");
      assert.equal(state1?.retries, 0);

      await handleRuntimeMessage({
        type: "popup:scheduleClipboardClear",
        ttlMs: 30_000,
        expectedDigest: "digest-2",
      });
      const state2 = sessionStore.get("claviger:clipboardState");
      assert.equal(state2?.generation, state1.generation + 1);
      assert.equal(state2?.digest, "digest-2");
      assert.equal(state2?.priorDigest, "digest-1");
      assert.equal(state2?.retries, 0);

      // P1-9: Concurrent schedule calls must be serialized and never share a generation
      const [c1, c2] = await Promise.all([
        handleRuntimeMessage({ type: "popup:scheduleClipboardClear", ttlMs: 30_000, expectedDigest: "digest-3" }),
        handleRuntimeMessage({ type: "popup:scheduleClipboardClear", ttlMs: 30_000, expectedDigest: "digest-4" }),
      ]);
      assert.equal(c1.ok, true);
      assert.equal(c2.ok, true);
      const state4 = sessionStore.get("claviger:clipboardState");
      assert.equal(state4?.generation, state2.generation + 2);
      assert.equal(state4?.digest, "digest-4");
      assert.equal(state4?.priorDigest, "digest-3");

      // Vault lock when offscreen clear fails must KEEP unresolved digest, persist retries, and rearm retry alarm
      handleNativeMessage({ type: "event", event: "vault.stateChanged", phase: "locked" });
      await new Promise((r) => setTimeout(r, 20));
      const stateAfterFail = sessionStore.get("claviger:clipboardState");
      assert.equal(stateAfterFail?.digest, "digest-4");
      assert.equal(stateAfterFail?.retries, 1);
      assert.ok(alarms.has("claviger:clearClipboard"), "retry alarm must be rearmed on failed lock clear");

      // P1-8 & P1-11: Storage failure must propagate on schedule and prevent alarm rearm on retry
      const origSet = globalThis.chrome.storage.session.set;
      globalThis.chrome.storage.session.set = async () => {
        throw new Error("quota_exceeded");
      };
      await assert.rejects(
        () => handleRuntimeMessage({ type: "popup:scheduleClipboardClear", ttlMs: 30_000, expectedDigest: "digest-5" }),
        /quota_exceeded/,
      );
      alarms.clear();
      handleNativeMessage({ type: "event", event: "vault.stateChanged", phase: "locked" });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(alarms.has("claviger:clearClipboard"), false, "P1-11: must not rearm retry alarm when retry persist fails");
      assert.equal(sessionStore.get("claviger:clipboardState")?.digest, "digest-4", "P1-11: must keep unresolved digest");
      globalThis.chrome.storage.session.set = origSet;

      // P1-8, P1-9, P1-10 static verification in popup.js
      const popupSrc = readFileSync(join(EXT_ROOT, "src/popup.js"), "utf8");
      assert.match(popupSrc, /textarea\.value\s*=\s*" "/);
      assert.match(popupSrc, /verifyPasteOk\s*=\s*document\.execCommand\("paste"\)/);
      assert.match(popupSrc, /afterText\s*===\s*" "/);
      assert.match(popupSrc, /clipboard_empty_unverified/, "P1-10: empty paste must not retire digest");
      assert.match(popupSrc, /recheckOk\s*=\s*document\.execCommand\("paste"\)/, "P1-9: synchronous re-read before overwrite");
      const copyIdx = popupSrc.indexOf("clipboardAutoClear.copySecret");
      const scheduleIdx = popupSrc.indexOf("popup:scheduleClipboardClear");
      assert.ok(scheduleIdx > 0 && copyIdx > scheduleIdx, "P1-8: clipboard state & alarm must be armed BEFORE copySecret");

      // P1-12 static verification in content.js
      const contentSrc = readFileSync(join(EXT_ROOT, "src/content.js"), "utf8");
      assert.match(contentSrc, /filledCount\s*>\s*0/, "P1-12: content.js must only ACK ok: true when filledCount > 0");
      assert.match(contentSrc, /no_fields_filled/, "P1-12: content.js must ACK ok: false when zero fields filled");
    } finally {
      globalThis.chrome = prevChrome;
    }
  });

  it("P0-11: propagates pinLength and rejects malformed PINs before calling native RPC", async () => {
    const bg = await import(`../src/background.js?test_pin_validation=${Date.now()}`);
    assert.equal(bg.validatePinSecret("1234", 4).ok, true);
    assert.equal(bg.validatePinSecret("123456", 4).ok, false);
    assert.equal(bg.validatePinSecret("123456", 6).ok, true);
    assert.equal(bg.validatePinSecret("1234", 6).ok, false);
    assert.equal(bg.validatePinSecret("12a4", 4).ok, false);

    const sentRpcMethods = [];
    const listeners = [];
    const prevChrome = globalThis.chrome;
    globalThis.chrome = {
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      runtime: {
        connectNative: () => ({
          onMessage: { addListener: (fn) => listeners.push(fn) },
          onDisconnect: { addListener: () => {} },
          postMessage: (req) => {
            sentRpcMethods.push(req.method);
            queueMicrotask(() => {
              if (req.method === "vault.status") {
                for (const fn of listeners) {
                  fn({ id: req.id, ok: true, result: { phase: "locked", pinEnrolled: true, pinLength: 4 } });
                }
              } else if (req.method === "vault.unlock") {
                for (const fn of listeners) {
                  fn({ id: req.id, ok: true, result: { phase: "open", pinEnrolled: true, pinLength: 4 } });
                }
              }
            });
          },
        }),
      },
    };
    try {
      // Simulate state event with pinLength: 4
      bg.handleNativeMessage({
        type: "event",
        event: "vault.stateChanged",
        phase: "locked",
        pinEnrolled: true,
        pinLength: 4,
      });
      assert.equal(bg.getVaultState().pinLength, 4);

      // 6-digit PIN and non-digit PIN must be rejected locally without sending vault.unlock RPC
      const badLen = await bg.handleRuntimeMessage({
        type: "popup:unlockFallback",
        method: "pin",
        secret: "123456",
      });
      assert.equal(badLen.ok, false);
      assert.match(badLen.error, /4-digit/);

      const badChars = await bg.handleRuntimeMessage({
        type: "popup:unlockFallback",
        method: "pin",
        secret: "12ab",
      });
      assert.equal(badChars.ok, false);
      assert.equal(sentRpcMethods.filter((m) => m === "vault.unlock").length, 0);

      // Valid 4-digit PIN proceeds to native RPC
      const valid = await bg.handleRuntimeMessage({
        type: "popup:unlockFallback",
        method: "pin",
        secret: "1234",
      });
      assert.equal(valid.ok, true);
      assert.equal(sentRpcMethods.filter((m) => m === "vault.unlock").length, 1);
    } finally {
      globalThis.chrome = prevChrome;
    }
  });

  it("resolves popup:init origin via webNavigation when tab.url is omitted, auto-injects content.js on missing receiver, and preserves host.unavailable error", async () => {
    const bg = await import(`../src/background.js?test_autofill_fixes=${Date.now()}`);
    const prevChrome = globalThis.chrome;
    const listeners = [];
    let disconnectCb = null;
    const executedScripts = [];
    let sendAttempts = 0;

    globalThis.chrome = {
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      windows: {
        async getLastFocused() { return { id: 1 }; },
      },
      tabs: {
        async query() {
          // Simulate missing "tabs" permission: url is undefined
          return [{ id: 42, windowId: 1, active: true, title: "Sign in" }];
        },
        async get(tabId) {
          return { id: tabId, active: true };
        },
        async sendMessage(_tabId, payload, options) {
          sendAttempts += 1;
          if (sendAttempts === 1) {
            throw new Error("Could not establish connection. Receiving end does not exist.");
          }
          assert.deepEqual(options, { frameId: 0, documentId: "doc-42" });
          assert.equal(payload.type, "claviger:applyFill");
          return { ok: true, filledCount: 1 };
        },
      },
      scripting: {
        async executeScript(details) {
          executedScripts.push(details);
          return [{ frameId: 0 }];
        },
      },
      webNavigation: {
        async getFrame({ tabId, frameId }) {
          if (tabId === 42 && frameId === 0) {
            return { url: "https://example.com/login?next=/app", documentId: "doc-42" };
          }
          return null;
        },
      },
      runtime: {
        lastError: null,
        connectNative: () => ({
          onMessage: { addListener: (fn) => listeners.push(fn) },
          onDisconnect: { addListener: (fn) => { disconnectCb = fn; } },
          postMessage: (req) => {
            queueMicrotask(() => {
              if (req.method === "vault.status") {
                for (const fn of listeners) {
                  fn({ id: req.id, ok: true, result: { phase: "open", pinEnrolled: false } });
                }
              } else if (req.method === "vault.queryOrigin") {
                assert.equal(req.params.url, "https://example.com/login?next=/app");
                for (const fn of listeners) {
                  fn({
                    id: req.id,
                    ok: true,
                    result: { items: [{ id: "item-1", name: "Example", username: "u@example.com" }] },
                  });
                }
              } else if (req.method === "vault.search") {
                for (const fn of listeners) {
                  fn({ id: req.id, ok: true, result: { items: [] } });
                }
              }
            });
          },
        }),
      },
    };

    try {
      const initRes = await bg.handleRuntimeMessage({ type: "popup:init" });
      assert.equal(initRes.ok, true);
      assert.equal(initRes.origin, "https://example.com");
      assert.equal(initRes.documentId, "doc-42");
      assert.equal(initRes.items.length, 1);

      const fillRes = await bg.handleRuntimeMessage({
        type: "popup:fillGeneratedPassword",
        tabId: 42,
        origin: "https://example.com",
        documentId: "doc-42",
        password: "Strong#Password123",
      });
      assert.equal(fillRes.ok, true);
      assert.equal(sendAttempts, 2);
      assert.equal(executedScripts.length, 1);
      assert.deepEqual(executedScripts[0], { target: { tabId: 42, frameIds: [0] }, files: ["content.js"] });

      // Preserve host.unavailable error when onDisconnect follows with no runtime.lastError
      bg.handleNativeMessage({
        type: "event",
        event: "host.unavailable",
        error: "Claviger desktop socket unavailable (~/.claviger/nm.sock)",
      });
      assert.equal(typeof disconnectCb, "function");
      disconnectCb();
      assert.equal(bg.getVaultState().connected, false);
      assert.equal(bg.getVaultState().error, "Claviger desktop socket unavailable (~/.claviger/nm.sock)");
    } finally {
      globalThis.chrome = prevChrome;
    }
  });
});
