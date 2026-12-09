import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import vm from "node:vm";
import {
  buildPasskeyRpcMessage,
  handleNativeMessage,
  handleRuntimeMessage,
  isValidRpIdForOrigin,
  validatePasskeyClientData,
} from "../src/background.js";

const EXT_ROOT = resolve(import.meta.dirname, "..");
const REPO_ROOT = resolve(EXT_ROOT, "../..");
const INJECT_SRC = readFileSync(join(EXT_ROOT, "src/webauthn-inject.js"), "utf8");

function loadWebAuthnInjectExports() {
  let exported = null;
  const sandbox = {
    crypto: globalThis.crypto,
    TextEncoder: globalThis.TextEncoder,
    TextDecoder: globalThis.TextDecoder,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    Uint8Array,
    ArrayBuffer,
    Map,
    Promise,
    setTimeout,
    clearTimeout,
    __CLAVIGER_WEBAUTHN_TEST_HOOK__: (api) => {
      exported = api;
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(INJECT_SRC, sandbox, { filename: "webauthn-inject.js" });
  assert.ok(exported, "expected webauthn-inject.js test hook export");
  return exported;
}

function createFakeWindow({
  origin = "https://github.com",
  hostname = "github.com",
  protocol = "https:",
  isSecureContext = true,
  isTopFrame = true,
  onPostMessage = null,
} = {}) {
  const listeners = new Set();
  const nativeCalls = { get: [], create: [] };
  const origGet = async (opts) => {
    nativeCalls.get.push(opts);
    return { nativeFallback: "get", opts };
  };
  const origCreate = async (opts) => {
    nativeCalls.create.push(opts);
    return { nativeFallback: "create", opts };
  };

  const win = {
    location: { origin, hostname, protocol, href: `${origin}/login` },
    isSecureContext,
    navigator: {
      credentials: {
        get: origGet,
        create: origCreate,
      },
    },
    addEventListener(type, fn) {
      if (type === "message") listeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === "message") listeners.delete(fn);
    },
    dispatchMessage(event) {
      for (const fn of [...listeners]) {
        fn(event);
      }
    },
    postMessage(data, targetOrigin) {
      if (onPostMessage) {
        queueMicrotask(() => onPostMessage(data, targetOrigin, win));
      }
    },
  };
  win.top = isTopFrame ? win : { otherTop: true };
  return { win, nativeCalls };
}

describe("MV3 MAIN-world WebAuthn passkey interception & fallback", () => {
  it("declares webauthn-inject.js as MAIN-world document_start top-frame-only classic script and enables FIDO2 default in browser/build.sh", () => {
    const manifest = JSON.parse(readFileSync(join(EXT_ROOT, "manifest.json"), "utf8"));
    const mainEntry = manifest.content_scripts.find((cs) => cs.js.includes("webauthn-inject.js"));
    assert.ok(mainEntry, "manifest must register webauthn-inject.js");
    assert.equal(mainEntry.world, "MAIN");
    assert.equal(mainEntry.run_at, "document_start");
    assert.equal(mainEntry.all_frames, false);
    assert.ok(mainEntry.matches.includes("https://*/*"));
    assert.ok(mainEntry.matches.includes("http://localhost/*"));
    assert.ok(mainEntry.matches.includes("http://127.0.0.1/*"));

    assert.doesNotMatch(INJECT_SRC, /^\s*(import|export)\s/m, "webauthn-inject.js must be classic JS");
    assert.doesNotMatch(INJECT_SRC, /chrome\.storage|localStorage/, "webauthn-inject.js must not touch storage");

    const buildSh = readFileSync(join(REPO_ROOT, "extensions/legacy-bitwarden/build.sh"), "utf8");
    assert.match(buildSh, /CLAVIGER_BROWSER_PASSKEY_USE=\$\{CLAVIGER_BROWSER_PASSKEY_USE:-1\}/);
    assert.doesNotMatch(buildSh, /Website passkey use requires the read-only build/);
  });

  it("intercepts navigator.credentials.get and returns a compliant PublicKeyCredential assertion", async () => {
    const { CHANNEL, installWebAuthnBridge, encodeBase64Url } = loadWebAuthnInjectExports();
    const challenge = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const allowId = new Uint8Array([10, 20, 30, 40]);
    const seen = [];

    const { win, nativeCalls } = createFakeWindow({
      onPostMessage(msg, targetOrigin, w) {
        seen.push({ msg, targetOrigin });
        w.dispatchMessage({
          source: w,
          origin: "https://github.com",
          data: {
            channel: CHANNEL,
            direction: "isolated->main",
            nonce: msg.nonce,
            requestId: msg.requestId,
            ok: true,
            credentialId: "Y3JlZF9hYmM",
            userHandle: "dXNlcl8x",
            authenticatorData: "U1pZTjVZZw",
            signature: "TUVVQ0lR",
          },
        });
      },
    });

    const handle = installWebAuthnBridge(win);
    assert.equal(handle.installed, true);
    try {
      const cred = await win.navigator.credentials.get({
        publicKey: {
          rpId: "github.com",
          challenge,
          allowCredentials: [{ type: "public-key", id: allowId }],
        },
      });
      assert.equal(nativeCalls.get.length, 0);
      assert.equal(seen.length, 1);
      assert.equal(seen[0].targetOrigin, "https://github.com");
      assert.equal(seen[0].msg.op, "webauthn.get");
      assert.equal(seen[0].msg.rpId, "github.com");
      assert.deepEqual(seen[0].msg.allowedCredentialIds, [encodeBase64Url(allowId)]);
      const cd = JSON.parse(seen[0].msg.clientDataJSON);
      assert.equal(cd.type, "webauthn.get");
      assert.equal(cd.origin, "https://github.com");
      assert.equal(cd.challenge, encodeBase64Url(challenge));

      assert.equal(cred.id, "Y3JlZF9hYmM");
      assert.equal(cred.type, "public-key");
      assert.equal(cred.authenticatorAttachment, "platform");
      assert.ok(cred.rawId instanceof ArrayBuffer);
      assert.ok(cred.response.clientDataJSON instanceof ArrayBuffer);
      assert.ok(cred.response.authenticatorData instanceof ArrayBuffer);
      assert.ok(cred.response.signature instanceof ArrayBuffer);
      assert.ok(cred.response.userHandle instanceof ArrayBuffer);
      assert.deepEqual(Object.keys(cred.getClientExtensionResults()), []);
      const asJson = cred.toJSON();
      assert.equal(asJson.id, "Y3JlZF9hYmM");
      assert.equal(asJson.response.signature, "TUVVQ0lR");
      assert.equal(asJson.response.userHandle, "dXNlcl8x");
    } finally {
      handle.teardown();
    }
  });

  it("intercepts navigator.credentials.create and returns a compliant PublicKeyCredential attestation", async () => {
    const { CHANNEL, installWebAuthnBridge } = loadWebAuthnInjectExports();
    const challenge = new Uint8Array([9, 8, 7, 6, 5, 4]);
    const userId = new Uint8Array([42, 43, 44, 45]);

    const { win, nativeCalls } = createFakeWindow({
      onPostMessage(msg, _targetOrigin, w) {
        assert.equal(msg.op, "webauthn.create");
        assert.equal(msg.rpId, "github.com");
        assert.equal(msg.userName, "alice@example.com");
        w.dispatchMessage({
          source: w,
          origin: "https://github.com",
          data: {
            channel: CHANNEL,
            direction: "isolated->main",
            nonce: msg.nonce,
            requestId: msg.requestId,
            ok: true,
            credentialId: "bmV3X2NyZWQ",
            attestationObject: "bzJObWJYUmhibTl1WlE",
            authenticatorData: "U1pZTjVZZw",
            publicKey: "TUZrd0V3",
            publicKeyAlgorithm: -7,
          },
        });
      },
    });

    const handle = installWebAuthnBridge(win);
    try {
      const cred = await win.navigator.credentials.create({
        publicKey: {
          rp: { id: "github.com", name: "GitHub" },
          user: { id: userId, name: "alice@example.com", displayName: "Alice" },
          challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      });
      assert.equal(nativeCalls.create.length, 0);
      assert.equal(cred.id, "bmV3X2NyZWQ");
      assert.equal(cred.type, "public-key");
      assert.equal(cred.response.getPublicKeyAlgorithm(), -7);
      assert.deepEqual(Array.from(cred.response.getTransports()), ["internal", "hybrid"]);
      assert.ok(cred.response.attestationObject instanceof ArrayBuffer);
      assert.ok(cred.response.getAuthenticatorData() instanceof ArrayBuffer);
      assert.ok(cred.response.getPublicKey() instanceof ArrayBuffer);
      assert.equal(cred.toJSON().response.publicKeyAlgorithm, -7);
    } finally {
      handle.teardown();
    }
  });

  it("falls back cleanly to native WebAuthn on locked vault, 0 candidates, dismiss, non-ES256, cross-platform, and conditional mediation", async () => {
    const { CHANNEL, installWebAuthnBridge } = loadWebAuthnInjectExports();
    const challenge = new Uint8Array([1, 2, 3, 4]);
    const userId = new Uint8Array([5, 6, 7, 8]);
    let bridgeInvocations = 0;
    let fallbackReason = "locked";

    const { win, nativeCalls } = createFakeWindow({
      onPostMessage(msg, _targetOrigin, w) {
        bridgeInvocations += 1;
        w.dispatchMessage({
          source: w,
          origin: "https://github.com",
          data: {
            channel: CHANNEL,
            direction: "isolated->main",
            nonce: msg.nonce,
            requestId: msg.requestId,
            fallback: true,
            reason: fallbackReason,
          },
        });
      },
    });

    const handle = installWebAuthnBridge(win);
    try {
      // 1. Locked vault -> fallback to origGet
      fallbackReason = "locked";
      const rLocked = await win.navigator.credentials.get({ publicKey: { challenge } });
      assert.equal(rLocked.nativeFallback, "get");

      // 2. Zero matching credentials -> fallback to origGet
      fallbackReason = "no_candidates";
      const rEmpty = await win.navigator.credentials.get({ publicKey: { challenge } });
      assert.equal(rEmpty.nativeFallback, "get");

      // 3. User dismissed / clicked "Use browser / hardware key" -> fallback to origCreate
      fallbackReason = "user_dismissed";
      const rDismiss = await win.navigator.credentials.create({
        publicKey: {
          rp: { id: "github.com", name: "GitHub" },
          user: { id: userId, name: "alice@example.com" },
          challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      });
      assert.equal(rDismiss.nativeFallback, "create");
      assert.equal(bridgeInvocations, 3);

      // 4. Non-ES256 only (RS256 -257) -> immediate fallback WITHOUT messaging bridge
      const rRs256 = await win.navigator.credentials.create({
        publicKey: {
          rp: { id: "github.com", name: "GitHub" },
          user: { id: userId, name: "alice@example.com" },
          challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -257 }],
        },
      });
      assert.equal(rRs256.nativeFallback, "create");

      // 5. Cross-platform hardware key -> immediate fallback
      const rCrossPlatform = await win.navigator.credentials.create({
        publicKey: {
          rp: { id: "github.com", name: "GitHub" },
          user: { id: userId, name: "alice@example.com" },
          challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { authenticatorAttachment: "cross-platform" },
        },
      });
      assert.equal(rCrossPlatform.nativeFallback, "create");

      // 6. Conditional mediation -> immediate fallback
      const rCond = await win.navigator.credentials.get({
        mediation: "conditional",
        publicKey: { challenge },
      });
      assert.equal(rCond.nativeFallback, "get");

      // 7. Cross-origin rpId -> immediate fallback
      const rCrossRp = await win.navigator.credentials.get({
        publicKey: { rpId: "evil.example", challenge },
      });
      assert.equal(rCrossRp.nativeFallback, "get");

      // None of cases 4-7 should have touched the bridge!
      assert.equal(bridgeInvocations, 3);
      assert.equal(nativeCalls.get.length, 4);
      assert.equal(nativeCalls.create.length, 3);
    } finally {
      handle.teardown();
    }
  });

  it("ignores forged postMessage responses with wrong nonce, origin, source, or direction, and refuses subframes", async () => {
    const { CHANNEL, installWebAuthnBridge } = loadWebAuthnInjectExports();

    // Subframe must NOT install interception
    const { win: subWin } = createFakeWindow({ isTopFrame: false });
    const subResult = installWebAuthnBridge(subWin);
    assert.equal(subResult.installed, false);
    assert.equal(subResult.reason, "subframe");

    // Insecure public HTTP must NOT install interception
    const { win: httpWin } = createFakeWindow({
      origin: "http://example.com",
      hostname: "example.com",
      protocol: "http:",
      isSecureContext: false,
    });
    const httpResult = installWebAuthnBridge(httpWin);
    assert.equal(httpResult.installed, false);
    assert.equal(httpResult.reason, "insecure_origin");

    // Forged replies before genuine nonce-matched reply must be dropped
    const { win } = createFakeWindow({
      onPostMessage(msg, _targetOrigin, w) {
        // Forged wrong nonce
        w.dispatchMessage({
          source: w,
          origin: "https://github.com",
          data: {
            channel: CHANNEL,
            direction: "isolated->main",
            nonce: "00000000000000000000000000000000",
            requestId: msg.requestId,
            ok: true,
            credentialId: "Zm9yZ2Vk",
            authenticatorData: "Zm9yZ2Vk",
            signature: "Zm9yZ2Vk",
          },
        });
        // Forged wrong origin
        w.dispatchMessage({
          source: w,
          origin: "https://evil.example",
          data: {
            channel: CHANNEL,
            direction: "isolated->main",
            nonce: msg.nonce,
            requestId: msg.requestId,
            ok: true,
            credentialId: "Zm9yZ2Vk",
            authenticatorData: "Zm9yZ2Vk",
            signature: "Zm9yZ2Vk",
          },
        });
        // Genuine reply with exact nonce
        w.dispatchMessage({
          source: w,
          origin: "https://github.com",
          data: {
            channel: CHANNEL,
            direction: "isolated->main",
            nonce: msg.nonce,
            requestId: msg.requestId,
            ok: true,
            credentialId: "Z2VudWluZQ",
            authenticatorData: "U1pZTjVZZw",
            signature: "TUVVQ0lR",
          },
        });
      },
    });

    const handle = installWebAuthnBridge(win);
    try {
      const cred = await win.navigator.credentials.get({
        publicKey: { challenge: new Uint8Array([1, 2, 3]) },
      });
      assert.equal(cred.id, "Z2VudWluZQ");
    } finally {
      handle.teardown();
    }
  });
});

describe("MV3 background.js Contract B passkey RPC handlers & validation", () => {
  it("validates rpId-to-origin matching and clientDataJSON type/origin strictly", () => {
    assert.equal(isValidRpIdForOrigin("github.com", "https://github.com"), true);
    assert.equal(isValidRpIdForOrigin("github.com", "https://gist.github.com"), true);
    assert.equal(isValidRpIdForOrigin("evil.com", "https://github.com"), false);
    assert.equal(isValidRpIdForOrigin("com", "https://github.com"), false);

    const validCd = JSON.stringify({
      type: "webauthn.get",
      challenge: "abc123",
      origin: "https://github.com",
    });
    assert.equal(validatePasskeyClientData(validCd, "webauthn.get", "https://github.com").ok, true);
    assert.equal(validatePasskeyClientData(validCd, "webauthn.create", "https://github.com").ok, false);
    assert.equal(validatePasskeyClientData(validCd, "webauthn.get", "https://evil.com").ok, false);
    assert.equal(validatePasskeyClientData("not-json", "webauthn.get", "https://github.com").ok, false);
  });

  it("enforces top-frame only and relays Contract B passkey_query, passkey_assert, and passkey_create over Native Messaging", async () => {
    // Subframe calls must be rejected even on same-origin iframe
    const subRes = await handleRuntimeMessage(
      { type: "claviger:passkeyQuery", rpId: "github.com", allowedCredentialIds: [] },
      { frameId: 2, url: "https://github.com/embed", tab: { id: 10, url: "https://github.com/login" } },
    );
    assert.equal(subRes.ok, false);
    assert.equal(subRes.error, "top_frame_required");

    // Cross-origin rpId must be rejected before native RPC
    const badRpRes = await handleRuntimeMessage(
      { type: "claviger:passkeyQuery", rpId: "evil.com", allowedCredentialIds: [] },
      { frameId: 0, url: "https://github.com/login", tab: { id: 10, url: "https://github.com/login" } },
    );
    assert.equal(badRpRes.ok, false);
    assert.equal(badRpRes.error, "invalid_origin");

    // Mock chrome.runtime.connectNative to verify exact Contract B wire envelopes
    const posted = [];
    const prevChrome = globalThis.chrome;
    globalThis.chrome = {
      runtime: {
        connectNative() {
          return {
            onMessage: { addListener() {} },
            onDisconnect: { addListener() {} },
            postMessage(msg) {
              posted.push(msg);
              if (msg.method === "vault.status") {
                queueMicrotask(() =>
                  handleNativeMessage({
                    id: msg.id,
                    result: { unlocked: true, phase: "open", touchIDEnrolled: true, pinEnrolled: false },
                  }),
                );
              } else if (msg.type === "passkey_query") {
                queueMicrotask(() =>
                  handleNativeMessage({
                    type: "passkey_query_result",
                    requestId: msg.requestId,
                    ok: true,
                    candidates: [
                      {
                        itemId: "00000000-0000-0000-0000-000000000001",
                        title: "GitHub",
                        credentialId: "Y3JlZF8x",
                        userName: "alice@example.com",
                        userHandle: "dXNlcl8x",
                        requiresPassword: false,
                      },
                    ],
                  }),
                );
              } else if (msg.type === "passkey_assert") {
                queueMicrotask(() =>
                  handleNativeMessage({
                    type: "passkey_assert_result",
                    requestId: msg.requestId,
                    ok: true,
                    credentialId: "Y3JlZF8x",
                    userHandle: "dXNlcl8x",
                    authenticatorData: "U1pZTjVZZw",
                    signature: "TUVVQ0lR",
                  }),
                );
              } else if (msg.type === "passkey_create") {
                queueMicrotask(() =>
                  handleNativeMessage({
                    type: "passkey_create_result",
                    requestId: msg.requestId,
                    ok: true,
                    credentialId: "bmV3X2NyZWQ",
                    attestationObject: "bzJObWJYUmhibTl1WlE",
                    authenticatorData: "U1pZTjVZZw",
                    publicKey: "TUZrd0V3",
                    publicKeyAlgorithm: -7,
                  }),
                );
              }
            },
          };
        },
      },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    };

    try {
      const topSender = { frameId: 0, url: "https://github.com/login", tab: { id: 10, url: "https://github.com/login" } };

      const qRes = await handleRuntimeMessage(
        { type: "claviger:passkeyQuery", rpId: "github.com", allowedCredentialIds: ["Y3JlZF8x"] },
        topSender,
      );
      assert.equal(qRes.ok, true);
      assert.equal(qRes.candidates.length, 1);
      assert.equal(qRes.candidates[0].credentialId, "Y3JlZF8x");

      const aRes = await handleRuntimeMessage(
        {
          type: "claviger:passkeyAssert",
          rpId: "github.com",
          itemId: "00000000-0000-0000-0000-000000000001",
          credentialId: "Y3JlZF8x",
          allowedCredentialIds: ["Y3JlZF8x"],
          clientDataJSON: JSON.stringify({
            type: "webauthn.get",
            challenge: "abc",
            origin: "https://github.com",
          }),
        },
        topSender,
      );
      assert.equal(aRes.ok, true);
      assert.equal(aRes.signature, "TUVVQ0lR");

      const cRes = await handleRuntimeMessage(
        {
          type: "claviger:passkeyCreate",
          rpId: "github.com",
          rpName: "GitHub",
          userHandle: "dXNlcl8x",
          userName: "alice@example.com",
          userDisplayName: "Alice",
          excludedCredentialIds: [],
          clientDataJSON: JSON.stringify({
            type: "webauthn.create",
            challenge: "def",
            origin: "https://github.com",
          }),
        },
        topSender,
      );
      assert.equal(cRes.ok, true);
      assert.equal(cRes.credentialId, "bmV3X2NyZWQ");
      assert.equal(cRes.publicKeyAlgorithm, -7);

      const passkeyMsgs = posted.filter((m) => typeof m.type === "string" && m.type.startsWith("passkey_"));
      assert.deepEqual(
        passkeyMsgs.map((m) => m.type),
        ["passkey_query", "passkey_assert", "passkey_create"],
      );
      const wireCheck = buildPasskeyRpcMessage("pk_test", "passkey_query", { origin: "https://github.com" });
      assert.equal(wireCheck.type, "passkey_query");
      assert.equal(wireCheck.requestId, "pk_test");
    } finally {
      globalThis.chrome = prevChrome;
    }
  });
});
