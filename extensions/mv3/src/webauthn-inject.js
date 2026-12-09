/**
 * Claviger MV3 MAIN-World WebAuthn Passkey Interception (`run_at: "document_start"`, top frame only).
 *
 * Security & fallback invariants:
 * - Zero private key material ever enters JavaScript.
 * - Strictly top-frame (`window === window.top`) and secure context (`window.isSecureContext`).
 * - Bridges to the ISOLATED content script via per-instance cryptographic nonce + per-request ID
 *   over `window.postMessage(..., window.location.origin)`. Nonce is kept strictly inside this closure.
 * - Transparently falls back to original `navigator.credentials.get/create` whenever:
 *   vault is locked/unreachable, 0 matching candidates exist, non-ES256 algorithm requested,
 *   cross-platform authenticator requested, conditional mediation requested, cross-origin/subframe,
 *   timeout, or user dismisses / chooses "Use browser / hardware key".
 */
"use strict";
(() => {
  const CHANNEL = "claviger:webauthn:v1";
  const HANDSHAKE_TIMEOUT_MS = 2_500;
  const PROMPT_TIMEOUT_MS = 90_000;

  function isLoopbackHost(hostname) {
    const h = String(hostname || "").toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
  }

  function isEligibleOrigin(loc) {
    if (!loc || typeof loc.protocol !== "string") return false;
    if (loc.protocol === "https:") return true;
    if (loc.protocol === "http:" && isLoopbackHost(loc.hostname)) return true;
    return false;
  }

  function isValidRpIdForHost(rpId, hostname) {
    const rp = String(rpId || "").trim().toLowerCase();
    const host = String(hostname || "").trim().toLowerCase();
    if (!rp || !host || /[\s/\\:?#@]/.test(rp)) return false;
    if (host === rp) return true;
    return rp.includes(".") && host.endsWith(`.${rp}`);
  }

  function toUint8Array(bufSource) {
    if (!bufSource) return null;
    if (bufSource instanceof Uint8Array) return bufSource;
    if (ArrayBuffer.isView(bufSource)) {
      return new Uint8Array(bufSource.buffer, bufSource.byteOffset, bufSource.byteLength);
    }
    if (bufSource instanceof ArrayBuffer) {
      return new Uint8Array(bufSource);
    }
    return null;
  }

  function encodeBase64Url(bufSource) {
    const bytes = toUint8Array(bufSource);
    if (!bytes) return "";
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function decodeBase64Url(str) {
    const clean = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
    const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
    const binary = atob(clean + pad);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  function utf8ToBytes(text) {
    return new TextEncoder().encode(String(text || ""));
  }

  function randomHex(byteLen = 16) {
    const bytes = new Uint8Array(byteLen);
    crypto.getRandomValues(bytes);
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function supportsEs256(pubKeyCredParams) {
    if (!Array.isArray(pubKeyCredParams) || pubKeyCredParams.length === 0) {
      return true;
    }
    return pubKeyCredParams.some(
      (p) => p && p.type === "public-key" && Number(p.alg) === -7,
    );
  }

  function buildAssertionCredential(reply, clientDataJSON) {
    const id = String(reply.credentialId || "");
    const rawId = decodeBase64Url(id).buffer;
    const clientDataBytes = utf8ToBytes(clientDataJSON);
    const authenticatorDataBytes = decodeBase64Url(reply.authenticatorData);
    const signatureBytes = decodeBase64Url(reply.signature);
    const userHandleBytes = reply.userHandle ? decodeBase64Url(reply.userHandle) : null;

    const response = {
      clientDataJSON: clientDataBytes.buffer,
      authenticatorData: authenticatorDataBytes.buffer,
      signature: signatureBytes.buffer,
      userHandle: userHandleBytes ? userHandleBytes.buffer : null,
    };

    return {
      id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults() {
        return {};
      },
      toJSON() {
        const resJson = {
          clientDataJSON: encodeBase64Url(clientDataBytes),
          authenticatorData: String(reply.authenticatorData || ""),
          signature: String(reply.signature || ""),
        };
        if (reply.userHandle) {
          resJson.userHandle = String(reply.userHandle);
        }
        return {
          id,
          rawId: id,
          type: "public-key",
          authenticatorAttachment: "platform",
          clientExtensionResults: {},
          response: resJson,
        };
      },
    };
  }

  function buildAttestationCredential(reply, clientDataJSON) {
    const id = String(reply.credentialId || "");
    const rawId = decodeBase64Url(id).buffer;
    const clientDataBytes = utf8ToBytes(clientDataJSON);
    const attestationBytes = decodeBase64Url(reply.attestationObject);
    const authenticatorDataBytes = decodeBase64Url(reply.authenticatorData);
    const publicKeyBytes = decodeBase64Url(reply.publicKey);
    const publicKeyAlgorithm = Number.isInteger(reply.publicKeyAlgorithm) ? reply.publicKeyAlgorithm : -7;
    const transports = Array.isArray(reply.transports) && reply.transports.length > 0
      ? [...reply.transports]
      : ["internal", "hybrid"];

    const response = {
      clientDataJSON: clientDataBytes.buffer,
      attestationObject: attestationBytes.buffer,
      getTransports() {
        return [...transports];
      },
      getAuthenticatorData() {
        return authenticatorDataBytes.buffer.slice(0);
      },
      getPublicKey() {
        return publicKeyBytes.buffer.slice(0);
      },
      getPublicKeyAlgorithm() {
        return publicKeyAlgorithm;
      },
    };

    return {
      id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults() {
        return {};
      },
      toJSON() {
        return {
          id,
          rawId: id,
          type: "public-key",
          authenticatorAttachment: "platform",
          clientExtensionResults: {},
          response: {
            clientDataJSON: encodeBase64Url(clientDataBytes),
            attestationObject: String(reply.attestationObject || ""),
            authenticatorData: String(reply.authenticatorData || ""),
            publicKey: String(reply.publicKey || ""),
            publicKeyAlgorithm,
            transports: [...transports],
          },
        };
      },
    };
  }

  function installWebAuthnBridge(win = globalThis.window) {
    if (!win || !win.navigator || !win.navigator.credentials) return { installed: false, reason: "no_credentials_api" };
    if (win !== win.top) return { installed: false, reason: "subframe" };
    if (!win.isSecureContext || !isEligibleOrigin(win.location)) {
      return { installed: false, reason: "insecure_origin" };
    }

    const creds = win.navigator.credentials;
    if (typeof creds.get !== "function" || typeof creds.create !== "function") {
      return { installed: false, reason: "missing_methods" };
    }

    const origGet = creds.get.bind(creds);
    const origCreate = creds.create.bind(creds);
    const instanceNonce = randomHex(16);
    const pending = new Map();

    function onMessage(event) {
      if (!event || event.source !== win) return;
      if (event.origin !== win.location.origin) return;
      const data = event.data;
      if (!data || typeof data !== "object") return;
      if (data.channel !== CHANNEL || data.direction !== "isolated->main") return;
      if (data.nonce !== instanceNonce) return;
      if (typeof data.requestId !== "string" || !pending.has(data.requestId)) return;

      const entry = pending.get(data.requestId);
      if (data.ack === true) {
        clearTimeout(entry.timer);
        entry.timer = setTimeout(() => {
          pending.delete(data.requestId);
          entry.resolve({ fallback: true, reason: "prompt_timeout" });
        }, PROMPT_TIMEOUT_MS);
        return;
      }

      pending.delete(data.requestId);
      clearTimeout(entry.timer);
      entry.resolve(data);
    }

    win.addEventListener("message", onMessage, false);

    function sendBridgeRequest(op, payload) {
      const requestId = `wa_${randomHex(12)}`;
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          pending.delete(requestId);
          resolve({ fallback: true, reason: "bridge_timeout" });
        }, HANDSHAKE_TIMEOUT_MS);
        pending.set(requestId, { resolve, timer });
        try {
          win.postMessage(
            {
              channel: CHANNEL,
              direction: "main->isolated",
              nonce: instanceNonce,
              requestId,
              op,
              ...payload,
            },
            win.location.origin,
          );
        } catch {
          clearTimeout(timer);
          pending.delete(requestId);
          resolve({ fallback: true, reason: "post_message_failed" });
        }
      });
    }

    creds.get = async function clavigerCredentialsGet(options) {
      if (
        win !== win.top ||
        !win.isSecureContext ||
        !options ||
        typeof options !== "object" ||
        !options.publicKey ||
        typeof options.publicKey !== "object" ||
        options.mediation === "conditional"
      ) {
        return origGet(options);
      }

      const pk = options.publicKey;
      const rpId = String(pk.rpId || win.location.hostname || "").trim().toLowerCase();
      if (!isValidRpIdForHost(rpId, win.location.hostname)) {
        return origGet(options);
      }
      const challengeB64 = encodeBase64Url(pk.challenge);
      if (!challengeB64) {
        return origGet(options);
      }

      const allowedCredentialIds = Array.isArray(pk.allowCredentials)
        ? pk.allowCredentials
            .filter((d) => d && (!d.type || d.type === "public-key") && d.id)
            .map((d) => encodeBase64Url(d.id))
            .filter(Boolean)
        : [];

      const clientDataJSON = JSON.stringify({
        type: "webauthn.get",
        challenge: challengeB64,
        origin: win.location.origin,
        crossOrigin: false,
      });

      const reply = await sendBridgeRequest("webauthn.get", {
        origin: win.location.origin,
        rpId,
        allowedCredentialIds,
        clientDataJSON,
      });

      if (!reply || reply.fallback || !reply.ok || !reply.credentialId || !reply.authenticatorData || !reply.signature) {
        return origGet(options);
      }
      return buildAssertionCredential(reply, clientDataJSON);
    };

    creds.create = async function clavigerCredentialsCreate(options) {
      if (
        win !== win.top ||
        !win.isSecureContext ||
        !options ||
        typeof options !== "object" ||
        !options.publicKey ||
        typeof options.publicKey !== "object"
      ) {
        return origCreate(options);
      }

      const pk = options.publicKey;
      if (pk.authenticatorSelection?.authenticatorAttachment === "cross-platform") {
        return origCreate(options);
      }
      if (!supportsEs256(pk.pubKeyCredParams)) {
        return origCreate(options);
      }
      const rpId = String(pk.rp?.id || win.location.hostname || "").trim().toLowerCase();
      if (!isValidRpIdForHost(rpId, win.location.hostname)) {
        return origCreate(options);
      }
      const challengeB64 = encodeBase64Url(pk.challenge);
      const userHandle = encodeBase64Url(pk.user?.id);
      const userName = String(pk.user?.name || "").trim();
      const userDisplayName = String(pk.user?.displayName || userName).trim();
      if (!challengeB64 || !userHandle || !userName) {
        return origCreate(options);
      }

      const excludedCredentialIds = Array.isArray(pk.excludeCredentials)
        ? pk.excludeCredentials
            .filter((d) => d && (!d.type || d.type === "public-key") && d.id)
            .map((d) => encodeBase64Url(d.id))
            .filter(Boolean)
        : [];

      const clientDataJSON = JSON.stringify({
        type: "webauthn.create",
        challenge: challengeB64,
        origin: win.location.origin,
        crossOrigin: false,
      });

      const reply = await sendBridgeRequest("webauthn.create", {
        origin: win.location.origin,
        rpId,
        rpName: String(pk.rp?.name || rpId),
        userHandle,
        userName,
        userDisplayName,
        excludedCredentialIds,
        clientDataJSON,
      });

      if (
        !reply ||
        reply.fallback ||
        !reply.ok ||
        !reply.credentialId ||
        !reply.attestationObject ||
        !reply.authenticatorData ||
        !reply.publicKey
      ) {
        return origCreate(options);
      }
      return buildAttestationCredential(reply, clientDataJSON);
    };

    return {
      installed: true,
      teardown() {
        win.removeEventListener("message", onMessage, false);
        creds.get = origGet;
        creds.create = origCreate;
        for (const [, entry] of pending) {
          clearTimeout(entry.timer);
          entry.resolve({ fallback: true, reason: "teardown" });
        }
        pending.clear();
      },
    };
  }

  if (typeof globalThis.__CLAVIGER_WEBAUTHN_TEST_HOOK__ === "function") {
    globalThis.__CLAVIGER_WEBAUTHN_TEST_HOOK__({
      CHANNEL,
      installWebAuthnBridge,
      isValidRpIdForHost,
      supportsEs256,
      encodeBase64Url,
      decodeBase64Url,
      buildAssertionCredential,
      buildAttestationCredential,
    });
  } else if (typeof window !== "undefined") {
    installWebAuthnBridge(window);
  }
})();
