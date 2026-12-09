/**
 * Claviger MV3 Service Worker — Native Messaging Bridge (`pro.claviger.native_host`)
 *
 * Security invariant: ZERO secrets cached on disk or in chrome.storage.
 * Every vault query/fill/unlock/save is relayed live over Native Messaging
 * to Claviger.app with strict origin and frame verification.
 */

import { normalizeAllowedOrigin, verifyFrameContext } from "./origin.js";
import { SaveOfferManager } from "./save-offer.js";

export const NATIVE_HOST_NAME = "pro.claviger.native_host";
const RPC_TIMEOUT_MS = 15_000;

let nativePort = null;
let nextRequestId = 1;
const pendingRequests = new Map();
let vaultState = {
  connected: false,
  phase: "locked",
  touchIDEnrolled: true,
  pinEnrolled: false,
  pinLength: null,
  vaultLabel: "",
  error: null,
};

export function normalizePinLength(value) {
  const n = Number(value);
  return n === 4 || n === 6 ? n : null;
}

export function validatePinSecret(secret, pinLength = null) {
  const str = String(secret ?? "");
  const expected = normalizePinLength(pinLength);
  if (expected !== null) {
    if (!new RegExp(`^\\d{${expected}}$`).test(str)) {
      return { ok: false, error: `Enter a ${expected}-digit numeric PIN.` };
    }
    return { ok: true, pin: str };
  }
  if (!/^\d{4}$|^\d{6}$/.test(str)) {
    return { ok: false, error: "Enter a 4- or 6-digit numeric PIN." };
  }
  return { ok: true, pin: str };
}

const badgeAdapter = {
  setBadgeText: (details) => (typeof chrome !== "undefined" ? chrome.action?.setBadgeText?.(details) : undefined),
  setBadgeBackgroundColor: (details) =>
    typeof chrome !== "undefined" ? chrome.action?.setBadgeBackgroundColor?.(details) : undefined,
};

const saveOffers = new SaveOfferManager(badgeAdapter);
// Session-only, non-secret item & folder metadata caches (id/name/username/host/hasTOTP/reprompt).
// Never stores passwords or TOTP secrets, and clears immediately on lock or disconnect.
const knownVaultItems = new Map();
const knownVaultFolders = new Map();
const tabTopDocumentIds = new Map();
const OFFSCREEN_CLIPBOARD_URL = "popup.html?offscreen=1";
const CLIPBOARD_CLEAR_ALARM = "claviger:clearClipboard";
const CLIPBOARD_STATE_SESSION_KEY = "claviger:clipboardState";
const MAX_CLIPBOARD_CLEAR_RETRIES = 3;
const CLIPBOARD_RETRY_DELAY_MS = 5_000;
let clipboardClearTimer = null;
let clipboardState = { digest: "", priorDigest: "", generation: 0, retries: 0 };
let clipboardStateQueue = Promise.resolve();

function enqueueClipboardOp(fn) {
  const run = clipboardStateQueue.then(fn, fn);
  clipboardStateQueue = run.catch(() => {});
  return run;
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text ?? ""));
  const hashBuffer = await globalThis.crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function loadClipboardState() {
  if (typeof chrome !== "undefined" && chrome.storage?.session?.get) {
    try {
      const res = await chrome.storage.session.get(CLIPBOARD_STATE_SESSION_KEY);
      const stored = res?.[CLIPBOARD_STATE_SESSION_KEY];
      if (stored && typeof stored === "object") {
        const storedGen = Number(stored.generation);
        const storedRetries = Number(stored.retries);
        const storedDigest = typeof stored.digest === "string" ? stored.digest : "";
        const storedPriorDigest = typeof stored.priorDigest === "string" ? stored.priorDigest : "";
        if (Number.isInteger(storedGen) && storedGen >= clipboardState.generation) {
          clipboardState = {
            digest: storedDigest,
            priorDigest: storedPriorDigest,
            generation: storedGen,
            retries: Number.isInteger(storedRetries) && storedRetries >= 0 ? storedRetries : 0,
          };
        }
      }
    } catch {
      // Ignore session storage read errors
    }
  }
  return { ...clipboardState };
}

async function saveClipboardState(nextState) {
  const nextGen = Number(nextState?.generation);
  const nextRetries = Number(nextState?.retries);
  const next = {
    digest: typeof nextState?.digest === "string" ? nextState.digest : "",
    priorDigest: typeof nextState?.priorDigest === "string" ? nextState.priorDigest : "",
    generation: Number.isInteger(nextGen) && nextGen >= 0 ? nextGen : clipboardState.generation,
    retries: Number.isInteger(nextRetries) && nextRetries >= 0 ? nextRetries : 0,
  };
  if (typeof chrome !== "undefined" && chrome.storage?.session?.set) {
    await chrome.storage.session.set({
      [CLIPBOARD_STATE_SESSION_KEY]: { ...next },
    });
  }
  clipboardState = next;
  return { ...clipboardState };
}

async function getTopFrameBinding(tabId) {
  if (tabId === undefined || tabId === null) {
    return { origin: null, url: null, documentId: null };
  }
  if (typeof chrome !== "undefined" && typeof chrome.webNavigation?.getFrame === "function") {
    try {
      const frame = await chrome.webNavigation.getFrame({ tabId, frameId: 0 });
      const url = typeof frame?.url === "string" && frame.url ? frame.url : null;
      const origin = normalizeAllowedOrigin(url || "");
      const documentId =
        typeof frame?.documentId === "string" && frame.documentId ? frame.documentId : null;
      if (documentId) {
        tabTopDocumentIds.set(tabId, documentId);
      }
      return { origin, url, documentId };
    } catch {
      // Ignore webNavigation errors (e.g. restricted or closed tab)
    }
  }
  return { origin: null, url: null, documentId: null };
}

async function _clearClipboardViaOffscreen({ allowRetry = true } = {}) {
  const state = await loadClipboardState();
  const expectedDigest = state.digest;
  const priorDigest = state.priorDigest || "";
  const targetGeneration = state.generation;
  const expectedDigests = [expectedDigest, priorDigest].filter(Boolean);
  if (expectedDigests.length === 0) {
    if (state.retries !== 0) {
      try {
        await saveClipboardState({ digest: "", priorDigest: "", generation: targetGeneration, retries: 0 });
      } catch {
        // Ignore storage error when already empty
      }
    }
    return true;
  }
  let cleared = false;
  if (typeof chrome !== "undefined" && chrome.offscreen?.createDocument) {
    try {
      const hasDoc = typeof chrome.offscreen.hasDocument === "function"
        ? await chrome.offscreen.hasDocument()
        : false;
      if (!hasDoc) {
        await chrome.offscreen.createDocument({
          url: OFFSCREEN_CLIPBOARD_URL,
          reasons: ["CLIPBOARD"],
          justification: "Auto-clear copied secret from clipboard after timeout or vault lock",
        });
      }
      const res = await chrome.runtime.sendMessage({
        type: "offscreen:clearClipboard",
        expectedDigest,
        priorDigest,
      });
      cleared = Boolean(res?.ok);
    } catch {
      cleared = false;
    } finally {
      try {
        await chrome.offscreen.closeDocument?.();
      } catch {
        // Ignore if already closed
      }
    }
  } else {
    try {
      if (
        typeof globalThis.navigator?.clipboard?.readText === "function" &&
        typeof globalThis.navigator?.clipboard?.writeText === "function"
      ) {
        const current = await globalThis.navigator.clipboard.readText();
        // P1-10: Require non-empty clipboard text evidence before retiring digest
        if (!current) {
          cleared = false;
        } else {
          const currentDigest = await sha256Hex(current);
          if (!expectedDigests.includes(currentDigest)) {
            cleared = true;
          } else {
            await globalThis.navigator.clipboard.writeText("");
            cleared = true;
          }
        }
      }
    } catch {
      cleared = false;
    }
  }
  // Never retire a newer copy's digest/alarm if generation advanced while clearing
  const latestState = await loadClipboardState();
  if (latestState.generation !== targetGeneration) {
    return false;
  }
  if (cleared) {
    await saveClipboardState({ digest: "", priorDigest: "", generation: targetGeneration, retries: 0 });
    return true;
  }
  // P1-11: Only rearm retry alarm AFTER persisting incremented retries; keep unresolved digest on failure
  if (allowRetry && latestState.retries < MAX_CLIPBOARD_CLEAR_RETRIES) {
    const nextRetries = latestState.retries + 1;
    try {
      await saveClipboardState({
        digest: expectedDigest,
        priorDigest,
        generation: targetGeneration,
        retries: nextRetries,
      });
    } catch {
      return false;
    }
    try {
      await _scheduleBackgroundClipboardClear(CLIPBOARD_RETRY_DELAY_MS, "", {
        isRetry: true,
        expectedDigest,
        generation: targetGeneration,
      });
    } catch {
      // Keep unresolved digest if alarm rearm fails
    }
  }
  // Never delete unresolved digest after retries are exhausted so subsequent lock/clear can still retry
  return false;
}

function clearClipboardViaOffscreen(opts) {
  return enqueueClipboardOp(() => _clearClipboardViaOffscreen(opts));
}

async function _scheduleBackgroundClipboardClear(
  ttlMs = 30_000,
  expected = "",
  { isRetry = false, expectedDigest = "", generation = null } = {},
) {
  let digest = String(expectedDigest || "");
  const state = await loadClipboardState();
  if (!isRetry) {
    if (!digest && expected) {
      digest = await sha256Hex(expected);
    }
    if (!digest) return;
    const priorDigest =
      state.digest && state.digest !== digest
        ? state.digest
        : state.priorDigest && state.priorDigest !== digest
          ? state.priorDigest
          : "";
    await saveClipboardState({
      priorDigest,
      digest,
      generation: state.generation + 1,
      retries: 0,
    });
  } else {
    if (generation !== null && state.generation !== generation) {
      return;
    }
    if (!digest) {
      digest = state.digest;
    }
  }
  if (!digest) return;
  const delay = Math.max(1000, Math.min(300_000, Number(ttlMs) || 30_000));
  if (typeof chrome !== "undefined" && chrome.alarms?.create) {
    await chrome.alarms.clear?.(CLIPBOARD_CLEAR_ALARM);
    await chrome.alarms.create(CLIPBOARD_CLEAR_ALARM, { when: Date.now() + delay });
    return;
  }
  if (clipboardClearTimer !== null) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  clipboardClearTimer = setTimeout(() => {
    clipboardClearTimer = null;
    void clearClipboardViaOffscreen({ allowRetry: true });
  }, delay);
}

function scheduleBackgroundClipboardClear(ttlMs, expected, opts) {
  return enqueueClipboardOp(() => _scheduleBackgroundClipboardClear(ttlMs, expected, opts));
}

async function _clearAndCancelBackgroundClipboardClear() {
  const state = await loadClipboardState();
  let hadPending = clipboardClearTimer !== null || Boolean(state.digest) || Boolean(state.priorDigest);
  if (clipboardClearTimer !== null) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  if (typeof chrome !== "undefined" && chrome.alarms?.clear) {
    try {
      const existing = typeof chrome.alarms.get === "function"
        ? await chrome.alarms.get(CLIPBOARD_CLEAR_ALARM)
        : null;
      const cleared = await chrome.alarms.clear(CLIPBOARD_CLEAR_ALARM);
      if (existing || cleared) hadPending = true;
    } catch {
      // Ignore alarm API errors
    }
  }
  if (hadPending) {
    // Keep unresolved digest and rearm bounded retry if immediate clear fails
    await _clearClipboardViaOffscreen({ allowRetry: true });
  }
}

function clearAndCancelBackgroundClipboardClear() {
  return enqueueClipboardOp(() => _clearAndCancelBackgroundClipboardClear());
}

function rememberVaultItems(items, fallbackOrigin = "") {
  if (!Array.isArray(items)) return;
  let fallbackHost = "";
  if (fallbackOrigin) {
    try {
      fallbackHost = new URL(fallbackOrigin).host;
    } catch {
      fallbackHost = "";
    }
  }
  for (const item of items) {
    if (!item?.id) continue;
    knownVaultItems.set(item.id, {
      id: item.id,
      name: item.name || item.username || "Login",
      username: item.username || "",
      host: item.host || fallbackHost,
      hasTOTP: Boolean(item.hasTOTP),
      reprompt: Boolean(item.reprompt),
    });
  }
}

function rememberVaultFolders(payload) {
  if (!payload || typeof payload !== "object") return;
  if (Array.isArray(payload.folders)) {
    for (const folder of payload.folders) {
      const id = typeof folder?.id === "string" ? folder.id.trim() : "";
      const name = typeof folder?.name === "string" ? folder.name.trim() : "";
      if (id && name) {
        knownVaultFolders.set(id, { id, name });
      }
    }
  }
  const items = Array.isArray(payload.items)
    ? payload.items
    : Array.isArray(payload.matches)
      ? payload.matches
      : Array.isArray(payload)
        ? payload
        : [];
  for (const item of items) {
    const id = typeof item?.folderId === "string" ? item.folderId.trim() : "";
    const name = typeof item?.folderName === "string" ? item.folderName.trim() : "";
    if (id && name) {
      knownVaultFolders.set(id, { id, name });
    }
  }
}

export function listKnownFolders() {
  return [...knownVaultFolders.values()].sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
  );
}

function listAllKnownItems() {
  return [...knownVaultItems.values()].sort((a, b) =>
    (a.name || "").localeCompare(b.name || "", undefined, { sensitivity: "base" }),
  );
}

function updateGlobalBadge() {
  if (typeof chrome === "undefined" || !chrome.action?.setBadgeText) return;
  if (!vaultState.connected || vaultState.phase !== "open") {
    void chrome.action.setBadgeText({ text: "🔒" });
    void chrome.action.setBadgeBackgroundColor({ color: "#334155" });
  } else {
    void chrome.action.setBadgeText({ text: "" });
  }
}

export function buildRpcRequest(id, method, params = {}) {
  return { id, method, params };
}

export function isValidRpIdForOrigin(rpId, origin) {
  const rp = String(rpId || "").trim().toLowerCase();
  if (!rp || /[\s/\\:?#@]/.test(rp)) return false;
  const normalized = normalizeAllowedOrigin(origin);
  if (!normalized) return false;
  let host;
  try {
    host = new URL(normalized).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (host === rp) return true;
  return rp.includes(".") && host.endsWith(`.${rp}`);
}

export function validatePasskeyClientData(clientDataJSON, expectedType, expectedOrigin) {
  if (typeof clientDataJSON !== "string" || !clientDataJSON.trim() || clientDataJSON.length > 16_384) {
    return { ok: false, error: "invalid_client_data" };
  }
  let parsed;
  try {
    parsed = JSON.parse(clientDataJSON);
  } catch {
    return { ok: false, error: "invalid_client_data_json" };
  }
  if (!parsed || typeof parsed !== "object") {
    return { ok: false, error: "invalid_client_data_json" };
  }
  if (parsed.type !== expectedType) {
    return { ok: false, error: "client_data_type_mismatch" };
  }
  const normalizedExpected = normalizeAllowedOrigin(expectedOrigin);
  const normalizedActual = normalizeAllowedOrigin(parsed.origin);
  if (!normalizedExpected || !normalizedActual || normalizedActual !== normalizedExpected) {
    return { ok: false, error: "client_data_origin_mismatch" };
  }
  if (typeof parsed.challenge !== "string" || !parsed.challenge.trim()) {
    return { ok: false, error: "missing_challenge" };
  }
  return { ok: true, parsed };
}

export function buildPasskeyRpcMessage(requestId, type, payload = {}) {
  return {
    type,
    requestId,
    ...payload,
  };
}

export function sendPasskeyNativeRpc(type, payload = {}) {
  const port = connectNativeHost();
  if (!port) {
    return Promise.reject(new Error(vaultState.error || "Claviger native host unavailable"));
  }
  const requestId = `pk_${nextRequestId++}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingRequests.delete(requestId);
      reject(new Error(`Native passkey RPC timeout: ${type}`));
    }, RPC_TIMEOUT_MS);
    pendingRequests.set(requestId, { resolve, reject, timer });
    try {
      port.postMessage(buildPasskeyRpcMessage(requestId, type, payload));
    } catch (err) {
      clearTimeout(timer);
      pendingRequests.delete(requestId);
      reject(err);
    }
  });
}

export function handleNativeMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  const responseId = msg.id ?? msg.requestId;
  if (responseId && pendingRequests.has(responseId)) {
    const entry = pendingRequests.get(responseId);
    pendingRequests.delete(responseId);
    clearTimeout(entry.timer);
    if (msg.error || msg.ok === false) {
      entry.reject(new Error(String(msg.error || "Native RPC error")));
    } else {
      entry.resolve(msg.result ?? msg);
    }
    return;
  }

  const isStateEvent =
    (msg.type === "event" && (msg.event === "vault.stateChanged" || msg.event === "status_changed")) ||
    (!msg.type && msg.event === "status_changed");

  if (isStateEvent) {
    const nextPinEnrolled = Boolean(msg.pinEnrolled ?? vaultState.pinEnrolled);
    const nextPinLength =
      msg.pinLength !== undefined
        ? normalizePinLength(msg.pinLength)
        : nextPinEnrolled
          ? vaultState.pinLength
          : null;
    vaultState = {
      ...vaultState,
      connected: true,
      phase: msg.phase || (msg.unlocked ? "open" : "locked"),
      touchIDEnrolled: Boolean(msg.touchIDEnrolled ?? vaultState.touchIDEnrolled),
      pinEnrolled: nextPinEnrolled,
      pinLength: nextPinLength,
      vaultLabel: msg.vaultLabel ?? vaultState.vaultLabel ?? "",
      error: null,
    };
    if (vaultState.phase !== "open") {
      knownVaultItems.clear();
      knownVaultFolders.clear();
      void clearAndCancelBackgroundClipboardClear();
      void saveOffers.clearAll();
    }
    updateGlobalBadge();
  } else if (msg.type === "event" && msg.event === "host.unavailable") {
    vaultState = {
      ...vaultState,
      connected: false,
      phase: "locked",
      pinEnrolled: false,
      pinLength: null,
      error: msg.error || "Desktop app unavailable",
    };
    knownVaultItems.clear();
    knownVaultFolders.clear();
    void clearAndCancelBackgroundClipboardClear();
    updateGlobalBadge();
  }
}

function connectNativeHost() {
  if (nativePort) return nativePort;
  try {
    nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    vaultState.connected = true;
    vaultState.error = null;
    nativePort.onMessage.addListener(handleNativeMessage);
    nativePort.onDisconnect.addListener(() => {
      const errMsg = chrome.runtime.lastError?.message || "Native host disconnected";
      nativePort = null;
      vaultState = {
        ...vaultState,
        connected: false,
        phase: "locked",
        pinEnrolled: false,
        pinLength: null,
        error: errMsg,
      };
      for (const [, entry] of pendingRequests) {
        clearTimeout(entry.timer);
        entry.reject(new Error(errMsg));
      }
      pendingRequests.clear();
      knownVaultItems.clear();
      knownVaultFolders.clear();
      void clearAndCancelBackgroundClipboardClear();
      void saveOffers.clearAll();
      updateGlobalBadge();
    });
    void sendNativeRpc("vault.status", {}).then((res) => {
      if (res && typeof res === "object") {
        const nextPinEnrolled = Boolean(res.pinEnrolled);
        const nextPinLength =
          nextPinEnrolled && res.pinLength !== undefined
            ? normalizePinLength(res.pinLength)
            : null;
        vaultState = { ...vaultState, ...res, pinEnrolled: nextPinEnrolled, pinLength: nextPinLength, connected: true, error: null };
        rememberVaultFolders(res);
        updateGlobalBadge();
      }
    }).catch(() => {});
  } catch (err) {
    nativePort = null;
    vaultState = { ...vaultState, connected: false, error: err?.message || "Connect failed" };
  }
  return nativePort;
}

export function getVaultState() {
  return { ...vaultState };
}

export function sendNativeRpc(method, params = {}) {
  const port = connectNativeHost();
  if (!port) {
    return Promise.reject(new Error(vaultState.error || "Claviger native host unavailable"));
  }
  const id = `req_${nextRequestId++}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      reject(new Error(`Native RPC timeout: ${method}`));
    }, RPC_TIMEOUT_MS);
    pendingRequests.set(id, { resolve, reject, timer });
    try {
      port.postMessage(buildRpcRequest(id, method, params));
    } catch (err) {
      clearTimeout(timer);
      pendingRequests.delete(id);
      reject(err);
    }
  });
}

/** Relay active tab origin (never query/fragment) to macOS Claviger Quick Access. */
async function relayActiveTabOrigin(tab) {
  if (!tab?.url) return;
  const origin = normalizeAllowedOrigin(tab.url);
  if (!origin) return;
  try {
    await sendNativeRpc("quickAccess.activeTabChanged", {
      tabId: tab.id,
      origin,
      title: tab.title || "",
    });
  } catch {
    // Non-fatal if Claviger.app is not running yet
  }
}

export async function handleRuntimeMessage(msg, sender = {}) {
  if (!msg || typeof msg.type !== "string") return { ok: false, error: "invalid_message" };

  // Content-script messages require strict origin & iframe validation
  if (sender.tab) {
    const check = verifyFrameContext({
      frameId: sender.frameId ?? 0,
      frameUrl: sender.url || sender.tab.url || "",
      topUrl: sender.tab.url || "",
    });
    if (!check.allowed) {
      return { ok: false, error: check.reason };
    }
    const tabId = sender.tab.id;
    if ((sender.frameId ?? 0) === 0 && sender.documentId && tabId !== undefined) {
      tabTopDocumentIds.set(tabId, sender.documentId);
    }

    switch (msg.type) {
      case "claviger:queryOrigin": {
        try {
          const res = await sendNativeRpc("vault.queryOrigin", { origin: check.origin, url: sender.url || check.origin });
          const items = res?.items || res?.matches || [];
          if (vaultState.phase === "open") {
            rememberVaultItems(items, check.origin);
            rememberVaultFolders(res);
          }
          return { ok: true, state: vaultState, items };
        } catch (err) {
          return { ok: true, state: { ...vaultState, connected: false, error: err.message }, items: [] };
        }
      }
      case "claviger:queryCategory": {
        const category = msg.category === "card" ? "card" : msg.category === "identity" ? "identity" : "";
        if (!category) {
          return { ok: false, error: "invalid_category", items: [] };
        }
        if (vaultState.phase !== "open") {
          return { ok: true, state: vaultState, items: [] };
        }
        try {
          const res = await sendNativeRpc("vault.search", {
            query: category === "card" ? "type:card" : "type:identity",
            origin: check.origin,
            limit: 25,
          });
          const items = res?.items || res?.matches || [];
          rememberVaultFolders(res);
          return { ok: true, state: vaultState, items };
        } catch (err) {
          return { ok: true, state: { ...vaultState, connected: false, error: err.message }, items: [] };
        }
      }
      case "claviger:listFolders": {
        if (vaultState.phase === "open" && knownVaultFolders.size === 0) {
          try {
            const st = await sendNativeRpc("vault.status", {});
            rememberVaultFolders(st);
          } catch {
            // Non-fatal
          }
        }
        return { ok: true, folders: listKnownFolders() };
      }
      case "claviger:resolveFill": {
        const res = await sendNativeRpc("vault.resolveFill", {
          itemId: msg.itemId,
          origin: check.origin,
          url: sender.url || check.origin,
          userAction: msg.userAction || "fill",
        });
        return { ok: true, secret: res };
      }
      case "claviger:getTotp": {
        const res = await sendNativeRpc("vault.totp", {
          itemId: msg.itemId,
          origin: check.origin,
          url: sender.url || check.origin,
        });
        return { ok: true, totp: res };
      }
      case "claviger:generatePassword": {
        const res = await sendNativeRpc("vault.generatePassword", { mode: msg.mode || "password" });
        return { ok: true, password: res?.password || "" };
      }
      case "claviger:unlockTouchID": {
        const res = await sendNativeRpc("vault.unlock", { method: "touchID" });
        vaultState = { ...vaultState, phase: res?.phase || "open", connected: true, error: null };
        updateGlobalBadge();
        return { ok: true, state: vaultState };
      }
      case "claviger:stepOneUsername": {
        saveOffers.rememberStepOneUsername(tabId, check.origin, msg.username);
        return { ok: true };
      }
      case "claviger:reportSubmit": {
        let existing = [];
        try {
          const q = await sendNativeRpc("vault.queryOrigin", { origin: check.origin, url: sender.url || check.origin });
          existing = q?.items || q?.matches || [];
          rememberVaultFolders(q);
        } catch {
          // Allow arming save offer even if query fails
        }
        if (knownVaultFolders.size === 0) {
          try {
            const st = await sendNativeRpc("vault.status", {});
            rememberVaultFolders(st);
          } catch {
            // Non-fatal
          }
        }
        const offer = await saveOffers.armFromSubmission(tabId, msg.capture, existing, sender);
        return { ok: true, offer, folders: listKnownFolders() };
      }
      case "claviger:commitSaveOffer": {
        const overrides = {};
        if (typeof msg.name === "string") overrides.name = msg.name;
        if (Object.prototype.hasOwnProperty.call(msg, "folderId")) overrides.folderId = msg.folderId;
        const saved = await saveOffers.commit(
          tabId,
          {
            createLogin: (p) => sendNativeRpc("vault.saveLogin", p),
            updateLoginPassword: (p) => sendNativeRpc("vault.updatePassword", p),
          },
          msg.offerId ?? null,
          overrides,
        );
        if (!saved) {
          return { ok: false, error: "Save offer expired or superseded" };
        }
        return { ok: true, saved };
      }
      case "claviger:dismissSaveOffer": {
        await saveOffers.clearTab(tabId);
        return { ok: true };
      }
      case "claviger:passkeyQuery": {
        if ((sender.frameId ?? 0) !== 0) {
          return { ok: false, error: "top_frame_required", candidates: [] };
        }
        const rpId = String(msg.rpId || "").trim().toLowerCase();
        if (!isValidRpIdForOrigin(rpId, check.origin)) {
          return { ok: false, error: "invalid_origin", candidates: [] };
        }
        const allowedCredentialIds = Array.isArray(msg.allowedCredentialIds)
          ? msg.allowedCredentialIds.filter((id) => typeof id === "string" && id.length > 0 && id.length <= 2048)
          : [];
        try {
          const res = await sendPasskeyNativeRpc("passkey_query", {
            origin: check.origin,
            rpId,
            allowedCredentialIds,
          });
          if (res?.ok === false) {
            return { ok: false, error: res.error || "locked", candidates: [] };
          }
          const candidates = Array.isArray(res?.candidates) ? res.candidates : [];
          return { ok: true, candidates };
        } catch (err) {
          return { ok: false, error: err?.message || "host_unavailable", candidates: [] };
        }
      }
      case "claviger:passkeyAssert": {
        if ((sender.frameId ?? 0) !== 0) {
          return { ok: false, error: "top_frame_required" };
        }
        const rpId = String(msg.rpId || "").trim().toLowerCase();
        if (!isValidRpIdForOrigin(rpId, check.origin)) {
          return { ok: false, error: "invalid_origin" };
        }
        const cdCheck = validatePasskeyClientData(msg.clientDataJSON, "webauthn.get", check.origin);
        if (!cdCheck.ok) {
          return { ok: false, error: cdCheck.error };
        }
        const itemId = String(msg.itemId || "").trim();
        const credentialId = String(msg.credentialId || "").trim();
        if (!itemId || !credentialId) {
          return { ok: false, error: "missing_credential_selection" };
        }
        const allowedCredentialIds = Array.isArray(msg.allowedCredentialIds)
          ? msg.allowedCredentialIds.filter((id) => typeof id === "string" && id.length > 0 && id.length <= 2048)
          : [];
        try {
          const res = await sendPasskeyNativeRpc("passkey_assert", {
            origin: check.origin,
            rpId,
            itemId,
            credentialId,
            allowedCredentialIds,
            clientDataJSON: msg.clientDataJSON,
          });
          if (!res || res.ok === false || !res.credentialId || !res.authenticatorData || !res.signature) {
            return { ok: false, error: res?.error || "assert_failed" };
          }
          return {
            ok: true,
            credentialId: res.credentialId,
            userHandle: res.userHandle ?? null,
            authenticatorData: res.authenticatorData,
            signature: res.signature,
          };
        } catch (err) {
          return { ok: false, error: err?.message || "host_unavailable" };
        }
      }
      case "claviger:passkeyCreate": {
        if ((sender.frameId ?? 0) !== 0) {
          return { ok: false, error: "top_frame_required" };
        }
        const rpId = String(msg.rpId || "").trim().toLowerCase();
        if (!isValidRpIdForOrigin(rpId, check.origin)) {
          return { ok: false, error: "invalid_origin" };
        }
        const cdCheck = validatePasskeyClientData(msg.clientDataJSON, "webauthn.create", check.origin);
        if (!cdCheck.ok) {
          return { ok: false, error: cdCheck.error };
        }
        const userHandle = String(msg.userHandle || "").trim();
        const userName = String(msg.userName || "").trim();
        if (!userHandle || !userName) {
          return { ok: false, error: "missing_user_info" };
        }
        const excludedCredentialIds = Array.isArray(msg.excludedCredentialIds)
          ? msg.excludedCredentialIds.filter((id) => typeof id === "string" && id.length > 0 && id.length <= 2048)
          : [];
        try {
          const payload = {
            origin: check.origin,
            rpId,
            rpName: String(msg.rpName || rpId),
            userHandle,
            userName,
            userDisplayName: String(msg.userDisplayName || userName),
            excludedCredentialIds,
            clientDataJSON: msg.clientDataJSON,
          };
          if (typeof msg.itemId === "string" && msg.itemId.trim()) {
            payload.itemId = msg.itemId.trim();
          }
          const res = await sendPasskeyNativeRpc("passkey_create", payload);
          if (!res || res.ok === false || !res.credentialId || !res.attestationObject || !res.authenticatorData || !res.publicKey) {
            return { ok: false, error: res?.error || "create_failed" };
          }
          return {
            ok: true,
            credentialId: res.credentialId,
            attestationObject: res.attestationObject,
            authenticatorData: res.authenticatorData,
            publicKey: res.publicKey,
            publicKeyAlgorithm: res.publicKeyAlgorithm ?? -7,
          };
        } catch (err) {
          return { ok: false, error: err?.message || "host_unavailable" };
        }
      }
      default:
        return { ok: false, error: "unknown_content_message" };
    }
  }

  // Popup messages
  switch (msg.type) {
    case "popup:init": {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const initialBinding =
        activeTab?.id !== undefined
          ? await getTopFrameBinding(activeTab.id)
          : { origin: null, documentId: null };
      const initialOrigin = initialBinding.origin;
      const initialDocumentId = initialBinding.documentId;
      let items = [];
      let searchItems = null;
      try {
        const st = await sendNativeRpc("vault.status", {});
        const nextPinEnrolled = Boolean(st?.pinEnrolled);
        const nextPinLength =
          nextPinEnrolled && st?.pinLength !== undefined
            ? normalizePinLength(st.pinLength)
            : null;
        vaultState = { ...vaultState, ...st, pinEnrolled: nextPinEnrolled, pinLength: nextPinLength, connected: true, error: null };
        rememberVaultFolders(st);
        if (vaultState.phase === "open") {
          if (initialOrigin) {
            const q = await sendNativeRpc("vault.queryOrigin", { origin: initialOrigin, url: activeTab.url });
            items = q?.items || q?.matches || [];
            rememberVaultItems(items, initialOrigin);
            rememberVaultFolders(q);
          }
          try {
            const s = await sendNativeRpc("vault.search", {
              query: "",
              origin: initialOrigin || undefined,
              tabTitle: activeTab?.title || undefined,
              limit: 50,
            });
            searchItems = s?.items || s?.matches || [];
            rememberVaultItems(searchItems);
            rememberVaultFolders(s);
          } catch {
            // Older desktop host without vault.search falls back to remembered items
          }
        } else {
          knownVaultItems.clear();
          knownVaultFolders.clear();
        }
      } catch (err) {
        vaultState = { ...vaultState, connected: false, error: err.message };
      }
      // P0-5: Recheck top-frame origin & documentId atomically after async RPCs
      let origin = initialOrigin;
      let documentId = initialDocumentId;
      if (activeTab?.id !== undefined) {
        const postBinding = await getTopFrameBinding(activeTab.id);
        if (
          !postBinding.origin ||
          postBinding.origin !== initialOrigin ||
          !postBinding.documentId ||
          postBinding.documentId !== initialDocumentId
        ) {
          origin = postBinding.origin;
          documentId = null;
          items = [];
        }
      }
      const pendingOffer = activeTab?.id !== undefined ? saveOffers.getSummary(activeTab.id) : null;
      return {
        ok: true,
        state: vaultState,
        origin,
        tabId: activeTab?.id ?? null,
        tabTitle: activeTab?.title ?? "",
        documentId,
        items,
        allItems: vaultState.phase === "open" ? (searchItems ?? listAllKnownItems()) : [],
        pendingOffer,
      };
    }
    case "popup:searchVault": {
      if (vaultState.phase !== "open") {
        return { ok: true, items: [], allItems: [] };
      }
      const rawQuery = String(msg.query ?? "").trim();
      const limit = Math.min(Math.max(Number(msg.limit) || 50, 1), 200);
      try {
        const q = await sendNativeRpc("vault.search", {
          query: rawQuery,
          origin: msg.origin || undefined,
          tabTitle: msg.tabTitle || undefined,
          limit,
        });
        const results = q?.items || q?.matches || [];
        rememberVaultItems(results);
        return { ok: true, items: results, allItems: results };
      } catch {
        const fallback = listAllKnownItems();
        return { ok: true, items: fallback, allItems: fallback };
      }
    }
    case "popup:unlockTouchID": {
      const res = await sendNativeRpc("vault.unlock", { method: "touchID" });
      vaultState = { ...vaultState, phase: res?.phase || "open", connected: true, error: null };
      updateGlobalBadge();
      return { ok: true, state: vaultState };
    }
    case "popup:unlockFallback": {
      const method = msg.method === "pin" ? "pin" : "password";
      const secret = String(msg.secret ?? "");
      if (method === "pin") {
        const pinCheck = validatePinSecret(secret, vaultState.pinLength);
        if (!pinCheck.ok) {
          return { ok: false, error: pinCheck.error, state: vaultState };
        }
      } else if (!secret) {
        return { ok: false, error: "Enter your master password." };
      }
      try {
        const res = await sendNativeRpc("vault.unlock", { method, password: secret });
        const nextPinEnrolled =
          res?.pinEnrolled !== undefined ? Boolean(res.pinEnrolled) : vaultState.pinEnrolled;
        const nextPinLength =
          res?.pinLength !== undefined
            ? normalizePinLength(res.pinLength)
            : nextPinEnrolled
              ? vaultState.pinLength
              : null;
        vaultState = {
          ...vaultState,
          phase: res?.phase || "open",
          pinEnrolled: nextPinEnrolled,
          pinLength: nextPinLength,
          connected: true,
          error: null,
        };
        updateGlobalBadge();
        return { ok: true, state: vaultState };
      } catch (err) {
        return {
          ok: false,
          error: err?.message || "Unlock failed. You can also unlock directly in Claviger Desktop.",
          state: vaultState,
        };
      }
    }
    case "popup:lock": {
      await sendNativeRpc("vault.lock", {});
      vaultState = { ...vaultState, phase: "locked" };
      knownVaultItems.clear();
      knownVaultFolders.clear();
      await clearAndCancelBackgroundClipboardClear();
      await saveOffers.clearAll();
      updateGlobalBadge();
      return { ok: true, state: vaultState };
    }
    case "popup:scheduleClipboardClear": {
      await scheduleBackgroundClipboardClear(msg.ttlMs, msg.expected, {
        expectedDigest: typeof msg.expectedDigest === "string" ? msg.expectedDigest : "",
      });
      return { ok: true };
    }
    case "popup:generatePassword": {
      const mode = msg.mode === "passphrase" ? "passphrase" : "password";
      try {
        const res = await sendNativeRpc("vault.generatePassword", { mode });
        return { ok: true, password: res?.password || "", mode };
      } catch (err) {
        return { ok: false, error: err?.message || "Could not generate password" };
      }
    }
    case "popup:fillGeneratedPassword": {
      const password = String(msg.password ?? "");
      if (!password || msg.tabId === undefined || msg.tabId === null) {
        return { ok: false, error: "No active tab to fill" };
      }
      const expectedOrigin = normalizeAllowedOrigin(msg.origin || "");
      if (!expectedOrigin) {
        return { ok: false, error: "Blocked: missing or unsafe expected origin" };
      }
      const popupDocumentId = typeof msg.documentId === "string" && msg.documentId.trim() ? msg.documentId : "";
      if (!popupDocumentId) {
        return { ok: false, error: "Blocked: missing top-frame documentId" };
      }
      const binding = await getTopFrameBinding(msg.tabId);
      if (!binding.origin || binding.origin !== expectedOrigin) {
        return { ok: false, error: "Blocked: tab origin mismatch" };
      }
      if (!binding.documentId || binding.documentId !== popupDocumentId) {
        return { ok: false, error: "Blocked: document changed or unverified before autofill" };
      }
      const targetOpts = { frameId: 0, documentId: popupDocumentId };
      const ack = await chrome.tabs.sendMessage(
        msg.tabId,
        {
          type: "claviger:applyFill",
          expectedOrigin,
          secret: { password, fillConfirm: true },
        },
        targetOpts,
      );
      if (ack?.ok !== true) {
        return { ok: false, error: ack?.error || "Blocked: content script did not confirm autofill" };
      }
      return { ok: true };
    }
    case "popup:fillInTab": {
      if (msg.tabId === undefined || msg.tabId === null) {
        return { ok: false, error: "No active tab to fill" };
      }
      const expectedOrigin = normalizeAllowedOrigin(msg.origin || "");
      const popupDocumentId = typeof msg.documentId === "string" && msg.documentId.trim() ? msg.documentId : "";
      if (!popupDocumentId) {
        return { ok: false, error: "Blocked: missing top-frame documentId" };
      }
      const preBinding = await getTopFrameBinding(msg.tabId);
      if (!preBinding.origin || !expectedOrigin || preBinding.origin !== expectedOrigin) {
        return { ok: false, error: "Blocked: tab origin mismatch" };
      }
      if (!preBinding.documentId || preBinding.documentId !== popupDocumentId) {
        return { ok: false, error: "Blocked: document changed or unverified before autofill" };
      }
      const secret = await sendNativeRpc("vault.resolveFill", {
        itemId: msg.itemId,
        origin: preBinding.origin,
        url: preBinding.url || preBinding.origin,
        userAction: "fill",
      });
      // Re-verify top-frame origin, URL & documentId atomically post-RPC to prevent navigation race
      const postBinding = await getTopFrameBinding(msg.tabId);
      if (!postBinding.origin || postBinding.origin !== expectedOrigin) {
        return { ok: false, error: "Blocked: tab navigated during autofill" };
      }
      if (preBinding.url && postBinding.url && postBinding.url !== preBinding.url) {
        return { ok: false, error: "Blocked: tab URL changed during autofill" };
      }
      if (!postBinding.documentId || postBinding.documentId !== popupDocumentId) {
        return { ok: false, error: "Blocked: document changed during autofill" };
      }
      const targetOpts = { frameId: 0, documentId: popupDocumentId };
      const ack = await chrome.tabs.sendMessage(
        msg.tabId,
        { type: "claviger:applyFill", expectedOrigin, expectedUrl: preBinding.url || null, secret },
        targetOpts,
      );
      if (ack?.ok !== true) {
        return { ok: false, error: ack?.error || "Blocked: content script did not confirm autofill" };
      }
      return { ok: true, totpCopied: Boolean(secret?.totpCopied) };
    }
    case "popup:copyField": {
      const originParam = msg.allowCrossOriginRead ? undefined : msg.origin;
      if (msg.userAction === "copyTOTP") {
        const res = await sendNativeRpc("vault.totp", {
          itemId: msg.itemId,
          ...(originParam ? { origin: originParam } : {}),
        });
        return { ok: true, value: res?.code || res?.totp || res?.value || "" };
      }
      const res = await sendNativeRpc("vault.resolveFill", {
        itemId: msg.itemId,
        ...(originParam ? { origin: originParam } : {}),
        userAction: msg.userAction,
      });
      if (msg.userAction === "copyUsername") {
        return { ok: true, value: res?.value || res?.username || "" };
      }
      if (msg.userAction === "copyPassword") {
        return { ok: true, value: res?.value || res?.password || "" };
      }
      return { ok: true, value: res?.value || res?.password || res?.totp || "" };
    }
    case "popup:commitSaveOffer": {
      const overrides = {};
      if (typeof msg.name === "string") overrides.name = msg.name;
      if (Object.prototype.hasOwnProperty.call(msg, "folderId")) overrides.folderId = msg.folderId;
      const saved = await saveOffers.commit(
        msg.tabId,
        {
          createLogin: (p) => sendNativeRpc("vault.saveLogin", p),
          updateLoginPassword: (p) => sendNativeRpc("vault.updatePassword", p),
        },
        msg.offerId ?? null,
        overrides,
      );
      if (!saved) {
        return { ok: false, error: "Save offer expired or superseded" };
      }
      return { ok: true, saved };
    }
    case "popup:dismissSaveOffer": {
      await saveOffers.clearTab(msg.tabId);
      return { ok: true };
    }
    default:
      return { ok: false, error: "unknown_popup_message" };
  }
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    void handleRuntimeMessage(msg, sender)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: err?.message || "internal_error" }));
    return true;
  });

  chrome.tabs?.onActivated?.addListener(async ({ tabId }) => {
    try {
      const tab = await chrome.tabs.get(tabId);
      void relayActiveTabOrigin(tab);
    } catch {}
  });

  chrome.tabs?.onUpdated?.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.url || changeInfo.status === "loading") {
      tabTopDocumentIds.delete(tabId);
    }
    if (changeInfo.url) {
      void saveOffers.clearTab(tabId);
      if (tab.active) void relayActiveTabOrigin(tab);
    }
  });

  chrome.tabs?.onRemoved?.addListener((tabId) => {
    tabTopDocumentIds.delete(tabId);
    void saveOffers.clearTab(tabId);
  });

  chrome.alarms?.onAlarm?.addListener((alarm) => {
    if (alarm?.name === CLIPBOARD_CLEAR_ALARM) {
      void clearClipboardViaOffscreen();
    }
  });

  chrome.commands?.onCommand?.addListener(async (command) => {
    if (command !== "autofill-login") return;
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined) {
      chrome.tabs.sendMessage(tab.id, { type: "claviger:triggerShortcut" }).catch(() => {});
    }
  });

  connectNativeHost();
}
