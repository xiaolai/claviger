/**
 * Claviger MV3 Service Worker — Native Messaging Bridge (`pro.claviger.native_host`)
 *
 * Security invariant: ZERO secrets cached on disk or in chrome.storage.
 * Every vault query/fill/unlock/save is relayed live over Native Messaging
 * to Claviger.app with strict origin and frame verification.
 */

import { getBaseDomain, normalizeAllowedOrigin, verifyFrameContext } from "./origin.js";
import { SaveOfferManager, WORKFLOW_TTL_MS } from "./save-offer.js";

export const NATIVE_HOST_NAME = "pro.claviger.native_host";
const RPC_TIMEOUT_MS = 15_000;

let nativePort = null;
let nextRequestId = 1;
let lastHostUnavailableError = null;
let lastFocusedNormalWindowId = null;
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

// Tab-scoped badge calls reject when the tab has been closed in the meantime
// (e.g. save offers for tabs still in memory). Swallow those rejections so
// they do not surface as uncaught promise errors in the popup console.
const swallowBadgeRejection = (result) => {
  if (result && typeof result.catch === "function") {
    return result.catch(() => undefined);
  }
  return result;
};

const badgeAdapter = {
  setBadgeText: (details) =>
    typeof chrome !== "undefined" ? swallowBadgeRejection(chrome.action?.setBadgeText?.(details)) : undefined,
  setBadgeBackgroundColor: (details) =>
    typeof chrome !== "undefined" ? swallowBadgeRejection(chrome.action?.setBadgeBackgroundColor?.(details)) : undefined,
};

const saveOffers = new SaveOfferManager(badgeAdapter);
// Session-only, non-secret item & folder metadata caches (id/name/username/host/hasTOTP/reprompt).
// Never stores passwords or TOTP secrets, and clears immediately on lock or disconnect.
const knownVaultItems = new Map();
const knownVaultFolders = new Map();
const tabTopDocumentIds = new Map();
// Strictly in-memory (zero chrome.storage) tab-scoped multi-step continuation & fill-digest maps.
// NEVER stores plaintext passwords or TOTP secrets.
const pendingMultiStepFlows = new Map();
const recentFillDigests = new Map();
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

function resolveFlowScope(rawUrlOrOrigin) {
  const origin = normalizeAllowedOrigin(rawUrlOrOrigin);
  if (!origin) return null;
  try {
    const hostname = new URL(origin).hostname;
    return { origin, baseDomain: getBaseDomain(hostname) };
  } catch {
    return null;
  }
}

function flowScopeMatches(scopeA, rawUrlOrOrigin) {
  if (!scopeA) return false;
  const scopeB = resolveFlowScope(rawUrlOrOrigin);
  if (!scopeB) return false;
  if (scopeA.baseDomain && scopeB.baseDomain) {
    return scopeA.baseDomain === scopeB.baseDomain;
  }
  return scopeA.origin === scopeB.origin;
}

export function clearMultiStepFlow(tabId) {
  const existing = pendingMultiStepFlows.get(tabId);
  if (existing?.timer) {
    clearTimeout(existing.timer);
  }
  pendingMultiStepFlows.delete(tabId);
}

export function clearAllMultiStepFlows() {
  for (const [, flow] of pendingMultiStepFlows) {
    if (flow?.timer) clearTimeout(flow.timer);
  }
  pendingMultiStepFlows.clear();
  recentFillDigests.clear();
}

export function handleTabUrlChanged(tabId, nextUrl) {
  const flow = pendingMultiStepFlows.get(tabId);
  if (flow && !flowScopeMatches(flow, nextUrl)) {
    clearMultiStepFlow(tabId);
    recentFillDigests.delete(tabId);
    return true;
  }
  return false;
}

export function getPendingMultiStepFlow(tabId) {
  const flow = pendingMultiStepFlows.get(tabId);
  if (!flow) return null;
  if (Date.now() >= flow.expiresAt) {
    clearMultiStepFlow(tabId);
    return null;
  }
  return {
    tabId: flow.tabId,
    baseDomain: flow.baseDomain,
    origin: flow.origin,
    itemId: flow.itemId,
    itemName: flow.itemName,
    username: flow.username,
    hasTotp: flow.hasTotp,
    stage: flow.stage,
    expiresAt: flow.expiresAt,
  };
}

function armMultiStepFlow(tabId, { origin, itemId, itemName = "", username = "", hasTotp = false, stage }) {
  if (tabId === undefined || tabId === null || !itemId || !stage) return null;
  const scope = resolveFlowScope(origin);
  if (!scope) return null;
  clearMultiStepFlow(tabId);
  const expiresAt = Date.now() + WORKFLOW_TTL_MS;
  const timer = setTimeout(() => {
    clearMultiStepFlow(tabId);
  }, WORKFLOW_TTL_MS);
  const record = {
    tabId,
    baseDomain: scope.baseDomain,
    origin: scope.origin,
    itemId: String(itemId),
    itemName: String(itemName || ""),
    username: String(username || ""),
    hasTotp: Boolean(hasTotp),
    stage,
    expiresAt,
    inFlight: false,
    otpAttemptedDocs: new Set(),
    timer,
  };
  pendingMultiStepFlows.set(tabId, record);
  return getPendingMultiStepFlow(tabId);
}

function refreshMultiStepFlowTimer(flow) {
  if (!flow) return;
  if (flow.timer) clearTimeout(flow.timer);
  flow.expiresAt = Date.now() + WORKFLOW_TTL_MS;
  flow.timer = setTimeout(() => {
    clearMultiStepFlow(flow.tabId);
  }, WORKFLOW_TTL_MS);
}

async function recordRecentFillDigest(tabId, origin, username, password) {
  if (tabId === undefined || tabId === null || !password) return;
  const scope = resolveFlowScope(origin);
  if (!scope) return;
  const normalizedUser = String(username || "").trim().toLowerCase();
  const digest = await sha256Hex(`${normalizedUser}\n${String(password)}`);
  recentFillDigests.set(tabId, {
    origin: scope.origin,
    baseDomain: scope.baseDomain,
    digest,
    expiresAt: Date.now() + WORKFLOW_TTL_MS,
  });
}

async function isRecentFillSubmission(tabId, origin, username, password) {
  const entry = recentFillDigests.get(tabId);
  if (!entry) return false;
  if (Date.now() > entry.expiresAt) {
    recentFillDigests.delete(tabId);
    return false;
  }
  if (!flowScopeMatches(entry, origin)) return false;
  if (!password) return false;
  const normalizedUser = String(username || "").trim().toLowerCase();
  const digest = await sha256Hex(`${normalizedUser}\n${String(password)}`);
  return digest === entry.digest;
}

async function resolveVerifiedTopOrigin(tabId, sender) {
  if (typeof chrome !== "undefined" && typeof chrome.webNavigation?.getFrame === "function") {
    const binding = await getTopFrameBinding(tabId);
    return binding;
  }
  const fallbackUrl = sender?.tab?.url || sender?.url || "";
  return {
    origin: normalizeAllowedOrigin(fallbackUrl),
    url: fallbackUrl || null,
    documentId: sender?.documentId || null,
  };
}

async function handleQuickAccessFillRequest(msg) {
  const requestId = typeof msg?.requestId === "string" ? msg.requestId : "";
  const tabId = msg?.tabId;
  const itemId = typeof msg?.itemId === "string" ? msg.itemId : "";
  const expectedOrigin = normalizeAllowedOrigin(msg?.origin || "");

  const report = async (payload) => {
    if (!requestId) return;
    try {
      await sendNativeRpc("quickAccess.fillResult", {
        requestId,
        fillRequestId: requestId,
        ...payload,
      });
    } catch {
      // Non-fatal if desktop host already timed out and fell back to AX
    }
  };

  if (vaultState.phase !== "open" || tabId === undefined || tabId === null || !itemId || !expectedOrigin) {
    await report({ ok: false, filledCount: 0, totpCopied: false, error: "invalid_quick_access_fill_request" });
    return;
  }

  try {
    const preBinding = await getTopFrameBinding(tabId);
    const verifiedPreOrigin = preBinding.origin || normalizeAllowedOrigin((await chrome.tabs?.get?.(tabId))?.url || "");
    if (!verifiedPreOrigin || verifiedPreOrigin !== expectedOrigin) {
      await report({ ok: false, filledCount: 0, totpCopied: false, error: "origin_mismatch" });
      return;
    }
    if (!preBinding.documentId) {
      await report({ ok: false, filledCount: 0, totpCopied: false, error: "missing_document_id" });
      return;
    }

    const secret = await sendNativeRpc("vault.resolveFill", {
      itemId,
      origin: verifiedPreOrigin,
      url: preBinding.url || verifiedPreOrigin,
      userAction: "fill",
    });

    const postBinding = await getTopFrameBinding(tabId);
    const verifiedPostOrigin = postBinding.origin || normalizeAllowedOrigin((await chrome.tabs?.get?.(tabId))?.url || "");
    if (!verifiedPostOrigin || verifiedPostOrigin !== expectedOrigin) {
      await report({ ok: false, filledCount: 0, totpCopied: false, error: "tab_navigated" });
      return;
    }
    if (preBinding.url && postBinding.url && postBinding.url !== preBinding.url) {
      await report({ ok: false, filledCount: 0, totpCopied: false, error: "tab_url_changed" });
      return;
    }
    if (!postBinding.documentId || postBinding.documentId !== preBinding.documentId) {
      await report({ ok: false, filledCount: 0, totpCopied: false, error: "document_changed" });
      return;
    }

    // Quick Access is triggered by the desktop host rather than a Chrome user gesture, so
    // executeScript only succeeds if activeTab was previously granted on this tab; otherwise
    // Chrome rejects injection and quickAccess.fillResult reports ok: false for AX fallback.
    const ack = await sendTopFrameMessageWithInject(
      tabId,
      { type: "claviger:applyFill", expectedOrigin, expectedUrl: preBinding.url || null, secret },
      {
        expectedOrigin,
        expectedUrl: preBinding.url || null,
        expectedDocumentId: preBinding.documentId,
      },
    );
    if (ack?.ok !== true) {
      await report({
        ok: false,
        filledCount: 0,
        totpCopied: false,
        error: ack?.error || "no_fields_filled",
      });
      return;
    }

    await armFlowAfterApplyFill(tabId, expectedOrigin, itemId, secret, ack);
    await report({
      ok: true,
      filledCount: Number(ack.filledCount) || 1,
      totpCopied: Boolean(secret?.totpCopied),
      error: null,
    });
  } catch (err) {
    await report({
      ok: false,
      filledCount: 0,
      totpCopied: false,
      error: err?.message || "quick_access_fill_failed",
    });
  }
}

async function armFlowAfterApplyFill(tabId, origin, itemId, secret, ack) {
  const meta = knownVaultItems.get(itemId);
  const itemName = meta?.name || secret?.name || "";
  const username = secret?.username || meta?.username || "";
  const hasTotp = Boolean(meta?.hasTOTP || secret?.totp || secret?.totpCopied);

  if (ack?.filledPassword && secret?.password) {
    if (username) {
      saveOffers.rememberStepOneUsername(tabId, origin, username);
    }
    await recordRecentFillDigest(tabId, origin, username, secret.password);
    if (hasTotp) {
      armMultiStepFlow(tabId, {
        origin,
        itemId,
        itemName,
        username,
        hasTotp: true,
        stage: "awaiting_otp",
      });
    } else {
      clearMultiStepFlow(tabId);
    }
  } else if (ack?.filledUsername && !ack?.hasPasswordField) {
    if (username) {
      saveOffers.rememberStepOneUsername(tabId, origin, username);
    }
    armMultiStepFlow(tabId, {
      origin,
      itemId,
      itemName,
      username,
      hasTotp,
      stage: "awaiting_password",
    });
  }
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
    swallowBadgeRejection(chrome.action.setBadgeText({ text: "🔒" }));
    swallowBadgeRejection(chrome.action.setBadgeBackgroundColor({ color: "#334155" }));
  } else {
    swallowBadgeRejection(chrome.action.setBadgeText({ text: "" }));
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
      clearAllMultiStepFlows();
      void clearAndCancelBackgroundClipboardClear();
      void saveOffers.clearAll();
    }
    updateGlobalBadge();
  } else if (msg.type === "event" && msg.event === "quickAccess.fillRequested") {
    void handleQuickAccessFillRequest(msg);
  } else if (msg.type === "event" && msg.event === "host.unavailable") {
    lastHostUnavailableError = msg.error || "Desktop app unavailable";
    vaultState = {
      ...vaultState,
      connected: false,
      phase: "locked",
      pinEnrolled: false,
      pinLength: null,
      error: lastHostUnavailableError,
    };
    knownVaultItems.clear();
    knownVaultFolders.clear();
    clearAllMultiStepFlows();
    void clearAndCancelBackgroundClipboardClear();
    updateGlobalBadge();
  }
}

function connectNativeHost() {
  if (nativePort) return nativePort;
  try {
    lastHostUnavailableError = null;
    nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    vaultState.connected = true;
    vaultState.error = null;
    nativePort.onMessage.addListener(handleNativeMessage);
    nativePort.onDisconnect.addListener(() => {
      const errMsg =
        lastHostUnavailableError ||
        chrome.runtime.lastError?.message ||
        "Native host disconnected";
      lastHostUnavailableError = null;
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
      clearAllMultiStepFlows();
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

/**
 * Deliver a top-frame message to content.js, injecting content.js on demand if the tab
 * was opened before extension load/reload and has no receiving end yet.
 */
async function sendTopFrameMessageWithInject(tabId, message, { expectedOrigin, expectedUrl = null, expectedDocumentId = null }) {
  const targetOpts = expectedDocumentId
    ? { frameId: 0, documentId: expectedDocumentId }
    : { frameId: 0 };
  try {
    return await chrome.tabs.sendMessage(tabId, message, targetOpts);
  } catch (err) {
    const errText = String(err?.message || err || "");
    const noReceiver = /Receiving end does not exist|Could not establish connection/i.test(errText);
    if (!noReceiver || typeof chrome.scripting?.executeScript !== "function") {
      throw err;
    }
    const verifyBefore = await getTopFrameBinding(tabId);
    if (expectedOrigin && (!verifyBefore.origin || verifyBefore.origin !== expectedOrigin)) {
      return { ok: false, error: "Blocked: tab origin changed before content script injection" };
    }
    if (expectedDocumentId && (!verifyBefore.documentId || verifyBefore.documentId !== expectedDocumentId)) {
      return { ok: false, error: "Blocked: document changed before content script injection" };
    }
    if (expectedUrl && verifyBefore.url && verifyBefore.url !== expectedUrl) {
      return { ok: false, error: "Blocked: tab URL changed before content script injection" };
    }
    try {
      await chrome.scripting.executeScript({
        target: expectedDocumentId
          ? { tabId, documentIds: [expectedDocumentId] }
          : { tabId, frameIds: [0] },
        files: ["content.js"],
      });
    } catch (injectErr) {
      return {
        ok: false,
        error: injectErr?.message || "Blocked: activeTab or host permission required for content script injection",
      };
    }
    const verifyAfter = await getTopFrameBinding(tabId);
    if (expectedOrigin && (!verifyAfter.origin || verifyAfter.origin !== expectedOrigin)) {
      return { ok: false, error: "Blocked: tab origin changed during content script injection" };
    }
    if (expectedDocumentId && (!verifyAfter.documentId || verifyAfter.documentId !== expectedDocumentId)) {
      return { ok: false, error: "Blocked: document changed during content script injection" };
    }
    if (expectedUrl && verifyAfter.url && verifyAfter.url !== expectedUrl) {
      return { ok: false, error: "Blocked: tab URL changed during content script injection" };
    }
    return await chrome.tabs.sendMessage(tabId, message, targetOpts);
  }
}

async function resolveActiveTabForPopup() {
  const resolveTabBinding = async (tab) => {
    if (tab?.id === undefined) {
      return {
        resolvedOrigin: null,
        url: "",
        binding: { origin: null, url: null, documentId: null },
      };
    }
    const raw = await getTopFrameBinding(tab.id);
    const resolvedOrigin = raw.origin || normalizeAllowedOrigin(tab.url || "");
    const url = raw.url || tab.url || resolvedOrigin || "";
    return {
      resolvedOrigin,
      url,
      binding: resolvedOrigin
        ? { origin: resolvedOrigin, url, documentId: raw.documentId }
        : raw,
    };
  };

  // Query the focused window's active tab first so OAuth/SSO type:"popup"
  // windows resolve their own tab instead of hijacking a background normal window.
  let current;
  try {
    [current] = await chrome.tabs.query({ active: true, currentWindow: true });
  } catch {}

  const currentInfo = await resolveTabBinding(current);
  if (currentInfo.resolvedOrigin) {
    if (current?.windowId !== undefined && typeof chrome.windows?.get === "function") {
      try {
        const win = await chrome.windows.get(current.windowId).catch(() => null);
        if (win?.type === "normal") {
          lastFocusedNormalWindowId = win.id ?? current.windowId;
        }
      } catch {}
    }
    return { activeTab: current, initialBinding: currentInfo.binding };
  }

  // Only fall back to the last-focused normal window when the focused window is
  // DevTools, an extension page, or has no active tab — never let a restricted
  // tab (e.g. chrome://, about:blank) in a normal/popup window hijack another window.
  let focusedWindow = null;
  try {
    if (typeof chrome.windows?.getLastFocused === "function") {
      focusedWindow = await chrome.windows.getLastFocused().catch(() => null);
      if (focusedWindow?.type === "normal" && focusedWindow.id !== undefined) {
        lastFocusedNormalWindowId = focusedWindow.id;
      }
    }
  } catch {}

  const isDevToolsOrExtensionUrl = /^(?:devtools|chrome-extension|moz-extension):/i.test(currentInfo.url);
  const isDevToolsOrExtensionWindow =
    focusedWindow?.type === "devtools" || isDevToolsOrExtensionUrl;

  if (!current || isDevToolsOrExtensionWindow) {
    try {
      const normalWindows = [];
      if (typeof chrome.windows?.getAll === "function") {
        const allWins = await chrome.windows.getAll().catch(() => []);
        for (const win of allWins) {
          if (win?.type === "normal" && win.id !== undefined) {
            normalWindows.push(win);
          }
        }
      } else if (focusedWindow?.id !== undefined && focusedWindow.type !== "devtools") {
        normalWindows.push(focusedWindow);
      }

      let hint = focusedWindow;
      if (hint?.type !== "normal" && lastFocusedNormalWindowId === null && typeof chrome.windows?.getLastFocused === "function") {
        try {
          hint = await chrome.windows.getLastFocused({ windowTypes: ["normal"] }).catch(() => null);
        } catch {
          hint = null;
        }
      }
      const preferredNormalId = hint?.type === "normal" ? hint.id : lastFocusedNormalWindowId;

      normalWindows.sort(
        (a, b) =>
          (Number(Boolean(b.focused)) - Number(Boolean(a.focused))) ||
          (Number(b.id === preferredNormalId) - Number(a.id === preferredNormalId)),
      );
      let fallbackNormal = null;
      for (const normalWindow of normalWindows) {
        const [normalTab] = await chrome.tabs.query({ active: true, windowId: normalWindow.id });
        if (normalTab?.id === undefined) continue;
        const normalInfo = await resolveTabBinding(normalTab);
        if (normalInfo.resolvedOrigin) {
          return { activeTab: normalTab, initialBinding: normalInfo.binding };
        }
        if (!current && !fallbackNormal) {
          fallbackNormal = { activeTab: normalTab, initialBinding: normalInfo.binding };
        }
      }
      if (fallbackNormal) return fallbackNormal;
    } catch {}
  }

  return { activeTab: current || undefined, initialBinding: currentInfo.binding };
}

/** Relay active tab origin (never query/fragment) to macOS Claviger Quick Access. */
async function relayActiveTabOrigin(tab) {
  if (!tab) return;
  if (tab.windowId !== undefined && typeof chrome.windows?.getLastFocused === "function") {
    try {
      const focusedWin = await chrome.windows.getLastFocused().catch(() => null);
      if (focusedWin?.id !== undefined && focusedWin.id !== tab.windowId) {
        return;
      }
    } catch {}
  }
  let rawUrl = tab.url || "";
  if (!rawUrl && tab.id !== undefined) {
    const binding = await getTopFrameBinding(tab.id);
    rawUrl = binding.url || binding.origin || "";
  }
  if (!rawUrl) return;
  const origin = normalizeAllowedOrigin(rawUrl);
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
          const flow = getPendingMultiStepFlow(tabId);
          const activeMultiStepFlow = flow && flowScopeMatches(flow, check.origin) ? flow : null;
          return { ok: true, state: vaultState, items, activeMultiStepFlow };
        } catch (err) {
          return { ok: true, state: { ...vaultState, connected: false, error: err.message }, items: [], activeMultiStepFlow: null };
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
        const isUsernameOnly =
          msg.userAction === "fillUsername" ||
          (msg.fieldKind === "usernameStep" && msg.hasPasswordField === false);
        const effectiveAction = isUsernameOnly ? "fillUsername" : (msg.userAction || "fill");
        const res = await sendNativeRpc("vault.resolveFill", {
          itemId: msg.itemId,
          origin: check.origin,
          url: sender.url || check.origin,
          userAction: effectiveAction,
        });
        const meta = knownVaultItems.get(msg.itemId);
        const itemName = msg.itemName || meta?.name || res?.name || "";
        const resolvedUsername = res?.username || meta?.username || "";
        const hasTotp = Boolean(msg.hasTOTP || meta?.hasTOTP || res?.totp || res?.totpCopied);

        if (isUsernameOnly) {
          if (resolvedUsername) {
            saveOffers.rememberStepOneUsername(tabId, check.origin, resolvedUsername);
          }
          armMultiStepFlow(tabId, {
            origin: check.origin,
            itemId: msg.itemId,
            itemName,
            username: resolvedUsername,
            hasTotp,
            stage: "awaiting_password",
          });
          // Never expose password or prematurely copy TOTP on a username-only Step 1 fill
          const safeSecret = {
            ...res,
            username: resolvedUsername,
            password: "",
            totp: null,
            totpCopied: false,
          };
          return { ok: true, secret: safeSecret, stage: "awaiting_password" };
        }

        if (effectiveAction === "fill" && res?.password) {
          if (resolvedUsername) {
            saveOffers.rememberStepOneUsername(tabId, check.origin, resolvedUsername);
          }
          await recordRecentFillDigest(tabId, check.origin, resolvedUsername, res.password);
          if (hasTotp) {
            armMultiStepFlow(tabId, {
              origin: check.origin,
              itemId: msg.itemId,
              itemName,
              username: resolvedUsername,
              hasTotp: true,
              stage: "awaiting_otp",
            });
          } else {
            clearMultiStepFlow(tabId);
          }
        }
        return { ok: true, secret: res };
      }
      case "claviger:probeMultiStep": {
        if (vaultState.phase !== "open" || tabId === undefined || tabId === null) {
          return { ok: true, action: null };
        }
        const flow = pendingMultiStepFlows.get(tabId);
        if (!flow) {
          return { ok: true, action: null };
        }
        if (Date.now() >= flow.expiresAt) {
          clearMultiStepFlow(tabId);
          return { ok: true, action: null };
        }
        const preTop = await resolveVerifiedTopOrigin(tabId, sender);
        if (!preTop.origin || !flowScopeMatches(flow, preTop.origin) || !flowScopeMatches(flow, check.origin)) {
          clearMultiStepFlow(tabId);
          return { ok: true, action: null };
        }
        if (flow.inFlight) {
          return { ok: true, action: null };
        }

        if (flow.stage === "awaiting_password" && msg.hasEmptyPassword) {
          flow.inFlight = true;
          try {
            const res = await sendNativeRpc("vault.resolveFill", {
              itemId: flow.itemId,
              origin: check.origin,
              url: sender.url || check.origin,
              userAction: "fill",
            });
            const postTop = await resolveVerifiedTopOrigin(tabId, sender);
            if (
              vaultState.phase !== "open" ||
              pendingMultiStepFlows.get(tabId) !== flow ||
              !postTop.origin ||
              !flowScopeMatches(flow, postTop.origin) ||
              ((sender.frameId ?? 0) === 0 && preTop.documentId && postTop.documentId && postTop.documentId !== preTop.documentId)
            ) {
              clearMultiStepFlow(tabId);
              return { ok: true, action: null };
            }
            const resolvedUser = res?.username || flow.username || "";
            if (resolvedUser) {
              saveOffers.rememberStepOneUsername(tabId, check.origin, resolvedUser);
            }
            if (res?.password) {
              await recordRecentFillDigest(tabId, check.origin, resolvedUser, res.password);
            }
            flow.hasTotp = flow.hasTotp || Boolean(res?.totp || res?.totpCopied);
            if (flow.hasTotp) {
              flow.stage = "awaiting_otp";
              flow.origin = check.origin;
              refreshMultiStepFlowTimer(flow);
            } else {
              clearMultiStepFlow(tabId);
            }
            return {
              ok: true,
              action: "fillPassword",
              itemName: flow.itemName,
              secret: {
                username: resolvedUser,
                password: res?.password || "",
                totpCopied: Boolean(res?.totpCopied),
              },
            };
          } catch {
            return { ok: true, action: null };
          } finally {
            flow.inFlight = false;
          }
        }

        if (flow.stage === "awaiting_otp" && flow.hasTotp && msg.hasEmptyOtp) {
          const docKey = sender.documentId || sender.url || check.origin;
          if (flow.otpAttemptedDocs.has(docKey)) {
            return { ok: true, action: null };
          }
          flow.otpAttemptedDocs.add(docKey);
          flow.inFlight = true;
          try {
            const res = await sendNativeRpc("vault.totp", {
              itemId: flow.itemId,
              origin: check.origin,
              url: sender.url || check.origin,
            });
            const postTop = await resolveVerifiedTopOrigin(tabId, sender);
            if (
              vaultState.phase !== "open" ||
              pendingMultiStepFlows.get(tabId) !== flow ||
              !postTop.origin ||
              !flowScopeMatches(flow, postTop.origin) ||
              ((sender.frameId ?? 0) === 0 && preTop.documentId && postTop.documentId && postTop.documentId !== preTop.documentId)
            ) {
              clearMultiStepFlow(tabId);
              return { ok: true, action: null };
            }
            const code = String(res?.code || res?.totp || res?.value || "").trim();
            if (!code) {
              return { ok: true, action: null };
            }
            clearMultiStepFlow(tabId);
            return {
              ok: true,
              action: "fillOtp",
              itemName: flow.itemName,
              totp: code,
            };
          } catch {
            return { ok: true, action: null };
          } finally {
            flow.inFlight = false;
          }
        }

        return { ok: true, action: null };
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
        const effectiveUsername =
          (msg.capture?.username || "").trim() || saveOffers.getStepOneUsername(tabId, check.origin);
        if (await isRecentFillSubmission(tabId, check.origin, effectiveUsername, msg.capture?.password)) {
          return { ok: true, offer: null, suppressed: true, folders: listKnownFolders() };
        }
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
      const { activeTab, initialBinding } = await resolveActiveTabForPopup();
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
            const q = await sendNativeRpc("vault.queryOrigin", {
              origin: initialOrigin,
              url: initialBinding.url || activeTab?.url || initialOrigin,
            });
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
      clearAllMultiStepFlows();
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
      const expectedUrl = binding.url || null;
      let ack;
      try {
        ack = await sendTopFrameMessageWithInject(
          msg.tabId,
          {
            type: "claviger:applyFill",
            expectedOrigin,
            expectedUrl,
            secret: { password, fillConfirm: true },
          },
          { expectedOrigin, expectedUrl, expectedDocumentId: popupDocumentId },
        );
      } catch (err) {
        return { ok: false, error: err?.message || "Blocked: could not reach page content script" };
      }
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
      let ack;
      try {
        ack = await sendTopFrameMessageWithInject(
          msg.tabId,
          { type: "claviger:applyFill", expectedOrigin, expectedUrl: preBinding.url || null, secret },
          { expectedOrigin, expectedUrl: preBinding.url || null, expectedDocumentId: popupDocumentId },
        );
      } catch (err) {
        return { ok: false, error: err?.message || "Blocked: could not reach page content script" };
      }
      if (ack?.ok !== true) {
        return { ok: false, error: ack?.error || "Blocked: content script did not confirm autofill" };
      }
      await armFlowAfterApplyFill(msg.tabId, expectedOrigin, msg.itemId, secret, ack);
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

  chrome.windows?.onFocusChanged?.addListener(async (windowId) => {
    const noneId = chrome.windows?.WINDOW_ID_NONE ?? -1;
    if (windowId === undefined || windowId === null || windowId === noneId || windowId < 0) {
      return;
    }
    try {
      const win = typeof chrome.windows?.get === "function"
        ? await chrome.windows.get(windowId).catch(() => null)
        : null;
      if (win?.type === "normal") {
        lastFocusedNormalWindowId = win.id ?? windowId;
      }
      if (win?.type === "devtools") return;
      const [activeTab] = (await chrome.tabs?.query?.({ active: true, windowId })) || [];
      if (activeTab) void relayActiveTabOrigin(activeTab);
    } catch {}
  });

  chrome.windows?.onRemoved?.addListener((windowId) => {
    if (lastFocusedNormalWindowId === windowId) {
      lastFocusedNormalWindowId = null;
    }
  });

  chrome.tabs?.onUpdated?.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.url || changeInfo.status === "loading") {
      tabTopDocumentIds.delete(tabId);
    }
    if (changeInfo.url) {
      handleTabUrlChanged(tabId, changeInfo.url);
      void saveOffers.clearTab(tabId);
      if (tab.active) void relayActiveTabOrigin(tab);
    }
  });

  chrome.tabs?.onRemoved?.addListener((tabId) => {
    tabTopDocumentIds.delete(tabId);
    clearMultiStepFlow(tabId);
    recentFillDigests.delete(tabId);
    void saveOffers.clearTab(tabId, null, { clearBadge: false });
  });

  chrome.alarms?.onAlarm?.addListener((alarm) => {
    if (alarm?.name === CLIPBOARD_CLEAR_ALARM) {
      void clearClipboardViaOffscreen();
    }
  });

  chrome.webNavigation?.onCommitted?.addListener((details) => {
    if (details?.frameId !== 0) return;
    if (details.frameType && details.frameType !== "outermost_frame") return;
    if (details.documentLifecycle === "prerender") return;
    if (details.documentId) {
      tabTopDocumentIds.set(details.tabId, details.documentId);
    } else {
      tabTopDocumentIds.delete(details.tabId);
    }
    if (details.url) {
      handleTabUrlChanged(details.tabId, details.url);
      void chrome.tabs?.get?.(details.tabId).then((tab) => {
        if (tab?.active) void relayActiveTabOrigin({ ...tab, url: details.url });
      }).catch(() => {});
    }
  });

  chrome.webNavigation?.onHistoryStateUpdated?.addListener((details) => {
    if (details?.frameId !== 0) return;
    if (details.frameType && details.frameType !== "outermost_frame") return;
    if (details.documentLifecycle === "prerender") return;
    if (details.url) {
      handleTabUrlChanged(details.tabId, details.url);
      void chrome.tabs?.get?.(details.tabId).then((tab) => {
        if (tab?.active) void relayActiveTabOrigin({ ...tab, url: details.url });
      }).catch(() => {});
    }
  });

  chrome.commands?.onCommand?.addListener(async (command) => {
    if (command !== "autofill-login") return;
    const { activeTab, initialBinding } = await resolveActiveTabForPopup();
    if (activeTab?.id !== undefined && initialBinding.origin) {
      await sendTopFrameMessageWithInject(
        activeTab.id,
        { type: "claviger:triggerShortcut" },
        {
          expectedOrigin: initialBinding.origin,
          expectedDocumentId: initialBinding.documentId,
        },
      ).catch(() => {});
    }
  });

  connectNativeHost();
}
