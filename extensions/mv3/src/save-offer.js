/**
 * Claviger MV3 Extension — 90-Second In-Memory Save / Update Offer Manager
 *
 * Holds pending login credentials strictly in RAM (never persisted to disk or
 * chrome.storage), sets toolbar badge "+", and zeroizes credentials on expiry,
 * save, dismiss, or vault lock.
 */

import { getBaseDomain, normalizeAllowedOrigin, stripUrlQueryAndFragment } from "./origin.js";

export const SAVE_OFFER_TTL_MS = 90_000;
export const WORKFLOW_TTL_MS = 120_000;

function zeroizeRecord(record) {
  record.password = "";
  record.username = "";
  record.url = "";
  record.authUrl = "";
  record.origin = "";
  record.defaultName = "";
  record.folderId = null;
  record.existingItemId = null;
  record.existingItemName = null;
  record.zeroized = true;
}

export class SaveOfferManager {
  constructor(badgeAdapter, options = {}) {
    this.badge = badgeAdapter;
    this.ttlMs = options.ttlMs ?? SAVE_OFFER_TTL_MS;
    this.timers = options.timers ?? {
      now: () => Date.now(),
      setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
      clearTimeout: (id) => globalThis.clearTimeout(id),
    };
    this.offers = new Map();
    this.stepOneUsernames = new Map();
    this.lastZeroized = [];
    this.nextOfferId = 1;
  }

  /** Remember Step-1 username for multi-step logins (e.g. email -> Next -> password). */
  rememberStepOneUsername(tabId, origin, username) {
    const cleanOrigin = normalizeAllowedOrigin(origin);
    const trimmed = (username || "").trim();
    if (!cleanOrigin || !trimmed) return;
    const baseDomain = getBaseDomain(new URL(cleanOrigin).hostname);
    this.stepOneUsernames.set(tabId, {
      origin: cleanOrigin,
      baseDomain,
      username: trimmed,
      expiresAt: this.timers.now() + WORKFLOW_TTL_MS,
    });
  }

  getStepOneUsername(tabId, origin) {
    const entry = this.stepOneUsernames.get(tabId);
    if (!entry) return "";
    if (this.timers.now() > entry.expiresAt) {
      this.stepOneUsernames.delete(tabId);
      return "";
    }
    const cleanOrigin = normalizeAllowedOrigin(origin);
    if (!cleanOrigin) return "";
    const baseDomain = getBaseDomain(new URL(cleanOrigin).hostname);
    if (!baseDomain || !entry.baseDomain) {
      return entry.origin === cleanOrigin ? entry.username : "";
    }
    return entry.baseDomain === baseDomain ? entry.username : "";
  }

  /**
   * Arm a 90s Save or Update offer from a trusted top-level submission.
   * Returns null if subframe, disallowed origin, empty password, or identical existing match.
   */
  async armFromSubmission(tabId, capture, existingCredentials, sender) {
    if (!sender || sender.frameId !== 0) return null;
    if (sender.tab?.id !== undefined && sender.tab.id !== tabId) return null;

    const senderUrl = sender.url || sender.tab?.url || "";
    const trustedOrigin = normalizeAllowedOrigin(senderUrl);
    const cleanUrl = stripUrlQueryAndFragment(senderUrl);
    if (!trustedOrigin || !cleanUrl || !capture?.password) return null;

    const username = (capture.username || "").trim() || this.getStepOneUsername(tabId, trustedOrigin);
    const password = String(capture.password);

    // Compare against existing items for same origin/base domain
    const normalizedUser = username.toLowerCase();
    const match = (existingCredentials || []).find(
      (item) => (item.username || "").trim().toLowerCase() === normalizedUser,
    );
    if (match && typeof match.password === "string" && match.password === password) {
      return null; // Identical credential already saved — silent no-op
    }

    await this.clearTab(tabId);

    const armedAt = this.timers.now();
    const expiresAt = armedAt + this.ttlMs;
    const offerId = this.nextOfferId++;
    let defaultHost = "";
    try {
      defaultHost = new URL(trustedOrigin).hostname;
    } catch {
      defaultHost = "";
    }
    const defaultName =
      (match?.name && String(match.name).trim()) ||
      (capture?.title && String(capture.title).trim()) ||
      defaultHost;
    const folderId = match?.folderId ? String(match.folderId) : null;
    const record = {
      offerId,
      tabId,
      mode: match ? "update" : "save",
      origin: trustedOrigin,
      url: cleanUrl,
      authUrl: senderUrl,
      username,
      password,
      defaultName,
      folderId,
      existingItemId: match ? match.id : null,
      existingItemName: match ? match.name : null,
      armedAt,
      expiresAt,
      zeroized: false,
      timer: null,
    };
    record.timer = this.timers.setTimeout(() => {
      void this.clearTab(tabId);
    }, this.ttlMs);

    this.offers.set(tabId, record);
    await this.#safeBadgeCall("setBadgeText", { tabId, text: "+" });
    await this.#safeBadgeCall("setBadgeBackgroundColor", { tabId, color: "#1E3A8A" });
    return this.getSummary(tabId);
  }

  getSummary(tabId) {
    const rec = this.offers.get(tabId);
    if (!rec || rec.zeroized) return null;
    const remainingMs = Math.max(0, rec.expiresAt - this.timers.now());
    if (remainingMs <= 0) {
      void this.clearTab(tabId);
      return null;
    }
    return {
      offerId: rec.offerId,
      tabId: rec.tabId,
      mode: rec.mode,
      origin: rec.origin,
      url: rec.url,
      username: rec.username,
      defaultName: rec.defaultName,
      folderId: rec.folderId,
      existingItemId: rec.existingItemId,
      existingItemName: rec.existingItemName,
      armedAt: rec.armedAt,
      expiresAt: rec.expiresAt,
      remainingMs,
    };
  }

  async commit(tabId, writer, expectedOfferId = null, overrides = {}) {
    const rec = this.offers.get(tabId);
    if (!rec || rec.zeroized) return null;
    if (this.timers.now() >= rec.expiresAt) {
      await this.clearTab(tabId);
      return null;
    }
    if (expectedOfferId !== null && expectedOfferId !== undefined && rec.offerId !== expectedOfferId) {
      return null;
    }
    const rawName = typeof overrides?.name === "string" ? overrides.name.trim() : "";
    const resolvedName = rawName || rec.defaultName || "";
    const hasFolderOverride = overrides && Object.prototype.hasOwnProperty.call(overrides, "folderId");
    const rawFolderId = hasFolderOverride ? overrides.folderId : rec.folderId;
    const resolvedFolderId =
      typeof rawFolderId === "string" && rawFolderId.trim() ? rawFolderId.trim() : null;
    const payload = {
      mode: rec.mode,
      itemId: rec.existingItemId,
      origin: rec.origin,
      url: rec.mode === "update" && rec.existingItemId ? (rec.authUrl || rec.url) : rec.url,
      username: rec.username,
      password: rec.password,
      ...(resolvedName ? { name: resolvedName } : {}),
      ...(resolvedFolderId !== null ? { folderId: resolvedFolderId } : {}),
    };
    const committedOfferId = rec.offerId;
    const result =
      payload.mode === "update" && payload.itemId
        ? await writer.updateLoginPassword(payload)
        : await writer.createLogin(payload);
    await this.clearTab(tabId, committedOfferId);
    return result;
  }

  async #safeBadgeCall(method, details) {
    if (details?.tabId === undefined || details?.tabId === null) return;
    const fn = this.badge?.[method];
    if (typeof fn !== "function") return;
    try {
      await fn.call(this.badge, details);
    } catch {
      // Tab may already be closed (e.g. tabs.onRemoved or TTL expiry).
    }
  }

  async clearTab(tabId, expectedOfferId = null, options = {}) {
    const rec = this.offers.get(tabId);
    let hadOffer = false;
    if (rec) {
      if (expectedOfferId !== null && expectedOfferId !== undefined && rec.offerId !== expectedOfferId) {
        return;
      }
      hadOffer = true;
      this.timers.clearTimeout(rec.timer);
      zeroizeRecord(rec);
      this.lastZeroized.push(rec);
      this.offers.delete(tabId);
    }
    if (options.clearBadge !== false && (hadOffer || options.forceBadge === true)) {
      await this.#safeBadgeCall("setBadgeText", { tabId, text: "" });
    }
  }

  async clearAll() {
    this.stepOneUsernames.clear();
    const tabs = Array.from(this.offers.keys());
    for (const tabId of tabs) {
      await this.clearTab(tabId);
    }
  }
}
