/**
 * Claviger Browser Extension — 90-Second Pre-Armed Toolbar Save Offer
 *
 * Holds pending login/signup credentials strictly in memory (never persisted
 * to disk, localStorage, or chrome.storage), sets a toolbar badge indicator,
 * exposes one-click Save / Update / Dismiss actions to the toolbar popup, and
 * automatically expires and zeroizes the pending credential after 90 seconds.
 */

import {
  normalizeHttpsOrigin,
  stripUrlQueryAndFragment,
  type AutofillCredential,
  type SubmittedCredentialCapture,
} from "./inline-autofill.ts";

export interface TrustedMessageSender {
  readonly frameId?: number;
  readonly url?: string;
  readonly tab?: {
    readonly id?: number;
    readonly url?: string;
  };
}

export const PREARMED_SAVE_TTL_MS = 90_000;

export type SaveOfferMode = "save" | "update";

export interface PendingSaveOfferSummary {
  readonly tabId: number;
  readonly mode: SaveOfferMode;
  readonly origin: string;
  readonly url: string;
  readonly username: string;
  readonly existingItemId: string | null;
  readonly existingItemName: string | null;
  readonly armedAt: number;
  readonly expiresAt: number;
  readonly remainingMs: number;
}

export interface BadgeAdapter {
  setBadgeText(details: { text: string; tabId?: number }): Promise<void> | void;
  setBadgeBackgroundColor?(details: { color: string; tabId?: number }): Promise<void> | void;
}

export interface VaultSaveWriter {
  createLogin(entry: {
    origin: string;
    url: string;
    username: string;
    password: string;
  }): Promise<{ id: string }>;
  updateLoginPassword(entry: {
    itemId: string;
    origin: string;
    username: string;
    password: string;
  }): Promise<{ id: string }>;
}

export interface TimerAdapter {
  now(): number;
  setTimeout(callback: () => void, delayMs: number): unknown;
  clearTimeout(handle: unknown): void;
}

interface MutablePendingOffer {
  tabId: number;
  mode: SaveOfferMode;
  origin: string;
  url: string;
  username: string;
  password: string;
  existingItemId: string | null;
  existingItemName: string | null;
  armedAt: number;
  expiresAt: number;
  timer: unknown;
  zeroized: boolean;
}

const DEFAULT_TIMERS: TimerAdapter = {
  now: () => Date.now(),
  setTimeout: (cb, ms) => globalThis.setTimeout(cb, ms),
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/**
 * Overwrite sensitive fields in-place and mark the record zeroized.
 */
function zeroizeOfferRecord(record: MutablePendingOffer): void {
  record.password = "";
  record.username = "";
  record.url = "";
  record.origin = "";
  record.existingItemId = null;
  record.existingItemName = null;
  record.zeroized = true;
}

/**
 * In-memory manager for 90-second pre-armed toolbar save/update offers.
 */
export class PreArmedSaveOfferManager {
  private readonly offers = new Map<number, MutablePendingOffer>();
  private readonly badge: BadgeAdapter;
  private readonly timers: TimerAdapter;
  private readonly ttlMs: number;
  private readonly lastZeroizedRecords: MutablePendingOffer[] = [];

  constructor(
    badge: BadgeAdapter,
    options?: {
      timers?: TimerAdapter;
      ttlMs?: number;
    },
  ) {
    this.badge = badge;
    this.timers = options?.timers ?? DEFAULT_TIMERS;
    this.ttlMs = options?.ttlMs ?? PREARMED_SAVE_TTL_MS;
  }

  /**
   * Arm a 90-second save/update offer if the submitted credentials are new or changed.
   * Derives the trusted origin strictly from the top-level browser `sender`, rejects
   * subframes or origin mismatches, strips query/fragment from the saved URI, and
   * returns null if credentials match an existing vault entry identically.
   */
  async armFromSubmission(
    tabId: number,
    capture: SubmittedCredentialCapture,
    existingCredentials: readonly AutofillCredential[],
    sender: TrustedMessageSender,
  ): Promise<PendingSaveOfferSummary | null> {
    if (!sender || sender.frameId !== 0) {
      return null;
    }
    if (sender.tab?.id !== undefined && sender.tab.id !== tabId) {
      return null;
    }

    const senderUrl = sender.url ?? sender.tab?.url ?? "";
    const trustedOrigin = normalizeHttpsOrigin(senderUrl);
    const cleanSenderUrl = stripUrlQueryAndFragment(senderUrl);
    if (!trustedOrigin || !cleanSenderUrl || !capture.password) {
      return null;
    }

    const claimedOrigin = normalizeHttpsOrigin(capture.origin || capture.url);
    const cleanCaptureUrl = stripUrlQueryAndFragment(capture.url || senderUrl);
    if (!claimedOrigin || claimedOrigin !== trustedOrigin) {
      return null;
    }
    if (cleanCaptureUrl && normalizeHttpsOrigin(cleanCaptureUrl) !== trustedOrigin) {
      return null;
    }

    const origin = trustedOrigin;
    const savedUrl = cleanCaptureUrl ?? cleanSenderUrl;

    const normalizedUser = (capture.username ?? "").trim();
    const sameOrigin = existingCredentials.filter(
      (c) => normalizeHttpsOrigin(c.origin) === origin,
    );
    const exactUserMatch = sameOrigin.find(
      (c) => c.username.trim().toLowerCase() === normalizedUser.toLowerCase(),
    );

    if (exactUserMatch && exactUserMatch.password === capture.password) {
      // Unchanged credentials — do not arm a save offer.
      return null;
    }

    // Replace any existing armed offer for this tab cleanly.
    await this.clearAndZeroize(tabId);

    const mode: SaveOfferMode = exactUserMatch ? "update" : "save";
    const armedAt = this.timers.now();
    const expiresAt = armedAt + this.ttlMs;

    const record: MutablePendingOffer = {
      tabId,
      mode,
      origin,
      url: savedUrl,
      username: normalizedUser,
      password: capture.password,
      existingItemId: exactUserMatch ? exactUserMatch.id : null,
      existingItemName: exactUserMatch ? exactUserMatch.name : null,
      armedAt,
      expiresAt,
      timer: null,
      zeroized: false,
    };

    record.timer = this.timers.setTimeout(() => {
      void this.clearAndZeroize(tabId);
    }, this.ttlMs);

    this.offers.set(tabId, record);

    await this.badge.setBadgeText({
      tabId,
      text: mode === "update" ? "1" : "+",
    });
    if (this.badge.setBadgeBackgroundColor) {
      await this.badge.setBadgeBackgroundColor({
        tabId,
        color: mode === "update" ? "#2563eb" : "#16a34a",
      });
    }

    return this.toSummary(record);
  }

  /**
   * Return the sanitized pending offer summary for the toolbar popup banner.
   * Never exposes the raw password.
   */
  getPopupOfferSummary(tabId: number): PendingSaveOfferSummary | null {
    const record = this.offers.get(tabId);
    if (!record || record.zeroized) return null;
    const now = this.timers.now();
    if (now >= record.expiresAt) {
      void this.clearAndZeroize(tabId);
      return null;
    }
    return this.toSummary(record);
  }

  /**
   * One-click "Save to Claviger" or "Update in Claviger" action from the popup banner.
   * Immediately zeroizes the pending credential after saving.
   */
  async saveOffer(
    tabId: number,
    writer: VaultSaveWriter,
  ): Promise<{ saved: boolean; mode?: SaveOfferMode; id?: string }> {
    const record = this.offers.get(tabId);
    if (!record || record.zeroized) {
      return { saved: false };
    }
    if (this.timers.now() >= record.expiresAt) {
      await this.clearAndZeroize(tabId);
      return { saved: false };
    }

    const mode = record.mode;
    const payload = {
      origin: record.origin,
      url: record.url,
      username: record.username,
      password: record.password,
      existingItemId: record.existingItemId,
    };

    try {
      const result =
        mode === "update" && payload.existingItemId
          ? await writer.updateLoginPassword({
              itemId: payload.existingItemId,
              origin: payload.origin,
              username: payload.username,
              password: payload.password,
            })
          : await writer.createLogin({
              origin: payload.origin,
              url: payload.url,
              username: payload.username,
              password: payload.password,
            });
      return { saved: true, mode, id: result.id };
    } finally {
      await this.clearAndZeroize(tabId);
    }
  }

  /**
   * One-click "Dismiss" action from the popup banner.
   */
  async dismissOffer(tabId: number): Promise<boolean> {
    if (!this.offers.has(tabId)) return false;
    await this.clearAndZeroize(tabId);
    return true;
  }

  /**
   * Clear and zeroize when a tab closes.
   */
  async onTabClosed(tabId: number): Promise<void> {
    await this.clearAndZeroize(tabId);
  }

  /**
   * Clear and zeroize when a tab navigates to a different origin.
   */
  async onTabNavigated(tabId: number, nextUrl: string): Promise<void> {
    const record = this.offers.get(tabId);
    if (!record) return;
    const nextOrigin = normalizeHttpsOrigin(nextUrl);
    if (nextOrigin !== record.origin) {
      await this.clearAndZeroize(tabId);
    }
  }

  /**
   * Clear and zeroize all pending offers immediately when the vault locks.
   */
  async onVaultLocked(): Promise<void> {
    const tabIds = Array.from(this.offers.keys());
    for (const tabId of tabIds) {
      await this.clearAndZeroize(tabId);
    }
  }

  hasPendingOffer(tabId: number): boolean {
    return this.getPopupOfferSummary(tabId) !== null;
  }

  /**
   * Test/audit helper to verify that cleared records were zeroized in memory.
   */
  getLastZeroizedSnapshotForAudit(): ReadonlyArray<{ password: string; username: string; zeroized: boolean }> {
    return this.lastZeroizedRecords.map((r) => ({
      password: r.password,
      username: r.username,
      zeroized: r.zeroized,
    }));
  }

  private async clearAndZeroize(tabId: number): Promise<void> {
    const record = this.offers.get(tabId);
    if (!record) return;
    this.offers.delete(tabId);
    if (record.timer !== null) {
      this.timers.clearTimeout(record.timer);
      record.timer = null;
    }
    zeroizeOfferRecord(record);
    this.lastZeroizedRecords.push(record);
    await this.badge.setBadgeText({ tabId, text: "" });
  }

  private toSummary(record: MutablePendingOffer): PendingSaveOfferSummary {
    const remainingMs = Math.max(0, record.expiresAt - this.timers.now());
    return {
      tabId: record.tabId,
      mode: record.mode,
      origin: record.origin,
      url: record.url,
      username: record.username,
      existingItemId: record.existingItemId,
      existingItemName: record.existingItemName,
      armedAt: record.armedAt,
      expiresAt: record.expiresAt,
      remainingMs,
    };
  }
}
