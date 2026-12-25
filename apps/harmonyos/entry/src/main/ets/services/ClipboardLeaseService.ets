/**
 * Claviger ClipboardLeaseService for HarmonyOS NEXT (API 12)
 * Security invariant (SEC-CLIPBOARD-LEASE):
 * - Guards expiry via `getChangeCount()` + exact-content check so user-copied data is never clobbered.
 * - Cancels stale timers immediately on re-copy.
 * - Clears any active clipboard lease on `lockVault()` / auto-lock.
 */

export interface PasteboardDataLike {
  getPrimaryText(): string;
}

export interface SystemPasteboardLike {
  getChangeCount?(): number;
  getData?(): Promise<PasteboardDataLike>;
  clearData(): Promise<void>;
}

export interface ClipboardLeaseRecord {
  expectedSecret: string;
  expectedChangeCount?: number;
  expiresAtMs: number;
  ttlSeconds: number;
}

export interface LeaseTimerApi {
  schedule(callback: () => void, delayMs: number): number;
  cancel(timerId: number): void;
  now(): number;
}

class DefaultLeaseTimerApi implements LeaseTimerApi {
  schedule(callback: () => void, delayMs: number): number {
    return setTimeout(callback, delayMs);
  }

  cancel(timerId: number): void {
    clearTimeout(timerId);
  }

  now(): number {
    return Date.now();
  }
}

const DEFAULT_TIMER_API: LeaseTimerApi = new DefaultLeaseTimerApi();

/**
 * Verifies clipboard ownership before clearing:
 * 1. If `expectedChangeCount` was recorded and `getChangeCount()` is available,
 *    requires `getChangeCount() === expectedChangeCount`.
 * 2. When `getData()` is available, also verifies exact-content equality with `expectedSecret`
 *    (falling back to the verified `getChangeCount()` match if `getData()` throws due to
 *    permissionless API 12+ pasteboard isolation).
 * 3. If neither ownership proof is available, fails closed (returns `false`) without clearing.
 */
export async function clearClipboardIfUnchanged(
  systemPasteboard: SystemPasteboardLike,
  expectedSecret: string,
  expectedChangeCount?: number
): Promise<boolean> {
  try {
    const hasChangeCountGuard =
      expectedChangeCount !== undefined &&
      expectedChangeCount >= 0 &&
      typeof systemPasteboard.getChangeCount === 'function';

    if (hasChangeCountGuard) {
      const currentChangeCount = systemPasteboard.getChangeCount!();
      if (currentChangeCount !== expectedChangeCount) {
        return false;
      }
      if (typeof systemPasteboard.getData === 'function') {
        try {
          const currentData = await systemPasteboard.getData();
          const currentText = currentData ? currentData.getPrimaryText() : '';
          if (currentText !== expectedSecret) {
            return false;
          }
        } catch {
          // API 12+ permissionless pasteboard may deny getData(); trust matching getChangeCount().
        }
      }
      await systemPasteboard.clearData();
      return true;
    }

    if (typeof systemPasteboard.getData !== 'function') {
      return false;
    }
    const currentData = await systemPasteboard.getData();
    const currentText = currentData ? currentData.getPrimaryText() : '';
    if (currentText !== expectedSecret) {
      return false;
    }
    await systemPasteboard.clearData();
    return true;
  } catch {
    return false;
  }
}

export class ClipboardLeaseManager {
  private activeTimerId: number = -1;
  private activeLease: ClipboardLeaseRecord | null = null;
  private activePasteboard: SystemPasteboardLike | null = null;
  private leaseGeneration: number = 0;
  private timerApi: LeaseTimerApi;

  constructor(timerApi: LeaseTimerApi = DEFAULT_TIMER_API) {
    this.timerApi = timerApi;
  }

  public hasActiveLease(): boolean {
    return this.activeLease !== null;
  }

  public getActiveLease(): ClipboardLeaseRecord | null {
    return this.activeLease;
  }

  /**
   * Cancels any pending lease timer and drops lease tracking without modifying pasteboard.
   */
  public cancelLease(): void {
    this.leaseGeneration += 1;
    if (this.activeTimerId >= 0) {
      this.timerApi.cancel(this.activeTimerId);
      this.activeTimerId = -1;
    }
    this.activeLease = null;
    this.activePasteboard = null;
  }

  /**
   * Schedules a new clipboard clear lease, cancelling any stale timer from an earlier copy.
   */
  public scheduleLease(
    secret: string,
    ttlSeconds: number,
    systemPasteboard: SystemPasteboardLike,
    expectedChangeCount?: number
  ): ClipboardLeaseRecord | null {
    this.cancelLease();
    if (!secret || ttlSeconds <= 0) {
      return null;
    }

    const record: ClipboardLeaseRecord = {
      expectedSecret: secret,
      expectedChangeCount: expectedChangeCount,
      expiresAtMs: this.timerApi.now() + ttlSeconds * 1000,
      ttlSeconds: ttlSeconds
    };
    const generation = this.leaseGeneration;
    this.activeLease = record;
    this.activePasteboard = systemPasteboard;

    this.activeTimerId = this.timerApi.schedule(() => {
      if (this.leaseGeneration !== generation) {
        return;
      }
      this.expireLeaseNow(generation).catch(() => {
        // Ignore previewer pasteboard errors.
      });
    }, ttlSeconds * 1000);

    return record;
  }

  private async expireLeaseNow(expectedGeneration: number): Promise<boolean> {
    if (this.leaseGeneration !== expectedGeneration) {
      return false;
    }
    const lease = this.activeLease;
    const pb = this.activePasteboard;
    this.activeTimerId = -1;
    this.activeLease = null;
    this.activePasteboard = null;
    if (!lease || !pb) {
      return false;
    }
    return clearClipboardIfUnchanged(pb, lease.expectedSecret, lease.expectedChangeCount);
  }

  /**
   * Immediately cancels any pending timer and clears the active clipboard lease
   * (guarded by getChangeCount + exact content) when the vault locks or auto-locks.
   */
  public async clearOnLock(): Promise<boolean> {
    const lease = this.activeLease;
    const pb = this.activePasteboard;
    this.cancelLease();
    if (!lease || !pb) {
      return false;
    }
    return clearClipboardIfUnchanged(pb, lease.expectedSecret, lease.expectedChangeCount);
  }
}

export const clipboardLeaseService = new ClipboardLeaseManager();
