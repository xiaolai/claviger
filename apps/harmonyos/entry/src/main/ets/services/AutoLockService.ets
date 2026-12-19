/**
 * Claviger AutoLockService for HarmonyOS NEXT (API 12)
 * Enforces configurable autoLockMinutes across both:
 *  1. UIAbility onBackground() / onForeground() elapsed-time checks
 *  2. Foreground idle-activity timer checks
 */
import { STORAGE_KEY_AUTO_LOCK_MIN } from '../model/VaultTypes';
import { clipboardLeaseService } from './ClipboardLeaseService';

export const DEFAULT_AUTO_LOCK_MINUTES = 5;
export const STORAGE_KEY_LAST_BACKGROUND_MS = 'claviger_last_background_ms';
export const STORAGE_KEY_LAST_ACTIVITY_MS = 'claviger_last_activity_ms';
const IDLE_CHECK_INTERVAL_MS = 15000;

export function shouldAutoLock(
  lastTimestampMs: number,
  nowMs: number,
  autoLockMinutes: number,
  isBackgroundTransition: boolean = false
): boolean {
  if (lastTimestampMs <= 0) {
    return false;
  }
  if (autoLockMinutes <= 0) {
    // Immediate mode only locks on background -> foreground transitions,
    // never inside the foreground idle-activity timer loop.
    return isBackgroundTransition;
  }
  const timeoutMs = autoLockMinutes * 60 * 1000;
  return nowMs - lastTimestampMs >= timeoutMs;
}

class AutoLockService {
  private lastBackgroundMs: number = 0;
  private lastActivityMs: number = 0;
  private idleTimerId: number = -1;
  private isUnlockedProvider?: () => boolean;
  private onLockCallback?: () => void;

  public initStorageDefaults(): void {
    const now = Date.now();
    this.lastActivityMs = now;
    AppStorage.setOrCreate<number>(STORAGE_KEY_AUTO_LOCK_MIN, DEFAULT_AUTO_LOCK_MINUTES);
    AppStorage.setOrCreate<number>(STORAGE_KEY_LAST_BACKGROUND_MS, 0);
    AppStorage.setOrCreate<number>(STORAGE_KEY_LAST_ACTIVITY_MS, now);
  }

  public getConfiguredMinutes(): number {
    try {
      const stored = AppStorage.get<number>(STORAGE_KEY_AUTO_LOCK_MIN);
      if (stored !== undefined && stored !== null && !isNaN(stored)) {
        return stored;
      }
    } catch {
      // Fallback when AppStorage is unavailable in unit tests.
    }
    return DEFAULT_AUTO_LOCK_MINUTES;
  }

  public recordActivity(nowMs: number = Date.now()): void {
    this.lastActivityMs = nowMs;
    try {
      AppStorage.setOrCreate<number>(STORAGE_KEY_LAST_ACTIVITY_MS, nowMs);
    } catch {
      // Ignore in non-ArkUI test contexts.
    }
  }

  public onAppBackground(nowMs: number = Date.now()): void {
    this.lastBackgroundMs = nowMs;
    try {
      AppStorage.setOrCreate<number>(STORAGE_KEY_LAST_BACKGROUND_MS, nowMs);
    } catch {
      // Ignore in non-ArkUI test contexts.
    }
    this.stopIdleMonitor();
  }

  public onAppForeground(
    isUnlocked: boolean,
    onLock: () => void,
    nowMs: number = Date.now()
  ): boolean {
    const autoLockMinutes = this.getConfiguredMinutes();
    let backgroundTs = this.lastBackgroundMs;
    try {
      const storedBg = AppStorage.get<number>(STORAGE_KEY_LAST_BACKGROUND_MS);
      if (storedBg && storedBg > 0) {
        backgroundTs = storedBg;
      }
    } catch {
      // Use in-memory timestamp.
    }

    const referenceTs =
      backgroundTs > 0 && this.lastActivityMs > 0
        ? Math.min(backgroundTs, this.lastActivityMs)
        : backgroundTs > 0
          ? backgroundTs
          : this.lastActivityMs;

    const wasBackgrounded = backgroundTs > 0;
    this.lastBackgroundMs = 0;
    try {
      AppStorage.setOrCreate<number>(STORAGE_KEY_LAST_BACKGROUND_MS, 0);
    } catch {
      // Ignore in non-ArkUI test contexts.
    }

    if (isUnlocked && shouldAutoLock(referenceTs, nowMs, autoLockMinutes, wasBackgrounded)) {
      clipboardLeaseService.clearOnLock().catch(() => {
        // Ignore previewer pasteboard errors during auto-lock.
      });
      onLock();
      if (this.isUnlockedProvider && this.onLockCallback) {
        this.startIdleMonitor(this.isUnlockedProvider, this.onLockCallback);
      }
      return true;
    }

    this.recordActivity(nowMs);
    if (this.isUnlockedProvider && this.onLockCallback) {
      this.startIdleMonitor(this.isUnlockedProvider, this.onLockCallback);
    }
    return false;
  }

  public startIdleMonitor(isUnlockedFn: () => boolean, onLock: () => void): void {
    this.isUnlockedProvider = isUnlockedFn;
    this.onLockCallback = onLock;
    this.stopIdleMonitor();
    if (this.lastActivityMs <= 0) {
      this.recordActivity();
    }
    this.idleTimerId = setInterval(() => {
      if (!this.isUnlockedProvider || !this.onLockCallback) {
        return;
      }
      if (!this.isUnlockedProvider()) {
        return;
      }
      const autoLockMinutes = this.getConfiguredMinutes();
      if (autoLockMinutes <= 0) {
        return;
      }
      if (shouldAutoLock(this.lastActivityMs, Date.now(), autoLockMinutes, false)) {
        clipboardLeaseService.clearOnLock().catch(() => {
          // Ignore previewer pasteboard errors during idle auto-lock.
        });
        this.onLockCallback();
      }
    }, IDLE_CHECK_INTERVAL_MS);
  }

  public stopIdleMonitor(): void {
    if (this.idleTimerId >= 0) {
      clearInterval(this.idleTimerId);
      this.idleTimerId = -1;
    }
  }
}

export const autoLockService = new AutoLockService();
