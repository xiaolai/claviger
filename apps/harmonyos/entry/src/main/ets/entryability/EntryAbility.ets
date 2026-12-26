import BuildProfile from 'BuildProfile';
import { AbilityConstant, Configuration, ConfigurationConstant, UIAbility, Want } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { clavigerCore, ClavigerNativeModule } from '../bridge/ClavigerCoreBridge';
import {
  STORAGE_KEY_DARK_MODE,
  STORAGE_KEY_DEBUG_FIXTURE,
  STORAGE_KEY_DEBUG_ITEM_ID,
  STORAGE_KEY_DEBUG_ROUTE,
  STORAGE_KEY_DEBUG_ROUTE_SEQ
} from '../model/VaultTypes';
import { autoLockService } from '../services/AutoLockService';
import { biometricAuthService } from '../services/BiometricAuthService';
import { clipboardLeaseService } from '../services/ClipboardLeaseService';
import { foldPostureService } from '../services/FoldPostureService';
import { pinUnlockService } from '../services/PinUnlockService';
import { getSystemBarColors } from '../theme/ClavigerTokens';

export default class EntryAbility extends UIAbility {
  private mainWindowRef: window.Window | null = null;
  private debugFixtureActive: boolean = false;

  private enforceVaultLock(): void {
    clipboardLeaseService.clearOnLock().catch(() => {
      // Ignore previewer pasteboard errors on vault lock.
    });
    clavigerCore.lockVault();
    foldPostureService.requestForceLock();
  }

  private syncSystemBarAppearance(isDark: boolean): void {
    if (this.mainWindowRef !== null) {
      this.mainWindowRef.setWindowSystemBarProperties(getSystemBarColors(isDark)).catch(() => {
        // Ignore previewer system bar errors.
      });
    }
  }

  /**
   * Parses claviger://route/<route>[/<id>]?fixture=... Wants strictly in BuildProfile.DEBUG builds.
   * Release builds always ignore deep-link route/fixture hooks and keep privacy mode ON.
   */
  private handleDebugRouteWant(want: Want | undefined): boolean {
    if (!BuildProfile.DEBUG || !want || !want.uri) {
      return false;
    }
    const rawUri = want.uri.trim();
    const prefix = 'claviger://route/';
    if (!rawUri.toLowerCase().startsWith(prefix)) {
      return false;
    }
    const remainder = rawUri.slice(prefix.length);
    const queryIdx = remainder.indexOf('?');
    const pathPart = queryIdx >= 0 ? remainder.slice(0, queryIdx) : remainder;
    const queryPart = queryIdx >= 0 ? remainder.slice(queryIdx + 1) : '';
    const segments = pathPart.split('/').filter((seg: string) => seg.trim().length > 0);
    if (segments.length === 0) {
      return false;
    }
    const route = segments[0].toLowerCase();
    const itemId = segments.length > 1 ? segments[1] : '';
    let fixture = '';
    if (queryPart.length > 0) {
      const pairs = queryPart.split('&');
      for (let i = 0; i < pairs.length; i++) {
        const kv = pairs[i].split('=');
        if (kv.length >= 2 && kv[0].toLowerCase() === 'fixture') {
          fixture = kv.slice(1).join('=').toLowerCase();
        }
      }
    }
    this.debugFixtureActive = true;
    const seq = (AppStorage.get<number>(STORAGE_KEY_DEBUG_ROUTE_SEQ) ?? 0) + 1;
    AppStorage.setOrCreate<string>(STORAGE_KEY_DEBUG_ROUTE, route);
    AppStorage.setOrCreate<string>(STORAGE_KEY_DEBUG_FIXTURE, fixture);
    AppStorage.setOrCreate<string>(STORAGE_KEY_DEBUG_ITEM_ID, itemId);
    AppStorage.setOrCreate<number>(STORAGE_KEY_DEBUG_ROUTE_SEQ, seq);
    if (fixture.indexOf('dark') >= 0) {
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_DARK_MODE, true);
      this.syncSystemBarAppearance(true);
    } else if (fixture.indexOf('light') >= 0) {
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_DARK_MODE, false);
      this.syncSystemBarAppearance(false);
    }
    if (this.mainWindowRef !== null) {
      this.mainWindowRef.setWindowPrivacyMode(false).catch(() => {
        // Ignore previewer privacy mode errors in debug fixture mode.
      });
    }
    return true;
  }

  private tryAttachNativeCore(): void {
    try {
      const hostGlobal = globalThis as Record<string, Object | undefined>;
      const nativeMod = hostGlobal['claviger_ohos_napi'] as ClavigerNativeModule | undefined;
      if (nativeMod && typeof nativeMod.unlockLocalVault === 'function') {
        clavigerCore.attachNativeModule(nativeMod);
      }
    } catch {
      // Native NAPI library not registered in this runtime; bridge stays fail-closed.
    }
  }

  onCreate(want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    this.tryAttachNativeCore();
    foldPostureService.initStorageDefaults();
    biometricAuthService.initStorageDefaults();
    pinUnlockService.initStorageDefaults();
    autoLockService.initStorageDefaults();
    if (BuildProfile.DEBUG) {
      this.handleDebugRouteWant(want);
    }
    try {
      const isSystemDark =
        this.context.config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
      if (!AppStorage.has(STORAGE_KEY_DARK_MODE)) {
        AppStorage.setOrCreate(STORAGE_KEY_DARK_MODE, isSystemDark);
      }
    } catch {
      // Previewer fallback when ability configuration is unavailable.
    }
  }

  onNewWant(want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    if (BuildProfile.DEBUG) {
      this.handleDebugRouteWant(want);
    }
  }

  onConfigurationUpdate(newConfig: Configuration): void {
    try {
      if (newConfig.colorMode !== undefined) {
        const isSystemDark =
          newConfig.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
        AppStorage.setOrCreate(STORAGE_KEY_DARK_MODE, isSystemDark);
        this.syncSystemBarAppearance(isSystemDark);
      }
    } catch {
      // Ignore configuration update errors in previewer.
    }
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    let mainWindow: window.Window | null = null;
    try {
      mainWindow = windowStage.getMainWindowSync();
      this.mainWindowRef = mainWindow;
    } catch (err) {
      console.warn(`Claviger getMainWindowSync unavailable: ${JSON.stringify(err)}`);
    }

    if (mainWindow !== null) {
      // Isolate cosmetic system-bar styling so a synchronous failure can never skip privacy mode.
      try {
        const currentDark = AppStorage.get<boolean>(STORAGE_KEY_DARK_MODE) ?? false;
        this.syncSystemBarAppearance(currentDark);
      } catch (err) {
        console.warn(`Claviger syncSystemBarAppearance failed: ${JSON.stringify(err)}`);
      }
      try {
        if (BuildProfile.DEBUG && this.debugFixtureActive) {
          mainWindow.setWindowPrivacyMode(false).catch(() => {
            // Ignore previewer privacy mode errors in debug fixture mode.
          });
        } else {
          mainWindow.setWindowPrivacyMode(true).catch((err: Error) => {
            console.warn(`Claviger setWindowPrivacyMode failed: ${JSON.stringify(err)}`);
          });
        }
      } catch (err) {
        console.warn(`Claviger setWindowPrivacyMode failed: ${JSON.stringify(err)}`);
      }
    }

    foldPostureService.startObserving();
    autoLockService.startIdleMonitor(
      () => clavigerCore.getSession().unlocked,
      () => this.enforceVaultLock()
    );

    windowStage.loadContent('pages/Index', (err) => {
      if (err && err.code) {
        console.error(`Claviger EntryAbility loadContent failed: ${JSON.stringify(err)}`);
      }
    });
  }

  onWindowStageDestroy(): void {
    clipboardLeaseService.clearOnLock().catch(() => {
      // Ignore previewer pasteboard errors on destroy.
    });
    autoLockService.stopIdleMonitor();
    foldPostureService.stopObserving();
  }

  onBackground(): void {
    // Re-mask any revealed secrets immediately and record background timestamp for autoLockMinutes.
    foldPostureService.requestMaskSecrets();
    autoLockService.onAppBackground();
  }

  onForeground(): void {
    // Enforce autoLockMinutes elapsed-time lock check on return from background.
    autoLockService.onAppForeground(
      clavigerCore.getSession().unlocked,
      () => this.enforceVaultLock()
    );
  }
}
