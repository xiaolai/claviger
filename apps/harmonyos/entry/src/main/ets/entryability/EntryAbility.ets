import { AbilityConstant, UIAbility, Want } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { clavigerCore, ClavigerNativeModule } from '../bridge/ClavigerCoreBridge';
import { autoLockService } from '../services/AutoLockService';
import { biometricAuthService } from '../services/BiometricAuthService';
import { foldPostureService } from '../services/FoldPostureService';
import { pinUnlockService } from '../services/PinUnlockService';

export default class EntryAbility extends UIAbility {
  private enforceVaultLock(): void {
    clavigerCore.lockVault();
    foldPostureService.requestForceLock();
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

  onCreate(_want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    this.tryAttachNativeCore();
    foldPostureService.initStorageDefaults();
    biometricAuthService.initStorageDefaults();
    pinUnlockService.initStorageDefaults();
    autoLockService.initStorageDefaults();
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    try {
      const mainWindow = windowStage.getMainWindowSync();
      mainWindow.setWindowPrivacyMode(true).catch((err: Error) => {
        console.warn(`Claviger setWindowPrivacyMode failed: ${JSON.stringify(err)}`);
      });
    } catch (err) {
      console.warn(`Claviger getMainWindowSync unavailable: ${JSON.stringify(err)}`);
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
