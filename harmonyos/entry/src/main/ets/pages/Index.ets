import { clavigerCore } from '../bridge/ClavigerCoreBridge';
import { autoLockService } from '../services/AutoLockService';
import { STORAGE_KEY_FORCE_LOCK_SEQ } from '../services/FoldPostureService';
import { getClavigerColors } from '../theme/ClavigerTokens';
import { SignInPage } from './SignInPage';
import { VaultListPage } from './VaultListPage';

@Entry
@Component
struct Index {
  @State unlocked: boolean = clavigerCore.getSession().unlocked;
  @State darkMode: boolean = false;
  @StorageProp(STORAGE_KEY_FORCE_LOCK_SEQ) @Watch('onForceLockChanged') forceLockSeq: number = 0;

  private onForceLockChanged(): void {
    if (this.unlocked) {
      clavigerCore.lockVault();
      this.unlocked = false;
    }
  }

  build() {
    Column() {
      if (this.unlocked) {
        VaultListPage({
          darkMode: $darkMode,
          onLocked: () => {
            clavigerCore.lockVault();
            this.unlocked = false;
          }
        })
      } else {
        SignInPage({
          darkMode: this.darkMode,
          onUnlocked: () => {
            autoLockService.recordActivity();
            this.unlocked = true;
          }
        })
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
    .onTouch(() => {
      if (this.unlocked) {
        autoLockService.recordActivity();
      }
    })
  }
}
