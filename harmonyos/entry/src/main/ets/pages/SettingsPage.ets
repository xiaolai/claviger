import common from '@ohos.app.ability.common';
import { clavigerCore, syncVault } from '../bridge/ClavigerCoreBridge';
import { copySecretWithFeedback, SymbolIconButton } from '../components/ClavigerComponents';
import {
  APP_AUTHOR_DISPLAY,
  APP_AUTHOR_URL,
  APP_REPOSITORY_DISPLAY,
  APP_REPOSITORY_URL,
  APP_VERSION
} from '../model/AppMetadata';
import {
  STORAGE_KEY_AUTO_LOCK_MIN,
  STORAGE_KEY_CLIPBOARD_CLEAR_SEC,
  STORAGE_KEY_DARK_MODE,
  VaultSession
} from '../model/VaultTypes';
import {
  biometricAuthService,
  STORAGE_KEY_BIOMETRIC_ENABLED
} from '../services/BiometricAuthService';
import { STORAGE_KEY_LOCK_ON_FOLD } from '../services/FoldPostureService';
import {
  PinLength,
  pinUnlockService,
  STORAGE_KEY_PIN_ENABLED,
  STORAGE_KEY_PIN_LENGTH
} from '../services/PinUnlockService';
import {
  ClavigerFoldable,
  ClavigerLayout,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerTypography,
  getClavigerColors
} from '../theme/ClavigerTokens';

const CLIPBOARD_CLEAR_STEPS: number[] = [15, 30, 60, 0];

@Entry
@Component
export struct SettingsPage {
  @Link darkMode: boolean;
  onBack?: () => void;
  onLockVault?: () => void;

  @StorageLink(STORAGE_KEY_BIOMETRIC_ENABLED) biometricHuksEnabled: boolean = false;
  @State pendingBiometricEnroll: boolean = false;
  @State enrollMasterPassword: string = '';
  @StorageLink(STORAGE_KEY_PIN_ENABLED) pinUnlockEnabled: boolean = false;
  @StorageLink(STORAGE_KEY_PIN_LENGTH) pinLength: number = 6;
  @State pendingPinEnroll: boolean = false;
  @State enrollPinValue: string = '';
  @State enrollPinMasterPassword: string = '';
  @StorageLink(STORAGE_KEY_AUTO_LOCK_MIN) autoLockMinutes: number = 5;
  @StorageLink(STORAGE_KEY_CLIPBOARD_CLEAR_SEC) clipboardClearSeconds: number = ClavigerFoldable.clipboardAutoClearSec;
  @StorageLink(STORAGE_KEY_LOCK_ON_FOLD) lockOnFold: boolean = true;
  @State session: VaultSession = clavigerCore.getSession();
  @State statusMessage: string = '';

  aboutToAppear(): void {
    try {
      PersistentStorage.persistProp(STORAGE_KEY_CLIPBOARD_CLEAR_SEC, ClavigerFoldable.clipboardAutoClearSec);
      PersistentStorage.persistProp(STORAGE_KEY_AUTO_LOCK_MIN, 5);
      PersistentStorage.persistProp(STORAGE_KEY_DARK_MODE, this.darkMode);
      PersistentStorage.persistProp(STORAGE_KEY_LOCK_ON_FOLD, true);
    } catch {
      // Previewer fallback when PersistentStorage is unavailable.
    }
  }

  private clipboardClearLabel(): string {
    return this.clipboardClearSeconds === 0 ? 'Never' : `${this.clipboardClearSeconds}s`;
  }

  private async handleBiometricToggle(isOn: boolean): Promise<void> {
    if (isOn) {
      this.pendingBiometricEnroll = true;
      this.enrollMasterPassword = '';
      this.statusMessage = 'Enter master password to enroll Biometric / HUKS unlock';
    } else {
      this.pendingBiometricEnroll = false;
      this.enrollMasterPassword = '';
      await biometricAuthService.clearBiometricKey();
      this.biometricHuksEnabled = false;
      this.statusMessage = 'Biometric / HUKS unlock key cleared';
    }
  }

  private async handleConfirmBiometricEnroll(): Promise<void> {
    const proof = this.enrollMasterPassword;
    this.enrollMasterPassword = '';
    if (proof.trim().length === 0) {
      this.statusMessage = 'Master password is required to enroll biometric unlock';
      return;
    }
    const enrolled = await biometricAuthService.enrollBiometricKey({
      mode: this.session.mode,
      vaultFilePath: this.session.vaultFilePath,
      keyFilePath: this.session.keyFilePath,
      serverUrl: this.session.serverUrl,
      email: this.session.accountLabel,
      masterPassword: proof
    });
    this.biometricHuksEnabled = enrolled;
    this.pendingBiometricEnroll = false;
    this.statusMessage = enrolled
      ? 'Biometric / HUKS unlock key enrolled'
      : 'Unable to enroll biometric key (HUKS unavailable)';
  }

  private handlePinToggle(isOn: boolean): void {
    if (isOn) {
      this.pendingPinEnroll = true;
      this.enrollPinValue = '';
      this.enrollPinMasterPassword = '';
      this.statusMessage = `Enter master password and ${this.pinLength}-digit PIN to enroll`;
    } else {
      this.pendingPinEnroll = false;
      this.enrollPinValue = '';
      this.enrollPinMasterPassword = '';
      pinUnlockService.clearPin();
      this.pinUnlockEnabled = false;
      this.statusMessage = 'Local PIN unlock cleared';
    }
  }

  private async handleConfirmPinEnroll(): Promise<void> {
    const pin = this.enrollPinValue;
    const proof = this.enrollPinMasterPassword;
    this.enrollPinValue = '';
    this.enrollPinMasterPassword = '';
    const targetLen: PinLength = this.pinLength === 4 ? 4 : 6;
    if (proof.trim().length === 0 || pin.length !== targetLen) {
      this.statusMessage = `Enter master password and a ${targetLen}-digit numeric PIN`;
      return;
    }
    const enrolled = await pinUnlockService.enrollPin(pin, targetLen, {
      mode: this.session.mode,
      vaultFilePath: this.session.vaultFilePath,
      keyFilePath: this.session.keyFilePath,
      serverUrl: this.session.serverUrl,
      email: this.session.accountLabel,
      masterPassword: proof
    });
    this.pinUnlockEnabled = enrolled;
    this.pendingPinEnroll = false;
    this.statusMessage = enrolled
      ? `${targetLen}-digit Local PIN unlock enrolled (5-attempt wipe active)`
      : 'Unable to enroll Local PIN unlock';
  }

  private handleSyncNow(): void {
    this.session = syncVault();
    this.statusMessage = `Synced at ${this.session.lastSyncedAt || 'now'}`;
  }

  private cycleClipboardClearSeconds(): void {
    const idx = CLIPBOARD_CLEAR_STEPS.indexOf(this.clipboardClearSeconds);
    this.clipboardClearSeconds = CLIPBOARD_CLEAR_STEPS[(idx + 1) % CLIPBOARD_CLEAR_STEPS.length];
  }

  private cycleAutoLockMinutes(): void {
    const steps: number[] = [1, 5, 15, 30];
    const idx = steps.indexOf(this.autoLockMinutes);
    this.autoLockMinutes = steps[(idx + 1) % steps.length];
  }

  private openExternalUrl(label: string, targetUrl: string): void {
    try {
      const uiContext = getContext(this) as common.UIAbilityContext;
      uiContext.startAbility({
        action: 'ohos.want.action.viewData',
        entities: ['entity.system.browsable'],
        uri: targetUrl
      }).catch(() => {
        copySecretWithFeedback(label, targetUrl, 0);
      });
    } catch {
      copySecretWithFeedback(label, targetUrl, 0);
    }
  }

  build() {
    Scroll() {
      Column({ space: ClavigerSpacing.lg }) {
        Row({ space: ClavigerSpacing.sm }) {
          if (this.onBack) {
            SymbolIconButton({
              darkMode: this.darkMode,
              symbol: $r('sys.symbol.chevron_left'),
              labelText: 'Back',
              onAction: () => {
                if (this.onBack) {
                  this.onBack();
                }
              }
            })
          }

          Text('Settings')
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)
        }
        .width('100%')

        Column({ space: ClavigerSpacing.md }) {
          Row() {
            Text('Biometric / HUKS Hardware Unlock')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.biometricHuksEnabled || this.pendingBiometricEnroll })
              .onChange((isOn: boolean) => {
                this.handleBiometricToggle(isOn);
              })
          }
          .width('100%')

          if (this.pendingBiometricEnroll) {
            Row({ space: ClavigerSpacing.sm }) {
              TextInput({ placeholder: 'Verify master password', text: this.enrollMasterPassword })
                .type(InputType.Password)
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.enrollMasterPassword = val;
                })
              Button('Confirm')
                .height(ClavigerLayout.compactTouchTarget)
                .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                .borderRadius(ClavigerRadius.control)
                .onClick(() => {
                  this.handleConfirmBiometricEnroll();
                })
            }
            .width('100%')
          }

          Row() {
            Text('Local PIN Unlock (5-attempt wipe)')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.pinUnlockEnabled || this.pendingPinEnroll })
              .onChange((isOn: boolean) => {
                this.handlePinToggle(isOn);
              })
          }
          .width('100%')

          Row({ space: ClavigerSpacing.sm }) {
            Text('PIN Length')
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
              .layoutWeight(1)

            Button('4-Digit')
              .height(ClavigerLayout.controlHeight)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(
                this.pinLength === 4
                  ? getClavigerColors(this.darkMode).bgChipSelected
                  : getClavigerColors(this.darkMode).bgChip
              )
              .fontColor(
                this.pinLength === 4
                  ? getClavigerColors(this.darkMode).textOnAccent
                  : getClavigerColors(this.darkMode).textPrimary
              )
              .onClick(() => {
                if (this.pinLength !== 4) {
                  this.enrollPinValue = '';
                }
                if (this.pinUnlockEnabled && this.pinLength !== 4) {
                  this.pendingPinEnroll = true;
                }
                this.pinLength = 4;
                pinUnlockService.setPreferredPinLength(4);
              })

            Button('6-Digit')
              .height(ClavigerLayout.controlHeight)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(
                this.pinLength === 6
                  ? getClavigerColors(this.darkMode).bgChipSelected
                  : getClavigerColors(this.darkMode).bgChip
              )
              .fontColor(
                this.pinLength === 6
                  ? getClavigerColors(this.darkMode).textOnAccent
                  : getClavigerColors(this.darkMode).textPrimary
              )
              .onClick(() => {
                if (this.pinLength !== 6) {
                  this.enrollPinValue = '';
                }
                if (this.pinUnlockEnabled && this.pinLength !== 6) {
                  this.pendingPinEnroll = true;
                }
                this.pinLength = 6;
                pinUnlockService.setPreferredPinLength(6);
              })
          }
          .width('100%')

          if (this.pendingPinEnroll) {
            Column({ space: ClavigerSpacing.sm }) {
              TextInput({ placeholder: 'Verify master password', text: this.enrollPinMasterPassword })
                .type(InputType.Password)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.enrollPinMasterPassword = val;
                })
              Row({ space: ClavigerSpacing.sm }) {
                TextInput({ placeholder: `Enter ${this.pinLength}-digit PIN`, text: this.enrollPinValue })
                  .type(InputType.NumberPassword)
                  .maxLength(this.pinLength)
                  .layoutWeight(1)
                  .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .borderRadius(ClavigerRadius.control)
                  .onChange((val: string) => {
                    this.enrollPinValue = val;
                  })
                Button('Save PIN')
                  .height(ClavigerLayout.compactTouchTarget)
                  .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                  .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                  .borderRadius(ClavigerRadius.control)
                  .onClick(() => {
                    this.handleConfirmPinEnroll();
                  })
              }
              .width('100%')
            }
            .width('100%')
          }

          Row() {
            Text('Dark Mode')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.darkMode })
              .onChange((isOn: boolean) => {
                this.darkMode = isOn;
                AppStorage.setOrCreate(STORAGE_KEY_DARK_MODE, isOn);
              })
          }
          .width('100%')

          Row() {
            Text('Lock vault when folded')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.lockOnFold })
              .onChange((isOn: boolean) => {
                this.lockOnFold = isOn;
              })
          }
          .width('100%')

          Row({ space: ClavigerSpacing.sm }) {
            Text('Clipboard Auto-Clear')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Button(this.clipboardClearLabel())
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => this.cycleClipboardClearSeconds())
          }
          .width('100%')

          Row({ space: ClavigerSpacing.sm }) {
            Text('Auto-Lock Timeout')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Button(`${this.autoLockMinutes} min`)
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => this.cycleAutoLockMinutes())
          }
          .width('100%')
        }
        .width('100%')
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)

        Column({ space: ClavigerSpacing.sm }) {
          Text('Vault & Sync Status')
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text(`Mode: ${this.session.mode === 'local' ? 'Local Vault (.claviger)' : 'Remote Server'}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          Text(`Keyfile: ${this.session.keyFilePath ? this.session.keyFilePath : 'Not attached'}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          Text(`Core Engine: ${this.session.usingNativeCore ? 'Rust NAPI (.so)' : 'Preview Demo Mode (Non-Production)'}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)

          Row({ space: ClavigerSpacing.sm }) {
            Button('Sync / Export Now')
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => this.handleSyncNow())

            Button('Lock Vault')
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).statusDanger)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => {
                if (this.onLockVault) {
                  this.onLockVault();
                }
              })
          }

          if (this.statusMessage.length > 0) {
            Text(this.statusMessage)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).statusSuccess)
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)

        Column({ space: ClavigerSpacing.sm }) {
          Text('About Claviger')
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text(`Version ${APP_VERSION}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)

          Row({ space: ClavigerSpacing.sm }) {
            Text('Author')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
            Blank()
            Text(APP_AUTHOR_DISPLAY)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).accentPrimary)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
          }
          .width('100%')
          .constraintSize({ minHeight: ClavigerLayout.minTouchTarget })
          .onClick(() => this.openExternalUrl('Author URL', APP_AUTHOR_URL))

          Row({ space: ClavigerSpacing.sm }) {
            Text('GitHub')
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
            Blank()
            Text(APP_REPOSITORY_DISPLAY)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).accentPrimary)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
          }
          .width('100%')
          .constraintSize({ minHeight: ClavigerLayout.minTouchTarget })
          .onClick(() => this.openExternalUrl('GitHub URL', APP_REPOSITORY_URL))
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)
      }
      .padding(ClavigerSpacing.lg)
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}
