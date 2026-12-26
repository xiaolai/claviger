import picker from '@ohos.file.picker';
import { clavigerCore, createLocalVault, unlockLocalVault, unlockRemoteVault } from '../bridge/ClavigerCoreBridge';
import { SymbolIconButton } from '../components/ClavigerComponents';
import { VaultMode } from '../model/VaultTypes';
import {
  biometricAuthService,
  STORAGE_KEY_BIOMETRIC_ENABLED
} from '../services/BiometricAuthService';
import {
  pinUnlockService,
  STORAGE_KEY_PIN_ENABLED,
  STORAGE_KEY_PIN_LENGTH
} from '../services/PinUnlockService';
import {
  ClavigerIconSize,
  ClavigerLayout,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerStroke,
  ClavigerTypography,
  getClavigerColors
} from '../theme/ClavigerTokens';

@Entry
@Component
export struct SignInPage {
  @Prop darkMode: boolean = false;
  @Prop debugFixtureMode: boolean = false;
  onUnlocked?: () => void;

  @StorageProp(STORAGE_KEY_BIOMETRIC_ENABLED) biometricHuksEnabled: boolean = false;
  @StorageProp(STORAGE_KEY_PIN_ENABLED) pinUnlockEnabled: boolean = false;
  @StorageProp(STORAGE_KEY_PIN_LENGTH) pinLength: number = 6;
  @State pinInput: string = '';
  @State mode: VaultMode = 'local';
  @State localAction: 'open' | 'create' = 'open';
  @State serverUrl: string = 'https://vault.claviger.local';
  @State email: string = '';
  @State twoFactorCode: string = '';
  @State showTwoFactorInput: boolean = false;
  @State vaultFilePath: string = '';
  @State createVaultFilePath: string = 'Personal.claviger';
  @State keyFilePath: string = '';
  @State masterPassword: string = '';
  @State confirmMasterPassword: string = '';
  @State showMasterPassword: boolean = false;
  @State errorMessage: string = '';
  @State previewDemoMode: boolean = clavigerCore.isDemoFallbackEnabled();

  private async handlePickVaultFile(): Promise<void> {
    this.errorMessage = '';
    try {
      const options = new picker.DocumentSelectOptions();
      options.maxSelectNumber = 1;
      options.fileSuffixFilters = ['.claviger'];
      const documentPicker = new picker.DocumentViewPicker();
      const uris = await documentPicker.select(options);
      if (uris && uris.length > 0) {
        this.vaultFilePath = uris[0];
      }
    } catch {
      this.errorMessage = 'File picker unavailable; enter .claviger path manually.';
    }
  }

  private async handleSaveNewVaultFile(): Promise<void> {
    this.errorMessage = '';
    try {
      const options = new picker.DocumentSaveOptions();
      const candidate = this.createVaultFilePath.trim();
      const baseName = candidate.length > 0 ? candidate.split('/').pop() || 'Personal.claviger' : 'Personal.claviger';
      options.newFileNames = [baseName.toLowerCase().endsWith('.claviger') ? baseName : `${baseName}.claviger`];
      options.fileSuffixChoices = ['.claviger'];
      const documentPicker = new picker.DocumentViewPicker();
      const uris = await documentPicker.save(options);
      if (uris && uris.length > 0) {
        this.createVaultFilePath = uris[0];
      }
    } catch {
      this.errorMessage = 'Save picker unavailable; enter a .claviger path manually.';
    }
  }

  private async handlePickKeyFile(): Promise<void> {
    this.errorMessage = '';
    try {
      const options = new picker.DocumentSelectOptions();
      options.maxSelectNumber = 1;
      options.fileSuffixFilters = ['.clavigerkey'];
      const documentPicker = new picker.DocumentViewPicker();
      const uris = await documentPicker.select(options);
      if (uris && uris.length > 0) {
        this.keyFilePath = uris[0];
      }
    } catch {
      this.errorMessage = 'File picker unavailable; enter .clavigerkey path manually.';
    }
  }

  private handleUnlock(): void {
    this.errorMessage = '';
    if (this.debugFixtureMode) {
      clavigerCore.setDemoFallbackEnabled(true);
      unlockLocalVault('fixture-preview.claviger', 'fixture-only-pass');
      if (this.onUnlocked) {
        this.onUnlocked();
      }
      return;
    }
    try {
      if (this.mode === 'local' && this.localAction === 'create') {
        if (!this.masterPassword || this.masterPassword.length === 0) {
          this.errorMessage = 'Master password is required.';
          return;
        }
        if (this.masterPassword !== this.confirmMasterPassword) {
          this.errorMessage = 'Master passwords do not match.';
          return;
        }
        createLocalVault(
          this.createVaultFilePath,
          this.masterPassword,
          this.keyFilePath.length > 0 ? this.keyFilePath : undefined
        );
        this.vaultFilePath = this.createVaultFilePath;
        this.confirmMasterPassword = '';
      } else if (this.mode === 'local') {
        unlockLocalVault(
          this.vaultFilePath,
          this.masterPassword,
          this.keyFilePath.length > 0 ? this.keyFilePath : undefined
        );
      } else {
        unlockRemoteVault(
          this.serverUrl,
          this.email,
          this.masterPassword,
          this.twoFactorCode.trim().length > 0 ? this.twoFactorCode.trim() : undefined
        );
      }
      if (this.biometricHuksEnabled) {
        biometricAuthService.enrollBiometricKey({
          mode: this.mode,
          vaultFilePath: this.mode === 'local' && this.localAction === 'create'
            ? this.createVaultFilePath
            : this.vaultFilePath,
          keyFilePath: this.keyFilePath.length > 0 ? this.keyFilePath : undefined,
          serverUrl: this.serverUrl,
          email: this.email,
          masterPassword: this.masterPassword
        });
      }
      if (this.onUnlocked) {
        this.onUnlocked();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to unlock vault.';
      if (msg.indexOf('two_factor_required') >= 0) {
        this.showTwoFactorInput = true;
        this.errorMessage = 'Enter your 6-digit 2FA authenticator code.';
      } else {
        this.errorMessage = msg;
      }
    }
  }

  private async handleBiometricUnlock(): Promise<void> {
    this.errorMessage = '';
    try {
      const payload = await biometricAuthService.authenticateAndUnwrap('Unlock Claviger Vault');
      if (!payload) {
        this.errorMessage = 'Biometric authentication cancelled or unavailable.';
        return;
      }
      if (payload.mode === 'local') {
        unlockLocalVault(
          payload.vaultFilePath || this.vaultFilePath,
          payload.masterPassword || this.masterPassword,
          payload.keyFilePath
        );
      } else {
        unlockRemoteVault(
          payload.serverUrl || this.serverUrl,
          payload.email || this.email,
          payload.masterPassword || this.masterPassword
        );
      }
      if (this.onUnlocked) {
        this.onUnlocked();
      }
    } catch (err) {
      this.errorMessage = err instanceof Error ? err.message : 'Biometric unlock failed.';
    }
  }

  private async handlePinDigit(digit: string): Promise<void> {
    if (this.pinInput.length >= this.pinLength) {
      return;
    }
    this.errorMessage = '';
    this.pinInput = `${this.pinInput}${digit}`;
    if (this.pinInput.length === this.pinLength) {
      const entered = this.pinInput;
      this.pinInput = '';
      const result = await pinUnlockService.verifyAndUnwrap(entered);
      if (result.payload) {
        if (result.payload.mode === 'local') {
          unlockLocalVault(
            result.payload.vaultFilePath || this.vaultFilePath,
            result.payload.masterPassword,
            result.payload.keyFilePath
          );
        } else {
          unlockRemoteVault(
            result.payload.serverUrl || this.serverUrl,
            result.payload.email || this.email,
            result.payload.masterPassword
          );
        }
        if (this.onUnlocked) {
          this.onUnlocked();
        }
      } else if (result.wiped) {
        this.errorMessage = 'PIN wiped after 5 failed attempts — enter Master Password.';
      } else {
        this.errorMessage = `Incorrect PIN (${result.remainingAttempts} attempts left).`;
      }
    }
  }

  @Builder
  PinPadRow(digits: string[]) {
    Row({ space: ClavigerSpacing.sm }) {
      ForEach(digits, (d: string) => {
        Button(d)
          .layoutWeight(1)
          .height(ClavigerLayout.minTouchTarget)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(getClavigerColors(this.darkMode).bgChip)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .fontSize(ClavigerTypography.sectionTitle)
          .fontWeight(FontWeight.Medium)
          .onClick(() => {
            this.handlePinDigit(d);
          })
      }, (d: string) => d)
    }
    .width('100%')
  }

  build() {
    Scroll() {
      Column({ space: ClavigerSpacing.lg }) {
        Column({ space: ClavigerSpacing.xs }) {
          SymbolGlyph($r('sys.symbol.lock_shield_fill'))
            .fontSize(ClavigerIconSize.hero)
            .fontColor([getClavigerColors(this.darkMode).accentPrimary])
          Text('Claviger')
            .fontSize(ClavigerTypography.largeTypeGlyph)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text($r('app.string.signin_subtitle'))
            .fontSize(ClavigerTypography.rowTitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
        }
        .alignItems(HorizontalAlign.Center)
        .margin({ top: ClavigerSpacing.xl })

        Row({ space: ClavigerSpacing.sm }) {
          Button($r('app.string.signin_local_vault'))
            .layoutWeight(1)
            .height(ClavigerLayout.controlHeight)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(
              this.mode === 'local'
                ? getClavigerColors(this.darkMode).accentPrimary
                : getClavigerColors(this.darkMode).bgChip
            )
            .fontColor(
              this.mode === 'local'
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.mode = 'local';
              this.errorMessage = '';
            })

          Button($r('app.string.signin_server'))
            .layoutWeight(1)
            .height(ClavigerLayout.controlHeight)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(
              this.mode === 'server'
                ? getClavigerColors(this.darkMode).accentPrimary
                : getClavigerColors(this.darkMode).bgChip
            )
            .fontColor(
              this.mode === 'server'
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.mode = 'server';
              this.errorMessage = '';
            })
        }
        .width('100%')
        .constraintSize({ maxWidth: ClavigerLayout.signInMaxWidth })

        Column({ space: ClavigerSpacing.md }) {
          if (this.mode === 'local') {
            Row({ space: ClavigerSpacing.sm }) {
              Button($r('app.string.signin_open_existing'))
                .layoutWeight(1)
                .height(ClavigerLayout.controlHeight)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(
                  this.localAction === 'open'
                    ? getClavigerColors(this.darkMode).accentPrimary
                    : getClavigerColors(this.darkMode).bgChip
                )
                .fontColor(
                  this.localAction === 'open'
                    ? getClavigerColors(this.darkMode).textOnAccent
                    : getClavigerColors(this.darkMode).textPrimary
                )
                .onClick(() => {
                  this.localAction = 'open';
                  this.confirmMasterPassword = '';
                  this.errorMessage = '';
                })

              Button($r('app.string.signin_create_new'))
                .layoutWeight(1)
                .height(ClavigerLayout.controlHeight)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(
                  this.localAction === 'create'
                    ? getClavigerColors(this.darkMode).accentPrimary
                    : getClavigerColors(this.darkMode).bgChip
                )
                .fontColor(
                  this.localAction === 'create'
                    ? getClavigerColors(this.darkMode).textOnAccent
                    : getClavigerColors(this.darkMode).textPrimary
                )
                .onClick(() => {
                  this.localAction = 'create';
                  this.errorMessage = '';
                })
            }
            .width('100%')

            if (this.localAction === 'create') {
              Row({ space: ClavigerSpacing.sm }) {
                TextInput({
                  placeholder: $r('app.string.signin_vault_name_placeholder'),
                  text: this.createVaultFilePath
                })
                  .layoutWeight(1)
                  .direction(Direction.Ltr)
                  .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .borderRadius(ClavigerRadius.control)
                  .onChange((val: string) => {
                    this.createVaultFilePath = val;
                  })
                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: $r('sys.symbol.folder_badge_plus'),
                  labelText: 'Choose save location',
                  onAction: () => {
                    this.handleSaveNewVaultFile();
                  }
                })
              }
            } else {
              Row({ space: ClavigerSpacing.sm }) {
                TextInput({ placeholder: $r('app.string.signin_vault_file_placeholder'), text: this.vaultFilePath })
                  .layoutWeight(1)
                  .direction(Direction.Ltr)
                  .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .borderRadius(ClavigerRadius.control)
                  .onChange((val: string) => {
                    this.vaultFilePath = val;
                  })
                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: $r('sys.symbol.folder'),
                  labelText: 'Browse vault file',
                  onAction: () => {
                    this.handlePickVaultFile();
                  }
                })
              }
            }

            Row({ space: ClavigerSpacing.sm }) {
              TextInput({ placeholder: $r('app.string.signin_keyfile_placeholder'), text: this.keyFilePath })
                .layoutWeight(1)
                .direction(Direction.Ltr)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.keyFilePath = val;
                })
              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.key'),
                labelText: 'Browse keyfile',
                onAction: () => {
                  this.handlePickKeyFile();
                }
              })
            }
          } else {
            TextInput({ placeholder: $r('app.string.signin_server_url_placeholder'), text: this.serverUrl })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.serverUrl = val;
              })

            TextInput({ placeholder: $r('app.string.signin_email_placeholder'), text: this.email })
              .type(InputType.Email)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.email = val;
              })

            if (this.showTwoFactorInput) {
              TextInput({ placeholder: $r('app.string.signin_2fa_code_placeholder'), text: this.twoFactorCode })
                .type(InputType.Number)
                .maxLength(8)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.twoFactorCode = val;
                })
            } else {
              Button($r('app.string.signin_have_2fa_code'))
                .height(32)
                .fontSize(ClavigerTypography.chip)
                .borderRadius(ClavigerRadius.pill)
                .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
                .onClick(() => {
                  this.showTwoFactorInput = true;
                })
            }
          }

          Row({ space: ClavigerSpacing.xs }) {
            TextInput({ placeholder: $r('app.string.signin_master_password_placeholder'), text: this.masterPassword })
              .type(this.showMasterPassword ? InputType.Normal : InputType.Password)
              .showPasswordIcon(false)
              .direction(Direction.Ltr)
              .layoutWeight(1)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.masterPassword = val;
              })

            SymbolIconButton({
              darkMode: this.darkMode,
              symbol: this.showMasterPassword ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
              labelText: this.showMasterPassword ? 'Hide master password' : 'Show master password',
              onAction: () => {
                this.showMasterPassword = !this.showMasterPassword;
              }
            })
          }
          .width('100%')

          if (this.mode === 'local' && this.localAction === 'create') {
            TextInput({
              placeholder: $r('app.string.signin_confirm_password'),
              text: this.confirmMasterPassword
            })
              .type(this.showMasterPassword ? InputType.Normal : InputType.Password)
              .showPasswordIcon(false)
              .direction(Direction.Ltr)
              .width('100%')
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.confirmMasterPassword = val;
              })

            if (this.confirmMasterPassword.length > 0 && this.masterPassword !== this.confirmMasterPassword) {
              Text($r('app.string.signin_password_mismatch'))
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).statusDanger)
            }
          }

          if (this.errorMessage.length > 0) {
            Text(this.errorMessage)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).statusDanger)
          }

          Button(
            this.mode === 'local' && this.localAction === 'create'
              ? $r('app.string.signin_create_local_vault')
              : $r('app.string.signin_unlock_vault')
          )
            .id('unlock-submit-button')
            .width('100%')
            .height(ClavigerLayout.primaryButtonHeight)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
            .fontColor(getClavigerColors(this.darkMode).textOnAccent)
            .fontWeight(FontWeight.Medium)
            .onClick(() => this.handleUnlock())

          if (!clavigerCore.isNativeCoreAttached()) {
            Row({ space: ClavigerSpacing.sm }) {
              Text($r('app.string.signin_preview_demo'))
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.previewDemoMode })
                .onChange((isOn: boolean) => {
                  this.previewDemoMode = isOn;
                  clavigerCore.setDemoFallbackEnabled(isOn);
                  this.errorMessage = '';
                })
            }
            .width('100%')
          }

          if (this.biometricHuksEnabled) {
            Button($r('app.string.signin_unlock_biometric'))
              .width('100%')
              .height(ClavigerLayout.primaryButtonHeight)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .fontWeight(FontWeight.Medium)
              .onClick(() => {
                this.handleBiometricUnlock();
              })
          }

          if (this.pinUnlockEnabled) {
            Column({ space: ClavigerSpacing.sm }) {
              Text(`Quick PIN Unlock (${this.pinLength} digits)`)
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)

              Text(`${'●'.repeat(this.pinInput.length)}${'○'.repeat(Math.max(0, this.pinLength - this.pinInput.length))}`)
                .fontSize(ClavigerTypography.sectionTitle)
                .fontColor(getClavigerColors(this.darkMode).accentPrimary)

              this.PinPadRow(['1', '2', '3'])
              this.PinPadRow(['4', '5', '6'])
              this.PinPadRow(['7', '8', '9'])

              Row({ space: ClavigerSpacing.sm }) {
                Button('Clear')
                  .layoutWeight(1)
                  .height(ClavigerLayout.minTouchTarget)
                  .borderRadius(ClavigerRadius.control)
                  .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  .onClick(() => {
                    this.pinInput = '';
                  })
                Button('0')
                  .layoutWeight(1)
                  .height(ClavigerLayout.minTouchTarget)
                  .borderRadius(ClavigerRadius.control)
                  .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .fontSize(ClavigerTypography.sectionTitle)
                  .fontWeight(FontWeight.Medium)
                  .onClick(() => {
                    this.handlePinDigit('0');
                  })
                Button({ type: ButtonType.Normal }) {
                  SymbolGlyph($r('sys.symbol.delete_left'))
                    .fontSize(ClavigerIconSize.lg)
                    .fontColor([getClavigerColors(this.darkMode).textSecondary])
                }
                .layoutWeight(1)
                .height(ClavigerLayout.minTouchTarget)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .accessibilityText('Delete PIN digit')
                .onClick(() => {
                  this.pinInput = this.pinInput.slice(0, -1);
                })
              }
              .width('100%')
            }
            .width('100%')
            .padding({ top: ClavigerSpacing.sm })
          }
        }
        .width('100%')
        .constraintSize({ maxWidth: ClavigerLayout.signInMaxWidth })
        .padding(ClavigerSpacing.xl)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.panel)
        .border({
          width: ClavigerStroke.hairline,
          color: getClavigerColors(this.darkMode).borderHairline
        })
      }
      .width('100%')
      .padding(ClavigerSpacing.lg)
      .alignItems(HorizontalAlign.Center)
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}
