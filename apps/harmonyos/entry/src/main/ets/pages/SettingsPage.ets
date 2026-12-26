import common from '@ohos.app.ability.common';
import picker from '@ohos.file.picker';
import fs from '@ohos.file.fs';
import util from '@ohos.util';
import { i18n } from '@kit.LocalizationKit';
import {
  clavigerCore,
  exportVaultEncrypted,
  exportVaultJson,
  importCommit,
  importPreview,
  ImportPreviewResult,
  ImportPreviewWarning,
  syncVault
} from '../bridge/ClavigerCoreBridge';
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
  STORAGE_KEY_PREFERRED_LOCALE,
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
  ClavigerIconSize,
  ClavigerLayout,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerStroke,
  ClavigerTypography,
  getClavigerColors
} from '../theme/ClavigerTokens';

const CLIPBOARD_CLEAR_STEPS: number[] = [15, 30, 60, 0];
const MAX_IMPORT_BYTES: number = 64 * 1024 * 1024;
const IMPORT_FORMAT_OPTIONS: string[] = [
  'auto',
  '1pux',
  '1pif',
  'bitwarden-json',
  'bitwarden-csv',
  'chrome-csv',
  'apple-csv'
];

interface LanguageOption {
  code: string;
  label: string;
}

const LANGUAGE_OPTIONS: LanguageOption[] = [
  { code: 'default', label: 'System' },
  { code: 'en-US', label: 'English' },
  { code: 'zh-Hans', label: '简体中文' },
  { code: 'zh-Hant', label: '繁體中文' },
  { code: 'ja-JP', label: '日本語' },
  { code: 'ko-KR', label: '한국어' },
  { code: 'de-DE', label: 'Deutsch' },
  { code: 'fr-FR', label: 'Français' },
  { code: 'es-ES', label: 'Español' },
  { code: 'pt-BR', label: 'Português (Brasil)' },
  { code: 'it-IT', label: 'Italiano' },
  { code: 'ru-RU', label: 'Русский' },
  { code: 'nl-NL', label: 'Nederlands' },
  { code: 'pl-PL', label: 'Polski' },
  { code: 'tr-TR', label: 'Türkçe' },
  { code: 'uk-UA', label: 'Українська' },
  { code: 'vi-VN', label: 'Tiếng Việt' },
  { code: 'id-ID', label: 'Bahasa Indonesia' },
  { code: 'th-TH', label: 'ไทย' },
  { code: 'hi-IN', label: 'हिन्दी' },
  { code: 'sv-SE', label: 'Svenska' },
  { code: 'ar-SA', label: 'العربية' },
  { code: 'he-IL', label: 'עברית' }
];

@Entry
@Component
export struct SettingsPage {
  @Link darkMode: boolean;
  onBack?: () => void;
  onLockVault?: () => void;
  onImported?: () => void;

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
  @StorageLink(STORAGE_KEY_PREFERRED_LOCALE) preferredLocale: string = 'default';
  @State session: VaultSession = clavigerCore.getSession();
  @State statusMessage: string = '';
  @State importFormat: string = 'auto';
  @State importSkipDuplicates: boolean = true;
  @State importBusy: boolean = false;
  @State importFileLabel: string = '';
  @State importPreviewData: ImportPreviewResult | null = null;
  @State importStatusMessage: string = '';
  @State showLanguagePicker: boolean = false;
  @State showExportEncryptedForm: boolean = false;
  @State exportPassword: string = '';
  @State showExportJsonConfirm: boolean = false;
  @State exportStatusMessage: string = '';
  private stagedImportBase64: string = '';

  aboutToAppear(): void {
    try {
      PersistentStorage.persistProp(STORAGE_KEY_CLIPBOARD_CLEAR_SEC, ClavigerFoldable.clipboardAutoClearSec);
      PersistentStorage.persistProp(STORAGE_KEY_AUTO_LOCK_MIN, 5);
      PersistentStorage.persistProp(STORAGE_KEY_DARK_MODE, this.darkMode);
      PersistentStorage.persistProp(STORAGE_KEY_LOCK_ON_FOLD, true);
      PersistentStorage.persistProp(STORAGE_KEY_PREFERRED_LOCALE, 'default');
    } catch {
      // Previewer fallback when PersistentStorage is unavailable.
    }
  }

  private preferredLanguageLabel(): ResourceStr {
    if (this.preferredLocale === 'default') {
      return $r('app.string.settings_language_system');
    }
    for (let i = 0; i < LANGUAGE_OPTIONS.length; i++) {
      if (LANGUAGE_OPTIONS[i].code === this.preferredLocale) {
        return LANGUAGE_OPTIONS[i].label;
      }
    }
    return $r('app.string.settings_language_system');
  }

  private selectPreferredLanguage(code: string): void {
    this.preferredLocale = code;
    this.showLanguagePicker = false;
    try {
      i18n.System.setAppPreferredLanguage(code);
    } catch {
      // Previewer fallback when LocalizationKit system call is unavailable.
    }
  }

  private async saveTextFileWithPicker(defaultFileName: string, suffix: string, content: string): Promise<string> {
    const options = new picker.DocumentSaveOptions();
    options.newFileNames = [defaultFileName];
    options.fileSuffixChoices = [suffix];
    const documentPicker = new picker.DocumentViewPicker();
    const uris = await documentPicker.save(options);
    if (!uris || uris.length === 0) {
      return '';
    }
    const targetUri = uris[0];
    const file = fs.openSync(targetUri, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
    try {
      fs.writeSync(file.fd, content);
    } finally {
      fs.closeSync(file);
    }
    return targetUri.split('/').pop() || targetUri;
  }

  private async handleExportEncrypted(): Promise<void> {
    this.exportStatusMessage = '';
    const pw = this.exportPassword;
    this.exportPassword = '';
    if (pw.length === 0) {
      this.exportStatusMessage = 'Export password is required.';
      return;
    }
    try {
      const payload = exportVaultEncrypted(pw);
      const savedName = await this.saveTextFileWithPicker('claviger-export.claviger', '.claviger', payload);
      this.showExportEncryptedForm = false;
      this.exportStatusMessage = savedName.length > 0
        ? `Exported encrypted vault: ${savedName}`
        : 'Export cancelled.';
    } catch (err) {
      this.exportStatusMessage = err instanceof Error ? err.message : String(err);
    }
  }

  private async handleExportJson(): Promise<void> {
    this.exportStatusMessage = '';
    this.showExportJsonConfirm = false;
    try {
      const payload = exportVaultJson();
      const savedName = await this.saveTextFileWithPicker('claviger-export.json', '.json', payload);
      this.exportStatusMessage = savedName.length > 0
        ? `Exported decrypted JSON: ${savedName}`
        : 'Export cancelled.';
    } catch (err) {
      this.exportStatusMessage = err instanceof Error ? err.message : String(err);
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

  private clearStagedImport(): void {
    this.stagedImportBase64 = '';
    this.importPreviewData = null;
    this.importFileLabel = '';
    this.importBusy = false;
  }

  private cycleImportFormat(): void {
    const idx = IMPORT_FORMAT_OPTIONS.indexOf(this.importFormat);
    this.importFormat = IMPORT_FORMAT_OPTIONS[(idx + 1) % IMPORT_FORMAT_OPTIONS.length];
    if (this.stagedImportBase64.length > 0) {
      this.runImportPreview();
    }
  }

  private readFileBoundedBase64(uri: string): string {
    const file = fs.openSync(uri, fs.OpenMode.READ_ONLY);
    let view: Uint8Array | null = null;
    try {
      const stat = fs.statSync(file.fd);
      if (stat.size <= 0) {
        throw new Error('Selected file is empty.');
      }
      if (stat.size > MAX_IMPORT_BYTES) {
        throw new Error('Selected file exceeds 64 MB import safety limit.');
      }
      const chunks: Uint8Array[] = [];
      let totalRead = 0;
      const chunkSize = Math.min(262144, stat.size);
      const chunkBuf = new ArrayBuffer(chunkSize);
      const chunkView = new Uint8Array(chunkBuf);
      try {
        while (true) {
          const n = fs.readSync(file.fd, chunkBuf);
          if (n <= 0) {
            break;
          }
          totalRead += n;
          if (totalRead > MAX_IMPORT_BYTES) {
            throw new Error('Selected file exceeds 64 MB import safety limit.');
          }
          const copy = new Uint8Array(n);
          copy.set(chunkView.subarray(0, n));
          chunks.push(copy);
        }
      } finally {
        chunkView.fill(0);
      }
      if (totalRead <= 0) {
        throw new Error('Selected file is empty.');
      }
      view = new Uint8Array(totalRead);
      let offset = 0;
      for (const c of chunks) {
        view.set(c, offset);
        offset += c.length;
        c.fill(0);
      }
      const helper = new util.Base64Helper();
      return helper.encodeToStringSync(view);
    } finally {
      if (view !== null) {
        view.fill(0);
      }
      fs.closeSync(file);
    }
  }

  private formatImportWarning(warn: ImportPreviewWarning): string {
    return warn.line !== undefined ? `Line ${warn.line}: ${warn.message}` : warn.message;
  }

  private runImportPreview(): void {
    if (this.stagedImportBase64.length === 0) {
      return;
    }
    try {
      this.importPreviewData = importPreview(this.stagedImportBase64, this.importFormat);
      this.importStatusMessage = '';
    } catch (err) {
      this.importPreviewData = null;
      const msg = err instanceof Error ? err.message : String(err);
      this.importStatusMessage = msg;
    }
  }

  private async handlePickImportFile(): Promise<void> {
    this.importStatusMessage = '';
    try {
      const options = new picker.DocumentSelectOptions();
      options.maxSelectNumber = 1;
      options.fileSuffixFilters = ['.1pux', '.1pif', '.json', '.csv'];
      const documentPicker = new picker.DocumentViewPicker();
      const uris = await documentPicker.select(options);
      if (!uris || uris.length === 0) {
        return;
      }
      const uri = uris[0];
      this.importFileLabel = uri.split('/').pop() || uri;
      this.stagedImportBase64 = this.readFileBoundedBase64(uri);
      this.runImportPreview();
    } catch (err) {
      this.clearStagedImport();
      const msg = err instanceof Error ? err.message : String(err);
      this.importStatusMessage = msg;
    }
  }

  private handleConfirmImport(): void {
    if (this.importBusy || this.stagedImportBase64.length === 0) {
      return;
    }
    this.importBusy = true;
    try {
      const summary = importCommit(
        this.stagedImportBase64,
        this.importFormat,
        this.importSkipDuplicates
      );
      this.clearStagedImport();
      const totalSkipped = (summary.duplicatesSkipped || 0) + (summary.skippedCount || 0);
      this.importStatusMessage = summary.warnings && summary.warnings.length > 0
        ? `Imported ${summary.importedCount} items, ${summary.foldersAdded} folders (${totalSkipped} skipped, ${summary.warnings.length} warnings).`
        : `Imported ${summary.importedCount} items, ${summary.foldersAdded} folders (${totalSkipped} skipped).`;
      if (this.onImported) {
        this.onImported();
      }
    } catch (err) {
      this.importBusy = false;
      const msg = err instanceof Error ? err.message : String(err);
      this.importStatusMessage = msg;
    }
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

          Text($r('app.string.settings_title'))
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)
        }
        .width('100%')

        Column({ space: ClavigerSpacing.md }) {
          Row() {
            Text($r('app.string.settings_biometric_unlock'))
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
              Button($r('app.string.common_confirm'))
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
            Text($r('app.string.settings_local_pin_unlock'))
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
            Text($r('app.string.settings_pin_length'))
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
              .layoutWeight(1)

            Button($r('app.string.settings_pin_4_digit'))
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

            Button($r('app.string.settings_pin_6_digit'))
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
                  .type(InputType.NUMBER_PASSWORD)
                  .maxLength(this.pinLength)
                  .layoutWeight(1)
                  .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .borderRadius(ClavigerRadius.control)
                  .onChange((val: string) => {
                    this.enrollPinValue = val;
                  })
                Button($r('app.string.settings_save_pin'))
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
            Text($r('app.string.settings_dark_mode'))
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

          Row({ space: ClavigerSpacing.sm }) {
            Text($r('app.string.settings_language'))
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Button(this.preferredLanguageLabel())
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => {
                this.showLanguagePicker = !this.showLanguagePicker;
              })
          }
          .width('100%')

          if (this.showLanguagePicker) {
            Column({ space: ClavigerSpacing.xs }) {
              ForEach(LANGUAGE_OPTIONS, (opt: LanguageOption) => {
                Row() {
                  Text(opt.code === 'default' ? $r('app.string.settings_language_system') : opt.label)
                    .fontSize(ClavigerTypography.rowTitle)
                    .fontColor(
                      this.preferredLocale === opt.code
                        ? getClavigerColors(this.darkMode).accentPrimary
                        : getClavigerColors(this.darkMode).textPrimary
                    )
                    .fontWeight(this.preferredLocale === opt.code ? FontWeight.Bold : FontWeight.Regular)
                    .layoutWeight(1)
                  if (this.preferredLocale === opt.code) {
                    SymbolGlyph($r('sys.symbol.checkmark'))
                      .fontSize(16)
                      .fontColor([getClavigerColors(this.darkMode).accentPrimary])
                  }
                }
                .width('100%')
                .constraintSize({ minHeight: ClavigerLayout.minTouchTarget })
                .padding({ left: ClavigerSpacing.sm, right: ClavigerSpacing.sm })
                .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
                .borderRadius(ClavigerRadius.control)
                .onClick(() => {
                  this.selectPreferredLanguage(opt.code);
                })
              }, (opt: LanguageOption) => opt.code)
            }
            .width('100%')
            .padding(ClavigerSpacing.xs)
            .backgroundColor(getClavigerColors(this.darkMode).bgInput)
            .borderRadius(ClavigerRadius.control)
          }

          Row() {
            Text($r('app.string.settings_lock_on_fold'))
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
            Text($r('app.string.settings_clipboard_clear'))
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
            Text($r('app.string.settings_auto_lock_timeout'))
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
          Text($r('app.string.import_title'))
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text($r('app.string.import_subtitle_supported'))
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          Text($r('app.string.import_privacy_title'))
            .fontSize(ClavigerTypography.caption)
            .fontColor(getClavigerColors(this.darkMode).textTertiary)

          Row({ space: ClavigerSpacing.sm }) {
            Button($r('app.string.import_choose_file'))
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .borderRadius(ClavigerRadius.control)
              .enabled(!this.importBusy && this.session.unlocked)
              .onClick(() => {
                this.handlePickImportFile();
              })

            Button(this.importFormat === 'auto' ? $r('app.string.import_format_auto') : this.importFormat)
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => {
                this.cycleImportFormat();
              })
          }

          if (this.importFileLabel.length > 0) {
            Text(this.importFileLabel)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
              .direction(Direction.Ltr)
          }

          if (this.importPreviewData !== null) {
            Column({ space: ClavigerSpacing.xs }) {
              Text($r('app.string.import_preview_title'))
                .fontSize(ClavigerTypography.body)
                .fontWeight(FontWeight.Medium)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
              Text(
                `${this.importPreviewData.format} · ${this.importPreviewData.counts.total} items · ${this.importPreviewData.folderCount} folders · ${this.importPreviewData.duplicateCount} duplicates`
              )
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)

              if (this.importPreviewData.warnings && this.importPreviewData.warnings.length > 0) {
                Column({ space: ClavigerSpacing.xs }) {
                  Row({ space: ClavigerSpacing.xs }) {
                    SymbolGlyph($r('sys.symbol.exclamationmark_triangle'))
                      .fontSize(ClavigerIconSize.sm)
                      .fontColor([getClavigerColors(this.darkMode).statusWarning])
                    Text($r('app.string.import_warnings_count_fmt', this.importPreviewData.warnings.length))
                      .fontSize(ClavigerTypography.caption)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(getClavigerColors(this.darkMode).statusWarning)
                  }
                  .width('100%')

                  Scroll() {
                    Column({ space: ClavigerSpacing.xxs }) {
                      ForEach(
                        this.importPreviewData.warnings,
                        (warn: ImportPreviewWarning, idx: number) => {
                          Text(this.formatImportWarning(warn))
                            .fontSize(ClavigerTypography.caption)
                            .fontColor(getClavigerColors(this.darkMode).textSecondary)
                            .width('100%')
                        },
                        (warn: ImportPreviewWarning, idx: number) => `${idx}-${warn.code}-${warn.line ?? 0}`
                      )
                    }
                    .width('100%')
                    .alignItems(HorizontalAlign.Start)
                  }
                  .constraintSize({ maxHeight: 160 })
                }
                .width('100%')
                .padding(ClavigerSpacing.sm)
                .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
                .borderRadius(ClavigerRadius.control)
                .border({
                  width: ClavigerStroke.hairline,
                  color: getClavigerColors(this.darkMode).statusWarning
                })
              }

              Row() {
                Text($r('app.string.import_strategy_skip'))
                  .fontSize(ClavigerTypography.rowSubtitle)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .layoutWeight(1)
                Toggle({ type: ToggleType.Switch, isOn: this.importSkipDuplicates })
                  .onChange((isOn: boolean) => {
                    this.importSkipDuplicates = isOn;
                  })
              }
              .width('100%')

              Row({ space: ClavigerSpacing.sm }) {
                Button($r('app.string.import_title'))
                  .height(ClavigerLayout.compactTouchTarget)
                  .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                  .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                  .borderRadius(ClavigerRadius.control)
                  .enabled(!this.importBusy)
                  .onClick(() => {
                    this.handleConfirmImport();
                  })

                Button($r('app.string.common_cancel'))
                  .height(ClavigerLayout.compactTouchTarget)
                  .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .borderRadius(ClavigerRadius.control)
                  .onClick(() => {
                    this.clearStagedImport();
                  })
              }
            }
            .width('100%')
            .padding(ClavigerSpacing.sm)
            .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
            .borderRadius(ClavigerRadius.control)
          }

          if (this.importStatusMessage.length > 0) {
            Text(this.importStatusMessage)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).accentPrimary)
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)

        Column({ space: ClavigerSpacing.sm }) {
          Text($r('app.string.export_title'))
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text($r('app.string.export_subtitle'))
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)

          Row({ space: ClavigerSpacing.sm }) {
            Button($r('app.string.export_encrypted_btn'))
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .borderRadius(ClavigerRadius.control)
              .enabled(this.session.unlocked)
              .onClick(() => {
                this.showExportEncryptedForm = !this.showExportEncryptedForm;
                this.showExportJsonConfirm = false;
                this.exportStatusMessage = '';
              })

            Button($r('app.string.export_json_btn'))
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .enabled(this.session.unlocked)
              .onClick(() => {
                this.showExportJsonConfirm = !this.showExportJsonConfirm;
                this.showExportEncryptedForm = false;
                this.exportStatusMessage = '';
              })
          }

          if (this.showExportEncryptedForm) {
            Row({ space: ClavigerSpacing.sm }) {
              TextInput({ placeholder: $r('app.string.export_password_placeholder'), text: this.exportPassword })
                .type(InputType.Password)
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.exportPassword = val;
                })
              Button($r('app.string.common_save'))
                .height(ClavigerLayout.compactTouchTarget)
                .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                .borderRadius(ClavigerRadius.control)
                .onClick(() => {
                  this.handleExportEncrypted();
                })
            }
            .width('100%')
          }

          if (this.showExportJsonConfirm) {
            Column({ space: ClavigerSpacing.xs }) {
              Text($r('app.string.export_json_warning'))
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).statusWarning)
              Row({ space: ClavigerSpacing.sm }) {
                Button($r('app.string.common_confirm'))
                  .height(ClavigerLayout.compactTouchTarget)
                  .backgroundColor(getClavigerColors(this.darkMode).statusDanger)
                  .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                  .borderRadius(ClavigerRadius.control)
                  .onClick(() => {
                    this.handleExportJson();
                  })
                Button($r('app.string.common_cancel'))
                  .height(ClavigerLayout.compactTouchTarget)
                  .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .borderRadius(ClavigerRadius.control)
                  .onClick(() => {
                    this.showExportJsonConfirm = false;
                  })
              }
            }
            .width('100%')
            .padding(ClavigerSpacing.sm)
            .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
            .borderRadius(ClavigerRadius.control)
          }

          if (this.exportStatusMessage.length > 0) {
            Text(this.exportStatusMessage)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).accentPrimary)
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)

        Column({ space: ClavigerSpacing.sm }) {
          Text($r('app.string.settings_vault_sync_status'))
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text(`Mode: ${this.session.mode === 'local' ? 'Local Vault (.claviger)' : 'Remote Server'}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          Text(`Keyfile: ${this.session.keyFilePath ? this.session.keyFilePath : 'Not attached'}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          if (this.session.usingNativeCore) {
            Text('Core Engine: Rust NAPI (.so)')
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
          } else {
            Text($r('app.string.settings_preview_demo'))
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
          }

          Row({ space: ClavigerSpacing.sm }) {
            Button($r('app.string.settings_sync_refresh'))
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => this.handleSyncNow())

            Button($r('app.string.settings_lock_vault'))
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
          Text($r('app.string.settings_about_claviger'))
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text(`Version ${APP_VERSION}`)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)

          Row({ space: ClavigerSpacing.sm }) {
            Text($r('app.string.settings_author'))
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
