import {
  ColorCodedSecret,
  copySecretWithFeedback,
  PasswordStrengthBar,
  SymbolIconButton
} from '../components/ClavigerComponents';
import { STORAGE_KEY_CLIPBOARD_CLEAR_SEC } from '../model/VaultTypes';
import {
  generatePassphrase,
  generatePassword,
  generatePin,
  GeneratorHistoryEntry,
  generatorHistoryStore,
  GeneratorMode
} from '../services/PasswordGeneratorService';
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

@Entry
@Component
export struct GeneratorPage {
  @Prop darkMode: boolean = false;
  onUsePassword?: (value: string) => void;
  onClose?: () => void;

  @StorageProp(STORAGE_KEY_CLIPBOARD_CLEAR_SEC) clipboardClearSec: number = ClavigerFoldable.clipboardAutoClearSec;

  @State mode: GeneratorMode = 'password';
  @State generatedValue: string = '';
  @State passwordLength: number = 20;
  @State includeUpper: boolean = true;
  @State includeLower: boolean = true;
  @State includeDigits: boolean = true;
  @State includeSymbols: boolean = true;
  @State excludeAmbiguous: boolean = true;

  @State wordCount: number = 5;
  @State separator: string = '-';
  @State capitalizeWords: boolean = true;
  @State includeNumber: boolean = true;

  @State pinLength: number = 6;
  @State history: GeneratorHistoryEntry[] = generatorHistoryStore.list();
  @State errorMessage: string = '';

  aboutToAppear(): void {
    this.regenerate();
  }

  private regenerate(): void {
    this.errorMessage = '';
    try {
      if (this.mode === 'password') {
        this.generatedValue = generatePassword({
          length: this.passwordLength,
          uppercase: this.includeUpper,
          lowercase: this.includeLower,
          digits: this.includeDigits,
          symbols: this.includeSymbols,
          excludeAmbiguous: this.excludeAmbiguous
        });
      } else if (this.mode === 'passphrase') {
        this.generatedValue = generatePassphrase({
          wordCount: this.wordCount,
          separator: this.separator,
          capitalize: this.capitalizeWords,
          includeNumber: this.includeNumber
        });
      } else {
        this.generatedValue = generatePin(this.pinLength);
      }
    } catch {
      this.errorMessage = 'CSPRNG unavailable';
    }
  }

  private handleCopyCurrent(): void {
    if (this.generatedValue.length === 0) {
      return;
    }
    this.history = generatorHistoryStore.record(this.generatedValue, this.mode);
    copySecretWithFeedback('Password', this.generatedValue, this.clipboardClearSec);
  }

  private handleUseCurrent(): void {
    if (this.generatedValue.length === 0) {
      return;
    }
    this.history = generatorHistoryStore.record(this.generatedValue, this.mode);
    if (this.onUsePassword) {
      this.onUsePassword(this.generatedValue);
    }
  }

  @Builder
  ModeTabButton(target: GeneratorMode, label: Resource) {
    Button(label)
      .layoutWeight(1)
      .height(ClavigerLayout.controlHeight)
      .fontSize(ClavigerTypography.chip)
      .borderRadius(ClavigerRadius.pill)
      .backgroundColor(
        this.mode === target
          ? getClavigerColors(this.darkMode).accentPrimary
          : getClavigerColors(this.darkMode).bgChip
      )
      .fontColor(
        this.mode === target
          ? getClavigerColors(this.darkMode).textOnAccent
          : getClavigerColors(this.darkMode).textPrimary
      )
      .onClick(() => {
        this.mode = target;
        this.regenerate();
      })
  }

  @Builder
  SeparatorButton(sep: string, display: string) {
    Button(display)
      .height(ClavigerLayout.controlHeight)
      .fontSize(ClavigerTypography.chip)
      .borderRadius(ClavigerRadius.control)
      .backgroundColor(
        this.separator === sep
          ? getClavigerColors(this.darkMode).accentPrimary
          : getClavigerColors(this.darkMode).bgChip
      )
      .fontColor(
        this.separator === sep
          ? getClavigerColors(this.darkMode).textOnAccent
          : getClavigerColors(this.darkMode).textPrimary
      )
      .onClick(() => {
        this.separator = sep;
        this.regenerate();
      })
  }

  build() {
    Scroll() {
      Column({ space: ClavigerSpacing.md }) {
        Row({ space: ClavigerSpacing.sm }) {
          if (this.onClose) {
            SymbolIconButton({
              darkMode: this.darkMode,
              symbol: $r('sys.symbol.xmark'),
              labelText: 'Close',
              onAction: () => {
                if (this.onClose) {
                  this.onClose();
                }
              }
            })
          }
          Text($r('app.string.tab_generator'))
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)
        }
        .width('100%')

        // Mode Switcher
        Row({ space: ClavigerSpacing.xs }) {
          this.ModeTabButton('password', $r('app.string.gen_mode_password'))
          this.ModeTabButton('passphrase', $r('app.string.gen_mode_passphrase'))
          this.ModeTabButton('pin', $r('app.string.gen_mode_pin'))
        }
        .width('100%')

        // Output Preview Card
        Column({ space: ClavigerSpacing.sm }) {
          if (this.generatedValue.length > 0) {
            ColorCodedSecret({
              darkMode: this.darkMode,
              secret: this.generatedValue,
              textSize: ClavigerTypography.sectionTitle
            })
          }
          if (this.errorMessage.length > 0) {
            Text(this.errorMessage)
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).statusDanger)
          }
          if (this.mode !== 'pin' && this.generatedValue.length > 0) {
            PasswordStrengthBar({
              darkMode: this.darkMode,
              password: this.generatedValue
            })
          }

          Row({ space: ClavigerSpacing.sm }) {
            Button($r('app.string.gen_regenerate'))
              .layoutWeight(1)
              .height(ClavigerLayout.minTouchTarget)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .onClick(() => this.regenerate())

            Button($r('app.string.gen_copy'))
              .layoutWeight(1)
              .height(ClavigerLayout.minTouchTarget)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .onClick(() => this.handleCopyCurrent())
          }
          .width('100%')

          if (this.onUsePassword) {
            Button($r('app.string.gen_use_password'))
              .width('100%')
              .height(ClavigerLayout.minTouchTarget)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(getClavigerColors(this.darkMode).statusSuccess)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .onClick(() => this.handleUseCurrent())
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)
        .border({
          width: ClavigerStroke.hairline,
          color: getClavigerColors(this.darkMode).borderHairline
        })

        // Options Card
        Column({ space: ClavigerSpacing.sm }) {
          if (this.mode === 'password') {
            Row() {
              Text($r('app.string.gen_length'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Text(`${this.passwordLength}`)
                .fontSize(ClavigerTypography.body)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).accentPrimary)
            }
            .width('100%')

            Slider({
              value: this.passwordLength,
              min: 8,
              max: 128,
              step: 1
            })
              .width('100%')
              .selectedColor(getClavigerColors(this.darkMode).accentPrimary)
              .onChange((val: number) => {
                this.passwordLength = Math.round(val);
                this.regenerate();
              })

            Row() {
              Text($r('app.string.gen_uppercase'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.includeUpper })
                .onChange((isOn: boolean) => {
                  this.includeUpper = isOn;
                  this.regenerate();
                })
            }
            .width('100%')

            Row() {
              Text($r('app.string.gen_lowercase'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.includeLower })
                .onChange((isOn: boolean) => {
                  this.includeLower = isOn;
                  this.regenerate();
                })
            }
            .width('100%')

            Row() {
              Text($r('app.string.gen_digits'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.includeDigits })
                .onChange((isOn: boolean) => {
                  this.includeDigits = isOn;
                  this.regenerate();
                })
            }
            .width('100%')

            Row() {
              Text($r('app.string.gen_symbols'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.includeSymbols })
                .onChange((isOn: boolean) => {
                  this.includeSymbols = isOn;
                  this.regenerate();
                })
            }
            .width('100%')

            Row() {
              Text($r('app.string.gen_exclude_ambiguous'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.excludeAmbiguous })
                .onChange((isOn: boolean) => {
                  this.excludeAmbiguous = isOn;
                  this.regenerate();
                })
            }
            .width('100%')
          } else if (this.mode === 'passphrase') {
            Row() {
              Text($r('app.string.gen_word_count'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Text(`${this.wordCount}`)
                .fontSize(ClavigerTypography.body)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).accentPrimary)
            }
            .width('100%')

            Slider({
              value: this.wordCount,
              min: 4,
              max: 12,
              step: 1
            })
              .width('100%')
              .selectedColor(getClavigerColors(this.darkMode).accentPrimary)
              .onChange((val: number) => {
                this.wordCount = Math.round(val);
                this.regenerate();
              })

            Row({ space: ClavigerSpacing.xs }) {
              Text($r('app.string.gen_separator'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              this.SeparatorButton('-', '-')
              this.SeparatorButton(' ', '␣')
              this.SeparatorButton('.', '.')
              this.SeparatorButton('_', '_')
            }
            .width('100%')

            Row() {
              Text($r('app.string.gen_capitalize'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.capitalizeWords })
                .onChange((isOn: boolean) => {
                  this.capitalizeWords = isOn;
                  this.regenerate();
                })
            }
            .width('100%')

            Row() {
              Text($r('app.string.gen_include_number'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Toggle({ type: ToggleType.Switch, isOn: this.includeNumber })
                .onChange((isOn: boolean) => {
                  this.includeNumber = isOn;
                  this.regenerate();
                })
            }
            .width('100%')
          } else {
            Row() {
              Text($r('app.string.gen_pin_digits'))
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              Text(`${this.pinLength}`)
                .fontSize(ClavigerTypography.body)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).accentPrimary)
            }
            .width('100%')

            Slider({
              value: this.pinLength,
              min: 4,
              max: 12,
              step: 1
            })
              .width('100%')
              .selectedColor(getClavigerColors(this.darkMode).accentPrimary)
              .onChange((val: number) => {
                this.pinLength = Math.round(val);
                this.regenerate();
              })
          }
        }
        .width('100%')
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)

        // Copy History Card
        Column({ space: ClavigerSpacing.sm }) {
          Row() {
            Text($r('app.string.gen_history_title'))
              .fontSize(ClavigerTypography.rowTitle)
              .fontWeight(FontWeight.Medium)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            if (this.history.length > 0) {
              Button($r('app.string.gen_clear_history'))
                .height(32)
                .fontSize(ClavigerTypography.chip)
                .borderRadius(ClavigerRadius.pill)
                .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
                .onClick(() => {
                  generatorHistoryStore.clear();
                  this.history = [];
                })
            }
          }
          .width('100%')

          if (this.history.length === 0) {
            Text($r('app.string.gen_history_empty'))
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textTertiary)
          } else {
            ForEach(this.history, (entry: GeneratorHistoryEntry) => {
              Row({ space: ClavigerSpacing.sm }) {
                Text(entry.value)
                  .fontSize(ClavigerTypography.rowSubtitle)
                  .fontFamily('monospace')
                  .direction(Direction.Ltr)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                  .layoutWeight(1)
                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: $r('sys.symbol.rectangle_on_rectangle'),
                  labelText: 'Copy history entry',
                  onAction: () => {
                    copySecretWithFeedback('Password', entry.value, this.clipboardClearSec);
                  }
                })
              }
              .width('100%')
              .padding({ top: ClavigerSpacing.xs, bottom: ClavigerSpacing.xs })
            }, (entry: GeneratorHistoryEntry) => entry.id)
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)
      }
      .padding(ClavigerSpacing.md)
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}
