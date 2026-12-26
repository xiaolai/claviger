import common from '@ohos.app.ability.common';
import cryptoFramework from '@ohos.security.cryptoFramework';
import {
  PasswordStrengthBar,
  RepromptDialog,
  showClavigerToast,
  SymbolIconButton
} from '../components/ClavigerComponents';
import { CipherItem, CipherType, VaultFolder } from '../model/VaultTypes';
import { TotpScannerService } from '../services/TotpScannerService';
import { GeneratorPage } from './GeneratorPage';
import {
  ClavigerLayout,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerTypography,
  getClavigerColors
} from '../theme/ClavigerTokens';

@Entry
@Component
export struct CipherEditPage {
  @Prop darkMode: boolean = false;
  @Prop initialCipher: CipherItem;
  @Prop repromptVerified: boolean = false;
  @Prop folders: VaultFolder[] = [];
  onSave?: (item: CipherItem) => void;
  onCancel?: () => void;

  @State editUnlocked: boolean = true;
  @State itemType: CipherType = CipherType.Login;
  @State name: string = '';
  @State folderId: string = '';
  @State favorite: boolean = false;
  @State showGeneratorModal: boolean = false;
  @State reprompt: boolean = false;
  @State username: string = '';
  @State password: string = '';
  @State showPassword: boolean = false;
  @State totpUri: string = '';
  @State uriText: string = '';
  private initialUriText: string = '';
  @State notes: string = '';
  @State cardHolderName: string = '';
  @State cardNumber: string = '';
  @State cardExpMonth: string = '';
  @State cardExpYear: string = '';
  @State cardCode: string = '';
  @State showCardCode: boolean = false;
  @State identityFullName: string = '';
  @State identityEmail: string = '';
  @State identityPhone: string = '';
  @State identityCompany: string = '';
  @State identityAddress: string = '';
  @State identitySsn: string = '';
  @State identityPassportNumber: string = '';
  @State identityLicenseNumber: string = '';
  @State scanStatus: string = '';
  @State generatorError: string = '';

  aboutToAppear(): void {
    if (this.initialCipher && this.initialCipher.id && this.initialCipher.reprompt === true && !this.repromptVerified) {
      this.editUnlocked = false;
      return;
    }
    this.editUnlocked = true;
    this.loadCipherFields();
  }

  private loadCipherFields(): void {
    if (this.initialCipher) {
      this.itemType = this.initialCipher.type;
      this.name = this.initialCipher.name || '';
      this.folderId = this.initialCipher.folderId || '';
      this.favorite = this.initialCipher.favorite === true;
      this.reprompt = this.initialCipher.reprompt === true;
      this.username = this.initialCipher.username || '';
      this.password = this.initialCipher.password || '';
      this.totpUri = this.initialCipher.totpUri || '';
      this.uriText = (this.initialCipher.uris || []).join('\n');
      this.initialUriText = this.uriText;
      this.notes = this.initialCipher.notes || '';
      this.cardHolderName = this.initialCipher.cardHolderName || '';
      this.cardNumber = this.initialCipher.cardNumber || '';
      this.cardExpMonth = this.initialCipher.cardExpMonth || '';
      this.cardExpYear = this.initialCipher.cardExpYear || '';
      this.cardCode = this.initialCipher.cardCode || '';
      this.identityFullName = this.initialCipher.identityFullName || '';
      this.identityEmail = this.initialCipher.identityEmail || '';
      this.identityPhone = this.initialCipher.identityPhone || '';
      this.identityCompany = this.initialCipher.identityCompany || '';
      this.identityAddress = this.initialCipher.identityAddress || '';
      this.identitySsn = this.initialCipher.identitySsn || '';
      this.identityPassportNumber = this.initialCipher.identityPassportNumber || '';
      this.identityLicenseNumber = this.initialCipher.identityLicenseNumber || '';
    }
  }

  private generateStrongPassword(length: number = 20): void {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+';
    const maxUnbiased = Math.floor(256 / alphabet.length) * alphabet.length;
    this.generatorError = '';
    try {
      const rand = cryptoFramework.createRandom();
      let out = '';
      while (out.length < length) {
        const needed = Math.max(length - out.length, 8) * 2;
        const blob = rand.generateRandomSync(needed);
        const bytes = blob.data;
        for (let i = 0; i < bytes.length && out.length < length; i++) {
          const b = bytes[i];
          if (b < maxUnbiased) {
            out += alphabet.charAt(b % alphabet.length);
          }
        }
      }
      this.password = out;
      showClavigerToast('Generated 20-char CSPRNG password');
    } catch {
      this.generatorError = 'Hardware CSPRNG unavailable in previewer.';
    }
  }

  private async handleScanOtpQr(): Promise<void> {
    let uiContext: common.UIAbilityContext | undefined = undefined;
    try {
      uiContext = getContext(this) as common.UIAbilityContext;
    } catch {
      uiContext = undefined;
    }
    const result = await TotpScannerService.scanOtpQr(uiContext);
    if (result.ok && result.rawUri) {
      this.totpUri = result.rawUri;
      this.scanStatus = 'Imported TOTP secret via HarmonyOS Scan Kit';
    } else {
      this.scanStatus = result.error || 'QR scan failed';
    }
  }

  private handleSubmit(): void {
    if (!this.name.trim()) {
      showClavigerToast('Item name is required');
      return;
    }
    const uris = this.initialCipher && this.uriText === this.initialUriText
      ? (this.initialCipher.uris || []).slice()
      : this.uriText
          .split('\n')
          .map((u: string) => u.trim())
          .filter((u: string) => u.length > 0);
    const updated: CipherItem = {
      id: this.initialCipher?.id || '',
      type: this.itemType,
      name: this.name.trim(),
      folderId: this.folderId.length > 0 ? this.folderId : undefined,
      favorite: this.favorite,
      reprompt: this.reprompt,
      username: this.itemType === CipherType.Login ? this.username : undefined,
      password: this.itemType === CipherType.Login ? this.password : undefined,
      totpUri: this.itemType === CipherType.Login && this.totpUri ? this.totpUri : undefined,
      uris: this.itemType === CipherType.Login ? uris : [],
      notes: this.notes,
      cardHolderName: this.itemType === CipherType.Card ? this.cardHolderName : undefined,
      cardNumber: this.itemType === CipherType.Card ? this.cardNumber : undefined,
      cardExpMonth: this.itemType === CipherType.Card ? this.cardExpMonth : undefined,
      cardExpYear: this.itemType === CipherType.Card ? this.cardExpYear : undefined,
      cardCode: this.itemType === CipherType.Card ? this.cardCode : undefined,
      identityFullName: this.itemType === CipherType.Identity ? this.identityFullName : undefined,
      identityEmail: this.itemType === CipherType.Identity ? this.identityEmail : undefined,
      identityPhone: this.itemType === CipherType.Identity ? this.identityPhone : undefined,
      identityCompany: this.itemType === CipherType.Identity ? this.identityCompany : undefined,
      identityAddress: this.itemType === CipherType.Identity ? this.identityAddress : undefined,
      identitySsn: this.itemType === CipherType.Identity ? this.identitySsn : undefined,
      identityPassportNumber: this.itemType === CipherType.Identity ? this.identityPassportNumber : undefined,
      identityLicenseNumber: this.itemType === CipherType.Identity ? this.identityLicenseNumber : undefined,
      fields: this.initialCipher?.fields || [],
      updatedAt: new Date().toISOString()
    };
    if (this.onSave) {
      this.onSave(updated);
    }
  }

  @Builder
  TypeChip(label: Resource, targetType: CipherType) {
    Button(label)
      .height(ClavigerLayout.controlHeight)
      .fontSize(ClavigerTypography.chip)
      .borderRadius(ClavigerRadius.pill)
      .backgroundColor(
        this.itemType === targetType
          ? getClavigerColors(this.darkMode).accentPrimary
          : getClavigerColors(this.darkMode).bgChip
      )
      .fontColor(
        this.itemType === targetType
          ? getClavigerColors(this.darkMode).textOnAccent
          : getClavigerColors(this.darkMode).textPrimary
      )
      .onClick(() => {
        this.itemType = targetType;
      })
  }

  build() {
    Stack() {
      if (!this.editUnlocked) {
        RepromptDialog({
          darkMode: this.darkMode,
          actionLabel: 'edit this protected item',
          onVerified: () => {
            this.editUnlocked = true;
            this.loadCipherFields();
          },
          onCancel: () => {
            if (this.onCancel) {
              this.onCancel();
            }
          }
        })
      } else {
        Scroll() {
      Column({ space: ClavigerSpacing.md }) {
        // Top Icon Bar
        Row({ space: ClavigerSpacing.sm }) {
          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.xmark'),
            labelText: 'Cancel edit',
            onAction: () => {
              if (this.onCancel) {
                this.onCancel();
              }
            }
          })

          Text(this.initialCipher?.id ? $r('app.string.edit_item_title') : $r('app.string.vault_new_item'))
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)

          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.checkmark'),
            tintColor: getClavigerColors(this.darkMode).textOnAccent,
            bgColor: getClavigerColors(this.darkMode).accentPrimary,
            labelText: 'Save item',
            onAction: () => this.handleSubmit()
          })
        }
        .width('100%')

        // Type Selector
        Scroll() {
          Row({ space: ClavigerSpacing.xs }) {
            this.TypeChip($r('app.string.cat_login'), CipherType.Login)
            this.TypeChip($r('app.string.cat_card'), CipherType.Card)
            this.TypeChip($r('app.string.cat_identity'), CipherType.Identity)
            this.TypeChip($r('app.string.cat_note'), CipherType.SecureNote)
          }
        }
        .scrollable(ScrollDirection.Horizontal)
        .scrollBar(BarState.Off)

        // Core Metadata Card
        Column({ space: ClavigerSpacing.sm }) {
          TextInput({ placeholder: $r('app.string.edit_item_name'), text: this.name })
            .backgroundColor(getClavigerColors(this.darkMode).bgInput)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .borderRadius(ClavigerRadius.control)
            .onChange((val: string) => {
              this.name = val;
            })

          if (this.folders.length > 0) {
            Column({ space: ClavigerSpacing.xs }) {
              Text($r('app.string.folder_label'))
                .fontSize(ClavigerTypography.captionCompact)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
              Scroll() {
                Row({ space: ClavigerSpacing.xs }) {
                  Button($r('app.string.folder_none'))
                    .height(32)
                    .fontSize(ClavigerTypography.chip)
                    .borderRadius(ClavigerRadius.pill)
                    .backgroundColor(
                      this.folderId.length === 0
                        ? getClavigerColors(this.darkMode).accentPrimary
                        : getClavigerColors(this.darkMode).bgChip
                    )
                    .fontColor(
                      this.folderId.length === 0
                        ? getClavigerColors(this.darkMode).textOnAccent
                        : getClavigerColors(this.darkMode).textPrimary
                    )
                    .onClick(() => {
                      this.folderId = '';
                    })
                  ForEach(this.folders, (f: VaultFolder) => {
                    Button(f.name)
                      .height(32)
                      .fontSize(ClavigerTypography.chip)
                      .borderRadius(ClavigerRadius.pill)
                      .backgroundColor(
                        this.folderId === f.id
                          ? getClavigerColors(this.darkMode).accentPrimary
                          : getClavigerColors(this.darkMode).bgChip
                      )
                      .fontColor(
                        this.folderId === f.id
                          ? getClavigerColors(this.darkMode).textOnAccent
                          : getClavigerColors(this.darkMode).textPrimary
                      )
                      .onClick(() => {
                        this.folderId = f.id;
                      })
                  }, (f: VaultFolder) => f.id)
                }
              }
              .scrollable(ScrollDirection.Horizontal)
              .scrollBar(BarState.Off)
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
          }

          Row() {
            Text($r('app.string.edit_favorite'))
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.favorite })
              .onChange((isOn: boolean) => {
                this.favorite = isOn;
              })
          }
          .width('100%')

          Row() {
            Text($r('app.string.edit_reprompt'))
              .fontSize(ClavigerTypography.body)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.reprompt })
              .onChange((isOn: boolean) => {
                this.reprompt = isOn;
              })
          }
          .width('100%')
        }
        .width('100%')
        .padding(ClavigerSpacing.md)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.row)

        // Login Fields
        if (this.itemType === CipherType.Login) {
          Column({ space: ClavigerSpacing.sm }) {
            TextInput({ placeholder: 'Username / Email', text: this.username })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.username = val;
              })

            Row({ space: ClavigerSpacing.xs }) {
              TextInput({ placeholder: 'Password', text: this.password })
                .type(this.showPassword ? InputType.Normal : InputType.Password)
                .showPasswordIcon(false)
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.password = val;
                })

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: this.showPassword ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
                labelText: this.showPassword ? 'Hide password' : 'Show password',
                onAction: () => {
                  this.showPassword = !this.showPassword;
                }
              })

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.key'),
                tintColor: getClavigerColors(this.darkMode).textOnAccent,
                bgColor: getClavigerColors(this.darkMode).accentPrimary,
                labelText: 'Open password generator',
                onAction: () => {
                  this.showGeneratorModal = true;
                }
              })
            }
            .width('100%')

            if (this.password.length > 0) {
              PasswordStrengthBar({
                darkMode: this.darkMode,
                password: this.password
              })
            }

            if (this.generatorError.length > 0) {
              Text(this.generatorError)
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).statusDanger)
            }

            Row({ space: ClavigerSpacing.xs }) {
              TextInput({ placeholder: 'TOTP Secret or otpauth:// URI', text: this.totpUri })
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.totpUri = val;
                })

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.qrcode'),
                tintColor: getClavigerColors(this.darkMode).textOnAccent,
                bgColor: getClavigerColors(this.darkMode).accentSecondary,
                labelText: 'Scan TOTP QR code',
                onAction: () => {
                  this.handleScanOtpQr();
                }
              })
            }
            .width('100%')

            if (this.scanStatus.length > 0) {
              Text(this.scanStatus)
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).statusSuccess)
            }

            TextArea({ placeholder: 'Website URIs (one per line)', text: this.uriText })
              .height(84)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.uriText = val;
              })
          }
          .width('100%')
          .padding(ClavigerSpacing.md)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.row)
        }

        // Card Fields
        if (this.itemType === CipherType.Card) {
          Column({ space: ClavigerSpacing.sm }) {
            TextInput({ placeholder: 'Cardholder Name', text: this.cardHolderName })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.cardHolderName = val;
              })

            TextInput({ placeholder: 'Card Number', text: this.cardNumber })
              .type(InputType.Number)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.cardNumber = val;
              })

            Row({ space: ClavigerSpacing.sm }) {
              TextInput({ placeholder: 'Exp Month (MM)', text: this.cardExpMonth })
                .type(InputType.Number)
                .maxLength(2)
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.cardExpMonth = val;
                })

              TextInput({ placeholder: 'Exp Year (YYYY)', text: this.cardExpYear })
                .type(InputType.Number)
                .maxLength(4)
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.cardExpYear = val;
                })
            }
            .width('100%')

            Row({ space: ClavigerSpacing.xs }) {
              TextInput({ placeholder: 'Security Code (CVV)', text: this.cardCode })
                .type(this.showCardCode ? InputType.Number : InputType.NUMBER_PASSWORD)
                .showPasswordIcon(false)
                .maxLength(4)
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.cardCode = val;
                })

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: this.showCardCode ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
                labelText: this.showCardCode ? 'Hide security code' : 'Show security code',
                onAction: () => {
                  this.showCardCode = !this.showCardCode;
                }
              })
            }
            .width('100%')
          }
          .width('100%')
          .padding(ClavigerSpacing.md)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.row)
        }

        // Identity Fields
        if (this.itemType === CipherType.Identity) {
          Column({ space: ClavigerSpacing.sm }) {
            TextInput({ placeholder: 'Full Name', text: this.identityFullName })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityFullName = val;
              })

            TextInput({ placeholder: 'Email Address', text: this.identityEmail })
              .type(InputType.Email)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityEmail = val;
              })

            TextInput({ placeholder: 'Phone Number', text: this.identityPhone })
              .type(InputType.PhoneNumber)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityPhone = val;
              })

            TextInput({ placeholder: 'Company / Organization', text: this.identityCompany })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityCompany = val;
              })

            TextInput({ placeholder: 'Street Address', text: this.identityAddress })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityAddress = val;
              })

            TextInput({ placeholder: 'SSN (optional)', text: this.identitySsn })
              .type(InputType.Password)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identitySsn = val;
              })

            TextInput({ placeholder: 'Passport Number (optional)', text: this.identityPassportNumber })
              .type(InputType.Password)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityPassportNumber = val;
              })

            TextInput({ placeholder: 'Driver License Number (optional)', text: this.identityLicenseNumber })
              .type(InputType.Password)
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onChange((val: string) => {
                this.identityLicenseNumber = val;
              })
          }
          .width('100%')
          .padding(ClavigerSpacing.md)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.row)
        }

        // Notes Card
        TextArea({ placeholder: $r('app.string.detail_notes'), text: this.notes })
          .height(120)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .borderRadius(ClavigerRadius.row)
          .onChange((val: string) => {
            this.notes = val;
          })
      }
      .padding(ClavigerSpacing.lg)
        }
        .width('100%')
        .height('100%')
      }

      if (this.showGeneratorModal) {
        GeneratorPage({
          darkMode: this.darkMode,
          onUsePassword: (val: string) => {
            this.password = val;
            this.showGeneratorModal = false;
          },
          onClose: () => {
            this.showGeneratorModal = false;
          }
        })
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}
