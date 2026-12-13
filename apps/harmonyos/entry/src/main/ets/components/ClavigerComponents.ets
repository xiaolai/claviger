/**
 * Shared Icon-First UI Components for Claviger HarmonyOS NEXT (API 12)
 * Uses native SymbolGlyph icons, >= 44vp/48vp touch targets, and ClavigerTokens.
 */
import pasteboard from '@ohos.pasteboard';
import promptAction from '@ohos.promptAction';
import vibrator from '@ohos.vibrator';
import { verifyMasterPassword } from '../bridge/ClavigerCoreBridge';
import { BrandIconEntry } from '../model/BrandIconCatalogData';
import { resolveBrandIcon } from '../model/BrandIconCatalog';
import { CipherType } from '../model/VaultTypes';
import {
  ClavigerFoldable,
  ClavigerIconSize,
  ClavigerLayout,
  ClavigerOpacity,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerStroke,
  ClavigerTypography,
  getBadgeColor,
  getClavigerColors
} from '../theme/ClavigerTokens';

let activeClipboardClearTimer: number = -1;

export interface PasteboardDataLike {
  getPrimaryText(): string;
}

export interface SystemPasteboardLike {
  getChangeCount?(): number;
  getData?(): Promise<PasteboardDataLike>;
  clearData(): Promise<void>;
}

/**
 * Clears the system pasteboard ONLY when ownership can be verified without
 * clobbering newer user clipboard data:
 * 1. Prefers permission-free `getChangeCount()` (API 12+) when `expectedChangeCount` is recorded.
 * 2. Falls back to `getData()` primary-text comparison only when `expectedChangeCount` is unavailable.
 */
export async function clearClipboardIfUnchanged(
  systemPasteboard: SystemPasteboardLike,
  expectedSecret: string,
  expectedChangeCount?: number
): Promise<boolean> {
  try {
    if (
      expectedChangeCount !== undefined &&
      expectedChangeCount >= 0 &&
      typeof systemPasteboard.getChangeCount === 'function'
    ) {
      const currentChangeCount = systemPasteboard.getChangeCount();
      if (currentChangeCount !== expectedChangeCount) {
        return false;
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
    // Do not clear when pasteboard ownership cannot be verified (e.g. missing READ_PASTEBOARD).
    return false;
  }
}

export function triggerCopyHaptic(): void {
  try {
    vibrator.startVibration(
      { type: 'time', duration: 15 },
      { id: 0, usage: 'touch' }
    ).catch(() => {
      // Ignore previewer vibration errors.
    });
  } catch {
    // Previewer fallback when @ohos.vibrator is unavailable.
  }
}

export function showClavigerToast(message: string): void {
  try {
    promptAction.showToast({
      message: message,
      duration: 2200
    });
  } catch {
    // Previewer fallback when @ohos.promptAction is unavailable.
  }
}

export function copySecretWithFeedback(
  label: string,
  value: string,
  clearSeconds: number = ClavigerFoldable.clipboardAutoClearSec,
  onBanner?: (msg: string) => void
): void {
  if (!value) {
    return;
  }
  const effectiveSec = clearSeconds >= 0 ? clearSeconds : ClavigerFoldable.clipboardAutoClearSec;
  let timedClearArmed = false;
  try {
    const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, value);
    const systemPasteboard = pasteboard.getSystemPasteboard();
    const supportsChangeCount = typeof systemPasteboard.getChangeCount === 'function';
    if (activeClipboardClearTimer >= 0) {
      clearTimeout(activeClipboardClearTimer);
      activeClipboardClearTimer = -1;
    }
    const copiedSecret = value;
    systemPasteboard.setData(data).then(() => {
      if (effectiveSec > 0 && supportsChangeCount) {
        const expectedChangeCount = systemPasteboard.getChangeCount();
        activeClipboardClearTimer = setTimeout(() => {
          activeClipboardClearTimer = -1;
          clearClipboardIfUnchanged(systemPasteboard, copiedSecret, expectedChangeCount).catch(() => {
            // Ignore previewer pasteboard errors.
          });
        }, effectiveSec * 1000);
      }
    }).catch(() => {
      // Ignore previewer pasteboard errors.
    });
    timedClearArmed = effectiveSec > 0 && supportsChangeCount;
  } catch {
    // Previewer fallback when @ohos.pasteboard is unavailable.
  }
  triggerCopyHaptic();
  const msg = timedClearArmed
    ? `${label} copied · Clears in ${effectiveSec}s`
    : `${label} copied`;
  showClavigerToast(msg);
  if (onBanner) {
    onBanner(msg);
  }
}

export function formatCardNumberGrouped(raw: string): string {
  const digits = raw.replace(/\s+/g, '');
  const parts: string[] = [];
  for (let i = 0; i < digits.length; i += 4) {
    parts.push(digits.slice(i, i + 4));
  }
  return parts.join(' ');
}

export function maskCardNumber(raw: string): string {
  const clean = raw.replace(/\s+/g, '');
  if (clean.length <= 4) {
    return '••••';
  }
  const last4 = clean.slice(-4);
  return `•••• •••• •••• ${last4}`;
}

export interface SecretCharCell {
  index: number;
  char: string;
  kind: 'letter' | 'digit' | 'symbol';
}

export function classifySecretChars(secret: string): SecretCharCell[] {
  const out: SecretCharCell[] = [];
  for (let i = 0; i < secret.length; i++) {
    const ch = secret.charAt(i);
    let kind: 'letter' | 'digit' | 'symbol' = 'symbol';
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
      kind = 'letter';
    } else if (ch >= '0' && ch <= '9') {
      kind = 'digit';
    }
    out.push({ index: i + 1, char: ch, kind: kind });
  }
  return out;
}

export interface PasswordStrengthResult {
  score: number;
  label: string;
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  if (!password || password.length === 0) {
    return { score: 0, label: 'Empty' };
  }
  let score = 0;
  if (password.length >= 8) score += 20;
  if (password.length >= 12) score += 20;
  if (password.length >= 16) score += 20;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 15;
  if (/[0-9]/.test(password)) score += 10;
  if (/[^a-zA-Z0-9]/.test(password)) score += 15;
  if (score >= 80) {
    return { score: 100, label: 'Strong' };
  }
  if (score >= 60) {
    return { score: 75, label: 'Good' };
  }
  if (score >= 40) {
    return { score: 50, label: 'Fair' };
  }
  return { score: 25, label: 'Weak' };
}

@Component
export struct ItemBadge {
  @Prop darkMode: boolean = false;
  @Prop title: string = 'C';
  @Prop host: string = '';
  @Prop itemType: CipherType = CipherType.Login;
  @Prop badgeSize: number = ClavigerLayout.badgeRow;

  private typeSymbol(): Resource | null {
    if (this.itemType === CipherType.Card) {
      return $r('sys.symbol.creditcard');
    }
    if (this.itemType === CipherType.SecureNote) {
      return $r('sys.symbol.doc_plaintext');
    }
    if (this.itemType === CipherType.Identity) {
      return $r('sys.symbol.person_crop_circle');
    }
    return null;
  }

  private resolvedBrand(): BrandIconEntry | null {
    if (this.itemType !== CipherType.Login) {
      return null;
    }
    return resolveBrandIcon(this.title, this.host);
  }

  private plateBackground(): ResourceColor {
    const brand = this.resolvedBrand();
    if (brand !== null) {
      return (0xFF000000 | brand.hexRgb) >>> 0;
    }
    return getBadgeColor(this.title, getClavigerColors(this.darkMode));
  }

  private brandGlyphScale(): number {
    return (this.badgeSize * 0.56) / 24.0;
  }

  build() {
    Stack({ alignContent: Alignment.Center }) {
      if (this.typeSymbol() !== null) {
        SymbolGlyph(this.typeSymbol() as Resource)
          .fontSize(Math.round(this.badgeSize * 0.52))
          .fontColor([getClavigerColors(this.darkMode).textOnAccent])
      } else if (this.resolvedBrand() !== null) {
        Path()
          .width(24)
          .height(24)
          .commands((this.resolvedBrand() as BrandIconEntry).svgPath)
          .fill(getClavigerColors(this.darkMode).textOnAccent)
          .scale({ x: this.brandGlyphScale(), y: this.brandGlyphScale() })
      } else {
        Text((this.title.trim().slice(0, 1) || 'C').toUpperCase())
          .fontSize(Math.round(this.badgeSize * 0.45))
          .fontWeight(FontWeight.Bold)
          .fontColor(getClavigerColors(this.darkMode).textOnAccent)
      }
    }
    .width(this.badgeSize)
    .height(this.badgeSize)
    .borderRadius(Math.round(this.badgeSize * 0.24))
    .backgroundColor(this.plateBackground())
  }
}

@Component
export struct SymbolIconButton {
  @Prop darkMode: boolean = false;
  @Prop symbol: Resource = $r('sys.symbol.doc_on_doc');
  @Prop iconSize: number = ClavigerIconSize.md;
  @Prop targetSize: number = ClavigerLayout.minTouchTarget;
  @Prop tintColor?: ResourceColor = undefined;
  @Prop bgColor?: ResourceColor = undefined;
  @Prop labelText: string = '';
  onAction?: () => void;

  private resolvedTint(): ResourceColor {
    return this.tintColor !== undefined
      ? this.tintColor
      : getClavigerColors(this.darkMode).textPrimary;
  }

  private resolvedBg(): ResourceColor {
    return this.bgColor !== undefined
      ? this.bgColor
      : getClavigerColors(this.darkMode).bgChip;
  }

  build() {
    Button({ type: ButtonType.Normal }) {
      SymbolGlyph(this.symbol)
        .fontSize(this.iconSize)
        .fontColor([this.resolvedTint()])
    }
    .width(this.targetSize)
    .height(this.targetSize)
    .borderRadius(ClavigerRadius.control)
    .backgroundColor(this.resolvedBg())
    .accessibilityText(this.labelText)
    .onClick(() => {
      if (this.onAction) {
        this.onAction();
      }
    })
  }
}

@Component
export struct TotpRing {
  @Prop darkMode: boolean = false;
  @Prop remainingSeconds: number = 30;
  @Prop period: number = 30;
  @Prop ringSize: number = ClavigerLayout.totpRingSize;
  @Prop strokeWidth: number = ClavigerStroke.totpRing;

  private isExpiring(): boolean {
    return this.remainingSeconds <= ClavigerLayout.totpExpiringThresholdSec;
  }

  build() {
    Stack({ alignContent: Alignment.Center }) {
      Progress({
        value: this.remainingSeconds,
        total: this.period > 0 ? this.period : 30,
        type: ProgressType.Ring
      })
        .width(this.ringSize)
        .height(this.ringSize)
        .color(
          this.isExpiring()
            ? getClavigerColors(this.darkMode).totpRingExpiring
            : getClavigerColors(this.darkMode).totpRingActive
        )
        .backgroundColor(getClavigerColors(this.darkMode).totpRingTrack)
        .style({ strokeWidth: this.strokeWidth })

      Text(`${this.remainingSeconds}`)
        .fontSize(ClavigerTypography.micro)
        .fontWeight(FontWeight.Medium)
        .fontColor(
          this.isExpiring()
            ? getClavigerColors(this.darkMode).totpRingExpiring
            : getClavigerColors(this.darkMode).textSecondary
        )
    }
    .width(this.ringSize)
    .height(this.ringSize)
  }
}

@Component
export struct ColorCodedSecret {
  @Prop darkMode: boolean = false;
  @Prop secret: string = '';
  @Prop textSize: number = ClavigerTypography.body;

  private colorForKind(kind: 'letter' | 'digit' | 'symbol'): ResourceColor {
    const colors = getClavigerColors(this.darkMode);
    if (kind === 'digit') {
      return colors.secretDigit;
    }
    if (kind === 'symbol') {
      return colors.secretSymbol;
    }
    return colors.secretLetter;
  }

  build() {
    Text() {
      ForEach(classifySecretChars(this.secret), (cell: SecretCharCell) => {
        Span(cell.char)
          .fontSize(this.textSize)
          .fontColor(this.colorForKind(cell.kind))
          .fontFamily('monospace')
      }, (cell: SecretCharCell) => `${cell.index}-${cell.char}`)
    }
    .direction(Direction.Ltr)
    .copyOption(CopyOptions.LocalDevice)
  }
}

@Component
export struct PasswordStrengthBar {
  @Prop darkMode: boolean = false;
  @Prop password: string = '';

  private strengthColor(score: number): ResourceColor {
    const colors = getClavigerColors(this.darkMode);
    if (score >= 80) {
      return colors.statusSuccess;
    }
    if (score >= 60) {
      return colors.accentPrimary;
    }
    if (score >= 40) {
      return colors.statusWarning;
    }
    return colors.statusDanger;
  }

  build() {
    Row({ space: ClavigerSpacing.sm }) {
      Progress({
        value: evaluatePasswordStrength(this.password).score,
        total: 100,
        type: ProgressType.Linear
      })
        .layoutWeight(1)
        .color(this.strengthColor(evaluatePasswordStrength(this.password).score))
        .backgroundColor(getClavigerColors(this.darkMode).totpRingTrack)

      Text(evaluatePasswordStrength(this.password).label)
        .fontSize(ClavigerTypography.captionCompact)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.strengthColor(evaluatePasswordStrength(this.password).score))
    }
    .width('100%')
  }
}

@Component
export struct LargeTypeSheet {
  @Prop darkMode: boolean = false;
  @Prop title: string = 'Password';
  @Prop secret: string = '';
  onCopy?: () => void;
  onClose?: () => void;

  private colorForKind(kind: 'letter' | 'digit' | 'symbol'): ResourceColor {
    const colors = getClavigerColors(this.darkMode);
    if (kind === 'digit') {
      return colors.secretDigit;
    }
    if (kind === 'symbol') {
      return colors.secretSymbol;
    }
    return colors.secretLetter;
  }

  build() {
    Column() {
      Column({ space: ClavigerSpacing.lg }) {
        Row({ space: ClavigerSpacing.sm }) {
          Text(`${this.title} · Large Type`)
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)

          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.doc_on_doc'),
            labelText: 'Copy secret',
            onAction: () => {
              if (this.onCopy) {
                this.onCopy();
              }
            }
          })

          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.xmark'),
            labelText: 'Close large type',
            onAction: () => {
              if (this.onClose) {
                this.onClose();
              }
            }
          })
        }
        .width('100%')

        Row({ space: ClavigerSpacing.md }) {
          Text('Letters')
            .fontSize(ClavigerTypography.captionCompact)
            .fontColor(getClavigerColors(this.darkMode).secretLetter)
          Text('·')
            .fontSize(ClavigerTypography.captionCompact)
            .fontColor(getClavigerColors(this.darkMode).textTertiary)
          Text('Digits')
            .fontSize(ClavigerTypography.captionCompact)
            .fontColor(getClavigerColors(this.darkMode).secretDigit)
          Text('·')
            .fontSize(ClavigerTypography.captionCompact)
            .fontColor(getClavigerColors(this.darkMode).textTertiary)
          Text('Symbols')
            .fontSize(ClavigerTypography.captionCompact)
            .fontColor(getClavigerColors(this.darkMode).secretSymbol)
        }

        Scroll() {
          Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.Start }) {
            ForEach(classifySecretChars(this.secret), (cell: SecretCharCell) => {
              Column({ space: ClavigerSpacing.xxs }) {
                Text(cell.char)
                  .fontSize(ClavigerTypography.largeTypeGlyph)
                  .fontWeight(FontWeight.Bold)
                  .fontFamily('monospace')
                  .fontColor(this.colorForKind(cell.kind))
                Text(`${cell.index}`)
                  .fontSize(ClavigerTypography.micro)
                  .fontColor(getClavigerColors(this.darkMode).textTertiary)
              }
              .width(ClavigerLayout.largeTypeCellSize)
              .padding({ top: ClavigerSpacing.xs, bottom: ClavigerSpacing.xs })
              .margin({ right: ClavigerSpacing.xs, bottom: ClavigerSpacing.xs })
              .backgroundColor(getClavigerColors(this.darkMode).bgInput)
              .borderRadius(ClavigerRadius.control)
              .alignItems(HorizontalAlign.Center)
            }, (cell: SecretCharCell) => `${cell.index}-${cell.char}`)
          }
          .width('100%')
        }
        .constraintSize({ maxHeight: 320 })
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
    .height('100%')
    .padding(ClavigerSpacing.lg)
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
    .opacity(ClavigerOpacity.full)
  }
}

@Component
export struct RepromptDialog {
  @Prop darkMode: boolean = false;
  @Prop actionLabel: string = 'view this protected secret';
  onVerified?: () => void;
  onCancel?: () => void;

  @State passwordInput: string = '';
  @State errorText: string = '';

  private handleConfirm(): void {
    const candidate = this.passwordInput;
    this.passwordInput = '';
    if (!verifyMasterPassword(candidate)) {
      this.errorText = 'Incorrect master password.';
      return;
    }
    this.errorText = '';
    if (this.onVerified) {
      this.onVerified();
    }
  }

  build() {
    Column() {
      Column({ space: ClavigerSpacing.md }) {
        Row({ space: ClavigerSpacing.sm }) {
          SymbolGlyph($r('sys.symbol.lock_shield_fill'))
            .fontSize(ClavigerIconSize.lg)
            .fontColor([getClavigerColors(this.darkMode).accentPrimary])
          Text('Master Password Required')
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)
        }
        .width('100%')

        Text(`Re-enter your master password to ${this.actionLabel}.`)
          .fontSize(ClavigerTypography.rowSubtitle)
          .fontColor(getClavigerColors(this.darkMode).textSecondary)

        TextInput({ placeholder: 'Master Password', text: this.passwordInput })
          .type(InputType.Password)
          .backgroundColor(getClavigerColors(this.darkMode).bgInput)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .borderRadius(ClavigerRadius.control)
          .onChange((val: string) => {
            this.passwordInput = val;
          })

        if (this.errorText.length > 0) {
          Text(this.errorText)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).statusDanger)
        }

        Row({ space: ClavigerSpacing.sm }) {
          Button('Cancel')
            .layoutWeight(1)
            .height(ClavigerLayout.compactTouchTarget)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(getClavigerColors(this.darkMode).bgChip)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .onClick(() => {
              this.passwordInput = '';
              this.errorText = '';
              if (this.onCancel) {
                this.onCancel();
              }
            })

          Button('Verify')
            .layoutWeight(1)
            .height(ClavigerLayout.compactTouchTarget)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
            .fontColor(getClavigerColors(this.darkMode).textOnAccent)
            .onClick(() => this.handleConfirm())
        }
        .width('100%')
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
    .height('100%')
    .padding(ClavigerSpacing.lg)
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}

@Component
export struct ConfirmDeleteDialog {
  @Prop darkMode: boolean = false;
  @Prop itemName: string = '';
  onConfirm?: () => void;
  onCancel?: () => void;

  build() {
    Column() {
      Column({ space: ClavigerSpacing.md }) {
        Row({ space: ClavigerSpacing.sm }) {
          SymbolGlyph($r('sys.symbol.trash'))
            .fontSize(ClavigerIconSize.lg)
            .fontColor([getClavigerColors(this.darkMode).statusDanger])
          Text('Delete Item?')
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)
        }
        .width('100%')

        Text(`Permanently delete "${this.itemName}" from your vault? This action cannot be undone.`)
          .fontSize(ClavigerTypography.rowSubtitle)
          .fontColor(getClavigerColors(this.darkMode).textSecondary)

        Row({ space: ClavigerSpacing.sm }) {
          Button('Cancel')
            .layoutWeight(1)
            .height(ClavigerLayout.compactTouchTarget)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(getClavigerColors(this.darkMode).bgChip)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .onClick(() => {
              if (this.onCancel) {
                this.onCancel();
              }
            })

          Button('Confirm Delete')
            .layoutWeight(1)
            .height(ClavigerLayout.compactTouchTarget)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(getClavigerColors(this.darkMode).statusDanger)
            .fontColor(getClavigerColors(this.darkMode).textOnAccent)
            .onClick(() => {
              if (this.onConfirm) {
                this.onConfirm();
              }
            })
        }
        .width('100%')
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
    .height('100%')
    .padding(ClavigerSpacing.lg)
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}
