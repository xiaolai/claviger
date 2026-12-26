import common from '@ohos.app.ability.common';
import pasteboard from '@ohos.pasteboard';
import cryptoFramework from '@ohos.security.cryptoFramework';
import {
  deleteAttachment,
  downloadAttachment,
  generateTotp,
  listAttachments,
  uploadAttachment
} from '../bridge/ClavigerCoreBridge';
import {
  ColorCodedSecret,
  ConfirmDeleteDialog,
  copySecretWithFeedback,
  formatCardNumberGrouped,
  ItemBadge,
  LargeTypeSheet,
  maskCardNumber,
  PasswordStrengthBar,
  RepromptDialog,
  showClavigerToast,
  SymbolIconButton,
  TotpRing
} from '../components/ClavigerComponents';
import {
  CipherAttachment,
  CipherCustomField,
  CipherItem,
  CipherPasskeySummary,
  CipherType,
  STORAGE_KEY_CLIPBOARD_CLEAR_SEC,
  TotpResult
} from '../model/VaultTypes';
import { STORAGE_KEY_MASK_SECRETS_SEQ } from '../services/FoldPostureService';
import { extractHttpsOrigin, isValidPasskeyOrigin, passkeyService } from '../services/PasskeyService';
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
export struct CipherDetailPage {
  @Prop darkMode: boolean = false;
  @Prop @Watch('onCipherChanged') cipher: CipherItem;
  onBack?: () => void;
  onEdit?: (item: CipherItem) => void;
  onDelete?: (id: string) => void;
  onArchive?: (id: string, archived: boolean) => void;
  onRestore?: (id: string) => void;
  onPermanentDelete?: (id: string) => void;

  @StorageProp(STORAGE_KEY_MASK_SECRETS_SEQ) @Watch('onMaskSecrets') maskSecretsSeq: number = 0;
  @StorageProp(STORAGE_KEY_CLIPBOARD_CLEAR_SEC) clipboardClearSec: number = ClavigerFoldable.clipboardAutoClearSec;

  @State revealPassword: boolean = false;
  @State revealCardNumber: boolean = false;
  @State revealCardCode: boolean = false;
  @State revealIdentitySecrets: boolean = false;
  @State revealedCustomFields: string[] = [];
  @State repromptVerifiedCipherId: string = '';
  @State showRepromptDialog: boolean = false;
  @State repromptActionLabel: string = 'view this protected secret';
  @State showDeleteConfirm: boolean = false;
  @State showLargeType: boolean = false;
  @State copiedFieldKey: string = '';
  @State copiedBanner: string = '';
  @State totp: TotpResult = { code: '000000', period: 30, remainingSeconds: 30 };
  @State attachments: CipherAttachment[] = [];
  @State passkeys: CipherPasskeySummary[] = [];
  @State attachmentStatus: string = '';
  @State passkeyStatus: string = '';

  private pendingProtectedAction: (() => void) | null = null;
  private timerId: number = -1;
  private revealAutoMaskTimerId: number = -1;
  private copiedMorphTimerId: number = -1;

  aboutToAppear(): void {
    this.refreshTotp();
    this.refreshAttachmentsAndPasskeys();
    this.timerId = setInterval(() => {
      this.refreshTotp();
    }, 1000);
  }

  aboutToDisappear(): void {
    if (this.timerId >= 0) {
      clearInterval(this.timerId);
      this.timerId = -1;
    }
    if (this.revealAutoMaskTimerId >= 0) {
      clearTimeout(this.revealAutoMaskTimerId);
      this.revealAutoMaskTimerId = -1;
    }
    if (this.copiedMorphTimerId >= 0) {
      clearTimeout(this.copiedMorphTimerId);
      this.copiedMorphTimerId = -1;
    }
  }

  private onCipherChanged(): void {
    this.onMaskSecrets();
    this.showRepromptDialog = false;
    this.pendingProtectedAction = null;
    this.showDeleteConfirm = false;
    this.attachmentStatus = '';
    this.passkeyStatus = '';
    this.refreshTotp();
    this.refreshAttachmentsAndPasskeys();
  }

  private refreshAttachmentsAndPasskeys(): void {
    if (!this.cipher || !this.cipher.id) {
      this.attachments = [];
      this.passkeys = [];
      return;
    }
    try {
      const loadedAtts = listAttachments(this.cipher.id);
      this.attachments = loadedAtts.length > 0
        ? loadedAtts
        : (this.cipher.attachments ? this.cipher.attachments.slice() : []);
    } catch {
      this.attachments = this.cipher.attachments ? this.cipher.attachments.slice() : [];
    }
    try {
      const loadedPks = passkeyService.listPasskeys(this.cipher.id);
      this.passkeys = loadedPks.length > 0
        ? loadedPks
        : (this.cipher.passkeys ? this.cipher.passkeys.slice() : []);
    } catch {
      this.passkeys = this.cipher.passkeys ? this.cipher.passkeys.slice() : [];
    }
  }

  private generateSecureChallengeHex(): string {
    try {
      const rand = cryptoFramework.createRandom();
      const blob = rand.generateRandomSync(24);
      let hex = '';
      for (let i = 0; i < blob.data.length; i++) {
        const b = blob.data[i];
        hex += b.toString(16).padStart(2, '0');
      }
      return hex;
    } catch {
      return `claviger-${Date.now()}`;
    }
  }

  private primaryHttpsOriginAndRpId(): [string, string] | null {
    for (let i = 0; i < this.cipher.uris.length; i++) {
      const origin = extractHttpsOrigin(this.cipher.uris[i]);
      if (origin) {
        const authority = origin.slice('https://'.length);
        const colonIdx = authority.lastIndexOf(':');
        const rpId = colonIdx >= 0 ? authority.slice(0, colonIdx) : authority;
        return [origin, rpId];
      }
    }
    return null;
  }

  private handleRegisterPasskey(): void {
    this.runWithRepromptGuard('register a passkey', () => {
      const originPair = this.primaryHttpsOriginAndRpId();
      if (!originPair) {
        this.passkeyStatus = 'Add an https:// website URL before registering a passkey.';
        showClavigerToast(this.passkeyStatus);
        return;
      }
      try {
        const resp = passkeyService.registerPasskey(
          {
            cipherId: this.cipher.id,
            rpId: originPair[1],
            rpName: this.cipher.name,
            origin: originPair[0],
            challenge: this.generateSecureChallengeHex(),
            userName: this.cipher.username || this.cipher.name,
            userDisplayName: this.cipher.username || this.cipher.name,
            discoverable: true,
            repromptVerified: !this.cipher.reprompt || this.isRepromptVerifiedForCurrent()
          },
          this.cipher
        );
        this.refreshAttachmentsAndPasskeys();
        this.passkeyStatus = `Passkey registered for ${resp.rpId}`;
        showClavigerToast(this.passkeyStatus);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Passkey registration failed';
        this.passkeyStatus = msg;
        showClavigerToast(msg);
      }
    });
  }

  private handleAssertPasskey(pk: CipherPasskeySummary): void {
    this.runWithRepromptGuard(`assert passkey for ${pk.rpId}`, () => {
      const originPair = this.primaryHttpsOriginAndRpId();
      const origin =
        originPair && isValidPasskeyOrigin(originPair[0], pk.rpId)
          ? originPair[0]
          : `https://${pk.rpId}`;
      try {
        const resp = passkeyService.assertPasskey(
          {
            cipherId: this.cipher.id,
            credentialId: pk.credentialId,
            rpId: pk.rpId,
            origin: origin,
            challenge: this.generateSecureChallengeHex(),
            repromptVerified: !this.cipher.reprompt || this.isRepromptVerifiedForCurrent()
          },
          this.cipher
        );
        this.passkeyStatus = `Assertion signed for ${resp.rpId}`;
        showClavigerToast(this.passkeyStatus);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Passkey assertion failed';
        this.passkeyStatus = msg;
        showClavigerToast(msg);
      }
    });
  }

  private handleUploadAttachment(): void {
    this.runWithRepromptGuard('upload an attachment', () => {
      try {
        const fileName = `${this.cipher.name.replace(/\s+/g, '_') || 'item'}-note.txt`;
        const samplePayload = 'Q2xhdmlnZXIgZW5jcnlwdGVkIGF0dGFjaG1lbnQ=';
        const created = uploadAttachment(this.cipher.id, fileName, samplePayload);
        this.refreshAttachmentsAndPasskeys();
        this.attachmentStatus = `Uploaded ${created.fileName} (${created.sizeName})`;
        showClavigerToast(this.attachmentStatus);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Attachment upload failed';
        this.attachmentStatus = msg;
        showClavigerToast(msg);
      }
    });
  }

  private handleDownloadAttachment(att: CipherAttachment): void {
    this.runWithRepromptGuard(`download ${att.fileName}`, () => {
      try {
        const downloaded = downloadAttachment(this.cipher.id, att.id);
        this.attachmentStatus = `Verified & decrypted ${downloaded.fileName} (${downloaded.sizeName})`;
        showClavigerToast(this.attachmentStatus);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Attachment download failed';
        this.attachmentStatus = msg;
        showClavigerToast(msg);
      }
    });
  }

  private handleDeleteAttachment(att: CipherAttachment): void {
    this.runWithRepromptGuard(`delete ${att.fileName}`, () => {
      try {
        const removed = deleteAttachment(this.cipher.id, att.id);
        if (removed) {
          this.refreshAttachmentsAndPasskeys();
          this.attachmentStatus = `Deleted ${att.fileName}`;
          showClavigerToast(this.attachmentStatus);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Attachment delete failed';
        this.attachmentStatus = msg;
        showClavigerToast(msg);
      }
    });
  }

  private onMaskSecrets(): void {
    this.revealPassword = false;
    this.revealCardNumber = false;
    this.revealCardCode = false;
    this.revealIdentitySecrets = false;
    this.revealedCustomFields = [];
    this.showLargeType = false;
    this.repromptVerifiedCipherId = '';
  }

  private toggleArchive(): void {
    if (this.onArchive) {
      const isArchived = !!(this.cipher.archivedDate && this.cipher.archivedDate.length > 0);
      this.onArchive(this.cipher.id, !isArchived);
    }
  }

  private isRepromptVerifiedForCurrent(): boolean {
    return this.repromptVerifiedCipherId.length > 0 && this.repromptVerifiedCipherId === this.cipher.id;
  }

  private scheduleAutoMask(): void {
    if (this.revealAutoMaskTimerId >= 0) {
      clearTimeout(this.revealAutoMaskTimerId);
    }
    this.revealAutoMaskTimerId = setTimeout(() => {
      this.revealPassword = false;
      this.revealCardNumber = false;
      this.revealCardCode = false;
      this.revealIdentitySecrets = false;
      this.revealedCustomFields = [];
      this.showLargeType = false;
    }, ClavigerFoldable.tabletopRevealAutoMaskSec * 1000);
  }

  private refreshTotp(): void {
    if (this.cipher && this.cipher.totpUri) {
      try {
        this.totp = generateTotp(this.cipher.totpUri);
      } catch {
        this.totp = { code: '', period: 30, remainingSeconds: 30 };
      }
    }
  }

  private handleRepromptVerified(): void {
    this.repromptVerifiedCipherId = this.cipher.id;
    this.showRepromptDialog = false;
    if (this.pendingProtectedAction !== null) {
      const fn = this.pendingProtectedAction;
      this.pendingProtectedAction = null;
      fn();
    }
  }

  private runWithRepromptGuard(actionLabel: string, action: () => void): void {
    if (this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()) {
      this.repromptActionLabel = actionLabel;
      this.pendingProtectedAction = action;
      this.showRepromptDialog = true;
      return;
    }
    action();
  }

  private copyField(fieldKey: string, label: string, value: string, sensitive: boolean = true): void {
    if (!value) {
      return;
    }
    const doCopy = (): void => {
      copySecretWithFeedback(label, value, this.clipboardClearSec, (msg: string) => {
        this.copiedBanner = msg;
      });
      this.copiedFieldKey = fieldKey;
      if (this.copiedMorphTimerId >= 0) {
        clearTimeout(this.copiedMorphTimerId);
      }
      this.copiedMorphTimerId = setTimeout(() => {
        this.copiedFieldKey = '';
      }, 1200);
    };

    if (sensitive && this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()) {
      this.runWithRepromptGuard(`copy ${label}`, doCopy);
      return;
    }
    doCopy();
  }

  private openWebsite(uri: string): void {
    const target = uri.startsWith('http://') || uri.startsWith('https://') ? uri : `https://${uri}`;
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      ctx.startAbility({
        action: 'ohos.want.action.viewData',
        entities: ['entity.system.browsable'],
        uri: target
      }).catch(() => {
        this.copyField(`uri-${uri}`, 'URL', target, false);
      });
    } catch {
      this.copyField(`uri-${uri}`, 'URL', target, false);
    }
  }

  private formatTotpDisplay(code: string): string {
    if (code.length === 8) {
      return `${code.slice(0, 4)} ${code.slice(4)}`;
    }
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }

  private cipherSubtitle(): string {
    if (this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()) {
      return 'Protected item';
    }
    if (this.cipher.uris.length > 0) {
      return this.cipher.uris[0].replace(/^https?:\/\//, '');
    }
    if (this.cipher.type === CipherType.Card) {
      return this.cipher.cardHolderName || 'Payment Card';
    }
    if (this.cipher.type === CipherType.Identity) {
      return this.cipher.identityEmail || 'Identity';
    }
    if (this.cipher.type === CipherType.SecureNote) {
      return 'Secure Note';
    }
    return this.cipher.username || 'Login';
  }

  private isCustomFieldRevealed(name: string): boolean {
    return this.revealedCustomFields.indexOf(name) >= 0;
  }

  private toggleCustomFieldReveal(name: string): void {
    const toggle = (): void => {
      if (this.isCustomFieldRevealed(name)) {
        this.revealedCustomFields = this.revealedCustomFields.filter((n: string) => n !== name);
      } else {
        this.revealedCustomFields = this.revealedCustomFields.concat([name]);
        this.scheduleAutoMask();
      }
    };
    this.runWithRepromptGuard(`reveal ${name}`, toggle);
  }

  private copyIconFor(fieldKey: string): Resource {
    return this.copiedFieldKey === fieldKey
      ? $r('sys.symbol.checkmark')
      : $r('sys.symbol.rectangle_on_rectangle');
  }

  private copyTintFor(fieldKey: string): ResourceColor {
    const colors = getClavigerColors(this.darkMode);
    return this.copiedFieldKey === fieldKey ? colors.statusSuccess : colors.textPrimary;
  }

  private hasCardDetails(): boolean {
    return !!(
      this.cipher.cardHolderName ||
      this.cipher.cardNumber ||
      this.cipher.cardExpMonth ||
      this.cipher.cardExpYear ||
      this.cipher.cardCode
    );
  }

  private hasIdentityDetails(): boolean {
    return !!(
      this.cipher.identityFullName ||
      this.cipher.identityEmail ||
      this.cipher.identityPhone ||
      this.cipher.identityCompany ||
      this.cipher.identityAddress ||
      this.cipher.identitySsn ||
      this.cipher.identityPassportNumber ||
      this.cipher.identityLicenseNumber
    );
  }

  @Builder
  SimpleCopyRow(
    fieldKey: string,
    label: string,
    value: string,
    sensitive: boolean = false,
    displayLabel?: Resource
  ) {
    Row({ space: ClavigerSpacing.sm }) {
      Column({ space: ClavigerSpacing.xxs }) {
        Text(displayLabel !== undefined ? displayLabel : label)
          .fontSize(ClavigerTypography.captionCompact)
          .fontColor(getClavigerColors(this.darkMode).textSecondary)
        Text(
          sensitive && this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()
            ? '••••••••••••'
            : value
        )
          .fontSize(ClavigerTypography.body)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .copyOption(
            sensitive && this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()
              ? CopyOptions.None
              : CopyOptions.LocalDevice
          )
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)

      SymbolIconButton({
        darkMode: this.darkMode,
        symbol: this.copyIconFor(fieldKey),
        tintColor: this.copyTintFor(fieldKey),
        labelText: `Copy ${label}`,
        onAction: () => this.copyField(fieldKey, label, value, sensitive)
      })
    }
    .width('100%')
    .padding(ClavigerSpacing.md)
    .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
    .borderRadius(ClavigerRadius.row)
    .onClick(() => this.copyField(fieldKey, label, value, sensitive))
  }

  build() {
    Stack() {
      Scroll() {
        Column({ space: ClavigerSpacing.md }) {
          // Top Icon Toolbar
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

            Blank().layoutWeight(1)

            if (this.cipher.deletedDate && this.cipher.deletedDate.length > 0) {
              Button($r('app.string.trash_restore'))
                .height(ClavigerLayout.compactTouchTarget)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                .onClick(() => {
                  if (this.onRestore) {
                    this.onRestore(this.cipher.id);
                  }
                })

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.trash'),
                tintColor: getClavigerColors(this.darkMode).textOnAccent,
                bgColor: getClavigerColors(this.darkMode).statusDanger,
                labelText: 'Delete permanently',
                onAction: () => {
                  this.runWithRepromptGuard('permanently delete this item', () => {
                    this.showDeleteConfirm = true;
                  });
                }
              })
            } else {
              if (this.onArchive) {
                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: this.cipher.archivedDate && this.cipher.archivedDate.length > 0
                    ? $r('sys.symbol.undo')
                    : $r('sys.symbol.archivebox'),
                  labelText: this.cipher.archivedDate && this.cipher.archivedDate.length > 0
                    ? 'Unarchive item'
                    : 'Archive item',
                  onAction: () => {
                    this.toggleArchive();
                  }
                })
              }

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.square_and_pencil'),
                tintColor: getClavigerColors(this.darkMode).textOnAccent,
                bgColor: getClavigerColors(this.darkMode).accentPrimary,
                labelText: 'Edit item',
                onAction: () => {
                  if (this.onEdit) {
                    this.runWithRepromptGuard('edit this protected item', () => {
                      if (this.onEdit) {
                        this.onEdit(this.cipher);
                      }
                    });
                  }
                }
              })

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.trash'),
                tintColor: getClavigerColors(this.darkMode).textOnAccent,
                bgColor: getClavigerColors(this.darkMode).statusDanger,
                labelText: 'Move to trash',
                onAction: () => {
                  this.runWithRepromptGuard('move this protected item to trash', () => {
                    this.showDeleteConfirm = true;
                  });
                }
              })
            }
          }
          .width('100%')

          // Hero Header Card
          Row({ space: ClavigerSpacing.md }) {
            ItemBadge({
              darkMode: this.darkMode,
              title: this.cipher.name,
              host: this.cipher.uris.length > 0 ? this.cipher.uris[0] : '',
              itemType: this.cipher.type,
              badgeSize: ClavigerLayout.badgeInspector
            })

            Column({ space: ClavigerSpacing.xxs }) {
              Row({ space: ClavigerSpacing.xs }) {
                Text(this.cipher.name)
                  .fontSize(ClavigerTypography.sectionTitle)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .maxLines(2)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                  .layoutWeight(1)

                if (this.cipher.favorite) {
                  SymbolGlyph($r('sys.symbol.star_fill'))
                    .fontSize(ClavigerIconSize.sm)
                    .fontColor([getClavigerColors(this.darkMode).statusWarning])
                }
              }
              .width('100%')

              Row({ space: ClavigerSpacing.xs }) {
                Text(this.cipherSubtitle())
                  .fontSize(ClavigerTypography.rowSubtitle)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })

                if (this.cipher.reprompt) {
                  Row({ space: ClavigerSpacing.xxs }) {
                    SymbolGlyph($r('sys.symbol.lock_shield_fill'))
                      .fontSize(ClavigerIconSize.xs)
                      .fontColor([getClavigerColors(this.darkMode).accentPrimary])
                    Text($r('app.string.detail_protected'))
                      .fontSize(ClavigerTypography.micro)
                      .fontWeight(FontWeight.Medium)
                      .fontColor(getClavigerColors(this.darkMode).accentPrimary)
                  }
                  .padding({ left: ClavigerSpacing.xs, right: ClavigerSpacing.xs, top: ClavigerSpacing.xxs, bottom: ClavigerSpacing.xxs })
                  .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                  .borderRadius(ClavigerRadius.pill)
                }
              }
            }
            .alignItems(HorizontalAlign.Start)
            .layoutWeight(1)
          }
          .width('100%')
          .padding(ClavigerSpacing.md)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.row)

          if (this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()) {
            Column({ space: ClavigerSpacing.md }) {
              SymbolGlyph($r('sys.symbol.lock_shield_fill'))
                .fontSize(ClavigerIconSize.xl)
                .fontColor([getClavigerColors(this.darkMode).accentPrimary])
              Text($r('app.string.detail_reprompt_title'))
                .fontSize(ClavigerTypography.sectionTitle)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
              Text($r('app.string.detail_reprompt_subtitle'))
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
                .textAlign(TextAlign.Center)
              Button($r('app.string.detail_unlock_protected'))
                .height(ClavigerLayout.controlHeight)
                .borderRadius(ClavigerRadius.pill)
                .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                .onClick(() => {
                  this.runWithRepromptGuard('view this protected item', () => {
                    this.repromptVerifiedCipherId = this.cipher.id;
                  });
                })
            }
            .width('100%')
            .padding(ClavigerSpacing.xl)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.card)
            .alignItems(HorizontalAlign.Center)
          } else {
          if (this.copiedBanner.length > 0) {
            Row({ space: ClavigerSpacing.xs }) {
              SymbolGlyph($r('sys.symbol.checkmark_circle_fill'))
                .fontSize(ClavigerIconSize.sm)
                .fontColor([getClavigerColors(this.darkMode).statusSuccess])
              Text(this.copiedBanner)
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).statusSuccess)
            }
            .width('100%')
            .padding({ left: ClavigerSpacing.md, right: ClavigerSpacing.md, top: ClavigerSpacing.xs, bottom: ClavigerSpacing.xs })
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.pill)
          }

          // Username
          if (this.cipher.username) {
            this.SimpleCopyRow('username', 'Username', this.cipher.username, false, $r('app.string.field_username'))
          }

          // Password with inline Eye, Large Type, Copy icons + ColorCodedSecret + StrengthBar
          if (this.cipher.password) {
            Column({ space: ClavigerSpacing.sm }) {
              Row({ space: ClavigerSpacing.xs }) {
                Column({ space: ClavigerSpacing.xxs }) {
                  Text($r('app.string.field_password'))
                    .fontSize(ClavigerTypography.captionCompact)
                    .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  if (this.revealPassword) {
                    ColorCodedSecret({
                      darkMode: this.darkMode,
                      secret: this.cipher.password,
                      textSize: ClavigerTypography.body
                    })
                  } else {
                    Text('••••••••••••')
                      .fontSize(ClavigerTypography.body)
                      .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  }
                }
                .alignItems(HorizontalAlign.Start)
                .layoutWeight(1)

                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: this.revealPassword ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
                  labelText: this.revealPassword ? 'Hide password' : 'Reveal password',
                  onAction: () => {
                    if (this.revealPassword) {
                      this.revealPassword = false;
                    } else {
                      this.runWithRepromptGuard('reveal password', () => {
                        this.revealPassword = true;
                        this.scheduleAutoMask();
                      });
                    }
                  }
                })

                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: $r('sys.symbol.textformat_size_square'),
                  labelText: 'Show password in large type',
                  onAction: () => {
                    this.runWithRepromptGuard('open large type', () => {
                      this.showLargeType = true;
                      this.scheduleAutoMask();
                    });
                  }
                })

                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: this.copyIconFor('password'),
                  tintColor: this.copyTintFor('password'),
                  labelText: 'Copy password',
                  onAction: () => this.copyField('password', 'Password', this.cipher.password || '', true)
                })
              }
              .width('100%')

              if (this.revealPassword) {
                PasswordStrengthBar({
                  darkMode: this.darkMode,
                  password: this.cipher.password
                })
              }
            }
            .width('100%')
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
            .onClick(() => this.copyField('password', 'Password', this.cipher.password || '', true))
          }

          // TOTP Verification Code
          if (this.cipher.totpUri) {
            Row({ space: ClavigerSpacing.md }) {
              Column({ space: ClavigerSpacing.xxs }) {
                Text($r('app.string.field_totp'))
                  .fontSize(ClavigerTypography.captionCompact)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                Text(
                  this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()
                    ? '••• •••'
                    : this.formatTotpDisplay(this.totp.code)
                )
                  .fontSize(ClavigerTypography.totpCode)
                  .fontWeight(FontWeight.Bold)
                  .fontFamily('monospace')
                  .direction(Direction.Ltr)
                  .fontColor(getClavigerColors(this.darkMode).accentPrimary)
              }
              .alignItems(HorizontalAlign.Start)
              .layoutWeight(1)

              if (this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()) {
                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: $r('sys.symbol.eye'),
                  labelText: 'Reveal verification code',
                  onAction: () => {
                    this.runWithRepromptGuard('reveal verification code', () => {
                      this.repromptVerifiedCipherId = this.cipher.id;
                    });
                  }
                })
              } else {
                TotpRing({
                  darkMode: this.darkMode,
                  remainingSeconds: this.totp.remainingSeconds,
                  period: this.totp.period
                })
              }

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: this.copyIconFor('totp'),
                tintColor: this.copyTintFor('totp'),
                labelText: 'Copy verification code',
                onAction: () => this.copyField('totp', 'Verification code', this.totp.code, true)
              })
            }
            .width('100%')
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
            .onClick(() => this.copyField('totp', 'Verification code', this.totp.code, true))
          }

          // Payment Card Details
          if (this.hasCardDetails()) {
            Column({ space: ClavigerSpacing.sm }) {
              Text($r('app.string.detail_card_details'))
                .fontSize(ClavigerTypography.captionCompact)
                .fontWeight(FontWeight.Medium)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)

              if (this.cipher.cardHolderName) {
                this.SimpleCopyRow('card-holder', 'Cardholder Name', this.cipher.cardHolderName, false)
              }

              if (this.cipher.cardNumber) {
                Row({ space: ClavigerSpacing.xs }) {
                  Column({ space: ClavigerSpacing.xxs }) {
                    Text($r('app.string.field_card_number'))
                      .fontSize(ClavigerTypography.captionCompact)
                      .fontColor(getClavigerColors(this.darkMode).textSecondary)
                    Text(
                      this.revealCardNumber
                        ? formatCardNumberGrouped(this.cipher.cardNumber)
                        : maskCardNumber(this.cipher.cardNumber)
                    )
                      .fontSize(ClavigerTypography.body)
                      .fontFamily('monospace')
                      .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  }
                  .alignItems(HorizontalAlign.Start)
                  .layoutWeight(1)

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.revealCardNumber ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
                    labelText: this.revealCardNumber ? 'Hide card number' : 'Reveal card number',
                    onAction: () => {
                      if (this.revealCardNumber) {
                        this.revealCardNumber = false;
                      } else {
                        this.runWithRepromptGuard('reveal card number', () => {
                          this.revealCardNumber = true;
                          this.scheduleAutoMask();
                        });
                      }
                    }
                  })

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.copyIconFor('card-number'),
                    tintColor: this.copyTintFor('card-number'),
                    labelText: 'Copy card number',
                    onAction: () => this.copyField('card-number', 'Card number', this.cipher.cardNumber || '', true)
                  })
                }
                .width('100%')
                .padding(ClavigerSpacing.md)
                .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
                .borderRadius(ClavigerRadius.row)
                .onClick(() => this.copyField('card-number', 'Card number', this.cipher.cardNumber || '', true))
              }

              if (this.cipher.cardExpMonth || this.cipher.cardExpYear) {
                this.SimpleCopyRow(
                  'card-exp',
                  'Expiration',
                  `${this.cipher.cardExpMonth || '--'}/${this.cipher.cardExpYear || '----'}`,
                  false
                )
              }

              if (this.cipher.cardCode) {
                Row({ space: ClavigerSpacing.xs }) {
                  Column({ space: ClavigerSpacing.xxs }) {
                    Text($r('app.string.field_card_cvv'))
                      .fontSize(ClavigerTypography.captionCompact)
                      .fontColor(getClavigerColors(this.darkMode).textSecondary)
                    Text(this.revealCardCode ? this.cipher.cardCode : '•••')
                      .fontSize(ClavigerTypography.body)
                      .fontFamily('monospace')
                      .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  }
                  .alignItems(HorizontalAlign.Start)
                  .layoutWeight(1)

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.revealCardCode ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
                    labelText: this.revealCardCode ? 'Hide security code' : 'Reveal security code',
                    onAction: () => {
                      if (this.revealCardCode) {
                        this.revealCardCode = false;
                      } else {
                        this.runWithRepromptGuard('reveal security code', () => {
                          this.revealCardCode = true;
                          this.scheduleAutoMask();
                        });
                      }
                    }
                  })

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.copyIconFor('card-cvv'),
                    tintColor: this.copyTintFor('card-cvv'),
                    labelText: 'Copy security code',
                    onAction: () => this.copyField('card-cvv', 'Security code', this.cipher.cardCode || '', true)
                  })
                }
                .width('100%')
                .padding(ClavigerSpacing.md)
                .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
                .borderRadius(ClavigerRadius.row)
                .onClick(() => this.copyField('card-cvv', 'Security code', this.cipher.cardCode || '', true))
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
          }

          // Identity Details
          if (this.hasIdentityDetails()) {
            Column({ space: ClavigerSpacing.sm }) {
              Text($r('app.string.detail_identity_details'))
                .fontSize(ClavigerTypography.captionCompact)
                .fontWeight(FontWeight.Medium)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)

              if (this.cipher.identityFullName) {
                this.SimpleCopyRow('id-name', 'Full Name', this.cipher.identityFullName, false)
              }
              if (this.cipher.identityEmail) {
                this.SimpleCopyRow('id-email', 'Email', this.cipher.identityEmail, false)
              }
              if (this.cipher.identityPhone) {
                this.SimpleCopyRow('id-phone', 'Phone', this.cipher.identityPhone, false)
              }
              if (this.cipher.identityCompany) {
                this.SimpleCopyRow('id-company', 'Company', this.cipher.identityCompany, false)
              }
              if (this.cipher.identityAddress) {
                this.SimpleCopyRow('id-address', 'Address', this.cipher.identityAddress, false)
              }
              if (this.cipher.identitySsn || this.cipher.identityPassportNumber || this.cipher.identityLicenseNumber) {
                Row({ space: ClavigerSpacing.xs }) {
                  Column({ space: ClavigerSpacing.xxs }) {
                    Text($r('app.string.field_gov_ids'))
                      .fontSize(ClavigerTypography.captionCompact)
                      .fontColor(getClavigerColors(this.darkMode).textSecondary)
                    Text(
                      this.revealIdentitySecrets
                        ? [
                            this.cipher.identitySsn ? `SSN: ${this.cipher.identitySsn}` : '',
                            this.cipher.identityPassportNumber ? `Passport: ${this.cipher.identityPassportNumber}` : '',
                            this.cipher.identityLicenseNumber ? `License: ${this.cipher.identityLicenseNumber}` : ''
                          ].filter((s: string) => s.length > 0).join(' · ')
                        : '••••••••••••'
                    )
                      .fontSize(ClavigerTypography.body)
                      .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  }
                  .alignItems(HorizontalAlign.Start)
                  .layoutWeight(1)

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.revealIdentitySecrets ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
                    labelText: this.revealIdentitySecrets ? 'Hide government IDs' : 'Reveal government IDs',
                    onAction: () => {
                      if (this.revealIdentitySecrets) {
                        this.revealIdentitySecrets = false;
                      } else {
                        this.runWithRepromptGuard('reveal identity numbers', () => {
                          this.revealIdentitySecrets = true;
                          this.scheduleAutoMask();
                        });
                      }
                    }
                  })

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.copyIconFor('id-secret'),
                    tintColor: this.copyTintFor('id-secret'),
                    labelText: 'Copy government ID',
                    onAction: () => this.copyField(
                      'id-secret',
                      'Government ID',
                      this.cipher.identitySsn || this.cipher.identityPassportNumber || this.cipher.identityLicenseNumber || '',
                      true
                    )
                  })
                }
                .width('100%')
                .padding(ClavigerSpacing.md)
                .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
                .borderRadius(ClavigerRadius.row)
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
          }

          // Websites / URIs
          if (this.cipher.uris.length > 0) {
            Column({ space: ClavigerSpacing.xs }) {
              Text($r('app.string.detail_websites'))
                .fontSize(ClavigerTypography.captionCompact)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
              ForEach(this.cipher.uris, (uri: string) => {
                Row({ space: ClavigerSpacing.xs }) {
                  Row({ space: ClavigerSpacing.xs }) {
                    Text(uri)
                      .fontSize(ClavigerTypography.rowTitle)
                      .fontColor(getClavigerColors(this.darkMode).accentPrimary)
                      .direction(Direction.Ltr)
                      .maxLines(1)
                      .textOverflow({ overflow: TextOverflow.Ellipsis })
                      .layoutWeight(1)
                    SymbolGlyph($r('sys.symbol.arrow_up_right'))
                      .fontSize(ClavigerIconSize.xs)
                      .fontColor([getClavigerColors(this.darkMode).accentPrimary])
                  }
                  .layoutWeight(1)
                  .onClick(() => this.openWebsite(uri))

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.copyIconFor(`uri-${uri}`),
                    tintColor: this.copyTintFor(`uri-${uri}`),
                    labelText: `Copy ${uri}`,
                    onAction: () => this.copyField(`uri-${uri}`, 'Website URL', uri, false)
                  })
                }
                .width('100%')
              }, (uri: string) => uri)
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
          }

          // Notes
          if (this.cipher.notes && this.cipher.notes.trim().length > 0) {
            Column({ space: ClavigerSpacing.xs }) {
              Row({ space: ClavigerSpacing.xs }) {
                Text($r('app.string.detail_notes'))
                  .fontSize(ClavigerTypography.captionCompact)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  .layoutWeight(1)

                if (this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()) {
                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: $r('sys.symbol.eye'),
                    labelText: 'Reveal notes',
                    onAction: () => {
                      this.runWithRepromptGuard('view protected notes', () => {
                        this.repromptVerifiedCipherId = this.cipher.id;
                      });
                    }
                  })
                }

                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: this.copyIconFor('notes'),
                  tintColor: this.copyTintFor('notes'),
                  labelText: 'Copy notes',
                  onAction: () => this.copyField('notes', 'Notes', this.cipher.notes || '', true)
                })
              }
              .width('100%')

              Text(
                this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()
                  ? '••••••••••••'
                  : this.cipher.notes
              )
                .fontSize(ClavigerTypography.body)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .copyOption(
                  this.cipher.reprompt && !this.isRepromptVerifiedForCurrent()
                    ? CopyOptions.None
                    : CopyOptions.LocalDevice
                )
                .width('100%')
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
            .onClick(() => this.copyField('notes', 'Notes', this.cipher.notes || '', true))
          }

          // Custom Fields
          if (this.cipher.fields.length > 0) {
            Column({ space: ClavigerSpacing.sm }) {
              Text($r('app.string.detail_custom_fields'))
                .fontSize(ClavigerTypography.captionCompact)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
              ForEach(this.cipher.fields, (field: CipherCustomField) => {
                Row({ space: ClavigerSpacing.xs }) {
                  Column({ space: ClavigerSpacing.xxs }) {
                    Text(field.name)
                      .fontSize(ClavigerTypography.captionCompact)
                      .fontColor(getClavigerColors(this.darkMode).textSecondary)
                    Text(
                      field.hidden && !this.isCustomFieldRevealed(field.name)
                        ? '••••••••'
                        : field.value
                    )
                      .fontSize(ClavigerTypography.body)
                      .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  }
                  .alignItems(HorizontalAlign.Start)
                  .layoutWeight(1)

                  if (field.hidden) {
                    SymbolIconButton({
                      darkMode: this.darkMode,
                      symbol: this.isCustomFieldRevealed(field.name)
                        ? $r('sys.symbol.eye_slash')
                        : $r('sys.symbol.eye'),
                      labelText: this.isCustomFieldRevealed(field.name)
                        ? `Hide ${field.name}`
                        : `Reveal ${field.name}`,
                      onAction: () => this.toggleCustomFieldReveal(field.name)
                    })
                  }

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: this.copyIconFor(`cf-${field.name}`),
                    tintColor: this.copyTintFor(`cf-${field.name}`),
                    labelText: `Copy ${field.name}`,
                    onAction: () => this.copyField(`cf-${field.name}`, field.name, field.value, field.hidden)
                  })
                }
                .width('100%')
                .onClick(() => this.copyField(`cf-${field.name}`, field.name, field.value, field.hidden))
              }, (field: CipherCustomField) => field.name)
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
          }

          // Passkeys (PASSKEY-VIEW / PASSKEY-CREATE / PASSKEY-ASSERT)
          if (this.cipher.type === CipherType.Login || this.passkeys.length > 0) {
            Column({ space: ClavigerSpacing.sm }) {
              Row({ space: ClavigerSpacing.xs }) {
                Text('Passkeys')
                  .fontSize(ClavigerTypography.captionCompact)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  .layoutWeight(1)

                SymbolIconButton({
                  darkMode: this.darkMode,
                  symbol: $r('sys.symbol.plus'),
                  labelText: 'Register passkey',
                  onAction: () => this.handleRegisterPasskey()
                })
              }
              .width('100%')

              if (this.passkeys.length === 0) {
                Text('No passkeys registered')
                  .fontSize(ClavigerTypography.caption)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
              } else {
                ForEach(this.passkeys, (pk: CipherPasskeySummary) => {
                  Row({ space: ClavigerSpacing.xs }) {
                    Column({ space: ClavigerSpacing.xxs }) {
                      Row({ space: ClavigerSpacing.xs }) {
                        Text(pk.rpId)
                          .fontSize(ClavigerTypography.rowTitle)
                          .fontWeight(FontWeight.Medium)
                          .fontColor(getClavigerColors(this.darkMode).textPrimary)
                          .direction(Direction.Ltr)
                        if (pk.discoverable) {
                          Text('Discoverable')
                            .fontSize(ClavigerTypography.captionCompact)
                            .fontColor(getClavigerColors(this.darkMode).accentPrimary)
                            .padding({ left: ClavigerSpacing.xs, right: ClavigerSpacing.xs, top: 2, bottom: 2 })
                            .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
                            .borderRadius(ClavigerRadius.sm)
                        }
                      }
                      Text(pk.userName || pk.rpName)
                        .fontSize(ClavigerTypography.caption)
                        .fontColor(getClavigerColors(this.darkMode).textSecondary)
                        .maxLines(1)
                        .textOverflow({ overflow: TextOverflow.Ellipsis })
                    }
                    .alignItems(HorizontalAlign.Start)
                    .layoutWeight(1)

                    SymbolIconButton({
                      darkMode: this.darkMode,
                      symbol: $r('sys.symbol.checkmark_shield'),
                      labelText: `Assert passkey for ${pk.rpId}`,
                      onAction: () => this.handleAssertPasskey(pk)
                    })
                  }
                  .width('100%')
                }, (pk: CipherPasskeySummary) => pk.credentialId)
              }

              if (this.passkeyStatus.length > 0) {
                Text(this.passkeyStatus)
                  .fontSize(ClavigerTypography.captionCompact)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
          }

          // Attachments (ITEMS-ATTACH)
          Column({ space: ClavigerSpacing.sm }) {
            Row({ space: ClavigerSpacing.xs }) {
              Text('Attachments')
                .fontSize(ClavigerTypography.captionCompact)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
                .layoutWeight(1)

              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.plus'),
                labelText: 'Upload attachment',
                onAction: () => this.handleUploadAttachment()
              })
            }
            .width('100%')

            if (this.attachments.length === 0) {
              Text('No encrypted attachments')
                .fontSize(ClavigerTypography.caption)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
            } else {
              ForEach(this.attachments, (att: CipherAttachment) => {
                Row({ space: ClavigerSpacing.xs }) {
                  Column({ space: ClavigerSpacing.xxs }) {
                    Text(att.fileName)
                      .fontSize(ClavigerTypography.rowTitle)
                      .fontColor(getClavigerColors(this.darkMode).textPrimary)
                      .maxLines(1)
                      .textOverflow({ overflow: TextOverflow.Ellipsis })
                    Text(att.sizeName)
                      .fontSize(ClavigerTypography.captionCompact)
                      .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  }
                  .alignItems(HorizontalAlign.Start)
                  .layoutWeight(1)

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: $r('sys.symbol.arrow_down_circle'),
                    labelText: `Download ${att.fileName}`,
                    onAction: () => this.handleDownloadAttachment(att)
                  })

                  SymbolIconButton({
                    darkMode: this.darkMode,
                    symbol: $r('sys.symbol.trash'),
                    tintColor: getClavigerColors(this.darkMode).statusDanger,
                    labelText: `Delete ${att.fileName}`,
                    onAction: () => this.handleDeleteAttachment(att)
                  })
                }
                .width('100%')
              }, (att: CipherAttachment) => att.id)
            }

            if (this.attachmentStatus.length > 0) {
              Text(this.attachmentStatus)
                .fontSize(ClavigerTypography.captionCompact)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
          .padding(ClavigerSpacing.md)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.row)
          }
        }
        .padding(ClavigerSpacing.lg)
      }
      .width('100%')
      .height('100%')
      .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)

      if (this.showLargeType && this.cipher.password) {
        LargeTypeSheet({
          darkMode: this.darkMode,
          title: this.cipher.name,
          secret: this.cipher.password,
          onCopy: () => this.copyField('password', 'Password', this.cipher.password || '', true),
          onClose: () => {
            this.showLargeType = false;
          }
        })
      }

      if (this.showRepromptDialog) {
        RepromptDialog({
          darkMode: this.darkMode,
          actionLabel: this.repromptActionLabel,
          onVerified: () => this.handleRepromptVerified(),
          onCancel: () => {
            this.showRepromptDialog = false;
            this.pendingProtectedAction = null;
          }
        })
      }

      if (this.showDeleteConfirm) {
        ConfirmDeleteDialog({
          darkMode: this.darkMode,
          itemName: this.cipher.name,
          onConfirm: () => {
            this.showDeleteConfirm = false;
            if (this.cipher.deletedDate && this.cipher.deletedDate.length > 0) {
              if (this.onPermanentDelete) {
                this.onPermanentDelete(this.cipher.id);
              }
            } else if (this.onDelete) {
              this.onDelete(this.cipher.id);
            }
          },
          onCancel: () => {
            this.showDeleteConfirm = false;
          }
        })
      }
    }
    .width('100%')
    .height('100%')
  }
}
