import { deleteCipher, generateTotp, listCiphers, saveCipher, searchCiphers } from '../bridge/ClavigerCoreBridge';
import {
  copySecretWithFeedback,
  ItemBadge,
  RepromptDialog,
  SymbolIconButton,
  TotpRing
} from '../components/ClavigerComponents';
import {
  CipherCategory,
  CipherItem,
  CipherType,
  STORAGE_KEY_CLIPBOARD_CLEAR_SEC,
  TotpResult
} from '../model/VaultTypes';
import {
  computeBookDualSplit,
  computeMateXtTripleSplit,
  foldPostureService,
  parseCreaseRects,
  STORAGE_KEY_CREASE_RECTS,
  STORAGE_KEY_FOLD_POSTURE,
  STORAGE_KEY_MASK_SECRETS_SEQ
} from '../services/FoldPostureService';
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
import { CipherDetailPage } from './CipherDetailPage';
import { CipherEditPage } from './CipherEditPage';
import { SettingsPage } from './SettingsPage';

interface CategoryOption {
  key: CipherCategory;
  label: string;
}

const CATEGORIES: CategoryOption[] = [
  { key: 'all', label: 'All' },
  { key: 'login', label: 'Logins' },
  { key: 'card', label: 'Cards' },
  { key: 'note', label: 'Notes' },
  { key: 'identity', label: 'Identities' },
  { key: 'favorites', label: 'Favorites' }
];

@Entry
@Component
export struct VaultListPage {
  @Link darkMode: boolean;
  onLocked?: () => void;

  @StorageProp(STORAGE_KEY_FOLD_POSTURE) foldPosture: string = 'compactCover';
  @StorageProp(STORAGE_KEY_CREASE_RECTS) creaseRectsJson: string = '[]';
  @StorageProp(STORAGE_KEY_MASK_SECRETS_SEQ) @Watch('onMaskSecrets') maskSecretsSeq: number = 0;
  @StorageProp(STORAGE_KEY_CLIPBOARD_CLEAR_SEC) clipboardClearSec: number = ClavigerFoldable.clipboardAutoClearSec;

  @State ciphers: CipherItem[] = listCiphers();
  @State searchQuery: string = '';
  @State selectedCategory: CipherCategory = 'all';
  @State selectedCipherId: string = '';
  @State editingCipher: CipherItem | null = null;
  @State showSettings: boolean = false;
  @State viewportWidthVp: number = 390;
  @State viewportHeightVp: number = 844;
  @State tabletopRevealPassword: boolean = false;
  @State repromptVerifiedCipherId: string = '';
  private pendingRepromptCipherId: string = '';
  @State showRepromptDialog: boolean = false;
  @State repromptActionLabel: string = 'access this protected item';
  @State tabletopBanner: string = '';
  @State tabletopTotp: TotpResult = { code: '000000', period: 30, remainingSeconds: 30 };

  private pendingProtectedAction: (() => void) | null = null;
  private totpTimerId: number = -1;
  private revealTimerId: number = -1;

  aboutToAppear(): void {
    this.refreshTabletopTotp();
    this.totpTimerId = setInterval(() => {
      this.refreshTabletopTotp();
    }, 1000);
  }

  aboutToDisappear(): void {
    if (this.totpTimerId >= 0) {
      clearInterval(this.totpTimerId);
      this.totpTimerId = -1;
    }
    if (this.revealTimerId >= 0) {
      clearTimeout(this.revealTimerId);
      this.revealTimerId = -1;
    }
  }

  private onMaskSecrets(): void {
    this.tabletopRevealPassword = false;
    this.repromptVerifiedCipherId = '';
  }

  private isRepromptVerifiedFor(item: CipherItem | null): boolean {
    return item !== null && item.id.length > 0 && this.repromptVerifiedCipherId === item.id;
  }

  private refreshTabletopTotp(): void {
    const active = this.selectedCipher();
    if (active && active.totpUri) {
      try {
        this.tabletopTotp = generateTotp(active.totpUri);
      } catch {
        this.tabletopTotp = { code: '', period: 30, remainingSeconds: 30 };
      }
    } else {
      this.tabletopTotp = { code: '', period: 30, remainingSeconds: 30 };
    }
  }

  private handleRepromptVerified(): void {
    this.repromptVerifiedCipherId = this.pendingRepromptCipherId;
    this.pendingRepromptCipherId = '';
    this.showRepromptDialog = false;
    if (this.pendingProtectedAction !== null) {
      const fn = this.pendingProtectedAction;
      this.pendingProtectedAction = null;
      fn();
    }
  }

  private runWithItemReprompt(item: CipherItem | null, actionLabel: string, action: () => void): void {
    if (!item) {
      return;
    }
    if (item.reprompt && !this.isRepromptVerifiedFor(item)) {
      this.repromptActionLabel = actionLabel;
      this.pendingRepromptCipherId = item.id;
      this.pendingProtectedAction = action;
      this.showRepromptDialog = true;
      return;
    }
    action();
  }

  private copyQuick(item: CipherItem | null, label: string, value: string, sensitive: boolean = true): void {
    if (!item || !value) {
      return;
    }
    const doCopy = (): void => {
      copySecretWithFeedback(label, value, this.clipboardClearSec, (msg: string) => {
        this.tabletopBanner = msg;
      });
    };
    if (sensitive) {
      this.runWithItemReprompt(item, `copy ${label}`, doCopy);
      return;
    }
    doCopy();
  }

  private toggleTabletopReveal(): void {
    const active = this.selectedCipher();
    if (!active) {
      return;
    }
    if (this.tabletopRevealPassword) {
      this.tabletopRevealPassword = false;
      if (this.revealTimerId >= 0) {
        clearTimeout(this.revealTimerId);
        this.revealTimerId = -1;
      }
      return;
    }
    this.runWithItemReprompt(active, 'reveal password in tabletop mode', () => {
      this.tabletopRevealPassword = true;
      if (this.revealTimerId >= 0) {
        clearTimeout(this.revealTimerId);
      }
      this.revealTimerId = setTimeout(() => {
        this.tabletopRevealPassword = false;
      }, ClavigerFoldable.tabletopRevealAutoMaskSec * 1000);
    });
  }

  private filteredCiphers(): CipherItem[] {
    const q = this.searchQuery.trim().toLowerCase();
    const matchesCategory = (item: CipherItem): boolean => {
      if (this.selectedCategory === 'favorites' && !item.favorite) {
        return false;
      }
      if (this.selectedCategory === 'login' && item.type !== CipherType.Login) {
        return false;
      }
      if (this.selectedCategory === 'card' && item.type !== CipherType.Card) {
        return false;
      }
      if (this.selectedCategory === 'note' && item.type !== CipherType.SecureNote) {
        return false;
      }
      if (this.selectedCategory === 'identity' && item.type !== CipherType.Identity) {
        return false;
      }
      return true;
    };

    if (q.length > 0) {
      const nativeIds = searchCiphers(this.searchQuery.trim());
      if (nativeIds !== null) {
        const byId = new Map<string, CipherItem>();
        for (let i = 0; i < this.ciphers.length; i++) {
          const item = this.ciphers[i];
          if (matchesCategory(item)) {
            byId.set(item.id, item);
          }
        }
        const ranked: CipherItem[] = [];
        for (let i = 0; i < nativeIds.length; i++) {
          const hit = byId.get(nativeIds[i]);
          if (hit !== undefined) {
            ranked.push(hit);
          }
        }
        return ranked;
      }
    }

    return this.ciphers.filter((item: CipherItem) => {
      if (!matchesCategory(item)) {
        return false;
      }
      if (q.length === 0) {
        return true;
      }
      // Never search secret/protected fields (notes, username, email, URIs) on reprompt items.
      if (item.reprompt) {
        return item.name.toLowerCase().includes(q);
      }
      return (
        item.name.toLowerCase().includes(q) ||
        (item.username || '').toLowerCase().includes(q) ||
        (item.identityEmail || '').toLowerCase().includes(q) ||
        (item.notes || '').toLowerCase().includes(q) ||
        item.uris.some((u: string) => u.toLowerCase().includes(q))
      );
    });
  }

  private selectedCipher(): CipherItem | null {
    if (this.selectedCipherId.length === 0) {
      return null;
    }
    const list = this.filteredCiphers();
    return list.find((c: CipherItem) => c.id === this.selectedCipherId) ?? null;
  }

  private rowSubtitle(item: CipherItem): string {
    if (item.reprompt) {
      return 'Protected item';
    }
    if (item.type === CipherType.Card) {
      return item.cardHolderName || item.cardNumber || 'Payment Card';
    }
    if (item.type === CipherType.Identity) {
      return item.identityEmail || item.identityFullName || 'Identity';
    }
    if (item.type === CipherType.SecureNote) {
      return 'Secure Note';
    }
    return item.username || (item.uris.length > 0 ? item.uris[0] : 'Login');
  }

  private handleSaveCipher(updated: CipherItem): void {
    const saved = saveCipher(updated);
    this.ciphers = listCiphers();
    this.selectedCipherId = saved.id;
    this.editingCipher = null;
  }

  private handleDeleteCipher(id: string): void {
    deleteCipher(id);
    this.ciphers = listCiphers();
    if (this.selectedCipherId === id) {
      this.selectedCipherId = '';
    }
  }

  private openNewCipher(): void {
    this.editingCipher = {
      id: '',
      type: CipherType.Login,
      name: '',
      favorite: false,
      username: '',
      password: '',
      uris: [],
      fields: [],
      reprompt: false,
      updatedAt: ''
    };
    this.showSettings = false;
  }

  @Builder
  RowSwipeActions(item: CipherItem) {
    Row({ space: ClavigerSpacing.xs }) {
      if (item.username) {
        SymbolIconButton({
          darkMode: this.darkMode,
          symbol: $r('sys.symbol.person'),
          tintColor: getClavigerColors(this.darkMode).textOnAccent,
          bgColor: getClavigerColors(this.darkMode).badgeIndigo,
          labelText: 'Copy username',
          onAction: () => this.copyQuick(item, 'Username', item.username || '', item.reprompt === true)
        })
      }
      if (item.password) {
        SymbolIconButton({
          darkMode: this.darkMode,
          symbol: $r('sys.symbol.key'),
          tintColor: getClavigerColors(this.darkMode).textOnAccent,
          bgColor: getClavigerColors(this.darkMode).accentPrimary,
          labelText: 'Copy password',
          onAction: () => this.copyQuick(item, 'Password', item.password || '', true)
        })
      }
    }
    .padding({ left: ClavigerSpacing.xs })
  }

  @Builder
  CategorySidebar(sidebarWidth: number) {
    Column({ space: ClavigerSpacing.xs }) {
      Text('VAULT')
        .fontSize(ClavigerTypography.micro)
        .fontWeight(FontWeight.Bold)
        .fontColor(getClavigerColors(this.darkMode).textTertiary)
        .margin({ bottom: ClavigerSpacing.sm })

      ForEach(CATEGORIES, (cat: CategoryOption) => {
        Button(cat.label)
          .width('100%')
          .height(ClavigerLayout.controlHeight)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(
            this.selectedCategory === cat.key
              ? getClavigerColors(this.darkMode).bgChipSelected
              : getClavigerColors(this.darkMode).bgSidebar
          )
          .fontColor(
            this.selectedCategory === cat.key
              ? getClavigerColors(this.darkMode).textOnAccent
              : getClavigerColors(this.darkMode).textPrimary
          )
          .onClick(() => {
            this.selectedCategory = cat.key;
            this.showSettings = false;
          })
      }, (cat: CategoryOption) => cat.key)
    }
    .width(sidebarWidth)
    .height('100%')
    .padding(ClavigerSpacing.md)
    .backgroundColor(getClavigerColors(this.darkMode).bgSidebar)
    .border({
      width: { right: ClavigerStroke.hairline },
      color: getClavigerColors(this.darkMode).borderHairline
    })
  }

  @Builder
  CategoryChipStrip() {
    Scroll() {
      Row({ space: ClavigerSpacing.xs }) {
        ForEach(CATEGORIES, (cat: CategoryOption) => {
          Button(cat.label)
            .height(32)
            .fontSize(ClavigerTypography.chip)
            .borderRadius(ClavigerRadius.pill)
            .backgroundColor(
              this.selectedCategory === cat.key
                ? getClavigerColors(this.darkMode).bgChipSelected
                : getClavigerColors(this.darkMode).bgChip
            )
            .fontColor(
              this.selectedCategory === cat.key
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.selectedCategory = cat.key;
            })
        }, (cat: CategoryOption) => cat.key)
      }
    }
    .scrollable(ScrollDirection.Horizontal)
    .scrollBar(BarState.Off)
  }

  @Builder
  SearchAndActionBar() {
    Row({ space: ClavigerSpacing.sm }) {
      TextInput({ placeholder: 'Search logins, cards, notes...', text: this.searchQuery })
        .layoutWeight(1)
        .height(ClavigerLayout.minTouchTarget)
        .backgroundColor(getClavigerColors(this.darkMode).bgInput)
        .fontColor(getClavigerColors(this.darkMode).textPrimary)
        .borderRadius(ClavigerRadius.control)
        .onChange((val: string) => {
          this.searchQuery = val;
        })

      SymbolIconButton({
        darkMode: this.darkMode,
        symbol: $r('sys.symbol.plus'),
        tintColor: getClavigerColors(this.darkMode).textOnAccent,
        bgColor: getClavigerColors(this.darkMode).accentPrimary,
        labelText: 'Create new item',
        onAction: () => this.openNewCipher()
      })

      SymbolIconButton({
        darkMode: this.darkMode,
        symbol: $r('sys.symbol.gearshape'),
        labelText: 'Open settings',
        onAction: () => {
          this.showSettings = !this.showSettings;
        }
      })
    }
    .width('100%')
  }

  @Builder
  CipherListBody() {
    if (this.filteredCiphers().length === 0) {
      if (this.ciphers.length === 0 && this.searchQuery.trim().length === 0) {
        Column({ space: ClavigerSpacing.md }) {
          SymbolGlyph($r('sys.symbol.lock'))
            .fontSize(ClavigerIconSize.hero)
            .fontColor([getClavigerColors(this.darkMode).textTertiary])
          Text($r('app.string.vault_empty_no_items'))
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text($r('app.string.import_subtitle_supported'))
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
            .textAlign(TextAlign.Center)
            .padding({ left: ClavigerSpacing.lg, right: ClavigerSpacing.lg })
          Row({ space: ClavigerSpacing.sm }) {
            Button($r('app.string.import_title'))
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => {
                this.showSettings = true;
              })

            Button($r('app.string.vault_new_item'))
              .height(ClavigerLayout.compactTouchTarget)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .borderRadius(ClavigerRadius.control)
              .onClick(() => {
                this.openNewCipher();
              })
          }
        }
        .width('100%')
        .layoutWeight(1)
        .justifyContent(FlexAlign.Center)
        .alignItems(HorizontalAlign.Center)
      } else {
        Column({ space: ClavigerSpacing.sm }) {
          SymbolGlyph($r('sys.symbol.magnifyingglass'))
            .fontSize(ClavigerIconSize.hero)
            .fontColor([getClavigerColors(this.darkMode).textTertiary])
          Text(this.searchQuery.trim().length > 0 ? 'No matching items' : 'No items in this category')
            .fontSize(ClavigerTypography.body)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          Text('Try a different search or tap + to add a new item.')
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textTertiary)
        }
        .width('100%')
        .layoutWeight(1)
        .justifyContent(FlexAlign.Center)
        .alignItems(HorizontalAlign.Center)
      }
    } else {
      List({ space: ClavigerSpacing.xs }) {
        ForEach(this.filteredCiphers(), (item: CipherItem) => {
          ListItem() {
            Row({ space: ClavigerSpacing.md }) {
              ItemBadge({
                darkMode: this.darkMode,
                title: item.name,
                host: item.uris.length > 0 ? item.uris[0] : '',
                itemType: item.type,
                badgeSize: ClavigerLayout.badgeRow
              })

              Column({ space: ClavigerSpacing.xxs }) {
                Text(item.name)
                  .fontSize(ClavigerTypography.rowTitle)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                Text(this.rowSubtitle(item))
                  .fontSize(ClavigerTypography.rowSubtitle)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
              }
              .alignItems(HorizontalAlign.Start)
              .layoutWeight(1)

              Row({ space: ClavigerSpacing.xs }) {
                if (item.favorite) {
                  SymbolGlyph($r('sys.symbol.star_fill'))
                    .fontSize(ClavigerIconSize.xs)
                    .fontColor([getClavigerColors(this.darkMode).statusWarning])
                }
                if (item.totpUri) {
                  SymbolGlyph($r('sys.symbol.clock'))
                    .fontSize(ClavigerIconSize.xs)
                    .fontColor([getClavigerColors(this.darkMode).accentPrimary])
                }
                if (item.reprompt) {
                  SymbolGlyph($r('sys.symbol.lock_shield_fill'))
                    .fontSize(ClavigerIconSize.xs)
                    .fontColor([getClavigerColors(this.darkMode).textSecondary])
                }
              }
            }
            .width('100%')
            .constraintSize({ minHeight: ClavigerLayout.itemMinHeight })
            .padding(ClavigerSpacing.md)
            .borderRadius(ClavigerRadius.row)
            .backgroundColor(
              this.selectedCipherId === item.id
                ? getClavigerColors(this.darkMode).bgSurfaceElevated
                : getClavigerColors(this.darkMode).bgSurface
            )
            .border({
              width: ClavigerStroke.hairline,
              color: getClavigerColors(this.darkMode).borderHairline
            })
            .onClick(() => {
              this.selectedCipherId = item.id;
              this.editingCipher = null;
              this.showSettings = false;
              this.tabletopRevealPassword = false;
              this.repromptVerifiedCipherId = '';
              this.refreshTabletopTotp();
            })
          }
          .swipeAction({ end: this.RowSwipeActions(item) })
        }, (item: CipherItem) => item.id)
      }
      .layoutWeight(1)
    }
  }

  @Builder
  CipherListPane(bottomThumbBar: boolean) {
    Column({ space: ClavigerSpacing.sm }) {
      if (!bottomThumbBar) {
        this.SearchAndActionBar()
        if (this.foldPosture !== 'wideTriple') {
          this.CategoryChipStrip()
        }
      }

      this.CipherListBody()

      if (bottomThumbBar) {
        this.CategoryChipStrip()
        Row() {
          this.SearchAndActionBar()
        }
        .height(ClavigerFoldable.thumbBarHeight)
        .alignItems(VerticalAlign.Center)
      }
    }
    .padding(ClavigerSpacing.md)
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }

  @Builder
  InspectorColumn() {
    Column() {
      if (this.showSettings) {
        SettingsPage({
          darkMode: $darkMode,
          onLockVault: this.onLocked
        })
      } else if (this.editingCipher !== null) {
        CipherEditPage({
          darkMode: this.darkMode,
          initialCipher: this.editingCipher,
          repromptVerified: this.editingCipher.id.length > 0,
          onSave: (saved: CipherItem) => this.handleSaveCipher(saved),
          onCancel: () => {
            this.editingCipher = null;
          }
        })
      } else if (this.selectedCipher() !== null) {
        CipherDetailPage({
          darkMode: this.darkMode,
          cipher: this.selectedCipher() as CipherItem,
          onEdit: (target: CipherItem) => {
            this.editingCipher = target;
          },
          onDelete: (id: string) => this.handleDeleteCipher(id)
        })
      } else {
        Text('Select an Item')
          .fontSize(ClavigerTypography.body)
          .fontColor(getClavigerColors(this.darkMode).textSecondary)
      }
    }
    .layoutWeight(1)
    .height('100%')
    .justifyContent(FlexAlign.Center)
  }

  @Builder
  TabletopFlexLayout() {
    FolderStack({ upperItems: ['tabletopDisplayStage'] }) {
      // Upper Read-Only Credential & TOTP Stage (above horizontal hinge)
      Column({ space: ClavigerSpacing.md }) {
        if (this.selectedCipher() !== null) {
          Row({ space: ClavigerSpacing.md }) {
            ItemBadge({
              darkMode: this.darkMode,
              title: (this.selectedCipher() as CipherItem).name,
              host: (this.selectedCipher() as CipherItem).uris.length > 0 ? (this.selectedCipher() as CipherItem).uris[0] : '',
              itemType: (this.selectedCipher() as CipherItem).type,
              badgeSize: ClavigerLayout.badgeInspector
            })

            Column({ space: ClavigerSpacing.xxs }) {
              Text((this.selectedCipher() as CipherItem).name)
                .fontSize(ClavigerTypography.sectionTitle)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
              Text(
                (this.selectedCipher() as CipherItem).reprompt && !this.isRepromptVerifiedFor(this.selectedCipher())
                  ? 'Protected item'
                  : ((this.selectedCipher() as CipherItem).username || 'Read-only tabletop stage')
              )
                .fontSize(ClavigerTypography.rowSubtitle)
                .fontColor(getClavigerColors(this.darkMode).textSecondary)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .alignItems(HorizontalAlign.Start)
            .layoutWeight(1)
          }
          .width('100%')

          Row({ space: ClavigerSpacing.lg }) {
            if ((this.selectedCipher() as CipherItem).totpUri) {
              Row({ space: ClavigerSpacing.md }) {
                Text(
                  (this.selectedCipher() as CipherItem).reprompt && !this.isRepromptVerifiedFor(this.selectedCipher())
                    ? '••• •••'
                    : `${this.tabletopTotp.code.slice(0, 3)} ${this.tabletopTotp.code.slice(3)}`
                )
                  .fontSize(ClavigerTypography.tabletopTotpCode)
                  .fontWeight(FontWeight.Bold)
                  .fontFamily('monospace')
                  .fontColor(getClavigerColors(this.darkMode).accentPrimary)

                TotpRing({
                  darkMode: this.darkMode,
                  remainingSeconds: this.tabletopTotp.remainingSeconds,
                  period: this.tabletopTotp.period,
                  ringSize: ClavigerLayout.totpRingSizeTabletop,
                  strokeWidth: ClavigerStroke.totpRingTabletop
                })
              }
              .padding(ClavigerSpacing.md)
              .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
              .borderRadius(ClavigerRadius.row)
            }

            Column({ space: ClavigerSpacing.xxs }) {
              Text('PASSWORD')
                .fontSize(ClavigerTypography.micro)
                .fontColor(getClavigerColors(this.darkMode).textTertiary)
              Text(
                this.tabletopRevealPassword &&
                  (!(this.selectedCipher() as CipherItem).reprompt || this.isRepromptVerifiedFor(this.selectedCipher()))
                  ? ((this.selectedCipher() as CipherItem).password || '—')
                  : '••••••••••••'
              )
                .fontSize(ClavigerTypography.largeTypeGlyph)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .alignItems(HorizontalAlign.Start)
            .padding(ClavigerSpacing.md)
            .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
            .borderRadius(ClavigerRadius.row)
            .layoutWeight(1)
          }
          .width('100%')
        } else {
          Text('Select an Item below for Tabletop Display')
            .fontSize(ClavigerTypography.body)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
        }
      }
      .id('tabletopDisplayStage')
      .width('100%')
      .padding(ClavigerSpacing.lg)
      .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)

      // Lower Interactive Control Deck (below horizontal hinge)
      Column({ space: ClavigerSpacing.sm }) {
        this.SearchAndActionBar()

        Scroll() {
          Row({ space: ClavigerSpacing.xs }) {
            ForEach(this.filteredCiphers().slice(0, 8), (item: CipherItem) => {
              Button(item.name)
                .height(34)
                .fontSize(ClavigerTypography.chip)
                .borderRadius(ClavigerRadius.pill)
                .backgroundColor(
                  this.selectedCipherId === item.id
                    ? getClavigerColors(this.darkMode).bgChipSelected
                    : getClavigerColors(this.darkMode).bgChip
                )
                .fontColor(
                  this.selectedCipherId === item.id
                    ? getClavigerColors(this.darkMode).textOnAccent
                    : getClavigerColors(this.darkMode).textPrimary
                )
                .onClick(() => {
                  this.selectedCipherId = item.id;
                  this.tabletopRevealPassword = false;
                  this.repromptVerifiedCipherId = '';
                  this.refreshTabletopTotp();
                })
            }, (item: CipherItem) => item.id)
          }
        }
        .scrollable(ScrollDirection.Horizontal)
        .scrollBar(BarState.Off)

        Row({ space: ClavigerSpacing.sm }) {
          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.person'),
            labelText: 'Copy username',
            onAction: () => {
              const active = this.selectedCipher();
              this.copyQuick(active, 'Username', active?.username || '', active?.reprompt === true);
            }
          })

          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.key'),
            labelText: 'Copy password',
            onAction: () => this.copyQuick(this.selectedCipher(), 'Password', this.selectedCipher()?.password || '', true)
          })

          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.clock'),
            labelText: 'Copy TOTP code',
            onAction: () => {
              const active = this.selectedCipher();
              if (!active || !active.totpUri) {
                return;
              }
              this.refreshTabletopTotp();
              this.copyQuick(active, 'Verification code', this.tabletopTotp.code, true);
            }
          })

          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: this.tabletopRevealPassword ? $r('sys.symbol.eye_slash') : $r('sys.symbol.eye'),
            tintColor: getClavigerColors(this.darkMode).textOnAccent,
            bgColor: getClavigerColors(this.darkMode).accentPrimary,
            labelText: this.tabletopRevealPassword ? 'Hide password' : 'Reveal password',
            onAction: () => this.toggleTabletopReveal()
          })
        }
        .width('100%')
        .justifyContent(FlexAlign.SpaceEvenly)

        if (this.tabletopBanner.length > 0) {
          Text(this.tabletopBanner)
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).statusSuccess)
        }
      }
      .width('100%')
      .padding(ClavigerSpacing.md)
      .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
    }
    .enableAnimation(true)
    .width('100%')
    .height('100%')
  }

  build() {
    Stack() {
      Column() {
        if (this.foldPosture === 'tabletopFlex') {
          this.TabletopFlexLayout()
        } else if (this.foldPosture === 'wideTriple') {
          Row() {
            this.CategorySidebar(
              computeMateXtTripleSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).sidebarWidth
            )

            if (computeMateXtTripleSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).gutter1Width > 0) {
              Blank()
                .width(computeMateXtTripleSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).gutter1Width)
            }

            Column() {
              this.CipherListPane(false)
            }
            .width(computeMateXtTripleSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).listWidth)
            .height('100%')
            .border({
              width: { right: ClavigerStroke.hairline },
              color: getClavigerColors(this.darkMode).borderHairline
            })

            if (computeMateXtTripleSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).gutter2Width > 0) {
              Blank()
                .width(computeMateXtTripleSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).gutter2Width)
            }

            this.InspectorColumn()
          }
          .width('100%')
          .height('100%')
        } else if (this.foldPosture === 'bookDual') {
          Row() {
            Column() {
              this.CipherListPane(false)
            }
            .width(computeBookDualSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).leftWidth)
            .height('100%')
            .border({
              width: { right: ClavigerStroke.hairline },
              color: getClavigerColors(this.darkMode).borderHairline
            })

            Blank()
              .width(computeBookDualSplit(this.viewportWidthVp, parseCreaseRects(this.creaseRectsJson)).gutterWidth)

            this.InspectorColumn()
          }
          .width('100%')
          .height('100%')
        } else {
          // compactCover: single-column with bottom thumb-zone search & chip deck
          if (this.showSettings) {
            SettingsPage({
              darkMode: $darkMode,
              onBack: () => {
                this.showSettings = false;
              },
              onLockVault: this.onLocked,
              onImported: () => {
                this.refreshCiphers();
              }
            })
          } else if (this.editingCipher !== null) {
            CipherEditPage({
              darkMode: this.darkMode,
              initialCipher: this.editingCipher,
              repromptVerified: this.editingCipher.id.length > 0,
              onSave: (saved: CipherItem) => this.handleSaveCipher(saved),
              onCancel: () => {
                this.editingCipher = null;
              }
            })
          } else if (this.selectedCipherId.length > 0 && this.selectedCipher() !== null) {
            CipherDetailPage({
              darkMode: this.darkMode,
              cipher: this.selectedCipher() as CipherItem,
              onBack: () => {
                this.selectedCipherId = '';
              },
              onEdit: (target: CipherItem) => {
                this.editingCipher = target;
              },
              onDelete: (id: string) => this.handleDeleteCipher(id)
            })
          } else {
            this.CipherListPane(true)
          }
        }
      }
      .width('100%')
      .height('100%')
      .onAreaChange((_oldArea: Area, newArea: Area) => {
        this.viewportWidthVp = Number(newArea.width);
        this.viewportHeightVp = Number(newArea.height);
        foldPostureService.updateViewport(this.viewportWidthVp, this.viewportHeightVp);
      })

      if (this.showRepromptDialog) {
        RepromptDialog({
          darkMode: this.darkMode,
          actionLabel: this.repromptActionLabel,
          onVerified: () => this.handleRepromptVerified(),
          onCancel: () => {
            this.showRepromptDialog = false;
            this.pendingRepromptCipherId = '';
            this.pendingProtectedAction = null;
          }
        })
      }
    }
    .width('100%')
    .height('100%')
  }
}
