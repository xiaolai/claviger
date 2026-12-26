import {
  archiveCipher,
  bulkMoveFolder,
  BulkMoveResult,
  clavigerCore,
  createFolder,
  deleteCipher,
  deleteFolder,
  emptyTrash,
  generateTotp,
  listCiphers,
  listFolders,
  permanentDeleteCipher,
  renameFolder,
  restoreCipher,
  saveCipher,
  searchCiphers
} from '../bridge/ClavigerCoreBridge';
import {
  copySecretWithFeedback,
  ItemBadge,
  RepromptDialog,
  showClavigerToast,
  SymbolIconButton,
  TotpRing
} from '../components/ClavigerComponents';
import {
  CipherCategory,
  CipherItem,
  CipherType,
  STORAGE_KEY_CLIPBOARD_CLEAR_SEC,
  TotpResult,
  VaultFolder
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
import { GeneratorPage } from './GeneratorPage';
import { SecurityHealthPage } from './SecurityHealthPage';
import { SettingsPage } from './SettingsPage';

interface CategoryOption {
  key: CipherCategory;
  label: Resource;
}

const CATEGORIES: CategoryOption[] = [
  { key: 'all', label: $r('app.string.cat_all') },
  { key: 'login', label: $r('app.string.cat_logins') },
  { key: 'card', label: $r('app.string.cat_cards') },
  { key: 'note', label: $r('app.string.cat_notes') },
  { key: 'identity', label: $r('app.string.cat_identities') },
  { key: 'favorites', label: $r('app.string.cat_favorites') },
  { key: 'archive', label: $r('app.string.cat_archive') },
  { key: 'trash', label: $r('app.string.cat_trash') }
];

@Entry
@Component
export struct VaultListPage {
  @Link darkMode: boolean;
  @Prop @Watch('onExternalRefresh') externalRefreshSeq: number = 0;
  @Prop @Watch('onJumpCipherChanged') jumpCipherId: string = '';
  @Prop @Watch('onClearSelectionSeq') clearSelectionSeq: number = 0;
  @Prop embeddedInTabs: boolean = false;
  onLocked?: () => void;
  onClearJumpCipher?: () => void;
  onRequestSettingsTab?: () => void;

  @StorageProp(STORAGE_KEY_FOLD_POSTURE) foldPosture: string = 'compactCover';
  @StorageProp(STORAGE_KEY_CREASE_RECTS) creaseRectsJson: string = '[]';
  @StorageProp(STORAGE_KEY_MASK_SECRETS_SEQ) @Watch('onMaskSecrets') maskSecretsSeq: number = 0;
  @StorageProp(STORAGE_KEY_CLIPBOARD_CLEAR_SEC) clipboardClearSec: number = ClavigerFoldable.clipboardAutoClearSec;

  @State ciphers: CipherItem[] = listCiphers();
  @State folders: VaultFolder[] = listFolders();
  @State selectedFolderId: string = '';
  @State searchQuery: string = '';
  @State selectedCategory: CipherCategory = 'all';
  @State selectedCipherId: string = '';
  @State editingCipher: CipherItem | null = null;
  @State showSettings: boolean = false;
  @State showGeneratorPane: boolean = false;
  @State showHealthPane: boolean = false;
  @State showEmptyTrashConfirm: boolean = false;
  @State showFolderManager: boolean = false;
  @State newFolderName: string = '';
  @State renamingFolderId: string = '';
  @State renamingFolderName: string = '';
  @State viewportWidthVp: number = 390;
  @State viewportHeightVp: number = 844;
  @State tabletopRevealPassword: boolean = false;
  @State repromptVerifiedCipherId: string = '';
  private pendingRepromptCipherId: string = '';
  @State showRepromptDialog: boolean = false;
  @State repromptActionLabel: string = 'access this protected item';
  @State tabletopBanner: string = '';
  @State tabletopTotp: TotpResult = { code: '000000', period: 30, remainingSeconds: 30 };
  @State selectionMode: boolean = false;
  @State selectedIds: string[] = [];
  @State showBulkMoveSheet: boolean = false;

  private pendingProtectedAction: (() => void) | null = null;
  private consumedJumpClearPending: boolean = false;
  private totpTimerId: number = -1;
  private revealTimerId: number = -1;

  aboutToAppear(): void {
    if (this.jumpCipherId && this.jumpCipherId.length > 0) {
      this.onJumpCipherChanged();
    }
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

  private onExternalRefresh(): void {
    this.refreshCiphers();
  }

  private clearSelectedCipher(): void {
    if (this.revealTimerId >= 0) {
      clearTimeout(this.revealTimerId);
      this.revealTimerId = -1;
    }
    this.selectedCipherId = '';
    this.editingCipher = null;
    this.showSettings = false;
    this.showGeneratorPane = false;
    this.showHealthPane = false;
    this.tabletopRevealPassword = false;
    this.repromptVerifiedCipherId = '';
    this.pendingRepromptCipherId = '';
    this.showRepromptDialog = false;
    this.repromptActionLabel = 'access this protected item';
    this.pendingProtectedAction = null;
    this.selectionMode = false;
    this.selectedIds = [];
    this.showBulkMoveSheet = false;
  }

  private onClearSelectionSeq(): void {
    this.clearSelectedCipher();
  }

  private onJumpCipherChanged(): void {
    if (this.jumpCipherId && this.jumpCipherId.length > 0) {
      if (this.editingCipher !== null) {
        // Preserve any active draft editor (same or different item) until saved or cancelled.
        if (this.editingCipher.id !== this.jumpCipherId) {
          showClavigerToast('Save or cancel your current edit before opening another item');
        }
        return;
      }
      this.selectedCategory = 'all';
      this.selectedFolderId = '';
      this.searchQuery = '';
      this.selectedCipherId = this.jumpCipherId;
      this.showSettings = false;
      this.showGeneratorPane = false;
      this.showHealthPane = false;
      this.exitSelectionMode();
      // Consume the Health jump once so folding/unfolding never reopens a stale item.
      if (this.onClearJumpCipher) {
        this.consumedJumpClearPending = true;
        this.onClearJumpCipher();
      }
    } else if (this.consumedJumpClearPending) {
      this.consumedJumpClearPending = false;
    } else if (this.editingCipher === null) {
      // Only collapse the detail view when no draft editor is open so tab
      // switches clearing a stale jump ID never discard unsaved edits.
      this.selectedCipherId = '';
    }
  }

  private refreshCiphers(): void {
    this.ciphers = listCiphers();
    this.folders = listFolders();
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
      const isTrashed = !!(item.deletedDate && item.deletedDate.trim().length > 0);
      const isArchived = !!(item.archivedDate && item.archivedDate.trim().length > 0);
      if (this.selectedCategory === 'trash') {
        return isTrashed;
      }
      if (isTrashed) {
        return false;
      }
      if (this.selectedCategory === 'archive') {
        return isArchived;
      }
      if (isArchived) {
        return false;
      }
      if (this.selectedFolderId.length > 0 && item.folderId !== this.selectedFolderId) {
        return false;
      }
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
    this.refreshCiphers();
    this.selectedCipherId = saved.id;
    this.editingCipher = null;
  }

  private handleDeleteCipher(id: string): void {
    deleteCipher(id);
    this.refreshCiphers();
    if (this.selectedCipherId === id) {
      this.selectedCipherId = '';
    }
  }

  private handleArchiveCipher(id: string, archived: boolean): void {
    archiveCipher(id, archived);
    this.refreshCiphers();
    if (this.selectedCipherId === id) {
      this.selectedCipherId = '';
    }
  }

  private handleRestoreCipher(id: string): void {
    restoreCipher(id);
    this.refreshCiphers();
    if (this.selectedCipherId === id) {
      this.selectedCipherId = '';
    }
  }

  private handlePermanentDeleteCipher(id: string): void {
    permanentDeleteCipher(id);
    this.refreshCiphers();
    if (this.selectedCipherId === id) {
      this.selectedCipherId = '';
    }
  }

  private handleEmptyTrash(): void {
    this.showEmptyTrashConfirm = false;
    try {
      const purged = emptyTrash();
      this.selectedCipherId = '';
      this.refreshCiphers();
      showClavigerToast(`Permanently deleted ${purged} trashed item(s)`);
    } catch {
      showClavigerToast('Empty Trash is unavailable for remote vaults; delete items individually after syncing');
    }
  }

  private handleCreateFolder(): void {
    const trimmed = this.newFolderName.trim();
    if (trimmed.length === 0) {
      return;
    }
    try {
      createFolder(trimmed);
      this.newFolderName = '';
      this.refreshCiphers();
    } catch {
      showClavigerToast('Unable to create folder');
    }
  }

  private handleConfirmRenameFolder(): void {
    const trimmed = this.renamingFolderName.trim();
    if (this.renamingFolderId.length === 0 || trimmed.length === 0) {
      return;
    }
    try {
      renameFolder(this.renamingFolderId, trimmed);
      this.renamingFolderId = '';
      this.renamingFolderName = '';
      this.refreshCiphers();
    } catch {
      showClavigerToast('Unable to rename folder');
    }
  }

  private handleDeleteFolder(id: string): void {
    deleteFolder(id);
    if (this.selectedFolderId === id) {
      this.selectedFolderId = '';
    }
    this.refreshCiphers();
  }

  private canBulkMoveCurrentCategory(): boolean {
    // UNSUPPORTED + FAIL-CLOSED on HarmonyOS until real napi-ohos registration lands.
    return false;
  }

  private isItemSelected(id: string): boolean {
    return this.selectedIds.indexOf(id) >= 0;
  }

  private toggleItemSelection(id: string): void {
    if (this.isItemSelected(id)) {
      this.selectedIds = this.selectedIds.filter((existing: string) => existing !== id);
    } else {
      this.selectedIds = this.selectedIds.concat([id]);
    }
  }

  private enterSelectionMode(initialId?: string): void {
    if (!this.canBulkMoveCurrentCategory()) {
      showClavigerToast('Cannot move items in Trash or Archive');
      return;
    }
    this.selectionMode = true;
    if (initialId && initialId.length > 0 && !this.isItemSelected(initialId)) {
      this.selectedIds = this.selectedIds.concat([initialId]);
    }
  }

  private exitSelectionMode(): void {
    this.selectionMode = false;
    this.selectedIds = [];
    this.showBulkMoveSheet = false;
  }

  private selectAllVisible(): void {
    const visible = this.filteredCiphers();
    const nextIds: string[] = [];
    for (let i = 0; i < visible.length; i++) {
      nextIds.push(visible[i].id);
    }
    this.selectedIds = nextIds;
  }

  private clearSelectionOnly(): void {
    this.selectedIds = [];
  }

  private selectionNeedsReprompt(targetFolderId: string | null): boolean {
    const normalizedTarget = targetFolderId !== null && targetFolderId.trim().length > 0
      ? targetFolderId.trim()
      : null;
    for (let i = 0; i < this.ciphers.length; i++) {
      const item = this.ciphers[i];
      if (this.selectedIds.indexOf(item.id) < 0) {
        continue;
      }
      const isInactive =
        (item.deletedDate !== undefined && item.deletedDate.trim().length > 0) ||
        (item.archivedDate !== undefined && item.archivedDate.trim().length > 0);
      if (isInactive) {
        continue;
      }
      const curFolder = item.folderId && item.folderId.trim().length > 0 ? item.folderId.trim() : null;
      if (curFolder === normalizedTarget) {
        continue;
      }
      if (item.reprompt === true) {
        return true;
      }
    }
    return false;
  }

  private formatBulkMoveMessage(res: BulkMoveResult): string {
    if (res.skipped_count === 0 && res.failed_count === 0) {
      try {
        const tpl = getContext(this).resourceManager.getStringByNameSync('bulk_moved_result_fmt');
        return tpl.replace('%d', String(res.moved_count));
      } catch {
        return `Moved ${res.moved_count} items`;
      }
    }
    try {
      let tpl = getContext(this).resourceManager.getStringByNameSync('bulk_moved_partial_fmt');
      const values: number[] = [res.moved_count, res.skipped_count, res.failed_count];
      for (let i = 0; i < values.length; i++) {
        tpl = tpl.replace('%d', String(values[i]));
      }
      return tpl;
    } catch {
      return `Moved ${res.moved_count} items (${res.skipped_count} skipped, ${res.failed_count} failed)`;
    }
  }

  private copyCipherWithFolder(cipher: CipherItem, folderId: string | undefined): CipherItem {
    return {
      id: cipher.id,
      type: cipher.type,
      name: cipher.name,
      folderId: folderId,
      favorite: cipher.favorite,
      username: cipher.username,
      password: cipher.password,
      totpUri: cipher.totpUri,
      uris: cipher.uris,
      uriRules: cipher.uriRules,
      notes: cipher.notes,
      cardHolderName: cipher.cardHolderName,
      cardNumber: cipher.cardNumber,
      cardExpMonth: cipher.cardExpMonth,
      cardExpYear: cipher.cardExpYear,
      cardCode: cipher.cardCode,
      identityFullName: cipher.identityFullName,
      identityEmail: cipher.identityEmail,
      identityPhone: cipher.identityPhone,
      identityCompany: cipher.identityCompany,
      identityAddress: cipher.identityAddress,
      identitySsn: cipher.identitySsn,
      identityPassportNumber: cipher.identityPassportNumber,
      identityLicenseNumber: cipher.identityLicenseNumber,
      sshKey: cipher.sshKey,
      fields: cipher.fields,
      attachments: cipher.attachments,
      passkeys: cipher.passkeys,
      reprompt: cipher.reprompt,
      deletedDate: cipher.deletedDate,
      archivedDate: cipher.archivedDate,
      updatedAt: cipher.updatedAt
    };
  }

  private commitBulkMove(targetFolderId: string | null, repromptVerified: boolean): void {
    const idsCopy: string[] = this.selectedIds.slice();
    const expectedVaultSeq: number = this.clearSelectionSeq;
    // Defer execution off the synchronous tap handler frame and reconcile any open editor draft.
    Promise.resolve().then(() => {
      if (this.clearSelectionSeq !== expectedVaultSeq) {
        return;
      }
      try {
        const res = bulkMoveFolder(idsCopy, targetFolderId, repromptVerified);
        if (this.clearSelectionSeq !== expectedVaultSeq) {
          return;
        }
        const nextFolderId: string | undefined =
          targetFolderId !== null && targetFolderId.trim().length > 0
            ? targetFolderId.trim()
            : undefined;
        if (this.editingCipher !== null && res.moved_ids.includes(this.editingCipher.id)) {
          const currentDraft: CipherItem | null = this.editingCipher;
          if (currentDraft !== null) {
            this.editingCipher = this.copyCipherWithFolder(currentDraft, nextFolderId);
          }
        }
        this.refreshCiphers();
        this.exitSelectionMode();
        showClavigerToast(this.formatBulkMoveMessage(res));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        showClavigerToast(msg);
      }
    });
  }

  private handleBulkMoveRequest(targetFolderId: string | null): void {
    if (this.selectedIds.length === 0) {
      return;
    }
    this.showBulkMoveSheet = false;
    if (this.selectionNeedsReprompt(targetFolderId)) {
      this.repromptActionLabel = 'move protected items to a folder';
      this.pendingRepromptCipherId = '';
      this.pendingProtectedAction = () => {
        this.commitBulkMove(targetFolderId, true);
      };
      this.showRepromptDialog = true;
      return;
    }
    this.commitBulkMove(targetFolderId, false);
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
    if (!this.selectionMode) {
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
  }

  @Builder
  CategorySidebar(sidebarWidth: number) {
    Scroll() {
      Column({ space: ClavigerSpacing.xs }) {
        Text($r('app.string.tab_vault'))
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
              this.selectedCategory === cat.key && this.selectedFolderId.length === 0
                ? getClavigerColors(this.darkMode).bgChipSelected
                : getClavigerColors(this.darkMode).bgSidebar
            )
            .fontColor(
              this.selectedCategory === cat.key && this.selectedFolderId.length === 0
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.selectedCategory = cat.key;
              this.selectedFolderId = '';
              this.showSettings = false;
              this.showGeneratorPane = false;
              this.showHealthPane = false;
              this.exitSelectionMode();
            })
        }, (cat: CategoryOption) => cat.key)

        Row() {
          Text($r('app.string.folders_section_title'))
            .fontSize(ClavigerTypography.micro)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textTertiary)
            .layoutWeight(1)
          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.folder_badge_plus'),
            labelText: 'Manage folders',
            onAction: () => {
              this.showFolderManager = true;
            }
          })
        }
        .width('100%')
        .margin({ top: ClavigerSpacing.sm })

        ForEach(this.folders, (f: VaultFolder) => {
          Button(f.name)
            .width('100%')
            .height(ClavigerLayout.controlHeight)
            .borderRadius(ClavigerRadius.control)
            .backgroundColor(
              this.selectedFolderId === f.id
                ? getClavigerColors(this.darkMode).bgChipSelected
                : getClavigerColors(this.darkMode).bgSidebar
            )
            .fontColor(
              this.selectedFolderId === f.id
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.selectedCategory = 'all';
              this.selectedFolderId = f.id;
              this.showSettings = false;
              this.showGeneratorPane = false;
              this.showHealthPane = false;
              this.exitSelectionMode();
            })
        }, (f: VaultFolder) => f.id)

        Button($r('app.string.tab_generator'))
          .id('generator-button')
          .width('100%')
          .height(ClavigerLayout.controlHeight)
          .borderRadius(ClavigerRadius.control)
          .margin({ top: ClavigerSpacing.sm })
          .backgroundColor(
            this.showGeneratorPane
              ? getClavigerColors(this.darkMode).accentPrimary
              : getClavigerColors(this.darkMode).bgChip
          )
          .fontColor(
            this.showGeneratorPane
              ? getClavigerColors(this.darkMode).textOnAccent
              : getClavigerColors(this.darkMode).textPrimary
          )
          .onClick(() => {
            this.showGeneratorPane = true;
            this.showHealthPane = false;
            this.showSettings = false;
          })

        Button($r('app.string.tab_health'))
          .width('100%')
          .height(ClavigerLayout.controlHeight)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(
            this.showHealthPane
              ? getClavigerColors(this.darkMode).accentPrimary
              : getClavigerColors(this.darkMode).bgChip
          )
          .fontColor(
            this.showHealthPane
              ? getClavigerColors(this.darkMode).textOnAccent
              : getClavigerColors(this.darkMode).textPrimary
          )
          .onClick(() => {
            this.showHealthPane = true;
            this.showGeneratorPane = false;
            this.showSettings = false;
          })
      }
      .width('100%')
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
              this.selectedCategory === cat.key && this.selectedFolderId.length === 0
                ? getClavigerColors(this.darkMode).bgChipSelected
                : getClavigerColors(this.darkMode).bgChip
            )
            .fontColor(
              this.selectedCategory === cat.key && this.selectedFolderId.length === 0
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.selectedCategory = cat.key;
              this.selectedFolderId = '';
              this.exitSelectionMode();
            })
        }, (cat: CategoryOption) => cat.key)

        ForEach(this.folders, (f: VaultFolder) => {
          Button(f.name)
            .height(32)
            .fontSize(ClavigerTypography.chip)
            .borderRadius(ClavigerRadius.pill)
            .backgroundColor(
              this.selectedFolderId === f.id
                ? getClavigerColors(this.darkMode).bgChipSelected
                : getClavigerColors(this.darkMode).bgChip
            )
            .fontColor(
              this.selectedFolderId === f.id
                ? getClavigerColors(this.darkMode).textOnAccent
                : getClavigerColors(this.darkMode).textPrimary
            )
            .onClick(() => {
              this.selectedCategory = 'all';
              this.selectedFolderId = this.selectedFolderId === f.id ? '' : f.id;
              this.exitSelectionMode();
            })
        }, (f: VaultFolder) => f.id)

        Button($r('app.string.folders_manage'))
          .height(32)
          .fontSize(ClavigerTypography.chip)
          .borderRadius(ClavigerRadius.pill)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .fontColor(getClavigerColors(this.darkMode).accentPrimary)
          .onClick(() => {
            this.showFolderManager = true;
          })
      }
    }
    .scrollable(ScrollDirection.Horizontal)
    .scrollBar(BarState.Off)
  }

  @Builder
  SearchAndActionBar() {
    Row({ space: ClavigerSpacing.sm }) {
      TextInput({ placeholder: $r('app.string.vault_search_placeholder'), text: this.searchQuery })
        .layoutWeight(1)
        .height(ClavigerLayout.minTouchTarget)
        .backgroundColor(getClavigerColors(this.darkMode).bgInput)
        .fontColor(getClavigerColors(this.darkMode).textPrimary)
        .borderRadius(ClavigerRadius.control)
        .onChange((val: string) => {
          this.searchQuery = val;
        })

      if (this.canBulkMoveCurrentCategory()) {
        SymbolIconButton({
          darkMode: this.darkMode,
          symbol: this.selectionMode ? $r('sys.symbol.checkmark_circle_fill') : $r('sys.symbol.checkmark_circle'),
          tintColor: this.selectionMode
            ? getClavigerColors(this.darkMode).textOnAccent
            : getClavigerColors(this.darkMode).textPrimary,
          bgColor: this.selectionMode
            ? getClavigerColors(this.darkMode).accentPrimary
            : getClavigerColors(this.darkMode).bgChip,
          labelText: this.selectionMode ? 'Exit selection mode' : 'Select items',
          controlId: 'vault-select-toggle',
          onAction: () => {
            if (this.selectionMode) {
              this.exitSelectionMode();
            } else {
              this.enterSelectionMode();
            }
          }
        })
      }

      SymbolIconButton({
        darkMode: this.darkMode,
        symbol: $r('sys.symbol.plus'),
        tintColor: getClavigerColors(this.darkMode).textOnAccent,
        bgColor: getClavigerColors(this.darkMode).accentPrimary,
        labelText: 'Create new item',
        onAction: () => this.openNewCipher()
      })

      if (!this.embeddedInTabs) {
        SymbolIconButton({
          darkMode: this.darkMode,
          symbol: $r('sys.symbol.gearshape'),
          labelText: 'Open settings',
          controlId: 'settings-button',
          onAction: () => {
            this.showSettings = !this.showSettings;
            this.showGeneratorPane = false;
            this.showHealthPane = false;
          }
        })
      }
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
                if (this.onRequestSettingsTab) {
                  this.onRequestSettingsTab();
                } else {
                  this.showSettings = true;
                }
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
          Text(
            this.searchQuery.trim().length > 0
              ? $r('app.string.vault_no_matches')
              : $r('app.string.vault_empty_category')
          )
            .fontSize(ClavigerTypography.body)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
          Text($r('app.string.vault_empty_hint'))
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
        ForEach(this.filteredCiphers(), (item: CipherItem, index: number) => {
          ListItem() {
            Row({ space: ClavigerSpacing.md }) {
              if (this.selectionMode) {
                Checkbox({ name: item.id, group: 'vaultSelection' })
                  .select(this.isItemSelected(item.id))
                  .selectedColor(getClavigerColors(this.darkMode).accentPrimary)
                  .width(24)
                  .height(24)
                  .hitTestBehavior(HitTestMode.None)
              }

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
                  SymbolGlyph($r('sys.symbol.lock_fill'))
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
              this.selectionMode
                ? (this.isItemSelected(item.id)
                  ? getClavigerColors(this.darkMode).bgSurfaceElevated
                  : getClavigerColors(this.darkMode).bgSurface)
                : (this.selectedCipherId === item.id
                  ? getClavigerColors(this.darkMode).bgSurfaceElevated
                  : getClavigerColors(this.darkMode).bgSurface)
            )
            .border({
              width: this.selectionMode && this.isItemSelected(item.id)
                ? ClavigerStroke.standard
                : ClavigerStroke.hairline,
              color: this.selectionMode && this.isItemSelected(item.id)
                ? getClavigerColors(this.darkMode).accentPrimary
                : getClavigerColors(this.darkMode).borderHairline
            })
            .id(index === 0 ? 'vault-first-item' : item.id)
            .onClick(() => {
              if (this.selectionMode) {
                this.toggleItemSelection(item.id);
                return;
              }
              this.selectedCipherId = item.id;
              this.editingCipher = null;
              this.showSettings = false;
              this.tabletopRevealPassword = false;
              this.repromptVerifiedCipherId = '';
              this.refreshTabletopTotp();
            })
            .gesture(
              LongPressGesture({ repeat: false })
                .onAction(() => {
                  if (!this.canBulkMoveCurrentCategory()) {
                    return;
                  }
                  if (!this.selectionMode) {
                    this.enterSelectionMode(item.id);
                  } else {
                    this.toggleItemSelection(item.id);
                  }
                })
            )
          }
          .swipeAction({ end: this.RowSwipeActions(item) })
        }, (item: CipherItem) => item.id)
      }
      .layoutWeight(1)
    }
  }

  @Builder
  BulkSelectionActionBar() {
    Column({ space: ClavigerSpacing.xs }) {
      Row({ space: ClavigerSpacing.xs }) {
        Text($r('app.string.bulk_selected_count_fmt', this.selectedIds.length))
          .fontSize(ClavigerTypography.body)
          .fontWeight(FontWeight.Medium)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .layoutWeight(1)

        Button($r('app.string.bulk_select_all'))
          .height(36)
          .fontSize(ClavigerTypography.chip)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(getClavigerColors(this.darkMode).bgChip)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .onClick(() => this.selectAllVisible())

        Button($r('app.string.bulk_clear_selection'))
          .height(36)
          .fontSize(ClavigerTypography.chip)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(getClavigerColors(this.darkMode).bgChip)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .onClick(() => this.clearSelectionOnly())

        SymbolIconButton({
          darkMode: this.darkMode,
          symbol: $r('sys.symbol.xmark'),
          targetSize: ClavigerLayout.compactTouchTarget,
          labelText: 'Cancel selection',
          onAction: () => this.exitSelectionMode()
        })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      Row({ space: ClavigerSpacing.sm }) {
        Button($r('app.string.bulk_move_to_folder'))
          .layoutWeight(1)
          .height(ClavigerLayout.compactTouchTarget)
          .fontSize(ClavigerTypography.chip)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
          .fontColor(getClavigerColors(this.darkMode).textOnAccent)
          .enabled(this.selectedIds.length > 0)
          .onClick(() => {
            this.showBulkMoveSheet = true;
          })

        Button($r('app.string.bulk_remove_from_folder'))
          .layoutWeight(1)
          .height(ClavigerLayout.compactTouchTarget)
          .fontSize(ClavigerTypography.chip)
          .borderRadius(ClavigerRadius.control)
          .backgroundColor(getClavigerColors(this.darkMode).bgChip)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .enabled(this.selectedIds.length > 0)
          .onClick(() => this.handleBulkMoveRequest(null))
      }
      .width('100%')
    }
    .width('100%')
    .padding(ClavigerSpacing.sm)
    .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
    .borderRadius(ClavigerRadius.row)
    .border({
      width: ClavigerStroke.hairline,
      color: getClavigerColors(this.darkMode).borderHairline
    })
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

      if (this.selectedCategory === 'trash' && this.filteredCiphers().length > 0) {
        Row({ space: ClavigerSpacing.sm }) {
          Text($r('app.string.trash_banner'))
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
            .layoutWeight(1)
          if (clavigerCore.getSession().mode !== 'server') {
            Button($r('app.string.trash_empty_action'))
              .height(36)
              .fontSize(ClavigerTypography.chip)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(getClavigerColors(this.darkMode).statusDanger)
              .fontColor(getClavigerColors(this.darkMode).textOnAccent)
              .onClick(() => {
                this.showEmptyTrashConfirm = true;
              })
          }
        }
        .width('100%')
        .padding(ClavigerSpacing.sm)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.control)
      }

      this.CipherListBody()

      if (this.selectionMode) {
        this.BulkSelectionActionBar()
      }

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
          onLockVault: this.onLocked,
          onImported: () => {
            this.refreshCiphers();
          }
        })
      } else if (this.showGeneratorPane) {
        GeneratorPage({
          darkMode: this.darkMode,
          onClose: () => {
            this.showGeneratorPane = false;
          }
        })
      } else if (this.showHealthPane) {
        SecurityHealthPage({
          darkMode: this.darkMode,
          onSelectCipher: (item: CipherItem) => {
            this.selectedCipherId = item.id;
            this.showHealthPane = false;
          },
          onClose: () => {
            this.showHealthPane = false;
          }
        })
      } else if (this.editingCipher !== null) {
        CipherEditPage({
          darkMode: this.darkMode,
          initialCipher: this.editingCipher,
          repromptVerified: this.editingCipher.id.length > 0,
          folders: this.folders,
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
          onDelete: (id: string) => this.handleDeleteCipher(id),
          onArchive: (id: string, archived: boolean) => this.handleArchiveCipher(id, archived),
          onRestore: (id: string) => this.handleRestoreCipher(id),
          onPermanentDelete: (id: string) => this.handlePermanentDeleteCipher(id)
        })
      } else {
        Text($r('app.string.vault_select_item'))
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
              folders: this.folders,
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
                if (this.onClearJumpCipher) {
                  this.onClearJumpCipher();
                }
              },
              onEdit: (target: CipherItem) => {
                this.editingCipher = target;
              },
              onDelete: (id: string) => this.handleDeleteCipher(id),
              onArchive: (id: string, archived: boolean) => this.handleArchiveCipher(id, archived),
              onRestore: (id: string) => this.handleRestoreCipher(id),
              onPermanentDelete: (id: string) => this.handlePermanentDeleteCipher(id)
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

      if (this.showEmptyTrashConfirm) {
        Column() {
          Column({ space: ClavigerSpacing.md }) {
            Text($r('app.string.trash_empty_confirm_title'))
              .fontSize(ClavigerTypography.sectionTitle)
              .fontWeight(FontWeight.Bold)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
            Text($r('app.string.trash_empty_confirm_body'))
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
            Row({ space: ClavigerSpacing.sm }) {
              Button($r('app.string.common_cancel'))
                .layoutWeight(1)
                .height(ClavigerLayout.minTouchTarget)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(getClavigerColors(this.darkMode).bgChip)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .onClick(() => {
                  this.showEmptyTrashConfirm = false;
                })
              Button($r('app.string.trash_empty_action'))
                .layoutWeight(1)
                .height(ClavigerLayout.minTouchTarget)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(getClavigerColors(this.darkMode).statusDanger)
                .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                .onClick(() => this.handleEmptyTrash())
            }
            .width('100%')
          }
          .width('90%')
          .constraintSize({ maxWidth: 420 })
          .padding(ClavigerSpacing.lg)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.panel)
        }
        .width('100%')
        .height('100%')
        .justifyContent(FlexAlign.Center)
        .alignItems(HorizontalAlign.Center)
        .backgroundColor($r('sys.color.mask_fourth'))
      }

      if (this.showFolderManager) {
        Column() {
          Column({ space: ClavigerSpacing.md }) {
            Row() {
              Text($r('app.string.folders_manage'))
                .fontSize(ClavigerTypography.sectionTitle)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.xmark'),
                labelText: 'Close folders',
                onAction: () => {
                  this.showFolderManager = false;
                  this.renamingFolderId = '';
                }
              })
            }
            .width('100%')

            Row({ space: ClavigerSpacing.sm }) {
              TextInput({ placeholder: $r('app.string.folders_new_placeholder'), text: this.newFolderName })
                .layoutWeight(1)
                .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .borderRadius(ClavigerRadius.control)
                .onChange((val: string) => {
                  this.newFolderName = val;
                })
              Button($r('app.string.folders_add'))
                .height(ClavigerLayout.compactTouchTarget)
                .borderRadius(ClavigerRadius.control)
                .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                .onClick(() => this.handleCreateFolder())
            }
            .width('100%')

            Scroll() {
              Column({ space: ClavigerSpacing.xs }) {
                ForEach(this.folders, (f: VaultFolder) => {
                  Row({ space: ClavigerSpacing.xs }) {
                    if (this.renamingFolderId === f.id) {
                      TextInput({ text: this.renamingFolderName })
                        .layoutWeight(1)
                        .backgroundColor(getClavigerColors(this.darkMode).bgInput)
                        .fontColor(getClavigerColors(this.darkMode).textPrimary)
                        .borderRadius(ClavigerRadius.control)
                        .onChange((val: string) => {
                          this.renamingFolderName = val;
                        })
                      SymbolIconButton({
                        darkMode: this.darkMode,
                        symbol: $r('sys.symbol.checkmark'),
                        tintColor: getClavigerColors(this.darkMode).textOnAccent,
                        bgColor: getClavigerColors(this.darkMode).accentPrimary,
                        labelText: 'Save folder name',
                        onAction: () => this.handleConfirmRenameFolder()
                      })
                    } else {
                      Text(f.name)
                        .fontSize(ClavigerTypography.body)
                        .fontColor(getClavigerColors(this.darkMode).textPrimary)
                        .layoutWeight(1)
                      SymbolIconButton({
                        darkMode: this.darkMode,
                        symbol: $r('sys.symbol.square_and_pencil'),
                        labelText: 'Rename folder',
                        onAction: () => {
                          this.renamingFolderId = f.id;
                          this.renamingFolderName = f.name;
                        }
                      })
                      SymbolIconButton({
                        darkMode: this.darkMode,
                        symbol: $r('sys.symbol.trash'),
                        tintColor: getClavigerColors(this.darkMode).statusDanger,
                        labelText: 'Delete folder',
                        onAction: () => this.handleDeleteFolder(f.id)
                      })
                    }
                  }
                  .width('100%')
                  .padding(ClavigerSpacing.xs)
                  .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
                  .borderRadius(ClavigerRadius.control)
                }, (f: VaultFolder) => f.id)
              }
              .width('100%')
            }
            .constraintSize({ maxHeight: 280 })
          }
          .width('92%')
          .constraintSize({ maxWidth: 460 })
          .padding(ClavigerSpacing.lg)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.panel)
        }
        .width('100%')
        .height('100%')
        .justifyContent(FlexAlign.Center)
        .alignItems(HorizontalAlign.Center)
        .backgroundColor($r('sys.color.mask_fourth'))
      }

      if (this.showBulkMoveSheet) {
        Column() {
          Column({ space: ClavigerSpacing.md }) {
            Row() {
              Text($r('app.string.bulk_move_to_folder'))
                .fontSize(ClavigerTypography.sectionTitle)
                .fontWeight(FontWeight.Bold)
                .fontColor(getClavigerColors(this.darkMode).textPrimary)
                .layoutWeight(1)
              SymbolIconButton({
                darkMode: this.darkMode,
                symbol: $r('sys.symbol.xmark'),
                labelText: 'Close move to folder',
                onAction: () => {
                  this.showBulkMoveSheet = false;
                }
              })
            }
            .width('100%')

            Text($r('app.string.bulk_selected_count_fmt', this.selectedIds.length))
              .fontSize(ClavigerTypography.rowSubtitle)
              .fontColor(getClavigerColors(this.darkMode).textSecondary)
              .width('100%')

            Button($r('app.string.bulk_remove_from_folder'))
              .width('100%')
              .height(ClavigerLayout.compactTouchTarget)
              .borderRadius(ClavigerRadius.control)
              .backgroundColor(getClavigerColors(this.darkMode).bgChip)
              .fontColor(getClavigerColors(this.darkMode).textPrimary)
              .onClick(() => this.handleBulkMoveRequest(null))

            if (this.folders.length === 0) {
              Column({ space: ClavigerSpacing.sm }) {
                Text($r('app.string.bulk_no_folders'))
                  .fontSize(ClavigerTypography.rowSubtitle)
                  .fontColor(getClavigerColors(this.darkMode).textSecondary)
                  .width('100%')
                Button($r('app.string.folders_manage'))
                  .height(ClavigerLayout.compactTouchTarget)
                  .borderRadius(ClavigerRadius.control)
                  .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
                  .fontColor(getClavigerColors(this.darkMode).textOnAccent)
                  .onClick(() => {
                    this.showBulkMoveSheet = false;
                    this.showFolderManager = true;
                  })
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            } else {
              Scroll() {
                Column({ space: ClavigerSpacing.xs }) {
                  ForEach(this.folders, (f: VaultFolder) => {
                    Row({ space: ClavigerSpacing.sm }) {
                      SymbolGlyph($r('sys.symbol.folder'))
                        .fontSize(ClavigerIconSize.md)
                        .fontColor([getClavigerColors(this.darkMode).accentPrimary])
                      Text(f.name)
                        .fontSize(ClavigerTypography.body)
                        .fontColor(getClavigerColors(this.darkMode).textPrimary)
                        .layoutWeight(1)
                    }
                    .width('100%')
                    .constraintSize({ minHeight: ClavigerLayout.compactTouchTarget })
                    .padding(ClavigerSpacing.sm)
                    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
                    .borderRadius(ClavigerRadius.control)
                    .onClick(() => this.handleBulkMoveRequest(f.id))
                  }, (f: VaultFolder) => f.id)
                }
                .width('100%')
              }
              .constraintSize({ maxHeight: 280 })
            }
          }
          .width('92%')
          .constraintSize({ maxWidth: 460 })
          .padding(ClavigerSpacing.lg)
          .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .borderRadius(ClavigerRadius.panel)
        }
        .width('100%')
        .height('100%')
        .justifyContent(FlexAlign.Center)
        .alignItems(HorizontalAlign.Center)
        .backgroundColor($r('sys.color.mask_fourth'))
      }
    }
    .width('100%')
    .height('100%')
  }
}
