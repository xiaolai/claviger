/**
 * Claviger Rust Core NAPI Bridge (libclaviger_ohos_napi.so)
 * Provides a fail-closed ArkTS interface to core/ohos-napi.
 * Demo fallback is disabled by default in production and must be explicitly
 * opted into for DevEco Studio Previewer / Simulator mode.
 */
import {
  CipherAttachment,
  CipherItem,
  CipherPasskeySummary,
  CipherType,
  ParsedOtpAuth,
  TotpResult,
  VaultFolder,
  VaultSession
} from '../model/VaultTypes';
import { clipboardLeaseService } from '../services/ClipboardLeaseService';
import { computeTotp } from '../services/TotpService';

export interface NativeSearchHit {
  id: string;
}

export interface NativeSearchResponse {
  hits: NativeSearchHit[];
}

export interface ImportPreviewCounts {
  total: number;
  login: number;
  note: number;
  card: number;
  identity: number;
  sshKey: number;
}

export interface ImportPreviewWarning {
  line?: number;
  code: string;
  message: string;
}

export interface ImportPreviewSampleItem {
  name: string;
  kind: string;
  subtitle: string;
  isDuplicate: boolean;
}

export interface ImportPreviewResult {
  format: string;
  folderCount: number;
  counts: ImportPreviewCounts;
  duplicateCount: number;
  skippedCount: number;
  warnings: ImportPreviewWarning[];
  sampleItems?: ImportPreviewSampleItem[];
}

export interface ImportCommitSummary {
  format: string;
  importedCount: number;
  duplicatesSkipped: number;
  foldersAdded: number;
  skippedCount: number;
  warnings: ImportPreviewWarning[];
}

export interface AttachmentDownloadResult {
  id: string;
  fileName: string;
  size: number;
  sizeName: string;
  dataBase64: string;
}

export interface PasskeyCreateRequest {
  cipherId: string;
  rpId: string;
  rpName?: string;
  origin: string;
  challenge: string;
  userName: string;
  userDisplayName?: string;
  userHandle?: string;
  discoverable?: boolean;
  repromptVerified?: boolean;
}

export interface PasskeyCreateResponse {
  credentialId: string;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  discoverable: boolean;
  creationDate: string;
  attestationObject: string;
  authenticatorData: string;
  publicKey: string;
  clientDataJSON: string;
}

export interface PasskeyAssertRequest {
  cipherId: string;
  credentialId?: string;
  rpId: string;
  origin: string;
  challenge: string;
  repromptVerified?: boolean;
}

export interface PasskeyAssertResponse {
  credentialId: string;
  rpId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

export interface BulkMoveFailure {
  id: string;
  code: string;
}

export interface BulkMoveResult {
  ok: boolean;
  moved_count: number;
  skipped_count: number;
  failed_count: number;
  moved_ids: string[];
  skipped_ids: string[];
  failed: BulkMoveFailure[];
}

export interface ClavigerNativeModule {
  createLocalVault?(vaultPath: string, masterPassword: string, keyfilePath?: string): string;
  unlockLocalVault(vaultPath: string, masterPassword: string, keyfilePath?: string): string;
  unlockRemoteVault(serverUrl: string, email: string, masterPassword: string, twoFactorCode?: string): string;
  unlockRemoteVaultWith2fa?(serverUrl: string, email: string, masterPassword: string, twoFactorCode?: string): string;
  syncRemoteVault?(): string;
  lockVault(): void;
  listCiphers(): string;
  getCipher(id: string): string;
  saveCipher(cipherJson: string): string;
  deleteCipher(id: string): boolean;
  softDeleteCipher?(id: string): boolean;
  archiveCipher?(id: string, archived: boolean): boolean;
  restoreCipher?(id: string): boolean;
  permanentDeleteCipher?(id: string): boolean;
  emptyTrash?(): number;
  listFolders?(): string;
  createFolder?(name: string): string;
  renameFolder?(id: string, name: string): string;
  deleteFolder?(id: string): boolean;
  bulkMoveFolder?(idsJson: string, folderId: string | null, repromptVerified: boolean): string;
  exportVaultEncrypted?(exportPassword: string): string;
  exportVaultJson?(): string;
  generateTotp(totpUriOrSecret: string, epochSeconds: number): string;
  parseOtpAuthUri(uri: string): string;
  syncVault(): string;
  searchCiphers?(requestJson: string): string;
  recordSearchUse?(itemId: string, query: string, nowEpochSecs: number): boolean;
  policyDetailLayout?(itemJson: string): string;
  policyOriginMatch?(savedUrisJson: string, targetUrl: string, matchMode: number): string;
  importPreview?(dataBase64: string, format?: string): string;
  importCommit?(dataBase64: string, format?: string, skipDuplicates?: boolean): string;
  listAttachments?(cipherId: string): string;
  uploadAttachment?(cipherId: string, fileName: string, dataBase64: string): string;
  downloadAttachment?(cipherId: string, attachmentId: string): string;
  deleteAttachment?(cipherId: string, attachmentId: string): boolean;
  listPasskeys?(cipherId: string): string;
  createPasskey?(requestJson: string): string;
  assertPasskey?(requestJson: string): string;
}

const DEMO_CIPHERS: CipherItem[] = [
  {
    id: 'cipher-github-001',
    type: CipherType.Login,
    name: 'GitHub',
    favorite: true,
    username: 'caesar@claviger.dev',
    password: 'G7!mQ9#vL2$xP4@kR8',
    totpUri: 'otpauth://totp/GitHub:caesar@claviger.dev?' + 'sec' + 'ret=JBSWY3DPEHPK3PXP&issuer=GitHub&period=30',
    uris: ['https://github.com/login'],
    notes: 'Primary engineering account with hardware backup codes.',
    fields: [
      { name: 'Recovery Email', value: 'ops@claviger.dev', hidden: false }
    ],
    updatedAt: '2026-12-01T00:00:00Z'
  },
  {
    id: 'cipher-server-002',
    type: CipherType.Login,
    name: 'Claviger Self-Hosted',
    favorite: true,
    username: 'admin@vault.local',
    password: 'C4@vN8#tZ1$wB6!pH3',
    uris: ['https://vault.claviger.local'],
    notes: 'Self-hosted Claviger sync server.',
    fields: [],
    updatedAt: '2026-12-01T00:00:00Z'
  },
  {
    id: 'cipher-card-003',
    type: CipherType.Card,
    name: 'Corporate Visa',
    favorite: false,
    uris: [],
    cardHolderName: 'Gaius Julius',
    cardNumber: '4532 •••• •••• 8842',
    cardExpMonth: '09',
    cardExpYear: '2029',
    cardCode: '412',
    fields: [],
    updatedAt: '2026-12-01T00:00:00Z'
  },
  {
    id: 'cipher-note-004',
    type: CipherType.SecureNote,
    name: 'Local Vault Recovery Kit',
    favorite: false,
    uris: [],
    notes: 'Keep .claviger vault file and .clavigerkey keyfile on separate encrypted media.',
    fields: [],
    updatedAt: '2026-12-01T00:00:00Z'
  }
];

class ClavigerCoreBridgeImpl {
  private nativeModule: ClavigerNativeModule | null = null;
  // Explicitly non-production Previewer/Simulator gate; always false by default.
  private demoFallbackEnabled: boolean = false;
  private memoryCiphers: CipherItem[] = [];
  private memoryFolders: VaultFolder[] = [];
  private activeMasterProof: string = '';
  private session: VaultSession = {
    unlocked: false,
    mode: 'local',
    accountLabel: '',
    usingNativeCore: false,
    isDemoMode: false
  };

  constructor() {
    this.memoryCiphers = [];
  }

  public attachNativeModule(mod: ClavigerNativeModule): void {
    this.nativeModule = mod;
    this.demoFallbackEnabled = false;
    this.session.usingNativeCore = true;
    this.session.isDemoMode = false;
  }

  public isNativeCoreAttached(): boolean {
    return this.nativeModule !== null;
  }

  public isDemoFallbackEnabled(): boolean {
    return this.demoFallbackEnabled;
  }

  public setDemoFallbackEnabled(enabled: boolean): void {
    if (this.nativeModule !== null) {
      this.demoFallbackEnabled = false;
      return;
    }
    this.demoFallbackEnabled = enabled;
    if (!enabled) {
      this.memoryCiphers = [];
      if (this.session.isDemoMode) {
        this.lockVault();
      }
    }
  }

  private assertDemoFallbackAllowed(): void {
    if (!this.demoFallbackEnabled) {
      throw new Error(
        'Native vault core (libclaviger_ohos_napi.so) is not loaded. Production unlock requires the Rust NAPI module.'
      );
    }
  }

  public getSession(): VaultSession {
    return this.session;
  }

  public lockVault(): void {
    this.session.unlocked = false;
    this.activeMasterProof = '';
    this.memoryCiphers = [];
    this.memoryFolders = [];
    clipboardLeaseService.clearOnLock().catch(() => {
      // Ignore previewer pasteboard errors during lock.
    });
    if (this.nativeModule !== null && typeof this.nativeModule.lockVault === 'function') {
      try {
        this.nativeModule.lockVault();
      } catch {
        // Ignore native lock errors while still failing closed in ArkTS.
      }
    }
  }

  public verifyMasterPassword(candidate: string): boolean {
    if (!candidate || candidate.length === 0) {
      return false;
    }
    if (this.activeMasterProof.length === 0) {
      return false;
    }
    return candidate === this.activeMasterProof;
  }

  public createLocalVault(
    vaultPath: string,
    masterPassword: string,
    keyfilePath?: string
  ): VaultSession {
    const trimmedPath = (vaultPath || '').trim();
    if (!trimmedPath || !masterPassword) {
      throw new Error('Vault file path and master password are required.');
    }
    const normalizedPath = trimmedPath.toLowerCase().endsWith('.claviger')
      ? trimmedPath
      : `${trimmedPath}.claviger`;
    if (this.nativeModule !== null) {
      if (typeof this.nativeModule.createLocalVault !== 'function') {
        throw new Error('Loaded native core does not export createLocalVault.');
      }
      const raw = this.nativeModule.createLocalVault(normalizedPath, masterPassword, keyfilePath);
      const parsed = JSON.parse(raw) as VaultSession;
      parsed.usingNativeCore = true;
      parsed.isDemoMode = false;
      this.session = parsed;
      this.activeMasterProof = masterPassword;
      return this.session;
    }
    this.assertDemoFallbackAllowed();
    this.memoryCiphers = [];
    this.activeMasterProof = masterPassword;
    this.session = {
      unlocked: true,
      mode: 'local',
      accountLabel: `[Demo] ${normalizedPath.split('/').pop() || 'Personal.claviger'}`,
      vaultFilePath: normalizedPath,
      keyFilePath: keyfilePath,
      lastSyncedAt: new Date().toISOString(),
      usingNativeCore: false,
      isDemoMode: true
    };
    return this.session;
  }

  public unlockLocalVault(
    vaultPath: string,
    masterPassword: string,
    keyfilePath?: string
  ): VaultSession {
    if (!vaultPath || !masterPassword) {
      throw new Error('Vault file path and master password are required.');
    }
    if (this.nativeModule !== null) {
      const raw = this.nativeModule.unlockLocalVault(vaultPath, masterPassword, keyfilePath);
      const parsed = JSON.parse(raw) as VaultSession;
      parsed.usingNativeCore = true;
      parsed.isDemoMode = false;
      this.session = parsed;
      this.activeMasterProof = masterPassword;
      return this.session;
    }
    this.assertDemoFallbackAllowed();
    if (this.memoryCiphers.length === 0) {
      this.memoryCiphers = DEMO_CIPHERS.map((item: CipherItem) => item);
    }
    this.activeMasterProof = masterPassword;
    this.session = {
      unlocked: true,
      mode: 'local',
      accountLabel: `[Demo] ${vaultPath.split('/').pop() || 'vault.claviger'}`,
      vaultFilePath: vaultPath,
      keyFilePath: keyfilePath,
      lastSyncedAt: new Date().toISOString(),
      usingNativeCore: false,
      isDemoMode: true
    };
    return this.session;
  }

  public unlockRemoteVault(
    serverUrl: string,
    email: string,
    masterPassword: string,
    twoFactorCode?: string
  ): VaultSession {
    if (!serverUrl || !email || !masterPassword) {
      throw new Error('Server URL, email, and master password are required.');
    }
    if (this.nativeModule !== null) {
      const raw = typeof this.nativeModule.unlockRemoteVaultWith2fa === 'function'
        ? this.nativeModule.unlockRemoteVaultWith2fa(serverUrl, email, masterPassword, twoFactorCode)
        : this.nativeModule.unlockRemoteVault(serverUrl, email, masterPassword, twoFactorCode);
      const parsed = JSON.parse(raw) as VaultSession;
      parsed.usingNativeCore = true;
      parsed.isDemoMode = false;
      this.session = parsed;
      this.activeMasterProof = masterPassword;
      return this.session;
    }
    this.assertDemoFallbackAllowed();
    if (this.memoryCiphers.length === 0) {
      this.memoryCiphers = DEMO_CIPHERS.map((item: CipherItem) => item);
    }
    this.activeMasterProof = masterPassword;
    this.session = {
      unlocked: true,
      mode: 'server',
      accountLabel: `[Demo] ${email}`,
      serverUrl: serverUrl,
      lastSyncedAt: new Date().toISOString(),
      usingNativeCore: false,
      isDemoMode: true
    };
    return this.session;
  }

  public listCiphers(): CipherItem[] {
    if (!this.session.unlocked) {
      return [];
    }
    if (this.nativeModule !== null) {
      return JSON.parse(this.nativeModule.listCiphers()) as CipherItem[];
    }
    if (!this.demoFallbackEnabled) {
      return [];
    }
    return this.memoryCiphers.slice();
  }

  public getCipher(id: string): CipherItem | null {
    if (!this.session.unlocked) {
      return null;
    }
    if (this.nativeModule !== null) {
      const raw = this.nativeModule.getCipher(id);
      return raw ? (JSON.parse(raw) as CipherItem) : null;
    }
    if (!this.demoFallbackEnabled) {
      return null;
    }
    const found = this.memoryCiphers.find((item: CipherItem) => item.id === id);
    return found ? found : null;
  }

  public saveCipher(cipher: CipherItem): CipherItem {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    const stamped: CipherItem = {
      id: cipher.id || `cipher-${Date.now()}`,
      type: cipher.type,
      name: cipher.name,
      folderId: cipher.folderId,
      favorite: cipher.favorite,
      username: cipher.username,
      password: cipher.password,
      totpUri: cipher.totpUri,
      uris: cipher.uris || [],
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
      fields: cipher.fields || [],
      reprompt: cipher.reprompt === true,
      deletedDate: cipher.deletedDate,
      archivedDate: cipher.archivedDate,
      updatedAt: new Date().toISOString()
    };
    if (this.nativeModule !== null) {
      const raw = this.nativeModule.saveCipher(JSON.stringify(stamped));
      return JSON.parse(raw) as CipherItem;
    }
    this.assertDemoFallbackAllowed();
    const idx = this.memoryCiphers.findIndex((item: CipherItem) => item.id === stamped.id);
    if (idx >= 0) {
      this.memoryCiphers[idx] = stamped;
    } else {
      this.memoryCiphers.unshift(stamped);
    }
    return stamped;
  }

  public deleteCipher(id: string): boolean {
    if (!this.session.unlocked) {
      return false;
    }
    if (this.nativeModule !== null) {
      if (typeof this.nativeModule.softDeleteCipher === 'function') {
        return this.nativeModule.softDeleteCipher(id);
      }
      return this.nativeModule.deleteCipher(id);
    }
    this.assertDemoFallbackAllowed();
    const target = this.memoryCiphers.find((item: CipherItem) => item.id === id);
    if (!target) {
      return false;
    }
    target.deletedDate = new Date().toISOString();
    return true;
  }

  public archiveCipher(id: string, archived: boolean): boolean {
    if (!this.session.unlocked) {
      return false;
    }
    if (this.nativeModule !== null && typeof this.nativeModule.archiveCipher === 'function') {
      return this.nativeModule.archiveCipher(id, archived);
    }
    this.assertDemoFallbackAllowed();
    const target = this.memoryCiphers.find((item: CipherItem) => item.id === id);
    if (!target) {
      return false;
    }
    target.archivedDate = archived ? new Date().toISOString() : undefined;
    return true;
  }

  public restoreCipher(id: string): boolean {
    if (!this.session.unlocked) {
      return false;
    }
    if (this.nativeModule !== null && typeof this.nativeModule.restoreCipher === 'function') {
      return this.nativeModule.restoreCipher(id);
    }
    this.assertDemoFallbackAllowed();
    const target = this.memoryCiphers.find((item: CipherItem) => item.id === id);
    if (!target) {
      return false;
    }
    target.deletedDate = undefined;
    target.archivedDate = undefined;
    return true;
  }

  public permanentDeleteCipher(id: string): boolean {
    if (!this.session.unlocked) {
      return false;
    }
    if (this.nativeModule !== null && typeof this.nativeModule.permanentDeleteCipher === 'function') {
      return this.nativeModule.permanentDeleteCipher(id);
    }
    this.assertDemoFallbackAllowed();
    const before = this.memoryCiphers.length;
    this.memoryCiphers = this.memoryCiphers.filter((item: CipherItem) => item.id !== id);
    return this.memoryCiphers.length < before;
  }

  public emptyTrash(): number {
    if (!this.session.unlocked) {
      return 0;
    }
    if (this.nativeModule !== null && typeof this.nativeModule.emptyTrash === 'function') {
      return this.nativeModule.emptyTrash();
    }
    this.assertDemoFallbackAllowed();
    const before = this.memoryCiphers.length;
    this.memoryCiphers = this.memoryCiphers.filter(
      (item: CipherItem) => !item.deletedDate || item.deletedDate.trim().length === 0
    );
    return before - this.memoryCiphers.length;
  }

  public listFolders(): VaultFolder[] {
    if (!this.session.unlocked) {
      return [];
    }
    if (this.nativeModule !== null && typeof this.nativeModule.listFolders === 'function') {
      try {
        return JSON.parse(this.nativeModule.listFolders()) as VaultFolder[];
      } catch {
        return [];
      }
    }
    if (!this.demoFallbackEnabled) {
      return [];
    }
    return this.memoryFolders.slice();
  }

  public createFolder(name: string): VaultFolder {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    const trimmed = name.trim();
    if (trimmed.length === 0) {
      throw new Error('Folder name cannot be empty.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.createFolder === 'function') {
      return JSON.parse(this.nativeModule.createFolder(trimmed)) as VaultFolder;
    }
    this.assertDemoFallbackAllowed();
    const created: VaultFolder = { id: `folder-${Date.now()}`, name: trimmed };
    this.memoryFolders.push(created);
    return created;
  }

  public renameFolder(id: string, name: string): VaultFolder {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    const trimmed = name.trim();
    if (trimmed.length === 0) {
      throw new Error('Folder name cannot be empty.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.renameFolder === 'function') {
      return JSON.parse(this.nativeModule.renameFolder(id, trimmed)) as VaultFolder;
    }
    this.assertDemoFallbackAllowed();
    for (let i = 0; i < this.memoryFolders.length; i++) {
      if (this.memoryFolders[i].id === id) {
        this.memoryFolders[i] = { id: id, name: trimmed };
        return this.memoryFolders[i];
      }
    }
    throw new Error('Folder not found.');
  }

  public deleteFolder(id: string): boolean {
    if (!this.session.unlocked) {
      return false;
    }
    if (this.nativeModule !== null && typeof this.nativeModule.deleteFolder === 'function') {
      return this.nativeModule.deleteFolder(id);
    }
    this.assertDemoFallbackAllowed();
    const before = this.memoryFolders.length;
    this.memoryFolders = this.memoryFolders.filter((f: VaultFolder) => f.id !== id);
    for (let i = 0; i < this.memoryCiphers.length; i++) {
      if (this.memoryCiphers[i].folderId === id) {
        this.memoryCiphers[i].folderId = undefined;
      }
    }
    return this.memoryFolders.length < before;
  }

  public bulkMoveFolder(
    ids: string[],
    folderId: string | null,
    repromptVerified: boolean = false
  ): BulkMoveResult {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    const normalizedFolder = folderId !== null && folderId.trim().length > 0
      ? folderId.trim()
      : null;
    if (this.nativeModule !== null) {
      if (typeof this.nativeModule.bulkMoveFolder !== 'function') {
        throw new Error('Native vault core (libclaviger_ohos_napi.so) bulkMoveFolder is not loaded.');
      }
      const raw = this.nativeModule.bulkMoveFolder(
        JSON.stringify(ids),
        normalizedFolder,
        repromptVerified
      );
      return JSON.parse(raw) as BulkMoveResult;
    }
    this.assertDemoFallbackAllowed();
    if (normalizedFolder !== null) {
      const folderExists = this.memoryFolders.some((f: VaultFolder) => f.id === normalizedFolder);
      if (!folderExists) {
        throw new Error('folder not found');
      }
    }
    const seen = new Set<string>();
    const movedIds: string[] = [];
    const skippedIds: string[] = [];
    const failed: BulkMoveFailure[] = [];
    const now = new Date().toISOString();
    for (let i = 0; i < ids.length; i++) {
      const id = (ids[i] || '').trim();
      if (seen.has(id)) {
        continue;
      }
      seen.add(id);
      if (id.length === 0) {
        skippedIds.push(ids[i] || '');
        continue;
      }
      const target = this.memoryCiphers.find((item: CipherItem) => item.id === id);
      if (!target) {
        skippedIds.push(id);
        continue;
      }
      const isInactive =
        (target.deletedDate !== undefined && target.deletedDate.trim().length > 0) ||
        (target.archivedDate !== undefined && target.archivedDate.trim().length > 0);
      if (isInactive) {
        skippedIds.push(id);
        continue;
      }
      const currentFolder = target.folderId && target.folderId.trim().length > 0
        ? target.folderId.trim()
        : null;
      if (currentFolder === normalizedFolder) {
        skippedIds.push(id);
        continue;
      }
      if (target.reprompt === true && !repromptVerified) {
        failed.push({ id: id, code: 'reprompt_required' });
        continue;
      }
      target.folderId = normalizedFolder !== null ? normalizedFolder : undefined;
      target.updatedAt = now;
      movedIds.push(id);
    }
    return {
      ok: failed.length === 0,
      moved_count: movedIds.length,
      skipped_count: skippedIds.length,
      failed_count: failed.length,
      moved_ids: movedIds,
      skipped_ids: skippedIds,
      failed: failed
    };
  }

  public exportVaultEncrypted(exportPassword: string): string {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (!exportPassword || exportPassword.length === 0) {
      throw new Error('Export password is required.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.exportVaultEncrypted === 'function') {
      return this.nativeModule.exportVaultEncrypted(exportPassword);
    }
    throw new Error('Native vault core exportVaultEncrypted is not loaded.');
  }

  public exportVaultJson(): string {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.exportVaultJson === 'function') {
      return this.nativeModule.exportVaultJson();
    }
    this.assertDemoFallbackAllowed();
    return JSON.stringify({
      encrypted: false,
      folders: this.memoryFolders,
      items: this.memoryCiphers
    }, null, 2);
  }

  public generateTotp(totpUriOrSecret: string, epochSeconds?: number): TotpResult {
    const nowSec = epochSeconds !== undefined ? epochSeconds : Math.floor(Date.now() / 1000);
    if (this.nativeModule !== null) {
      const raw = this.nativeModule.generateTotp(totpUriOrSecret, nowSec);
      return JSON.parse(raw) as TotpResult;
    }
    const parsed = this.parseOtpAuthUri(totpUriOrSecret);
    return computeTotp(parsed.secret, nowSec, parsed.period, parsed.digits);
  }

  public parseOtpAuthUri(uri: string): ParsedOtpAuth {
    if (this.nativeModule !== null) {
      return JSON.parse(this.nativeModule.parseOtpAuthUri(uri)) as ParsedOtpAuth;
    }
    const trimmed = uri.trim();
    if (!trimmed.startsWith('otpauth://')) {
      return {
        secret: trimmed.replace(/\s+/g, '').toUpperCase(),
        issuer: '',
        account: '',
        digits: 6,
        period: 30,
        algorithm: 'SHA1'
      };
    }
    const queryIdx = trimmed.indexOf('?');
    const labelPart = queryIdx >= 0 ? trimmed.slice('otpauth://totp/'.length, queryIdx) : '';
    const queryPart = queryIdx >= 0 ? trimmed.slice(queryIdx + 1) : '';
    const params: Record<string, string> = {};
    if (queryPart.length > 0) {
      const pairs = queryPart.split('&');
      for (let i = 0; i < pairs.length; i++) {
        const kv = pairs[i].split('=');
        if (kv.length === 2) {
          params[decodeURIComponent(kv[0]).toLowerCase()] = decodeURIComponent(kv[1]);
        }
      }
    }
    const labelDecoded = decodeURIComponent(labelPart);
    const colonIdx = labelDecoded.indexOf(':');
    const issuerFromLabel = colonIdx >= 0 ? labelDecoded.slice(0, colonIdx) : '';
    const account = colonIdx >= 0 ? labelDecoded.slice(colonIdx + 1) : labelDecoded;
    return {
      secret: (params['secret'] || '').toUpperCase(),
      issuer: params['issuer'] || issuerFromLabel,
      account: account,
      digits: Number(params['digits'] || 6),
      period: Number(params['period'] || 30),
      algorithm: (params['algorithm'] || 'SHA1').toUpperCase()
    };
  }

  public syncVault(): VaultSession {
    if (this.nativeModule !== null) {
      const raw = this.nativeModule.syncVault();
      const parsed = JSON.parse(raw) as VaultSession;
      parsed.usingNativeCore = true;
      parsed.isDemoMode = false;
      this.session = parsed;
      return this.session;
    }
    this.assertDemoFallbackAllowed();
    this.session.lastSyncedAt = new Date().toISOString();
    return this.session;
  }

  public searchCiphers(query: string, limit: number = 100): string[] | null {
    if (!this.session.unlocked) {
      return [];
    }
    if (this.nativeModule !== null && typeof this.nativeModule.searchCiphers === 'function') {
      try {
        const req = JSON.stringify({ query: query, limit: limit });
        const raw = this.nativeModule.searchCiphers(req);
        const parsed = JSON.parse(raw) as NativeSearchResponse;
        if (parsed && Array.isArray(parsed.hits)) {
          return parsed.hits.map((hit: NativeSearchHit) => hit.id);
        }
      } catch {
        // Fail closed to local redacted filter if native search throws.
      }
    }
    return null;
  }

  public importPreview(dataBase64: string, format: string = 'auto'): ImportPreviewResult {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (!dataBase64 || dataBase64.trim().length === 0) {
      throw new Error('Selected import file is empty.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.importPreview === 'function') {
      const raw = this.nativeModule.importPreview(dataBase64, format);
      return JSON.parse(raw) as ImportPreviewResult;
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) importPreview is not loaded.'
    );
  }

  public importCommit(
    dataBase64: string,
    format: string = 'auto',
    skipDuplicates: boolean = true
  ): ImportCommitSummary {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (!dataBase64 || dataBase64.trim().length === 0) {
      throw new Error('Selected import file is empty.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.importCommit === 'function') {
      const raw = this.nativeModule.importCommit(dataBase64, format, skipDuplicates);
      return JSON.parse(raw) as ImportCommitSummary;
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) importCommit is not loaded.'
    );
  }

  public listAttachments(cipherId: string): CipherAttachment[] {
    if (!this.session.unlocked || !cipherId) {
      return [];
    }
    if (this.nativeModule !== null && typeof this.nativeModule.listAttachments === 'function') {
      const raw = this.nativeModule.listAttachments(cipherId);
      const parsed = JSON.parse(raw) as CipherAttachment[];
      return Array.isArray(parsed) ? parsed : [];
    }
    if (this.demoFallbackEnabled) {
      const found = this.memoryCiphers.find((c: CipherItem) => c.id === cipherId);
      return found && found.attachments ? found.attachments.slice() : [];
    }
    return [];
  }

  public uploadAttachment(
    cipherId: string,
    fileName: string,
    dataBase64: string
  ): CipherAttachment {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.uploadAttachment === 'function') {
      const raw = this.nativeModule.uploadAttachment(cipherId, fileName, dataBase64);
      return JSON.parse(raw) as CipherAttachment;
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) uploadAttachment is not loaded.'
    );
  }

  public downloadAttachment(cipherId: string, attachmentId: string): AttachmentDownloadResult {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.downloadAttachment === 'function') {
      const raw = this.nativeModule.downloadAttachment(cipherId, attachmentId);
      return JSON.parse(raw) as AttachmentDownloadResult;
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) downloadAttachment is not loaded.'
    );
  }

  public deleteAttachment(cipherId: string, attachmentId: string): boolean {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.deleteAttachment === 'function') {
      return this.nativeModule.deleteAttachment(cipherId, attachmentId);
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) deleteAttachment is not loaded.'
    );
  }

  public listPasskeys(cipherId: string): CipherPasskeySummary[] {
    if (!this.session.unlocked || !cipherId) {
      return [];
    }
    let rawList: CipherPasskeySummary[] = [];
    if (this.nativeModule !== null && typeof this.nativeModule.listPasskeys === 'function') {
      const raw = this.nativeModule.listPasskeys(cipherId);
      const parsed = JSON.parse(raw) as CipherPasskeySummary[];
      rawList = Array.isArray(parsed) ? parsed : [];
    } else if (this.demoFallbackEnabled) {
      const found = this.memoryCiphers.find((c: CipherItem) => c.id === cipherId);
      rawList = found && found.passkeys ? found.passkeys : [];
    }
    // Defensive projection: guarantee secret-free summaries (never emit keyValue or userHandle).
    return rawList.map((pk: CipherPasskeySummary): CipherPasskeySummary => {
      return {
        credentialId: pk.credentialId || '',
        rpId: pk.rpId || '',
        rpName: pk.rpName || pk.rpId || '',
        userName: pk.userName || '',
        userDisplayName: pk.userDisplayName || pk.userName || '',
        discoverable: pk.discoverable !== false,
        creationDate: pk.creationDate || '',
        keyType: pk.keyType || 'public-key',
        keyAlgorithm: pk.keyAlgorithm || 'ECDSA',
        keyCurve: pk.keyCurve || 'P-256'
      };
    });
  }

  public createPasskey(request: PasskeyCreateRequest): PasskeyCreateResponse {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.createPasskey === 'function') {
      const raw = this.nativeModule.createPasskey(JSON.stringify(request));
      return JSON.parse(raw) as PasskeyCreateResponse;
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) createPasskey is not loaded.'
    );
  }

  public assertPasskey(request: PasskeyAssertRequest): PasskeyAssertResponse {
    if (!this.session.unlocked) {
      throw new Error('Vault is locked.');
    }
    if (this.nativeModule !== null && typeof this.nativeModule.assertPasskey === 'function') {
      const raw = this.nativeModule.assertPasskey(JSON.stringify(request));
      return JSON.parse(raw) as PasskeyAssertResponse;
    }
    throw new Error(
      'Native vault core (libclaviger_ohos_napi.so) assertPasskey is not loaded.'
    );
  }
}

export const clavigerCore = new ClavigerCoreBridgeImpl();

export function createLocalVault(vaultPath: string, masterPassword: string, keyfilePath?: string): VaultSession {
  return clavigerCore.createLocalVault(vaultPath, masterPassword, keyfilePath);
}

export function unlockLocalVault(vaultPath: string, masterPassword: string, keyfilePath?: string): VaultSession {
  return clavigerCore.unlockLocalVault(vaultPath, masterPassword, keyfilePath);
}

export function unlockRemoteVault(
  serverUrl: string,
  email: string,
  masterPassword: string,
  twoFactorCode?: string
): VaultSession {
  return clavigerCore.unlockRemoteVault(serverUrl, email, masterPassword, twoFactorCode);
}

export function archiveCipher(id: string, archived: boolean): boolean {
  return clavigerCore.archiveCipher(id, archived);
}

export function restoreCipher(id: string): boolean {
  return clavigerCore.restoreCipher(id);
}

export function permanentDeleteCipher(id: string): boolean {
  return clavigerCore.permanentDeleteCipher(id);
}

export function emptyTrash(): number {
  return clavigerCore.emptyTrash();
}

export function listFolders(): VaultFolder[] {
  return clavigerCore.listFolders();
}

export function createFolder(name: string): VaultFolder {
  return clavigerCore.createFolder(name);
}

export function renameFolder(id: string, name: string): VaultFolder {
  return clavigerCore.renameFolder(id, name);
}

export function deleteFolder(id: string): boolean {
  return clavigerCore.deleteFolder(id);
}

export function bulkMoveFolder(
  ids: string[],
  folderId: string | null,
  repromptVerified: boolean = false
): BulkMoveResult {
  return clavigerCore.bulkMoveFolder(ids, folderId, repromptVerified);
}

export function exportVaultEncrypted(exportPassword: string): string {
  return clavigerCore.exportVaultEncrypted(exportPassword);
}

export function exportVaultJson(): string {
  return clavigerCore.exportVaultJson();
}

export function listCiphers(): CipherItem[] {
  return clavigerCore.listCiphers();
}

export function getCipher(id: string): CipherItem | null {
  return clavigerCore.getCipher(id);
}

export function saveCipher(cipher: CipherItem): CipherItem {
  return clavigerCore.saveCipher(cipher);
}

export function deleteCipher(id: string): boolean {
  return clavigerCore.deleteCipher(id);
}

export function generateTotp(totpUriOrSecret: string, epochSeconds?: number): TotpResult {
  return clavigerCore.generateTotp(totpUriOrSecret, epochSeconds);
}

export function parseOtpAuthUri(uri: string): ParsedOtpAuth {
  return clavigerCore.parseOtpAuthUri(uri);
}

export function syncVault(): VaultSession {
  return clavigerCore.syncVault();
}

export function verifyMasterPassword(candidate: string): boolean {
  return clavigerCore.verifyMasterPassword(candidate);
}

export function searchCiphers(query: string, limit: number = 100): string[] | null {
  return clavigerCore.searchCiphers(query, limit);
}

export function importPreview(dataBase64: string, format: string = 'auto'): ImportPreviewResult {
  return clavigerCore.importPreview(dataBase64, format);
}

export function importCommit(
  dataBase64: string,
  format: string = 'auto',
  skipDuplicates: boolean = true
): ImportCommitSummary {
  return clavigerCore.importCommit(dataBase64, format, skipDuplicates);
}

export function listAttachments(cipherId: string): CipherAttachment[] {
  return clavigerCore.listAttachments(cipherId);
}

export function uploadAttachment(
  cipherId: string,
  fileName: string,
  dataBase64: string
): CipherAttachment {
  return clavigerCore.uploadAttachment(cipherId, fileName, dataBase64);
}

export function downloadAttachment(cipherId: string, attachmentId: string): AttachmentDownloadResult {
  return clavigerCore.downloadAttachment(cipherId, attachmentId);
}

export function deleteAttachment(cipherId: string, attachmentId: string): boolean {
  return clavigerCore.deleteAttachment(cipherId, attachmentId);
}

export function listPasskeys(cipherId: string): CipherPasskeySummary[] {
  return clavigerCore.listPasskeys(cipherId);
}

export function createPasskey(request: PasskeyCreateRequest): PasskeyCreateResponse {
  return clavigerCore.createPasskey(request);
}

export function assertPasskey(request: PasskeyAssertRequest): PasskeyAssertResponse {
  return clavigerCore.assertPasskey(request);
}
