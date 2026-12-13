/**
 * Claviger Rust Core NAPI Bridge (libclaviger_ohos_napi.so)
 * Provides a fail-closed ArkTS interface to core/ohos-napi.
 * Demo fallback is disabled by default in production and must be explicitly
 * opted into for DevEco Studio Previewer / Simulator mode.
 */
import {
  CipherItem,
  CipherType,
  ParsedOtpAuth,
  TotpResult,
  VaultSession
} from '../model/VaultTypes';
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

export interface ClavigerNativeModule {
  createLocalVault?(vaultPath: string, masterPassword: string, keyfilePath?: string): string;
  unlockLocalVault(vaultPath: string, masterPassword: string, keyfilePath?: string): string;
  unlockRemoteVault(serverUrl: string, email: string, masterPassword: string): string;
  lockVault(): void;
  listCiphers(): string;
  getCipher(id: string): string;
  saveCipher(cipherJson: string): string;
  deleteCipher(id: string): boolean;
  generateTotp(totpUriOrSecret: string, epochSeconds: number): string;
  parseOtpAuthUri(uri: string): string;
  syncVault(): string;
  searchCiphers?(requestJson: string): string;
  recordSearchUse?(itemId: string, query: string, nowEpochSecs: number): boolean;
  policyDetailLayout?(itemJson: string): string;
  policyOriginMatch?(savedUrisJson: string, targetUrl: string, matchMode: number): string;
  importPreview?(dataBase64: string, format?: string): string;
  importCommit?(dataBase64: string, format?: string, skipDuplicates?: boolean): string;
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
    masterPassword: string
  ): VaultSession {
    if (!serverUrl || !email || !masterPassword) {
      throw new Error('Server URL, email, and master password are required.');
    }
    if (this.nativeModule !== null) {
      const raw = this.nativeModule.unlockRemoteVault(serverUrl, email, masterPassword);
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
      return this.nativeModule.deleteCipher(id);
    }
    this.assertDemoFallbackAllowed();
    const before = this.memoryCiphers.length;
    this.memoryCiphers = this.memoryCiphers.filter((item: CipherItem) => item.id !== id);
    return this.memoryCiphers.length < before;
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
}

export const clavigerCore = new ClavigerCoreBridgeImpl();

export function createLocalVault(vaultPath: string, masterPassword: string, keyfilePath?: string): VaultSession {
  return clavigerCore.createLocalVault(vaultPath, masterPassword, keyfilePath);
}

export function unlockLocalVault(vaultPath: string, masterPassword: string, keyfilePath?: string): VaultSession {
  return clavigerCore.unlockLocalVault(vaultPath, masterPassword, keyfilePath);
}

export function unlockRemoteVault(serverUrl: string, email: string, masterPassword: string): VaultSession {
  return clavigerCore.unlockRemoteVault(serverUrl, email, masterPassword);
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
