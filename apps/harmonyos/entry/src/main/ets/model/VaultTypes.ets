/**
 * Claviger Vault Domain Models for HarmonyOS NEXT (ArkTS)
 */

export type VaultMode = 'server' | 'local';

export type CipherCategory =
  | 'all'
  | 'login'
  | 'card'
  | 'note'
  | 'identity'
  | 'favorites'
  | 'archive'
  | 'trash';

export interface VaultFolder {
  id: string;
  name: string;
}

export enum CipherType {
  Login = 1,
  SecureNote = 2,
  Card = 3,
  Identity = 4,
  SshKey = 5
}

export interface CipherSshKey {
  privateKey?: string;
  publicKey?: string;
  keyFingerprint?: string;
}

export interface CipherCustomField {
  name: string;
  value: string;
  hidden: boolean;
}

export interface CipherUriRule {
  uri?: string;
  match?: number | null;
}

export interface CipherAttachment {
  id: string;
  fileName: string;
  size: number;
  sizeName: string;
}

/**
 * Secret-free passkey summary for display and listing (PASSKEY-VIEW).
 * Security invariant: NEVER includes `keyValue` or `userHandle`.
 */
export interface CipherPasskeySummary {
  credentialId: string;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName?: string;
  discoverable: boolean;
  creationDate: string;
  keyType?: string;
  keyAlgorithm?: string;
  keyCurve?: string;
}

export interface CipherItem {
  id: string;
  type: CipherType;
  name: string;
  folderId?: string;
  favorite: boolean;
  username?: string;
  password?: string;
  totpUri?: string;
  uris: string[];
  uriRules?: CipherUriRule[];
  notes?: string;
  cardHolderName?: string;
  cardNumber?: string;
  cardExpMonth?: string;
  cardExpYear?: string;
  cardCode?: string;
  identityFullName?: string;
  identityEmail?: string;
  identityPhone?: string;
  identityCompany?: string;
  identityAddress?: string;
  identitySsn?: string;
  identityPassportNumber?: string;
  identityLicenseNumber?: string;
  sshKey?: CipherSshKey;
  fields: CipherCustomField[];
  attachments?: CipherAttachment[];
  passkeys?: CipherPasskeySummary[];
  reprompt?: boolean;
  deletedDate?: string;
  archivedDate?: string;
  updatedAt: string;
}

export interface TotpResult {
  code: string;
  period: number;
  remainingSeconds: number;
}

export interface ParsedOtpAuth {
  secret: string;
  issuer: string;
  account: string;
  digits: number;
  period: number;
  algorithm: string;
}

export interface VaultSession {
  unlocked: boolean;
  mode: VaultMode;
  accountLabel: string;
  serverUrl?: string;
  vaultFilePath?: string;
  keyFilePath?: string;
  lastSyncedAt?: string;
  usingNativeCore: boolean;
  isDemoMode?: boolean;
}

export interface VaultSettings {
  biometricHuksEnabled: boolean;
  autoLockMinutes: number;
  darkMode: boolean;
  clipboardClearSeconds: number;
  lockOnFold: boolean;
}

export const STORAGE_KEY_CLIPBOARD_CLEAR_SEC = 'claviger_clipboard_clear_sec';
export const STORAGE_KEY_DARK_MODE = 'claviger_dark_mode';
export const STORAGE_KEY_AUTO_LOCK_MIN = 'claviger_auto_lock_min';
export const STORAGE_KEY_PREFERRED_LOCALE = 'claviger_preferred_locale';
export const STORAGE_KEY_DEBUG_ROUTE = 'claviger_debug_route';
export const STORAGE_KEY_DEBUG_FIXTURE = 'claviger_debug_fixture';
export const STORAGE_KEY_DEBUG_ITEM_ID = 'claviger_debug_item_id';
export const STORAGE_KEY_DEBUG_ROUTE_SEQ = 'claviger_debug_route_seq';
