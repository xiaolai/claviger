/**
 * Claviger PasskeyService for HarmonyOS NEXT (API 12)
 * Implements PASSKEY-VIEW, PASSKEY-CREATE, and PASSKEY-ASSERT orchestration with:
 * - Secret-free `listPasskeys` (never emits `keyValue` or `userHandle`)
 * - Strict HTTPS origin & RP ID validator (no userinfo, path, query, or fragment)
 * - Max 10 passkeys per login enforcement
 * - Non-empty challenge check
 * - Master-password / HUKS reprompt guard when `cipher.reprompt === true`
 */
import {
  assertPasskey as bridgeAssertPasskey,
  clavigerCore,
  createPasskey as bridgeCreatePasskey,
  listPasskeys as bridgeListPasskeys,
  PasskeyAssertRequest,
  PasskeyAssertResponse,
  PasskeyCreateRequest,
  PasskeyCreateResponse
} from '../bridge/ClavigerCoreBridge';
import { CipherItem, CipherPasskeySummary, CipherType } from '../model/VaultTypes';

export const MAX_PASSKEYS_PER_LOGIN = 10;

export interface PasskeyOriginMatch {
  cipherId: string;
  cipherName: string;
  reprompt: boolean;
  summary: CipherPasskeySummary;
}

export function isValidPasskeyRpId(rpId: string): boolean {
  if (!rpId) {
    return false;
  }
  const trimmed = rpId.trim();
  if (trimmed.length === 0 || trimmed.length > 253 || trimmed !== trimmed.toLowerCase()) {
    return false;
  }
  const labels = trimmed.split('.');
  for (let i = 0; i < labels.length; i++) {
    const label = labels[i];
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith('-') ||
      label.endsWith('-') ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      return false;
    }
  }
  return true;
}

export function hostMatchesRpId(host: string, rpId: string): boolean {
  const lowerHost = host.toLowerCase();
  const lowerRpId = rpId.toLowerCase();
  if (lowerHost === lowerRpId) {
    return true;
  }
  if (!lowerRpId.includes('.')) {
    return false;
  }
  return lowerHost.endsWith(`.${lowerRpId}`);
}

/**
 * Strictly validates a WebAuthn origin against `rpId`:
 * - Must start with `https://`
 * - Must NOT contain userinfo (`@`), path (`/`), query (`?`), fragment (`#`), or whitespace
 * - Host must match `rpId` (exact match or `.rpId` subdomain suffix)
 */
export function isValidPasskeyOrigin(origin: string, rpId: string): boolean {
  if (!origin || !isValidPasskeyRpId(rpId)) {
    return false;
  }
  const trimmed = origin.trim();
  if (!trimmed.startsWith('https://')) {
    return false;
  }
  const authority = trimmed.slice('https://'.length);
  if (
    authority.length === 0 ||
    authority.includes('/') ||
    authority.includes('?') ||
    authority.includes('#') ||
    authority.includes('@') ||
    /\s/.test(authority)
  ) {
    return false;
  }

  let host = authority;
  let port = '';
  const colonIdx = authority.lastIndexOf(':');
  if (colonIdx >= 0) {
    host = authority.slice(0, colonIdx);
    port = authority.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(port)) {
      return false;
    }
    const portNum = Number(port);
    if (portNum < 1 || portNum > 65535) {
      return false;
    }
  }

  if (host.length === 0 || host.includes(':') || host.endsWith('.')) {
    return false;
  }
  if (!isValidPasskeyRpId(host.toLowerCase())) {
    return false;
  }
  return hostMatchesRpId(host, rpId);
}

/**
 * Extracts a canonical `https://host[:port]` origin from a full URL string,
 * or returns `null` if the URL is not a valid HTTPS URL.
 */
export function extractHttpsOrigin(rawUrl: string): string | null {
  if (!rawUrl) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed.startsWith('https://')) {
    return null;
  }
  const afterScheme = trimmed.slice('https://'.length);
  let authorityEnd = afterScheme.length;
  for (let i = 0; i < afterScheme.length; i++) {
    const ch = afterScheme.charAt(i);
    if (ch === '/' || ch === '?' || ch === '#') {
      authorityEnd = i;
      break;
    }
  }
  const authority = afterScheme.slice(0, authorityEnd);
  if (authority.length === 0 || authority.includes('@') || /\s/.test(authority)) {
    return null;
  }
  return `https://${authority.toLowerCase()}`;
}

export class PasskeyService {
  /**
   * Secret-free passkey listing (PASSKEY-VIEW). Never emits `keyValue` or `userHandle`.
   */
  public listPasskeys(cipherId: string): CipherPasskeySummary[] {
    if (!cipherId || cipherId.trim().length === 0) {
      return [];
    }
    return bridgeListPasskeys(cipherId);
  }

  /**
   * Registers a new P-256 passkey after enforcing origin/RP ID, non-empty challenge,
   * max 10 passkeys per login, and reprompt verification guards.
   */
  public registerPasskey(
    request: PasskeyCreateRequest,
    cipher?: CipherItem | null
  ): PasskeyCreateResponse {
    if (!request.cipherId || request.cipherId.trim().length === 0) {
      throw new Error('Passkey registration requires a valid cipherId.');
    }
    if (!isValidPasskeyRpId(request.rpId)) {
      throw new Error('Invalid WebAuthn rpId.');
    }
    if (!isValidPasskeyOrigin(request.origin, request.rpId)) {
      throw new Error('Passkey origin must be a valid https:// origin matching rpId.');
    }
    if (!request.challenge || request.challenge.trim().length === 0) {
      throw new Error('Passkey registration requires a non-empty challenge.');
    }
    if (!request.userName || request.userName.trim().length === 0) {
      throw new Error('Passkey registration requires a non-empty userName.');
    }

    const targetCipher = cipher !== undefined ? cipher : clavigerCore.getCipher(request.cipherId);
    if (targetCipher !== null && targetCipher !== undefined) {
      if (targetCipher.type !== CipherType.Login) {
        throw new Error('Passkeys can only be attached to Login items.');
      }
      if (targetCipher.reprompt && request.repromptVerified !== true) {
        throw new Error('Master password reprompt verification required before creating a passkey.');
      }
    }

    const existing = this.listPasskeys(request.cipherId);
    if (existing.length >= MAX_PASSKEYS_PER_LOGIN) {
      throw new Error(`Maximum of ${MAX_PASSKEYS_PER_LOGIN} passkeys per login reached.`);
    }

    return bridgeCreatePasskey(request);
  }

  /**
   * Produces a WebAuthn assertion signature after enforcing origin/RP ID,
   * non-empty challenge, and reprompt verification guards.
   */
  public assertPasskey(
    request: PasskeyAssertRequest,
    cipher?: CipherItem | null
  ): PasskeyAssertResponse {
    if (!request.cipherId || request.cipherId.trim().length === 0) {
      throw new Error('Passkey assertion requires a valid cipherId.');
    }
    if (!isValidPasskeyRpId(request.rpId)) {
      throw new Error('Invalid WebAuthn rpId.');
    }
    if (!isValidPasskeyOrigin(request.origin, request.rpId)) {
      throw new Error('Passkey origin must be a valid https:// origin matching rpId.');
    }
    if (!request.challenge || request.challenge.trim().length === 0) {
      throw new Error('Passkey assertion requires a non-empty challenge.');
    }

    const targetCipher = cipher !== undefined ? cipher : clavigerCore.getCipher(request.cipherId);
    if (targetCipher !== null && targetCipher !== undefined) {
      if (targetCipher.reprompt && request.repromptVerified !== true) {
        throw new Error('Master password reprompt verification required before asserting a passkey.');
      }
    }

    return bridgeAssertPasskey(request);
  }

  /**
   * Finds secret-free passkey matches for an HTTPS page URL (used by AutoFill).
   */
  public findMatchingPasskeysForOrigin(pageUrl: string): PasskeyOriginMatch[] {
    const origin = extractHttpsOrigin(pageUrl);
    if (!origin) {
      return [];
    }
    const items = clavigerCore.listCiphers();
    const matches: PasskeyOriginMatch[] = [];
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.type !== CipherType.Login || item.deletedDate || item.archivedDate) {
        continue;
      }
      const passkeys = this.listPasskeys(item.id);
      for (let j = 0; j < passkeys.length; j++) {
        const pk = passkeys[j];
        if (isValidPasskeyOrigin(origin, pk.rpId)) {
          matches.push({
            cipherId: item.id,
            cipherName: item.name,
            reprompt: !!item.reprompt,
            summary: pk
          });
        }
      }
    }
    return matches;
  }
}

export const passkeyService = new PasskeyService();
