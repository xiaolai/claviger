/**
 * HarmonyOS System Password AutoFill ExtensionAbility
 * Registered in module.json5 under extensionAbilities with type "autoFill/password".
 */
import { UIExtensionAbility, UIExtensionContentSession } from '@kit.AbilityKit';
import { clavigerCore, PasskeyAssertResponse } from '../bridge/ClavigerCoreBridge';
import { CipherItem, CipherType, CipherUriRule } from '../model/VaultTypes';
import {
  extractHttpsOrigin,
  PasskeyOriginMatch,
  passkeyService
} from '../services/PasskeyService';

/**
 * HarmonyOS public SDK API 24 exposes UIExtensionAbility and autoFillManager.requestAutoSave,
 * while AutoFillExtensionAbility / FillRequest / SaveRequest remain restricted system-SDK types.
 * Define strict ArkTS structural contracts matching HarmonyOS AutoFill stage-model callbacks.
 */
export class AutoFillType {
  static readonly PASSWORD: number = 1;
  static readonly USER_NAME: number = 2;
  static readonly EMAIL_ADDRESS: number = 3;
}

export interface AutoFillPageNodeInfo {
  autoFillType: number;
  value?: string;
}

export interface AutoFillViewData {
  pageUrl?: string;
  pageNodeInfos?: AutoFillPageNodeInfo[];
}

export interface AutoFillFillRequest {
  viewData?: AutoFillViewData;
}

export interface AutoFillFillResponse {
  viewData: AutoFillViewData;
}

export interface AutoFillFillRequestCallback {
  onSuccess(response: AutoFillFillResponse): void;
  onFailure(): void;
}

export interface AutoFillSaveRequest {
  viewData?: AutoFillViewData;
}

export interface AutoFillSaveRequestCallback {
  onSuccess(): void;
  onFailure(): void;
}

export interface AutoFillCredentialMatch {
  cipherId: string;
  title: string;
  username: string;
  password: string;
  reprompt: boolean;
}

export interface ParsedOrigin {
  scheme: string;
  host: string;
  port: string;
}

const MULTI_PART_PUBLIC_SUFFIXES: ReadonlySet<string> = new Set<string>([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.cn',
  'net.cn',
  'org.cn',
  'gov.cn',
  'edu.cn',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.hk',
  'com.tw',
  'com.sg',
  'co.kr',
  'co.in',
  'co.nz',
  'co.za'
]);

/**
 * Strictly parses an http(s) URL into normalized { scheme, host, port }.
 * Returns null for empty strings, non-http(s) schemes, userinfo (@) spoofing,
 * or malformed hosts.
 */
export function parseStrictOrigin(rawUrl: string): ParsedOrigin | null {
  if (!rawUrl) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const schemeSep = trimmed.indexOf('://');
  if (schemeSep <= 0) {
    return null;
  }
  const scheme = trimmed.slice(0, schemeSep).toLowerCase();
  if (scheme !== 'https' && scheme !== 'http') {
    return null;
  }

  const afterScheme = trimmed.slice(schemeSep + 3);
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

  let host = '';
  let port = '';
  if (authority.startsWith('[')) {
    const closeBracket = authority.indexOf(']');
    if (closeBracket <= 1) {
      return null;
    }
    host = authority.slice(0, closeBracket + 1).toLowerCase();
    const remainder = authority.slice(closeBracket + 1);
    if (remainder.length > 0) {
      if (!remainder.startsWith(':')) {
        return null;
      }
      port = remainder.slice(1);
    }
  } else {
    const colonIdx = authority.lastIndexOf(':');
    if (colonIdx >= 0) {
      host = authority.slice(0, colonIdx).toLowerCase();
      port = authority.slice(colonIdx + 1);
    } else {
      host = authority.toLowerCase();
    }
  }

  // Strip trailing dot in FQDN
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  if (host.length === 0 || host.includes(':')) {
    if (!host.startsWith('[')) {
      return null;
    }
  }
  if (port.length > 0 && !/^\d{1,5}$/.test(port)) {
    return null;
  }

  const normalizedPort = port.length > 0 ? port : scheme === 'https' ? '443' : '80';
  return { scheme, host, port: normalizedPort };
}

/**
 * Extracts a conservative eTLD+1 registrable domain for host comparison.
 */
export function extractRegistrableDomain(host: string): string {
  const lower = host.toLowerCase();
  if (
    lower === 'localhost' ||
    lower.startsWith('[') ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(lower)
  ) {
    return lower;
  }
  const parts = lower.split('.').filter((p: string) => p.length > 0);
  if (parts.length <= 2) {
    return parts.join('.');
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/**
 * Strict origin matching for AutoFill:
 * - Rejects empty/malformed URLs
 * - Requires identical scheme and port (never fills https creds on http)
 * - By default requires exact host match (preventing silent cross-subdomain fill)
 * - Optional eTLD+1 matching only when explicitly requested
 */
export function isAutoFillOriginMatch(
  pageUrl: string,
  credentialUri: string,
  allowSameRegistrableDomain: boolean = false
): boolean {
  const pageOrigin = parseStrictOrigin(pageUrl);
  const credOrigin = parseStrictOrigin(credentialUri);
  if (!pageOrigin || !credOrigin) {
    return false;
  }
  if (pageOrigin.scheme !== credOrigin.scheme || pageOrigin.port !== credOrigin.port) {
    return false;
  }
  if (pageOrigin.host === credOrigin.host) {
    return true;
  }
  if (!allowSameRegistrableDomain) {
    return false;
  }
  return extractRegistrableDomain(pageOrigin.host) === extractRegistrableDomain(credOrigin.host);
}

export default class ClavigerAutoFillExtensionAbility extends UIExtensionAbility {
  onCreate(): void {
    console.info('ClavigerAutoFillExtensionAbility created');
  }

  onFillRequest(
    _session: UIExtensionContentSession,
    request: AutoFillFillRequest,
    callback: AutoFillFillRequestCallback
  ): void {
    try {
      if (!clavigerCore.getSession().unlocked) {
        callback.onFailure();
        return;
      }
      const pageUrl = request.viewData?.pageUrl || '';
      if (!parseStrictOrigin(pageUrl)) {
        callback.onFailure();
        return;
      }
      const matches = this.findMatchingCredentials(pageUrl);
      const eligible = matches.filter((m: AutoFillCredentialMatch) => !m.reprompt);
      if (eligible.length === 0) {
        callback.onFailure();
        return;
      }

      const chosen = eligible[0];
      const viewData = request.viewData;
      if (viewData && viewData.pageNodeInfos) {
        for (let i = 0; i < viewData.pageNodeInfos.length; i++) {
          const node = viewData.pageNodeInfos[i];
          if (node.autoFillType === AutoFillType.PASSWORD) {
            node.value = chosen.password;
          } else if (
            node.autoFillType === AutoFillType.USER_NAME ||
            node.autoFillType === AutoFillType.EMAIL_ADDRESS
          ) {
            node.value = chosen.username;
          }
        }
        callback.onSuccess({ viewData: viewData });
        return;
      }
      callback.onFailure();
    } catch {
      callback.onFailure();
    }
  }

  onSaveRequest(
    _session: UIExtensionContentSession,
    request: AutoFillSaveRequest,
    callback: AutoFillSaveRequestCallback
  ): void {
    if (!clavigerCore.getSession().unlocked) {
      callback.onFailure();
      return;
    }
    const pageUrl = request.viewData?.pageUrl || '';
    const origin = parseStrictOrigin(pageUrl);
    const nodes = request.viewData?.pageNodeInfos;
    if (!origin || !nodes || nodes.length === 0) {
      callback.onFailure();
      return;
    }

    let username = '';
    let password = '';
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i];
      if (node.autoFillType === AutoFillType.PASSWORD && node.value) {
        password = node.value;
      } else if (
        (node.autoFillType === AutoFillType.USER_NAME ||
          node.autoFillType === AutoFillType.EMAIL_ADDRESS) &&
        node.value
      ) {
        username = node.value;
      }
    }

    if (!password) {
      callback.onFailure();
      return;
    }

    const isDefaultPort =
      (origin.scheme === 'https' && origin.port === '443') ||
      (origin.scheme === 'http' && origin.port === '80');
    const normalizedOrigin = `${origin.scheme}://${origin.host}${origin.port && !isDefaultPort ? ':' + origin.port : ''}`;
    try {
      clavigerCore.saveCipher({
        id: '',
        type: CipherType.Login,
        name: origin.host,
        favorite: false,
        username: username,
        password: password,
        uris: [normalizedOrigin],
        fields: [],
        updatedAt: new Date().toISOString()
      });
      callback.onSuccess();
    } catch {
      callback.onFailure();
    }
  }

  public findMatchingCredentials(pageUrl: string): AutoFillCredentialMatch[] {
    if (!parseStrictOrigin(pageUrl)) {
      return [];
    }
    const items = clavigerCore.listCiphers();
    return items
      .filter((item: CipherItem) =>
        item.type === CipherType.Login &&
        !item.deletedDate &&
        !item.archivedDate &&
        !!item.username &&
        !!item.password
      )
      .filter((item: CipherItem) => {
        const rules: CipherUriRule[] | undefined = item.uriRules;
        if (rules && rules.length > 0) {
          return rules.some((rule: CipherUriRule) => {
            if (!rule || typeof rule !== 'object') {
              return false;
            }
            const matchType = rule.match;
            // Respect Bitwarden URI match restrictions: 5=Never, 2=StartsWith, 3=Exact, 4=Regex fail closed
            if (matchType === 5 || (typeof matchType === 'number' && matchType !== 0 && matchType !== 1)) {
              return false;
            }
            const uri = typeof rule.uri === 'string' ? rule.uri : '';
            return uri.length > 0 && isAutoFillOriginMatch(pageUrl, uri, false);
          });
        }
        if (!item.uris || item.uris.length === 0) {
          return false;
        }
        return item.uris.some((uri: string) => isAutoFillOriginMatch(pageUrl, uri, false));
      })
      .map((item: CipherItem): AutoFillCredentialMatch => ({
        cipherId: item.id,
        title: item.name,
        username: item.username || '',
        password: item.password || '',
        reprompt: item.reprompt === true
      }));
  }

  public findMatchingPasskeys(pageUrl: string): PasskeyOriginMatch[] {
    if (!clavigerCore.getSession().unlocked) {
      return [];
    }
    return passkeyService.findMatchingPasskeysForOrigin(pageUrl);
  }

  public assertPasskeyForOrigin(
    cipherId: string,
    credentialId: string,
    rpId: string,
    pageUrl: string,
    challenge: string,
    repromptVerified: boolean = false
  ): PasskeyAssertResponse {
    if (!clavigerCore.getSession().unlocked) {
      throw new Error('Vault is locked.');
    }
    const origin = extractHttpsOrigin(pageUrl);
    if (!origin) {
      throw new Error('Passkey AutoFill requires a valid https:// origin.');
    }
    return passkeyService.assertPasskey({
      cipherId: cipherId,
      credentialId: credentialId,
      rpId: rpId,
      origin: origin,
      challenge: challenge,
      repromptVerified: repromptVerified
    });
  }
}
