/**
 * Security Health / Watchtower Audit Service for HarmonyOS NEXT (ArkTS)
 * Evaluates Health Score (0-100) and 6 zero-knowledge local security checks:
 * Reused, Weak, Short (<12), Unencrypted HTTP, Expiring Cards, and 2FA-Eligible logins.
 */
import { evaluatePasswordStrength } from '../components/ClavigerComponents';
import { CipherItem, CipherType } from '../model/VaultTypes';

export type HealthCategoryKey =
  | 'reused'
  | 'weak'
  | 'short'
  | 'http'
  | 'expiringCards'
  | 'twoFactorEligible';

export interface SecurityHealthReport {
  score: number;
  totalActiveLogins: number;
  reused: CipherItem[];
  weak: CipherItem[];
  shortPasswords: CipherItem[];
  httpOnly: CipherItem[];
  expiringCards: CipherItem[];
  twoFactorEligible: CipherItem[];
}

const TWO_FACTOR_ELIGIBLE_DOMAINS: string[] = [
  'github.com',
  'google.com',
  'accounts.google.com',
  'apple.com',
  'icloud.com',
  'microsoft.com',
  'live.com',
  'amazon.com',
  'aws.amazon.com',
  'cloudflare.com',
  'gitlab.com',
  'bitbucket.org',
  'stripe.com',
  'paypal.com',
  'coinbase.com',
  'binance.com',
  'x.com',
  'twitter.com',
  'discord.com',
  'slack.com',
  'dropbox.com',
  'notion.so',
  'figma.com',
  'linear.app',
  'vercel.com',
  'digitalocean.com',
  'proton.me',
  'fastmail.com',
  '1password.com',
  'bitwarden.com'
];

function extractLowerHost(rawUri: string): string {
  const trimmed = rawUri.trim().toLowerCase();
  if (trimmed.length === 0) {
    return '';
  }
  const withoutScheme = trimmed.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  const slashIdx = withoutScheme.indexOf('/');
  const hostPort = slashIdx >= 0 ? withoutScheme.slice(0, slashIdx) : withoutScheme;
  const colonIdx = hostPort.indexOf(':');
  return colonIdx >= 0 ? hostPort.slice(0, colonIdx) : hostPort;
}

function isTwoFactorEligibleHost(host: string): boolean {
  if (host.length === 0) {
    return false;
  }
  for (let i = 0; i < TWO_FACTOR_ELIGIBLE_DOMAINS.length; i++) {
    const d = TWO_FACTOR_ELIGIBLE_DOMAINS[i];
    if (host === d || host.endsWith(`.${d}`)) {
      return true;
    }
  }
  return false;
}

function isCardExpiredOrExpiringSoon(expMonth: string, expYear: string): boolean {
  const m = parseInt(expMonth.trim(), 10);
  let y = parseInt(expYear.trim(), 10);
  if (isNaN(m) || isNaN(y) || m < 1 || m > 12) {
    return false;
  }
  if (y < 100) {
    y += 2000;
  }
  const now = new Date();
  const cutoff = new Date(now.getFullYear(), now.getMonth() + 3, 1);
  // Card expires at end of expMonth; represent as first day of next month
  const cardEnd = new Date(y, m, 1);
  return cardEnd.getTime() <= cutoff.getTime();
}

export function computeSecurityHealth(ciphers: CipherItem[]): SecurityHealthReport {
  const active = ciphers.filter((c: CipherItem) => !c.deletedDate || c.deletedDate.trim().length === 0);

  const passwordCounts = new Map<string, number>();
  const logins: CipherItem[] = [];
  for (let i = 0; i < active.length; i++) {
    const item = active[i];
    if (item.type === CipherType.Login && item.password && item.password.length > 0) {
      logins.push(item);
      const prev = passwordCounts.get(item.password) || 0;
      passwordCounts.set(item.password, prev + 1);
    }
  }

  const reused: CipherItem[] = [];
  const weak: CipherItem[] = [];
  const shortPasswords: CipherItem[] = [];
  const httpOnly: CipherItem[] = [];
  const expiringCards: CipherItem[] = [];
  const twoFactorEligible: CipherItem[] = [];

  for (let i = 0; i < active.length; i++) {
    const item = active[i];
    if (item.type === CipherType.Login) {
      const pw = item.password || '';
      if (pw.length > 0) {
        if ((passwordCounts.get(pw) || 0) >= 2) {
          reused.push(item);
        }
        const strength = evaluatePasswordStrength(pw);
        if (strength.score < 50) {
          weak.push(item);
        }
        if (pw.length < 12) {
          shortPasswords.push(item);
        }
      }

      let hasHttp = false;
      let eligible2fa = false;
      for (let u = 0; u < item.uris.length; u++) {
        const uri = item.uris[u].trim().toLowerCase();
        if (uri.startsWith('http://')) {
          hasHttp = true;
        }
        if (isTwoFactorEligibleHost(extractLowerHost(uri))) {
          eligible2fa = true;
        }
      }
      if (hasHttp) {
        httpOnly.push(item);
      }
      if (eligible2fa && (!item.totpUri || item.totpUri.trim().length === 0)) {
        twoFactorEligible.push(item);
      }
    } else if (item.type === CipherType.Card) {
      if (item.cardExpMonth && item.cardExpYear) {
        if (isCardExpiredOrExpiringSoon(item.cardExpMonth, item.cardExpYear)) {
          expiringCards.push(item);
        }
      }
    }
  }

  let penalty = 0;
  penalty += Math.min(35, reused.length * 10);
  penalty += Math.min(30, weak.length * 10);
  penalty += Math.min(15, shortPasswords.length * 5);
  penalty += Math.min(10, httpOnly.length * 4);
  penalty += Math.min(10, expiringCards.length * 5);
  penalty += Math.min(10, twoFactorEligible.length * 3);

  const score = active.length === 0 ? 100 : Math.max(0, Math.min(100, 100 - penalty));

  return {
    score: score,
    totalActiveLogins: logins.length,
    reused: reused,
    weak: weak,
    shortPasswords: shortPasswords,
    httpOnly: httpOnly,
    expiringCards: expiringCards,
    twoFactorEligible: twoFactorEligible
  };
}
