/**
 * Standalone Password, Passphrase & PIN Generator Service for HarmonyOS NEXT (ArkTS)
 * Uses @ohos.security.cryptoFramework CSPRNG with unbiased rejection sampling.
 */
import cryptoFramework from '@ohos.security.cryptoFramework';

export type GeneratorMode = 'password' | 'passphrase' | 'pin';

export interface PasswordGenOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export interface PassphraseGenOptions {
  wordCount: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export interface GeneratorHistoryEntry {
  id: string;
  value: string;
  mode: GeneratorMode;
  createdAt: string;
}

const UPPER_ALL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const UPPER_CLEAR = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER_ALL = 'abcdefghijklmnopqrstuvwxyz';
const LOWER_CLEAR = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS_ALL = '0123456789';
const DIGITS_CLEAR = '23456789';
const SYMBOLS_ALL = '!@#$%^&*-_=+?.';

// Curated EFF-style short memorable wordlist (128 high-clarity words)
const PASSPHRASE_WORDS: string[] = [
  'acorn', 'agate', 'alder', 'amber', 'anchor', 'anvil', 'apple', 'apron',
  'arbor', 'arrow', 'aspen', 'atlas', 'badge', 'baker', 'bamboo', 'basalt',
  'beacon', 'birch', 'bison', 'blaze', 'bloom', 'boulder', 'breeze', 'bridge',
  'brook', 'canyon', 'cedar', 'chalet', 'cider', 'citadel', 'clover', 'cobalt',
  'comet', 'compass', 'copper', 'coral', 'crane', 'crest', 'crimson', 'crown',
  'crystal', 'cypress', 'dagger', 'dawn', 'delta', 'dolphin', 'dragon', 'drift',
  'eagle', 'echo', 'elm', 'ember', 'emerald', 'falcon', 'fern', 'fjord',
  'flint', 'forest', 'forge', 'fossil', 'fox', 'frost', 'galaxy', 'garnet',
  'glacier', 'granite', 'grove', 'harbor', 'hawk', 'hazel', 'hearth', 'horizon',
  'ivory', 'jade', 'jasper', 'juniper', 'kestrel', 'lantern', 'larch', 'laurel',
  'ledger', 'lichen', 'linden', 'lotus', 'lynx', 'maple', 'marble', 'meadow',
  'meteor', 'mint', 'mist', 'monarch', 'moss', 'nebula', 'nectar', 'north',
  'oak', 'oasis', 'obsidian', 'ochre', 'olive', 'onyx', 'opal', 'orbit',
  'orchid', 'osprey', 'otter', 'palace', 'panther', 'pebble', 'pelican', 'pepper',
  'phoenix', 'pine', 'planet', 'plover', 'poplar', 'prism', 'quartz', 'quiver',
  'raven', 'redwood', 'reef', 'ridge', 'river', 'robin', 'saffron', 'summit'
];

function randomIntUnbiased(bound: number): number {
  if (bound <= 1) {
    return 0;
  }
  const rand = cryptoFramework.createRandom();
  if (bound <= 256) {
    const maxUnbiased = Math.floor(256 / bound) * bound;
    while (true) {
      const blob = rand.generateRandomSync(16);
      const bytes = blob.data;
      for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        if (b < maxUnbiased) {
          return b % bound;
        }
      }
    }
  }
  const maxU16 = Math.floor(65536 / bound) * bound;
  while (true) {
    const blob = rand.generateRandomSync(16);
    const bytes = blob.data;
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      const val = (bytes[i] << 8) | bytes[i + 1];
      if (val < maxU16) {
        return val % bound;
      }
    }
  }
}

export function generatePassword(opts: PasswordGenOptions): string {
  const targetLen = Math.max(8, Math.min(128, Math.floor(opts.length)));
  let pool = '';
  const requiredPools: string[] = [];

  if (opts.uppercase) {
    const p = opts.excludeAmbiguous ? UPPER_CLEAR : UPPER_ALL;
    pool += p;
    requiredPools.push(p);
  }
  if (opts.lowercase) {
    const p = opts.excludeAmbiguous ? LOWER_CLEAR : LOWER_ALL;
    pool += p;
    requiredPools.push(p);
  }
  if (opts.digits) {
    const p = opts.excludeAmbiguous ? DIGITS_CLEAR : DIGITS_ALL;
    pool += p;
    requiredPools.push(p);
  }
  if (opts.symbols) {
    pool += SYMBOLS_ALL;
    requiredPools.push(SYMBOLS_ALL);
  }
  if (pool.length === 0) {
    pool = LOWER_CLEAR + DIGITS_CLEAR;
    requiredPools.push(LOWER_CLEAR);
  }

  const chars: string[] = [];
  for (let i = 0; i < requiredPools.length && chars.length < targetLen; i++) {
    const rp = requiredPools[i];
    chars.push(rp.charAt(randomIntUnbiased(rp.length)));
  }
  while (chars.length < targetLen) {
    chars.push(pool.charAt(randomIntUnbiased(pool.length)));
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIntUnbiased(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function generatePassphrase(opts: PassphraseGenOptions): string {
  const count = Math.max(4, Math.min(12, Math.floor(opts.wordCount)));
  const words: string[] = [];
  for (let i = 0; i < count; i++) {
    let w = PASSPHRASE_WORDS[randomIntUnbiased(PASSPHRASE_WORDS.length)];
    if (opts.capitalize && w.length > 0) {
      w = w.charAt(0).toUpperCase() + w.slice(1);
    }
    words.push(w);
  }
  if (opts.includeNumber && words.length > 0) {
    const targetIdx = randomIntUnbiased(words.length);
    const num = randomIntUnbiased(10);
    words[targetIdx] = `${words[targetIdx]}${num}`;
  }
  const sep = opts.separator !== undefined ? opts.separator : '-';
  return words.join(sep);
}

export function generatePin(length: number): string {
  const targetLen = Math.max(4, Math.min(12, Math.floor(length)));
  let out = '';
  for (let i = 0; i < targetLen; i++) {
    out += DIGITS_ALL.charAt(randomIntUnbiased(10));
  }
  return out;
}

const MAX_HISTORY = 10;

class GeneratorHistoryStore {
  private entries: GeneratorHistoryEntry[] = [];

  public list(): GeneratorHistoryEntry[] {
    return this.entries.slice();
  }

  public record(value: string, mode: GeneratorMode): GeneratorHistoryEntry[] {
    if (!value || value.length === 0) {
      return this.list();
    }
    const filtered = this.entries.filter((e: GeneratorHistoryEntry) => e.value !== value);
    const entry: GeneratorHistoryEntry = {
      id: `gen-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
      value: value,
      mode: mode,
      createdAt: new Date().toISOString()
    };
    filtered.unshift(entry);
    if (filtered.length > MAX_HISTORY) {
      filtered.length = MAX_HISTORY;
    }
    this.entries = filtered;
    return this.list();
  }

  public clear(): void {
    this.entries = [];
  }
}

export const generatorHistoryStore = new GeneratorHistoryStore();
