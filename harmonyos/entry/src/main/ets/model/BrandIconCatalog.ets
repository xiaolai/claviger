/**
 * Offline Brand Vector Icon Catalog Resolver for Claviger HarmonyOS NEXT (ArkTS).
 * Matches login host domains and normalized item titles against 321 bundled SVG paths.
 */
import { BRAND_ICON_ENTRIES, BrandIconEntry } from './BrandIconCatalogData';

let domainMap: Map<string, BrandIconEntry> | null = null;
let aliasMap: Map<string, BrandIconEntry> | null = null;

function ensureIndexes(): void {
  if (domainMap !== null && aliasMap !== null) {
    return;
  }
  const dMap = new Map<string, BrandIconEntry>();
  const aMap = new Map<string, BrandIconEntry>();
  for (let i = 0; i < BRAND_ICON_ENTRIES.length; i++) {
    const entry = BRAND_ICON_ENTRIES[i];
    for (let j = 0; j < entry.domains.length; j++) {
      const domain = entry.domains[j].trim().toLowerCase();
      if (domain.length > 0 && !dMap.has(domain)) {
        dMap.set(domain, entry);
      }
    }
    const titleKey = normalizeKey(entry.title);
    if (titleKey.length > 0 && !aMap.has(titleKey)) {
      aMap.set(titleKey, entry);
    }
    for (let k = 0; k < entry.aliases.length; k++) {
      const aliasKey = normalizeKey(entry.aliases[k]);
      if (aliasKey.length > 0 && !aMap.has(aliasKey)) {
        aMap.set(aliasKey, entry);
      }
    }
  }
  domainMap = dMap;
  aliasMap = aMap;
}

function normalizeKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, '');
}

export function extractBrandHost(rawUri: string): string {
  const trimmed = rawUri.trim().toLowerCase();
  if (trimmed.length === 0) {
    return '';
  }
  let withoutScheme = trimmed;
  const schemeIdx = withoutScheme.indexOf('://');
  if (schemeIdx >= 0) {
    withoutScheme = withoutScheme.slice(schemeIdx + 3);
  }
  const slashIdx = withoutScheme.indexOf('/');
  if (slashIdx >= 0) {
    withoutScheme = withoutScheme.slice(0, slashIdx);
  }
  const queryIdx = withoutScheme.indexOf('?');
  if (queryIdx >= 0) {
    withoutScheme = withoutScheme.slice(0, queryIdx);
  }
  const colonIdx = withoutScheme.indexOf(':');
  if (colonIdx >= 0) {
    withoutScheme = withoutScheme.slice(0, colonIdx);
  }
  if (withoutScheme.startsWith('www.')) {
    withoutScheme = withoutScheme.slice(4);
  }
  return withoutScheme;
}

export function resolveBrandIcon(title: string, hostOrUri: string = ''): BrandIconEntry | null {
  ensureIndexes();
  const dMap = domainMap as Map<string, BrandIconEntry>;
  const aMap = aliasMap as Map<string, BrandIconEntry>;

  const host = extractBrandHost(hostOrUri);
  if (host.length > 0) {
    const exact = dMap.get(host);
    if (exact !== undefined) {
      return exact;
    }
    const parts = host.split('.');
    for (let i = 1; i < parts.length - 1; i++) {
      const suffix = parts.slice(i).join('.');
      const matched = dMap.get(suffix);
      if (matched !== undefined) {
        return matched;
      }
    }
  }

  const fullKey = normalizeKey(title);
  if (fullKey.length > 0) {
    const exactAlias = aMap.get(fullKey);
    if (exactAlias !== undefined) {
      return exactAlias;
    }
    const tokens = title.trim().split(/[\s\-_.:/]+/);
    for (let i = 0; i < tokens.length; i++) {
      const tokenKey = normalizeKey(tokens[i]);
      if (tokenKey.length >= 2) {
        const hit = aMap.get(tokenKey);
        if (hit !== undefined) {
          return hit;
        }
      }
    }
  }
  return null;
}

export function brandIconCount(): number {
  return BRAND_ICON_ENTRIES.length;
}
