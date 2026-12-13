#!/usr/bin/env node
/**
 * Claviger Machine-Checked i18n Verification Gate
 *
 * Usage:
 *   node scripts/verify-i18n.mjs --surface <apple|android|harmonyos|web|mv3|desktop|all> [--json]
 *
 * Reads contracts/i18n-locales.json and enforces:
 *   1. 22/22 canonical locale presence (20 LTR + 2 RTL: ar, he)
 *   2. 100% key parity vs `en` (0 missing, 0 extra)
 *   3. Exact format-placeholder multiset parity (%@, %lld, %1$s, %d, {var}, $VAR$)
 *   4. Valid syntax & 0 empty/whitespace-only values (+ plutil -lint on macOS)
 *   5. Untranslated-EN leak guard (>12 chars after stripping placeholders/allowlist)
 *   6. Bundle-script wiring checks (Package.swift, XcodeGen specs, build/archive scripts)
 */

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const CONTRACT_PATH = path.join(REPO_ROOT, "contracts", "i18n-locales.json");

const HAS_PLUTIL = process.platform === "darwin" && fs.existsSync("/usr/bin/plutil");

function parseArgs(argv) {
  let surface = "all";
  let jsonOutput = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--surface") {
      surface = argv[++i] ?? "";
    } else if (arg.startsWith("--surface=")) {
      surface = arg.slice("--surface=".length);
    } else if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "-h" || arg === "--help") {
      console.log("Usage: node scripts/verify-i18n.mjs --surface <apple|android|harmonyos|web|mv3|desktop|all> [--json]");
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }
  return { surface, jsonOutput };
}

function loadContract() {
  if (!fs.existsSync(CONTRACT_PATH)) {
    throw new Error(`Missing canonical locale contract: ${CONTRACT_PATH}`);
  }
  const raw = fs.readFileSync(CONTRACT_PATH, "utf8");
  const contract = JSON.parse(raw);
  const expectedCodes = [
    "en", "zh-Hans", "zh-Hant", "ja", "ko", "de", "fr", "es",
    "pt-BR", "it", "ru", "nl", "pl", "tr", "uk", "vi", "id", "th", "hi", "sv",
    "ar", "he",
  ];
  const actualCodes = (contract.locales ?? []).map((l) => l.code);
  if (
    actualCodes.length !== expectedCodes.length ||
    !expectedCodes.every((c, idx) => actualCodes[idx] === c)
  ) {
    throw new Error(
      `contracts/i18n-locales.json must declare exact 22 locales [${expectedCodes.join(", ")}], got [${actualCodes.join(", ")}]`
    );
  }
  for (const loc of contract.locales) {
    const expectedDir = loc.code === "ar" || loc.code === "he" ? "rtl" : "ltr";
    if (loc.direction !== expectedDir) {
      throw new Error(
        `contracts/i18n-locales.json: locale "${loc.code}" must have direction="${expectedDir}", got "${loc.direction}"`
      );
    }
  }
  return contract;
}

// ============================================================================
// Placeholder Extraction & Normalization
// ============================================================================

/**
 * Extracts normalized placeholder multiset from a localized value.
 * Supports:
 *   - Printf/NSString/Android/C format specifiers: %@, %lld, %ld, %d, %i, %u, %lu, %llu, %f, %.2f, %s, %1$@, %2$lld, %1$s, %1$d, etc.
 *   - ICU/JS named placeholders: {name}, {{name}}
 *   - Chrome MV3 placeholders: $NAME$
 * Ignores escaped literal `%%`.
 */
function extractPlaceholders(value, style = "auto") {
  const tokens = [];
  if (typeof value !== "string") return tokens;

  // Strip escaped %% first so they aren't parsed as specifiers
  const withoutEscapedPercent = value.replace(/%%/g, "");

  // 1. Printf / NSString / Android format specifiers
  const printfRe = /%(?:(\d+)\$)?[-+#0 ]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|q)?([@diuoxXfFeEgGaAcsp])/g;
  let m;
  let implicitIndex = 0;
  while ((m = printfRe.exec(withoutEscapedPercent)) !== null) {
    const pos = m[1] ? Number(m[1]) : ++implicitIndex;
    const spec = m[2];
    // Normalize equivalent integer/string specs gently while preserving exact type safety
    tokens.push(`printf:${pos}:${spec}`);
  }

  // 2. Named brace placeholders: {{var}} or {var}
  if (style === "auto" || style === "json" || style === "icu") {
    const doubleBraceRe = /\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}/g;
    const strippedDouble = withoutEscapedPercent.replace(doubleBraceRe, (_, name) => {
      tokens.push(`brace:${name}`);
      return "";
    });
    const singleBraceRe = /\{([A-Za-z][A-Za-z0-9_.-]*)\}/g;
    while ((m = singleBraceRe.exec(strippedDouble)) !== null) {
      tokens.push(`brace:${m[1]}`);
    }
  }

  // 3. MV3 $PLACEHOLDER$
  if (style === "mv3") {
    const mv3Re = /\$([A-Za-z0-9_]+)\$/g;
    while ((m = mv3Re.exec(value)) !== null) {
      tokens.push(`mv3:${m[1].toUpperCase()}`);
    }
  }

  tokens.sort();
  return tokens;
}

function sameMultiset(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

// ============================================================================
// Untranslated-EN Leak Guard
// ============================================================================

function buildAllowlistRegex(allowlist) {
  const sorted = [...allowlist].sort((a, b) => b.length - a.length);
  const escaped = sorted.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`(?:${escaped.join("|")})`, "gi");
}

function stripNonTranslatableContent(text, allowlistRe) {
  return text
    .replace(/%%/g, "")
    .replace(/%(?:\d+\$)?[-+#0 ]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|q)?[@diuoxXfFeEgGaAcsp]/g, " ")
    .replace(/\{\{\s*[A-Za-z0-9_.-]+\s*\}\}/g, " ")
    .replace(/\{[A-Za-z][A-Za-z0-9_.-]*\}/g, " ")
    .replace(/\$[A-Za-z0-9_]+\$/g, " ")
    .replace(/https?:\/\/\S+/gi, " ")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, " ")
    .replace(allowlistRe, " ")
    .replace(/[0-9⌘⌥⌃⇧⏎⇥⌫·•—–\-_/\\:;,.!?()[\]{}<>@#$%^&*+=|~`"'“”‘’…\s]+/g, " ")
    .trim();
}

function isUntranslatedLeak(key, enValue, localizedValue, allowlistRe, exemptKeys) {
  if (exemptKeys.has(key)) return false;
  if (enValue !== localizedValue) return false;
  const residual = stripNonTranslatableContent(enValue, allowlistRe);
  return residual.length > 12;
}

// ============================================================================
// Surface Parsers
// ============================================================================

/**
 * Strict parser for Apple .strings files ("key" = "value";)
 */
function parseAppleStrings(filePath) {
  const errors = [];
  const entries = new Map();
  const raw = fs.readFileSync(filePath, "utf8");

  if (HAS_PLUTIL) {
    try {
      execFileSync("/usr/bin/plutil", ["-lint", filePath], { stdio: "pipe" });
    } catch (err) {
      const stderr = err.stderr ? err.stderr.toString("utf8").trim() : err.message;
      errors.push(`${path.relative(REPO_ROOT, filePath)}: plutil -lint failed: ${stderr}`);
    }
  }

  let i = 0;
  const len = raw.length;
  let line = 1;

  function skipWSAndComments() {
    while (i < len) {
      const ch = raw[i];
      if (ch === "\n") {
        line += 1;
        i += 1;
      } else if (ch === " " || ch === "\t" || ch === "\r" || ch === "\uFEFF") {
        i += 1;
      } else if (ch === "/" && raw[i + 1] === "/") {
        i += 2;
        while (i < len && raw[i] !== "\n") i += 1;
      } else if (ch === "/" && raw[i + 1] === "*") {
        i += 2;
        let closed = false;
        while (i < len) {
          if (raw[i] === "\n") line += 1;
          if (raw[i] === "*" && raw[i + 1] === "/") {
            i += 2;
            closed = true;
            break;
          }
          i += 1;
        }
        if (!closed) {
          errors.push(`${path.relative(REPO_ROOT, filePath)}:${line}: unterminated block comment`);
          return;
        }
      } else {
        break;
      }
    }
  }

  function readQuotedString() {
    if (raw[i] !== '"') return null;
    const startLine = line;
    i += 1;
    let out = "";
    while (i < len) {
      const ch = raw[i];
      if (ch === "\\") {
        i += 1;
        if (i >= len) {
          errors.push(`${path.relative(REPO_ROOT, filePath)}:${startLine}: trailing backslash in string`);
          return null;
        }
        const esc = raw[i];
        i += 1;
        switch (esc) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "U":
          case "u": {
            const hex = raw.slice(i, i + 4);
            if (/^[0-9a-fA-F]{4}$/.test(hex)) {
              out += String.fromCharCode(parseInt(hex, 16));
              i += 4;
            } else {
              errors.push(`${path.relative(REPO_ROOT, filePath)}:${line}: invalid unicode escape \\${esc}${hex}`);
            }
            break;
          }
          default:
            out += esc;
        }
      } else if (ch === '"') {
        i += 1;
        return out;
      } else {
        if (ch === "\n") line += 1;
        out += ch;
        i += 1;
      }
    }
    errors.push(`${path.relative(REPO_ROOT, filePath)}:${startLine}: unterminated string literal`);
    return null;
  }

  while (i < len) {
    skipWSAndComments();
    if (i >= len) break;
    const keyLine = line;
    const key = readQuotedString();
    if (key === null) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}:${keyLine}: expected quoted key`);
      break;
    }
    skipWSAndComments();
    if (raw[i] !== "=") {
      errors.push(`${path.relative(REPO_ROOT, filePath)}:${line}: expected '=' after key "${key}"`);
      break;
    }
    i += 1;
    skipWSAndComments();
    const val = readQuotedString();
    if (val === null) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}:${line}: expected quoted value for key "${key}"`);
      break;
    }
    skipWSAndComments();
    if (raw[i] !== ";") {
      errors.push(`${path.relative(REPO_ROOT, filePath)}:${line}: expected ';' after value for key "${key}"`);
      break;
    }
    i += 1;
    if (entries.has(key)) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}:${keyLine}: duplicate key "${key}"`);
    } else {
      entries.set(key, val);
    }
  }

  return { entries, errors };
}

/**
 * Parser for Apple .stringsdict XML plist files.
 * Uses plutil -convert json on macOS when available for 100% Apple-native fidelity,
 * with a pure-JS XML plist fallback for Linux/Windows CI.
 */
function parsePlistXMLFallback(xml) {
  // Minimal recursive XML plist parser supporting <plist><dict><key><string>
  const tokens = [];
  const tagRe = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[\s\S]*?>|<(\/?)([A-Za-z0-9_:-]+)(?:\s+[^<>]*?)?\s*(\/?)>|([^<]+)/g;
  let m;
  while ((m = tagRe.exec(xml)) !== null) {
    if (m[2]) {
      tokens.push({ type: "tag", close: m[1] === "/", selfClose: m[3] === "/", name: m[2] });
    } else if (m[4] !== undefined) {
      tokens.push({ type: "text", text: m[4] });
    }
  }
  let pos = 0;
  function decodeEntities(s) {
    return s
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, "&");
  }
  function skipWhitespaceText() {
    while (pos < tokens.length && tokens[pos].type === "text" && tokens[pos].text.trim() === "") {
      pos += 1;
    }
  }
  function readTextUntilClose(tagName) {
    let out = "";
    while (pos < tokens.length) {
      const tok = tokens[pos++];
      if (tok.type === "tag" && tok.close && tok.name === tagName) return decodeEntities(out);
      if (tok.type === "text") out += tok.text;
    }
    throw new Error(`Unclosed <${tagName}>`);
  }
  function readValue() {
    skipWhitespaceText();
    const tok = tokens[pos++];
    if (!tok || tok.type !== "tag") throw new Error("Expected XML tag");
    if (tok.name === "dict") {
      const obj = {};
      while (pos < tokens.length) {
        skipWhitespaceText();
        const next = tokens[pos];
        if (!next) throw new Error("Unclosed <dict>");
        if (next.type === "tag" && next.close && next.name === "dict") {
          pos += 1;
          return obj;
        }
        if (next.type === "tag" && !next.close && next.name === "key") {
          pos += 1;
          const key = readTextUntilClose("key");
          const val = readValue();
          obj[key] = val;
        } else {
          throw new Error(`Unexpected token inside <dict>: ${JSON.stringify(next)}`);
        }
      }
      throw new Error("Unclosed <dict>");
    }
    if (tok.name === "string") {
      return tok.selfClose ? "" : readTextUntilClose("string");
    }
    if (tok.name === "integer") {
      return Number(readTextUntilClose("integer"));
    }
    if (tok.name === "true") return true;
    if (tok.name === "false") return false;
    throw new Error(`Unsupported plist tag <${tok.name}>`);
  }
  while (pos < tokens.length) {
    const tok = tokens[pos++];
    if (tok.type === "tag" && !tok.close && tok.name === "plist") {
      return readValue();
    }
  }
  throw new Error("Missing <plist> root element");
}

function parseAppleStringsdict(filePath) {
  const errors = [];
  const entries = new Map();
  let obj = null;

  if (HAS_PLUTIL) {
    try {
      execFileSync("/usr/bin/plutil", ["-lint", filePath], { stdio: "pipe" });
      const jsonOut = execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", filePath], {
        stdio: "pipe",
        encoding: "utf8",
      });
      obj = JSON.parse(jsonOut);
    } catch (err) {
      const stderr = err.stderr ? err.stderr.toString("utf8").trim() : err.message;
      errors.push(`${path.relative(REPO_ROOT, filePath)}: plutil failed: ${stderr}`);
      return { entries, errors };
    }
  } else {
    try {
      const xml = fs.readFileSync(filePath, "utf8");
      obj = parsePlistXMLFallback(xml);
    } catch (err) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: plist parse error: ${err.message}`);
      return { entries, errors };
    }
  }

  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: root must be a dictionary`);
    return { entries, errors };
  }

  const validForms = new Set(["zero", "one", "two", "few", "many", "other"]);
  for (const [key, spec] of Object.entries(obj)) {
    if (!spec || typeof spec !== "object") {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: key "${key}" must map to a dictionary`);
      continue;
    }
    const formatKey = spec.NSStringLocalizedFormatKey;
    if (typeof formatKey !== "string" || !formatKey.trim()) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: key "${key}" missing NSStringLocalizedFormatKey`);
      continue;
    }
    const vars = {};
    for (const [varName, varSpec] of Object.entries(spec)) {
      if (varName === "NSStringLocalizedFormatKey") continue;
      if (!varSpec || typeof varSpec !== "object") {
        errors.push(`${path.relative(REPO_ROOT, filePath)}: "${key}.${varName}" must be a dictionary`);
        continue;
      }
      if (varSpec.NSStringFormatSpecTypeKey !== "NSStringPluralRuleType") {
        errors.push(`${path.relative(REPO_ROOT, filePath)}: "${key}.${varName}" NSStringFormatSpecTypeKey must be NSStringPluralRuleType`);
      }
      if (typeof varSpec.NSStringFormatValueTypeKey !== "string" || !varSpec.NSStringFormatValueTypeKey) {
        errors.push(`${path.relative(REPO_ROOT, filePath)}: "${key}.${varName}" missing NSStringFormatValueTypeKey`);
      }
      const forms = {};
      for (const [fKey, fVal] of Object.entries(varSpec)) {
        if (fKey === "NSStringFormatSpecTypeKey" || fKey === "NSStringFormatValueTypeKey") continue;
        if (!validForms.has(fKey)) {
          errors.push(`${path.relative(REPO_ROOT, filePath)}: "${key}.${varName}" unknown plural form "${fKey}"`);
          continue;
        }
        if (typeof fVal !== "string" || !fVal.trim()) {
          errors.push(`${path.relative(REPO_ROOT, filePath)}: "${key}.${varName}.${fKey}" must be a non-empty string`);
          continue;
        }
        forms[fKey] = fVal;
      }
      if (!forms.other) {
        errors.push(`${path.relative(REPO_ROOT, filePath)}: "${key}.${varName}" missing required "other" plural form`);
      }
      vars[varName] = { valueType: varSpec.NSStringFormatValueTypeKey, forms };
    }
    entries.set(key, { formatKey, vars });
  }

  return { entries, errors };
}

/**
 * Parser for Android res/values* /strings.xml
 */
function parseAndroidStringsXML(filePath) {
  const errors = [];
  const entries = new Map();
  const plurals = new Map();
  const raw = fs.readFileSync(filePath, "utf8");

  if (!raw.includes("<resources") || !raw.includes("</resources>")) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: missing <resources> root element`);
    return { entries, plurals, errors };
  }

  const withoutComments = raw.replace(/<!--[\s\S]*?-->/g, "");
  const stringRe = /<string\s+([^>]*?)>([\s\S]*?)<\/string>/g;
  let m;
  while ((m = stringRe.exec(withoutComments)) !== null) {
    const attrs = m[1];
    const body = m[2];
    const nameMatch = attrs.match(/\bname="([^"]+)"/);
    if (!nameMatch) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: <string> missing name attribute`);
      continue;
    }
    const translatableFalse = /\btranslatable="false"/.test(attrs);
    if (translatableFalse) continue;
    const key = nameMatch[1];
    if (entries.has(key)) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: duplicate <string name="${key}">`);
      continue;
    }
    // Check for unescaped apostrophes in Android strings (outside double-quoted strings)
    const strippedQuotes = body.replace(/^"[\s\S]*"$/, "");
    if (/(?<!\\)'/.test(strippedQuotes)) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: unescaped apostrophe in <string name="${key}">`);
    }
    const decoded = body
      .replace(/\\'/g, "'")
      .replace(/\\"/g, '"')
      .replace(/\\n/g, "\n")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, "&");
    entries.set(key, decoded);
  }

  const pluralsRe = /<plurals\s+([^>]*?)>([\s\S]*?)<\/plurals>/g;
  while ((m = pluralsRe.exec(withoutComments)) !== null) {
    const attrs = m[1];
    const body = m[2];
    const nameMatch = attrs.match(/\bname="([^"]+)"/);
    if (!nameMatch) continue;
    const key = nameMatch[1];
    const forms = {};
    const itemRe = /<item\s+quantity="([^"]+)"[^>]*>([\s\S]*?)<\/item>/g;
    let im;
    while ((im = itemRe.exec(body)) !== null) {
      forms[im[1]] = im[2];
    }
    if (!forms.other) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: <plurals name="${key}"> missing quantity="other"`);
    }
    plurals.set(key, forms);
  }

  return { entries, plurals, errors };
}

/**
 * Parser for HarmonyOS element/string.json
 */
function parseHarmonyOSStringJSON(filePath) {
  const errors = [];
  const entries = new Map();
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: invalid JSON: ${err.message}`);
    return { entries, errors };
  }
  if (!parsed || !Array.isArray(parsed.string)) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: expected { "string": [...] }`);
    return { entries, errors };
  }
  for (const item of parsed.string) {
    if (!item || typeof item.name !== "string" || typeof item.value !== "string") {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: invalid string entry ${JSON.stringify(item)}`);
      continue;
    }
    if (entries.has(item.name)) {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: duplicate key "${item.name}"`);
      continue;
    }
    entries.set(item.name, item.value);
  }
  return { entries, errors };
}

/**
 * Parser for flat or nested JSON catalogs (web, desktop)
 */
function parseFlatJSON(filePath) {
  const errors = [];
  const entries = new Map();
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: invalid JSON: ${err.message}`);
    return { entries, errors };
  }
  function walk(node, prefix) {
    if (typeof node === "string") {
      entries.set(prefix, node);
      return;
    }
    if (node && typeof node === "object" && !Array.isArray(node)) {
      for (const [k, v] of Object.entries(node)) {
        walk(v, prefix ? `${prefix}.${k}` : k);
      }
      return;
    }
    errors.push(`${path.relative(REPO_ROOT, filePath)}: non-string leaf at "${prefix}"`);
  }
  walk(parsed, "");
  return { entries, errors };
}

/**
 * Parser for Chrome MV3 _locales/<lang>/messages.json
 */
function parseMV3MessagesJSON(filePath) {
  const errors = [];
  const entries = new Map();
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: invalid JSON: ${err.message}`);
    return { entries, errors };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    errors.push(`${path.relative(REPO_ROOT, filePath)}: root must be an object`);
    return { entries, errors };
  }
  for (const [key, item] of Object.entries(parsed)) {
    if (!item || typeof item !== "object" || typeof item.message !== "string") {
      errors.push(`${path.relative(REPO_ROOT, filePath)}: key "${key}" missing string "message"`);
      continue;
    }
    // Check declared placeholders match $VAR$ usages if placeholders object exists
    const usedVars = new Set();
    const mv3Re = /\$([A-Za-z0-9_]+)\$/g;
    let m;
    while ((m = mv3Re.exec(item.message)) !== null) {
      usedVars.add(m[1].toLowerCase());
    }
    const declaredVars = new Set(Object.keys(item.placeholders ?? {}).map((k) => k.toLowerCase()));
    for (const u of usedVars) {
      if (!declaredVars.has(u)) {
        errors.push(`${path.relative(REPO_ROOT, filePath)}: key "${key}" uses $${u.toUpperCase()}$ without declaring it in placeholders`);
      }
    }
    entries.set(key, item.message);
  }
  return { entries, errors };
}

// ============================================================================
// Common Key-Map Parity & Quality Validator
// ============================================================================

function validateCatalogParity({
  surfaceName,
  catalogLabel,
  localeMaps,
  sourceLocale,
  localeCodes,
  placeholderStyle,
  allowlistRe,
  exemptKeys,
  errors,
}) {
  const base = localeMaps.get(sourceLocale);
  if (!base) {
    errors.push(`[${surfaceName}] ${catalogLabel}: missing source locale "${sourceLocale}"`);
    return { keyCount: 0 };
  }

  for (const [key, val] of base.entries()) {
    if (!val || !val.trim()) {
      errors.push(`[${surfaceName}] ${catalogLabel} (${sourceLocale}): empty value for key "${key}"`);
    }
  }

  const baseKeys = new Set(base.keys());
  for (const code of localeCodes) {
    if (code === sourceLocale) continue;
    const target = localeMaps.get(code);
    if (!target) {
      errors.push(`[${surfaceName}] ${catalogLabel}: missing locale "${code}"`);
      continue;
    }

    for (const key of baseKeys) {
      if (!target.has(key)) {
        errors.push(`[${surfaceName}] ${catalogLabel} (${code}): missing key "${key}"`);
        continue;
      }
      const enVal = base.get(key);
      const locVal = target.get(key);
      if (!locVal || !locVal.trim()) {
        errors.push(`[${surfaceName}] ${catalogLabel} (${code}): empty value for key "${key}"`);
        continue;
      }
      const enPH = extractPlaceholders(enVal, placeholderStyle);
      const locPH = extractPlaceholders(locVal, placeholderStyle);
      if (!sameMultiset(enPH, locPH)) {
        errors.push(
          `[${surfaceName}] ${catalogLabel} (${code}): placeholder mismatch for "${key}": en=[${enPH.join(", ")}] vs ${code}=[${locPH.join(", ")}]`
        );
      }
      if (isUntranslatedLeak(key, enVal, locVal, allowlistRe, exemptKeys)) {
        errors.push(
          `[${surfaceName}] ${catalogLabel} (${code}): untranslated EN leak for "${key}": "${locVal}"`
        );
      }
    }

    for (const key of target.keys()) {
      if (!baseKeys.has(key)) {
        errors.push(`[${surfaceName}] ${catalogLabel} (${code}): extra key "${key}" not present in "${sourceLocale}"`);
      }
    }
  }

  return { keyCount: baseKeys.size };
}

// ============================================================================
// Apple Bundle-Wiring Gate
// ============================================================================

function verifyAppleBundleWiring(surfaceConfig, localeCodes, errors) {
  const wiring = surfaceConfig.bundleWiring;
  if (!wiring) return;

  const deprecated = wiring.deprecatedPath;
  const deprecatedDir = path.join(REPO_ROOT, "apps/apple", deprecated);
  if (fs.existsSync(deprecatedDir)) {
    errors.push(`[apple] deprecated directory still exists: apps/apple/${deprecated}`);
  }

  const pkgPath = path.join(REPO_ROOT, wiring.packageSwift);
  if (fs.existsSync(pkgPath)) {
    const content = fs.readFileSync(pkgPath, "utf8");
    if (content.includes("ItemMetadata")) {
      errors.push(`[apple] ${wiring.packageSwift} still references deprecated ItemMetadata`);
    }
    if (!content.includes('defaultLocalization: "en"')) {
      errors.push(`[apple] ${wiring.packageSwift} missing defaultLocalization: "en"`);
    }
    if (!content.includes('"Localization"')) {
      errors.push(`[apple] ${wiring.packageSwift} missing Localization exclusion in CClavigerSDK`);
    }
  } else {
    errors.push(`[apple] missing ${wiring.packageSwift}`);
  }

  for (const specRel of wiring.xcodegenSpecs) {
    const specPath = path.join(REPO_ROOT, specRel);
    if (!fs.existsSync(specPath)) {
      errors.push(`[apple] missing XcodeGen spec: ${specRel}`);
      continue;
    }
    const content = fs.readFileSync(specPath, "utf8");
    if (content.includes("ItemMetadata")) {
      errors.push(`[apple] ${specRel} still references deprecated ItemMetadata`);
    }
    if (!content.includes("Support/Localization")) {
      errors.push(`[apple] ${specRel} does not bundle Support/Localization`);
    }
    for (const code of localeCodes) {
      if (!content.includes(code)) {
        errors.push(`[apple] ${specRel} missing locale "${code}" in knownRegions / CFBundleLocalizations`);
      }
    }
  }

  const buildNativeRel = "scripts/build-native-app.sh";
  const buildNativePath = path.join(REPO_ROOT, buildNativeRel);
  if (fs.existsSync(buildNativePath)) {
    const content = fs.readFileSync(buildNativePath, "utf8");
    if (content.includes("ItemMetadata")) {
      errors.push(`[apple] ${buildNativeRel} still references deprecated ItemMetadata`);
    }
    if (!content.includes("Support/Localization")) {
      errors.push(`[apple] ${buildNativeRel} does not copy from Support/Localization`);
    }
    if (!content.includes("CFBundleLocalizations")) {
      errors.push(`[apple] ${buildNativeRel} does not declare CFBundleLocalizations in Info.plist`);
    }
    if (!content.includes("Localizable.stringsdict") || !content.includes("InfoPlist.strings")) {
      errors.push(`[apple] ${buildNativeRel} must copy Localizable.strings, Localizable.stringsdict, and InfoPlist.strings`);
    }
    for (const code of localeCodes) {
      if (!content.includes(`<string>${code}</string>`)) {
        errors.push(`[apple] ${buildNativeRel} missing <string>${code}</string> in CFBundleLocalizations`);
      }
    }
  }

  for (const scriptRel of ["scripts/archive-macos-appstore.sh", "scripts/archive-mobile-appstore.sh"]) {
    const scriptPath = path.join(REPO_ROOT, scriptRel);
    if (fs.existsSync(scriptPath)) {
      const content = fs.readFileSync(scriptPath, "utf8");
      if (!content.includes("Localizable.stringsdict") || !content.includes("InfoPlist.strings")) {
        errors.push(`[apple] ${scriptRel} should verify bundled .lproj localization files in archived app/extension`);
      }
    }
  }
}

// ============================================================================
// Per-Surface Verification Runners
// ============================================================================

function verifyAppleSurface(contract, surfaceConfig, allowlistRe, exemptKeys) {
  const errors = [];
  const localeCodes = contract.locales.map((l) => l.code);
  const pluralRequirements = new Map(contract.locales.map((l) => [l.code, l.pluralForms]));
  const rootDir = path.join(REPO_ROOT, surfaceConfig.root);

  const stringsMaps = new Map();
  const infoPlistMaps = new Map();
  const stringsdictMaps = new Map();

  for (const code of localeCodes) {
    const lprojName = surfaceConfig.localeMap[code];
    const lprojDir = path.join(rootDir, lprojName);
    if (!fs.existsSync(lprojDir)) {
      errors.push(`[apple] missing locale directory: ${path.relative(REPO_ROOT, lprojDir)}`);
      continue;
    }

    // 1. Localizable.strings
    const locStringsPath = path.join(lprojDir, "Localizable.strings");
    if (!fs.existsSync(locStringsPath)) {
      errors.push(`[apple] missing ${path.relative(REPO_ROOT, locStringsPath)}`);
    } else {
      const parsed = parseAppleStrings(locStringsPath);
      errors.push(...parsed.errors);
      stringsMaps.set(code, parsed.entries);
    }

    // 2. InfoPlist.strings
    const infoStringsPath = path.join(lprojDir, "InfoPlist.strings");
    if (!fs.existsSync(infoStringsPath)) {
      errors.push(`[apple] missing ${path.relative(REPO_ROOT, infoStringsPath)}`);
    } else {
      const parsed = parseAppleStrings(infoStringsPath);
      errors.push(...parsed.errors);
      infoPlistMaps.set(code, parsed.entries);
      for (const reqKey of surfaceConfig.requiredInfoPlistKeys ?? []) {
        if (!parsed.entries.has(reqKey)) {
          errors.push(`[apple] ${path.relative(REPO_ROOT, infoStringsPath)}: missing required InfoPlist key "${reqKey}"`);
        }
      }
    }

    // 3. Localizable.stringsdict
    const dictPath = path.join(lprojDir, "Localizable.stringsdict");
    if (!fs.existsSync(dictPath)) {
      errors.push(`[apple] missing ${path.relative(REPO_ROOT, dictPath)}`);
    } else {
      const parsed = parseAppleStringsdict(dictPath);
      errors.push(...parsed.errors);
      stringsdictMaps.set(code, parsed.entries);
    }
  }

  const stringsSummary = validateCatalogParity({
    surfaceName: "apple",
    catalogLabel: "Localizable.strings",
    localeMaps: stringsMaps,
    sourceLocale: contract.sourceLocale,
    localeCodes,
    placeholderStyle: "printf",
    allowlistRe,
    exemptKeys,
    errors,
  });

  const infoSummary = validateCatalogParity({
    surfaceName: "apple",
    catalogLabel: "InfoPlist.strings",
    localeMaps: infoPlistMaps,
    sourceLocale: contract.sourceLocale,
    localeCodes,
    placeholderStyle: "printf",
    allowlistRe,
    exemptKeys,
    errors,
  });

  // Stringsdict parity & plural-rule validation
  let stringsdictKeyCount = 0;
  const baseDict = stringsdictMaps.get(contract.sourceLocale);
  if (baseDict) {
    stringsdictKeyCount = baseDict.size;
    for (const code of localeCodes) {
      const targetDict = stringsdictMaps.get(code);
      if (!targetDict) {
        errors.push(`[apple] Localizable.stringsdict: missing locale "${code}"`);
        continue;
      }
      const reqForms = pluralRequirements.get(code) ?? ["other"];
      for (const [key, baseEntry] of baseDict.entries()) {
        if (!targetDict.has(key)) {
          errors.push(`[apple] Localizable.stringsdict (${code}): missing key "${key}"`);
          continue;
        }
        const targetEntry = targetDict.get(key);
        const baseVarNames = Object.keys(baseEntry.vars).sort();
        const targetVarNames = Object.keys(targetEntry.vars).sort();
        if (baseVarNames.join(",") !== targetVarNames.join(",")) {
          errors.push(
            `[apple] Localizable.stringsdict (${code}): variable mismatch for "${key}": en=[${baseVarNames.join(",")}] vs ${code}=[${targetVarNames.join(",")}]`
          );
          continue;
        }
        for (const varName of baseVarNames) {
          const baseVar = baseEntry.vars[varName];
          const targetVar = targetEntry.vars[varName];
          if (baseVar.valueType !== targetVar.valueType) {
            errors.push(
              `[apple] Localizable.stringsdict (${code}): valueType mismatch for "${key}.${varName}": ${baseVar.valueType} vs ${targetVar.valueType}`
            );
          }
          for (const reqForm of reqForms) {
            if (!targetVar.forms[reqForm]) {
              errors.push(
                `[apple] Localizable.stringsdict (${code}): "${key}.${varName}" missing required plural form "${reqForm}"`
              );
            }
          }
          const baseOtherPH = extractPlaceholders(baseVar.forms.other ?? "", "printf");
          for (const [formName, formVal] of Object.entries(targetVar.forms)) {
            const formPH = extractPlaceholders(formVal, "printf");
            if (!sameMultiset(baseOtherPH, formPH)) {
              errors.push(
                `[apple] Localizable.stringsdict (${code}): placeholder mismatch for "${key}.${varName}.${formName}": en=[${baseOtherPH.join(", ")}] vs ${code}=[${formPH.join(", ")}]`
              );
            }
            if (
              code !== contract.sourceLocale &&
              formName === "other" &&
              isUntranslatedLeak(key, baseVar.forms.other ?? "", formVal, allowlistRe, exemptKeys)
            ) {
              errors.push(
                `[apple] Localizable.stringsdict (${code}): untranslated EN leak for "${key}.${varName}.other": "${formVal}"`
              );
            }
          }
        }
      }
      for (const key of targetDict.keys()) {
        if (!baseDict.has(key)) {
          errors.push(`[apple] Localizable.stringsdict (${code}): extra key "${key}"`);
        }
      }
    }
  }

  verifyAppleBundleWiring(surfaceConfig, localeCodes, errors);

  return {
    surface: "apple",
    ok: errors.length === 0,
    locales: localeCodes.length,
    counts: {
      "Localizable.strings": stringsSummary.keyCount,
      "Localizable.stringsdict": stringsdictKeyCount,
      "InfoPlist.strings": infoSummary.keyCount,
    },
    errors,
  };
}

function resolveSurfaceRoot(surfaceConfig) {
  const candidates = [surfaceConfig.root, ...(surfaceConfig.alternateRoots ?? [])];
  for (const rel of candidates) {
    const abs = path.join(REPO_ROOT, rel);
    if (fs.existsSync(abs)) return abs;
  }
  return path.join(REPO_ROOT, surfaceConfig.root);
}

function verifyGenericSurface(surfaceName, contract, surfaceConfig, allowlistRe, exemptKeys) {
  const errors = [];
  const localeCodes = contract.locales.map((l) => l.code);
  const rootDir = resolveSurfaceRoot(surfaceConfig);
  const localeMaps = new Map();
  const pluralMaps = new Map();

  for (const code of localeCodes) {
    const primaryMapped = surfaceConfig.localeMap[code];
    const altMapped = surfaceConfig.alternateLocaleMap?.[code] ?? [];
    const candidates = [primaryMapped, ...altMapped].filter(Boolean);
    let filePath = surfaceConfig.file
      ? path.join(rootDir, primaryMapped, surfaceConfig.file)
      : path.join(rootDir, primaryMapped);
    for (const mapped of candidates) {
      const candidatePath = surfaceConfig.file
        ? path.join(rootDir, mapped, surfaceConfig.file)
        : path.join(rootDir, mapped);
      if (fs.existsSync(candidatePath)) {
        filePath = candidatePath;
        break;
      }
    }
    if (!fs.existsSync(filePath)) {
      errors.push(`[${surfaceName}] missing locale file: ${path.relative(REPO_ROOT, filePath)}`);
      continue;
    }

    let parsed;
    switch (surfaceConfig.format) {
      case "android-xml":
        parsed = parseAndroidStringsXML(filePath);
        if (parsed.plurals) pluralMaps.set(code, parsed.plurals);
        break;
      case "harmonyos-json":
        parsed = parseHarmonyOSStringJSON(filePath);
        break;
      case "flat-json":
        parsed = parseFlatJSON(filePath);
        break;
      case "mv3-messages-json":
        parsed = parseMV3MessagesJSON(filePath);
        break;
      default:
        errors.push(`[${surfaceName}] unsupported format "${surfaceConfig.format}"`);
        continue;
    }
    errors.push(...parsed.errors);
    localeMaps.set(code, parsed.entries);
  }

  const placeholderStyle =
    surfaceConfig.format === "mv3-messages-json"
      ? "mv3"
      : surfaceConfig.format === "flat-json"
        ? "json"
        : "printf";

  const summary = validateCatalogParity({
    surfaceName,
    catalogLabel: surfaceConfig.file ?? "*.json",
    localeMaps,
    sourceLocale: contract.sourceLocale,
    localeCodes,
    placeholderStyle,
    allowlistRe,
    exemptKeys,
    errors,
  });

  // Android plurals parity check if present
  let pluralsCount = 0;
  if (surfaceConfig.format === "android-xml" && pluralMaps.has(contract.sourceLocale)) {
    const basePlurals = pluralMaps.get(contract.sourceLocale);
    pluralsCount = basePlurals.size;
    for (const code of localeCodes) {
      if (code === contract.sourceLocale) continue;
      const target = pluralMaps.get(code) ?? new Map();
      for (const [key, forms] of basePlurals.entries()) {
        if (!target.has(key)) {
          errors.push(`[android] missing <plurals name="${key}"> in locale "${code}"`);
          continue;
        }
        const enPH = extractPlaceholders(forms.other ?? "", "printf");
        for (const [q, val] of Object.entries(target.get(key))) {
          const ph = extractPlaceholders(val, "printf");
          if (!sameMultiset(enPH, ph)) {
            errors.push(`[android] <plurals name="${key}"> (${code}.${q}) placeholder mismatch`);
          }
        }
      }
    }
  }

  return {
    surface: surfaceName,
    ok: errors.length === 0,
    locales: localeCodes.length,
    counts: {
      keys: summary.keyCount,
      ...(pluralsCount > 0 ? { plurals: pluralsCount } : {}),
    },
    errors,
  };
}

function main() {
  const { surface, jsonOutput } = parseArgs(process.argv.slice(2));
  const contract = loadContract();
  const allowlistRe = buildAllowlistRegex(contract.properNounAllowlist ?? []);
  const exemptKeys = new Set(contract.untranslatedExemptKeys ?? []);

  const allSurfaces = Object.keys(contract.surfaces);
  const targets = surface === "all" ? allSurfaces : [surface];
  for (const t of targets) {
    if (!contract.surfaces[t]) {
      console.error(`Unknown surface "${t}". Valid surfaces: ${allSurfaces.join(", ")}, all`);
      process.exit(2);
    }
  }

  const results = [];
  for (const t of targets) {
    const cfg = contract.surfaces[t];
    if (cfg.format === "apple-lproj") {
      results.push(verifyAppleSurface(contract, cfg, allowlistRe, exemptKeys));
    } else {
      results.push(verifyGenericSurface(t, contract, cfg, allowlistRe, exemptKeys));
    }
  }

  const allOk = results.every((r) => r.ok);
  if (jsonOutput) {
    console.log(JSON.stringify({ ok: allOk, results }, null, 2));
  } else {
    for (const r of results) {
      const countsDesc = Object.entries(r.counts)
        .map(([k, v]) => `${k}=${v}`)
        .join(", ");
      if (r.ok) {
        console.log(`PASS [${r.surface}] ${r.locales}/${contract.locales.length} locales verified (${countsDesc})`);
      } else {
        console.error(`FAIL [${r.surface}] ${r.errors.length} issue(s) (${countsDesc}):`);
        for (const e of r.errors.slice(0, 60)) {
          console.error(`  - ${e}`);
        }
        if (r.errors.length > 60) {
          console.error(`  ... and ${r.errors.length - 60} more issue(s)`);
        }
      }
    }
  }

  process.exit(allOk ? 0 : 1);
}

main();
