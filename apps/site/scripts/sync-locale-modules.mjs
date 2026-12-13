#!/usr/bin/env node
/**
 * Compiles apps/site/locales/<locale>.json into static ES modules under
 * apps/site/js/locales/<locale>.js so claviger.pro loads translations via
 * `script-src 'self'` dynamic import() while preserving `connect-src 'none'`.
 */
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const siteRoot = resolve(__dirname, "..");
const jsonDir = resolve(siteRoot, "locales");
const modDir = resolve(siteRoot, "js", "locales");

mkdirSync(modDir, { recursive: true });

const files = readdirSync(jsonDir).filter((f) => f.endsWith(".json")).sort();
for (const file of files) {
  const code = file.slice(0, -5);
  const parsed = JSON.parse(readFileSync(resolve(jsonDir, file), "utf8"));
  const body = `// Auto-generated from apps/site/locales/${file} — do not edit directly.\nexport default ${JSON.stringify(parsed, null, 2)};\n`;
  writeFileSync(resolve(modDir, `${code}.js`), body, "utf8");
}

console.log(`Synced ${files.length} locale ES modules into apps/site/js/locales/`);
