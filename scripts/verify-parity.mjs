#!/usr/bin/env node
/**
 * Claviger Cross-Platform Parity, Metadata & Feature Parity Ledger Gate
 *
 * Single Source of Truth:
 *   - contracts/app-metadata.json
 *   - contracts/parity-golden.json
 *   - contracts/surfaces.json
 *   - contracts/capability-ledger.json
 *   - contracts/proofs/<surface>.lock.json
 *
 * Usage:
 *   node scripts/verify-parity.mjs [--wave 1|2|all] [--json]
 *   node scripts/verify-parity.mjs --check [--json]
 *   node scripts/verify-parity.mjs --record-proofs --surface <id|all> [--json]
 *   node scripts/verify-parity.mjs --summary [--json]
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const REPO_ROOT = resolve(__dirname, "..");

const VALID_OBLIGATIONS = new Set(["required", "conditional", "not_applicable"]);
const VALID_STATUSES = new Set(["verified", "implemented", "gap", "planned", "not_applicable"]);
const FORBIDDEN_TIMESTAMP_KEYS = new Set([
  "timestamp",
  "generated_at",
  "updated_at",
  "created_at",
  "recorded_at",
  "mtime",
]);

function readTextAt(rootDir, relPath) {
  const full = join(rootDir, relPath);
  if (!existsSync(full)) return null;
  return readFileSync(full, "utf8");
}

function readJsonAt(rootDir, relPath) {
  const txt = readTextAt(rootDir, relPath);
  if (txt === null) return null;
  return JSON.parse(txt);
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function hasWordBoundedSymbol(content, symbol) {
  if (typeof content !== "string" || typeof symbol !== "string" || symbol.length === 0) {
    return false;
  }
  const rx = new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(symbol)}(?![A-Za-z0-9_])`);
  return rx.test(content);
}

function canonicalSortObject(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalSortObject);
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = canonicalSortObject(value[key]);
    }
    return out;
  }
  return value;
}

export function formatDeterministicJson(value) {
  return `${JSON.stringify(canonicalSortObject(value), null, 2)}\n`;
}

function findTimestampKeys(value, pathPrefix = "") {
  const found = [];
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      found.push(...findTimestampKeys(item, `${pathPrefix}[${idx}]`));
    });
    return found;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      const next = pathPrefix ? `${pathPrefix}.${k}` : k;
      if (FORBIDDEN_TIMESTAMP_KEYS.has(k.toLowerCase())) {
        found.push(next);
      }
      found.push(...findTimestampKeys(v, next));
    }
  }
  return found;
}

function createFileCache(rootDir) {
  const textCache = new Map();
  const hashCache = new Map();

  function getFile(relPath) {
    if (textCache.has(relPath)) {
      return textCache.get(relPath);
    }
    const full = join(rootDir, relPath);
    if (!existsSync(full) || !statSync(full).isFile()) {
      textCache.set(relPath, null);
      return null;
    }
    const buf = readFileSync(full);
    const text = buf.toString("utf8");
    const sha256 = createHash("sha256").update(buf).digest("hex");
    textCache.set(relPath, text);
    hashCache.set(relPath, sha256);
    return text;
  }

  function getSha256(relPath) {
    if (!hashCache.has(relPath)) {
      getFile(relPath);
    }
    return hashCache.get(relPath) || null;
  }

  return { getFile, getSha256 };
}

function sortAnchors(anchors) {
  return [...anchors].sort((a, b) => {
    const fc = String(a.file).localeCompare(String(b.file));
    if (fc !== 0) return fc;
    return String(a.symbol).localeCompare(String(b.symbol));
  });
}

function hashAnchors(anchors, fileCache) {
  if (!Array.isArray(anchors) || anchors.length === 0) {
    return null;
  }
  const sorted = sortAnchors(anchors);
  const hash = createHash("sha256");
  for (const anchor of sorted) {
    const fileSha = fileCache.getSha256(anchor.file) || "MISSING";
    hash.update(`${anchor.file}\0${anchor.symbol}\0${fileSha}\n`);
  }
  return hash.digest("hex");
}

function buildEvidenceSignature(cell) {
  const anchors = Array.isArray(cell.anchors) ? sortAnchors(cell.anchors) : [];
  const anchorSig = anchors.map((a) => `${a.file}#${a.symbol}`).join(",");
  return `${cell.obligation}|${cell.status}|${anchorSig}`;
}

function computeCellResult(cell) {
  if (cell.status === "verified" || cell.status === "implemented" || cell.status === "not_applicable") {
    return "pass";
  }
  if (cell.status === "gap") return "gap";
  if (cell.status === "planned") return "planned";
  return "fail";
}

export function computeCellProof(cell, fileCache) {
  return {
    evidence_sha256: hashAnchors(cell.anchors, fileCache),
    evidence_signature: buildEvidenceSignature(cell),
    obligation: cell.obligation,
    result: computeCellResult(cell),
    status: cell.status,
    test_sha256: hashAnchors(cell.test_anchors, fileCache),
  };
}

function validateSurfaces(rootDir, surfacesDoc, errors) {
  if (!surfacesDoc || typeof surfacesDoc !== "object") {
    errors.push("contracts/surfaces.json is missing or invalid JSON");
    return [];
  }
  if (surfacesDoc.schema_version !== 1) {
    errors.push(`contracts/surfaces.json schema_version must be 1 (got ${surfacesDoc.schema_version})`);
  }
  if (!Array.isArray(surfacesDoc.surfaces) || surfacesDoc.surfaces.length === 0) {
    errors.push("contracts/surfaces.json must define a non-empty surfaces array");
    return [];
  }

  const requiredFields = ["id", "label", "kind", "directory", "proof_lockfile", "evidence_mode", "stack"];
  const seenIds = new Set();
  for (const s of surfacesDoc.surfaces) {
    if (!s || typeof s !== "object") {
      errors.push("contracts/surfaces.json contains a non-object surface entry");
      continue;
    }
    for (const f of requiredFields) {
      if (typeof s[f] !== "string" || s[f].trim().length === 0) {
        errors.push(`surface '${s.id || "?"}' missing required string field '${f}'`);
      }
    }
    if (s.id) {
      if (seenIds.has(s.id)) {
        errors.push(`duplicate surface id '${s.id}' in contracts/surfaces.json`);
      }
      seenIds.add(s.id);
    }
    if (typeof s.directory === "string" && s.directory.length > 0) {
      const fullDir = join(rootDir, s.directory);
      if (!existsSync(fullDir)) {
        errors.push(`surface '${s.id}' directory does not exist: ${s.directory}`);
      }
    }
  }
  return surfacesDoc.surfaces;
}

function validateAnchorList(rootDir, fileCache, anchors, capId, surfaceId, fieldName, errors) {
  if (!Array.isArray(anchors)) {
    errors.push(`${capId}[${surfaceId}].${fieldName} must be an array`);
    return;
  }
  for (const anchor of anchors) {
    if (!anchor || typeof anchor.file !== "string" || typeof anchor.symbol !== "string") {
      errors.push(`${capId}[${surfaceId}].${fieldName} contains invalid anchor object (requires {file, symbol})`);
      continue;
    }
    const content = fileCache.getFile(anchor.file);
    if (content === null) {
      errors.push(`${capId}[${surfaceId}].${fieldName} missing file on disk: ${anchor.file}`);
      continue;
    }
    if (!hasWordBoundedSymbol(content, anchor.symbol)) {
      errors.push(
        `${capId}[${surfaceId}].${fieldName} missing word-bounded symbol '${anchor.symbol}' in ${anchor.file}`,
      );
    }
  }
}

export function validateLedgerAndAnchors({ repoRoot = REPO_ROOT } = {}) {
  const errors = [];
  const fileCache = createFileCache(repoRoot);
  const surfacesDoc = readJsonAt(repoRoot, "contracts/surfaces.json");
  const ledgerDoc = readJsonAt(repoRoot, "contracts/capability-ledger.json");

  const surfaces = validateSurfaces(repoRoot, surfacesDoc, errors);
  const surfaceIds = surfaces.map((s) => s.id);
  const surfaceIdSet = new Set(surfaceIds);

  if (!ledgerDoc || typeof ledgerDoc !== "object") {
    errors.push("contracts/capability-ledger.json is missing or invalid JSON");
    return { ok: false, errors, surfaces, ledger: null, fileCache };
  }
  if (ledgerDoc.schema_version !== 1) {
    errors.push(`contracts/capability-ledger.json schema_version must be 1 (got ${ledgerDoc.schema_version})`);
  }
  if (!Array.isArray(ledgerDoc.domains) || ledgerDoc.domains.length === 0) {
    errors.push("contracts/capability-ledger.json must define a non-empty domains array");
  }
  if (!Array.isArray(ledgerDoc.capabilities) || ledgerDoc.capabilities.length === 0) {
    errors.push("contracts/capability-ledger.json must define a non-empty capabilities array");
    return { ok: false, errors, surfaces, ledger: ledgerDoc, fileCache };
  }

  const domainIds = new Set((ledgerDoc.domains || []).map((d) => (typeof d === "string" ? d : d?.id)));
  const seenCaps = new Set();

  for (const cap of ledgerDoc.capabilities) {
    if (!cap || typeof cap !== "object") {
      errors.push("capability-ledger.json contains a non-object capability entry");
      continue;
    }
    if (typeof cap.id !== "string" || cap.id.trim().length === 0) {
      errors.push("capability entry missing string id");
      continue;
    }
    if (seenCaps.has(cap.id)) {
      errors.push(`duplicate capability id '${cap.id}'`);
    }
    seenCaps.add(cap.id);

    if (!domainIds.has(cap.domain)) {
      errors.push(`capability '${cap.id}' references unknown domain '${cap.domain}'`);
    }
    if (typeof cap.title !== "string" || cap.title.trim().length === 0) {
      errors.push(`capability '${cap.id}' missing non-empty title`);
    }

    const cells = cap.surfaces;
    if (!cells || typeof cells !== "object") {
      errors.push(`capability '${cap.id}' missing surfaces map`);
      continue;
    }

    // Enforce 0 unclassified cells and 0 unknown surfaces
    for (const sid of surfaceIds) {
      if (!Object.prototype.hasOwnProperty.call(cells, sid)) {
        errors.push(`unclassified cell: capability '${cap.id}' missing surface '${sid}'`);
      }
    }
    for (const sid of Object.keys(cells)) {
      if (!surfaceIdSet.has(sid)) {
        errors.push(`capability '${cap.id}' references unknown surface '${sid}'`);
      }
    }

    for (const sid of surfaceIds) {
      const cell = cells[sid];
      if (!cell || typeof cell !== "object") continue;

      if (!VALID_OBLIGATIONS.has(cell.obligation)) {
        errors.push(`${cap.id}[${sid}] invalid obligation '${cell.obligation}'`);
      }
      if (!VALID_STATUSES.has(cell.status)) {
        errors.push(`${cap.id}[${sid}] invalid status '${cell.status}'`);
      }
      if (cell.obligation === "not_applicable" && cell.status !== "not_applicable") {
        errors.push(`${cap.id}[${sid}] obligation=not_applicable requires status=not_applicable (got '${cell.status}')`);
      }
      if (cell.status === "not_applicable" && cell.obligation !== "not_applicable") {
        errors.push(`${cap.id}[${sid}] status=not_applicable requires obligation=not_applicable (got '${cell.obligation}')`);
      }

      const needsRationale =
        cell.obligation === "not_applicable" ||
        cell.obligation === "conditional" ||
        cell.status === "gap" ||
        cell.status === "planned";
      if (needsRationale && (typeof cell.rationale !== "string" || cell.rationale.trim().length === 0)) {
        errors.push(
          `${cap.id}[${sid}] missing mandatory rationale (obligation=${cell.obligation}, status=${cell.status})`,
        );
      }

      if (cell.status === "implemented" || cell.status === "verified") {
        if (!Array.isArray(cell.anchors) || cell.anchors.length === 0) {
          errors.push(`${cap.id}[${sid}] status=${cell.status} requires non-empty anchors[]`);
        } else {
          validateAnchorList(repoRoot, fileCache, cell.anchors, cap.id, sid, "anchors", errors);
        }
      } else if (Array.isArray(cell.anchors) && cell.anchors.length > 0) {
        validateAnchorList(repoRoot, fileCache, cell.anchors, cap.id, sid, "anchors", errors);
      }

      if (cell.status === "verified") {
        if (!Array.isArray(cell.test_anchors) || cell.test_anchors.length === 0) {
          errors.push(`${cap.id}[${sid}] status=verified requires non-empty test_anchors[]`);
        } else {
          validateAnchorList(repoRoot, fileCache, cell.test_anchors, cap.id, sid, "test_anchors", errors);
        }
      } else if (Array.isArray(cell.test_anchors) && cell.test_anchors.length > 0) {
        validateAnchorList(repoRoot, fileCache, cell.test_anchors, cap.id, sid, "test_anchors", errors);
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    surfaces,
    ledger: ledgerDoc,
    fileCache,
  };
}

export function buildLockfileObject(surfaceId, ledger, fileCache) {
  const capabilities = {};
  const sortedCaps = [...ledger.capabilities].sort((a, b) => a.id.localeCompare(b.id));
  for (const cap of sortedCaps) {
    const cell = cap.surfaces?.[surfaceId];
    if (!cell || typeof cell !== "object") continue;
    capabilities[cap.id] = computeCellProof(cell, fileCache);
  }
  return {
    capabilities,
    schema_version: 1,
    surface: surfaceId,
  };
}

export function checkParityLedger({ repoRoot = REPO_ROOT } = {}) {
  const startMs = Date.now();
  const base = validateLedgerAndAnchors({ repoRoot });
  const errors = [...base.errors];

  if (base.ledger && base.surfaces.length > 0) {
    for (const surface of base.surfaces) {
      const lockPath = surface.proof_lockfile;
      const expected = buildLockfileObject(surface.id, base.ledger, base.fileCache);
      const rawText = readTextAt(repoRoot, lockPath);
      if (rawText === null) {
        errors.push(`missing proof lockfile: ${lockPath} (run --record-proofs --surface ${surface.id})`);
        continue;
      }

      let actual;
      try {
        actual = JSON.parse(rawText);
      } catch (err) {
        errors.push(`invalid JSON in proof lockfile ${lockPath}: ${err.message}`);
        continue;
      }

      const tsKeys = findTimestampKeys(actual);
      if (tsKeys.length > 0) {
        errors.push(`proof lockfile ${lockPath} contains forbidden timestamp keys: ${tsKeys.join(", ")}`);
      }

      if (actual.schema_version !== 1) {
        errors.push(`proof lockfile ${lockPath} schema_version must be 1 (got ${actual.schema_version})`);
      }
      if (actual.surface !== surface.id) {
        errors.push(`proof lockfile ${lockPath} surface mismatch (expected '${surface.id}', got '${actual.surface}')`);
      }

      const actualCaps = actual.capabilities || {};
      const expectedCapIds = Object.keys(expected.capabilities);
      for (const capId of expectedCapIds) {
        if (!Object.prototype.hasOwnProperty.call(actualCaps, capId)) {
          errors.push(`proof lockfile ${lockPath} missing capability '${capId}'`);
          continue;
        }
        const exp = expected.capabilities[capId];
        const act = actualCaps[capId];
        if (act.evidence_sha256 !== exp.evidence_sha256) {
          errors.push(
            `stale evidence_sha256 in ${lockPath} for ${capId} (expected ${exp.evidence_sha256}, got ${act.evidence_sha256})`,
          );
        }
        if (act.evidence_signature !== exp.evidence_signature) {
          errors.push(
            `stale evidence_signature in ${lockPath} for ${capId} (expected '${exp.evidence_signature}', got '${act.evidence_signature}')`,
          );
        }
        if (act.test_sha256 !== exp.test_sha256) {
          errors.push(
            `stale test_sha256 in ${lockPath} for ${capId} (expected ${exp.test_sha256}, got ${act.test_sha256})`,
          );
        }
        if (act.result !== exp.result || act.status !== exp.status || act.obligation !== exp.obligation) {
          errors.push(
            `stale proof status/result in ${lockPath} for ${capId} (expected ${exp.obligation}/${exp.status}/${exp.result})`,
          );
        }
      }
      for (const capId of Object.keys(actualCaps)) {
        if (!Object.prototype.hasOwnProperty.call(expected.capabilities, capId)) {
          errors.push(`proof lockfile ${lockPath} contains stale/unknown capability '${capId}'`);
        }
      }
    }
  }

  return {
    ok: errors.length === 0,
    elapsedMs: Date.now() - startMs,
    surfacesCount: base.surfaces.length,
    capabilitiesCount: base.ledger?.capabilities?.length || 0,
    cellsCount: base.surfaces.length * (base.ledger?.capabilities?.length || 0),
    errors,
  };
}

export function recordProofs({ repoRoot = REPO_ROOT, surface = "all" } = {}) {
  const base = validateLedgerAndAnchors({ repoRoot });
  if (!base.ok) {
    return { ok: false, written: [], errors: base.errors };
  }

  const targetSurfaces =
    surface === "all"
      ? base.surfaces
      : base.surfaces.filter((s) => s.id === surface);

  if (targetSurfaces.length === 0) {
    return {
      ok: false,
      written: [],
      errors: [`unknown surface '${surface}' (valid: ${base.surfaces.map((s) => s.id).join(", ")}, all)`],
    };
  }

  const written = [];
  for (const s of targetSurfaces) {
    const lockObj = buildLockfileObject(s.id, base.ledger, base.fileCache);
    const outPath = join(repoRoot, s.proof_lockfile);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, formatDeterministicJson(lockObj), "utf8");
    written.push(s.proof_lockfile);
  }

  return { ok: true, written, errors: [] };
}

export function summarizeParityLedger({ repoRoot = REPO_ROOT } = {}) {
  const surfacesDoc = readJsonAt(repoRoot, "contracts/surfaces.json");
  const ledgerDoc = readJsonAt(repoRoot, "contracts/capability-ledger.json");
  if (!surfacesDoc || !ledgerDoc) {
    return { ok: false, error: "contracts/surfaces.json or contracts/capability-ledger.json missing" };
  }

  const rows = [];
  const totals = { verified: 0, implemented: 0, gap: 0, planned: 0, not_applicable: 0, applicable: 0, total: 0 };

  for (const surface of surfacesDoc.surfaces) {
    const counts = { verified: 0, implemented: 0, gap: 0, planned: 0, not_applicable: 0 };
    const gapIds = [];
    for (const cap of ledgerDoc.capabilities) {
      const cell = cap.surfaces?.[surface.id];
      if (!cell) continue;
      if (Object.prototype.hasOwnProperty.call(counts, cell.status)) {
        counts[cell.status] += 1;
      }
      if (cell.status === "gap") {
        gapIds.push(cap.id);
      }
    }
    const total = ledgerDoc.capabilities.length;
    const applicable = total - counts.not_applicable;
    const covered = counts.verified + counts.implemented;
    const coveragePct = applicable > 0 ? Math.round((covered / applicable) * 100) : 100;

    rows.push({
      id: surface.id,
      label: surface.label,
      ...counts,
      applicable,
      covered,
      coveragePct,
      gaps: gapIds,
    });

    totals.verified += counts.verified;
    totals.implemented += counts.implemented;
    totals.gap += counts.gap;
    totals.planned += counts.planned;
    totals.not_applicable += counts.not_applicable;
    totals.applicable += applicable;
    totals.total += total;
  }

  const overallCovered = totals.verified + totals.implemented;
  const overallCoveragePct = totals.applicable > 0 ? Math.round((overallCovered / totals.applicable) * 100) : 100;

  return {
    ok: true,
    capabilitiesCount: ledgerDoc.capabilities.length,
    domainsCount: ledgerDoc.domains.length,
    surfacesCount: surfacesDoc.surfaces.length,
    rows,
    totals: {
      ...totals,
      covered: overallCovered,
      coveragePct: overallCoveragePct,
    },
  };
}

function formatSummaryTable(summary) {
  const header = [
    "Surface".padEnd(14),
    "Verified".padStart(8),
    "Impl".padStart(6),
    "Gap".padStart(5),
    "Plan".padStart(5),
    "N/A".padStart(5),
    "Coverage".padStart(10),
    "  Open Gaps",
  ].join(" ");
  const sep = "-".repeat(header.length + 12);
  const lines = [
    `Claviger Feature Parity Ledger (${summary.capabilitiesCount} capabilities x ${summary.surfacesCount} surfaces = ${summary.totals.total} cells)`,
    sep,
    header,
    sep,
  ];
  for (const r of summary.rows) {
    lines.push(
      [
        r.id.padEnd(14),
        String(r.verified).padStart(8),
        String(r.implemented).padStart(6),
        String(r.gap).padStart(5),
        String(r.planned).padStart(5),
        String(r.not_applicable).padStart(5),
        `${r.covered}/${r.applicable} (${r.coveragePct}%)`.padStart(10),
        r.gaps.length > 0 ? `  ${r.gaps.join(", ")}` : "  -",
      ].join(" "),
    );
  }
  lines.push(sep);
  lines.push(
    [
      "TOTAL".padEnd(14),
      String(summary.totals.verified).padStart(8),
      String(summary.totals.implemented).padStart(6),
      String(summary.totals.gap).padStart(5),
      String(summary.totals.planned).padStart(5),
      String(summary.totals.not_applicable).padStart(5),
      `${summary.totals.covered}/${summary.totals.applicable} (${summary.totals.coveragePct}%)`.padStart(10),
      "",
    ].join(" "),
  );
  return lines.join("\n");
}

function runWaveChecks(mode, jsonMode) {
  const maxWave = mode === "all" ? 3 : Number(mode);
  const readText = (relPath) => readTextAt(REPO_ROOT, relPath);
  const readJson = (relPath) => readJsonAt(REPO_ROOT, relPath);

  const meta = readJson("contracts/app-metadata.json");
  if (!meta) {
    console.error("FAIL contracts/app-metadata.json missing");
    process.exit(1);
  }

  const results = [];
  function check(target, wave, label, ok, detail = "") {
    results.push({ target, wave, label, ok: Boolean(ok), detail });
  }

  // --- Wave 1: Contracts ---
  check("contracts", 1, "version semver", /^\d+\.\d+\.\d+$/.test(String(meta.version || "")), String(meta.version || ""));
  check("contracts", 1, "author handle", meta.author === "@xiaolai", String(meta.author || ""));
  check("contracts", 1, "authorUrl", meta.authorUrl === "https://lixiaolai.com", String(meta.authorUrl || ""));
  check("contracts", 1, "repoUrl", meta.repoUrl === "https://github.com/xiaolai/claviger", String(meta.repoUrl || ""));
  check("contracts", 1, "license", meta.license === "ISC", String(meta.license || ""));

  // --- Wave 1: Apple (existing baseline) ---
  const swiftMeta = readText("apps/apple/ClavigerCore/ClavigerBuildInfo.swift") || "";
  check("apple", 1, "author handle", swiftMeta.includes(meta.author));
  check("apple", 1, "authorUrl", swiftMeta.includes(meta.authorUrl));
  check("apple", 1, "repoUrl", swiftMeta.includes(meta.repoUrl));

  // --- Wave 1: Web Vault (apps/web/) ---
  const webHtml = readText("apps/web/index.html") || "";
  const webJs = readText("apps/web/app.js") || "";
  const webIcons = readText("apps/web/brand-icons.js");
  const mv3Icons = readText("extensions/mv3/src/brand-icons.js");

  check("web", 1, "version matches contract", webHtml.includes(meta.version) && webJs.includes(`"${meta.version}"`), meta.version);
  check("web", 1, "About author link", webHtml.includes(meta.author) && webHtml.includes(meta.authorUrl));
  check("web", 1, "About GitHub repo link", webHtml.includes(meta.repoUrl));
  check("web", 1, "top-3 detail order (Username -> Password -> OTP)", /function\s+partitionDetailFields\b/.test(webJs) && webJs.includes("detail-card-primary"));
  check("web", 1, "offline brand icons wired & synced with MV3", webIcons !== null && mv3Icons !== null && webIcons === mv3Icons && webJs.includes("renderBrandBadge"));

  // --- Wave 1: Public Website (apps/site/) ---
  const siteIndex = readText("apps/site/index.html") || "";
  const sitePrivacy = readText("apps/site/privacy/index.html") || "";
  const siteSupport = readText("apps/site/support/index.html") || "";
  const siteHeaders = readText("apps/site/_headers") || "";
  check(
    "site",
    1,
    "version, author, authorUrl, repoUrl & ISC license match contract",
    siteIndex.includes(meta.version) &&
      siteIndex.includes(meta.author) &&
      siteIndex.includes(meta.authorUrl) &&
      siteIndex.includes(meta.repoUrl) &&
      siteIndex.includes(meta.license),
    meta.version,
  );
  check(
    "site",
    1,
    "App Store /privacy & /support pages and strict CSP _headers present",
    sitePrivacy.includes(meta.version) &&
      siteSupport.includes(meta.version) &&
      siteHeaders.includes("connect-src 'none'"),
  );

  // --- Wave 1: Browser MV3 (extensions/mv3/) ---
  const mv3Manifest = readJson("extensions/mv3/manifest.json") || {};
  const mv3Pkg = readJson("extensions/mv3/package.json") || {};
  const mv3Html = readText("extensions/mv3/src/popup.html") || "";
  const mv3Js = readText("extensions/mv3/src/popup.js") || "";

  check("browser-native", 1, "manifest version matches contract", mv3Manifest.version === meta.version, String(mv3Manifest.version || ""));
  check("browser-native", 1, "package.json version matches contract", mv3Pkg.version === meta.version, String(mv3Pkg.version || ""));
  check("browser-native", 1, "footer About author link", mv3Html.includes(meta.author) && mv3Html.includes(meta.authorUrl));
  check("browser-native", 1, "footer About GitHub repo link", mv3Html.includes(meta.repoUrl));
  check(
    "browser-native",
    1,
    "inline Quick Action bar (User / Pass / live OTP / Open)",
    mv3Html.includes('id="quickActionBar"') &&
      mv3Html.includes('id="qaUserBtn"') &&
      mv3Html.includes('id="qaPassBtn"') &&
      mv3Html.includes('id="qaOtpBtn"') &&
      mv3Html.includes('id="qaOpenBtn"') &&
      /export\s+function\s+buildQuickActionState\b/.test(mv3Js),
  );

  // --- Wave 1B / Wave 2 targets (enforced under --wave 2 and --wave all) ---
  const androidGradle = readText("apps/android/app/build.gradle.kts") || "";
  const androidMeta = readText("apps/android/app/src/main/kotlin/dev/claviger/android/AppVersionInfo.kt") || "";
  const androidScreen = readText("apps/android/app/src/main/kotlin/dev/claviger/android/AdaptiveVaultScreen.kt") || "";
  check("android", 2, "version matches contract", androidGradle.includes(meta.version));
  check(
    "android",
    2,
    "About author & repo links",
    androidMeta.includes(meta.author) &&
      androidMeta.includes(meta.authorUrl) &&
      androidMeta.includes(meta.repoUrl) &&
      androidScreen.includes("AppVersionInfo.AUTHOR_URL") &&
      androidScreen.includes("AppVersionInfo.REPOSITORY_URL"),
  );

  const hmosApp = readText("apps/harmonyos/AppScope/app.json5") || "";
  const hmosMeta = readText("apps/harmonyos/entry/src/main/ets/model/AppMetadata.ets") || "";
  const hmosSettings = readText("apps/harmonyos/entry/src/main/ets/pages/SettingsPage.ets") || "";
  const hmosBridge = readText("apps/harmonyos/entry/src/main/ets/bridge/ClavigerCoreBridge.ets") || "";
  check("harmonyos", 2, "version matches contract", hmosApp.includes(meta.version) && hmosMeta.includes(meta.version));
  check(
    "harmonyos",
    2,
    "About author & repo links",
    hmosMeta.includes(meta.author) &&
      hmosMeta.includes(meta.authorUrl) &&
      hmosMeta.includes(meta.repoUrl) &&
      hmosSettings.includes("APP_AUTHOR_URL") &&
      hmosSettings.includes("APP_REPOSITORY_URL"),
  );
  check("harmonyos", 2, "ClavigerCoreBridge exports searchCiphers", /export\s+function\s+searchCiphers\b/.test(hmosBridge));

  // --- Wave 2: Golden Vectors + Shared Rust Policy Crate + Cross-Platform Bridges ---
  const golden = readJson("contracts/parity-golden.json");
  check(
    "contracts",
    2,
    "parity-golden.json present with all 5 vector suites",
    Boolean(
      golden &&
        golden.appMetadata &&
        golden.appMetadata.version === meta.version &&
        golden.appMetadata.author === meta.author &&
        golden.appMetadata.repoUrl === meta.repoUrl &&
        Array.isArray(golden.detailLayout) &&
        golden.detailLayout.length >= 4 &&
        Array.isArray(golden.quickActions) &&
        golden.quickActions.length >= 4 &&
        golden.originMatch &&
        Array.isArray(golden.originMatch.pairMatches) &&
        golden.originMatch.pairMatches.length >= 10 &&
        golden.standardCipherPut &&
        Array.isArray(golden.standardCipherPut.cases) &&
        golden.standardCipherPut.cases.length >= 3,
    ),
  );

  const coreCargo = readText("core/Cargo.toml") || "";
  const policyCargo = readText("core/claviger-policy/Cargo.toml") || "";
  const policyLib = readText("core/claviger-policy/src/lib.rs") || "";
  check(
    "core-policy",
    2,
    "claviger-policy registered in core/Cargo.toml workspace",
    coreCargo.includes('"claviger-policy"') && policyCargo.includes('name = "claviger-policy"'),
  );
  check(
    "core-policy",
    2,
    "exports detail_layout, quick_actions, origin_match, build_standard_cipher_put_payload",
    policyLib.includes("detail_layout") &&
      policyLib.includes("quick_actions") &&
      policyLib.includes("origin_match") &&
      policyLib.includes("build_standard_cipher_put_payload"),
  );

  const nativeSdkPolicyFfi = readText("core/native-sdk/src/policy_ffi.rs") || "";
  const nativeSdkLib = readText("core/native-sdk/src/lib.rs") || "";
  check(
    "core-native-sdk",
    2,
    "exposes claviger-policy C FFI exports",
    nativeSdkLib.includes("pub mod policy_ffi;") &&
      nativeSdkPolicyFfi.includes("claviger_policy_detail_layout") &&
      nativeSdkPolicyFfi.includes("claviger_policy_quick_actions") &&
      nativeSdkPolicyFfi.includes("claviger_policy_origin_match") &&
      nativeSdkPolicyFfi.includes("claviger_policy_build_cipher_put"),
  );

  const webCryptoLib = readText("core/web-crypto/src/lib.rs") || "";
  check(
    "core-web-crypto",
    2,
    "exposes claviger-policy WASM exports",
    webCryptoLib.includes("pub fn policy_detail_layout") &&
      webCryptoLib.includes("pub fn policy_quick_actions") &&
      webCryptoLib.includes("pub fn policy_origin_match") &&
      webCryptoLib.includes("pub fn policy_build_cipher_put"),
  );

  const ohosCargo = readText("core/ohos-napi/Cargo.toml") || "";
  const ohosLib = readText("core/ohos-napi/src/lib.rs") || "";
  check(
    "core-ohos-napi",
    2,
    "links claviger-search & claviger-policy and exports search_ciphers + policy helpers",
    ohosCargo.includes("claviger-search") &&
      ohosCargo.includes("claviger-policy") &&
      ohosLib.includes("pub fn search_ciphers") &&
      ohosLib.includes("pub fn policy_detail_layout") &&
      ohosLib.includes("pub fn policy_origin_match") &&
      ohosLib.includes("pub fn build_standard_cipher_put_payload"),
  );

  const mv3GoldenTest = readText("extensions/mv3/tests/parity-golden.test.mjs") || "";
  check("browser-native", 2, "parity-golden cross-platform test wired", mv3GoldenTest.includes("parity-golden.json"));

  // --- Wave 3: Desktop (Windows Win32 & Linux GTK4) + Shared Desktop FFI + 6-Job CI Matrix ---
  const desktopMeta = readText("apps/desktop/include/ClavigerMetadata.h") || "";
  check(
    "desktop-metadata",
    3,
    "ClavigerMetadata.h matches contract (version, @xiaolai, URLs, license)",
    desktopMeta.includes(`CLAVIGER_VERSION_STRING "${meta.version}"`) &&
      desktopMeta.includes(`CLAVIGER_AUTHOR_HANDLE "${meta.author}"`) &&
      desktopMeta.includes(`CLAVIGER_AUTHOR_URL "${meta.authorUrl}"`) &&
      desktopMeta.includes(`CLAVIGER_REPO_URL "${meta.repoUrl}"`) &&
      desktopMeta.includes(`CLAVIGER_LICENSE "${meta.license}"`),
  );

  const desktopHeader = readText("apps/desktop/include/ClavigerDesktop.h") || "";
  const desktopRs = readText("core/portable-cli/src/desktop.rs") || "";
  check(
    "desktop-core",
    3,
    "exposes claviger_desktop_search & claviger_desktop_detail_layout FFI",
    desktopHeader.includes("claviger_desktop_search(") &&
      desktopHeader.includes("claviger_desktop_detail_layout(") &&
      desktopRs.includes('pub unsafe extern "C" fn claviger_desktop_search') &&
      desktopRs.includes('pub unsafe extern "C" fn claviger_desktop_detail_layout'),
  );

  const winBuild = readText("scripts/build-windows-app.sh") || "";
  const winRc = readText("apps/desktop/windows/Claviger.rc") || "";
  const winMain = readText("apps/desktop/windows/main.c") || "";
  check(
    "desktop-windows",
    3,
    "build script defaults to contract version (no stale 0.1.2)",
    winBuild.includes(meta.version) && !winBuild.includes("version=0.1.2"),
  );
  check(
    "desktop-windows",
    3,
    "Claviger.rc includes ClavigerMetadata.h with author & repo VERSIONINFO",
    winRc.includes('#include "ClavigerMetadata.h"') &&
      winRc.includes("CLAVIGER_AUTHOR_HANDLE") &&
      winRc.includes("CLAVIGER_REPO_URL"),
  );
  check(
    "desktop-windows",
    3,
    "main.c wires ClavigerMetadata.h About, claviger_desktop_search, and detail_layout",
    winMain.includes('#include "ClavigerMetadata.h"') &&
      winMain.includes("CLAVIGER_AUTHOR_HANDLE_WIDE") &&
      winMain.includes("CLAVIGER_REPO_URL_WIDE") &&
      winMain.includes("claviger_desktop_search(") &&
      winMain.includes("claviger_desktop_detail_layout("),
  );

  const linuxMain = readText("apps/desktop/linux/main.c") || "";
  check(
    "desktop-linux",
    3,
    "main.c wires ClavigerMetadata.h GtkAboutDialog, claviger_desktop_search, and top-3 detail_layout",
    linuxMain.includes('#include "ClavigerMetadata.h"') &&
      linuxMain.includes("CLAVIGER_AUTHOR_HANDLE") &&
      linuxMain.includes("CLAVIGER_REPO_URL") &&
      linuxMain.includes("gtk_show_about_dialog") &&
      linuxMain.includes("claviger_desktop_search(") &&
      linuxMain.includes("claviger_desktop_detail_layout(") &&
      linuxMain.includes("detail_primary_rank"),
  );

  const ciWorkflow = readText(".github/workflows/compatibility.yml") || "";
  const releaseWorkflow = readText(".github/workflows/release.yml") || "";
  const i18nContract = readJson("contracts/i18n-locales.json");

  function runSubGate(cmd, cmdArgs) {
    try {
      execFileSync(cmd, cmdArgs, { cwd: REPO_ROOT, stdio: "pipe" });
      return { ok: true, detail: "" };
    } catch (err) {
      const out = (err.stderr || err.stdout || err.message || "").toString().trim().split("\n").slice(-3).join(" | ");
      return { ok: false, detail: out.slice(0, 180) };
    }
  }

  check(
    "i18n-contract",
    1,
    "contracts/i18n-locales.json defines 22 locales (20 LTR + RTL ar, he)",
    Boolean(
      i18nContract &&
        Array.isArray(i18nContract.locales) &&
        i18nContract.locales.length === 22 &&
        i18nContract.locales.filter((l) => l.direction === "rtl").map((l) => l.code).sort().join(",") === "ar,he",
    ),
    String(i18nContract?.locales?.length || 0),
  );

  if (maxWave >= 3) {
    const i18nGate = runSubGate(process.execPath, ["scripts/verify-i18n.mjs", "--surface", "all"]);
    check("i18n-gate", 3, "verify-i18n.mjs --surface all passes (6/6 surfaces x 22/22 locales)", i18nGate.ok, i18nGate.detail);

    const siteI18nGate = runSubGate(process.execPath, ["--test", "apps/site/verify-site-i18n.test.mjs"]);
    check("site-i18n", 3, "apps/site/verify-site-i18n.test.mjs passes (22 locales + RTL + CSP)", siteI18nGate.ok, siteI18nGate.detail);

    const ledgerGate = checkParityLedger({ repoRoot: REPO_ROOT });
    check(
      "parity-ledger",
      3,
      `capability-ledger & 10 sharded proof lockfiles verified (${ledgerGate.capabilitiesCount}x${ledgerGate.surfacesCount} cells, ${ledgerGate.elapsedMs}ms)`,
      ledgerGate.ok,
      ledgerGate.ok ? "" : ledgerGate.errors.slice(0, 3).join(" | "),
    );
  }

  check(
    "ci-matrix",
    3,
    "compatibility.yml defines all 6 platform jobs and enforces verify-parity --wave all + verify-i18n --surface all",
    ["rust-core:", "apple:", "android:", "web-and-mv3:", "linux-gtk4:", "windows-win32:"].every((job) =>
      ciWorkflow.includes(job),
    ) &&
      ciWorkflow.includes("node scripts/verify-parity.mjs --wave all") &&
      ciWorkflow.includes("node scripts/verify-i18n.mjs --surface all") &&
      ciWorkflow.includes("apps/site/verify-site-i18n.test.mjs"),
  );
  check(
    "ci-release",
    3,
    "release.yml automates all-platform release builds + SHA256SUMS.txt",
    ["macos:", "windows:", "linux:", "android:", "web-mv3-harmony:", "publish:"].every((job) =>
      releaseWorkflow.includes(job),
    ) && releaseWorkflow.includes("SHA256SUMS.txt"),
  );

  // --- Cross-Platform Vault Import Parity (CTO Decision #186 / PCAK #1382) ---
  const nativeImportFfi = readText("core/native-sdk/src/import_ffi.rs") || "";
  const nativeHeader = readText("apps/apple/Support/include/ClavigerNativeSDK.h") || "";
  const androidBridgeC = readText("apps/android/native/bridge.c") || "";
  const androidNativeSdk = readText("apps/android/src/dev/claviger/android/NativeSdk.java") || "";
  const androidActivity = readText("apps/android/app/src/main/kotlin/dev/claviger/android/VaultActivity.kt") || "";
  const webCryptoRs = readText("core/web-crypto/src/lib.rs") || "";
  const desktopApiHeader = readText("apps/desktop/include/ClavigerDesktop.h") || "";
  const winMainC = readText("apps/desktop/windows/main.c") || "";
  const linuxMainC = readText("apps/desktop/linux/main.c") || "";
  const ohosNapiRs = readText("core/ohos-napi/src/lib.rs") || "";
  const hmosVaultList = readText("apps/harmonyos/entry/src/main/ets/pages/VaultListPage.ets") || "";
  const macVaultWindow = readText("apps/apple/Claviger/VaultWindow.swift") || "";
  const iosMobileVault = readText("apps/apple/Mobile/MobileVault.swift") || "";

  check(
    "import-core",
    3,
    "native-sdk exports shared encrypt_imported_* & import-encrypt-batch + ClavigerNativeSDK.h declarations",
    nativeImportFfi.includes("pub fn encrypt_imported_folder") &&
      nativeImportFfi.includes("pub fn encrypt_imported_cipher") &&
      nativeImportFfi.includes("invoke_import_encrypt_batch") &&
      nativeHeader.includes("claviger_import_preview_json") &&
      nativeHeader.includes("claviger_import_parse_json") &&
      nativeHeader.includes("claviger_import_request_json"),
  );
  check(
    "import-android",
    3,
    "Android wires JNI import symbols, NativeSdk batch encryption, Settings + Empty Vault CTA, and preview dialog",
    androidBridgeC.includes("Java_dev_claviger_android_NativeSdk_importPreview") &&
      androidBridgeC.includes("Java_dev_claviger_android_NativeSdk_importRequest") &&
      androidNativeSdk.includes("prepareEncryptedImportBatch") &&
      androidActivity.includes("importVaultDataLauncher") &&
      androidScreen.includes("VaultImportPreviewDialog") &&
      androidScreen.includes("R.string.import_title"),
  );
  check(
    "import-web",
    3,
    "Web Vault wires WASM import_preview/prepare_import, CSP-safe import-dialog, and Empty Vault CTA",
    webCryptoRs.includes("pub fn import_preview") &&
      webCryptoRs.includes("pub fn prepare_import") &&
      webHtml.includes('id="import-dialog"') &&
      webHtml.includes('id="import-vault"') &&
      webJs.includes("empty-vault-import") &&
      webJs.includes("prepare_import"),
  );
  check(
    "import-desktop",
    3,
    "Windows & Linux Desktop wire claviger_desktop_import_{preview,commit}, toolbar button, and Empty Vault CTA",
    desktopApiHeader.includes("claviger_desktop_can_import") &&
      desktopApiHeader.includes("claviger_desktop_import_preview") &&
      desktopApiHeader.includes("claviger_desktop_import_commit") &&
      winMainC.includes("claviger_desktop_import_preview") &&
      winMainC.includes("claviger_desktop_import_commit") &&
      winMainC.includes("empty_import_cta") &&
      linuxMainC.includes("claviger_desktop_import_preview") &&
      linuxMainC.includes("claviger_desktop_import_commit") &&
      linuxMainC.includes("empty_import_box"),
  );
  check(
    "import-harmonyos",
    3,
    "HarmonyOS wires Rust NAPI import_preview/import_commit, ArkTS bridge, Settings card, and Empty Vault CTA",
    ohosNapiRs.includes("pub fn import_preview") &&
      ohosNapiRs.includes("pub fn import_commit") &&
      hmosBridge.includes("export function importPreview") &&
      hmosBridge.includes("export function importCommit") &&
      hmosSettings.includes("import_title") &&
      hmosVaultList.includes("vault_empty_no_items"),
  );
  check(
    "import-apple-empty-cta",
    3,
    "Apple macOS & iOS surface Import Vault Data CTA in true Empty Vault state",
    macVaultWindow.includes("EmptyVaultImportButton") &&
      macVaultWindow.includes("model.importWizardOpen = true") &&
      iosMobileVault.includes("MobileEmptyVaultImportButton") &&
      iosMobileVault.includes("MobileImportPreviewSheet"),
  );

  // Rattle/AnTT formal verification trace-digest pin & Legion Verification Gate hook
  const rattlePin = readJson("contracts/rattle-traces.json");
  const verificationYaml = readText(".legion/verification.yaml");
  const requiredRattleModels = [
    "vault_lock_fence",
    "clipboard_lease",
    "origin_frame_rp",
    "cipher_put_sync",
    "ipc_grant_gate",
    "autofill_passkey_hitl",
  ];
  let rattleBundleValid = false;
  if (rattlePin && rattlePin.models && typeof rattlePin.models === "object") {
    const hasAllModels = requiredRattleModels.every((m) => {
      const entry = rattlePin.models[m];
      return (
        entry &&
        typeof entry.oracle_sha256 === "string" &&
        entry.oracle_sha256.length === 64 &&
        typeof entry.trace_sha256 === "string" &&
        entry.trace_sha256.length === 64 &&
        entry.bfs_min_depth >= 8 &&
        entry.trace_count > 0
      );
    });
    if (hasAllModels) {
      const bundleHasher = createHash("sha256");
      for (const name of Object.keys(rattlePin.models).sort()) {
        const entry = rattlePin.models[name];
        bundleHasher.update(`${name}:${entry.oracle_sha256}:${entry.trace_sha256}\n`);
      }
      rattleBundleValid =
        rattlePin.rattle_sha === "3237c1496bb7566637d2bacf51c67d8c984d4e56" &&
        rattlePin.proof_escapes === 0 &&
        rattlePin.model_count === 6 &&
        rattlePin.negative_controls_rejected === 6 &&
        bundleHasher.digest("hex") === rattlePin.bundle_sha256;
    }
  }
  check(
    "rattle-trace-pin",
    3,
    "contracts/rattle-traces.json pins 6/6 Rattle/AnTT models (0 escapes, verified bundle SHA-256) and .legion/verification.yaml is wired when present",
    rattleBundleValid &&
      (!verificationYaml || verificationYaml.includes("contracts/rattle-traces.json")),
    rattlePin?.bundle_sha256 ? rattlePin.bundle_sha256.slice(0, 16) : "missing",
  );

  const enforced = results.filter((r) => r.wave <= maxWave);
  const failed = enforced.filter((r) => !r.ok);
  const upcoming = results.filter((r) => r.wave > maxWave);

  if (jsonMode) {
    console.log(
      JSON.stringify(
        {
          ok: failed.length === 0,
          wave: mode,
          metadata: meta,
          enforcedPassed: enforced.filter((r) => r.ok).length,
          enforcedTotal: enforced.length,
          upcomingPassed: upcoming.filter((r) => r.ok).length,
          upcomingTotal: upcoming.length,
          results,
        },
        null,
        2,
      ),
    );
  } else {
    for (const r of enforced) {
      const tag = r.ok ? "PASS" : "FAIL";
      console.log(`[${tag}] [W${r.wave}] ${r.target}: ${r.label}${r.detail ? ` (${r.detail})` : ""}`);
    }
    if (mode !== "all" && upcoming.length > 0) {
      const upPass = upcoming.filter((r) => r.ok).length;
      console.log(`INFO upcoming waves (>${maxWave}): ${upPass}/${upcoming.length} checks currently aligned (run --wave all to enforce)`);
    }
    if (failed.length === 0) {
      console.log(`OK verify-parity (--wave ${mode}): ${enforced.length}/${enforced.length} checks passed (v${meta.version}, ${meta.author})`);
    } else {
      console.error(`FAIL verify-parity (--wave ${mode}): ${failed.length} of ${enforced.length} checks failed`);
    }
  }

  return failed.length === 0 ? 0 : 1;
}

function parseArgValue(argv, flag) {
  const idx = argv.indexOf(flag);
  if (idx >= 0) {
    return argv[idx + 1] ?? "";
  }
  const prefix = `${flag}=`;
  const hit = argv.find((a) => a.startsWith(prefix));
  return hit ? hit.slice(prefix.length) : null;
}

function main(argv) {
  const jsonMode = argv.includes("--json");
  const checkMode = argv.includes("--check");
  const recordMode = argv.includes("--record-proofs");
  const summaryMode = argv.includes("--summary");

  if (recordMode) {
    const surface = parseArgValue(argv, "--surface") || "all";
    const res = recordProofs({ repoRoot: REPO_ROOT, surface });
    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(`OK recorded ${res.written.length} proof lockfile(s): ${res.written.join(", ")}`);
    } else {
      for (const e of res.errors) console.error(`FAIL ${e}`);
    }
    process.exit(res.ok ? 0 : 1);
  }

  if (summaryMode) {
    const summary = summarizeParityLedger({ repoRoot: REPO_ROOT });
    if (!summary.ok) {
      console.error(`FAIL ${summary.error}`);
      process.exit(1);
    }
    if (jsonMode) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(formatSummaryTable(summary));
    }
    process.exit(0);
  }

  if (checkMode) {
    const res = checkParityLedger({ repoRoot: REPO_ROOT });
    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(
        `OK verify-parity (--check): ${res.capabilitiesCount} capabilities x ${res.surfacesCount} surfaces (${res.cellsCount} cells, 0 stale lockfiles, ${res.elapsedMs}ms)`,
      );
    } else {
      for (const e of res.errors) console.error(`FAIL ${e}`);
      console.error(`FAIL verify-parity (--check): ${res.errors.length} error(s)`);
    }
    process.exit(res.ok ? 0 : 1);
  }

  const waveArg = String(parseArgValue(argv, "--wave") || "1").toLowerCase();
  const mode = waveArg === "all" ? "all" : waveArg === "2" ? "2" : "1";
  process.exit(runWaveChecks(mode, jsonMode));
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  main(process.argv.slice(2));
}
