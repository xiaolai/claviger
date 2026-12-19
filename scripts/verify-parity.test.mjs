import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  REPO_ROOT,
  checkParityLedger,
  hasWordBoundedSymbol,
  recordProofs,
  summarizeParityLedger,
} from "./verify-parity.mjs";

function makeTempFixture() {
  const root = mkdtempSync(join(tmpdir(), "claviger-parity-test-"));
  mkdirSync(join(root, "contracts", "proofs"), { recursive: true });
  mkdirSync(join(root, "src", "core"), { recursive: true });
  mkdirSync(join(root, "src", "web"), { recursive: true });
  mkdirSync(join(root, "tests"), { recursive: true });

  writeFileSync(join(root, "src", "core", "vault.rs"), "pub fn open_vault() -> bool { true }\n");
  writeFileSync(join(root, "src", "web", "app.js"), "export function openVault() { return true; }\n");
  writeFileSync(join(root, "tests", "vault.test.mjs"), "export function testOpenVault() {}\n");

  const surfaces = {
    schema_version: 1,
    surfaces: [
      {
        id: "core",
        label: "Core",
        kind: "library",
        directory: "src/core",
        proof_lockfile: "contracts/proofs/core.lock.json",
        evidence_mode: "anchor-and-test",
        stack: "Rust",
      },
      {
        id: "web",
        label: "Web",
        kind: "web",
        directory: "src/web",
        proof_lockfile: "contracts/proofs/web.lock.json",
        evidence_mode: "anchor-and-test",
        stack: "JS",
      },
    ],
  };

  const ledger = {
    schema_version: 1,
    domains: [{ id: "VAULT", label: "Vault" }],
    capabilities: [
      {
        id: "VAULT-OPEN",
        domain: "VAULT",
        title: "Open vault",
        surfaces: {
          core: {
            obligation: "required",
            status: "verified",
            anchors: [{ file: "src/core/vault.rs", symbol: "open_vault" }],
            test_anchors: [{ file: "tests/vault.test.mjs", symbol: "testOpenVault" }],
          },
          web: {
            obligation: "required",
            status: "implemented",
            anchors: [{ file: "src/web/app.js", symbol: "openVault" }],
          },
        },
      },
      {
        id: "VAULT-SSH",
        domain: "VAULT",
        title: "SSH agent",
        surfaces: {
          core: {
            obligation: "required",
            status: "gap",
            rationale: "Pending implementation in fixture.",
          },
          web: {
            obligation: "not_applicable",
            status: "not_applicable",
            rationale: "Browser sandbox cannot bind Unix sockets.",
          },
        },
      },
    ],
  };

  writeFileSync(join(root, "contracts", "surfaces.json"), JSON.stringify(surfaces, null, 2));
  writeFileSync(join(root, "contracts", "capability-ledger.json"), JSON.stringify(ledger, null, 2));

  return {
    root,
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}

test("deterministic --record-proofs writes byte-identical sorted lockfiles with zero timestamps", () => {
  const fx = makeTempFixture();
  try {
    const first = recordProofs({ repoRoot: fx.root, surface: "all" });
    assert.equal(first.ok, true, first.errors.join("; "));
    assert.equal(first.written.length, 2);

    const coreLock1 = readFileSync(join(fx.root, "contracts/proofs/core.lock.json"), "utf8");
    const webLock1 = readFileSync(join(fx.root, "contracts/proofs/web.lock.json"), "utf8");

    assert.doesNotMatch(coreLock1, /timestamp|generated_at|updated_at|created_at/i);
    assert.doesNotMatch(webLock1, /timestamp|generated_at|updated_at|created_at/i);

    const second = recordProofs({ repoRoot: fx.root, surface: "all" });
    assert.equal(second.ok, true);
    const coreLock2 = readFileSync(join(fx.root, "contracts/proofs/core.lock.json"), "utf8");
    const webLock2 = readFileSync(join(fx.root, "contracts/proofs/web.lock.json"), "utf8");

    assert.equal(coreLock1, coreLock2);
    assert.equal(webLock1, webLock2);

    const checked = checkParityLedger({ repoRoot: fx.root });
    assert.equal(checked.ok, true, checked.errors.join("; "));
  } finally {
    fx.cleanup();
  }
});

test("detects stale SHA-256 hash when anchored source file mutates", () => {
  const fx = makeTempFixture();
  try {
    assert.equal(recordProofs({ repoRoot: fx.root, surface: "all" }).ok, true);
    assert.equal(checkParityLedger({ repoRoot: fx.root }).ok, true);

    // Mutate anchored source file without regenerating lockfile
    writeFileSync(join(fx.root, "src", "core", "vault.rs"), "pub fn open_vault() -> bool { false }\n");

    const checked = checkParityLedger({ repoRoot: fx.root });
    assert.equal(checked.ok, false);
    assert.ok(
      checked.errors.some((e) => e.includes("stale evidence_sha256") && e.includes("VAULT-OPEN")),
      `Expected stale evidence_sha256 error, got: ${checked.errors.join(" | ")}`,
    );
  } finally {
    fx.cleanup();
  }
});

test("detects missing word-bounded symbol in anchored file", () => {
  const fx = makeTempFixture();
  try {
    assert.equal(hasWordBoundedSymbol("pub fn open_vault_extra() {}", "open_vault"), false);
    assert.equal(hasWordBoundedSymbol("pub fn open_vault() {}", "open_vault"), true);

    // Replace symbol with a substring-only non-word-bounded match
    writeFileSync(join(fx.root, "src", "web", "app.js"), "export function openVaultV2() { return true; }\n");

    const checked = checkParityLedger({ repoRoot: fx.root });
    assert.equal(checked.ok, false);
    assert.ok(
      checked.errors.some((e) => e.includes("missing word-bounded symbol 'openVault'") && e.includes("src/web/app.js")),
      `Expected missing symbol error, got: ${checked.errors.join(" | ")}`,
    );
  } finally {
    fx.cleanup();
  }
});

test("detects missing rationale on not_applicable cell", () => {
  const fx = makeTempFixture();
  try {
    const ledgerPath = join(fx.root, "contracts", "capability-ledger.json");
    const ledger = JSON.parse(readFileSync(ledgerPath, "utf8"));
    delete ledger.capabilities[1].surfaces.web.rationale;
    writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2));

    const checked = checkParityLedger({ repoRoot: fx.root });
    assert.equal(checked.ok, false);
    assert.ok(
      checked.errors.some((e) => e.includes("VAULT-SSH[web]") && e.includes("missing mandatory rationale")),
      `Expected missing rationale error, got: ${checked.errors.join(" | ")}`,
    );
  } finally {
    fx.cleanup();
  }
});

test("detects unclassified (capability, surface) cell", () => {
  const fx = makeTempFixture();
  try {
    const ledgerPath = join(fx.root, "contracts", "capability-ledger.json");
    const ledger = JSON.parse(readFileSync(ledgerPath, "utf8"));
    delete ledger.capabilities[0].surfaces.web;
    writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2));

    const checked = checkParityLedger({ repoRoot: fx.root });
    assert.equal(checked.ok, false);
    assert.ok(
      checked.errors.some((e) => e.includes("unclassified cell") && e.includes("VAULT-OPEN") && e.includes("web")),
      `Expected unclassified cell error, got: ${checked.errors.join(" | ")}`,
    );
  } finally {
    fx.cleanup();
  }
});

test("real repository parity ledger and 10 sharded lockfiles pass --check and --summary", () => {
  const checked = checkParityLedger({ repoRoot: REPO_ROOT });
  assert.equal(checked.ok, true, checked.errors.join("\n"));
  assert.equal(checked.surfacesCount, 10);
  assert.ok(checked.capabilitiesCount >= 25);

  const summary = summarizeParityLedger({ repoRoot: REPO_ROOT });
  assert.equal(summary.ok, true);
  assert.equal(summary.surfacesCount, 10);
  assert.equal(summary.totals.total, checked.cellsCount);
});
