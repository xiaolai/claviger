import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { getBaseDomain, isOriginMatch, normalizeAllowedOrigin } from "../src/origin.js";
import { buildQuickActionState } from "../src/popup.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const GOLDEN = JSON.parse(
  readFileSync(resolve(__dirname, "../../../contracts/parity-golden.json"), "utf8"),
);
const METADATA = JSON.parse(
  readFileSync(resolve(__dirname, "../../../contracts/app-metadata.json"), "utf8"),
);
const MANIFEST = JSON.parse(
  readFileSync(resolve(__dirname, "../manifest.json"), "utf8"),
);

test("parity-golden appMetadata matches contracts/app-metadata.json and MV3 manifest", () => {
  assert.equal(GOLDEN.appMetadata.version, METADATA.version);
  assert.equal(GOLDEN.appMetadata.author, METADATA.author);
  assert.equal(GOLDEN.appMetadata.authorUrl, METADATA.authorUrl);
  assert.equal(GOLDEN.appMetadata.repoUrl, METADATA.repoUrl);
  assert.equal(GOLDEN.appMetadata.license, METADATA.license);
  assert.equal(MANIFEST.version, GOLDEN.appMetadata.version);
});

test("parity-golden originMatch vectors match browser-native/src/origin.js 100%", () => {
  for (const row of GOLDEN.originMatch.baseDomains) {
    assert.equal(
      getBaseDomain(row.host),
      row.expected,
      `getBaseDomain(${row.host})`,
    );
  }

  for (const row of GOLDEN.originMatch.allowedOrigins) {
    assert.equal(
      normalizeAllowedOrigin(row.url),
      row.expected,
      `normalizeAllowedOrigin(${row.url})`,
    );
  }

  for (const row of GOLDEN.originMatch.pairMatches) {
    assert.equal(
      isOriginMatch(row.pageUrl, row.credentialUri, row.matchMode),
      row.expected,
      `pairMatch ${row.name}`,
    );
  }
});

test("parity-golden quickActions vectors match buildQuickActionState 100%", () => {
  for (const row of GOLDEN.quickActions) {
    const state = buildQuickActionState(row.item, {
      otpCode: row.context.otpCode,
      totpProgress: {
        remainingSec: row.context.otpRemainingSec,
        warn: row.context.otpWarn,
      },
    });
    assert.equal(state.visible, row.expected.visible, `${row.name}: visible`);
    assert.equal(state.itemId, row.expected.itemId, `${row.name}: itemId`);
    assert.equal(state.label, row.expected.label, `${row.name}: label`);
    assert.equal(state.hasOtp, row.expected.hasOtp, `${row.name}: hasOtp`);
    assert.equal(state.reprompt, row.expected.reprompt, `${row.name}: reprompt`);
    assert.equal(state.otpDisplay, row.expected.otpDisplay, `${row.name}: otpDisplay`);
    assert.equal(
      state.otpRemainingSec,
      row.expected.otpRemainingSec,
      `${row.name}: otpRemainingSec`,
    );
    assert.equal(state.otpWarn, row.expected.otpWarn, `${row.name}: otpWarn`);
    assert.equal(state.canCopyUser, row.expected.canCopyUser, `${row.name}: canCopyUser`);
    assert.equal(state.canCopyPass, row.expected.canCopyPass, `${row.name}: canCopyPass`);
    assert.equal(state.canOpen, row.expected.canOpen, `${row.name}: canOpen`);
  }
});
