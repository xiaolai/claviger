// Pass a JavaScript build of browser/attachment-protocol.ts.
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";

import { chromium, firefox, webkit } from "../fixtures/node_modules/playwright/index.mjs";

const engine = { chromium, firefox, webkit }[process.argv[2]];
assert(engine && process.argv.length === 4, "Specify a Playwright engine and the compiled protocol.");
const moduleText = await readFile(resolve(process.argv[3]), "utf8");
const origin = "http://localhost:19589";
const profile = await mkdtemp(resolve(tmpdir(), "claviger-attachment-store-"));
const scope = "1".repeat(64);
const operation = "00000000-0000-4000-a000-000000000001";
const different = "00000000-0000-4000-a000-000000000002";

async function withProcess(run) {
  const browser = await engine.launchPersistentContext(profile, { headless: true });
  try {
    const page = browser.pages()[0];
    await page.route(`${origin}/**`, (route) => (
      route.request().url() === `${origin}/protocol.js`
        ? route.fulfill({ contentType: "application/javascript", body: moduleText })
        : route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Recovery test</title>" })
    ));
    await page.goto(origin);
    return await run(page);
  } finally {
    await browser.close();
  }
}

try {
  const outcome = await withProcess(async (page) => {
    const result = await page.evaluate(async ({ scope, operation, different }) => {
      const { retainAttachmentRecovery } = await import("/protocol.js");
      const sealed = "2.Zml4dHVyZQ==|Zml4dHVyZQ==|Zml4dHVyZQ==";
      const makeData = () => new Blob([Uint8Array.of(2, ...new Uint8Array(64))]);
      const results = await Promise.allSettled([
        retainAttachmentRecovery(scope, { id: operation, sealed, data: makeData() }),
        retainAttachmentRecovery(scope, { id: different, sealed, data: makeData() }),
      ]);
      return results.map(({ status }) => status);
    }, { scope, operation, different });
    assert.equal(result.filter((status) => status === "fulfilled").length, 1);
    const submitted = await page.evaluate(async ({ operation, different }) => {
      const { applyAttachmentChange, attachmentRecoveryScope, readAttachmentRecovery } = await import("/protocol.js");
      const context = { origin: "https://localhost:19589", account: operation, item: different,
        keyID: null, cipherKey: null, cipherType: 1 };
      const cryptoAdapter = {
        async sealPlan(text) { return `2.${btoa(text)}|dGVzdA==|dGVzdA==`; },
        async openPlan(sealed) { return atob(sealed.slice(2).split("|")[0]); },
      };
      const revision = "a".repeat(64);
      const fileName = "2.Zml4dHVyZQ==|Zml4dHVyZQ==|Zml4dHVyZQ==";
      let sent;
      try {
        await applyAttachmentChange({ context, cryptoAdapter, stillAuthorized: async () => true,
          async send(url, init) {
            if (init.method === "GET") return Response.json({
              revision, userKeyId: null, attachmentId: null,
              cipher: { id: context.item, type: 1, key: null, edit: true, viewPassword: true, attachments: [] },
            });
            const metadata = JSON.parse(init.body.get("metadata"));
            const record = await readAttachmentRecovery(await attachmentRecoveryScope(context));
            if (metadata.request.operation !== record?.id) throw new Error("Sent before durable storage");
            sent = metadata;
            throw new Error("Synthetic response withheld");
          },
        }, { upload: { fileName, key: fileName, bytes: Uint8Array.of(2, ...new Uint8Array(64)) } });
        throw new Error("Expected a lost reply");
      } catch (error) {
        if (error.message !== "Synthetic response withheld") throw error;
      }
      return sent;
    }, { operation, different });
    return { results: result, submitted };
  });
  const stored = outcome.results[0] === "fulfilled" ? operation : different;
  const absent = stored === operation ? different : operation;
  await withProcess(async (page) => {
    const result = await page.evaluate(async ({ scope, stored, absent }) => {
      const { readAttachmentRecovery, clearAttachmentRecovery } = await import("/protocol.js");
      const before = await readAttachmentRecovery(scope);
      const firstByte = new Uint8Array(await before.data.arrayBuffer())[0];
      await clearAttachmentRecovery(scope, absent);
      const afterUnmatched = await readAttachmentRecovery(scope);
      await clearAttachmentRecovery(scope, stored);
      const cleared = await readAttachmentRecovery(scope);
      return {
        id: before?.id, size: before?.data?.size, firstByte,
        afterUnmatched: afterUnmatched?.id, cleared: cleared === undefined,
      };
    }, { scope, stored, absent });
    assert.deepEqual(result, { id: stored, size: 65, firstByte: 2, afterUnmatched: stored, cleared: true });
    const recovered = await page.evaluate(async ({ operation, different, sent }) => {
      const { applyAttachmentChange, attachmentRecoveryScope, readAttachmentRecovery } = await import("/protocol.js");
      const context = { origin: "https://localhost:19589", account: operation, item: different,
        keyID: null, cipherKey: null, cipherType: 1 };
      const cryptoAdapter = {
        async sealPlan() { throw new Error("A retry must not create a new plan"); },
        async openPlan(sealed) { return atob(sealed.slice(2).split("|")[0]); },
      };
      const id = "c".repeat(20);
      const receipt = await applyAttachmentChange({ context, cryptoAdapter, stillAuthorized: async () => true,
        async send(url, init) {
          if (init.method !== "POST" || JSON.stringify(JSON.parse(init.body.get("metadata"))) !== JSON.stringify(sent)) {
            throw new Error("The operation changed across restart");
          }
          return Response.json({ revision: "b".repeat(64), userKeyId: null, attachmentId: id,
            cipher: { id: context.item, type: 1, key: null, edit: true, viewPassword: true,
              attachments: [{ id, fileName: sent.fileName, key: sent.key, size: "65" }] },
          });
        },
      }, undefined);
      return { receipt, cleared: (await readAttachmentRecovery(await attachmentRecoveryScope(context))) === undefined };
    }, { operation, different, sent: outcome.submitted });
    assert.deepEqual(recovered, { receipt: { id: "c".repeat(20), removed: false }, cleared: true });
  });
  console.log(`${process.argv[2]} rejected competing journal writes and replayed the original upload after browser restart.`);
} finally {
  await rm(profile, { recursive: true, force: true });
}
