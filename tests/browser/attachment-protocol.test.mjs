import assert from "node:assert/strict";
import test from "node:test";

import {
  applyAttachmentChange, attachmentEndpoint, attachmentRecoveryScope, attachmentWritesAdvertised,
  prepareAttachmentRecovery, requestAttachmentRevision, safariAttachmentRecovery, submitAttachmentRecovery,
} from "../../extensions/legacy-bitwarden/attachment-protocol.ts";

const context = {
  origin: "https://localhost:19590",
  account: "00000000-0000-4000-a000-000000000001",
  item: "00000000-0000-4000-a000-000000000002",
  cipherKey: null,
  keyID: null,
  cipherType: 1,
};
const revision = "a".repeat(64);
const newer = "b".repeat(64);
const id = "c".repeat(20);
const encrypted = "2.Zml4dHVyZQ==|Zml4dHVyZQ==|Zml4dHVyZQ==";
const proof = async () => true;

function planAdapter() {
  // Unit tests exercise the protocol around the injected crypto adapter.
  let value;
  return {
    async sealPlan(text) { value = text; return encrypted; },
    async openPlan(sealed) { assert.equal(sealed, encrypted); return value; },
  };
}

function response({ key = null, base = revision, attachment = null, files = [] } = {}) {
  return {
    revision: base, userKeyId: null, attachmentId: attachment,
    cipher: { id: context.item, type: 1, edit: true, viewPassword: true, key, attachments: files },
  };
}

test("versioned requests bind to the canonical HTTPS vault and its advertised capability", async () => {
  assert.equal(attachmentWritesAdvertised({ featureStates: { "claviger-attachment-write": true } }), true);
  for (const config of [null, {}, { featureStates: { "claviger-attachment-write": "true" } }]) {
    assert.equal(attachmentWritesAdvertised(config), false);
  }
  assert.match(attachmentEndpoint(context, id).href, /claviger-attachments-v1\/c{20}$/);
  assert.throws(() => attachmentEndpoint(context, "../invalid"));
  assert.throws(() => attachmentEndpoint({ ...context, origin: "https://user@localhost:19590" }));
  const anotherItem = { ...context, item: context.account };
  assert.notEqual(await attachmentRecoveryScope(anotherItem), await attachmentRecoveryScope(context));
  await requestAttachmentRevision(context, async (url, init) => {
    assert.equal(url.origin, context.origin);
    assert.deepEqual(init, { method: "GET", credentials: "omit", cache: "no-store", redirect: "error" });
    return Response.json(response());
  });
});

test("multipart upload replays the same operation and requires a matching receipt", async () => {
  const bytes = Uint8Array.of(2, ...new Uint8Array(64));
  const adapter = planAdapter();
  const saved = await prepareAttachmentRecovery(context, response(), {
    upload: { fileName: encrypted, key: encrypted, bytes },
  }, adapter);
  let metadata;
  const send = async (url, init) => {
    assert.equal(url.href, attachmentEndpoint(context).href);
    assert.equal(init.method, "POST");
    assert.equal(init.redirect, "error");
    const current = JSON.parse(init.body.get("metadata"));
    if (metadata) assert.deepEqual(metadata, current);
    metadata = current;
    assert.equal(metadata.request.operation, saved.id);
    assert.equal(metadata.request.revision, revision);
    assert.equal(init.body.get("data").name, "sealed.bin");
    assert.deepEqual(new Uint8Array(await init.body.get("data").arrayBuffer()), bytes);
    return Response.json(response({ base: newer, attachment: id, files: [{
      id, fileName: metadata.fileName, key: metadata.key, size: String(bytes.length),
    }] }));
  };
  const first = await submitAttachmentRecovery(context, saved, adapter, send, proof);
  assert.deepEqual(first, { id, removed: false });
  assert.deepEqual(await submitAttachmentRecovery(context, structuredClone(saved), adapter, send, proof), first);
  await assert.rejects(() => submitAttachmentRecovery(context, saved, adapter,
    async () => Response.json(response({ base: newer, attachment: id })), proof), /receipt/);
  await assert.rejects(() => submitAttachmentRecovery(context, { ...saved, data: new Blob([bytes.map(() => 1)]) },
    adapter, () => assert.fail("modified attachment reached the network"), proof), /could not be verified/);
});

test("removal binds to the original item, key, and operation and refuses a still-present file", async () => {
  const adapter = planAdapter();
  const current = response({ files: [{ id }] });
  const saved = await prepareAttachmentRecovery(context, current, { remove: id }, adapter);
  assert.equal(saved.data, null);
  const send = async (url, init) => {
    assert.equal(url.href, attachmentEndpoint(context, id).href);
    assert.equal(init.method, "DELETE");
    assert.equal(JSON.parse(init.body).operation, saved.id);
    return Response.json(response({ base: newer, attachment: id }));
  };
  assert.deepEqual(await submitAttachmentRecovery(context, saved, adapter, send, proof), { id, removed: true });
  await assert.rejects(() => submitAttachmentRecovery(context, saved, adapter, () => assert.fail(), async () => false),
    /session ended/);
  for (const other of [{ ...context, account: context.item }, { ...context, cipherKey: encrypted }]) {
    await assert.rejects(() => submitAttachmentRecovery(other, saved, adapter, () => assert.fail(), proof), /different vault/);
  }
  await assert.rejects(() => submitAttachmentRecovery(context, saved, adapter,
    async () => Response.json(response({ base: newer, attachment: id, files: [{ id }] })), proof), /receipt/);
  await assert.rejects(() => prepareAttachmentRecovery(context, response({ files: [{ id }, { id }] }),
    { remove: id }, adapter), /attachment list/);
});

test("Safari passes only the sealed recovery record to its native store", async () => {
  const bytes = Uint8Array.of(2, ...new Uint8Array(64));
  const scope = await attachmentRecoveryScope(context);
  const adapter = planAdapter();
  const saved = await prepareAttachmentRecovery(context, response(), {
    upload: { fileName: encrypted, key: encrypted, bytes },
  }, adapter);
  let record;
  const store = safariAttachmentRecovery(context.origin, async (message) => {
    const { type, origin, scope: supplied, action, ...fields } = message;
    assert.deepEqual({ type, origin, supplied }, {
      type: "attachment-recovery-v1", origin: context.origin, supplied: scope,
    });
    if (action === "retain") {
      assert.deepEqual(fields, { id: saved.id, sealed: encrypted, ciphertext: Buffer.from(bytes).toString("base64") });
      record = fields;
      return { ok: true };
    }
    assert.equal(action, "read");
    assert.deepEqual(fields, {});
    return { record };
  });
  await store.retain(scope, saved);
  const restored = await store.read(scope);
  assert.equal(restored.id, saved.id);
  assert.equal(restored.sealed, encrypted);
  assert.deepEqual(new Uint8Array(await restored.data.arrayBuffer()), bytes);
});

test("a failed recovery-store write prevents an attachment mutation", async () => {
  const recoveryStore = {
    read: async () => undefined,
    retain: async () => { throw new Error("Recovery store unavailable."); },
    clear: async () => assert.fail("Cleared an operation that was never sent"),
  };
  await assert.rejects(() => applyAttachmentChange({
    context, cryptoAdapter: planAdapter(), recoveryStore, stillAuthorized: proof,
    async send(_url, options) {
      assert.equal(options.method, "GET");
      return Response.json(response({ files: [{ id }] }));
    },
  }, { remove: id }), /Recovery store unavailable/);
});
