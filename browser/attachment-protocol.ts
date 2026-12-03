// The extension's trusted background supplies the authenticated vault context and crypto.
const itemID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const operationID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const fileID = /^[a-f0-9]{20}$/;
const digest = /^[a-f0-9]{64}$/;
const encryptedString = /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/;
const encryptedLimit = 16 * 1024 * 1024;
const metadataLimit = 10 * 1024;
const replyLimit = 8 * 1024 * 1024;

export type AttachmentContext = {
  origin: string;
  account: string;
  item: string;
  keyID: string | null;
  cipherKey: string | null;
  cipherType: number;
};

type AttachmentRequest = { revision: string; encryptedByKeyId: string | null; operation: string };
type Upload = { fileName: string; key: string; sha256: string };
type Change = { upload: Upload } | { remove: string };
type Plan = {
  format: 1;
  origin: string;
  account: string;
  item: string;
  cipherKey: string | null;
  cipherType: number;
  request: AttachmentRequest;
  change: Change;
};

export type AttachmentDraft =
  | { upload: { fileName: string; key: string; bytes: Uint8Array<ArrayBuffer> } }
  | { remove: string };

export type AttachmentRecovery = { id: string; sealed: string; data: Blob | null };

export type AttachmentPlanCrypto = {
  sealPlan(text: string): Promise<string>;
  openPlan(sealed: string): Promise<string>;
};

type Reply = {
  revision: string;
  attachment: unknown;
  files: Map<string, Record<string, unknown>>;
};

function valid(pattern: RegExp, value: unknown): value is string {
  return typeof value === "string" && pattern.test(value);
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid attachment data.");
  }
  return value as Record<string, unknown>;
}

function exact(value: unknown, fields: string[]): Record<string, unknown> {
  const record = object(value);
  if (Object.keys(record).length !== fields.length || fields.some((field) => !Object.prototype.hasOwnProperty.call(record, field))) {
    throw new Error("Invalid attachment data.");
  }
  return record;
}

function checkedOrigin(origin: string): URL {
  const url = new URL(origin);
  if (url.protocol !== "https:" || url.origin !== origin || url.hostname.endsWith(".")) {
    throw new Error("Attachment writes require the configured HTTPS vault origin.");
  }
  return url;
}

function checkedContext(context: AttachmentContext): void {
  checkedOrigin(context.origin);
  if (!valid(itemID, context.account) || !valid(itemID, context.item) ||
      !Number.isInteger(context.cipherType) || context.cipherType < 1 || context.cipherType > 4 ||
      (context.cipherKey !== null &&
        (!valid(encryptedString, context.cipherKey) || context.cipherKey.length > metadataLimit))) {
    throw new Error("Invalid attachment vault context.");
  }
}

export function attachmentEndpoint(context: AttachmentContext, remove?: string): URL {
  checkedContext(context);
  if (remove !== undefined && !valid(fileID, remove)) {
    throw new Error("Invalid attachment identifier.");
  }
  return new URL(`/api/ciphers/${context.item}/claviger-attachments-v1${remove ? `/${remove}` : ""}`,
    context.origin);
}

export function attachmentWritesAdvertised(config: unknown): boolean {
  try {
    return object(object(config).featureStates)["claviger-attachment-write"] === true;
  } catch {
    return false;
  }
}

async function sha256(bytes: ArrayBuffer): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function attachmentRecoveryScope(context: AttachmentContext): Promise<string> {
  checkedContext(context);
  const label = new TextEncoder().encode(
    JSON.stringify(["claviger-attachment-v1", context.origin, context.account, context.item]),
  );
  return sha256(label.buffer);
}

function checkedReply(value: unknown, context: AttachmentContext): Reply {
  const reply = object(value);
  const cipher = object(reply.cipher);
  const { revision } = reply;
  if (!valid(digest, revision) || reply.userKeyId !== context.keyID || cipher.id !== context.item ||
      cipher.type !== context.cipherType || cipher.key !== context.cipherKey ||
      cipher.edit !== true || cipher.viewPassword !== true || !Array.isArray(cipher.attachments)) {
    throw new Error("The attachment revision could not be verified.");
  }
  const files = new Map<string, Record<string, unknown>>();
  for (const row of cipher.attachments) {
    const entry = object(row);
    if (!valid(fileID, entry.id) || files.has(entry.id)) {
      throw new Error("The attachment list could not be verified.");
    }
    files.set(entry.id, entry);
  }
  return { revision, attachment: reply.attachmentId, files };
}

function checkedUpload(value: unknown): Upload {
  const { fileName, key, sha256: hash } = exact(value, ["fileName", "key", "sha256"]);
  if (!valid(encryptedString, fileName) || fileName.length > metadataLimit ||
      !valid(encryptedString, key) || key.length > metadataLimit || !valid(digest, hash)) {
    throw new Error("The encrypted attachment metadata could not be verified.");
  }
  return { fileName, key, sha256: hash };
}

async function responseJSON(response: Response): Promise<unknown> {
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel().catch((): undefined => undefined);
    throw Object.assign(new Error("The attachment request could not be completed."), { status: response.status });
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  let size = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      size += next.value.length;
      if (size > replyLimit) {
        throw new Error("The attachment reply exceeded the size limit.");
      }
      chunks.push(next.value);
    }
  } catch (error) {
    await reader.cancel().catch((): undefined => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(await new Blob(chunks).text());
}

export async function requestAttachmentRevision(
  context: AttachmentContext,
  send: (url: URL, init: RequestInit) => Promise<Response>,
): Promise<unknown> {
  return responseJSON(await send(attachmentEndpoint(context), {
    method: "GET", credentials: "omit", cache: "no-store", redirect: "error",
  }));
}

export function attachmentRevisionFiles(value: unknown, context: AttachmentContext) {
  const { files, attachment } = checkedReply(value, context);
  if (attachment !== null) throw new Error("Expected an attachment revision.");
  return files;
}

export async function prepareAttachmentRecovery(
  context: AttachmentContext,
  response: unknown,
  draft: AttachmentDraft,
  cryptoAdapter: AttachmentPlanCrypto,
): Promise<AttachmentRecovery> {
  checkedContext(context);
  const base = checkedReply(response, context);
  if (base.attachment !== null) {
    throw new Error("Expected an attachment revision.");
  }
  const id = crypto.randomUUID();
  let change: Change;
  let data: Blob | null = null;
  if ("upload" in draft) {
    const { fileName, key, bytes } = draft.upload;
    if (bytes.length < 65 || bytes.length > encryptedLimit || bytes[0] !== 2) {
      throw new Error("Invalid encrypted attachment bytes.");
    }
    data = new Blob([bytes], { type: "application/octet-stream" });
    change = { upload: checkedUpload({ fileName, key, sha256: await sha256(await data.arrayBuffer()) }) };
  } else {
    if (!valid(fileID, draft.remove) || !base.files.has(draft.remove)) {
      throw new Error("The attachment is no longer available.");
    }
    change = { remove: draft.remove };
  }

  const plan: Plan = {
    format: 1, origin: context.origin, account: context.account, item: context.item,
    cipherKey: context.cipherKey, cipherType: context.cipherType,
    request: { revision: base.revision, encryptedByKeyId: context.keyID, operation: id },
    change,
  };
  const sealed = await cryptoAdapter.sealPlan(JSON.stringify(plan));
  if (!valid(encryptedString, sealed) || sealed.length > 128 * 1024) {
    throw new Error("The recovery operation could not be sealed.");
  }
  return { id, sealed, data };
}

async function openPlan(
  context: AttachmentContext, recovery: AttachmentRecovery, cryptoAdapter: AttachmentPlanCrypto,
): Promise<Plan> {
  if (!valid(operationID, recovery.id) || !valid(encryptedString, recovery.sealed) ||
      recovery.sealed.length > 128 * 1024) {
    throw new Error("Invalid attachment recovery record.");
  }
  const plan = exact(JSON.parse(await cryptoAdapter.openPlan(recovery.sealed)),
    ["format", "origin", "account", "item", "cipherKey", "cipherType", "request", "change"]);
  const { revision, encryptedByKeyId, operation } = exact(plan.request,
    ["revision", "encryptedByKeyId", "operation"]);
  if (plan.format !== 1 || plan.origin !== context.origin || plan.account !== context.account ||
      plan.item !== context.item || plan.cipherKey !== context.cipherKey || plan.cipherType !== context.cipherType ||
      !valid(digest, revision) || encryptedByKeyId !== context.keyID ||
      operation !== recovery.id) {
    throw new Error("The saved attachment operation belongs to a different vault or item.");
  }
  const value = object(plan.change);
  let change: Change;
  if (Object.prototype.hasOwnProperty.call(value, "upload")) {
    change = { upload: checkedUpload(exact(value, ["upload"]).upload) };
  } else {
    const { remove } = exact(value, ["remove"]);
    if (!valid(fileID, remove)) {
      throw new Error("Invalid saved attachment removal.");
    }
    change = { remove };
  }
  return { format: 1, origin: context.origin, account: context.account, item: context.item,
    cipherKey: context.cipherKey, cipherType: context.cipherType,
    request: { revision, encryptedByKeyId: context.keyID, operation: recovery.id }, change };
}

export async function submitAttachmentRecovery(
  context: AttachmentContext,
  recovery: AttachmentRecovery,
  cryptoAdapter: AttachmentPlanCrypto,
  send: (url: URL, init: RequestInit) => Promise<Response>,
  stillAuthorized: () => Promise<boolean>,
): Promise<{ id: string; removed: boolean }> {
  checkedContext(context);
  const plan = await openPlan(context, recovery, cryptoAdapter);
  let url: URL;
  let init: RequestInit;
  let size: number | undefined;
  if ("upload" in plan.change) {
    const { upload } = plan.change;
    if (!(recovery.data instanceof Blob) || recovery.data.size < 65 || recovery.data.size > encryptedLimit) {
      throw new Error("The encrypted recovery file could not be verified.");
    }
    const ciphertext = await recovery.data.arrayBuffer();
    if (await sha256(ciphertext) !== upload.sha256) {
      throw new Error("The encrypted recovery file could not be verified.");
    }
    size = ciphertext.byteLength;
    const body = new FormData();
    body.append("metadata", JSON.stringify({ request: plan.request, ...upload }));
    body.append("data", new Blob([ciphertext], { type: "application/octet-stream" }), "sealed.bin");
    url = attachmentEndpoint(context);
    init = { method: "POST", body };
  } else {
    if (recovery.data !== null) {
      throw new Error("Unexpected data on the saved attachment removal.");
    }
    url = attachmentEndpoint(context, plan.change.remove);
    init = { method: "DELETE", headers: { "Content-Type": "application/json" }, body: JSON.stringify(plan.request) };
  }
  if (!await stillAuthorized()) {
    throw new Error("The attachment write session ended.");
  }
  const response = await send(url, { ...init, credentials: "omit", cache: "no-store", redirect: "error" });
  const result = checkedReply(await responseJSON(response), context);
  const id = result.attachment;
  if (!valid(fileID, id) || result.revision === plan.request.revision) {
    throw new Error("The attachment receipt could not be verified.");
  }
  const entry = result.files.get(id);
  if ("upload" in plan.change) {
    const { upload } = plan.change;
    if (entry?.fileName !== upload.fileName || entry.key !== upload.key || entry.size !== String(size)) {
      throw new Error("The uploaded attachment receipt does not match.");
    }
    return { id, removed: false };
  }
  if (entry || id !== plan.change.remove) {
    throw new Error("The removed attachment receipt does not match.");
  }
  return { id, removed: true };
}

async function journal<T>(
  scope: string,
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  if (!valid(digest, scope)) {
    throw new Error("Invalid attachment recovery scope.");
  }
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const open = indexedDB.open("claviger-extension-attachment-recovery", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("pending");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
    open.onblocked = () => {
      reject(new Error("The attachment recovery store is busy."));
      open.onsuccess = () => open.result.close();
    };
  });
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = db.transaction("pending", mode, { durability: "strict" });
      const request = run(transaction.objectStore("pending"));
      transaction.oncomplete = () => resolve(request.result);
      transaction.onabort = () => reject(transaction.error ?? new Error("The attachment recovery store could not be updated."));
    });
  } finally {
    db.close();
  }
}

function checkedRecovery(value: unknown): AttachmentRecovery {
  const { id, sealed, data } = exact(value, ["id", "sealed", "data"]);
  if (!valid(operationID, id) || !valid(encryptedString, sealed) || sealed.length > 128 * 1024 ||
      (data !== null && (!(data instanceof Blob) || data.size < 65 || data.size > encryptedLimit))) {
    throw new Error("Invalid attachment recovery record.");
  }
  return { id, sealed, data: data instanceof Blob ? data : null };
}

export async function readAttachmentRecovery(scope: string): Promise<AttachmentRecovery | undefined> {
  const value: unknown = await journal(scope, "readonly", (store) => store.get(scope));
  return value === undefined ? undefined : checkedRecovery(value);
}

export async function retainAttachmentRecovery(scope: string, recovery: AttachmentRecovery): Promise<void> {
  await journal(scope, "readwrite", (store) => store.add(checkedRecovery(recovery), scope));
}

export async function clearAttachmentRecovery(scope: string, expected: string): Promise<void> {
  if (!valid(operationID, expected)) {
    throw new Error("Invalid attachment recovery operation.");
  }
  await journal(scope, "readwrite", (store) => {
    const request = store.get(scope);
    request.onsuccess = () => {
      if (request.result?.id === expected) {
        store.delete(scope);
      }
    };
    return request;
  });
}

export type AttachmentRecoveryStore = {
  read(scope: string): Promise<AttachmentRecovery | undefined>;
  retain(scope: string, recovery: AttachmentRecovery): Promise<void>;
  clear(scope: string, expected: string): Promise<void>;
};

export const indexedAttachmentRecovery: AttachmentRecoveryStore = {
  read: readAttachmentRecovery, retain: retainAttachmentRecovery, clear: clearAttachmentRecovery,
};

export function safariAttachmentRecovery(
  origin: string,
  send: (message: Record<string, unknown>) => Promise<unknown>,
): AttachmentRecoveryStore {
  async function request(scope: string, action: string, fields: Record<string, unknown> = {}) {
    return await send({ type: "attachment-recovery-v1", origin, scope, action, ...fields });
  }
  async function retain(scope: string, recovery: AttachmentRecovery) {
    const { id, sealed, data } = checkedRecovery(recovery);
    let ciphertext: string | null = null;
    if (data) {
      const bytes = new Uint8Array(await data.arrayBuffer());
      const parts: string[] = [];
      for (let start = 0; start < bytes.length; start += 8192) {
        parts.push(String.fromCharCode(...bytes.subarray(start, start + 8192)));
      }
      ciphertext = btoa(parts.join(""));
    }
    const response = exact(await request(scope, "retain", { id, sealed, ciphertext }), ["ok"]);
    if (response.ok !== true) throw new Error("Could not save Safari attachment recovery.");
  }
  return {
    async read(scope) {
      const { record } = exact(await request(scope, "read"), ["record"]);
      if (record !== null) {
        const { id, sealed, ciphertext } = exact(record, ["id", "sealed", "ciphertext"]);
        let data: Blob | null = null;
        if (typeof ciphertext === "string" && ciphertext.length <= 4 * Math.ceil(encryptedLimit / 3)) {
          data = new Blob([Uint8Array.from(atob(ciphertext), (character) => character.charCodeAt(0))]);
        } else if (ciphertext !== null) {
          throw new Error("Invalid Safari attachment recovery ciphertext.");
        }
        return checkedRecovery({ id, sealed, data });
      }
      const legacy = await indexedAttachmentRecovery.read(scope);
      if (legacy) {
        await retain(scope, legacy);
        await indexedAttachmentRecovery.clear(scope, legacy.id);
      }
      return legacy;
    },
    retain,
    async clear(scope, id) {
      await indexedAttachmentRecovery.clear(scope, id);
      const response = exact(await request(scope, "clear", { id }), ["ok"]);
      if (response.ok !== true) throw new Error("Could not clear Safari attachment recovery.");
    },
  };
}

export type AttachmentWriteSession = {
  context: AttachmentContext;
  cryptoAdapter: AttachmentPlanCrypto;
  send(url: URL, init: RequestInit): Promise<Response>;
  stillAuthorized(): Promise<boolean>;
  recoveryStore?: AttachmentRecoveryStore;
};

export async function applyAttachmentChange(
  session: AttachmentWriteSession,
  draft: AttachmentDraft | undefined,
): Promise<{ id: string; removed: boolean }> {
  const { context, cryptoAdapter, send, stillAuthorized, recoveryStore = indexedAttachmentRecovery } = session;
  const scope = await attachmentRecoveryScope(context);
  let recovery = await recoveryStore.read(scope);
  if (!await stillAuthorized()) {
    throw new Error("The attachment write session ended.");
  }
  if (draft) {
    if (recovery) {
      throw new Error("Retry or discard the saved attachment operation first.");
    }
    const before = await requestAttachmentRevision(context, send);
    recovery = await prepareAttachmentRecovery(context, before, draft, cryptoAdapter);
    if (!await stillAuthorized()) {
      throw new Error("The attachment write session ended.");
    }
    await recoveryStore.retain(scope, recovery);
  }
  if (!recovery) {
    throw new Error("There is no saved attachment operation.");
  }
  const receipt = await submitAttachmentRecovery(context, recovery, cryptoAdapter, send, stillAuthorized);
  await recoveryStore.clear(scope, recovery.id);
  return receipt;
}
