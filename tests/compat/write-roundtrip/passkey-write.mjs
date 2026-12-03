import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { pbkdf2Sync, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [configPath, inputPath, receiptPath, mode] = process.argv.slice(2);
assert(configPath && inputPath && receiptPath && [undefined, "--replay", "--previous", "--stock"].includes(mode));
const config = JSON.parse(await readFile(configPath));
const input = JSON.parse(await readFile(inputPath));
const origin = new URL(config.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" && origin.port &&
  origin.href === origin.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"));
assert(process.env.NODE_EXTRA_CA_CERTS, "Pass the disposable fixture CA");

let token;
async function call(method, path, body) {
  const headers = token ? { Authorization: "Bearer " + token } : {};
  const form = body instanceof URLSearchParams;
  if (body && !form) headers["Content-Type"] = "application/json";
  const response = await fetch(new URL(path, origin), {
    method, headers, redirect: "error", signal: AbortSignal.timeout(10_000),
    body: !body || form ? body : JSON.stringify(body),
  });
  return { status: response.status, value: await response.json().catch(() => null) };
}

const email = config.primaryEmail;
const prelogin = await call("POST", "/identity/accounts/prelogin", { email });
assert.equal(prelogin.status, 200);
assert.equal(prelogin.value.kdf, 0);
const rounds = prelogin.value.kdfIterations;
assert(Number.isInteger(rounds) && rounds >= 100_000 && rounds <= 1_000_000);
const key = pbkdf2Sync(config.password, email, rounds, 32, "sha256");
const hash = pbkdf2Sync(key, config.password, 1, 32, "sha256").toString("base64");
key.fill(0);
const login = await call("POST", "/identity/connect/token", new URLSearchParams({
  grant_type: "password", client_id: "desktop", scope: "api offline_access", username: email,
  password: hash, deviceType: "7", deviceIdentifier: randomUUID(), deviceName: "Claviger passkey write fixture",
}));
assert.equal(login.status, 200);
token = login.value.access_token;
assert(token);

const editRoute = (id) => "/api/ciphers/" + id + "/claviger-edit-v1";
const createRoute = "/api/ciphers/claviger-create-v1";
const edit = (id, change) => call("PATCH", editRoute(id), change);
const create = (body) => call("POST", createRoute, body);
const sync = () => call("GET", "/api/sync");
const describe = await call("GET", "/api/config");
assert.equal(describe.status, 200);
assert.equal(describe.value.featureStates["claviger-passkey-write"] ?? false,
  mode !== "--previous" && mode !== "--stock");

function comparePasskey(actual, expected) {
  assert.equal(Date.parse(actual.creationDate), Date.parse(expected.creationDate));
  const { creationDate: _actualDate, ...actualEncrypted } = actual;
  const { creationDate: _expectedDate, ...expectedEncrypted } = expected;
  assert.deepEqual(actualEncrypted, expectedEncrypted);
}

async function checkOfficial(id, created) {
  const profile = await mkdtemp(join(tmpdir(), "claviger-passkey-write-cli-"));
  const env = {
    ...process.env, BITWARDENCLI_APPDATA_DIR: profile,
    NODE_EXTRA_CA_CERTS: config.certificate, CLAVIGER_FIXTURE_PASSWORD: config.password,
  };
  delete env.BW_SESSION;
  const bw = (...args) => {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    } catch {
      throw new Error(`Official passkey fixture CLI failed during ${args[0]}`);
    }
  };
  try {
    bw("config", "server", config.url);
    env.BW_SESSION = bw("login", email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    bw("sync", "--force");
    const records = [id, created].map((record) => JSON.parse(bw("get", "item", record)));
    const keys = records.map((record) => {
      assert.equal(record.type, 1);
      assert.equal(record.login.fido2Credentials.length, 1);
      const passkey = record.login.fido2Credentials[0];
      assert(passkey.keyValue && passkey.credentialId && passkey.userHandle);
      assert.equal(passkey.rpId, "localhost");
      assert.equal(passkey.keyCurve, "P-256");
      assert.equal(String(passkey.counter), "0");
      return passkey;
    });
    assert.notEqual(keys[0].credentialId, keys[1].credentialId);
    assert.equal(records[1].login.password ?? null, null);
    console.log("Official CLI decrypted both distinct passkeys.");
  } finally {
    try {
      if (env.BW_SESSION) bw("logout");
    } finally {
      await rm(profile, { recursive: true, force: true });
    }
  }
}

if (mode) {
  const record = JSON.parse(await readFile(receiptPath));
  const snapshot = await sync();
  assert.equal(snapshot.status, 200);
  assert.equal(snapshot.value.ciphers.length, record.count);
  for (const [id, expected] of [[input.append.id, input.append.passkey], [record.created, input.create.passkey]]) {
    const item = snapshot.value.ciphers.find((entry) => entry.id === id);
    assert.equal(item.login.fido2Credentials.length, 1);
    comparePasskey(item.login.fido2Credentials[0], expected);
  }
  const editRetry = await edit(input.append.id, record.append);
  const creationRetry = await create(record.create);
  if (mode === "--previous") {
    assert.equal(editRetry.status, 422);
    assert.equal(creationRetry.status, 422);
    console.log("The prior server read back both encrypted passkeys and rejected the new write shapes.");
  } else if (mode === "--stock") {
    assert([404, 422].includes(editRetry.status));
    assert([404, 422].includes(creationRetry.status));
    assert.deepEqual((await sync()).value.ciphers, snapshot.value.ciphers);
    console.log("Stock Vaultwarden read back both encrypted passkeys and refused the add-on routes.");
    await checkOfficial(input.append.id, record.created);
  } else {
    assert.equal(editRetry.status, 200);
    assert.equal(editRetry.value.revision, record.revision);
    assert.deepEqual(creationRetry, { status: 200, value: { id: record.created } });
    console.log("Edit and create returned the same receipts after restarting the server.");
    await checkOfficial(input.append.id, record.created);
  }
  process.exit(0);
}

const initial = await sync();
assert.equal(initial.status, 200);
const first = await call("GET", editRoute(input.append.id));
assert.equal(first.status, 200);
assert(!first.value.cipher.login.fido2Credentials?.length);

function change(revision, value) {
  return {
    revision: revision.revision, encryptedByKeyId: revision.userKeyId,
    operation: randomUUID(), change: value,
  };
}

const stale = change(first.value, { field: "addPasskey", value: input.append.passkey });
assert.equal((await edit(input.append.id, { ...stale, operation: undefined })).status, 422);
assert([400, 422].includes((await edit(input.append.id, {
  ...stale, change: { ...stale.change, value: { ...input.append.passkey, keyValue: "plaintext" } },
})).status));
assert.equal((await edit(input.append.id, { ...stale, encryptedByKeyId: randomUUID() })).status, 409);
const updated = await edit(input.append.id, change(first.value, { field: "favorite", value: !first.value.cipher.favorite }));
assert.equal(updated.status, 200);
assert.equal((await edit(input.append.id, stale)).status, 409);

const occupied = await call("GET", editRoute(input.occupied));
assert.equal(occupied.status, 200);
assert.equal((await edit(input.occupied, change(occupied.value, stale.change))).status, 409);
const note = initial.value.ciphers.find((cipher) => cipher.type === 2 && !cipher.organizationId);
assert(note);
const noteRevision = await call("GET", editRoute(note.id));
assert.equal(noteRevision.status, 200);
assert.equal((await edit(note.id, change(noteRevision.value, stale.change))).status, 409);

const append = change(updated.value, stale.change);
assert.equal((await call("POST", "/fixture/fault/lost-edit-response")).status, 204);
await assert.rejects(() => edit(input.append.id, append), /fetch failed/);
const editRetries = await Promise.all([edit(input.append.id, append), edit(input.append.id, append)]);
assert.equal(editRetries[0].status, 200);
assert.deepEqual(editRetries[1], editRetries[0]);
const edited = editRetries[0].value;
assert.equal(edited.cipher.login.fido2Credentials.length, 1);
comparePasskey(edited.cipher.login.fido2Credentials[0], input.append.passkey);
assert.deepEqual(
  { ...edited.cipher.login, fido2Credentials: [] },
  { ...updated.value.cipher.login, fido2Credentials: [] },
);
for (const property of ["name", "notes", "key", "folderId", "favorite", "reprompt", "fields", "attachments", "passwordHistory"]) {
  assert.deepEqual(edited.cipher[property], updated.value.cipher[property], property);
}
assert.equal((await edit(input.append.id, { ...append, operation: randomUUID(), revision: edited.revision })).status, 409);

const source = input.create;
const website = source.login.uris[0];
assert(typeof website.uriChecksum === "string");
const createDraft = {
  operation: randomUUID(), encryptedFor: initial.value.profile.id,
  encryptedByKeyId: edited.userKeyId, key: source.key, name: source.name,
  item: {
    type: "passkeyLogin", fields: {
      username: source.login.username,
      website: { uri: website.uri, uriChecksum: website.uriChecksum },
      passkey: source.passkey,
    },
  },
};
assert.equal((await create({ ...createDraft, encryptedFor: randomUUID() })).status, 422);
assert.equal((await create({
  ...createDraft, item: { ...createDraft.item, fields: { ...createDraft.item.fields, password: "surplus" } },
})).status, 422);
assert.equal((await call("POST", "/fixture/fault/lost-create-response")).status, 204);
await assert.rejects(() => create(createDraft), /fetch failed/);
const createRetries = await Promise.all([create(createDraft), create(createDraft)]);
assert.equal(createRetries[0].status, 200);
assert.deepEqual(createRetries[1], createRetries[0]);
const created = createRetries[0].value.id;
assert.equal((await create({ ...createDraft, name: input.append.name })).status, 409);

const final = await sync();
assert.equal(final.status, 200);
assert.equal(final.value.ciphers.length, initial.value.ciphers.length + 1);
const saved = final.value.ciphers.find((cipher) => cipher.id === created);
assert.equal(saved.type, 1);
assert.equal(saved.login.password ?? null, null);
comparePasskey(saved.login.fido2Credentials[0], source.passkey);
await writeFile(receiptPath, JSON.stringify({
  append, create: createDraft, created, revision: edited.revision, count: final.value.ciphers.length,
}), { mode: 0o600, flag: "wx" });
console.log("Passkey writes passed stale revision, occupied login, input validation, concurrent replay, and lost replies.");
