import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { pbkdf2Sync, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [configPath, mode, receiptPath] = process.argv.slice(2);
assert(configPath && (mode == null || mode === "--typed" || (["--record", "--replay", "--stock"].includes(mode) && receiptPath)));
const config = JSON.parse(await readFile(configPath));
const origin = new URL(config.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" &&
  origin.port && config.primaryEmail.endsWith("@claviger.invalid"));
assert(process.env.NODE_EXTRA_CA_CERTS, "Pass the disposable fixture CA");

async function api(method, path, token, body) {
  const options = { method, redirect: "error", signal: AbortSignal.timeout(10_000), headers: {} };
  if (token) options.headers.Authorization = "Bearer " + token;
  if (body instanceof URLSearchParams) {
    options.body = body;
  } else if (body) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(new URL(path, origin), options);
  const value = await response.json().catch(() => null);
  return { status: response.status, value };
}

const email = config.primaryEmail;
const prelogin = await api("POST", "/identity/accounts/prelogin", null, { email });
assert.equal(prelogin.status, 200);
assert.equal(prelogin.value.kdf, 0);
const iterations = prelogin.value.kdfIterations;
assert(Number.isInteger(iterations) && iterations >= 100_000 && iterations <= 1_000_000);
const key = pbkdf2Sync(config.password, email, iterations, 32, "sha256");
const hash = pbkdf2Sync(key, config.password, 1, 32, "sha256").toString("base64");
key.fill(0);
const auth = await api("POST", "/identity/connect/token", null, new URLSearchParams({
  grant_type: "password", client_id: "desktop", scope: "api offline_access", username: email,
  password: hash, deviceType: "7", deviceIdentifier: randomUUID(), deviceName: "Claviger create fixture",
}));
assert.equal(auth.status, 200);
const token = auth.value.access_token;
assert(token);
const sync = () => api("GET", "/api/sync", token);
const route = "/api/ciphers/claviger-create-v1";
const create = (body) => api("POST", route, token, body);
const snapshot = await sync();
assert.equal(snapshot.status, 200);
if (mode === "--replay" || mode === "--stock") {
  const receipt = JSON.parse(await readFile(receiptPath));
  const operations = receipt.operations ?? [receipt];
  assert(operations.length > 0);
  assert.equal(snapshot.value.ciphers.length, receipt.count);
  for (const { draft, id } of operations) {
    assert.equal(draft.encryptedFor, snapshot.value.profile.id);
    assert(!snapshot.value.ciphers.some((cipher) => cipher.id === id));
    const repeated = await create(draft);
    if (mode === "--stock") assert([404, 422].includes(repeated.status));
    else assert.deepEqual(repeated, { status: 200, value: { id } });
  }
  const afterRestart = await sync();
  assert.equal(afterRestart.status, 200);
  assert.equal(afterRestart.value.ciphers.length, receipt.count);
  assert(operations.every(({ id }) => !afterRestart.value.ciphers.some((cipher) => cipher.id === id)));
  console.log(mode === "--stock"
    ? "Stock Vaultwarden reopened the same SQLite vault, refused the add-on requests, and preserved the original item count."
    : "The recorded operations returned the same IDs after restart without resurrecting deleted items.");
  process.exit(0);
}
const source = snapshot.value.ciphers.find((cipher) => cipher.type === 1 && !cipher.organizationId && cipher.login?.password);
const alternate = snapshot.value.ciphers.find((cipher) => !cipher.organizationId && cipher.id !== source?.id);
assert(source && alternate);
const revision = await api("GET", "/api/ciphers/" + source.id + "/claviger-edit-v1", token);
assert.equal(revision.status, 200);

if (mode === "--typed") {
  const records = [
    { type: 2, kind: "secureNote", checked: ["notes"] },
    { type: 3, kind: "card", checked: ["cardholderName", "number", "expMonth", "expYear", "code"] },
    { type: 4, kind: "identity", checked: ["firstName", "lastName", "email"] },
  ].map(({ type, kind, checked }) => {
    const original = snapshot.value.ciphers.find((item) => item.type === type && !item.organizationId);
    assert(original);
    const fields = Object.fromEntries(
      Object.entries(type === 2 ? { notes: original.notes } : original[kind])
        .filter(([, value]) => typeof value === "string" && value.startsWith("2.")),
    );
    assert(checked.every((key) => key in fields));
    return {
      original, checked, kind, type,
      draft: {
        operation: randomUUID(), encryptedFor: snapshot.value.profile.id,
        encryptedByKeyId: revision.value.userKeyId, key: original.key,
        name: original.name, item: { type: kind, fields },
      },
    };
  });
  const sample = records[0].draft;
  assert.equal((await create({ ...sample, encryptedFor: randomUUID() })).status, 422);
  assert.equal((await create({ ...sample, item: { ...sample.item, fields: { notes: sample.item.fields.notes, extra: "2.invalid" } } })).status, 422);
  const clearText = await create({ ...sample, item: { ...sample.item, fields: { notes: "fixture plaintext" } } });
  assert([400, 422].includes(clearText.status));
  assert.equal((await sync()).value.ciphers.length, snapshot.value.ciphers.length);
  for (const record of records) {
    const receipts = await Promise.all(Array.from({ length: 6 }, () => create(record.draft)));
    assert.equal(receipts[0].status, 200);
    record.id = receipts[0].value.id;
    assert(record.id && record.id !== record.original.id);
    assert(receipts.every(({ status, value }) => status === 200 && value?.id === record.id));
  }
  const conflict = await create({ ...records[1].draft, operation: records[0].draft.operation });
  assert.equal(conflict.status, 409);
  const after = await sync();
  assert.equal(after.value.ciphers.length, snapshot.value.ciphers.length + records.length);
  for (const { id, draft, kind, type } of records) {
    const cipher = after.value.ciphers.find((item) => item.id === id);
    assert(cipher && !cipher.organizationId && cipher.type === type && cipher.name === draft.name);
    for (const [key, value] of Object.entries(draft.item.fields)) {
      assert.equal((type === 2 ? cipher : cipher[kind])[key], value);
    }
  }
  const profile = await mkdtemp(join(tmpdir(), "claviger-typed-create-cli."));
  const env = {
    ...process.env, BITWARDENCLI_APPDATA_DIR: profile,
    CLAVIGER_FIXTURE_PASSWORD: config.password,
  };
  delete env.BW_SESSION;
  const bw = (...args) => {
    const result = spawnSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
      env, encoding: "utf8", timeout: 45_000,
    });
    assert.equal(result.status, 0, `Official CLI command failed: ${args.slice(0, 2).join(" ")}`);
    return result.stdout.trim();
  };
  try {
    bw("config", "server", origin.origin);
    env.BW_SESSION = bw("login", email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    for (const { id, original, kind, checked, type } of records) {
      const source = JSON.parse(bw("get", "item", original.id));
      const saved = JSON.parse(bw("get", "item", id));
      assert.equal(saved.type, type);
      assert(source.name && saved.name === source.name);
      const oldFields = type === 2 ? source : source[kind];
      const savedFields = type === 2 ? saved : saved[kind];
      for (const key of checked) {
        assert(typeof oldFields[key] === "string" && oldFields[key]);
        assert.equal(savedFields[key], oldFields[key]);
      }
    }
  } finally {
    try { if (env.BW_SESSION) bw("logout"); }
    finally { await rm(profile, { force: true, recursive: true }); }
  }
  for (const { id, draft } of records) {
    assert([200, 204].includes((await api("DELETE", "/api/ciphers/" + id, token)).status));
    assert.deepEqual(await create(draft), { status: 200, value: { id } });
  }
  assert.equal((await sync()).value.ciphers.length, snapshot.value.ciphers.length);
  if (receiptPath) {
    const operations = records.map(({ id, draft }) => ({ id, draft }));
    await writeFile(receiptPath, JSON.stringify({ count: snapshot.value.ciphers.length, operations }),
      { flag: "wx", mode: 0o600 });
  }
  console.log("Three types produced one record per operation under concurrent replay. The official CLI decrypted all three. Exact replays after deletion did not resurrect them.");
  process.exit(0);
}

const draft = {
  operation: randomUUID(),
  encryptedFor: snapshot.value.profile.id,
  encryptedByKeyId: revision.value.userKeyId,
  key: source.key,
  name: source.name,
  username: source.login.username,
  password: source.login.password,
};
assert.equal((await create({ ...draft, encryptedFor: randomUUID() })).status, 422);
const responses = await Promise.all(Array.from({ length: 8 }, () => create(draft)));
const first = responses[0];
assert.equal(first.status, 200);
assert(responses.every(({ status, value }) => status === 200 && value?.id === first.value.id));
assert.equal((await create({ ...draft, name: alternate.name })).status, 409);

const id = first.value.id;
const added = await sync();
assert.equal(added.status, 200);
assert.equal(added.value.ciphers.length, snapshot.value.ciphers.length + 1);
const item = added.value.ciphers.find((candidate) => candidate.id === id);
assert(item?.name === source.name && item.key === source.key && item.login.password === source.login.password);
const before = await api("GET", "/api/accounts/revision-date", token);
assert.equal((await create(draft)).value.id, id);
const after = await api("GET", "/api/accounts/revision-date", token);
assert.deepEqual(before, after, "An exact replay must not advance the user's revision");

const removed = await api("DELETE", "/api/ciphers/" + id, token);
assert([200, 204].includes(removed.status));
const replay = await create(draft);
assert.deepEqual(replay, first);
const final = await sync();
assert.equal(final.status, 200);
assert.equal(final.value.ciphers.length, snapshot.value.ciphers.length);
assert(!final.value.ciphers.some((item) => item.id === id), "A replay must not resurrect a deleted login");
if (mode === "--record") {
  await writeFile(receiptPath, JSON.stringify({ draft, id, count: final.value.ciphers.length }),
    { flag: "wx", mode: 0o600 });
}
console.log("Eight concurrent authenticated creates returned one ID. A changed request was refused, exact replay kept the revision, and replay after permanent deletion did not resurrect the item.");
