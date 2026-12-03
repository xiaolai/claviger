import assert from "node:assert/strict";
import { pbkdf2Sync, randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const [configPath, mode, receiptPath] = process.argv.slice(2);
assert(configPath && (mode === undefined || (["--record", "--verify", "--stock"].includes(mode) && receiptPath)));
const config = JSON.parse(await readFile(configPath));
const origin = new URL(config.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" &&
  origin.port && config.primaryEmail.endsWith("@claviger.invalid"));
assert(process.env.NODE_EXTRA_CA_CERTS, "Pass the disposable fixture CA");

let token;
async function api(method, path, body) {
  const headers = token ? { Authorization: "Bearer " + token } : {};
  if (body && !(body instanceof URLSearchParams)) headers["Content-Type"] = "application/json";
  const response = await fetch(new URL(path, origin), {
    method, headers, redirect: "error", signal: AbortSignal.timeout(10_000),
    body: body instanceof URLSearchParams || body === undefined ? body : JSON.stringify(body),
  });
  return { status: response.status, data: await response.json().catch(() => null) };
}

const email = config.primaryEmail;
const prelogin = await api("POST", "/identity/accounts/prelogin", { email });
assert.equal(prelogin.status, 200);
assert.equal(prelogin.data.kdf, 0);
const iterations = prelogin.data.kdfIterations;
assert(Number.isInteger(iterations) && iterations >= 100_000 && iterations <= 1_000_000);
const key = pbkdf2Sync(config.password, email, iterations, 32, "sha256");
const hash = pbkdf2Sync(key, config.password, 1, 32, "sha256").toString("base64");
key.fill(0);
const auth = await api("POST", "/identity/connect/token", new URLSearchParams({
  grant_type: "password", client_id: "desktop", scope: "api offline_access",
  username: email, password: hash, deviceType: "7", deviceIdentifier: randomUUID(),
  deviceName: "Claviger lifecycle receipt fixture",
}));
assert.equal(auth.status, 200);
token = auth.data.access_token;
assert(token);

const snapshot = await api("GET", "/api/sync");
assert.equal(snapshot.status, 200);
const item = snapshot.data.ciphers.find((row) => !row.organizationId && row.type === 2);
assert(item);
const path = "/api/ciphers/" + item.id + "/claviger-lifecycle-v1";
const mutate = (body) => api("PATCH", path, body);
if (mode === "--verify" || mode === "--stock") {
  const recorded = JSON.parse(await readFile(receiptPath));
  assert.equal(recorded.path, path);
  assert(item.archivedDate && !item.deletedDate);
  if (mode === "--stock") {
    assert([404, 422].includes((await mutate(recorded.archive)).status));
    console.log("Stock Vaultwarden synced the archived item and refused the patched route.");
    process.exit(0);
  }
  assert.deepEqual(await mutate(recorded.archive), recorded.result);
  assert.deepEqual(await api("GET", path), recorded.result);
  console.log("The identical lifecycle receipt returned after a full server restart.");
  process.exit(0);
}
const before = await api("GET", path);
assert.equal(before.status, 200);
assert.equal(before.data.state, "active");
const archive = {
  revision: before.data.revision, userKeyId: before.data.userKeyId,
  operation: randomUUID(), action: "archive",
};
assert.equal((await mutate({ ...archive, operation: "invalid" })).status, 400);
const [first, retry] = await Promise.all([mutate(archive), mutate(archive)]);
assert.equal(first.status, 200);
assert.equal(first.data.state, "archived");
assert.deepEqual(retry, first);
assert.equal((await mutate({ ...archive, action: "trash" })).status, 409);
assert.equal((await mutate({ ...archive, operation: randomUUID() })).status, 409);
assert.deepEqual(await api("GET", path), first);
if (mode === "--record") {
  await writeFile(receiptPath, JSON.stringify({ path, archive, result: first }), { mode: 0o600, flag: "wx" });
  console.log("Recorded an unchanged lifecycle receipt for the restart check.");
  process.exit(0);
}
const unarchive = await mutate({
  revision: first.data.revision, userKeyId: first.data.userKeyId, action: "unarchive",
});
assert.equal(unarchive.status, 200);
assert.equal(unarchive.data.state, "active");
assert.equal((await mutate(archive)).status, 409);
assert.deepEqual(await api("GET", path), unarchive);
console.log("Lifecycle receipts passed concurrent replay, invalid and conflicting operations, and legacy writes.");
