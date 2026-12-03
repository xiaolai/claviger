import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, pbkdf2Sync, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

process.umask(0o077);
const config = JSON.parse(readFileSync(process.argv[2], "utf8"));
const mode = process.argv[3];
assert(mode === undefined || mode === "--conditional");
const storageChecks = process.argv[4] === "--check-storage";
assert(process.argv[4] === undefined || (mode === "--conditional" && storageChecks));
const dataDir = join(dirname(process.argv[2]), "db");
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  endpoint.href === endpoint.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"));
assert.equal(process.env.NODE_EXTRA_CA_CERTS, config.certificate);

const wire = (object, key) => object?.[key] ?? object?.[key[0].toUpperCase() + key.slice(1)];
async function api(path, { body, token, method = body ? "POST" : "GET", status = 200, raw = false } = {}) {
  const headers = token ? { authorization: "Bearer " + token } : {};
  if (body && !(body instanceof FormData) && !(body instanceof URLSearchParams)) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(body);
  }
  const response = await fetch(new URL(path, endpoint), {
    method, body, headers, redirect: "error", signal: AbortSignal.timeout(10_000),
  });
  assert.equal(response.status, status, `Unexpected response for fixture ${method}`);
  if (!response.ok || raw) {
    await response.arrayBuffer();
    return null;
  }
  const data = await response.text();
  return data ? JSON.parse(data) : null;
}

const stage = mkdtempSync(join(tmpdir(), "claviger-attachment-seal."));
const env = {
  ...process.env,
  BITWARDENCLI_APPDATA_DIR: join(stage, "official-cli"),
  CLAVIGER_FIXTURE_PASSWORD: config.password,
};
delete env.BW_SESSION;
function bw(...args) {
  try {
    return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
      env, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    throw new Error("Official CLI fixture command failed: " + args.slice(0, 2).join(" "));
  }
}

try {
  const email = config.primaryEmail;
  const prelogin = await api("/identity/accounts/prelogin", { body: { email } });
  const iterations = wire(prelogin, "kdfIterations");
  assert.equal(wire(prelogin, "kdf"), 0);
  assert(Number.isInteger(iterations) && iterations >= 100_000 && iterations <= 1_000_000);
  const master = pbkdf2Sync(config.password, email, iterations, 32, "sha256");
  const hash = pbkdf2Sync(master, config.password, 1, 32, "sha256").toString("base64");
  master.fill(0);
  const login = await api("/identity/connect/token", { body: new URLSearchParams({
    grant_type: "password", client_id: "desktop", scope: "api offline_access", username: email,
    password: hash, deviceType: "7", deviceIdentifier: randomUUID(), deviceName: "Claviger attachment fixture",
  }) });
  const token = login.access_token;
  assert(typeof token === "string");
  const sync = await api("/api/sync", { token });
  const cipher = wire(sync, "ciphers").find(item =>
    wire(item, "key") && wire(item, "edit") === true && wire(item, "viewPassword") === true &&
    !wire(item, "organizationId") && !wire(item, "archivedDate") && !wire(item, "deletedDate"));
  assert(cipher, "Stock fixture needs an active personal item with an item key");
  const wrappedKey = wire(wire(sync, "profile"), "key");
  assert(typeof wrappedKey === "string");
  const itemID = wire(cipher, "id");
  assert.match(itemID, /^[a-f0-9-]{36}$/);
  const name = "Claviger attachment writer é.bin";
  const source = Buffer.from([0, 255, 9, 123, 126, 15, 10, 0, 252]);
  writeFileSync(join(stage, "input.json"), JSON.stringify({
    parameters: { salt: email, password: config.password, kdf: { type: 0, iterations }, wrappedKey },
    cipher, name,
  }));
  writeFileSync(join(stage, "source.bin"), source);
  try {
    execFileSync("scripts/build-native-sdk.sh", ["test"], {
      env: { ...process.env, CARGO_NET_OFFLINE: "true", CLAVIGER_ATTACHMENT_SEAL_FIXTURE: stage },
      stdio: ["ignore", "inherit", "inherit"], timeout: 180_000,
    });
  } finally {
    rmSync(join(stage, "input.json"), { force: true });
  }
  const metadata = JSON.parse(readFileSync(join(stage, "sealed.json"), "utf8"));
  const contents = readFileSync(join(stage, "sealed.bin"));
  assert(metadata.key.startsWith("2.") && metadata.fileName.startsWith("2."));
  assert.equal(contents[0], 2);
  assert.equal(metadata.fileSize, contents.length);
  const base = `/api/ciphers/${itemID}/attachment`;
  function multipart(extra) {
    const form = new FormData();
    if (extra) form.append("metadata", JSON.stringify(extra));
    form.append("data", new Blob([contents], { type: "application/octet-stream" }), "sealed.bin");
    return form;
  }
  async function stockUpload() {
    const result = await api(`${base}/v2`, { token, body: metadata });
    const id = wire(result, "attachmentId");
    assert.match(id, /^[a-f0-9]{20}$/);
    assert.equal(wire(result, "url"), `${base.slice(4)}/${id}`);
    await api(`${base}/${id}`, { token, body: multipart() });
    return id;
  }

  const conditional = `/api/ciphers/${itemID}/claviger-attachments-v1`;
  const fault = () => api("/fixture/fault/lost-attachment-response", { method: "POST", status: 204 });
  const request = snapshot => ({
    revision: snapshot.revision, encryptedByKeyId: snapshot.userKeyId, operation: randomUUID(),
  });
  const sealed = { fileName: metadata.fileName, key: metadata.key,
    sha256: createHash("sha256").update(contents).digest("hex") };
  const sqlite = sql => execFileSync("sqlite3", ["-batch", join(dataDir, "db.sqlite3"), sql], {
    encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "pipe"],
  }).trim();
  async function failAfterFileWrite(upload) {
    // Only this disposable database has the fixture trigger. SQLite aborts the
    // insert after the server has written and fsynced the encrypted file.
    sqlite(`CREATE TRIGGER claviger_attachment_fixture_abort BEFORE INSERT ON attachments
      WHEN EXISTS (SELECT 1 FROM claviger_attachment_gc WHERE file_id = NEW.id)
      BEGIN SELECT RAISE(ABORT, 'disposable attachment write fault'); END;`);
    try {
      await api(conditional, { token, body: multipart(upload), status: 400 });
    } finally {
      sqlite("DROP TRIGGER claviger_attachment_fixture_abort;");
    }
    const pending = sqlite(`SELECT file_id FROM claviger_attachment_operations
      WHERE operation = '${upload.request.operation}' AND result_revision IS NULL;`);
    assert.match(pending, /^[a-f0-9]{20}$/);
    assert(readFileSync(join(dataDir, "attachments", itemID, pending)).equals(contents));
    assert.equal(sqlite(`SELECT count(*) FROM attachments WHERE id = '${pending}';`), "0");
    assert.equal((await api(conditional, { token })).revision, upload.request.revision);
    return pending;
  }
  let attachmentID;
  let created;
  if (mode === "--conditional") {
    const flags = (await api("/api/config")).featureStates;
    assert.equal(flags["claviger-attachment-write"], true);
    const old = await api(conditional, { token });
    const stockID = await stockUpload();
    const afterStock = await api(conditional, { token });
    assert.notEqual(afterStock.revision, old.revision);
    assert(afterStock.cipher.attachments.some(item => item.id === stockID));
    await api(conditional, { token, body: multipart({ ...sealed, request: request(old) }), status: 409 });
    const upload = { ...sealed, request: request(afterStock) };
    await api(conditional, { token, body: multipart({ ...upload, sha256: "0".repeat(64) }), status: 400 });
    const pending = storageChecks ? await failAfterFileWrite(upload) : null;
    await fault();
    await assert.rejects(api(conditional, { token, body: multipart(upload) }), TypeError);
    const replies = await Promise.all([0, 1].map(() => api(conditional, { token, body: multipart(upload) })));
    assert.deepEqual(replies[0], replies[1]);
    created = replies[0];
    attachmentID = created.attachmentId;
    assert.match(attachmentID, /^[a-f0-9]{20}$/);
    if (pending) assert.equal(attachmentID, pending);
    assert.notEqual(created.revision, afterStock.revision);
    assert.equal(created.cipher.attachments.length, afterStock.cipher.attachments.length + 1);
    await api(conditional, { token, body: multipart({
      ...upload, request: { ...upload.request, revision: created.revision },
    }), status: 409 });
    await api(`${base}/${attachmentID.toUpperCase()}`, { token, body: multipart(), status: 409 });
  } else {
    attachmentID = await stockUpload();
  }

  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  const item = JSON.parse(bw("get", "item", itemID));
  assert.equal(item.attachments.find(({ id }) => id === attachmentID)?.fileName, name);
  const output = join(stage, "download.bin");
  bw("get", "attachment", attachmentID, "--itemid", itemID, "--output", output);
  assert(readFileSync(output).equals(source), "Official CLI attachment bytes differed");
  if (created) {
    const lookup = await api(`${base}/${attachmentID}`, { token });
    const url = new URL(wire(lookup, "url"));
    assert.equal(url.origin, endpoint.origin);
    assert.equal(url.pathname, `/attachments/${itemID}/${attachmentID}`);
    const signed = url.pathname + url.search;
    await api(signed, { raw: true });
    const removalPath = `${conditional}/${attachmentID}`;
    const removal = request(created);
    await fault();
    await assert.rejects(api(removalPath, { method: "DELETE", token, body: removal }), TypeError);
    const removed = await api(removalPath, { method: "DELETE", token, body: removal });
    assert.equal(removed.attachmentId, attachmentID);
    assert.notEqual(removed.revision, created.revision);
    assert(!removed.cipher.attachments.some(item => item.id === attachmentID));
    await api(signed, { status: 404 });
    if (storageChecks) {
      const removedFile = join(dataDir, "attachments", itemID, attachmentID);
      assert(!existsSync(removedFile));
      writeFileSync(removedFile, contents, { flag: "wx" });
      try {
        // Model removal committed while physical cleanup is still pending.
        await api(signed, { status: 404 });
      } finally {
        rmSync(removedFile);
      }
    }
    bw("sync", "--force");
    assert(!JSON.parse(bw("get", "item", itemID)).attachments?.some(item => item.id === attachmentID));
    if (storageChecks) {
      assert.equal(sqlite("SELECT count(*) FROM claviger_attachment_operations WHERE result_revision IS NOT NULL;"), "2");
      const abandoned = await failAfterFileWrite({ ...sealed, request: request(removed) });
      sqlite(`UPDATE claviger_attachment_gc SET collect_after = 0 WHERE file_id = '${abandoned}';`);
      console.log("A failed database commit kept durable bytes invisible. Exact retry reused the reservation. A second failed upload is staged for startup collection.");
    }
    console.log("Conditional upload and removal recovered dropped replies. Official Bitwarden CLI verified byte-exact readback and removal.");
  } else {
    console.log("Stock Vaultwarden accepted the sealed attachment. Official Bitwarden CLI decrypted its filename and exact bytes.");
  }
} finally {
  rmSync(stage, { force: true, recursive: true });
}
