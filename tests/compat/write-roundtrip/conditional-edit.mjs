import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, pbkdf2Sync, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [configPath, mode, receiptPath] = process.argv.slice(2);
assert(configPath && (mode == null || ["--rollback-readback", "--metadata", "--lifecycle", "--edit-receipts", "--password-change"].includes(mode) ||
  (receiptPath && ["--preservation", "--metadata-rollback", "--metadata-reinstall", "--lifecycle-rollback", "--lifecycle-reinstall",
    "--edit-receipt-rollback", "--edit-receipt-reinstall", "--password-change-rollback",
    "--password-change-reinstall"].includes(mode))),
  "Pass a disposable fixture config and an optional verification mode.");
const compareOwners = mode == null || mode === "--preservation";
const config = JSON.parse(readFileSync(configPath, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  endpoint.href === endpoint.origin + "/" && [config.primaryEmail, ...(compareOwners ? [config.mfaEmail] : [])].every(
    email => email.endsWith("@claviger.invalid")));
const ca = readFileSync(config.certificate);

function api(method, path, { token, body, form = false } = {}) {
  return new Promise((resolve, reject) => {
    const data = body == null ? null : form ? new URLSearchParams(body).toString() : JSON.stringify(body);
    const headers = {};
    if (token) headers.authorization = "Bearer " + token;
    if (data != null) {
      headers["content-type"] = form ? "application/x-www-form-urlencoded" : "application/json";
      headers["content-length"] = Buffer.byteLength(data);
    }
    const req = request(new URL(path, endpoint), { method, ca, headers, timeout: 10_000 }, response => {
      let raw = "";
      response.setEncoding("utf8");
      response.on("data", chunk => { raw += chunk; });
      response.on("error", reject);
      response.on("end", () => {
        let value;
        try { value = JSON.parse(raw); } catch { value = null; }
        resolve({ status: response.statusCode, value });
      });
    });
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("Fixture request timed out")));
    req.end(data);
  });
}

async function signIn(email) {
  const prelogin = await api("POST", "/identity/accounts/prelogin", { body: { email } });
  assert.equal(prelogin.status, 200);
  assert.equal(prelogin.value.kdf, 0, "The edit fixture uses PBKDF2");
  const iterations = prelogin.value.kdfIterations;
  assert(Number.isInteger(iterations) && iterations >= 100_000 && iterations <= 1_000_000);
  const key = pbkdf2Sync(config.password, email, iterations, 32, "sha256");
  const hash = pbkdf2Sync(key, config.password, 1, 32, "sha256").toString("base64");
  key.fill(0);
  const login = await api("POST", "/identity/connect/token", { form: true, body: {
    grant_type: "password", client_id: "desktop", scope: "api offline_access", username: email,
    password: hash, deviceType: "7", deviceIdentifier: randomUUID(), deviceName: "Claviger edit fixture",
  } });
  assert.equal(login.status, 200);
  assert(typeof login.value.access_token === "string");
  return login.value.access_token;
}

const profile = mkdtempSync(join(tmpdir(), "claviger-edit-cli."));
const env = {
  ...process.env,
  BITWARDENCLI_APPDATA_DIR: profile,
  NODE_EXTRA_CA_CERTS: config.certificate,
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

fixture: try {
  const token = await signIn(config.primaryEmail);
  const outsider = compareOwners ? await signIn(config.mfaEmail) : null;
  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  const items = JSON.parse(bw("list", "items"));
  if (mode === "--password-change-rollback" || mode === "--password-change-reinstall") {
    const expected = JSON.parse(readFileSync(receiptPath, "utf8"));
    const features = await api("GET", "/api/config");
    const reinstall = mode === "--password-change-reinstall";
    assert.equal(features.value.featureStates["claviger-password-change"], reinstall ? true : undefined);
    const route = `/api/ciphers/${expected.id}/claviger-edit-v1`;
    const current = await api("GET", route, { token });
    let login = items.find(({ id }) => id === expected.id);
    if (reinstall) {
      assert.equal(current.status, 200);
      assert.equal(current.value.revision, expected.receiptRevision);
      assert.equal(current.value.editReceipt, true);
      assert.equal(expected.request?.change?.field, "changePassword");
      const replay = await api("PATCH", route, { token, body: expected.request });
      assert.equal(replay.status, 200);
      assert.equal(replay.value.revision, expected.receiptRevision);
      bw("sync", "--force");
      login = JSON.parse(bw("get", "item", expected.id));
    } else {
      assert.equal(current.status, 404);
    }
    assert(login?.login?.password && login.passwordHistory.length === 5);
    const hash = (value) => createHash("sha256").update(value).digest("hex");
    assert.equal(hash(login.login.password), expected.replacementHash);
    assert.equal(hash(JSON.stringify(login.passwordHistory)), expected.historyHash);
    assert.equal(Date.parse(login.login.passwordRevisionDate), expected.revised);
    console.log(reinstall
      ? "The reinstalled writer replayed the original receipt. The official CLI verified the same password, revision date and five history entries."
      : "Stock Vaultwarden and the official CLI retained the changed password, revision date and all five history entries.");
    break fixture;
  }
  if (mode === "--password-change") {
    const features = await api("GET", "/api/config");
    assert.equal(features.value.featureStates["claviger-password-change"], true);
    const fixtureLogin = items.find(({ name }) => name === "Claviger protected fixture");
    const note = items.find(({ name }) => name === "Claviger secure note fixture");
    assert(fixtureLogin?.login?.password && fixtureLogin.login.username && note?.id);
    let login = fixtureLogin;
    for (let index = 0; index < 5; index++) {
      const draft = { ...login, login: { ...login.login, password: `synthetic history slot ${index}` } };
      const input = Buffer.from(JSON.stringify(draft)).toString("base64");
      login = JSON.parse(bw("edit", "item", login.id, input));
    }
    assert.equal(login.passwordHistory.length, 5);
    const editRoute = (id) => `/api/ciphers/${id}/claviger-edit-v1`;
    const before = await api("GET", editRoute(login.id), { token });
    assert.equal(before.status, 200);
    assert.equal(before.value.editReceipt, true);
    // Both fields use this fixture item's encryption key. Use different existing
    // ciphertext so CLI readback can independently check the plaintext replacement.
    const replacement = before.value.cipher.name;
    assert(replacement.startsWith("2.") && replacement !== before.value.cipher.login.password);
    const body = {
      revision: before.value.revision,
      encryptedByKeyId: before.value.userKeyId,
      change: { field: "changePassword", value: replacement },
    };
    const update = (payload, id = login.id) => api("PATCH", editRoute(id), { token, body: payload });
    assert.equal((await update(body)).status, 422);
    assert.equal((await update({ ...body, operation: randomUUID(),
      change: { field: "changePassword", value: "synthetic plaintext" } })).status, 400);
    const noteRevision = await api("GET", editRoute(note.id), { token });
    assert.equal(noteRevision.status, 200);
    assert.equal((await update({ ...body, revision: noteRevision.value.revision, operation: randomUUID() }, note.id)).status, 409);
    body.operation = randomUUID();
    const [committed, replay] = await Promise.all([update(body), update(body)]);
    assert.equal(committed.status, 200);
    assert.equal(replay.status, 200);
    assert.equal(replay.value.revision, committed.value.revision);
    assert.notEqual(before.value.revision, committed.value.revision);
    const nextPassword = { field: "changePassword", value: before.value.cipher.login.username };
    assert.equal((await update({ ...body, change: nextPassword })).status, 409);
    assert.equal((await update({ ...body, operation: randomUUID(), change: nextPassword })).status, 409);
    assert.equal((await update({ ...body, revision: committed.value.revision,
      operation: randomUUID() })).status, 422);
    bw("sync", "--force");
    const saved = JSON.parse(bw("get", "item", login.id));
    const { password, passwordRevisionDate, ...savedFields } = saved.login;
    const { password: previous, passwordRevisionDate: previousDate, ...previousFields } = login.login;
    assert.equal(password, login.name);
    assert(Number.isFinite(Date.parse(passwordRevisionDate)) && passwordRevisionDate !== previousDate);
    assert.deepEqual(savedFields, previousFields);
    assert.equal(saved.passwordHistory[0].password, previous);
    assert.equal(Date.parse(saved.passwordHistory[0].lastUsedDate), Date.parse(passwordRevisionDate));
    assert.deepEqual(saved.passwordHistory.slice(1), (login.passwordHistory ?? []).slice(0, 4));
    for (const field of ["name", "notes", "fields", "folderId", "favorite", "reprompt"]) {
      assert.deepEqual(saved[field], login[field]);
    }
    assert.deepEqual(saved.attachments?.map(({ id, fileName, size }) => [id, fileName, size]),
      login.attachments?.map(({ id, fileName, size }) => [id, fileName, size]));
    if (receiptPath) {
      const hash = (value) => createHash("sha256").update(value).digest("hex");
      writeFileSync(receiptPath, JSON.stringify({ id: login.id, replacementHash: hash(password),
        historyHash: hash(JSON.stringify(saved.passwordHistory)), revised: Date.parse(passwordRevisionDate),
        receiptRevision: committed.value.revision, request: body }) + "\n",
      { flag: "wx", mode: 0o600 });
    }
    console.log("One protected password change and its receipt committed. The official CLI verified the replacement, previous password history, and preserved item fields.");
    break fixture;
  }
  if (mode === "--edit-receipts") {
    const item = items.find(({ name }) => name === "Claviger protected fixture");
    const folder = JSON.parse(bw("list", "folders")).find(({ name }) => name === "Claviger folder fixture");
    assert(item?.id && folder?.id);
    const path = `/api/ciphers/${item.id}/claviger-edit-v1`;
    const before = await api("GET", path, { token });
    assert.equal(before.status, 200);
    assert.equal(before.value.editReceipt, true);
    const body = {
      revision: before.value.revision,
      encryptedByKeyId: before.value.userKeyId,
      change: { field: "moveFolder", value: folder.id },
      operation: randomUUID(),
    };
    const patch = (body) => api("PATCH", path, { token, body });
    const [first, duplicate] = await Promise.all([patch(body), patch(body)]);
    assert.equal(first.status, 200);
    assert.equal(duplicate.status, 200);
    assert.equal(first.value.revision, duplicate.value.revision);
    assert.notEqual(first.value.revision, before.value.revision);
    assert.equal(first.value.cipher.folderId, folder.id);
    assert.equal((await patch({ ...body, change: { field: "removeFolder" } })).status, 409);
    const newer = await patch({
      revision: first.value.revision,
      encryptedByKeyId: before.value.userKeyId,
      change: { field: "favorite", value: !item.favorite },
    });
    assert.equal(newer.status, 200);
    assert.notEqual(newer.value.revision, first.value.revision);
    assert.equal((await patch(body)).status, 409);
    assert.equal((await patch({ ...body, operation: "not-a-uuid" })).status, 400);
    const final = await api("GET", path, { token });
    assert.equal(final.value.revision, newer.value.revision);
    bw("sync", "--force");
    const saved = JSON.parse(bw("get", "item", item.id));
    assert(saved.folderId === folder.id && saved.favorite === !item.favorite);
    assert.deepEqual(saved.login, item.login);
    if (receiptPath) {
      const latest = {
        revision: newer.value.revision,
        encryptedByKeyId: newer.value.userKeyId,
        change: { field: "removeFolder" },
        operation: randomUUID(),
      };
      const applied = await patch(latest);
      assert.equal(applied.status, 200);
      assert.equal(applied.value.cipher.folderId, null);
      writeFileSync(receiptPath, JSON.stringify({
        id: item.id, body: latest, revision: applied.value.revision, favorite: saved.favorite,
      }) + "\n", { flag: "wx", mode: 0o600 });
    }
    console.log("Concurrent identical edit requests shared one revision. Changed bodies, superseded receipts and malformed operation IDs were refused. The legacy request and official CLI readback succeeded.");
    break fixture;
  }
  if (mode === "--edit-receipt-rollback" || mode === "--edit-receipt-reinstall") {
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    const item = items.find(({ id }) => id === receipt.id);
    assert(item && item.favorite === receipt.favorite && (item.folderId ?? null) === null);
    const path = `/api/ciphers/${receipt.id}/claviger-edit-v1`;
    const current = await api("GET", path, { token });
    if (mode === "--edit-receipt-rollback") {
      assert.equal(current.status, 404);
      console.log("Stock Vaultwarden decrypted the same item and metadata after the edit receipt server stopped.");
    } else {
      assert.equal(current.status, 200);
      assert.equal(current.value.revision, receipt.revision);
      const replay = await api("PATCH", path, { token, body: receipt.body });
      assert.equal(replay.status, 200);
      assert.equal(replay.value.revision, receipt.revision);
      console.log("The reinstalled server returned the durable edit receipt and original revision.");
    }
    break fixture;
  }
  if (mode === "--lifecycle-rollback" || mode === "--lifecycle-reinstall") {
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    const path = "/api/ciphers/" + receipt.id;
    const lifecycle = path + "/claviger-lifecycle-v1";
    const cipher = await api("GET", path, { token });
    assert.equal(cipher.status, 200);
    assert.equal(cipher.value.deletedDate, receipt.deletedDate);
    assert.equal(cipher.value.archivedDate, receipt.archivedDate);
    const state = await api("GET", lifecycle, { token });
    if (mode === "--lifecycle-rollback") {
      assert.equal(state.status, 404);
      console.log("Stock Vaultwarden retained Trash and Archive state from the conditional writer.");
    } else {
      assert.equal(state.status, 200);
      assert.equal(state.value.state, "trash");
      assert.equal(state.value.revision, receipt.revision);
      for (const [action, expected] of [["restore", "archived"], ["unarchive", "active"]]) {
        const current = await api("GET", lifecycle, { token });
        const result = await api("PATCH", lifecycle, { token, body: {
          revision: current.value.revision, userKeyId: current.value.userKeyId, action,
        } });
        assert.equal(result.status, 200);
        assert.equal(result.value.state, expected);
      }
      bw("sync", "--force");
      const recovered = JSON.parse(bw("get", "item", receipt.id));
      assert.equal(recovered.name, receipt.name);
      assert.equal(recovered.folderId, receipt.folderId);
      assert.equal(recovered.favorite, receipt.favorite);
      console.log("The reinstalled writer restored the original record with official CLI readback.");
    }
    break fixture;
  }
  if (mode === "--metadata-rollback" || mode === "--metadata-reinstall") {
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    const item = items.find((candidate) => candidate.id === receipt.id);
    assert(item);
    assert.equal(item.name, receipt.name);
    assert.equal(item.favorite, receipt.favorite);
    assert.equal(item.folderId ?? null, receipt.folderId);
    const response = await api("GET", "/api/ciphers/" + item.id + "/claviger-edit-v1", { token });
    if (mode === "--metadata-rollback") {
      assert.equal(response.status, 404);
      console.log("Stock Vaultwarden reopened the changed folder and favorite state with official CLI readback.");
    } else {
      assert.equal(response.status, 200);
      assert.equal(response.value.metadataEdit, true);
      assert.equal(response.value.revision, receipt.revision);
      console.log("The metadata writer reopened the same edited item and revision after reinstall.");
    }
    break fixture;
  }
  const target = items.find(item => item.type === 1 && item.folderId);
  assert(target?.id && target.folderId, "Expected the synthetic login with folder membership");
  const attachmentPath = join(profile, "claviger-edit-proof.txt");
  const attachmentContents = "Claviger synthetic attachment preserved during conditional edit.";
  const nextName = "Claviger conditional edit contender";
  const nextNotes = "Claviger conditional note contender";
  const path = "/api/ciphers/" + target.id + "/claviger-edit-v1";

  if (mode === "--lifecycle") {
    const life = "/api/ciphers/" + target.id + "/claviger-lifecycle-v1";
    const cipherPath = "/api/ciphers/" + target.id;
    const read = async () => {
      const response = await api("GET", life, { token });
      assert.equal(response.status, 200);
      assert.equal(response.value.id, target.id);
      assert.deepEqual(Object.keys(response.value).sort(), ["id", "revision", "state", "userKeyId"]);
      assert.match(response.value.revision, /^[a-f0-9]{64}$/);
      return response.value;
    };
    const send = (base, action, key = base.userKeyId) => api("PATCH", life, { token, body: {
      revision: base.revision, userKeyId: key, action,
    } });
    const change = async (base, action, state) => {
      const result = await send(base, action);
      assert.equal(result.status, 200);
      assert.equal(result.value.state, state);
      assert.notEqual(result.value.revision, base.revision);
      return result.value;
    };
    const initial = await read();
    assert.equal(initial.state, "active");
    assert.equal((await send(initial, "restore")).status, 409);
    assert.equal((await send(initial, "purge")).status, 422);
    assert.equal((await send(initial, "archive", randomUUID())).status, 409);
    assert.deepEqual(await read(), initial);
    const sync = await api("GET", "/api/sync", { token });
    assert.equal(sync.status, 200);
    const shared = sync.value.ciphers.find((item) => item.organizationId);
    if (shared) {
      const otherPath = "/api/ciphers/" + shared.id + "/claviger-lifecycle-v1";
      assert.equal((await api("GET", otherPath, { token })).status, 404);
      assert.equal((await api("PATCH", otherPath, { token, body: {
        revision: initial.revision, userKeyId: initial.userKeyId, action: "archive",
      } })).status, 404);
    }
    const edit = await api("GET", path, { token });
    assert.equal(edit.status, 200);
    const contenders = await Promise.all([send(initial, "archive"), send(initial, "archive")]);
    assert.deepEqual(contenders.map(({ status }) => status).sort((a, b) => a - b), [200, 409]);
    const archived = contenders.find(({ status }) => status === 200).value;
    assert.equal(archived.state, "archived");
    assert.equal((await api("GET", path, { token })).status, 404);
    const staleEdit = await api("PATCH", path, { token, body: {
      revision: edit.value.revision, encryptedByKeyId: edit.value.userKeyId, change: { field: "clearNotes" },
    } });
    assert.equal(staleEdit.status, 409);
    const stockStale = await api("PUT", cipherPath, { token, body: {
      ...edit.value.cipher, encryptedFor: sync.value.profile.id, lastKnownRevisionDate: edit.value.cipher.revisionDate,
    } });
    assert.equal(stockStale.status, 409);
    const trash = await change(archived, "trash", "trash");
    const moved = await api("GET", cipherPath, { token });
    assert.equal(moved.status, 200);
    assert(moved.value.deletedDate && moved.value.archivedDate);
    assert.equal((await send(trash, "unarchive")).status, 409);
    const restored = await change(trash, "restore", "archived");
    const active = await change(restored, "unarchive", "active");
    assert.equal((await api("PUT", cipherPath + "/archive", { token })).status, 200);
    const stockArchived = await read();
    assert.equal(stockArchived.state, "archived");
    assert.notEqual(stockArchived.revision, active.revision);
    assert.equal((await send(active, "trash")).status, 409);
    const unarchived = await change(stockArchived, "unarchive", "active");
    const trashedActive = await change(unarchived, "trash", "trash");
    assert.equal((await api("PUT", cipherPath + "/restore", { token })).status, 200);
    assert.equal((await read()).state, "active");
    assert.equal((await send(trashedActive, "restore")).status, 409);
    bw("sync", "--force");
    const final = JSON.parse(bw("get", "item", target.id));
    for (const field of ["name", "notes", "favorite", "folderId", "reprompt", "login"]) {
      assert.deepEqual(final[field], target[field]);
    }
    if (receiptPath) {
      const archived = await change(await read(), "archive", "archived");
      const trashed = await change(archived, "trash", "trash");
      const record = await api("GET", cipherPath, { token });
      assert.equal(record.status, 200);
      const { deletedDate, archivedDate } = record.value;
      assert(deletedDate && archivedDate);
      writeFileSync(receiptPath, JSON.stringify({
        id: target.id, name: target.name, folderId: target.folderId, favorite: target.favorite,
        revision: trashed.revision, deletedDate, archivedDate,
      }), { flag: "wx", mode: 0o600 });
    }
    console.log("Archive, trash and both restoration paths passed, including one racing winner, stale stock and Claviger writes, and official CLI readback.");
    break fixture;
  }

  if (mode === "--metadata") {
    const read = async () => {
      const response = await api("GET", path, { token });
      assert.equal(response.status, 200);
      assert.equal(response.value.metadataEdit, true);
      return response.value;
    };
    const change = (base, change) => api("PATCH", path, { token, body: {
      revision: base.revision, encryptedByKeyId: base.userKeyId, change,
    } });
    const initial = await read();
    assert.equal(initial.cipher.folderId, target.folderId);
    assert.equal(initial.cipher.favorite, target.favorite);
    const favorite = await change(initial, { field: "favorite", value: !target.favorite });
    assert.equal(favorite.status, 200);
    assert.equal(favorite.value.cipher.favorite, !target.favorite);
    assert.notEqual(favorite.value.revision, initial.revision);
    const account = await api("GET", "/api/accounts/profile", { token });
    assert.equal(account.status, 200);
    const staleStock = await api("PUT", "/api/ciphers/" + target.id, { token, body: {
      ...initial.cipher, encryptedFor: account.value.id, lastKnownRevisionDate: initial.cipher.revisionDate,
    } });
    assert.equal(staleStock.status, 409);
    const removed = await change(favorite.value, { field: "removeFolder" });
    assert.equal(removed.status, 200);
    assert.equal(removed.value.cipher.folderId, null);
    const stockMove = await api("PUT", "/api/ciphers/move", { token, body: {
      folderId: target.folderId, ids: [target.id],
    } });
    assert([200, 204].includes(stockMove.status));
    const moved = await read();
    assert.equal(moved.cipher.folderId, target.folderId);
    assert.notEqual(moved.revision, removed.value.revision);
    assert.equal((await change(removed.value, { field: "favorite", value: target.favorite })).status, 409);
    assert.equal((await change(moved, { field: "moveFolder", value: randomUUID() })).status, 404);
    assert.equal((await read()).revision, moved.revision);

    const candidates = [{ field: "removeFolder" }, { field: "favorite", value: target.favorite }];
    const outcomes = await Promise.all(candidates.map((operation) => change(moved, operation)));
    assert.deepEqual(outcomes.map(({ status }) => status).sort((a, b) => a - b), [200, 409]);
    const committed = outcomes.find(({ status }) => status === 200).value;
    bw("sync", "--force");
    const reopened = JSON.parse(bw("get", "item", target.id));
    assert.equal(reopened.folderId ?? null, committed.cipher.folderId);
    assert.equal(reopened.favorite, committed.cipher.favorite);
    assert.equal(reopened.name, target.name);
    assert.deepEqual(reopened.login, target.login);
    const restored = await change(committed, { field: "moveFolder", value: target.folderId });
    assert.equal(restored.status, 200);
    assert.equal(restored.value.cipher.folderId, target.folderId);
    if (receiptPath) {
      const unfiled = await change(restored.value, { field: "removeFolder" });
      assert.equal(unfiled.status, 200);
      const saved = await change(unfiled.value, { field: "favorite", value: !target.favorite });
      assert.equal(saved.status, 200);
      assert.equal(saved.value.cipher.folderId, null);
      assert.equal(saved.value.cipher.favorite, !target.favorite);
      writeFileSync(receiptPath, JSON.stringify({
        id: target.id, name: target.name, revision: saved.value.revision,
        folderId: null, favorite: !target.favorite,
      }), { flag: "wx", mode: 0o600 });
    } else {
      const reset = await change(restored.value, { field: "favorite", value: target.favorite });
      assert.equal(reset.status, 200);
    }
    console.log("The metadata fixture rejected stale writes in both directions, refused a missing folder, committed one racing mutation, and matched the official CLI.");
    break fixture;
  }

  function preservedFields(item) {
    assert(Array.isArray(item.login.fido2Credentials) && item.login.fido2Credentials.length > 0,
      "The official CLI must decrypt the fixture passkey");
    return createHash("sha256").update(JSON.stringify({
      passkeys: item.login.fido2Credentials, fields: item.fields, username: item.login.username,
      password: item.login.password, uris: item.login.uris, totp: item.login.totp,
    })).digest("hex");
  }

  function assertOfficialReadback(expected) {
    bw("sync");
    const reopened = JSON.parse(bw("get", "item", target.id));
    assert.equal(reopened.name, nextNotes);
    assert.equal(reopened.notes, nextName);
    assert(reopened.folderId === target.folderId);
    const attachment = reopened.attachments.find(entry => entry.fileName === "claviger-edit-proof.txt");
    assert(attachment);
    const output = join(profile, "readback.txt");
    bw("get", "attachment", attachment.id, "--itemid", target.id, "--output", output);
    assert.equal(readFileSync(output, "utf8"), attachmentContents);
    if (expected) {
      assert.equal(attachment.id, expected.attachmentId);
      assert.equal(preservedFields(reopened), expected.fieldsDigest);
    }
    return { attachmentId: attachment.id };
  }

  if (mode === "--rollback-readback") {
    assert.equal((await api("GET", path, { token })).status, 404);
    assertOfficialReadback(receiptPath ? JSON.parse(readFileSync(receiptPath, "utf8")) : undefined);
    console.log(receiptPath
      ? "Stock Vaultwarden preserved the passkey, custom fields, attachment identity and decrypted attachment contents."
      : "Stock Vaultwarden reopened the edited item and attachment without the conditional route.");
  } else {
    await exerciseConditionalEdits();
  }

  async function exerciseConditionalEdits() {
    writeFileSync(attachmentPath, attachmentContents, { mode: 0o600 });
    if (!target.attachments?.some(entry => entry.fileName === "claviger-edit-proof.txt")) {
      bw("create", "attachment", "--file", attachmentPath, "--itemid", target.id);
    }

    async function read() {
      const response = await api("GET", path, { token });
      assert.equal(response.status, 200);
      assert.match(response.value.revision, /^[a-f0-9]{64}$/);
      return response.value;
    }

    function update(base, change, requester = token, keyId = base.userKeyId) {
      return api("PATCH", path, { token: requester, body: {
        revision: base.revision, encryptedByKeyId: keyId, change,
      } });
    }

    function officialDraft(fields) {
      bw("sync");
      const current = JSON.parse(bw("get", "item", target.id));
      return Buffer.from(JSON.stringify({ ...current, ...fields })).toString("base64");
    }

    bw("sync");
    const unseeded = JSON.parse(bw("get", "item", target.id));
    const rpId = "passkey.claviger.invalid";
    const passkeys = unseeded.login.fido2Credentials ?? [];
    const hidden = { type: 1, name: "Claviger preservation fixture", value: "synthetic hidden field" };
    if (!passkeys.some(key => key.rpId === rpId) || !unseeded.fields?.some(field => field.name === hidden.name)) {
      const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
      const passkey = {
        credentialId: randomUUID(), keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256",
        keyValue: pkcs8.toString("base64url"), rpId, userHandle: randomBytes(32).toString("base64url"),
        userName: "claviger-fixture", userDisplayName: "Claviger fixture", counter: "0",
        rpName: "Claviger fixture", discoverable: "true", creationDate: new Date().toISOString(),
      };
      pkcs8.fill(0);
      bw("edit", "item", target.id, officialDraft({
        login: { ...unseeded.login, fido2Credentials: [...passkeys.filter(key => key.rpId !== rpId), passkey] },
        fields: [...(unseeded.fields ?? []).filter(field => field.name !== hidden.name), hidden],
      }));
    }
    bw("sync", "--force");
    const seeded = JSON.parse(bw("get", "item", target.id));
    assert(seeded.login.fido2Credentials?.some(key => key.rpId === rpId && key.keyValue && key.keyCurve === "P-256"),
      "The official CLI must read back a complete fixture passkey after seeding");
    assert(seeded.fields?.some(field => field.type === hidden.type && field.name === hidden.name && field.value === hidden.value),
      "The official CLI must read back the hidden fixture field after seeding");
    const expected = {
      attachmentId: seeded.attachments.find(entry => entry.fileName === "claviger-edit-proof.txt").id,
      fieldsDigest: preservedFields(seeded),
    };

    function rejectStaleOfficialEdit(draft) {
      const result = spawnSync(process.env.CLAVIGER_BW_BIN || "bw",
        ["edit", "item", target.id, draft, "--nointeraction"], {
          env, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
        });
      assert.equal(result.error, undefined);
      assert.notEqual(result.status, 0);
      assert((result.stdout + result.stderr).includes("The saved item has changed"),
        "Official CLI must receive the explicit stale revision rejection");
    }

    const account = await api("GET", "/api/accounts/profile", { token });
    assert.equal(account.status, 200);
    const encryptedFor = account.value.id;
    assert(typeof encryptedFor === "string");
    function stockWrite(fields) {
      return api("PUT", "/api/ciphers/" + target.id, { token, body: { ...fields, encryptedFor } });
    }

    const initial = await read();
    bw("edit", "item", target.id, officialDraft({ name: nextName, notes: nextNotes }));
    const contender = await read();
    assert.notEqual(contender.revision, initial.revision);
    assert.equal(contender.cipher.login.fido2Credentials?.length, seeded.login.fido2Credentials.length);
    assert.equal((await update(initial, { field: "name", value: contender.cipher.name })).status, 409);
    assert.equal((await api("GET", path, { token: outsider })).status, 404);
    assert.equal((await update(contender, { field: "name", value: initial.cipher.name }, outsider)).status, 404);
    assert.equal((await update(contender, { field: "name", value: "plaintext should be rejected" })).status, 400);
    assert.equal((await update(contender, { field: "name", value: initial.cipher.name }, token, randomUUID())).status, 409);
    assert.equal((await read()).revision, contender.revision);
    const { cipher } = contender;
    assert.equal((await stockWrite(cipher)).status, 428);
    const attachment = cipher.attachments.find(entry => entry.fileName != null);
    assert(attachment?.key);
    const invalid = {
      ...cipher,
      lastKnownRevisionDate: cipher.revisionDate,
      type: 99,
      attachments2: { [attachment.id]: { fileName: cipher.name, key: attachment.key } },
    };
    assert.equal((await stockWrite(invalid)).status, 400);
    const rolledBack = await read();
    assert.equal(rolledBack.revision, contender.revision);
    const attachmentMetadata = list => list.map(({ id, fileName, key, size }) => ({ id, fileName, key, size }));
    assert.deepEqual(attachmentMetadata(rolledBack.cipher.attachments), attachmentMetadata(cipher.attachments));
    const staleOfficial = officialDraft({ name: "Stale official CLI fixture", folderId: null });

    // Reuse ciphertext from the current item to exercise an edit with its actual key.
    const changes = [
      { field: "name", value: contender.cipher.notes },
      { field: "notes", value: contender.cipher.name },
    ];
    const outcomes = await Promise.all(changes.map(change => update(contender, change)));
    assert.deepEqual(outcomes.map(({ status }) => status).sort((a, b) => a - b), [200, 409]);
    const winner = outcomes.findIndex(({ status }) => status === 200);
    const saved = await read();
    assert.equal(saved.revision, outcomes[winner].value.revision);
    assert.notEqual(saved.revision, contender.revision);
    const untouched = ["id", "key", "type", "login", "fields", "passwordHistory", "folderId", "favorite", "reprompt"];
    for (const field of untouched) {
      assert.deepEqual(saved.cipher[field], contender.cipher[field], "Preserve cipher field " + field);
    }
    assert.equal(saved.cipher.name, winner === 0 ? contender.cipher.notes : contender.cipher.name);
    assert.equal(saved.cipher.notes, winner === 1 ? contender.cipher.name : contender.cipher.notes);
    rejectStaleOfficialEdit(staleOfficial);
    assert.equal((await read()).revision, saved.revision);

    const second = await update(saved, changes[1 - winner]);
    assert.equal(second.status, 200, "The other field can be saved against the new revision");
    const cleared = await update(second.value, { field: "clearNotes" });
    assert.equal(cleared.status, 200);
    assert.equal(cleared.value.cipher.notes ?? null, null);
    assert.equal((await update(second.value, { field: "clearNotes" })).status, 409);
    const restored = await update(cleared.value, changes[1]);
    assert.equal(restored.status, 200);

    const concurrent = restored.value;
    const competingUpdates = await Promise.all([
      stockWrite({ ...concurrent.cipher, lastKnownRevisionDate: concurrent.cipher.revisionDate }),
      update(concurrent, changes[1]),
    ]);
    assert.deepEqual(competingUpdates.map(({ status }) => status).sort((a, b) => a - b), [200, 409]);
    const afterRace = await read();
    assert(Date.parse(afterRace.cipher.revisionDate) - Date.parse(concurrent.cipher.revisionDate) >= 1000);

    const stockPath = "/api/ciphers/" + target.id;
    assert.equal((await api("PUT", stockPath + "/archive", { token })).status, 200);
    assert.equal((await api("GET", path, { token })).status, 404);
    const archived = await api("GET", stockPath, { token });
    assert.equal(archived.status, 200);
    assert([404, 409].includes((await update(afterRace, changes[1])).status),
      "An archived item must reject an outstanding edit");
    assert.deepEqual(await api("GET", stockPath, { token }), archived);
    assert.equal((await api("PUT", stockPath + "/unarchive", { token })).status, 200);

    assertOfficialReadback(expected);
    if (mode === "--preservation") {
      writeFileSync(receiptPath, JSON.stringify(expected) + "\n", { flag: "wx", mode: 0o600 });
    }
    console.log("Conditional edit verified both stale-write directions, attachment decryption and identity, passkey and hidden field preservation, and official CLI readback.");
  }
} finally {
  rmSync(profile, { recursive: true, force: true });
}
