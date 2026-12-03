import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { CreateJournal } from "./create-journal.mjs";

const configPath = process.argv[2];
assert(configPath, "Pass the disposable fixture configuration");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const origin = new URL(config.url);
assert(
  origin.protocol === "https:" && origin.hostname === "localhost" && origin.port &&
    origin.href === origin.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"),
  "The write probe requires a disposable localhost account",
);
const profile = mkdtempSync(join(tmpdir(), "claviger-write-probe."));
const journalPath = join(profile, "creates.sqlite");
const account = createHash("sha256").update(JSON.stringify([origin.origin, config.primaryEmail])).digest("hex");
const environment = {
  ...process.env,
  BITWARDENCLI_APPDATA_DIR: profile,
  NODE_EXTRA_CA_CERTS: config.certificate,
  CLAVIGER_FIXTURE_PASSWORD: config.password,
};
delete environment.BW_SESSION;

function run(...arguments_) {
  const child = spawnSync(process.env.CLAVIGER_BW_BIN || "bw", [...arguments_, "--nointeraction"], {
    env: environment, encoding: "utf8", timeout: 45_000,
  });
  assert.equal(child.error, undefined, "Official CLI invocation must complete");
  return child;
}

function bw(...arguments_) {
  const child = run(...arguments_);
  assert.equal(child.status, 0, `Official CLI fixture command failed: ${arguments_[0]}`);
  return child.stdout.trim();
}

const marker = randomUUID();
const markers = new Set([marker]);
const markerField = "Claviger fixture operation";
function markerItems(items, operation) {
  return items.filter((item) =>
    item.fields?.some((field) => field.name === markerField && field.value === operation)
  );
}
function reconcile(operation = marker) {
  bw("sync", "--force");
  const active = JSON.parse(bw("list", "items"));
  const trash = JSON.parse(bw("list", "items", "--trash"));
  return markerItems([...active, ...trash], operation);
}

function trace() {
  return readFileSync(join(dirname(configPath), "requests.ndjson"), "utf8")
    .trim().split("\n").map((line) => JSON.parse(line));
}

function fault(name, expected) {
  const before = trace().length;
  const armed = spawnSync("curl", [
    "--fail", "--silent", "--max-time", "5", "--cacert", config.certificate,
    "--request", "POST", origin.origin + "/fixture/fault/" + name,
  ], { stdio: "ignore" });
  assert.equal(armed.status, 0, "The disposable proxy must arm the create fault");
  return () => assert.equal(
    trace().slice(before).filter((entry) => entry.method === "POST" &&
      entry.category === expected.category && entry.status === expected.status &&
      entry.delivered === expected.delivered).length,
    1,
    "The proxy must record exactly one injected create outcome",
  );
}

function claimInNewProcess(operation, payload = null) {
  const module = new URL("./create-journal.mjs", import.meta.url).href;
  const input = `
    import { spawnSync } from "node:child_process";
    import { readFileSync } from "node:fs";
    import { CreateJournal } from ${JSON.stringify(module)};
    const [file, scope, operation] = process.argv.slice(1);
    const journal = new CreateJournal(file, scope);
    try {
      if (!journal.claim(operation)) {
        process.exitCode = 2;
      } else {
        const payload = readFileSync(0, "utf8");
        if (payload) {
          const result = spawnSync(process.env.CLAVIGER_BW_BIN || "bw", ["create", "item", payload, "--nointeraction"], {
            stdio: "ignore",
            timeout: 45_000,
          });
          process.exitCode = result.error || result.status === null ? 1 : result.status === 0 ? 0 : 3;
        }
      }
    }
    finally { journal.close(); }
  `;
  return new Promise((resolve, reject) => {
    const process_ = spawn(process.execPath, ["--input-type=module", "-e", input, journalPath, account, operation], {
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 50_000,
      env: payload === null ? { PATH: process.env.PATH } : environment,
    });
    process_.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") reject(error);
    });
    process_.stdin.end(payload ?? "");
    process_.once("error", reject);
    process_.once("exit", (code) => {
      if (code === 0 || code === 2 || code === 3) resolve(code);
      else reject(new Error("The independent journal process did not finish."));
    });
  });
}

let failure;
try {
  bw("config", "server", origin.origin);
  environment.BW_SESSION = bw(
    "login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw",
  );
  const template = JSON.parse(bw("get", "template", "item"));
  const fields = {
    type: 1,
    name: "Disposable write reconciliation fixture",
    login: { username: "fixture-write-user", password: "synthetic-create-only", uris: [] },
  };
  const encode = (operation) => Buffer.from(JSON.stringify({
    ...template, ...fields, fields: [{ name: markerField, value: operation, type: 0 }],
  })).toString("base64");
  const matchesPayload = (item) => item.type === fields.type && item.name === fields.name &&
    item.organizationId == null && item.login?.username === fields.login.username &&
    item.login?.password === fields.login.password;
  const payload = encode(marker);
  assert.equal(reconcile().length, 0);

  const rejected = fault("reject-create", {
    category: "fixture-create-request-rejected", status: 503, delivered: true,
  });
  assert.notEqual(run("create", "item", payload).status, 0, "The client must observe a rejected request");
  rejected();
  assert.equal(reconcile().length, 0, "A rejected create must leave no matching item");

  const dropped = fault("lost-create-response", {
    category: "fixture-create-response-lost", status: 200, delivered: false,
  });
  assert.notEqual(run("create", "item", payload).status, 0, "The client must observe a failed response");
  dropped();
  const committed = reconcile();
  assert.equal(committed.length, 1, "One creation committed despite the missing response");
  assert.equal(committed[0].login.username, "fixture-write-user");
  assert.equal(committed[0].login.password, "synthetic-create-only");
  bw("create", "item", payload);
  const repeated = reconcile();
  assert.equal(repeated.length, 2, "A blind retry creates a duplicate");
  console.log("A rejected create left zero items. A lost successful response left one valid item. A blind retry produced a second item.");

  const recoveredId = committed[0].id;
  bw("delete", "item", recoveredId);
  bw("sync", "--force");
  assert(!JSON.parse(bw("list", "items")).some(({ id }) => id === recoveredId), "The deleted item must leave the active vault");
  const trash = JSON.parse(bw("list", "items", "--trash"));
  assert(trash.some(({ id, deletedDate }) => id === recoveredId && deletedDate), "The same item must appear in Trash");
  bw("restore", "item", recoveredId);
  const recovered = reconcile().find(({ id }) => id === recoveredId);
  assert(recovered, "Recovery must retain the original item ID");
  assert.deepEqual(recovered.login, committed[0].login);
  assert.deepEqual(recovered.fields, committed[0].fields);
  console.log("The official CLI recovered the same item ID, login, and encrypted operation marker from Trash.");

  const operation = randomUUID();
  markers.add(operation);
  const armed = fault("lost-create-response", {
    category: "fixture-create-response-lost", status: 200, delivered: false,
  });
  const encoded = encode(operation);
  const claims = await Promise.all([claimInNewProcess(operation, encoded), claimInNewProcess(operation, encoded)]);
  assert.deepEqual(claims.sort(), [2, 3], "Exactly one contender must dispatch and receive the failed response");
  armed();
  const beforeRetry = trace().length;
  assert.equal(await claimInNewProcess(operation, encoded), 2, "Restart must not grant another submission");
  const journal = new CreateJournal(journalPath, account);
  try {
    assert.deepEqual(journal.status(operation), { state: "uncertain" });
    const found = reconcile(operation);
    assert.equal(found.length, 1);
    assert.deepEqual(journal.reconcile(operation, found, matchesPayload), { state: "confirmed", itemId: found[0].id });
    assert.equal(journal.claim(operation), false, "Confirmation must not rearm submission");
    assert(trace().slice(beforeRetry).every(({ method, category }) =>
      method === "GET" || (method === "POST" && category === "identity-refresh")
    ), "Reconciliation and retry refusal must send reads or token refreshes only");

    const unsent = randomUUID();
    assert.equal(await claimInNewProcess(unsent), 0);
    assert.equal(journal.reconcile(unsent, reconcile(unsent), matchesPayload).state, "uncertain");
    assert.equal(await claimInNewProcess(unsent, encode(unsent)), 2, "A crash before dispatch remains spent without server evidence");

    assert.equal(journal.claim(marker), true);
    assert.equal(journal.reconcile(marker, reconcile(), matchesPayload).state, "uncertain", "Duplicate candidates require human resolution");
    const mismatch = randomUUID();
    assert.equal(journal.claim(mismatch), true);
    assert.equal(journal.reconcile(mismatch, found, () => false).state, "uncertain", "Mismatched payload must remain uncertain");

    const other = new CreateJournal(journalPath, "different-fixture-scope");
    try { assert.deepEqual(other.status(operation), { state: "new" }); }
    finally { other.close(); }
  } finally {
    journal.close();
  }
  const restored = new CreateJournal(journalPath, account);
  try { assert.equal(restored.status(operation).state, "confirmed"); }
  finally { restored.close(); }
  console.log("The durable create gate admitted one concurrent submission, blocked restart retries, and reconciled the single committed item.");
  console.log("Absent, duplicate and mismatched evidence stayed unresolved. A separate account could not read the result.");
} catch (error) {
  failure = error;
} finally {
  try {
    if (environment.BW_SESSION) {
      try {
        for (const id of new Set([...markers].flatMap((operation) => reconcile(operation).map((item) => item.id)))) {
          bw("delete", "item", id, "--permanent");
        }
        for (const operation of markers) assert.equal(reconcile(operation).length, 0, "The probe must remove its synthetic records");
      } catch (error) {
        failure ??= error;
      }
      try { bw("logout"); }
      catch (error) { failure ??= error; }
    }
  } finally {
    rmSync(profile, { recursive: true, force: true });
  }
}
if (failure) throw failure;
