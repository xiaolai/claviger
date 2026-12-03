import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const [app, configPath] = process.argv.slice(2);
assert(app && configPath, "Pass the installed write fixture app and its disposable configuration.");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  endpoint.href === endpoint.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"));

function run(command, args, env = process.env) {
  const result = spawnSync(command, args, { env, encoding: "utf8", timeout: 60_000 });
  assert.equal(result.error, undefined, "Fixture command finished");
  assert.equal(result.status, 0, `Fixture command failed: ${args[0]} ${result.stderr.trim()}`);
  return result.stdout.trim();
}

function trace() {
  return readFileSync(join(dirname(configPath), "requests.ndjson"), "utf8")
    .trim().split("\n").map((line) => JSON.parse(line));
}

function fixture(mode, state) {
  const binary = join(app, "Contents/MacOS/Claviger");
  console.log(run(binary, ["--fixture-run", mode, "--fixture-config", configPath, "--fixture-state", state]));
}

const root = mkdtempSync(join(tmpdir(), "claviger-note-roundtrip."));
const env = {
  ...process.env,
  BITWARDENCLI_APPDATA_DIR: join(root, "official"),
  NODE_EXTRA_CA_CERTS: config.certificate,
  CLAVIGER_FIXTURE_PASSWORD: config.password,
};
delete env.BW_SESSION;
const bw = (...args) => run(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], env);

try {
  const start = trace().length;
  fixture("note-write", join(root, "normal"));
  const normal = trace().slice(start).filter((entry) => entry.method === "POST" && entry.category === "vault-record");
  assert.equal(normal.length, 1);
  assert.equal(normal[0].status, 200);

  run("curl", ["--fail", "--silent", "--cacert", config.certificate, "--request", "POST",
    `${endpoint.origin}/fixture/fault/lost-create-and-next-sync`]);
  const afterArm = trace().length;
  fixture("note-uncertain", join(root, "lost"));
  const planned = trace().slice(afterArm);
  assert.equal(planned.filter(({ category, status, delivered }) =>
    category === "fixture-create-response-lost" && status === 200 && !delivered).length, 1);
  assert.equal(planned.filter(({ category }) => category === "fixture-sync-rejected").length, 1);
  assert.equal(planned.filter(({ method, category }) => method === "POST" && category === "vault-record").length, 0);
  const beforeRestart = trace().length;
  fixture("note-restart", join(root, "lost"));
  assert(!trace().slice(beforeRestart).some(({ method, category }) => method === "POST" && category === "vault-record"),
    "A restarted app must never send another create for this pending note");
  console.log("The proxy recorded one lost successful create and zero create POSTs during restart recovery.");
  const beforeLogin = trace().length;
  fixture("login-write", join(root, "login"));
  const loginCreate = trace().slice(beforeLogin).filter(({ method, category }) => method === "POST" && category === "vault-record");
  assert.equal(loginCreate.length, 1);
  assert.equal(loginCreate[0].status, 200);

  run("curl", ["--fail", "--silent", "--cacert", config.certificate, "--request", "POST",
    `${endpoint.origin}/fixture/fault/reject-create`]);
  const beforeRejection = trace().length;
  fixture("note-rejected", join(root, "rejected"));
  assert.equal(trace().slice(beforeRejection).filter(({ category }) =>
    category === "fixture-create-request-rejected").length, 1);
  const beforeDifferent = trace().length;
  fixture("note-retired-restart", join(root, "rejected"));
  assert.equal(trace().slice(beforeDifferent).filter(({ method, category }) =>
    method === "POST" && category === "vault-record").length, 1,
  "Only the different draft can send a create after restart");

  run("curl", ["--fail", "--silent", "--cacert", config.certificate, "--request", "POST",
    `${endpoint.origin}/fixture/fault/reject-create-validation`]);
  const beforeValidation = trace().length;
  const validationState = join(root, "validation");
  fixture("note-validation-retry", validationState);
  const validation = trace().slice(beforeValidation);
  assert.equal(validation.filter(({ category, status }) => category === "fixture-create-request-rejected" && status === 422).length, 1);
  assert.equal(validation.filter(({ method, category, status }) => method === "POST" && category === "vault-record" && status === 200).length, 1);
  run("curl", ["--fail", "--silent", "--cacert", config.certificate, "--request", "POST",
    `${endpoint.origin}/fixture/fault/create-committed-error`]);
  const beforeCommittedError = trace().length;
  fixture("note-committed-error", join(root, "committed-error"));
  assert.equal(trace().slice(beforeCommittedError).filter(({ category, status }) =>
    category === "fixture-create-committed-error" && status === 400).length, 1);

  const journal = readdirSync(validationState).find((name) => name.startsWith("create-note-"));
  assert(journal, "The fixture created a local journal.");
  const journalPath = join(validationState, journal);
  chmodSync(journalPath, 0);
  try { fixture("note-history-transient", validationState); }
  finally { chmodSync(journalPath, 0o600); }
  assert(!readdirSync(validationState).some((name) => name.startsWith("create-history-")));
  writeFileSync(journalPath, "damaged fixture journal");
  fixture("note-history-repair", validationState);
  assert(readdirSync(validationState).some((name) => name.startsWith("create-history-")));

  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  bw("sync", "--force");
  const records = JSON.parse(bw("list", "items"));
  for (const title of ["Claviger created note", "Claviger recovered note"]) {
    const matching = records.filter(({ name }) => name === title);
    assert.equal(matching.length, 1);
    const [note] = matching;
    assert.equal(note.type, 2);
    assert.equal(note.notes, "The secure note matches across clients.");
    assert.equal(note.fields?.length, 1);
    assert.equal(note.fields[0].type, 1);
  }
  console.log("The official CLI decrypted both new notes and found one record per operation.");
  const logins = records.filter(({ name }) => name === "Claviger created login");
  assert.equal(logins.length, 1);
  assert.equal(logins[0].type, 1);
  assert.equal(logins[0].login.username, "new-fixture-user");
  assert.equal(logins[0].login.password, "fixture-login-value");
  assert.deepEqual(logins[0].login.uris.map(({ uri, match }) => ({ uri, match })),
    [{ uri: endpoint.origin + "/fixture/fill", match: 3 }]);
  console.log("The official CLI decrypted the new login and retained its exact HTTPS matching rule.");
  assert.equal(records.filter(({ name }) => name === "Claviger rejected draft").length, 0);
  assert.equal(records.filter(({ name }) => name === "Claviger different draft").length, 1);
  assert.equal(records.filter(({ name }) => name === "Claviger validated retry").length, 1);
  assert.equal(records.filter(({ name }) => name === "Claviger committed before error").length, 1);
} finally {
  try { if (env.BW_SESSION) bw("logout"); }
  finally { rmSync(root, { recursive: true, force: true }); }
}
