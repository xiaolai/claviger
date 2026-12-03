import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const [app, configPath] = process.argv.slice(2);
assert(app && configPath, "Pass the write fixture app and its disposable configuration.");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  endpoint.href === endpoint.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"));

const root = mkdtempSync(join(tmpdir(), "claviger-personal-roundtrip."));
const env = {
  ...process.env,
  BITWARDENCLI_APPDATA_DIR: join(root, "official"),
  NODE_EXTRA_CA_CERTS: config.certificate,
  CLAVIGER_FIXTURE_PASSWORD: config.password,
};
delete env.BW_SESSION;

function run(command, args, commandEnv = process.env) {
  const result = spawnSync(command, args, { env: commandEnv, encoding: "utf8", timeout: 60_000 });
  assert.equal(result.error, undefined, "Fixture command finished");
  assert.equal(result.status, 0, `Fixture command failed: ${args[0]} ${result.stderr.trim()}`);
  return result.stdout.trim();
}

function trace() {
  return readFileSync(join(dirname(configPath), "requests.ndjson"), "utf8")
    .trim().split("\n").map((line) => JSON.parse(line));
}

function fixture(mode, state) {
  console.log(run(join(app, "Contents/MacOS/Claviger"), [
    "--fixture-run", mode, "--fixture-config", configPath, "--fixture-state", join(root, state),
  ]));
}

function isCreate({ method, category }) {
  return method === "POST" && category === "vault-record";
}

const bw = (...args) => run(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], env);
try {
  const beforeCreate = trace().length;
  fixture("personal-card", "card");
  fixture("personal-identity", "identity");
  assert.deepEqual(trace().slice(beforeCreate).filter(isCreate).map(({ status }) => status), [200, 200]);

  run("curl", ["--fail", "--silent", "--cacert", config.certificate, "--request", "POST",
    `${endpoint.origin}/fixture/fault/lost-create-and-next-sync`]);
  const afterArm = trace().length;
  fixture("personal-card-lost", "recovered");
  const lost = trace().slice(afterArm);
  assert.equal(lost.filter(({ category, status, delivered }) =>
    category === "fixture-create-response-lost" && status === 200 && !delivered).length, 1);
  assert.equal(lost.filter(({ category }) => category === "fixture-sync-rejected").length, 1);
  const beforeResume = trace().length;
  fixture("personal-card-resume", "recovered");
  assert.equal(trace().slice(beforeResume).filter(isCreate).length, 0);

  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  bw("sync", "--force");
  const records = JSON.parse(bw("list", "items"));
  for (const [title, type, section, fields] of [
    ["Claviger created card", 3, "card", { number: "4111111111111111", expMonth: "12", code: "123" }],
    ["Claviger recovered card", 3, "card", { number: "4111111111111111", expMonth: "12", code: "123" }],
    ["Claviger created identity", 4, "identity", {
      firstName: "Fixture", lastName: "Identity", passportNumber: "fixture-passport-id",
    }],
  ]) {
    const matches = records.filter(({ name }) => name === title);
    assert.equal(matches.length, 1);
    const [item] = matches;
    assert.equal(item.type, type);
    assert.equal(item.notes, "Cross-client fixture");
    for (const [key, value] of Object.entries(fields)) assert.equal(item[section][key], value);
  }
  console.log("The official CLI decrypted one record per create, including the card recovered after restart.");
} finally {
  try { if (env.BW_SESSION) bw("logout"); }
  finally { rmSync(root, { recursive: true, force: true }); }
}
