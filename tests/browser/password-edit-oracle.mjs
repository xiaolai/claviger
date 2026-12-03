import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

const [configPath, snapshotPath, phase] = process.argv.slice(2);
assert(configPath && snapshotPath && ["before", "after"].includes(phase));
const config = JSON.parse(readFileSync(configPath, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" &&
  !endpoint.username && !endpoint.password && config.primaryEmail.endsWith("@claviger.invalid"));
const site = process.env.CLAVIGER_SITE_PASSWORD_UPDATE_ORIGIN
  ? new URL(process.env.CLAVIGER_SITE_PASSWORD_UPDATE_ORIGIN) : undefined;
assert(!site || (site.protocol === "https:" && site.hostname === "localhost" && site.port &&
  site.origin !== endpoint.origin && site.href === site.origin + "/"));
const replacement = process.env.CLAVIGER_EXPECTED_REPLACEMENT ?? (site
  ? "Replacement site-password update fixture" : "Synthetic login update for the browser fixture");
const title = process.env.CLAVIGER_PASSWORD_EDIT_ITEM ?? "Claviger protected fixture";
const profile = mkdtempSync(join(tmpdir(), "claviger-password-oracle-"));
const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: profile,
  NODE_EXTRA_CA_CERTS: config.certificate, CLAVIGER_TEST_MASTER: config.password };
delete env.BW_SESSION;

function bw(...args) {
  try {
    return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
      env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 35_000,
    }).trim();
  } catch {
    throw new Error(`Official Bitwarden CLI failed at ${args[0]}.`);
  }
}

try {
  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw");
  if (phase === "before") {
    let original = JSON.parse(bw("list", "items")).find(({ name }) => name === title);
    assert(original?.id && original.login?.password);
    if (title === "Claviger protected fixture") assert.equal(original.reprompt, 1);
    if (site) {
      original.login = { ...original.login, password: "Original site-password update fixture",
        uris: [{ uri: new URL("/fixture/change-password", site).href, match: 3 }] };
      bw("edit", "item", original.id, Buffer.from(JSON.stringify(original)).toString("base64"));
      original = JSON.parse(bw("get", "item", original.id));
    }
    writeFileSync(snapshotPath, JSON.stringify(original), { mode: 0o600, flag: "wx" });
  } else {
    const original = JSON.parse(readFileSync(snapshotPath, "utf8"));
    const saved = JSON.parse(bw("get", "item", original.id));
    assert(saved.login.password === replacement, "Replacement mismatch.");
    assert(saved.passwordHistory[0].password === original.login.password, "Previous password not retained.");
    assert(isDeepStrictEqual(saved.passwordHistory.slice(1), (original.passwordHistory ?? []).slice(0, 4)),
      "Earlier history changed.");
    const unchanged = (values, keys) => Object.fromEntries(keys.map((key) => [key, values[key]]));
    const itemFields = ["id", "name", "notes", "fields", "folderId", "favorite", "reprompt"];
    const loginFields = ["username", "uris", "totp", "fido2Credentials"];
    assert(isDeepStrictEqual(unchanged(saved, itemFields), unchanged(original, itemFields)),
      "Unrelated item fields changed.");
    assert(isDeepStrictEqual(unchanged(saved.login, loginFields), unchanged(original.login, loginFields)),
      "Unrelated login fields changed.");
    console.log("The official Bitwarden CLI verified the replacement, password history, and unchanged login fields.");
  }
} finally {
  try {
    if (env.BW_SESSION) bw("logout");
  } finally {
    rmSync(profile, { force: true, recursive: true });
  }
}
