import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

export const manifest = JSON.parse(readFileSync(new URL("./fixture-manifest.json", import.meta.url)));
const otp = manifest.otpVector;
const otpItem = manifest.items.find((item) => item.name === otp.itemName);
const otpUri = new URL("otpauth://totp/Fixture");
otpUri.search = new URLSearchParams({ secret: otp.base32, digits: otp.digits }).toString();
otpItem.login.totp = otpUri.href;

function bw(env, ...args) {
  const cli = process.env.CLAVIGER_BW_BIN || "bw";
  const result = spawnSync(cli, [...args, "--nointeraction"], { env, encoding: "utf8", timeout: 45_000 });
  if (result.status !== 0) throw new Error(`Official CLI command failed: ${args.slice(0, 2).join(" ")}`);
  return result.stdout.trim();
}

function expectedItem(config, item) {
  const expected = structuredClone(item);
  if (expected.type === 1) {
    expected.login.uris = (expected.login.uris ?? []).map(({ path, match }) => ({
      uri: new URL(path, config.url).href, match,
    }));
  }
  return expected;
}

function matchesFields(actual, expected) {
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && actual.length === expected.length
      && expected.every((item, index) => matchesFields(actual[index], item));
  }
  if (expected != null && typeof expected === "object") {
    return actual != null && Object.entries(expected).every(([key, value]) => matchesFields(actual[key], value));
  }
  return actual === expected;
}

export function seedFixtureItems(configPath, config, email, profileName, items = manifest.items) {
  const appData = join(dirname(configPath), profileName);
  mkdirSync(appData, { mode: 0o700, recursive: true });
  const env = {
    ...process.env,
    BITWARDENCLI_APPDATA_DIR: appData,
    NODE_EXTRA_CA_CERTS: config.certificate,
    CLAVIGER_FIXTURE_PASSWORD: config.password,
  };
  delete env.BW_SESSION;
  bw(env, "config", "server", config.url);
  env.BW_SESSION = bw(env, "login", email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  try {
    const template = JSON.parse(bw(env, "get", "template", "item"));
    const existing = JSON.parse(bw(env, "list", "items"));
    for (const item of items) {
      if (existing.some(({ name }) => name === item.name)) continue;
      const payload = { ...template, ...expectedItem(config, item) };
      if (item.type !== 1) delete payload.login;
      const encoded = Buffer.from(JSON.stringify(payload)).toString("base64");
      bw(env, "create", "item", encoded);
    }
    bw(env, "sync");
    const readback = JSON.parse(bw(env, "list", "items"));
    for (const item of items) {
      const matches = readback.filter(({ name }) => name === item.name);
      if (matches.length !== 1 || !matchesFields(matches[0], expectedItem(config, item))) {
        throw new Error(`Seeded fixture type ${item.type} failed the official CLI comparison.`);
      }
    }
    if (process.env.CLAVIGER_FIXTURE_FOLDER === "1") {
      const name = "Claviger folder fixture";
      const existingFolders = JSON.parse(bw(env, "list", "folders"));
      const folder = existingFolders.find((record) => record.name === name) ??
        JSON.parse(bw(env, "create", "folder", Buffer.from(JSON.stringify({ name })).toString("base64")));
      const item = readback.find((record) => record.name === "Claviger exact fill fixture");
      if (!item) throw new Error("The folder fixture's matching login was not seeded.");
      if (item.folderId !== folder.id) {
        const encoded = Buffer.from(JSON.stringify({ ...item, folderId: folder.id })).toString("base64");
        bw(env, "edit", "item", item.id, encoded);
      }
      bw(env, "sync");
      const restored = JSON.parse(bw(env, "get", "item", item.id));
      if (restored.folderId !== folder.id) throw new Error("The official CLI did not observe fixture folder membership.");
      console.log("The official CLI confirmed synthetic folder membership.");
    }
    console.log(`Official CLI confirmed ${items.length} synthetic fixture items and their expected fields.`);
  } finally {
    bw(env, "logout");
  }
}
