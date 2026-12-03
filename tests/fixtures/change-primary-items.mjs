import { readFileSync, mkdtempSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

const configPath = process.argv[2];
if (!configPath) throw new Error("Usage: node change-primary-items.mjs /path/to/fixture-config.json");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const origin = new URL(config.url);
if (origin.protocol !== "https:" || origin.hostname !== "localhost" || !config.primaryEmail.endsWith("@claviger.invalid")) {
  throw new Error("These changes require a disposable local fixture account.");
}

const env = {
  ...process.env,
  BITWARDENCLI_APPDATA_DIR: mkdtempSync(join(tmpdir(), "claviger-fixture-change.")),
  NODE_EXTRA_CA_CERTS: config.certificate,
  CLAVIGER_FIXTURE_PASSWORD: config.password,
};
delete env.BW_SESSION;
function bw(...args) {
  const result = spawnSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
    env, encoding: "utf8", timeout: 45_000,
  });
  if (result.status !== 0) throw new Error(`Official CLI fixture change failed: ${args[0]}`);
  return result.stdout.trim();
}

bw("config", "server", config.url);
env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
try {
  const items = JSON.parse(bw("list", "items"));
  const note = items.find(({ name, type }) => name === "Claviger secure note fixture" && type === 2);
  const card = items.find(({ name, type }) => name === "Claviger card fixture" && type === 3);
  if (!note || !card) throw new Error("Expected note and card fixtures are required.");
  note.notes = "Synthetic secure note updated remotely";
  bw("edit", "item", note.id, Buffer.from(JSON.stringify(note)).toString("base64"));
  bw("delete", "item", card.id);
  bw("sync");
  const after = JSON.parse(bw("list", "items"));
  if (!after.some((item) => item.id === note.id && item.notes === note.notes)
      || after.some((item) => item.id === card.id)) {
    throw new Error("Official CLI did not verify the remote note edit and soft deletion.");
  }
  console.log("Official CLI verified a note edit and card soft deletion on the disposable fixture.");
} finally {
  bw("logout");
}
