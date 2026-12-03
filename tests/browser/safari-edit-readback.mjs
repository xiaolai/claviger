import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [configPath, snapshotPath, mode] = process.argv.slice(2);
assert(configPath && snapshotPath && ["before", "after"].includes(mode));
const config = JSON.parse(await readFile(configPath, "utf8"));
const origin = new URL(config.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" && origin.port &&
  origin.href === origin.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"));

const profile = await mkdtemp(join(tmpdir(), "claviger-safari-edit."));
const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: profile, NODE_EXTRA_CA_CERTS: config.certificate,
  CLAVIGER_TEST_MASTER: config.password };
delete env.BW_SESSION;
function bw(...args) {
  try {
    return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
      env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 35_000,
    }).trim();
  } catch {
    throw Error("The official CLI failed at " + args.slice(0, 2).join(" "));
  }
}
const digest = ({ login, fields }) => createHash("sha256").update(JSON.stringify({ login, fields })).digest("hex");
try {
  bw("config", "server", origin.origin);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw");
  if (mode === "before") {
    const item = JSON.parse(bw("list", "items")).find(({ name }) => name === "Claviger protected fixture");
    assert(item?.reprompt === 1 && item.login?.password && typeof item.favorite === "boolean");
    await writeFile(snapshotPath, JSON.stringify({ id: item.id, favorite: item.favorite, digest: digest(item) }),
      { flag: "wx", mode: 0o600 });
  } else {
    const before = JSON.parse(await readFile(snapshotPath, "utf8"));
    const item = JSON.parse(bw("get", "item", before.id));
    assert(item.name === "Claviger protected Safari edit");
    assert((item.notes ?? "") === "" && (item.folderId ?? null) === null);
    assert(item.reprompt === 1 && item.favorite === !before.favorite);
    assert(digest(item) === before.digest, "A protected login or custom field changed.");
    console.log("Official Bitwarden CLI verified the protected rename, cleared notes, removed folder, favorite and preserved fields.");
  }
} finally {
  await rm(profile, { recursive: true, force: true });
}
