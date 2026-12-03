import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fixtureBrowser, registerFixtureAccount } from "./browser.mjs";
import { manifest, seedFixtureItems } from "./fixture-cli.mjs";

const configPath = process.argv[2];
if (!configPath) throw new Error("Usage: node enable-argon2.mjs /path/to/fixture-config.json");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const base = new URL(config.url);
const email = "fixture-argon2@claviger.invalid";
if (base.protocol !== "https:" || base.hostname !== "localhost") {
  throw new Error("Encryption settings may be changed only in the disposable fixture.");
}
function currentKdf() {
  const body = execFileSync("curl", ["-fsS", "--cacert", config.certificate, "--json", JSON.stringify({ email }),
    `${config.url}/identity/accounts/prelogin`], { encoding: "utf8" });
  return JSON.parse(body).kdf;
}
// Prelogin deliberately returns plausible KDF settings even for unknown accounts.
if (config.argonEmail !== email) {
  const browser = await fixtureBrowser(config.leafCertificate ?? config.certificate);
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(15_000);
    await registerFixtureAccount(page, config, email);
    await page.goto(`${config.url}/#/settings/security/security-keys`);
    await page.locator('bit-select[formControlName="kdf"]').click();
    await page.getByText("Argon2id", { exact: true }).last().click();
    await page.getByRole("button", { name: "Update encryption settings" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("input[type=password]").fill(config.password);
    await dialog.getByRole("button", { name: "Update settings", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
  } finally {
    await browser.close();
  }
}
if (currentKdf() !== 1) throw new Error("Fixture prelogin did not report Argon2id.");
seedFixtureItems(configPath, config, email, "argon-bw", manifest.items.filter((item) => item.login?.totp));
const tmp = `${configPath}.next`;
writeFileSync(tmp, JSON.stringify({ ...config, argonEmail: email }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
renameSync(tmp, configPath);
console.log("Disposable account prelogin verified Argon2id.");
