import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { fixtureBrowser } from "./browser.mjs";
import { totp } from "./totp.mjs";

const configPath = process.argv[2];
if (!configPath) throw new Error("Usage: node enable-mfa.mjs /path/to/fixture-config.json");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const url = new URL(config.url);
if (url.protocol !== "https:" || url.hostname !== "localhost" || !config.mfaEmail.endsWith("@claviger.invalid")) {
  throw new Error("MFA enrollment is restricted to disposable fixture accounts.");
}
const browser = await fixtureBrowser(config.leafCertificate ?? config.certificate);
let secret;
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(15_000);
  await page.goto(config.url);
  await page.getByTestId("login-email-input").fill(config.mfaEmail);
  await page.getByTestId("login-continue-button").click();
  await page.getByTestId("login-master-password-input").fill(config.password);
  await page.getByTestId("login-submit-button").click();
  await page.waitForURL(/vault|setup-extension/);
  await page.goto(`${config.url}/#/settings/security/two-factor`);
  await page.getByRole("heading", { name: /two.step login/i }).first().waitFor();
  await page.getByRole("button", { name: "Manage", exact: true }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.locator("input[type=password]").fill(config.password);
  await dialog.getByRole("button", { name: "Continue", exact: true }).click();
  secret = (await dialog.locator("code").textContent()).trim();
  await dialog.locator("input[type=text]").fill(totp(secret));
  const [response] = await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).pathname === "/api/two-factor/authenticator"
      && ["PUT", "POST"].includes(response.request().method())),
    dialog.getByRole("button", { name: "Turn on", exact: true }).click(),
  ]);
  const result = await response.json();
  if (!response.ok() || result.authenticator?.enabled !== true) {
    throw new Error("Disposable authenticator enrollment failed.");
  }
} finally {
  await browser.close();
}
const tempPath = `${configPath}.next`;
writeFileSync(tempPath, JSON.stringify({ ...config, mfaSecret: secret }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
renameSync(tempPath, configPath);
console.log("Disposable account enrolled in authenticator MFA through Web Vault.");
