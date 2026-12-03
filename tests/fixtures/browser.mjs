import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { chromium, webkit } from "playwright";

function requireTestHostOnMac() {
  if (process.platform !== "darwin") return;
  const rolePath = join(homedir(), ".config", "claviger", "host-role");
  let roles = [];
  try {
    roles = readFileSync(rolePath, "utf8").trim().split(/\s+/).filter(Boolean);
  } catch {
    roles = [];
  }
  if (!roles.includes("test")) {
    throw new Error(
      `Refused: Playwright browser E2E must run on a dedicated macOS test host (~/.config/claviger/host-role containing 'test'), never on the active Mac.`
    );
  }
}

function fixtureLaunch(certificate, engine, executablePath) {
  requireTestHostOnMac();
  if (engine === "webkit") return [webkit, {}];
  if (engine !== "chromium") throw new TypeError("Unsupported fixture browser engine.");
  const publicKey = execFileSync("openssl", ["x509", "-in", certificate, "-pubkey", "-noout"]);
  const der = execFileSync("openssl", ["pkey", "-pubin", "-outform", "DER"], { input: publicKey });
  const fingerprint = execFileSync("openssl", ["dgst", "-sha256", "-binary"], { input: der }).toString("base64");
  return [chromium, { executablePath, args: [`--ignore-certificate-errors-spki-list=${fingerprint}`] }];
}

export function fixtureBrowser(certificate, engine = "chromium", executablePath) {
  const [browser, options] = fixtureLaunch(certificate, engine, executablePath);
  return browser.launch(options);
}

export function fixturePersistentBrowser(profile, certificate, engine = "chromium", executablePath) {
  const [browser, options] = fixtureLaunch(certificate, engine, executablePath);
  return browser.launchPersistentContext(profile, { ...options, acceptDownloads: true, ignoreHTTPSErrors: engine === "webkit" });
}

export async function registerFixtureAccount(page, config, email) {
  await page.goto(`${config.url}/#/register`);
  await page.locator("input[type=email]").fill(email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("input[type=password]").first().fill(config.password);
  await page.locator("input[type=password]").nth(1).fill(config.password);
  const breaches = page.locator("input[type=checkbox]");
  if (await breaches.isChecked()) await breaches.uncheck();
  await page.getByRole("button", { name: "Create account" }).click();
  await page.waitForURL(/login|setup-extension|#\/vault/, { timeout: 20_000 });
}
