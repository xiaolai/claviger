import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";
import { manifest } from "../fixtures/fixture-cli.mjs";
import { totp } from "../fixtures/totp.mjs";

const [configuration] = process.argv.slice(2);
const config = JSON.parse(await readFile(configuration, "utf8"));
const address = new URL(config.url);
assert(address.protocol === "https:" && address.hostname === "localhost" && address.port &&
  config.primaryEmail.endsWith("@claviger.invalid"));
const browser = await fixtureBrowser(config.leafCertificate, "chromium", process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);

try {
  const page = await browser.newPage();
  page.setDefaultTimeout(15_000);
  await page.addInitScript(() => {
    window.clavigerCopied = [];
    Object.defineProperty(navigator.clipboard, "writeText", { value: async (value) => {
      window.clavigerCopied.push({ value, userActivation: navigator.userActivation.isActive });
    } });
  });
  await page.goto(address.href);
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  const items = page.getByRole("list", { name: "Vault items" });
  const detail = page.getByRole("article", { name: "Item details" });
  const copied = () => page.evaluate(() => window.clavigerCopied);
  const prompt = page.getByRole("dialog", { name: "Confirm your master password" });
  const proof = prompt.getByLabel("Master password");
  const verify = prompt.getByRole("button", { name: "Verify" });

  await items.getByRole("button", { name: "Claviger protected fixture", exact: true }).click();
  const copyPassword = detail.getByRole("button", { name: "Copy Password", exact: true });
  await copyPassword.click();
  await prompt.getByRole("button", { name: "Cancel" }).click();
  assert.deepEqual(await copied(), []);
  await copyPassword.click();
  await proof.fill("incorrect disposable proof");
  await verify.click();
  await detail.getByText("The value could not be disclosed.").waitFor();
  assert.deepEqual(await copied(), []);

  await detail.getByRole("button", { name: "Show Password", exact: true }).click();
  await proof.fill(config.password);
  await verify.click();
  await detail.getByText("fixture-protected-password", { exact: true }).waitFor();
  await copyPassword.click();
  assert.equal(await proof.inputValue(), "");
  await proof.fill(config.password);
  await verify.click();
  await detail.getByText("Copied.", { exact: true }).waitFor();
  assert.deepEqual(await copied(), [{ value: "fixture-protected-password", userActivation: true }]);

  const { itemName, base32, digits } = manifest.otpVector;
  await items.getByRole("button", { name: itemName, exact: true }).click();
  const before = Math.floor(Date.now() / 1000);
  await detail.getByRole("button", { name: "Copy verification code", exact: true }).click();
  const after = Math.floor(Date.now() / 1000);
  const writes = await copied();
  assert.equal(writes.length, 2);
  assert([totp(base32, before, digits), totp(base32, after, digits)].includes(writes[1].value));
  assert.equal(writes[1].userActivation, true);
  assert.equal(await detail.locator(".verification-code").textContent(), "");

  await items.getByRole("button", { name: "Claviger protected fixture", exact: true }).click();
  await copyPassword.click();
  await proof.fill(config.password);
  await page.evaluate(() => document.querySelector("#lock").click());
  await login.getByRole("button", { name: "Sign in" }).waitFor();
  assert.equal(await copied().then((entries) => entries.length), 2);
  assert.equal(await page.locator("#proof").inputValue(), "");
  console.log("Protected copy refused cancellation and wrong proof, requested fresh proof after reveal, and cleared pending copy on lock.");
  console.log("Protected password and current OTP reached the test clipboard with user activation. Copy did not reveal the OTP.");
} finally {
  await browser.close();
}
