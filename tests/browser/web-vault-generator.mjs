import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";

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
    Object.defineProperty(navigator.clipboard, "writeText", {
      value: async (text) => { window.clavigerCopied.push(text); },
    });
  });
  await page.goto(address.href);
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  const entry = page.getByRole("button", { name: "Generator" });
  await entry.waitFor();
  const vaultRequests = [];
  page.on("request", (request) => {
    if (/^\/(api|identity)\//.test(new URL(request.url()).pathname)) vaultRequests.push(request.method());
  });

  await entry.click();
  const dialog = page.getByRole("dialog", { name: "Generator" });
  const generate = dialog.getByRole("button", { name: "Generate", exact: true });
  const copy = dialog.getByRole("button", { name: "Copy", exact: true });
  const value = page.locator("#generated-value");
  await dialog.getByLabel("Length").fill("24");
  await generate.click();
  const first = await value.inputValue();
  assert(first.length === 24 && /[A-Z]/.test(first) && /[a-z]/.test(first) && /[0-9]/.test(first) && /[^A-Za-z0-9]/.test(first));
  await generate.click();
  assert((await value.inputValue()) !== first);
  for (const name of ["Uppercase", "Lowercase", "Symbols"]) await dialog.getByRole("checkbox", { name }).uncheck();
  assert.equal(await value.inputValue(), "");
  assert.equal(await copy.isDisabled(), true);
  await generate.click();
  assert(/^\d{24}$/.test(await value.inputValue()));
  await dialog.getByRole("checkbox", { name: "Digits" }).uncheck();
  await generate.click();
  await dialog.getByText("Choose a length of 8–128 and at least one character type.").waitFor();
  assert.equal(await value.inputValue(), "");

  await dialog.getByLabel("Mode").selectOption("passphrase");
  await dialog.getByLabel("Words").fill("8");
  await generate.click();
  const phrase = await value.inputValue();
  assert(/^[a-z]+(?:-[a-z]+){7}$/.test(phrase));
  await copy.click();
  await dialog.getByText("Copied.", { exact: true }).waitFor();
  assert(await page.evaluate((expected) => window.clavigerCopied.length === 1 && window.clavigerCopied[0] === expected, phrase));
  await dialog.getByRole("button", { name: "Done" }).click();
  await page.waitForFunction(() => document.querySelector("#generated-value").value === "");

  await entry.click();
  await generate.click();
  assert((await value.inputValue()).length === 20);
  await page.evaluate(() => document.querySelector("#lock").click());
  await login.getByRole("button", { name: "Sign in" }).waitFor();
  assert.equal(await dialog.isVisible(), false);
  assert.equal(await value.inputValue(), "");
  assert.deepEqual(vaultRequests, []);
  console.log("Password and passphrase options, clipboard API handoff, close and lock passed. Generation sent zero vault requests.");
} finally {
  await browser.close();
}
