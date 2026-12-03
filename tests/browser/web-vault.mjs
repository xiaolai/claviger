import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";
import { totp } from "../fixtures/totp.mjs";

const [configuration, fixturePort, mode, engine] = process.argv.slice(2);
assert(mode === undefined || mode === "--gateway");
assert(engine === undefined || (mode === "--gateway" && engine === "--webkit"));
const config = JSON.parse(await readFile(configuration, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" &&
  config.primaryEmail.endsWith("@claviger.invalid"));
assert(fixturePort && /^[0-9]{4,5}$/.test(fixturePort));
endpoint.port = fixturePort;
const address = new URL(mode === "--gateway" ? "/" : "/fixture/claviger/", endpoint).href;
const browser = await fixtureBrowser(
  config.leafCertificate, engine === "--webkit" ? "webkit" : "chromium",
  engine === undefined ? process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE : undefined,
);

try {
  const page = await browser.newPage(engine === "--webkit" ? { ignoreHTTPSErrors: true } : {});
  page.setDefaultTimeout(15_000);
  const document = await page.goto(address);
  if (mode === "--gateway") {
    assert.equal(document.status(), 200);
    const headers = document.headers();
    assert.equal(headers["cache-control"], "no-store");
    assert.equal(headers["referrer-policy"], "no-referrer");
    assert.equal(headers["strict-transport-security"], "max-age=31536000");
    assert.match(headers["content-security-policy"], /frame-ancestors 'none'/);
    assert.deepEqual(await page.evaluate(async () => {
      const checks = [
        ["POST", "/api/ciphers"],
        ["POST", "/api/sync"],
        ["GET", "/api/sync?excludeDomains=true"],
        ["PUT", "/identity/connect/token"],
        ["GET", "/render-nginx.py"],
        ["GET", "/claviger-capabilities.json"],
        ["PATCH", "/api/ciphers/0cc3a8ca-71b7-4c29-bb84-abc55443e189/claviger-edit-v1"],
      ];
      return await Promise.all(checks.map(async ([method, path]) =>
        (await fetch(path, { method, redirect: "error", credentials: "omit" })).status));
    }), [404, 405, 404, 405, 404, 404, 404]);
    assert.equal(await page.evaluate(async () =>
      (await fetch("/claviger_web_crypto_bg.wasm", { method: "HEAD" })).headers.get("content-type")), "application/wasm");
  }
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  try {
    await page.getByRole("region", { name: "Vault", exact: true }).waitFor();
  } catch {
    throw Error("The Web Vault did not open. " + await page.locator("#status").textContent());
  }
  const items = page.getByRole("list", { name: "Vault items" });
  assert.equal(await items.getByRole("button").count(), 6);
  const search = page.getByLabel("Search vault");
  await search.fill("TOTP");
  assert.equal(await items.getByRole("button").count(), 1);
  await items.getByRole("button", { name: "Claviger TOTP fixture" }).click();
  const before = Math.floor(Date.now() / 1000);
  await page.getByRole("button", { name: "Show verification code" }).click();
  const code = await page.locator(".verification-code").textContent();
  const after = Math.floor(Date.now() / 1000);
  const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert([totp(seed, before, 8), totp(seed, after, 8)].includes(code));

  await search.fill("");
  await items.getByRole("button", { name: "Claviger protected fixture" }).click();
  const detail = page.getByRole("article", { name: "Item details" });
  assert.equal(await detail.getByRole("button", { name: "Edit item" }).count(), 0);
  const proof = page.getByRole("dialog");
  await detail.getByRole("button", { name: "Show Password" }).click();
  await proof.getByRole("button", { name: "Cancel" }).click();
  assert(!(await detail.textContent()).includes("fixture-protected-password"));
  await detail.getByRole("button", { name: "Show Password" }).click();
  await proof.getByLabel("Master password").fill(config.password);
  await proof.getByRole("button", { name: "Verify" }).click();
  await detail.getByText("fixture-protected-password", { exact: true }).waitFor();

  assert.deepEqual(await page.evaluate(async () => [
    localStorage.length, sessionStorage.length, (await indexedDB.databases()).length,
  ]), [0, 0, 0]);
  await page.getByRole("button", { name: "Lock vault" }).click();
  await login.getByRole("button", { name: "Sign in" }).waitFor();
  assert.equal(await items.getByRole("button").count(), 0);
  assert(!(await page.locator("body").textContent()).includes("fixture-protected-password"));
  await page.reload();
  await login.getByRole("button", { name: "Sign in" }).waitFor();
  assert.equal(await items.getByRole("button").count(), 0);
  console.log("Web Vault passed six-item sign-in, search, OTP, protected cancellation and password proof, lock and restart.");
  console.log("The browser retained no local storage, session storage or IndexedDB records.");
  if (mode === "--gateway") console.log("The deployed HTTPS gateway enforced the route, method, asset and header policy.");
} finally {
  await browser.close();
}
