import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";

const [configuration, mode] = process.argv.slice(2);
assert(mode === undefined || mode === "--filters");
const config = JSON.parse(await readFile(configuration, "utf8"));
const address = new URL(config.url);
assert(address.protocol === "https:" && address.hostname === "localhost" && address.port &&
  config.primaryEmail.endsWith("@claviger.invalid"));
const browser = await fixtureBrowser(config.leafCertificate, "chromium", process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);

try {
  const page = await browser.newPage();
  page.setDefaultTimeout(15_000);
  await page.goto(address.href);
  const login = page.locator("#login");
  const sync = page.getByRole("button", { name: "Sync now" });
  const items = page.locator("#items button");
  const feedback = page.locator("#sync-status");
  const folder = page.locator("#vault-folder");
  const kind = page.getByLabel("Item type");
  const favorites = page.getByRole("checkbox", { name: "Favorites only" });
  const search = page.getByLabel("Search vault");
  const detail = page.locator("#detail");
  const signIn = async () => {
    await login.getByLabel("Email").fill(config.primaryEmail);
    await login.getByLabel("Master password").fill(config.password);
    await login.getByRole("button", { name: "Sign in" }).click();
    await sync.waitFor();
  };
  const waitForStatus = (message) => page.getByText(message, { exact: true }).waitFor();
  await signIn();
  const count = await items.count();
  assert(count > 0);
  if (mode === "--filters") {
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
    await folder.selectOption({ label: "Claviger folder fixture" });
    assert.deepEqual(await items.allTextContents(), ["Claviger exact fill fixture"]);
    await items.first().click();
    await kind.selectOption("card");
    assert.equal(await items.count(), 0);
    assert.equal(await detail.textContent(), "Select a vault item.");
    await folder.selectOption("");
    assert.deepEqual(await items.allTextContents(), ["Claviger card fixture"]);
    await favorites.check();
    assert.equal(await items.count(), 0);
    await kind.selectOption("login");
    assert.deepEqual(await items.allTextContents(), ["Claviger exact fill fixture"]);
    await search.fill("TOTP");
    assert.equal(await items.count(), 0);
    await favorites.uncheck();
    assert.deepEqual(await items.allTextContents(), ["Claviger TOTP fixture"]);
    await folder.selectOption("none");
    assert.deepEqual(await items.allTextContents(), ["Claviger TOTP fixture"]);
    await items.first().click();
    await detail.getByRole("button", { name: "Show verification code" }).click();
    await detail.locator(".verification-code").waitFor();
    await favorites.check();
    assert.equal(await detail.locator(".verification-code").count(), 0);
    await favorites.uncheck();
    await search.fill("");
    await folder.selectOption("");
    await kind.selectOption("");
    assert.equal(await items.count(), count);
  }
  await items.first().click();
  const original = await detail.locator("h2").textContent();

  let behavior = "unavailable";
  let syncRequests = 0;
  let refreshRequests = 0;
  let usedRenewedAuthorization = false;
  let renewedAuthorization;
  let refreshWellFormed = false;
  let refreshStatus;
  await page.route("**/api/sync", async (route) => {
    syncRequests++;
    if (behavior === "unavailable") return route.fulfill({ status: 503 });
    if (behavior === "unauthorized") return route.fulfill({ status: 401 });
    if (behavior === "renew") {
      behavior = "apply";
      return route.fulfill({ status: 401 });
    }
    usedRenewedAuthorization = Boolean(renewedAuthorization &&
      renewedAuthorization === route.request().headers().authorization);
    const upstream = await route.fetch();
    const snapshot = await upstream.json();
    const ciphers = Object.hasOwn(snapshot, "ciphers") ? "ciphers" : "Ciphers";
    snapshot[ciphers] = [];
    const headers = upstream.headers();
    delete headers["content-length"];
    delete headers["content-encoding"];
    await route.fulfill({ status: upstream.status(), headers, json: snapshot });
  });
  await page.route("**/identity/connect/token", async (route) => {
    const form = new URLSearchParams(route.request().postData());
    if (form.get("grant_type") !== "refresh_token") return route.continue();
    refreshRequests++;
    refreshWellFormed = Array.from(form.keys()).sort().join(",") === "client_id,grant_type,refresh_token" &&
      form.get("client_id") === "web" && Boolean(form.get("refresh_token")) &&
      !route.request().headers().authorization && !route.request().headers()["auth-email"];
    const upstream = await route.fetch();
    refreshStatus = upstream.status();
    if (refreshStatus === 200) renewedAuthorization = "Bearer " + (await upstream.json()).access_token;
    await route.fulfill({ response: upstream });
  });

  await sync.click();
  await waitForStatus("Couldn’t sync. Try again.");
  assert.equal(await items.count(), count);
  assert.equal(await detail.locator("h2").textContent(), original);
  assert.deepEqual([syncRequests, refreshRequests], [1, 0]);

  behavior = "renew";
  await sync.click();
  await waitForStatus("Vault synced.");
  assert.equal(await items.count(), 0);
  assert.equal(await detail.textContent(), "Select a vault item.");
  assert.deepEqual([syncRequests, refreshRequests, refreshStatus, refreshWellFormed, usedRenewedAuthorization], [3, 1, 200, true, true]);
  const storage = await page.evaluate(async () => {
    const databases = (await indexedDB.databases()).map(({ name }) => name);
    let recoveryRecords = 0;
    if (databases.includes("claviger-attachment-recovery")) {
      const db = await new Promise((resolve, reject) => {
        const open = indexedDB.open("claviger-attachment-recovery");
        open.onsuccess = () => resolve(open.result);
        open.onerror = () => reject(open.error);
      });
      try {
        recoveryRecords = await new Promise((resolve, reject) => {
          const count = db.transaction("pending").objectStore("pending").count();
          count.onsuccess = () => resolve(count.result);
          count.onerror = () => reject(count.error);
        });
      } finally { db.close(); }
    }
    return { local: localStorage.length, session: sessionStorage.length, databases, recoveryRecords };
  });
  assert.deepEqual([storage.local, storage.session, storage.recoveryRecords], [0, 0, 0]);
  assert(storage.databases.every((name) => name === "claviger-attachment-recovery"));

  behavior = "unauthorized";
  await sync.click();
  await login.getByText("Your session expired. Sign in again.").waitFor();
  assert.deepEqual([syncRequests, refreshRequests, refreshStatus], [5, 2, 200]);
  assert.equal(await sync.isVisible(), false);

  await page.unroute("**/api/sync");
  await signIn();
  if (mode === "--filters") {
    await folder.selectOption({ label: "Claviger folder fixture" });
    await kind.selectOption("card");
    await favorites.check();
    await search.fill("Fixture");
  }
  const releaseRequest = Promise.withResolvers();
  await page.route("**/api/sync", async (route) => {
    await releaseRequest.promise;
    await route.fulfill({ json: { profile: {} } });
  });
  await Promise.all([page.waitForRequest("**/api/sync"), sync.click()]);
  await page.getByRole("button", { name: "Lock vault" }).click();
  releaseRequest.resolve();
  await page.unrouteAll({ behavior: "wait" });
  await login.getByRole("button", { name: "Sign in" }).waitFor();
  assert.equal(await items.count(), 0);
  assert.equal(await feedback.textContent(), "");
  if (mode === "--filters") {
    assert.equal(await folder.locator("option").count(), 0);
    assert.equal(await kind.inputValue(), "");
    assert.equal(await page.locator("#vault-favorites").isChecked(), false);
    assert.equal(await search.inputValue(), "");
    console.log("Folder, item type, Favorites and search compose, clear hidden OTP details and reset on lock.");
  }
  console.log("Web Vault applied a fresh snapshot after one real token renewal and cleared its removed selection.");
  console.log("Service unavailable retained the current view, a repeated 401 locked the vault, and manual lock cleared an in-flight sync.");
  console.log("The test found no local storage, session storage or IndexedDB session data.");
} finally {
  await browser.close();
}
