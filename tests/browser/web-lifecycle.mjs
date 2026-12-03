import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";

const [configuration, port, mode] = process.argv.slice(2);
assert(mode === undefined || mode === "--webkit");
const webkit = mode === "--webkit";
const config = JSON.parse(await readFile(configuration, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" &&
  endpoint.href === endpoint.origin + "/" && config.primaryEmail.endsWith("@claviger.invalid"));
assert(/^[0-9]{4,5}$/.test(port));
endpoint.port = port;

const browser = await fixtureBrowser(config.leafCertificate, webkit ? "webkit" : "chromium",
  webkit ? undefined : process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);
try {
  const page = await browser.newPage(webkit ? { ignoreHTTPSErrors: true } : {});
  page.setDefaultTimeout(15_000);
  await page.goto(endpoint.href);
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  const items = page.getByRole("list", { name: "Vault items" });
  const name = "Claviger protected fixture";
  const item = items.getByRole("button", { name, exact: true });
  await item.click();
  const detail = page.locator("#detail");
  const proof = page.locator("#verification");
  const status = detail.getByRole("status");
  const target = "**/claviger-lifecycle-v1";
  let writes = 0;
  let reads = 0;
  let observedCommit;
  async function intercept(route) {
    if (route.request().method() === "PATCH" && observedCommit === undefined) {
      const response = await route.fetch({ ignoreHTTPSErrors: true, maxRetries: 0 });
      observedCommit = response.status();
      await route.abort("failed");
    } else {
      await route.continue();
    }
  }
  page.on("request", (request) => {
    if (!request.url().endsWith("/claviger-lifecycle-v1")) return;
    if (request.method() === "GET") reads++;
    if (request.method() === "PATCH") writes++;
  });
  if (!webkit) await page.route(target, intercept);

  async function act(action, password) {
    await detail.getByRole("button", { name: action, exact: true }).click();
    await proof.getByLabel("Master password").fill(password);
    await proof.getByRole("button", { name: "Verify" }).click();
  }

  await act("Archive", "incorrect fixture password");
  await status.getByText("The master password did not match.").waitFor();
  assert.equal(writes, 0);
  const beforeArchive = reads;
  await act("Archive", config.password);
  await detail.getByRole("heading", { name: "Archive & Trash" }).waitFor();
  await detail.getByRole("button", { name: "Unarchive" }).waitFor();
  assert.deepEqual([writes, observedCommit, reads - beforeArchive], webkit ? [1, undefined, 1] : [1, 200, 2]);
  assert.equal(await item.count(), 0);

  await act("Move to Trash", config.password);
  await detail.getByRole("button", { name: "Restore" }).waitFor();
  await act("Restore", config.password);
  await detail.getByRole("button", { name: "Unarchive" }).waitFor();
  await act("Unarchive", config.password);
  await item.waitFor();
  assert.equal(writes, 4);
  assert.equal(await detail.getByText(name, { exact: true }).count(), 0);
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  await login.waitFor();
  assert.equal(await item.count(), 0);
  console.log(webkit ? "WebKit passed Web Vault lifecycle transitions, wrong proof and lock." :
    "Web Vault passed lifecycle transitions, wrong proof, committed-response recovery without replay, and lock.");
} finally {
  await browser.close();
}
