import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";

const [configuration, engine = "chromium"] = process.argv.slice(2);
assert(["chromium", "webkit"].includes(engine));
const config = JSON.parse(await readFile(configuration, "utf8"));
const origin = new URL(config.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" && origin.port &&
  config.primaryEmail.endsWith("@claviger.invalid"));
const browser = await fixtureBrowser(config.leafCertificate, engine, process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);

try {
  const page = await browser.newPage({ acceptDownloads: true, ignoreHTTPSErrors: engine === "webkit" });
  page.setDefaultTimeout(15_000);
  const requests = [];
  let unscheduledDownload = 0;
  page.on("download", () => { ++unscheduledDownload; });
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.hostname === "outside.claviger.invalid") requests.push(["outside"]);
    if (/^\/api\/ciphers\/[a-f0-9-]+\/attachment\/[a-f0-9]{20}$/.test(url.pathname)) {
      requests.push(["metadata", Boolean(request.headers().authorization)]);
    } else if (url.pathname.startsWith("/attachments/")) {
      requests.push(["bytes", Boolean(request.headers().authorization)]);
    }
  });
  await page.route("https://outside.claviger.invalid/**", (route) => route.abort());
  const document = await page.goto(origin.href);
  assert.equal(document.status(), 200);
  const id = "0cc3a8ca-71b7-4c29-bb84-abc55443e189";
  const metadataPath = "/api/ciphers/" + id + "/attachment/0123456789abcdef0123";
  const blobPath = "/attachments/" + id + "/0123456789abcdef0123";
  assert.deepEqual(await page.evaluate(async ({ metadataPath, blobPath }) => {
    const attempts = [
      [metadataPath, "GET", {}], [metadataPath + "?extra=1", "GET", {}], [metadataPath, "POST", {}],
      [blobPath, "GET", {}], [blobPath + "?token=fixture&extra=1", "GET", {}],
      [blobPath + "?token=fixture", "GET", { Authorization: "Bearer fixture" }],
      [blobPath + "?token=fixture", "DELETE", {}],
    ];
    return Promise.all(attempts.map(async ([path, method, headers]) =>
      (await fetch(path, { method, headers, redirect: "error" })).status));
  }, { metadataPath, blobPath }), [401, 404, 405, 404, 404, 400, 405]);
  requests.length = 0;

  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("list", { name: "Vault items" }).getByRole("button", { name: "Claviger conditional note contender" }).click();
  const details = page.getByRole("article", { name: "Item details" });
  const button = details.getByRole("button", { name: "Download protected attachment" });
  const dialog = page.getByRole("dialog", { name: "Confirm your master password" });
  const feedback = details.getByRole("status");
  const authorize = async (password) => {
    await button.click();
    await dialog.getByLabel("Master password").fill(password);
    await dialog.getByRole("button", { name: "Verify" }).click();
  };
  assert(!(await details.textContent()).includes("claviger-edit-proof.txt"));
  await authorize("incorrect fixture password");
  await feedback.getByText("The master password did not match.").waitFor();
  assert.deepEqual(requests, []);

  const metadataPattern = "**/api/ciphers/*/attachment/*";
  let originChanged = false;
  const replaceOrigin = async (route) => {
    try {
      const response = await route.fetch();
      const metadata = await response.json();
      const attachmentOrigin = config.attachmentOrigin ?? origin.origin;
      if (!metadata.url.startsWith(attachmentOrigin + "/attachments/")) throw Error("Invalid fixture metadata.");
      metadata.url = metadata.url.replace(attachmentOrigin, "https://outside.claviger.invalid");
      originChanged = true;
      await route.fulfill({ response, json: metadata });
    } catch {
      await route.abort();
    }
  };
  await page.route(metadataPattern, replaceOrigin);
  await authorize(config.password);
  await feedback.getByText("The attachment could not be downloaded.").waitFor();
  assert(originChanged);
  assert.deepEqual(requests, [["metadata", true]]);
  assert.equal(unscheduledDownload, 0);
  await page.unroute(metadataPattern, replaceOrigin);

  requests.length = 0;
  const saved = page.waitForEvent("download");
  const blobResponse = page.waitForResponse((response) => new URL(response.url()).pathname.startsWith("/attachments/"));
  await authorize(config.password);
  const download = await saved;
  assert.equal(download.suggestedFilename(), "claviger-edit-proof.txt");
  assert.equal(await readFile(await download.path(), "utf8"), "Claviger synthetic attachment preserved during conditional edit.");
  assert.deepEqual(requests, [["metadata", true], ["bytes", false]]);
  const response = await blobResponse;
  assert.equal(response.headers()["content-disposition"], "attachment");
  assert.equal(response.headers()["content-type"], "application/octet-stream");

  let resume;
  const paused = new Promise((resolve) => { resume = resolve; });
  const holdBytes = async (route) => {
    await paused;
    await route.abort().catch(() => {});
  };
  await page.route("**/attachments/**", holdBytes);
  try {
    const pending = page.waitForRequest((request) => new URL(request.url()).pathname.startsWith("/attachments/"));
    await authorize(config.password);
    await pending;
    await page.getByRole("button", { name: "Lock vault" }).click();
    await login.getByRole("button", { name: "Sign in" }).waitFor();
    assert.equal(await details.getByRole("button", { name: "Download protected attachment" }).count(), 0);
  } finally {
    resume();
    await page.unroute("**/attachments/**", holdBytes);
  }
  assert.equal(unscheduledDownload, 1);
  console.log(engine + " passed exact attachment bytes, wrong proof, foreign-origin refusal, gateway policy, and cancellation on lock.");
} finally {
  await browser.close();
}
