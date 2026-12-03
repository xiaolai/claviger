import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixturePersistentBrowser } from "../fixtures/browser.mjs";

const [configuration, engine = "chromium", mode] = process.argv.slice(2);
assert(["chromium", "webkit"].includes(engine) && (!mode || mode === "--read-only" || mode === "--stock"));
const config = JSON.parse(await readFile(configuration, "utf8"));
const origin = new URL(config.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" && origin.port &&
  config.primaryEmail.endsWith("@claviger.invalid"));
const profile = await mkdtemp(join(tmpdir(), "claviger-web-attachment-writes."));
const name = "Claviger résumé " + engine + ".bin";
const source = Buffer.from([0, 255, 32, 157, 0, 92, 10, 0, 211, 177, 16, 1, 7]);
let context;
let page;

async function launch() {
  context = await fixturePersistentBrowser(profile, config.leafCertificate, engine, process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);
  page = context.pages()[0];
  page.setDefaultTimeout(16_000);
  await page.addInitScript(() => {
    const transport = window.fetch.bind(window);
    const probe = window.attachmentFixture = { writes: [] };
    window.fetch = async (address, options) => {
      const isWrite = address instanceof URL
        && /\/api\/ciphers\/[0-9a-f-]{36}\/claviger-attachments-v1(?:\/[0-9a-f]{20})?$/.test(address.pathname)
        && ["POST", "DELETE"].includes(options?.method)
        && options.headers instanceof Headers;
      if (!isWrite) return transport(address, options);
      let request;
      if (options.method === "POST") {
        const part = options.body.get("data");
        const bytes = new Uint8Array(await part.arrayBuffer());
        const sha256 = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
        request = { body: JSON.parse(options.body.get("metadata")), firstByte: bytes[0],
          wireFilename: part.name, digest: Array.from(sha256, (byte) => byte.toString(16).padStart(2, "0")).join("") };
      } else {
        request = { body: JSON.parse(options.body) };
      }
      probe.writes.push(request);
      const response = await transport(address, options);
      if (probe.drop === options.method) {
        probe.drop = undefined;
        probe.receipt = response.ok ? await response.clone().json() : { status: response.status };
        throw new TypeError("Disposable fixture withheld the attachment acknowledgement.");
      }
      return response;
    };
  });
  assert.equal((await page.goto(origin.href)).status(), 200);
}

async function signIn(select = false) {
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Lock vault" }).waitFor();
  if (select) {
    await page.getByRole("list", { name: "Vault items" })
      .getByRole("button", { name: "Claviger conditional note contender" }).click();
  }
}

function details() {
  return page.getByRole("article", { name: "Item details" });
}

async function prove(password) {
  const dialog = page.getByRole("dialog", { name: "Confirm your master password" });
  await dialog.getByLabel("Master password").fill(password);
  await dialog.getByRole("button", { name: "Verify" }).click();
}

async function selectFile() {
  const chooser = page.waitForEvent("filechooser");
  await details().getByRole("button", { name: "Add attachment" }).click();
  await (await chooser).setFiles({ name, mimeType: "application/octet-stream", buffer: source });
}

async function recoveryShape() {
  return page.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const handle = indexedDB.open("claviger-attachment-recovery", 1);
      handle.onsuccess = () => resolve(handle.result);
      handle.onerror = () => reject(handle.error);
    });
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction("pending").objectStore("pending").getAll();
        request.onsuccess = () => resolve(request.result.map((record) => ({
          fields: Object.keys(record).sort(),
          type: record.data instanceof Blob ? "blob" : record.data === null ? "null" : "other",
          size: record.data?.size ?? 0,
          sealed: typeof record.sealed === "string" && record.sealed.startsWith("2."),
        })));
        request.onerror = () => reject(request.error);
      });
    } finally { db.close(); }
  });
}

try {
  await launch();
  await signIn(true);
  if (mode) {
    assert.equal(await details().getByRole("button", { name: "Add attachment" }).count(), 0);
    assert.equal(await details().getByRole("button", { name: "Download protected attachment" }).count(), 1);
    const path = "/api/ciphers/0cc3a8ca-71b7-4c29-bb84-abc55443e189/claviger-attachments-v1";
    assert.equal(await page.evaluate(async ({ path, enabled }) => {
      const uri = enabled ? "/api/config" : path;
      return (await fetch(uri, { redirect: "error" })).status;
    }, { path, enabled: mode === "--stock" }), mode === "--stock" ? 200 : 404);
    console.log(engine + " hid attachment writes and kept downloads available in " + mode.slice(2) + " mode.");
  } else {
    const add = details().getByRole("button", { name: "Add attachment" });
    await add.waitFor();
    assert.equal(await details().getByRole("button", { name: "Download protected attachment" }).count(), 1);
    const id = "0cc3a8ca-71b7-4c29-bb84-abc55443e189";
    const route = "/api/ciphers/" + id + "/claviger-attachments-v1";
    assert.deepEqual(await page.evaluate(async (route) => {
      const removal = route + "/0123456789abcdef0123";
      return Promise.all([
        fetch(route), fetch(route + "?x=1"), fetch(route, { method: "PUT" }),
        fetch(route, { method: "POST", headers: { Authorization: "Bearer fixture", "Content-Type": "application/json" }, body: "{}" }),
        fetch(removal, { method: "POST" }),
        fetch(removal, { method: "DELETE", headers: { Authorization: "Bearer fixture", "Content-Type": "text/plain" }, body: "{}" }),
      ].map((request) => request.then((response) => response.status)));
    }, route), [401, 404, 405, 415, 405, 415]);
    await selectFile();
    await prove("wrong fixture password");
    await page.getByText("The master password did not match.").waitFor();
    assert.deepEqual(await page.evaluate(() => window.attachmentFixture.writes), []);
    assert.deepEqual(await recoveryShape(), []);

    await page.evaluate(() => { window.attachmentFixture.drop = "POST"; });
    await selectFile();
    await prove(config.password);
    await page.getByText("The attachment change could not be confirmed.").waitFor();
    const uploaded = await page.evaluate(() => window.attachmentFixture);
    assert(uploaded.receipt && /^[0-9a-f]{20}$/.test(uploaded.receipt.attachmentId));
    const newID = uploaded.receipt.attachmentId;
    const preparedItem = uploaded.receipt.cipher.id;
    assert.equal(uploaded.writes.length, 1);
    const [uploadRequest] = uploaded.writes;
    assert.equal(uploadRequest.firstByte, 2);
    assert.equal(uploadRequest.wireFilename, "sealed.bin");
    assert.equal(uploadRequest.digest, uploadRequest.body.sha256);
    assert(!JSON.stringify(uploadRequest).includes(name));
    assert.deepEqual(await recoveryShape(), [{ fields: ["data", "id", "sealed"], type: "blob", size: 65, sealed: true }]);
    await context.close();
    await launch();

    await signIn();
    await page.getByText("An attachment change is ready to retry.").waitFor();
    await page.getByRole("button", { name: "Retry attachment change" }).click();
    await prove(config.password);
    await details().getByText("Attachment uploaded.").waitFor();
    assert.deepEqual(await page.evaluate(() => window.attachmentFixture.writes), [uploadRequest]);
    assert.deepEqual(await recoveryShape(), []);
    const group = details().locator('[data-attachment-id="' + newID + '"]');
    await group.getByRole("button", { name: /^Download protected attachment/ }).waitFor();
    assert(!(await details().textContent()).includes(name));
    const download = page.waitForEvent("download");
    await group.getByRole("button", { name: /^Download protected attachment/ }).click();
    await prove(config.password);
    const saved = await download;
    // The macOS WebKit file chooser may return the decomposed spelling of a filename.
    assert.equal(saved.suggestedFilename().normalize("NFC"), name.normalize("NFC"));
    assert((await readFile(await saved.path())).equals(source));

    await page.evaluate(() => { window.attachmentFixture.drop = "DELETE"; });
    await group.getByRole("button", { name: /^Remove protected attachment/ }).click();
    await prove(config.password);
    await page.getByText("The attachment change could not be confirmed.").waitFor();
    const removed = await page.evaluate(() => window.attachmentFixture);
    assert.equal(removed.receipt.attachmentId, newID);
    assert.equal(removed.receipt.cipher.id, preparedItem);
    assert.equal(removed.writes.length, 2);
    const removalRequest = removed.writes[1];
    assert.deepEqual(await recoveryShape(), [{ fields: ["data", "id", "sealed"], type: "null", size: 0, sealed: true }]);
    await context.close();
    await launch();

    await signIn();
    await page.getByRole("button", { name: "Retry attachment change" }).click();
    await prove(config.password);
    await details().getByText("Attachment removed.").waitFor();
    assert.deepEqual(await page.evaluate(() => window.attachmentFixture.writes), [removalRequest]);
    assert.equal(await details().locator('[data-attachment-id="' + newID + '"]').count(), 0);
    assert.equal(await details().getByRole("button", { name: "Download protected attachment" }).count(), 1);
    assert.deepEqual(await recoveryShape(), []);
    console.log(engine + " passed protected proof, restart recovery for upload and removal, encrypted storage, and exact file download.");
  }
} finally {
  await context?.close();
  await rm(profile, { force: true, recursive: true });
}
