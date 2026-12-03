import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixtureBrowser } from "../fixtures/browser.mjs";

const [configuration, port, engine] = process.argv.slice(2);
assert(engine === undefined || ["--webkit-fields", "--metadata", "--webkit-metadata"].includes(engine));
const webkit = engine?.startsWith("--webkit-") === true;
const metadata = engine?.endsWith("metadata") === true;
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
  await items.getByRole("button", { name: "Claviger protected fixture", exact: true }).click();
  assert.equal(await items.getByRole("button").count(), 6);
  const detail = page.locator("#detail");
  const edit = detail.getByRole("button", { name: "Edit item" });
  const verification = page.locator("#verification");
  const editor = page.getByRole("dialog", { name: "Edit item" });

  async function openEditor(password) {
    await edit.click();
    await verification.getByLabel("Master password").fill(password);
    const response = page.waitForResponse((response) =>
      response.url().endsWith("/claviger-edit-v1") && response.request().method() === "GET");
    await verification.getByRole("button", { name: "Verify" }).click();
    return await response;
  }

  if (metadata) {
    let writes = 0;
    let reconcileReads = 0;
    page.on("request", (request) => {
      if (request.method() === "PATCH" && request.url().endsWith("/claviger-edit-v1")) writes++;
    });
    await openEditor("incorrect fixture password");
    await detail.getByRole("status").getByText("The master password did not match.").waitFor();
    assert.equal(writes, 0);
    assert.equal(await editor.isVisible(), false);

    const displayed = (field) => detail.getByText(field, { exact: true }).locator("xpath=following-sibling::dd[1]");
    async function save(field, label, option) {
      await editor.getByLabel("Field").selectOption(field);
      assert(await editor.getByRole("button", { name: "Save" }).isDisabled());
      await editor.getByLabel(label, { exact: true }).selectOption({ label: option });
      await editor.getByRole("button", { name: "Save" }).click();
      await editor.waitFor({ state: "hidden" });
      assert.equal(await displayed(label).textContent(), option);
    }

    await openEditor(config.password);
    await editor.waitFor();
    await page.route("**/claviger-edit-v1", async (route) => {
      if (route.request().method() === "PATCH") {
        const response = await route.fetch({ ignoreHTTPSErrors: true, maxRetries: 0 });
        assert.equal(response.status(), 200);
        await route.abort("failed");
      } else {
        reconcileReads++;
        await route.continue();
      }
    });
    await save("folderId", "Folder", "Claviger folder fixture");
    assert.deepEqual([writes, reconcileReads], [1, 1]);
    await page.unroute("**/claviger-edit-v1");

    for (const [field, label, option] of [
      ["favorite", "Favorite", "Yes"], ["favorite", "Favorite", "No"], ["folderId", "Folder", "No folder"],
    ]) {
      await openEditor(config.password);
      await editor.waitFor();
      await save(field, label, option);
    }
    assert.equal(writes, 4);
    await openEditor(config.password);
    await editor.waitFor();
    await editor.getByLabel("Field").selectOption("folderId");
    assert.equal(await page.locator("#edit-folder option").count(), 2);
    await page.evaluate(() => dispatchEvent(new Event("pagehide")));
    await login.getByRole("button", { name: "Sign in" }).waitFor();
    assert.equal(await editor.isVisible(), false);
    assert.equal(await page.locator("#edit-folder option").count(), 0);
    assert.equal(await items.getByRole("button").count(), 0);
    console.log("Web Vault passed protected folder and favorite edits, lost-response readback, and lock.");
  } else if (webkit) {
    await openEditor(config.password);
    const updated = "Claviger WebKit edited fixture";
    await editor.getByLabel("Name", { exact: true }).fill(updated);
    await editor.getByRole("button", { name: "Save" }).click();
    await editor.waitFor({ state: "hidden" });
    await items.getByRole("button", { name: updated, exact: true }).waitFor();

    await openEditor(config.password);
    await editor.getByLabel("Field").selectOption("notes");
    const notes = editor.getByLabel("Notes", { exact: true });
    assert((await notes.inputValue()).length > 0);
    await notes.fill("");
    await editor.getByRole("button", { name: "Save" }).click();
    await editor.waitFor({ state: "hidden" });
    assert.equal(await detail.getByRole("button", { name: "Show Notes" }).count(), 0);
    console.log("The WebKit Web Vault saved a protected name and removed the existing note.");
  } else {
    await edit.click();
    await verification.getByRole("button", { name: "Cancel" }).click();
    assert.equal(await editor.isVisible(), false);

    await openEditor("incorrect fixture password");
    await detail.getByRole("status").getByText("The master password did not match.").waitFor();
    assert.equal(await editor.isVisible(), false);
    const baseResponse = await openEditor(config.password);
    const base = await baseResponse.json();
    const path = new URL(baseResponse.url()).pathname;
    await editor.waitFor();
    const authority = (await baseResponse.request().allHeaders()).authorization;
    assert.deepEqual(await page.evaluate(async ({ path, authority }) => {
      const cases = [
        ["GET", path, false],
        ["PUT", path, true],
        ["GET", path + "?x=1", true],
        ["GET", path.replace("/ciphers/", "/%63iphers/"), true],
        ["POST", "/api/ciphers", true],
      ];
      return await Promise.all(cases.map(async ([method, route, authorized]) =>
        (await fetch(route, { method, headers: authorized ? { authorization: authority } : {} })).status));
    }, { path, authority }), [401, 405, 404, 404, 404]);

    const otherSave = await page.evaluate(async ({ path, authority, base }) =>
      (await fetch(path, {
        method: "PATCH", headers: { authorization: authority, "content-type": "application/json" },
        body: JSON.stringify({
          revision: base.revision, encryptedByKeyId: base.userKeyId,
          change: { field: "name", value: base.cipher.name },
        }),
      })).status, { path, authority, base });
    assert.equal(otherSave, 200);
    await editor.getByLabel("Name", { exact: true }).fill("Claviger stale web draft");
    await editor.getByRole("button", { name: "Save" }).click();
    await editor.getByRole("status").getByText(/The item changed/).waitFor();
    assert.equal(await editor.getByLabel("Name", { exact: true }).inputValue(), "Claviger stale web draft");
    assert(await editor.getByRole("button", { name: "Save" }).isDisabled());
    await editor.getByRole("button", { name: "Cancel" }).click();

    await openEditor(config.password);
    await editor.waitFor();
    let writes = 0;
    let reconciliationReads = 0;
    let committedStatus;
    await page.route("**/claviger-edit-v1", async (route) => {
      if (route.request().method() === "PATCH") {
        writes++;
        const response = await route.fetch({ ignoreHTTPSErrors: true, maxRetries: 0 });
        committedStatus = response.status();
        await route.abort("failed");
      } else {
        reconciliationReads++;
        await route.continue();
      }
    });
    const text = "Claviger conditional Web Vault note";
    await editor.getByLabel("Field").selectOption("notes");
    await editor.getByLabel("Notes", { exact: true }).fill(text);
    await editor.getByRole("button", { name: "Save" }).click();
    await editor.waitFor({ state: "hidden" });
    assert.deepEqual([writes, committedStatus, reconciliationReads], [1, 200, 1]);
    await page.unroute("**/claviger-edit-v1");
    await detail.getByRole("button", { name: "Show Notes" }).click();
    await verification.getByLabel("Master password").fill(config.password);
    await verification.getByRole("button", { name: "Verify" }).click();
    await detail.getByText(text, { exact: true }).waitFor();

    await openEditor(config.password);
    await editor.waitFor();
    await page.evaluate(() => dispatchEvent(new Event("pagehide")));
    await login.getByRole("button", { name: "Sign in" }).waitFor();
    assert.equal(await editor.isVisible(), false);
    assert.equal(await page.locator("#edit-notes").inputValue(), "");
    assert.equal(await items.getByRole("button").count(), 0);
    assert.deepEqual(await page.evaluate(async () => [
      localStorage.length, sessionStorage.length, (await indexedDB.databases()).length,
    ]), [0, 0, 0]);
    console.log("Web Vault passed protected proof, stale-save refusal, lost-response readback without retry, lock, and gateway route controls.");
  }
} finally {
  await browser.close();
}
