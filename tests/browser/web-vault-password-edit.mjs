import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixturePersistentBrowser } from "../fixtures/browser.mjs";

const [configuration, mode] = process.argv.slice(2);
assert(configuration && (!mode || mode === "--earlier-server"));
const config = JSON.parse(await readFile(configuration, "utf8"));
const endpoint = new URL(config.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  config.primaryEmail.endsWith("@claviger.invalid"));
const profile = await mkdtemp(join(tmpdir(), "claviger-web-vault-password-edit."));
const replacement = "Synthetic Web Vault password replacement";
let context;

try {
  context = await fixturePersistentBrowser(profile, config.leafCertificate, "chromium",
    process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);
  const page = context.pages()[0];
  page.setDefaultTimeout(16_000);
  await page.addInitScript(() => {
    const fetchOriginal = window.fetch.bind(window);
    const writes = window.fixturePasswordWrites = [];
    window.fetch = async (address, options) => {
      if (options?.method !== "PATCH" || !address.pathname.endsWith("/claviger-edit-v1")) {
        return fetchOriginal(address, options);
      }
      const response = await fetchOriginal(address, options);
      writes.push({ body: options.body, status: response.status });
      return writes.length === 1 && response.ok ? new Response(null, { status: 502 }) : response;
    };
  });
  assert.equal((await page.goto(endpoint.href)).status(), 200);
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  const item = page.getByRole("list", { name: "Vault items" })
    .getByRole("button", { name: "Claviger protected fixture" });
  await item.click();
  const edit = page.getByRole("button", { name: "Edit item" });
  const proof = page.getByRole("dialog", { name: "Confirm your master password" });
  const editor = page.locator("#editor");
  const field = editor.getByLabel("Field");
  const password = editor.getByLabel("New password");
  const save = editor.getByRole("button", { name: "Save" });
  const open = async (value) => {
    await edit.click();
    await proof.getByLabel("Master password").fill(value);
    await proof.getByRole("button", { name: "Verify" }).click();
  };
  await open("wrong fixture proof");
  await page.getByRole("status").filter({ hasText: /password/i }).first().waitFor();
  assert.equal(await editor.isVisible(), false);
  await open(config.password);
  await editor.waitFor();
  if (mode) {
    assert.equal(await field.locator('option[value="password"]').count(), 0);
    assert.deepEqual(await page.evaluate(() => window.fixturePasswordWrites), []);
    console.log("The earlier server kept ordinary editing and hid password replacement.");
  } else {
    await field.selectOption("password");
    assert.equal(await password.getAttribute("type"), "password");
    assert.equal(await password.inputValue(), "");
    assert.equal(await save.isEnabled(), false);
    await password.fill(replacement);
    await field.selectOption("notes");
    await field.selectOption("password");
    assert.equal(await password.inputValue(), "");
    await password.fill(replacement);
    await editor.getByRole("button", { name: "Cancel" }).click();
    assert.deepEqual(await page.evaluate(() => window.fixturePasswordWrites), []);
    await open(config.password);
    await field.selectOption("password");
    assert.equal(await password.inputValue(), "");
    await password.fill(replacement);
    await save.click();
    await editor.waitFor({ state: "hidden" });
    const writes = await page.evaluate(() => window.fixturePasswordWrites);
    assert.deepEqual(writes.map(({ status }) => status), [200, 200]);
    assert.equal(writes[0].body, writes[1].body);
    const { operation, change } = JSON.parse(writes[0].body);
    assert.match(operation, /^[0-9a-f-]{36}$/);
    assert.equal(change.field, "changePassword");
    assert.match(change.value, /^2\./);
    assert.ok(!writes[0].body.includes(replacement));
    console.log("The packaged Web Vault required proof, masked the new password, cleared cancelled input and replayed one encrypted operation.");
  }
} finally {
  await context?.close();
  await rm(profile, { recursive: true, force: true });
}
