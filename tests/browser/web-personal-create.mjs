import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixtureBrowser } from "../fixtures/browser.mjs";

const [configuration, engine = "chromium"] = process.argv.slice(2);
const config = JSON.parse(await readFile(configuration, "utf8"));
for (const raw of [config.url, config.oracle]) {
  const url = new URL(raw);
  assert(url.protocol === "https:" && url.hostname === "localhost" && url.port);
  assert.equal(url.href, url.origin + "/");
}
assert(config.primaryEmail.endsWith("@claviger.invalid"));
const webkit = engine === "webkit";
const id = "Claviger Web " + engine + " " + Date.now();
const items = [
  { kind: "login", type: 1, values: { Username: "web-synthetic-user", Password: "synthetic-login-value",
    "HTTPS website": "https://example.invalid/account" } },
  { kind: "secureNote", type: 2, values: { Notes: "Synthetic Web Vault note.\nSecond line." } },
  { kind: "card", type: 3, values: { "Cardholder name": "Synthetic Example", "Card number": "4000123400001234",
    "Expiration year": "2040", "Security code": "234" } },
  { kind: "identity", type: 4, values: { "First name": "Synthetic", "Last name": "Example",
    Email: "sample@example.invalid", "Postal code": "10000" } },
].filter(({kind}) => !webkit || kind === "secureNote");
const browser = await fixtureBrowser(config.leafCertificate, engine,
  webkit ? undefined : process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE);
const profile = await mkdtemp(join(tmpdir(), "claviger-web-create-oracle."));
try {
  const page = await browser.newPage(webkit ? { ignoreHTTPSErrors: true } : {});
  page.setDefaultTimeout(15_000);
  const encryptedBodies = [];
  let deliver = "normal";
  const routeName = "**/api/ciphers/claviger-create-v1";
  await page.route(routeName, async (route) => {
    const data = route.request().postData();
    encryptedBodies.push(data);
    const behavior = deliver;
    deliver = "normal";
    if (behavior === "drop-before") return route.abort("failed");
    if (behavior === "drop-after") {
      const response = await route.fetch({ ignoreHTTPSErrors: true, maxRetries: 0 });
      assert.equal(response.status(), 200);
      return route.abort("failed");
    }
    await route.continue();
  });
  await page.goto(config.url);
  const add = page.getByRole("button", { name: "New item", exact: true });
  assert.equal(await add.isVisible(), false);
  const login = page.locator("#login");
  await login.getByLabel("Email").fill(config.primaryEmail);
  await login.getByLabel("Master password").fill(config.password);
  await login.getByRole("button", { name: "Sign in" }).click();
  await add.waitFor();
  const creator = page.getByRole("dialog", { name: "New personal item" });
  for (const item of items) {
    item.name = id + " " + item.kind;
    const first = encryptedBodies.length;
    await add.click();
    await creator.waitFor();
    await creator.locator("#create-kind").selectOption(item.kind);
    await creator.getByLabel("Name", { exact: true }).fill(item.name);
    for (const [label, value] of Object.entries(item.values)) {
      await creator.getByLabel(label, { exact: true }).fill(value);
    }
    if (!webkit && item.kind === "secureNote") deliver = "drop-after";
    if (!webkit && item.kind === "card") deliver = "drop-before";
    await creator.getByRole("button", { name: "Save item" }).click();
    if (!webkit && item.kind === "card") {
      const retry = creator.getByRole("button", { name: "Retry save" });
      await retry.waitFor();
      assert.equal(await creator.getByLabel("Name", { exact: true }).inputValue(), "");
      await retry.click();
    }
    await creator.waitFor({ state: "hidden" });
    await page.getByRole("heading", { name: item.name, exact: true }).waitFor();
    await page.locator("#detail").getByRole("status").getByText("Item saved.").waitFor();
    const bodies = encryptedBodies.slice(first);
    assert.equal(bodies.length, !webkit && item.kind === "card" ? 2 : 1);
    assert.equal(new Set(bodies).size, 1);
    const parsed = JSON.parse(bodies[0]);
    assert.match(parsed.operation, /^[0-9a-f-]{36}$/);
    assert.match(parsed.name, /^2\./);
    const encrypted = parsed.item ? Object.values(parsed.item.fields) :
      [parsed.username, parsed.password, parsed.website.uri, parsed.website.uriChecksum];
    assert(encrypted.every((value) => /^2\./.test(value)));
    assert(Object.values(item.values).every((value) => !bodies[0].includes(JSON.stringify(value))));
  }
  await page.getByRole("button", { name: "Lock vault" }).click();
  assert.equal(await add.isVisible(), false);
  assert.equal(await page.locator("#create-fields").locator("input, textarea").count(), 0);
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);

  const env = { ...process.env, NODE_EXTRA_CA_CERTS: config.certificate, BITWARDENCLI_APPDATA_DIR: profile,
    CLAVIGER_FIXTURE_PASSWORD: config.password };
  delete env.BW_SESSION;
  const bw = (...args) => {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000,
      }).trim();
    } catch {
      throw Error("Official fixture CLI command failed: " + args[0]);
    }
  };
  bw("config", "server", config.oracle);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  const records = JSON.parse(bw("list", "items"));
  for (const item of items) {
    const matching = records.filter(({ name }) => name === item.name);
    assert.equal(matching.length, 1);
    const [record] = matching;
    assert.equal(record.type, item.type);
    if (item.kind === "login") {
      assert.equal(record.login.username, item.values.Username);
      assert.equal(record.login.password, item.values.Password);
      assert.deepEqual(record.login.uris.map(({ uri, match }) => [uri, match]), [[item.values["HTTPS website"], 3]]);
    } else if (item.kind === "secureNote") {
      assert.equal(record.notes, item.values.Notes);
    } else if (item.kind === "card") {
      assert.equal(record.card.cardholderName, item.values["Cardholder name"]);
      assert.equal(record.card.number, item.values["Card number"]);
      assert.equal(record.card.expYear, item.values["Expiration year"]);
      assert.equal(record.card.code, item.values["Security code"]);
    } else {
      assert.equal(record.identity.firstName, item.values["First name"]);
      assert.equal(record.identity.lastName, item.values["Last name"]);
      assert.equal(record.identity.email, item.values.Email);
      assert.equal(record.identity.postalCode, item.values["Postal code"]);
    }
  }
  bw("logout");
  console.log(webkit ? "WebKit saved a secure note and the official CLI verified its multiline contents."
    : "Chrome saved all four types. A committed lost response reconciled without replay. An undelivered request retried the same ciphertext. The official CLI verified one record of each type.");
} finally {
  await browser.close();
  await rm(profile, { recursive: true, force: true });
}
