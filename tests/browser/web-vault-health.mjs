import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixtureBrowser } from "../fixtures/browser.mjs";

const [configuration, cli, trace] = process.argv.slice(2);
assert(configuration && cli && trace);
const fixture = JSON.parse(await readFile(configuration, "utf8"));
const endpoint = new URL(fixture.url);
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  fixture.primaryEmail.endsWith("@claviger.invalid"));

const profile = await mkdtemp(join(tmpdir(), "claviger-health-oracle-"));
const env = {
  ...process.env, BITWARDENCLI_APPDATA_DIR: profile,
  NODE_EXTRA_CA_CERTS: fixture.certificate, CLAVIGER_FIXTURE_PASSWORD: fixture.password,
};
delete env.BW_SESSION;
function bw(...args) {
  return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
    env, encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function oracle(items) {
  const eligible = items.filter((item) => item.type === 1 && item.reprompt === 0 &&
    item.organizationId == null && !item.collectionIds?.length && !item.archivedDate && !item.deletedDate &&
    !!item.login?.password);
  const summary = ({ id, name }) => ({ id, name });
  return {
    passwordsChecked: eligible.length, shortPasswordThreshold: 15,
    reused: eligible.filter((x) => eligible.some((y) => x.id !== y.id && x.login.password === y.login.password)).map(summary),
    short: eligible.filter((x) => [...x.login.password].length < 15).map(summary),
  };
}

const pair = "claviger-duplicate-fixture-password";
const short = "fixture-hi";
const names = ["Health reused A", "Health reused B", "Health short", "Health protected"];
try {
  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", fixture.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  const template = JSON.parse(bw("get", "template", "item"));
  for (const [index, [name, password]] of names.map((name, i) => [name, i < 2 ? pair : short]).entries()) {
    const item = { ...template, type: 1, name, reprompt: index === 3 ? 1 : 0, login: { password } };
    bw("create", "item", Buffer.from(JSON.stringify(item)).toString("base64"));
  }
  bw("sync", "--force");
  const expected = oracle(JSON.parse(bw("list", "items")));
  assert.deepEqual(expected.reused.filter((item) => names.includes(item.name)).map((item) => item.name).sort(), names.slice(0, 2));
  assert.deepEqual(expected.short.filter((item) => names.includes(item.name)).map((item) => item.name), [names[2]]);

  const start = (await stat(trace)).size;
  const cliReport = JSON.parse(execFileSync(cli, ["health", "--server", endpoint.origin, "--email", fixture.primaryEmail,
    "--credentials-stdin", "--fixture-ca", fixture.certificate], {
    input: JSON.stringify({ password: fixture.password }), encoding: "utf8",
    timeout: 30_000, stdio: ["pipe", "pipe", "pipe"],
  }));
  for (const group of ["reused", "short"]) {
    for (const result of [expected, cliReport]) result[group].sort((a, b) => a.id.localeCompare(b.id));
  }
  assert.deepEqual(cliReport, expected);
  console.log(`Portable CLI matched the official-client oracle for ${expected.passwordsChecked} eligible passwords.`);

  for (const engine of ["chromium", "webkit"]) {
    const browser = await fixtureBrowser(fixture.leafCertificate, engine,
      engine === "chromium" ? process.env.CLAVIGER_WEB_BROWSER_EXECUTABLE : undefined);
    try {
      const page = await browser.newPage({ ignoreHTTPSErrors: engine === "webkit" });
      await page.goto(new URL("/fixture/claviger/", endpoint).href);
      const login = page.locator("#login");
      await login.getByLabel("Email").fill(fixture.primaryEmail);
      await login.getByLabel("Master password").fill(fixture.password);
      await login.getByRole("button", { name: "Sign in" }).click();
      const open = page.getByRole("button", { name: "Vault Health" });
      await open.waitFor();
      const requests = [];
      page.on("request", (request) => requests.push(request.method()));
      await open.click();
      const dialog = page.getByRole("dialog", { name: "Vault Health" });
      await dialog.getByText(`Passwords checked: ${expected.passwordsChecked}`, { exact: true }).waitFor();
      for (const [section, group] of [["Reused passwords", "reused"], ["Fewer than 15 characters", "short"]]) {
        const actual = await dialog.getByRole("region", { name: section }).getByRole("button").allTextContents();
        assert.deepEqual(actual.sort(), expected[group].map((item) => item.name).sort());
      }
      const contents = await dialog.textContent();
      assert(![pair, short, names[3]].some((sensitive) => contents.includes(sensitive)));
      await dialog.getByRole("button", { name: names[0], exact: true }).click();
      const heading = page.getByRole("heading", { name: names[0], exact: true });
      await heading.waitFor();
      assert(await heading.evaluate((node) => node === document.activeElement));
      await open.click();
      await dialog.getByRole("button", { name: "Done" }).click();
      await page.waitForFunction(() => !document.querySelector("#health-report").hasChildNodes());
      await open.click();
      await page.evaluate(() => window.dispatchEvent(new Event("pagehide")));
      assert.equal(await dialog.count(), 0);
      assert.equal(await page.locator("#health-report").textContent(), "");
      assert.equal(await open.count(), 0);
      assert.deepEqual(requests, []);
      assert.deepEqual(await page.evaluate(async () => [
        localStorage.length, sessionStorage.length, (await indexedDB.databases()).length,
      ]), [0, 0, 0]);
      console.log(`${engine} matched the oracle, navigated to a finding, and cleared the report on lock without network or browser storage activity.`);
    } finally {
      await browser.close();
    }
  }
  const entries = (await readFile(trace)).subarray(start).toString("utf8").trim().split("\n").map(JSON.parse);
  assert(entries.every((entry) => entry.method === "GET" || ["prelogin", "identity-password"].includes(entry.category)));
  console.log("The qualification trace contained zero vault writes.");
} finally {
  try {
    if (env.BW_SESSION) bw("logout");
  } finally {
    await rm(profile, { recursive: true, force: true });
  }
}
