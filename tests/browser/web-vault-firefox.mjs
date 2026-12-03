import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { firefoxDriver } from "./firefox-driver.mjs";
import { totp } from "../fixtures/totp.mjs";

const [configuration, port, mode] = process.argv.slice(2);
assert(mode === undefined || mode === "--lifecycle");
const fixture = JSON.parse(await readFile(configuration, "utf8"));
const origin = new URL(fixture.url);
assert(origin.protocol === "https:" && origin.hostname === "localhost" && origin.port &&
  !origin.username && !origin.password && fixture.primaryEmail.endsWith("@claviger.invalid"));
assert(/^\d{4,5}$/.test(port) && Number(port) <= 65535);
origin.port = port;

const profile = await mkdtemp(join(tmpdir(), "claviger-web-firefox-"));
let browser;
try {
  browser = await firefoxDriver(profile, { acceptInsecureCerts: true });
  const { context } = await browser.send("browsingContext.create", { type: "tab" });
  const navigate = () => browser.send("browsingContext.navigate", { context, url: origin.origin, wait: "complete" });
  const evaluate = async (fn, ...args) => {
    const result = await browser.send("script.callFunction", {
      functionDeclaration: fn.toString(), awaitPromise: true, target: { context },
      arguments: args.map(value => ({ type: "string", value })),
    });
    assert.equal(result.type, "success");
    return result.result.value;
  };
  const wait = async (label, fn) => {
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      const value = await evaluate(fn);
      if (value) return value;
      await delay(100);
    }
    throw new Error(`Firefox did not reach ${label}`);
  };
  const clickText = text => evaluate((text) => {
    const button = [...document.querySelectorAll("button")].find(button => button.textContent === text);
    if (!button) return false;
    button.click();
    return true;
  }, text);
  await navigate();
  await evaluate((email, password) => {
    document.querySelector("#email").value = email;
    document.querySelector("#password").value = password;
    document.querySelector("#login").requestSubmit();
  }, fixture.primaryEmail, fixture.password);
  await wait("the unlocked vault", () => !document.querySelector("#vault").hidden);
  if (mode === "--lifecycle") {
    assert(await clickText("Claviger protected fixture"));
    const change = async (action, password) => {
      assert(await clickText(action));
      await wait("master password prompt", () => document.querySelector("#verification").open);
      await evaluate((proof) => {
        document.querySelector("#proof").value = proof;
        document.querySelector("#verification button[value=verify]").click();
      }, password);
    };
    await change("Archive", "wrong fixture password");
    await wait("wrong password refusal", () =>
      document.querySelector("#detail [role=status]")?.textContent === "The master password did not match.");
    await change("Archive", fixture.password);
    await wait("archive", () => ![...document.querySelectorAll("#items button")].some(
      button => button.textContent === "Claviger protected fixture") &&
      !![...document.querySelectorAll("#detail button")].find(button => button.textContent === "Unarchive"));
    await change("Move to Trash", fixture.password);
    await wait("trash", () => !![...document.querySelectorAll("#detail button")].find(button => button.textContent === "Restore"));
    await change("Restore", fixture.password);
    await wait("restore", () => !![...document.querySelectorAll("#detail button")].find(button => button.textContent === "Unarchive"));
    await change("Unarchive", fixture.password);
    await wait("unarchive", () => !![...document.querySelectorAll("#items button")].find(
      button => button.textContent === "Claviger protected fixture"));
    assert(await clickText("Lock vault"));
    assert(await evaluate(() => document.querySelector("#vault").hidden && !document.querySelector("#items button")));
    console.log("Stock Firefox passed Web Vault lifecycle transitions, wrong proof and lock.");
  } else {
    assert.equal(await evaluate(() => document.querySelectorAll("#items button").length), 6);
    assert(await clickText("Claviger TOTP fixture"));
    const before = Math.floor(Date.now() / 1000);
    assert(await clickText("Show verification code"));
    const code = await wait("a verification code", () => document.querySelector(".verification-code")?.textContent);
    const now = Math.floor(Date.now() / 1000);
    assert([totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", before, 8),
      totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", now, 8)].includes(code));

    assert(await clickText("Claviger protected fixture"));
    assert(await clickText("Show Password"));
    assert(await clickText("Cancel"));
    await wait("protected confirmation dismissal", () => !document.querySelector("#verification").open);
    assert(!await evaluate(() => document.querySelector("#detail").textContent.includes("fixture-protected-password")));
    assert(await clickText("Show Password"));
    await evaluate((password) => {
      document.querySelector("#proof").value = password;
      document.querySelector("#verification button[value=verify]").click();
    }, fixture.password);
    await wait("protected disclosure after proof", () =>
      document.querySelector("#detail").textContent.includes("fixture-protected-password"));
    assert(await evaluate(async () =>
      !localStorage.length && !sessionStorage.length && !(await indexedDB.databases()).length));

    assert(await clickText("Lock vault"));
    assert(await evaluate(() => document.querySelector("#vault").hidden &&
      !document.querySelector("#items button") && !document.body.textContent.includes("fixture-protected-password")));
    await navigate();
    assert(await evaluate(() => !document.querySelector("#login").hidden &&
      !document.querySelector("#items button")));
    console.log("Stock Firefox passed the deployed Web Vault sign-in, OTP, protected proof, storage, lock and reload checks.");
  }
} finally {
  await browser?.close();
  await rm(profile, { recursive: true, force: true });
}
