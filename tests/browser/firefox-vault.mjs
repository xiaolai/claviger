import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { qualifyConditionalEdit } from "./firefox-edit.mjs";
import { qualifyFirefoxAttachments } from "./firefox-attachments.mjs";
import { qualifyFirefoxPasskey } from "./firefox-passkey.mjs";
import { setGrantedCollection } from "../fixtures/shared-grant.cjs";
import { totp } from "../fixtures/totp.mjs";

const [extensionPath, configPath, archivePath] = process.argv.slice(2);
assert(extensionPath && configPath, "Pass a built Firefox extension and disposable fixture configuration.");
const config = JSON.parse(await readFile(configPath, "utf8"));
const tokenFormCases = JSON.parse(await readFile(new URL("./token-form-cases.json", import.meta.url), "utf8"));
const endpoint = new URL(config.url);
const sharedDatabase = process.env.CLAVIGER_SHARED_FIXTURE_DB;
const attachmentMode = process.env.CLAVIGER_FIREFOX_ATTACHMENT_WRITES === "1";
const editMode = process.env.CLAVIGER_FIREFOX_EDIT === "1";
const lifecycleMode = process.env.CLAVIGER_FIREFOX_LIFECYCLE === "1";
const createMode = process.env.CLAVIGER_FIREFOX_CREATE === "1";
const passwordUpdateOrigin = process.env.CLAVIGER_SITE_PASSWORD_UPDATE_ORIGIN;
const passkeyMode = process.env.CLAVIGER_FIREFOX_PASSKEY;
const signedInstall = process.env.CLAVIGER_FIREFOX_SIGNED_INSTALL === "1";
assert(!signedInstall || archivePath, "Pass the Mozilla-signed XPI for permanent installation.");
const personalTitle = sharedDatabase ? "Claviger card fixture" : "Claviger exact fill fixture";
assert(endpoint.protocol === "https:" && endpoint.hostname === "localhost" && endpoint.port &&
  config.primaryEmail.endsWith("@claviger.invalid"));
const extension = resolve(extensionPath);
const manifest = JSON.parse(await readFile(join(extension, "manifest.json"), "utf8"));
const id = manifest.browser_specific_settings.gecko.id;
const uuid = randomUUID();
const profile = await mkdtemp(join(tmpdir(), "claviger-firefox-vault."));
let driver;
let sessionPath;

const reservation = createServer();
reservation.listen(0, "127.0.0.1");
await once(reservation, "listening");
const port = reservation.address().port;
await new Promise((resolve) => reservation.close(resolve));
const webdriver = `http://127.0.0.1:${port}`;

async function request(method, path, body) {
  const response = await fetch(webdriver + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(35_000),
  });
  const result = (await response.json()).value;
  if (!response.ok) throw Error(`${path}: ${result.error} ${result.message}`);
  return result;
}

qualification: try {
  driver = spawn(process.env.CLAVIGER_GECKODRIVER || "geckodriver", [
    "--host", "127.0.0.1", "--port", String(port), "--allow-system-access",
  ], { stdio: "ignore" });
  await once(driver, "spawn");
  for (let attempt = 0; ; attempt++) {
    try { await request("GET", "/status"); break; }
    catch (error) {
      if (attempt >= 40 || driver.exitCode !== null) throw error;
      await delay(125);
    }
  }
  let baseHandle;
  let installedPermanently = false;
  async function startFirefox() {
    const session = await request("POST", "/session", {
      capabilities: { alwaysMatch: {
        browserName: "firefox", acceptInsecureCerts: true,
        "moz:firefoxOptions": {
          binary: process.env.CLAVIGER_FIREFOX_BIN || "/Applications/Firefox.app/Contents/MacOS/firefox",
          args: ["-headless", "-profile", profile],
          prefs: signedInstall ? {} : { "extensions.webextensions.uuids": JSON.stringify({ [id]: uuid }) },
        },
      } },
    });
    sessionPath = `/session/${session.sessionId}`;
    if (!installedPermanently) {
      const installed = await request("POST", sessionPath + "/moz/addon/install", {
        path: archivePath ? resolve(archivePath) : extension,
        temporary: !signedInstall,
      });
      assert.equal(installed, id);
      installedPermanently = signedInstall;
    }
    baseHandle = await request("GET", sessionPath + "/window");
    if (signedInstall) {
      await request("POST", sessionPath + "/moz/context", { context: "chrome" });
      const persistent = await request("POST", sessionPath + "/execute/async", {
        script: `
          const [id, done] = arguments;
          const { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
          AddonManager.getAddonByID(id).then(addon => done(Boolean(addon?.isActive &&
            !addon.temporarilyInstalled && addon.signedState >= AddonManager.SIGNEDSTATE_SIGNED)), () => done(false));
        `,
        args: [id],
      });
      await request("POST", sessionPath + "/moz/context", { context: "content" });
      assert.equal(persistent, true, "Firefox must report the Mozilla-signed add-on active and permanently installed.");
    }
    return session;
  }
  let session = await startFirefox();
  const execute = (script, ...args) => request("POST", sessionPath + "/execute/sync", { script, args });
  async function openPopupTab() {
    const handles = await request("GET", sessionPath + "/window/handles");
    await request("POST", sessionPath + "/window", { handle: baseHandle });
    await request("POST", sessionPath + "/moz/context", { context: "chrome" });
    const popup = await execute(`
      const policy = WebExtensionPolicy.getByID(arguments[0]);
      if (!policy?.active) return null;
      const url = policy.getURL("popup/index.html");
      gBrowser.selectedTab = gBrowser.addTrustedTab(url);
      return url;
    `, id);
    await request("POST", sessionPath + "/moz/context", { context: "content" });
    if (!popup) return false;
    assert(popup.startsWith("moz-extension://"));
    const popupHandle = (await request("GET", sessionPath + "/window/handles"))
      .find((handle) => !handles.includes(handle));
    assert(popupHandle, "The fixture extension tab must have a WebDriver handle");
    await request("POST", sessionPath + "/window", { handle: popupHandle });
    return true;
  }
  assert(await openPopupTab());
  const evaluate = (fn, ...args) => execute(`return (${fn.toString()})(...arguments);`, ...args);
  const issues = async () => evaluate(() =>
    JSON.stringify({ page: location.pathname, scheme: location.protocol, route: location.hash, scripts: document.scripts.length,
      buttons: [...document.querySelectorAll("button")]
      .map((button) => button.getAttribute("data-testid")).filter(Boolean) }),
  );
  async function waitFor(description, predicate) {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      if (await predicate()) return;
      await delay(250);
    }
    const page = await issues();
    await request("POST", sessionPath + "/moz/context", { context: "chrome" });
    const messages = await execute(`return Services.console.getMessageArray().filter((entry) =>
      entry.sourceName?.startsWith("moz-extension:") || entry.errorMessage?.includes("Claviger")
    ).slice(-8).map((entry) => entry.errorMessage);`);
    throw Error(`${description}: ${page} ${JSON.stringify(messages)}`);
  }
  async function setupToolbar(fixturePath) {
    const select = (handle) => request("POST", sessionPath + "/window", { handle });
    const popupHandle = await request("GET", sessionPath + "/window");
    const context = (context) => request("POST", sessionPath + "/moz/context", { context });
    const site = new URL(fixturePath, endpoint).href;
    const widget = id.toLowerCase().replace(/[^a-z0-9_-]/g, "_");
    await select(baseHandle);
    await request("POST", sessionPath + "/url", { url: site });
    await context("chrome");
    const opened = await execute(`
      const { CustomizableUI } = ChromeUtils.importESModule(
        "moz-src:///browser/components/customizableui/CustomizableUI.sys.mjs");
      const id = arguments[0] + "-browser-action";
      CustomizableUI.addWidgetToArea(id, CustomizableUI.AREA_NAVBAR);
      const button = document.getElementById(id)?.querySelector(".unified-extensions-item-action-button");
      if (!button) return false;
      return Boolean(button);
    `, widget);
    assert(opened, "Firefox did not expose the extension toolbar widget");
    const elementKey = "element-6066-11e4-a52e-4f735466cecf";
    async function clickToolbar() {
      const button = await request("POST", sessionPath + "/element", {
        using: "css selector", value: `[id="${widget}-browser-action"] .unified-extensions-item-action-button`,
      });
      await request("POST", sessionPath + "/element/" + button[elementKey] + "/click", {});
    }
    const closeToolbar = () => execute(`
      const view = document.getElementById("PanelUI-webext-" + arguments[0] + "-BAV");
      view?.closest("panel")?.hidePopup();
      return true;
    `, widget);
    await clickToolbar();
    const action = (source, ...args) => execute(`
      const [widget, source, values] = arguments;
      const view = document.getElementById("PanelUI-webext-" + widget + "-BAV");
      const popup = view?.querySelector(".webextension-popup-browser");
      const actor = popup?.browsingContext?.currentWindowGlobal?.getActor("MarionetteCommands");
      if (!actor || !popup.currentURI.schemeIs("moz-extension")) return false;
      return actor.executeScript(source, values, { newSandbox: true });
    `, widget, `return (${source.toString()})(...arguments);`, args);
    return { action, select, context, popupHandle, clickToolbar, closeToolbar, widget };
  }
  await waitFor("Firefox sign-in form", () => evaluate(() => {
    if (document.querySelector('[data-testid="login-email-input"]')) return true;
    const button = [...document.querySelectorAll("button")].find(
      (element) => ["Skip", "Log in"].includes(element.textContent.trim()),
    );
    button?.click();
    return false;
  }));
  const fill = (id, value) => evaluate((id, value) => {
    const field = document.querySelector(`[data-testid="${id}"]`);
    if (!field) return false;
    field.value = value;
    field.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  }, id, value);
  const click = (id) => evaluate((id) => {
    const button = document.querySelector(`[data-testid="${id}"]`);
    if (!button || button.disabled) return false;
    button.click();
    return true;
  }, id);
  assert(await fill("login-email-input", config.primaryEmail));
  await waitFor("Email submission", () => click("login-continue-button"));
  await waitFor("Master password field", () => fill("login-master-password-input", config.password));
  await waitFor("Password submission", () => click("login-submit-button"));
  if (createMode || passwordUpdateOrigin || passkeyMode === "1" || passkeyMode === "restart") {
    await waitFor("Unlocked vault", () => evaluate(() => Boolean(document.querySelector("app-pilot-create"))));
  } else if (passkeyMode === "read") {
    await waitFor("Unlocked read-only vault", () => evaluate(() => location.hash === "#/tabs/vault"));
  } else {
    await waitFor("First decrypted item", () => evaluate((title) =>
      document.body.textContent.includes(title),
    lifecycleMode || editMode || attachmentMode ? "Claviger protected fixture" : personalTitle));
  }
  if (attachmentMode) {
    async function restartAttachmentBrowser() {
      const before = session.capabilities["moz:processID"];
      await request("DELETE", sessionPath);
      sessionPath = undefined;
      session = await startFirefox();
      const after = session.capabilities["moz:processID"];
      assert(Number.isInteger(before) && Number.isInteger(after) && before !== after);
      assert(await openPopupTab());
      await waitFor("Restarted Firefox attachment vault unlock", () => evaluate((password) => {
        const field = document.querySelector('input[type="password"]');
        if (!field) return false;
        const button = [...document.querySelectorAll("button")]
          .find((item) => item.textContent.trim() === "Unlock" && !item.disabled);
        if (!button) return false;
        field.value = password;
        field.dispatchEvent(new Event("input", { bubbles: true }));
        button.click();
        return true;
      }, config.password));
      await waitFor("Restarted Firefox attachment vault", () => evaluate(() => location.hash === "#/tabs/vault"));
      return { before, after };
    }
    await qualifyFirefoxAttachments({
      config, configPath, endpoint, setupToolbar, restart: restartAttachmentBrowser, waitFor,
    });
    break qualification;
  }
  if (passkeyMode) {
    assert(["1", "read", "restart"].includes(passkeyMode));
    async function restartPasskeyBrowser() {
      const before = session.capabilities["moz:processID"];
      await request("DELETE", sessionPath);
      sessionPath = undefined;
      session = await startFirefox();
      const after = session.capabilities["moz:processID"];
      assert(Number.isInteger(before) && Number.isInteger(after) && before !== after);
      assert(await openPopupTab());
      await waitFor("Restarted Firefox passkey vault unlock", () => evaluate((password) => {
        const field = document.querySelector('input[type="password"]');
        if (!field) return false;
        field.value = password;
        field.dispatchEvent(new Event("input", { bubbles: true }));
        const button = [...document.querySelectorAll("button")]
          .find((item) => item.textContent.trim() === "Unlock" && !item.disabled);
        button?.click();
        return Boolean(button);
      }, config.password));
      await waitFor("Restarted Firefox writer vault", () => evaluate(() => Boolean(document.querySelector("app-pilot-create"))));
      return { before, after };
    }
    await qualifyFirefoxPasskey({
      config, endpoint, evaluate, request, sessionPath: () => sessionPath, waitFor, profile, write: passkeyMode !== "read",
      restart: passkeyMode === "restart" ? restartPasskeyBrowser : undefined,
    });
    break qualification;
  }
  const titles = [
    "Claviger exact fill fixture", "Claviger protected fixture", "Claviger secure note fixture",
    "Claviger card fixture", "Claviger identity fixture", "Claviger TOTP fixture",
  ];
  if (!sharedDatabase && !lifecycleMode && !createMode && !editMode && !passwordUpdateOrigin) {
    await waitFor("Six fixture items", () => evaluate((titlesJSON) => {
      return JSON.parse(titlesJSON).every((title) => document.body.textContent.includes(title));
    }, JSON.stringify(titles)));
  }
  if (editMode) {
    await qualifyConditionalEdit({
      config, endpoint, profile, setupToolbar, evaluate, waitFor,
      version: session.capabilities.browserVersion,
    });
    break qualification;
  }
  if (passwordUpdateOrigin) {
    const site = new URL(passwordUpdateOrigin);
    assert(site.protocol === "https:" && site.hostname === "localhost" && site.port &&
      site.origin !== endpoint.origin && site.href === site.origin + "/");
    const toolbar = await setupToolbar(new URL("/fixture/change-password", site).href);
    const press = (control) => toolbar.action((id) => {
      const button = document.querySelector(`[data-testid="pilot-site-update-${id}"]`);
      if (!button || button.disabled || !button.getClientRects().length) return false;
      button.click();
      return true;
    }, control);
    await waitFor("Firefox website and action popup are registered", () => toolbar.action(async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const frame = tab && await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      const popups = await browser.runtime.getContexts({ contextTypes: ["POPUP"] });
      return frame?.documentId && new URL(frame.url).pathname === "/fixture/change-password" && popups.length === 1;
    }));
    await waitFor("Website password update offer", () => press("arm"));
    await waitFor("Website password update armed", () => toolbar.action(() =>
      document.querySelector("app-pilot-create")?.textContent.includes("Submit the password change")));
    await toolbar.closeToolbar();
    await toolbar.context("content");
    const element = async (value) => (await request("POST", sessionPath + "/element", {
      using: "css selector", value,
    }))["element-6066-11e4-a52e-4f735466cecf"];
    const replacement = "Replacement site-password update fixture";
    for (const [field, text] of [["old", "Original site-password update fixture"], ["replacement", replacement],
      ["confirmation", replacement]]) {
      await request("POST", sessionPath + "/element/" + await element("#" + field) + "/value", { text });
    }
    await request("POST", sessionPath + "/element/" + await element("button[type=submit]") + "/click", {});
    await waitFor("Password change website received submit", () => evaluate(() =>
      location.pathname === "/fixture/site-submitted"));
    await toolbar.context("chrome");
    await toolbar.clickToolbar();
    await waitFor("Website review proof", () => toolbar.action((password) => {
      const input = document.querySelector('input[name="updateProof"]');
      if (!input) return false;
      input.value = password;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    }, config.password));
    await waitFor("Website password review", () => press("review"));
    await waitFor("Reviewed protected fixture", () => toolbar.action(() =>
      document.querySelector("app-pilot-create")?.textContent.includes(
        "Update the password for Claviger protected fixture")));
    await waitFor("Confirm website password update", () => press("save"));
    await waitFor("Website password updated", () => toolbar.action(() =>
      document.querySelector("app-pilot-create")?.textContent.includes("Password updated.")));
    console.log(`Stock Firefox ${session.capabilities.browserVersion} updated the matching login after a trusted website submission and explicit confirmation.`);
    break qualification;
  }
  if (createMode) {
    const tracePath = process.env.CLAVIGER_CREATE_TRACE;
    const siteOrigin = process.env.CLAVIGER_FIREFOX_CREATE_SITE;
    const recoverCreate = process.env.CLAVIGER_FIREFOX_CREATE_RECOVERY === "1";
    assert(!(siteOrigin && recoverCreate));
    assert(tracePath, "Pass the disposable vault trace");
    const writes = async () => (await readFile(tracePath, "utf8")).trim().split("\n").filter(Boolean)
      .map(JSON.parse).filter(({ method, category }) => method === "POST" &&
        ["vault-record", "fixture-create-response-lost"].includes(category));
    const records = siteOrigin ? [] : [
      { kind: "login", label: "login", type: 1, fields: {
        username: "firefox-synthetic-user", password: "synthetic-login-value", website: "https://example.invalid/sign-in",
      } },
      { kind: "secureNote", label: "secure note", type: 2, fields: { notes: "Firefox test note.\nSecond line." } },
      { kind: "card", label: "card", type: 3, fields: { cardholderName: "Synthetic Example", number: "4000123400001234", code: "234" } },
      { kind: "identity", label: "identity", type: 4, fields: { firstName: "Synthetic", lastName: "Example", email: "fixture@example.invalid" } },
    ].filter(({ kind }) => !recoverCreate || kind === "secureNote");
    const first = (await writes()).length;
    const refused = await evaluate(async (origin) => {
      const reply = await chrome.runtime.sendMessage({ command: "pilotCreateLogin", draft: {
        name: "Detached fixture", username: "synthetic", password: "synthetic-password", website: "",
      } });
      let blocked = false;
      try { await fetch(origin + "/api/ciphers/claviger-create-v1", { method: "POST", body: "{}" }); }
      catch { blocked = true; }
      return [reply?.result, blocked];
    }, endpoint.origin);
    assert.deepEqual(refused, ["unavailable", true]);
    assert.equal((await writes()).length, first);
    const toolbar = await setupToolbar("/fixture/wrong");
    const press = (label) => toolbar.action((label) => {
      const button = [...document.querySelectorAll("app-pilot-create button")]
        .find((node) => node.textContent.trim() === label && !node.disabled && node.getClientRects().length);
      if (!button) return false;
      button.click();
      return true;
    }, label);
    for (const record of records) {
      record.name = `Claviger Firefox ${record.kind} ${uuid}`;
      await waitFor("New personal item", () => press("New personal item"));
      await waitFor("Item type selector", () => toolbar.action((kind) => {
        const choice = document.querySelector('app-pilot-create select[name="kind"]');
        if (!choice) return false;
        choice.value = kind;
        choice.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      }, record.kind));
      await waitFor("Personal item form", () => toolbar.action((fields) => {
        const form = document.querySelector("app-pilot-create form");
        if (!form || !Object.keys(fields).every((name) => form.elements.namedItem(name))) return false;
        for (const [name, value] of Object.entries(fields)) {
          const input = form.elements.namedItem(name);
          input.value = value;
          input.dispatchEvent(new Event("input", { bubbles: true }));
        }
        return true;
      }, { name: record.name, ...record.fields }));
      if (recoverCreate) {
        const response = await fetch(new URL("/fixture/fault/lost-create-and-next-sync", endpoint), { method: "POST" });
        assert.equal(response.status, 204);
      }
      await waitFor("Save item button", () => press("Save " + record.label));
      let checked = false;
      await waitFor("Item saved", async () => {
        if (await toolbar.action(() =>
          document.querySelector("app-pilot-create")?.textContent.includes("Item saved."))) return true;
        if (recoverCreate && !checked) checked = await press("Check previous save");
        return false;
      });
      await waitFor("Close saved item form", () => press("Close"));
    }
    if (siteOrigin) {
      const site = new URL(siteOrigin);
      assert(site.protocol === "https:" && site.hostname === "localhost" && site.port &&
        site.origin !== endpoint.origin && site.href === site.origin + "/");
      const documents = process.env.CLAVIGER_FIREFOX_SITE_DOCUMENTS === "1";
      const rejection = process.env.CLAVIGER_FIREFOX_SITE_REJECTION === "1";
      const rearm = process.env.CLAVIGER_FIREFOX_SITE_REARM === "1";
      const passwordPath = "/fixture/login-document-password";
      const path = new URL(documents ? "/fixture/login-document" : "/fixture/login-steps?confirm-username", site).href;
      await toolbar.closeToolbar();
      await toolbar.context("content");
      const armed = () => toolbar.action(() => {
        const text = document.querySelector("app-pilot-create")?.textContent ?? "";
        return text.includes("Submit the sign-in form") && !text.includes("Review submitted login");
      });
      const armWebsite = async () => {
        await toolbar.context("chrome");
        await toolbar.clickToolbar();
        if (documents) {
          await waitFor("Firefox toolbar received the password document", () => toolbar.action(async (path) => {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            const frame = tab && await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
            const popups = await browser.runtime.getContexts({ contextTypes: ["POPUP"] });
            return Boolean(frame?.documentId && !frame.errorOccurred && new URL(frame.url).pathname === path &&
              popups.length === 1 && popups[0].documentUrl?.split(/[?#]/, 1)[0] === location.href.split(/[?#]/, 1)[0]);
          }, passwordPath));
        }
        await waitFor("Website save offer", () => press("Offer to save this site's login"));
        await waitFor("Website save armed", armed);
        await toolbar.closeToolbar();
        await toolbar.context("content");
      };
      const submitPage = async () => {
        const element = await request("POST", sessionPath + "/element", {
          using: "css selector", value: 'form button[type="submit"]',
        });
        await request("POST", sessionPath + "/element/" + element["element-6066-11e4-a52e-4f735466cecf"] + "/click", {});
      };
      const username = "firefox-step-" + uuid;
      const password = "synthetic-step-password";
      const fillWebsite = (selector, value) => evaluate(({ selector, value }) => {
        const field = document.querySelector(selector);
        if (!field) return false;
        field.value = value;
        return true;
      }, { selector, value });
      const openWebsite = async () => {
        await request("POST", sessionPath + "/url", { url: path });
        if (!documents) await armWebsite();
        assert(await fillWebsite("#username", username));
        await submitPage();
        if (documents) {
          await waitFor("Separate password document", () => evaluate(({ passwordPath, username }) =>
            document.readyState === "complete" && location.pathname === passwordPath &&
              document.querySelector("input[readonly]")?.value === username,
          { passwordPath, username }));
          await armWebsite();
        }
      };
      await openWebsite();
      if (documents && (rejection || rearm)) {
        assert(await fillWebsite("input[readonly]", "substituted-fixture-account"));
        assert(await fillWebsite("#password", password));
        await evaluate(() => document.querySelector("form").addEventListener("submit",
          (event) => event.preventDefault(), { once: true }));
        await submitPage();
        await toolbar.context("chrome");
        await toolbar.clickToolbar();
        await waitFor("Substituted website account refused", armed);
        assert.equal((await writes()).length, first);
        console.log("Firefox refused a substituted account on the armed password document.");
        if (!rearm) break qualification;
        await toolbar.closeToolbar();
        await toolbar.context("content");
        await openWebsite();
      }
      assert(await fillWebsite("#password", password));
      assert.equal((await writes()).length, first);
      await submitPage();
      await waitFor("Website navigation after submit", () => evaluate(() => location.pathname === "/fixture/site-submitted"));
      await toolbar.context("chrome");
      await toolbar.clickToolbar();
      await waitFor("Review submitted login", () => press("Review submitted login"));
      const name = "Claviger Firefox two-step " + uuid;
      const website = new URL(documents ? passwordPath : "/fixture/login-steps", site).href;
      await waitFor("Website draft", () => toolbar.action(({ name, username, password, website }) => {
        const form = document.querySelector("app-pilot-create form");
        if (!form || form.elements.namedItem("username")?.value !== username ||
            form.elements.namedItem("password")?.value !== password || form.elements.namedItem("website")?.value !== website) {
          return false;
        }
        const title = form.elements.namedItem("name");
        title.value = name;
        title.dispatchEvent(new Event("input", { bubbles: true }));
        return true;
      }, { name, username, password, website }));
      assert.equal((await writes()).length, first);
      await waitFor("Save reviewed login", () => press("Save login"));
      await waitFor("Website item saved", () => toolbar.action(() =>
        document.querySelector("app-pilot-create")?.textContent.includes("Item saved.")));
      records.push({ name, kind: "login", type: 1, fields: { username, password, website } });
    }
    const observed = (await writes()).slice(first);
    if (recoverCreate) {
      assert(observed.length === 1 || observed.length === 2);
      assert.deepEqual([observed[0].category, observed[0].status, observed[0].delivered],
        ["fixture-create-response-lost", 200, false]);
      assert(observed.slice(1).every(({ status, delivered }) => status === 200 && delivered));
    } else {
      assert.deepEqual(observed.map(({ status, delivered }) => [status, delivered]),
        Array(records.length).fill([200, true]));
    }
    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: join(profile, "official"),
      CLAVIGER_FIXTURE_PASSWORD: config.password };
    delete env.BW_SESSION;
    const cli = (...args) => {
      try {
        return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
          env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000,
        }).trim();
      } catch {
        throw Error("Official CLI fixture failed at " + args[0]);
      }
    };
    cli("config", "server", endpoint.origin);
    env.BW_SESSION = cli("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    const saved = JSON.parse(cli("list", "items"));
    for (const record of records) {
      const matching = saved.filter(({ name }) => name === record.name);
      assert.equal(matching.length, 1);
      const [item] = matching;
      assert.equal(item.type, record.type);
      if (record.kind === "login") {
        assert.equal(item.login.username, record.fields.username);
        assert.equal(item.login.password, record.fields.password);
        assert.deepEqual(item.login.uris.map(({ uri, match }) => [uri, match]), [[record.fields.website, 3]]);
      } else if (record.kind === "secureNote") {
        assert.equal(item.notes, record.fields.notes);
      } else {
        for (const [key, value] of Object.entries(record.fields)) assert.equal(item[record.kind][key], value);
      }
    }
    cli("logout");
    if (recoverCreate) {
      console.log(`Firefox ${session.capabilities.browserVersion} recovered the committed secure note after a lost response. The official CLI found one record after ${observed.length} HTTP attempt(s).`);
    } else if (siteOrigin) {
      console.log(`Firefox ${session.capabilities.browserVersion} reviewed the submitted sign-in and saved it once. The official CLI verified the submitted values and exact page path.`);
    } else {
      console.log(`Firefox ${session.capabilities.browserVersion} created all four personal types through the toolbar. The ordinary tab was refused and the official CLI verified one record of each type.`);
    }
    break qualification;
  }
  if (process.env.CLAVIGER_FIREFOX_SIDEBAR === "1") {
    const cipherId = process.env.CLAVIGER_FIREFOX_SIDEBAR_CIPHER;
    assert.match(cipherId ?? "", /^[\da-f-]{36}$/i, "Pass the official CLI's disposable matching cipher ID");
    assert.equal(manifest.sidebar_action.default_panel, "popup/index.html?uilocation=sidebar");
    assert.equal(manifest.sidebar_action.open_at_install, false);
    const sidebarId = `${id.toLowerCase().replace(/[^a-z0-9_-]/g, "_")}-sidebar-action`;
    const select = (handle) => request("POST", sessionPath + "/window", { handle });
    const context = (value) => request("POST", sessionPath + "/moz/context", { context: value });
    const originalPopup = await request("GET", sessionPath + "/window");
    await select(baseHandle);
    await context("content");
    const site = new URL("/fixture/fill", endpoint).href;
    await request("POST", sessionPath + "/url", { url: site });
    await context("chrome");
    assert.equal(await execute("return SidebarController.currentID === arguments[0];", sidebarId), false);
    assert(await execute(`return SidebarController.show(arguments[0]);`, sidebarId));
    const sidebar = (operation, ...values) => execute(`
      const [id, source, values] = arguments;
      if (!SidebarController.isOpen || SidebarController.currentID !== id) return false;
      const browser = SidebarController.browser.contentDocument?.getElementById("webext-panels-browser");
      const actor = browser?.browsingContext?.currentWindowGlobal?.getActor("MarionetteCommands");
      if (!actor || !browser.currentURI.schemeIs("moz-extension")) return false;
      return actor.executeScript(source, values, { newSandbox: true });
    `, sidebarId, `return (${operation.toString()})(...arguments);`, values);
    async function waitSidebar(description, check) {
      const until = Date.now() + 12_000;
      while (Date.now() < until) {
        if (await check()) return;
        await delay(200);
      }
      assert.fail(description);
    }
    await waitSidebar("Firefox's native sidebar did not show the unlocked vault", () =>
      sidebar((name) => new URL(location.href).searchParams.get("uilocation") === "sidebar" &&
        document.body.textContent.includes(name), titles[0]));
    console.log("Firefox opened the installed XPI in its native sidebar with the existing vault session.");

    async function copyFromSidebar(name, field) {
      return sidebar((name, field) => {
        const label = [...document.querySelectorAll('[data-testid="item-name"]')]
          .find((element) => element.textContent.trim() === name);
        let row = label?.parentElement;
        while (row && !row.querySelector(`[data-testid="pilot-copy-${field}"]`)) row = row.parentElement;
        const copy = row?.querySelector(`[data-testid="pilot-copy-${field}"]`);
        if (!copy) return false;
        copy.click();
        return true;
      }, name, field);
    }
    await sidebar(() => {
      window.sidebarCopies = [];
      Object.defineProperty(navigator.clipboard, "writeText", {
        value: async (value) => { window.sidebarCopies.push(value); },
      });
    });
    assert(await copyFromSidebar(titles[0], "username"));
    await waitSidebar("Firefox sidebar did not copy the fixture username", () =>
      sidebar(() => window.sidebarCopies[0] === "fixture-fill-user"));
    assert(await copyFromSidebar(titles[1], "password"));
    await waitSidebar("Firefox sidebar did not request protected-copy proof", () =>
      sidebar(() => !!document.querySelector("vault-password-reprompt")));
    assert(await sidebar(() => {
      const cancel = [...document.querySelectorAll("vault-password-reprompt button")]
        .find((button) => button.textContent.trim() === "Cancel");
      cancel?.click();
      return !!cancel;
    }));
    assert.equal(await sidebar(() => window.sidebarCopies.length), 1);
    console.log("Firefox copied a sidebar username and withheld protected copy after cancellation.");

    await select(originalPopup);
    await context("content");
    const { action, closeToolbar, popupHandle } = await setupToolbar("/fixture/fill");
    const requestFromSidebar = await sidebar(async ({ site, cipherId }) => {
      const fillVisible = [...document.querySelectorAll("button")].some((button) =>
        button.getAttribute("aria-label")?.startsWith("Autofill -"));
      const tab = (await chrome.tabs.query({})).find((candidate) => candidate.url === site);
      if (!tab) return false;
      const response = await chrome.runtime.sendMessage({
        command: "pilotBeginFill", cipherId, tabId: tab.id, tabUrl: tab.url,
      });
      return { fillVisible, token: response?.result?.token ?? null };
    }, { site, cipherId });
    assert.deepEqual(requestFromSidebar, { fillVisible: false, token: null });
    const fields = () => evaluate(() => [...document.querySelectorAll(
      'input[autocomplete="username"], input[autocomplete="current-password"]',
    )].map((field) => field.value));
    await context("content");
    assert.deepEqual(await fields(), ["", ""]);
    await context("chrome");
    await waitSidebar("Firefox toolbar did not expose the exact-match Fill action", () => action((name) => {
      const button = [...document.querySelectorAll("button")].find((item) =>
        item.getAttribute("aria-label")?.startsWith(`Autofill - ${name}`));
      if (!button || button.disabled) return false;
      button.click();
      return true;
    }, titles[0]));
    await context("content");
    await waitFor("Firefox toolbar filled the matching form", async () => (await fields()).every(Boolean));
    assert.deepEqual(await fields(), ["fixture-fill-user", "fixture-fill-password"]);
    console.log("The Firefox sidebar refused fill while the toolbar filled the exact matching HTTPS form.");
    await context("chrome");
    await closeToolbar();
    await select(popupHandle);
    await context("content");
    await waitFor("Firefox vault menu", () => click("current-account-button"));
    await waitFor("Firefox locked from the popup", () => click("account-switcher-lock-now-button"));
    await select(baseHandle);
    await context("chrome");
    let reopened = false;
    await waitSidebar("Firefox did not expose a locked sidebar after the popup locked", async () => {
      if (await sidebar((name) => !!document.querySelector('input[type="password"]') &&
        !document.body.textContent.includes(name), titles[0])) return true;
      // Firefox may close extension views while reloading background state on lock.
      if (!reopened) {
        reopened = await execute(`
          const [id, sidebarId] = arguments;
          if (SidebarController.isOpen || !WebExtensionPolicy.getByID(id)?.active) return false;
          return SidebarController.show(sidebarId);
        `, id, sidebarId);
      }
      return false;
    });
    console.log(reopened ? "Firefox closed the old sidebar on lock and reopened it to the unlock prompt."
      : "The Firefox sidebar switched to the shared unlock prompt.");
    break qualification;
  }
  if (lifecycleMode) {
    const tracePath = process.env.CLAVIGER_LIFECYCLE_TRACE;
    assert(tracePath, "Pass the disposable fixture trace");
    const writes = async () => (await readFile(tracePath, "utf8"))
      .split("\n").filter(Boolean).map(JSON.parse).filter((row) => row.method === "PATCH");
    const originalWrites = (await writes()).length;
    const { action, select, context, popupHandle, clickToolbar, closeToolbar } = await setupToolbar("/fixture/protected");
    const title = "Claviger protected fixture";
    const press = (text, selector = "button") => action((text, selector) => {
      const button = [...document.querySelectorAll(selector)].find(
        (item) => item.textContent.trim() === text && item.getClientRects().length,
      );
      if (!button || button.disabled) return false;
      button.click();
      return true;
    }, text, selector);
    const prove = (password) => action((value) => {
      const dialog = document.querySelector("vault-password-reprompt");
      const input = dialog?.querySelector('input[type="password"]');
      const button = dialog?.querySelector('button[type="submit"]');
      if (!input || !button) return false;
      input.value = value;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      if (button.disabled) return false;
      button.click();
      return true;
    }, password);
    const perform = async (name, password) => {
      await waitFor(name, () => press(name));
      await waitFor("Lifecycle password submission", () => prove(password));
    };
    const archivedRow = (name) =>
      [...document.querySelectorAll('[data-testid="pilot-lifecycle-item"]')].some(
        (row) => row.textContent.includes(name) && row.textContent.includes("Unarchive"),
      );
    const visibleItems = () => [...document.querySelectorAll('[data-testid="item-name"]')]
      .filter((row) => row.getClientRects().length).map((row) => row.textContent.trim());
    await waitFor("Protected action-popup row", () => press(title, '[data-testid="item-name"]'));
    await waitFor("Protected item password", () => prove(config.password));
    await perform("Archive", "incorrect fixture password");
    await waitFor("Wrong lifecycle proof refused", () => action(() =>
      !document.querySelector("vault-password-reprompt") &&
      document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("The master password did not match."),
    ));
    assert.equal((await writes()).length, originalWrites);
    const cipherId = await action(() => new URLSearchParams(location.hash.split("?")[1]).get("cipherId"));
    assert(cipherId);

    // The same extension page in a normal tab has no write authority.
    await closeToolbar();
    await select(popupHandle);
    await context("content");
    const forgedReply = await evaluate(async (cipherId, password) =>
      (await chrome.runtime.sendMessage({ command: "pilotLifecycleChange", cipherId, password, action: "archive" }))?.result?.status,
    cipherId, config.password);
    assert.equal(forgedReply, "unavailable");
    assert.equal((await writes()).length, originalWrites);
    await select(baseHandle);
    await context("chrome");
    await clickToolbar();
    const archiveReady = () => action(() => [...document.querySelectorAll("button")]
      .some((button) => button.textContent.trim() === "Archive" && button.getClientRects().length));
    await waitFor("Reopened action-popup item", async () =>
      await archiveReady() || await press(title, '[data-testid="item-name"]'));
    await waitFor("Reopened protected item details", async () =>
      await archiveReady() || await prove(config.password));

    const fault = await fetch(new URL("/fixture/fault/lost-lifecycle-response", endpoint), { method: "POST" });
    assert.equal(fault.status, 204);
    await perform("Archive", config.password);
    await waitFor("Archived item in management", () => action(archivedRow, title));
    await action(() => { location.hash = "/tabs/vault"; });
    await waitFor("Archived item absent from active vault", () => action((name) => {
      const rows = [...document.querySelectorAll('[data-testid="item-name"]')].filter((row) => row.getClientRects().length);
      return rows.some((row) => row.textContent.trim() === "Claviger TOTP fixture") &&
        !rows.some((row) => row.textContent.trim() === name);
    }, title));
    await action(() => { location.hash = "/pilot-lifecycle"; });
    await waitFor("Archive after navigation", () => action(archivedRow, title));
    await perform("Move to Trash", config.password);
    await waitFor("Restore action", () => action(() =>
      [...document.querySelectorAll("button")].some((button) => button.textContent.trim() === "Restore"),
    ));
    await perform("Restore", config.password);
    await waitFor("Restored Archive record", () => action(archivedRow, title));
    await perform("Unarchive", config.password);
    await waitFor("Unarchived item absent from management", () => action((name) =>
      ![...document.querySelectorAll('[data-testid="pilot-lifecycle-item"]')].some((row) => row.textContent.includes(name)), title));
    await action(() => { location.hash = "/tabs/vault"; });
    await waitFor("Active vault after unarchive", () => action(visibleItems).then((rows) => rows?.includes(title)));
    const observed = (await writes()).slice(originalWrites);
    assert.equal(observed.length, 5);
    assert(observed.every((row) => row.status === 200));
    assert.equal(observed[0].category, "fixture-lifecycle-response-lost");
    assert(!observed[0].delivered && observed.slice(1).every((row) => row.delivered));
    console.log(`Firefox ${session.capabilities.browserVersion} toolbar passed four lifecycle actions, wrong proof, tab refusal and recovery through a server receipt.`);
    break qualification;
  }
  if (sharedDatabase) {
    const panelPresent = () => evaluate(() => Boolean(document.querySelector('[data-testid="pilot-shared-collections"]')));
    const submitProof = (password) => evaluate((value) => {
      const dialog = document.querySelector("vault-password-reprompt");
      const input = dialog?.querySelector('input[type="password"]');
      const button = dialog?.querySelector('button[type="submit"]');
      if (!input || !button) return false;
      input.value = value;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      button.click();
      return true;
    }, password);
    const passwordField = () => evaluate(() =>
      document.querySelector('[data-shared-field="Password"]')?.textContent ?? null,
    );
    await waitFor("Firefox shared collections panel", panelPresent);
    assert(await evaluate(() => {
      const panel = document.querySelector('[data-testid="pilot-shared-collections"]');
      panel.open = true;
      const picker = panel.querySelector("select");
      const options = [...picker.options];
      if (options.map((item) => item.textContent.trim()).join("|") !==
          "All collections|Claviger shared collection") return false;
      picker.value = options[1].value;
      picker.dispatchEvent(new Event("change", { bubbles: true }));
      const buttons = [...panel.querySelectorAll("button")];
      if (buttons.some((item) => item.textContent.trim() === "Claviger shared hidden")) return false;
      const item = buttons.find((button) => button.textContent.trim() === "Claviger shared visible");
      item?.click();
      return Boolean(item);
    }));
    assert.equal(await passwordField(), null);
    await waitFor("Firefox submitted wrong proof", () => submitProof("incorrect fixture proof"));
    await waitFor("Firefox reported invalid master password", () =>
      evaluate(() => document.body.textContent.includes("Invalid master password")),
    );
    assert.equal(await passwordField(), null);
    await waitFor("Firefox submitted correct proof", () => submitProof(config.password));
    await waitFor("Firefox revealed the protected shared password", async () =>
      (await passwordField()) === "fixture-shared-password",
    );
    assert(await evaluate(async () => {
      const session = await browser.storage.session.get(null);
      const disk = await new Promise((resolve, reject) => {
        const request = indexedDB.open("claviger-private-storage-v1");
        request.onerror = () => reject(request.error);
        request.onsuccess = () => {
          const database = request.result;
          const keys = database.transaction("records").objectStore("records").getAllKeys();
          keys.onerror = () => reject(keys.error);
          keys.onsuccess = () => { database.close(); resolve(keys.result); };
        };
      });
      return Object.keys(session).some((key) => key.endsWith("_clavigerSharedVault")) &&
        disk.some((key) => key.endsWith("_clavigerCommittedVault")) &&
        disk.every((key) => !key.endsWith("_clavigerSharedVault"));
    }));
    console.log("Firefox filtered shared grants, required password proof and kept shared records session-only.");
    const sync = () => evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((item) => item.textContent.trim() === "Sync vault" && !item.disabled);
      button?.click();
      return Boolean(button);
    });
    const synced = () => evaluate(() =>
      document.querySelector('[data-testid="pilot-sync-status"]')?.textContent.trim().startsWith("Last synced") &&
      [...document.querySelectorAll("button")].some((item) => item.textContent.trim() === "Sync vault" && !item.disabled),
    );
    setGrantedCollection(sharedDatabase, true);
    try {
      await waitFor("Firefox started revocation sync", sync);
      await waitFor("Firefox committed revocation sync", synced);
      assert.equal(await panelPresent(), false);
    } finally {
      setGrantedCollection(sharedDatabase, false);
    }
    await waitFor("Firefox started grant restoration sync", sync);
    await waitFor("Firefox restored shared access", panelPresent);
    console.log("Firefox removed revoked shared access on sync and restored it after the grant returned.");
  }
  const report = JSON.parse(await evaluate(async (origin) => {
    const shared = await chrome.storage.local.get(null);
    const ruleCount = (await chrome.declarativeNetRequest.getSessionRules()).length;
    const records = await new Promise((resolve, reject) => {
      const request = indexedDB.open("claviger-private-storage-v1");
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const database = request.result;
        const values = database.transaction("records").objectStore("records").getAll();
        values.onerror = () => reject(values.error);
        values.onsuccess = () => { database.close(); resolve(values.result); };
      };
    });
    let writeBlocked = false;
    try {
      await fetch(`${origin}/api/ciphers/claviger-fixture-probe`, { method: "PUT" });
    } catch { writeBlocked = true; }
    const plaintext = JSON.stringify(records);
    const plaintextDetected = ["fixture-fill-password", "fixture-protected-password", "fixture-fill-user"]
      .some((secret) => plaintext.includes(secret));
    return JSON.stringify({ sharedKeys: Object.keys(shared).length, privateKeys: records.length,
      plaintextDetected, ruleCount, writeBlocked });
  }, endpoint.origin));
  assert.equal(report.sharedKeys, 0);
  assert(report.privateKeys > 0 && !report.plaintextDetected && report.ruleCount > 1 && report.writeBlocked);
  const tokenFormsRejected = await evaluate(async (origin, cases) => {
    const outcomes = await Promise.all(cases.map(async ([body, type]) => {
      try {
        await fetch(new URL("/identity/connect/token", origin), {
          method: "POST", body, headers: { "Content-Type": type },
        });
        return false;
      } catch (error) {
        return error.message.includes("Claviger read-only policy denied the token grant");
      }
    }));
    return outcomes.every(Boolean);
  }, endpoint.origin, tokenFormCases);
  assert(tokenFormsRejected, "Ambiguous token forms must be denied by the extension transport");
  console.log("The popup transport rejected all invalid token forms.");
  console.log(`Firefox ${session.capabilities.browserVersion} signed in and displayed decrypted fixture items.`);
  console.log("The vault populated the private database, kept shared storage empty and installed Firefox request rules.");
  await waitFor("Open OTP fixture", () => evaluate(() => {
    const label = [...document.querySelectorAll("span, a, button")]
      .find((element) => element.textContent.trim() === "Claviger TOTP fixture");
    const link = label?.closest("button, a");
    link?.click();
    return Boolean(link);
  }));
  let displayed;
  const before = Math.floor(Date.now() / 1000);
  await waitFor("Displayed item OTP", async () => {
    displayed = (await evaluate(() => document.querySelector('[data-testid="login-totp"]')?.value ?? ""))
      .replace(/\s/g, "");
    return /^\d{8}$/.test(displayed);
  });
  const after = Math.floor(Date.now() / 1000);
  assert([before, after].map((time) => totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time, 8)).includes(displayed));
  console.log("The displayed OTP matched the independent fixed-seed oracle.");
  await waitFor("Vault back button", () => evaluate(() => {
    const back = document.querySelector('button[aria-label="Back"]');
    back?.click();
    return Boolean(back);
  }));
  await waitFor("Vault before toolbar", () => evaluate(() => location.hash.includes("/tabs/")));
  if (process.env.CLAVIGER_FIREFOX_TOOLBAR === "1") {
    const fillPath = "/fixture/fill";
    const { action, select, context, popupHandle, clickToolbar, closeToolbar, widget } = await setupToolbar(fillPath);
    const fields = () => evaluate(() => [...document.querySelectorAll(
      'input[autocomplete="username"], input[autocomplete="current-password"]',
    )].map((field) => field.value));
    await context("content");
    assert.deepEqual(await fields(), ["", ""]);
    await context("chrome");
    async function clickFill(name) {
      const deadline = Date.now() + 12_000;
      while (Date.now() < deadline) {
        if (await action((name) => {
          const fill = [...document.querySelectorAll("button")]
            .find((button) => button.getAttribute("aria-label")?.startsWith(`Autofill - ${name}`));
          if (!fill || fill.disabled) return false;
          fill.click();
          return true;
        }, name)) return true;
        await delay(250);
      }
      return false;
    }
    const clicked = await clickFill(titles[0]);
    if (!clicked) {
      const state = await execute(`
        const widget = arguments[0];
        const button = document.getElementById(widget + "-browser-action");
        const view = document.getElementById("PanelUI-webext-" + widget + "-BAV");
        return {
          focused: Services.focus.activeWindow === window,
          open: button?.querySelector(".unified-extensions-item-action-button")?.open,
          popup: view?.querySelector(".webextension-popup-browser")?.currentURI.scheme,
          panel: view?.closest("panel")?.state,
        };
      `, widget);
      const view = await action(() => ({
        route: location.hash,
        buttons: [...document.querySelectorAll("button")]
          .map((button) => button.getAttribute("aria-label")).filter(Boolean).slice(0, 15),
      }));
      throw Error(`Firefox toolbar did not offer the fixture: ${JSON.stringify({ state, view })}`);
    }
    await context("content");
    await waitFor("Firefox toolbar fill", async () => (await fields()).every(Boolean));
    assert.deepEqual(await fields(), ["fixture-fill-user", "fixture-fill-password"]);
    console.log("Firefox toolbar Fill populated both fields on the exact matching HTTPS page.");

    const differentHost = new URL(fillPath, endpoint);
    differentHost.hostname = "127.0.0.1";
    for (const url of [new URL("/fixture/wrong", endpoint).href, differentHost.href]) {
      await request("POST", sessionPath + "/url", { url });
      assert.deepEqual(await fields(), ["", ""]);
      await context("chrome");
      await clickToolbar();
      let offered;
      const ready = Date.now() + 12_000;
      while (Date.now() < ready) {
        offered = await action((name) => {
          if (!location.hash.includes("/tabs/")) return false;
          const visible = document.body.textContent.includes(name);
          if (!visible && !document.querySelector('button[data-testid="current-account-button"]')) {
            return false;
          }
          return {
            offered: [...document.querySelectorAll("button")]
              .some((button) => button.getAttribute("aria-label")?.startsWith(`Autofill - ${name}`)),
          };
        }, titles[0]);
        if (offered) break;
        await delay(250);
      }
      assert.deepEqual(offered, { offered: false });
      await closeToolbar();
      await context("content");
      assert.deepEqual(await fields(), ["", ""]);
    }
    await request("POST", sessionPath + "/url", { url: new URL("/fixture/iframe", endpoint).href });
    const iframe = await request("POST", sessionPath + "/element", {
      using: "css selector", value: 'iframe[title="Fixture frame"]',
    });
    await request("POST", sessionPath + "/frame", { id: iframe });
    assert.deepEqual(await fields(), ["", ""]);
    await request("POST", sessionPath + "/frame", { id: null });
    console.log("Firefox left wrong-path, cross-origin and iframe fields empty.");

    await request("POST", sessionPath + "/url", { url: new URL("/fixture/protected", endpoint).href });
    const protectedTitle = titles[1];
    await context("chrome");
    await clickToolbar();
    if (!(await clickFill(protectedTitle))) {
      const state = await action((name) => ({
        route: location.hash,
        listed: document.body.textContent.includes(name),
        controls: [...document.querySelectorAll("button")]
          .map((button) => button.getAttribute("aria-label")).filter(Boolean).slice(0, 25),
      }), protectedTitle);
      throw Error(`Firefox did not offer the protected login: ${JSON.stringify(state)}`);
    }
    async function submitProtectedPassword(password) {
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        if (await action((value) => {
          const dialog = document.querySelector("vault-password-reprompt");
          if (!dialog) return false;
          const button = dialog.querySelector(value === null ? "button[bitDialogClose]" : "button[type=submit]");
          if (value !== null) {
            const field = dialog.querySelector('input[type="password"]');
            if (!field) return false;
            field.value = value;
            field.dispatchEvent(new Event("input", { bubbles: true }));
          }
          if (!button || button.disabled) return false;
          button.click();
          return true;
        }, password)) return;
        await delay(250);
      }
      throw Error("Firefox protected fill did not show the password re-prompt.");
    }
    await submitProtectedPassword(null);
    await context("content");
    assert.deepEqual(await fields(), ["", ""]);
    await context("chrome");
    assert(await clickFill(protectedTitle), "Firefox must offer another attempt after a cancelled protected fill.");
    await submitProtectedPassword(config.password);
    await context("content");
    await waitFor("Firefox protected toolbar fill", async () => (await fields()).every(Boolean));
    assert.deepEqual(await fields(), ["fixture-protected-user", "fixture-protected-password"]);
    console.log("Firefox cancelled protected fill without disclosure and filled after password proof.");
    await select(popupHandle);
  }
  await waitFor("Account controls", () => click("current-account-button"));
  try { await waitFor("Lock vault", () => click("account-switcher-lock-now-button")); }
  catch (error) {
    if (!error.message.includes("no such window")) throw error;
  }
  // Lock closes Firefox popup views. Wait for that transition to settle before reopening.
  const lockDeadline = Date.now() + 30_000;
  for (;;) {
    await delay(1000);
    assert(Date.now() < lockDeadline, "Firefox did not restore the extension after its lock reload");
    try {
      if (!(await openPopupTab())) continue;
      await waitFor("Locked vault", () => evaluate((title) =>
        Boolean(document.querySelector('input[type="password"]')) &&
        !document.body.textContent.includes(title),
      personalTitle));
      break;
    } catch (error) {
      if (!error.message.includes("no such window")) throw error;
    }
  }
  console.log("Firefox reopened to a locked vault without showing fixture items.");
  await request("POST", sessionPath + "/moz/context", { context: "chrome" });
  assert.equal(await execute("Services.io.offline = true; return Services.io.offline;"), true);
  await request("POST", sessionPath + "/moz/context", { context: "content" });
  assert(await evaluate((password) => {
    const field = document.querySelector('input[type="password"]');
    if (!field) return false;
    field.value = password;
    field.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  }, config.password));
  await waitFor("Offline unlock submission", () => evaluate(() => {
    const button = [...document.querySelectorAll("button")]
      .find((candidate) => candidate.textContent.trim() === "Unlock" && !candidate.disabled);
    button?.click();
    return Boolean(button);
  }));
  await waitFor("Offline restored fixture", () => evaluate((title) =>
    document.body.textContent.includes(title),
  personalTitle));
  console.log("Firefox locked the vault and restored the encrypted snapshot with its network offline.");
  if (signedInstall || sharedDatabase || process.env.CLAVIGER_FIREFOX_RESTART === "1") {
    // Keep the same profile and extension identity across a complete WebDriver session exit.
    await request("DELETE", sessionPath);
    sessionPath = undefined;
    await startFirefox();
    assert(await openPopupTab());
    await waitFor("Restarted Firefox locked vault", () => evaluate((title) =>
      [...document.querySelectorAll("button")].some((button) => button.textContent.trim() === "Unlock") &&
      !document.body.textContent.includes(title),
    personalTitle));
    await request("POST", sessionPath + "/moz/context", { context: "chrome" });
    assert.equal(await execute("Services.io.offline = true; return Services.io.offline;"), true);
    await request("POST", sessionPath + "/moz/context", { context: "content" });
    assert(await evaluate((password) => {
      const field = document.querySelector('input[type="password"]');
      if (!field) return false;
      field.value = password;
      field.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    }, config.password));
    await waitFor("Offline unlock after Firefox restart", () => evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((item) => item.textContent.trim() === "Unlock" && !item.disabled);
      button?.click();
      return Boolean(button);
    }));
    await waitFor("Firefox restart restored fixture", () => evaluate((title) =>
      document.body.textContent.includes(title),
    personalTitle));
    if (sharedDatabase) {
      assert.equal(await evaluate(() => Boolean(document.querySelector('[data-testid="pilot-shared-collections"]'))), false);
      console.log("Firefox omitted shared collections after a disconnected process restart.");
    }
    console.log("A full Firefox process restart retained the encrypted vault and required offline unlock.");
  }
} finally {
  try { if (sessionPath) await request("DELETE", sessionPath); }
  finally {
    if (driver && driver.exitCode == null && driver.signalCode == null && driver.pid) {
      const stopped = once(driver, "exit");
      driver.kill("SIGTERM");
      await stopped;
    }
  }
  await rm(profile, { recursive: true, force: true });
}
