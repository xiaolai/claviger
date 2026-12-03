const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { config, fixture, launch, login, openAction, origin } = require("./upstream-explicit-fill.cjs");

const site = new URL(process.env.CLAVIGER_SITE_SAVE_ORIGIN);
assert(site.protocol === "https:" && site.hostname === "localhost" && site.port &&
  site.origin !== origin && site.href === site.origin + "/");
assert(config.email.endsWith("@claviger.invalid"));
const tracePath = process.env.CLAVIGER_SITE_SAVE_TRACE;
assert(tracePath);
const rejectOnly = process.env.CLAVIGER_SITE_SAVE_REJECT_ONLY === "1";
const steps = process.env.CLAVIGER_SITE_SAVE_STEPS === "1";
const stepGuards = process.env.CLAVIGER_SITE_SAVE_STEP_GUARDS === "1";
const documents = process.env.CLAVIGER_SITE_SAVE_DOCUMENTS === "1";
assert(!documents || (!steps && !rejectOnly));
const username = "site-save-synthetic-" + Date.now();
const password = "site-save-synthetic-password";
const formPath = documents ? "/fixture/login-document-password" :
  steps ? "/fixture/login-steps" : "/fixture/fill";

async function trace() {
  const contents = (await fs.readFile(tracePath, "utf8")).trim();
  return contents ? contents.split("\n").map(JSON.parse) : [];
}

async function wait(action, message, predicate, arg) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const result = await action.inspect(predicate, arg);
    if (result) return result;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(message);
}

async function click(action, label) {
  await wait(action, "Missing control " + label, (label) => {
    const button = Array.from(document.querySelectorAll("app-pilot-create button"))
      .find((element) => element.textContent.trim() === label);
    if (!button || button.disabled || button.getAttribute("aria-disabled") === "true") return false;
    button.click();
    return true;
  }, label);
}

async function armed(action) {
  await wait(action, "The toolbar did not arm capture", () =>
    document.querySelector("app-pilot-create")?.textContent.includes("Submit the sign-in form"));
}

async function badge(worker, web, text) {
  for (let attempt = 0; attempt < 75; attempt++) {
    const result = await worker.evaluate(async (url) => {
      const [tab] = (await chrome.tabs.query({})).filter((entry) => entry.url === url);
      return tab?.id == null ? null : await chrome.action.getBadgeText({ tabId: tab.id });
    }, web.url());
    if (result === text) return;
    await web.waitForTimeout(150);
  }
  throw new Error("The toolbar badge did not reach " + JSON.stringify(text) + " on " + new URL(web.url()).pathname);
}

async function submitted(web) {
  const button = await web.getByRole("button", { name: "Sign in" }).boundingBox();
  assert(button);
  await web.mouse.click(button.x + button.width / 2, button.y + button.height / 2);
}

async function arm(context, worker, web, url) {
  await web.goto(url);
  await armCurrentPage(context, worker, web);
}

async function armCurrentPage(context, worker, web) {
  const action = await openAction(context, worker, web);
  await click(action, "Offer to save this site's login");
  await armed(action);
  await action.close();
}

async function openPasswordDocument(context, worker, web) {
  await web.goto(new URL("/fixture/login-document", site).href);
  await web.getByLabel("Username").fill(username);
  await web.getByRole("button", { name: "Continue", exact: true }).click();
  await web.waitForURL(new URL(formPath, site).href);
  await web.getByLabel("Password").waitFor();
  assert.equal(await web.getByLabel("Account").inputValue(), username);
  await armCurrentPage(context, worker, web);
}

async function assertArmedWithoutDraft(context, worker, web) {
  const action = await openAction(context, worker, web);
  await armed(action);
  assert.equal(await action.inspect(() =>
    document.querySelector("app-pilot-create")?.textContent.includes("Review submitted login")), false);
  await action.close();
  await badge(worker, web, "");
}

async function nextStep(web, trusted) {
  await web.getByLabel("Username").fill(username);
  if (trusted) {
    await web.getByRole("button", { name: "Continue", exact: true }).click();
  } else {
    await web.evaluate(() => document.querySelector("form").requestSubmit());
  }
  await web.getByLabel("Password").waitFor();
}

async function preventSiteNavigation(web, action, changeAccount = false) {
  await web.evaluate(({ action, changeAccount }) => {
    const form = document.querySelector("form");
    form.action = action;
    if (changeAccount) form.querySelector('input[readonly]').value = "different-fixture-user";
    form.addEventListener("submit", (event) => event.preventDefault(), { once: true });
  }, { action, changeAccount });
}

async function checkStepGuards(context, worker, web) {
  const url = new URL(formPath + "?confirm-username", site).href;
  await arm(context, worker, web, url);
  await nextStep(web, false);
  await web.getByLabel("Password").fill(password);
  await preventSiteNavigation(web, "/fixture/site-submitted");
  await submitted(web);
  await assertArmedWithoutDraft(context, worker, web);

  await arm(context, worker, web, url);
  await nextStep(web, true);
  await web.getByLabel("Password").fill(password);
  await preventSiteNavigation(web, "/fixture/site-submitted", true);
  await submitted(web);
  await assertArmedWithoutDraft(context, worker, web);

  await arm(context, worker, web, url);
  await nextStep(web, true);
  await web.getByLabel("Password").fill(password);
  await preventSiteNavigation(web, origin + "/fixture/submitted");
  await submitted(web);
  await assertArmedWithoutDraft(context, worker, web);
  await preventSiteNavigation(web, "/fixture/site-submitted");
  await submitted(web);
  await assertArmedWithoutDraft(context, worker, web);

  await arm(context, worker, web, url);
  await nextStep(web, true);
  await web.evaluate(() => history.pushState({}, "", "/fixture/another-route"));
  const action = await openAction(context, worker, web);
  await wait(action, "The changed route retained the offer", () =>
    document.querySelector("app-pilot-create")?.textContent.includes("Offer to save this site's login"));
  await action.close();
  await web.evaluate((url) => history.replaceState({}, "", url), url);
  await web.getByLabel("Password").fill(password);
  await preventSiteNavigation(web, "/fixture/site-submitted");
  await submitted(web);
  await badge(worker, web, "");
  console.log("The toolbar refused a scripted first step, a mismatched account and a cross-origin password form. A route change revoked the offer.");
}

async function run() {
  const start = (await trace()).length;
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-site-save."));
  let context;
  try {
    context = await launch(profile);
    const manifest = JSON.parse(await fs.readFile(path.join(process.env.CLAVIGER_EXTENSION, "manifest.json"), "utf8"));
    const id = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex")
      .slice(0, 32).replace(/[0-9a-f]/g, (digit) => String.fromCharCode(97 + parseInt(digit, 16)));
    await (await login(context, id)).close();
    const ownWorker = (entry) => new URL(entry.url()).host === id;
    let worker = context.serviceWorkers().find(ownWorker) ??
      await context.waitForEvent("serviceworker", { predicate: ownWorker, timeout: 10_000 });
    if (steps) {
      await worker.evaluate(() => {
        globalThis.siteSaveFixtureSubmissions = 0;
        chrome.runtime.onMessage.addListener((message) => {
          if (message.command === "pilotSiteSubmission") globalThis.siteSaveFixtureSubmissions++;
        });
      });
    }

    if (!rejectOnly) {
      const detached = await context.newPage();
      await detached.goto("chrome-extension://" + id + "/popup/index.html");
      const refusal = await detached.evaluate(() =>
        chrome.runtime.sendMessage({ command: "pilotSiteArm" }));
      assert.equal(refusal?.result, false);
      await detached.close();
    }

    const web = await context.newPage();
    if (steps && stepGuards) await checkStepGuards(context, worker, web);
    const query = steps && stepGuards ? "?fixture-query=discard&confirm-username" : "?fixture-query=discard";
    if (documents) {
      await openPasswordDocument(context, worker, web);
      await web.getByLabel("Password").fill(password);
      await preventSiteNavigation(web, "/fixture/site-submitted", true);
      await submitted(web);
      await assertArmedWithoutDraft(context, worker, web);
      await openPasswordDocument(context, worker, web);
    } else {
      await arm(context, worker, web, new URL(formPath + query, site).href);
    }
    if (steps) {
      await nextStep(web, true);
      await assertArmedWithoutDraft(context, worker, web);
      assert.equal(await worker.evaluate(() => globalThis.siteSaveFixtureSubmissions), 0,
        "Only a completed submission may reach the worker");
    } else if (!documents) {
      await web.getByLabel("Username").fill(username);
    }
    await web.getByLabel("Password").fill(password);

    let action;
    if (!rejectOnly && !steps) {
      await web.evaluate(() => document.querySelector("form").dispatchEvent(
        new SubmitEvent("submit", { bubbles: true, cancelable: true }),
      ));
      action = await openAction(context, worker, web);
      await armed(action);
      await action.close();

      // A real click must still refuse a form that sends credentials to another origin.
      await web.evaluate((origin) => {
        const form = document.querySelector("form");
        form.action = origin + "/fixture/submitted";
        form.addEventListener("submit", (event) => event.preventDefault(), { once: true });
      }, origin);
      await submitted(web);
      action = await openAction(context, worker, web);
      await armed(action);
      await action.close();
    }
    await web.evaluate(() => { document.querySelector("form").action = "/fixture/site-submitted"; });

    await submitted(web);
    await web.waitForURL(new URL("/fixture/site-submitted", site).href);
    action = await openAction(context, worker, web);
    await wait(action, "A submitted login was unavailable after same-origin navigation", () =>
      document.querySelector("app-pilot-create")?.textContent.includes("Review submitted login"));
    await action.close();
    await badge(worker, web, "Save");
    if (steps) {
      assert.equal(await worker.evaluate(() => globalThis.siteSaveFixtureSubmissions), 1);
    }
    assert.equal(await worker.evaluate(async (draft) => {
      const stored = JSON.stringify(await chrome.storage.local.get(null));
      return draft.some((value) => stored.includes(value));
    }, [username, password]), false, "Pending form values must not reach extension storage");
    assert.equal((await trace()).slice(start).filter(({ method, category }) =>
      method === "POST" && category === "vault-record").length, 0);

    if (rejectOnly) {
      await web.goto(origin + "/fixture/wrong");
      await badge(worker, web, "");
      action = await openAction(context, worker, web);
      await wait(action, "The unrelated origin should offer a fresh capture", () =>
        document.querySelector("app-pilot-create")?.textContent.includes("Offer to save"));
      assert.equal(await action.inspect(() =>
        document.querySelector("app-pilot-create")?.textContent.includes("Review submitted login")), false);
      await click(action, "Offer to save this site's login");
      await wait(action, "The vault origin should refuse capture", () =>
        document.querySelector("app-pilot-create")?.textContent.includes("Open a supported HTTPS sign-in page"));
      await action.close();

      await web.goto(new URL(formPath, site).href);
      action = await openAction(context, worker, web);
      await click(action, "Offer to save this site's login");
      await armed(action);
      await action.close();
      await web.getByLabel("Username").fill(username);
      await web.getByLabel("Password").fill(password);
      await web.evaluate(() => { document.querySelector("form").action = "/fixture/site-submitted"; });
      await submitted(web);
      await web.waitForURL(new URL("/fixture/site-submitted", site).href);
      await badge(worker, web, "Save");

      action = await openAction(context, worker, web);
      await wait(action, "Missing active account control", () => {
        const button = document.querySelector('[data-testid="current-account-button"]');
        if (!button) return false;
        button.click();
        return true;
      });
      const restarted = context.waitForEvent("serviceworker", { predicate: ownWorker, timeout: 15_000 });
      await wait(action, "Missing vault lock control", () => {
        const button = document.querySelector('[data-testid="account-switcher-lock-now-button"]');
        if (!button) return false;
        button.click();
        return true;
      });
      worker = await restarted;
      await action.close();
      action = await openAction(context, worker, web);
      await badge(worker, web, "");
      const state = await action.inspect(async () =>
        (await chrome.runtime.sendMessage({ command: "pilotSiteStatus" }))?.result);
      assert.equal(state, "idle", "The restarted toolbar must have no retained submission");
      assert.equal((await trace()).slice(start).filter(({ method, category }) =>
        method === "POST" && category === "vault-record").length, 0);
      console.log("The real toolbar cleared the pending prompt on cross-origin navigation and after Lock Now restarted the worker. It refused to arm the vault origin. No vault write occurred.");
      return;
    }
    await web.goto(new URL("/fixture/protected", site).href);
    const unrelatedTab = await context.newPage();
    await unrelatedTab.goto(new URL(documents ? "/fixture/protected" : formPath, site).href);
    const unrelated = await openAction(context, worker, unrelatedTab);
    await wait(unrelated, "The unchanged site should still be available on an unrelated tab", () =>
      document.querySelector("app-pilot-create")?.textContent.includes("Offer to save"));
    assert.equal(await unrelated.inspect(() =>
      document.querySelector("app-pilot-create")?.textContent.includes("Review submitted login")), false);
    await unrelated.close();

    action = await openAction(context, worker, web);
    await click(action, "Review submitted login");
    await wait(action, "The review did not show the submitted fields", (expected) => {
      const form = document.querySelector("app-pilot-create form");
      return form && Object.entries(expected).every(
        ([field, value]) => form.elements.namedItem(field)?.value === value,
      );
    }, { name: site.hostname, username, password, website: new URL(formPath, site).href });
    await badge(worker, web, "");
    assert.equal((await trace()).slice(start).filter(({ method, category }) =>
      method === "POST" && category === "vault-record").length, 0);
    await click(action, "Save login");
    await wait(action, "The toolbar did not confirm the create", () =>
      document.querySelector("app-pilot-create")?.textContent.includes("Item saved."));

    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: path.join(profile, "official"),
      NODE_EXTRA_CA_CERTS: fixture.certificate, CLAVIGER_FIXTURE_PASSWORD: config.password };
    delete env.BW_SESSION;
    const bw = (...args) => {
      try {
        return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
          env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000,
        }).trim();
      } catch {
        throw new Error("Official CLI fixture command failed: " + args.slice(0, 2).join(" "));
      }
    };
    bw("config", "server", origin);
    env.BW_SESSION = bw("login", config.email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    const records = JSON.parse(bw("list", "items")).filter((item) => item.login?.username === username);
    assert.equal(records.length, 1);
    const item = records[0];
    assert(item.login.password === password && item.login.uris.length === 1 &&
      item.login.uris[0].uri === new URL(formPath, site).href && item.login.uris[0].match === 3,
    "The official CLI must see the submitted login and the exact original form URL");
    const writes = (await trace()).slice(start).filter(({ method, category }) =>
      method === "POST" && category === "vault-record");
    assert.deepEqual(writes.map(({ status, delivered }) => [status, delivered]), [[200, true]]);
    const scenario = documents ? "separate password page" : steps ? "two-step login" : "single-form login";
    console.log(`The real toolbar reviewed the ${scenario} only in its original tab and saved exactly once after explicit consent. The official CLI confirmed the values and exact site URL.`);
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
