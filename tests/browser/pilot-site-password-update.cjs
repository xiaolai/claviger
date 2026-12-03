const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { config, fixture, launch, login, openAction, origin } = require("./upstream-explicit-fill.cjs");

const site = new URL(process.env.CLAVIGER_SITE_SAVE_ORIGIN);
const tracePath = process.env.CLAVIGER_SITE_SAVE_TRACE;
assert(tracePath && site.protocol === "https:" && site.hostname === "localhost" &&
  site.port && site.origin !== origin && config.email.endsWith("@claviger.invalid"));
const changePage = new URL("/fixture/change-password", site).href;
const submittedPage = new URL("/fixture/site-submitted", site).href;
const originalPassword = "Original site-password update fixture";
const replacement = "Replacement site-password update fixture";
const recoverGateway = process.env.CLAVIGER_SITE_UPDATE_GATEWAY === "1";
const form = `
  <form action="/fixture/site-submitted" method="post">
    <label>Current password <input name="old" type="password" autocomplete="current-password"></label>
    <label>New password <input name="replacement" type="password" autocomplete="new-password"></label>
    <label>Confirm new password <input name="confirmation" type="password" autocomplete="new-password"></label>
    <button type="submit">Change website password</button>
  </form>`;

async function wait(action, description, predicate, args) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (await action.inspect(predicate, args)) return;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(description);
}

async function click(action, selector) {
  await wait(action, "Unavailable control: " + selector, (css) => {
    const control = document.querySelector(css);
    if (!control || control.disabled) return false;
    control.click();
    return true;
  }, selector);
}

async function run() {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-site-password-"));
  const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: path.join(profile, "official"),
    NODE_EXTRA_CA_CERTS: fixture.certificate, CLAVIGER_TEST_MASTER: config.password };
  delete env.BW_SESSION;
  const bw = (...args) => {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 35_000,
      }).trim();
    } catch {
      throw Error("Official Bitwarden CLI failed at " + args[0]);
    }
  };
  const edits = async () => (await fs.readFile(tracePath, "utf8")).trim().split("\n")
    .filter(Boolean).map(JSON.parse).filter(({ method }) => method === "PATCH");
  let context;
  try {
    bw("config", "server", origin);
    env.BW_SESSION = bw("login", config.email, "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw");
    const original = JSON.parse(bw("list", "items")).find(({ name }) => name === "Claviger protected fixture");
    assert(original?.id && original.reprompt === 1 && original.login);
    original.login = { ...original.login, password: originalPassword, uris: [{ uri: changePage, match: 3 }] };
    bw("edit", "item", original.id, Buffer.from(JSON.stringify(original)).toString("base64"));
    const seeded = JSON.parse(bw("get", "item", original.id));

    context = await launch(profile);
    const manifest = JSON.parse(await fs.readFile(path.join(process.env.CLAVIGER_EXTENSION, "manifest.json"), "utf8"));
    const id = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex")
      .slice(0, 32).replace(/[0-9a-f]/g, (digit) => String.fromCharCode(97 + parseInt(digit, 16)));
    await (await login(context, id)).close();
    const matchesWorker = (entry) => new URL(entry.url()).host === id;
    const worker = context.serviceWorkers().find(matchesWorker) ??
      await context.waitForEvent("serviceworker", { predicate: matchesWorker, timeout: 10_000 });
    const web = await context.newPage();
    await web.route(changePage, (route) => route.fulfill({ contentType: "text/html", body: form }));
    const arm = async () => {
      await web.goto(changePage);
      const action = await openAction(context, worker, web);
      await click(action, '[data-testid="pilot-site-update-arm"]');
      await wait(action, "The action did not arm password update", () =>
        document.querySelector("app-pilot-create")?.textContent.includes("Submit the password change"));
      await action.close();
    };
    const fill = async (old, confirmation = replacement) => {
      await web.getByLabel("Current password", { exact: true }).fill(old);
      await web.getByLabel("New password", { exact: true }).fill(replacement);
      await web.getByLabel("Confirm new password", { exact: true }).fill(confirmation);
    };
    const submit = async () => {
      await web.getByRole("button", { name: "Change website password" }).click();
      await web.waitForURL(submittedPage);
      return openAction(context, worker, web);
    };
    const prove = async (action, password) => {
      await wait(action, "Proof field unavailable", (value) => {
        const input = document.querySelector('input[name="updateProof"]');
        if (!input) return false;
        input.value = value;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        return true;
      }, password);
      await click(action, '[data-testid="pilot-site-update-review"]');
    };
    const notice = (action, text) => wait(action, "Missing expected review status", (value) =>
      document.querySelector("app-pilot-create")?.textContent.includes(value), text);

    const idle = (action) => wait(action, "The offer did not return to idle", () =>
      !!document.querySelector('[data-testid="pilot-site-update-arm"]'));
    if (!recoverGateway) {
      await arm();
      await fill(originalPassword, "different confirmation");
      let action = await submit();
      await idle(action);
      await action.close();

      await arm();
      await fill(originalPassword);
      await web.evaluate(() => {
        for (const field of document.querySelectorAll('input[autocomplete="new-password"]')) {
          field.value = "Script-substituted fixture password";
          field.dispatchEvent(new Event("input", { bubbles: true }));
        }
      });
      action = await submit();
      await idle(action);
      await action.close();

      await arm();
      await fill("Current password for a different account");
      action = await submit();
      await prove(action, config.password);
      await notice(action, "There is no single eligible login");
      assert.equal((await edits()).length, 0);
      await click(action, 'form:has(input[name="updateProof"]) button[type="button"]');
      await idle(action);
      await action.close();

      await arm();
      await fill(originalPassword);
      action = await submit();
      await wait(action, "The site submission did not become ready", () =>
        !!document.querySelector('[data-testid="pilot-site-update-review"]'));
      await action.close();
      await web.goto(origin + "/fixture/wrong");
      await web.goto(submittedPage);
      action = await openAction(context, worker, web);
      await idle(action);
      await action.close();
      console.log("The toolbar refused mismatched confirmation, script-substituted values and a wrong current password. A cross-origin navigation revoked the pending offer.");
    }

    await arm();
    await fill(originalPassword);
    const action = await submit();
    await prove(action, "Incorrect fixture master password");
    await notice(action, "The master password did not match.");
    assert.equal((await edits()).length, 0);
    await prove(action, config.password);
    await notice(action, "Update the password for Claviger protected fixture");
    assert.equal(await action.inspect((values) => {
      const view = document.querySelector("app-pilot-create");
      return values.some((value) => view.textContent.includes(value) ||
        [...view.querySelectorAll("input")].some((input) => input.value === value));
    }, [originalPassword, replacement]), false);
    assert.equal(await worker.evaluate(async (values) => {
      const stored = JSON.stringify(await chrome.storage.local.get(null));
      return values.some((value) => stored.includes(value));
    }, [originalPassword, replacement]), false);
    assert.equal((await edits()).length, 0);
    if (recoverGateway) {
      const armed = await fetch(origin + "/fixture/fault/gateway-edit-error", { method: "POST" });
      assert.equal(armed.status, 204);
    }
    await click(action, '[data-testid="pilot-site-update-save"]');
    await notice(action, "Password updated.");

    bw("sync", "--force");
    const saved = JSON.parse(bw("get", "item", original.id));
    assert(saved.login.password === replacement && saved.passwordHistory[0].password === originalPassword);
    assert.deepEqual(saved.passwordHistory.slice(1), (seeded.passwordHistory ?? []).slice(0, 4));
    for (const key of ["username", "uris", "totp", "fido2Credentials"]) assert.deepEqual(saved.login[key], seeded.login[key]);
    for (const key of ["name", "notes", "fields", "folderId", "favorite", "reprompt"]) assert.deepEqual(saved[key], seeded[key]);
    assert.deepEqual((await edits()).map(({ status }) => status), recoverGateway ? [502, 200] : [200]);
    console.log("The toolbar refused wrong proof. It reviewed the matching item without exposing either website password, saved once, and preserved password history.");
    await action.close();
  } finally {
    if (context) await context.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

run().catch((error) => { console.error(error.message); process.exitCode = 1; });
