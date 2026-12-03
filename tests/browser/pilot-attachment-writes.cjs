const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs/promises");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { config, fixture, launch, login, openAction, origin } = require("./upstream-explicit-fill.cjs");

const sentinel = "Claviger synthetic attachment preserved during conditional edit.";
const filename = "claviger-mobile-upload-proof.bin";
const uncertain = "Attachment change unconfirmed. Retry the saved operation.";
const stock = process.env.CLAVIGER_ATTACHMENT_STOCK === "1";

async function wait(action, label, query, argument) {
  for (let attempt = 0; attempt < 90; attempt++) {
    const value = await action.inspect(query, argument);
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error("Timed out waiting for " + label);
}

async function press(action, label) {
  await wait(action, label, (label) => {
    const button = [...document.querySelectorAll("button")].find((node) =>
      node.textContent.trim() === label && node.getClientRects().length && !node.disabled);
    if (!button) return false;
    button.click();
    return true;
  }, label);
}

async function proof(action, password) {
  await wait(action, "password confirmation", (value) => {
    const dialog = document.querySelector("vault-password-reprompt");
    const input = dialog?.querySelector('input[type="password"]');
    const submit = dialog?.querySelector('button[type="submit"]');
    if (!input || !submit) return false;
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    submit.click();
    return true;
  }, password);
}

async function armFault() {
  const ca = await fs.readFile(fixture.certificate);
  await new Promise((resolve, reject) => {
    const request = https.request(origin + "/fixture/fault/lost-attachment-response",
      { method: "POST", ca, timeout: 8000 }, (response) => {
        response.resume();
        if (response.statusCode === 204) resolve();
        else reject(new Error("Could not arm attachment fault"));
      });
    request.on("error", reject);
    request.on("timeout", () => request.destroy(new Error("Fixture fault request timed out")));
    request.end();
  });
}

async function journal(worker) {
  return worker.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const open = indexedDB.open("claviger-extension-attachment-recovery");
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      return await new Promise((resolve, reject) => {
        const query = db.transaction("pending").objectStore("pending").getAll();
        query.onerror = () => reject(query.error);
        query.onsuccess = () => resolve(query.result.map((record) => ({
          id: record.id, length: record.data?.size ?? 0, sealed: record.sealed.startsWith("2.") &&
            !record.sealed.includes("claviger-mobile-upload-proof.bin"),
        })));
      });
    } finally { db.close(); }
  });
}

async function run() {
  assert(config.email.endsWith("@claviger.invalid"));
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-extension-attachment."));
  let context, worker, action;
  let extensionId;
  async function open(restart) {
    context = await launch(profile);
    worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
    const id = new URL(worker.url()).host;
    if (restart) {
      assert.equal(id, extensionId);
      const popup = await context.newPage();
      await popup.goto(`chrome-extension://${id}/popup/index.html`);
      if (!popup.url().includes("#/tabs/")) {
        const unlock = popup.getByRole("button", { name: /^unlock$/i });
        await unlock.waitFor();
        await popup.locator('input[type="password"]').first().fill(config.password);
        await unlock.click();
        await popup.waitForURL(/#\/tabs\//);
      }
      await popup.close();
    } else {
      extensionId = id;
      await (await login(context, id)).close();
    }
    const web = await context.newPage();
    await web.goto(origin + "/fixture/protected");
    action = await openAction(context, worker, web);
    await wait(action, "protected fixture item", () => {
      const row = [...document.querySelectorAll('[data-testid="item-name"]')]
        .find((node) => node.textContent.trim() === "Claviger protected fixture");
      if (!row) return false;
      row.click();
      return true;
    });
    await proof(action, config.password);
    if (stock) {
      await wait(action, "protected item details", () => !!document.querySelector('[data-testid="pilot-edit-item"]'));
    } else {
      await wait(action, "attachment section", () => !!document.querySelector('section[aria-label="Attachment changes"]'));
    }
  }
  async function status(expected) {
    await wait(action, expected, (expected) =>
      document.querySelector('section[aria-label="Attachment changes"] [role="status"]')?.textContent.trim() === expected,
    expected);
  }
  async function chooseFile() {
    await wait(action, "extension file input", ({ filename, sentinel }) => {
      const input = document.querySelector('section[aria-label="Attachment changes"] input[type=file]');
      if (!input) return false;
      const data = new DataTransfer();
      data.items.add(new File([sentinel], filename, { type: "application/octet-stream" }));
      input.files = data.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    }, { filename, sentinel });
  }
  function officialReadback(mode) {
    execFileSync("python3", [path.join(__dirname, "../platform-matrix/attachment-official-readback.py"),
      process.env.CLAVIGER_FIXTURE_CONFIG, mode], { stdio: "inherit" });
  }
  async function reopenAndRecover(expected, encryptedBytes) {
    const waiting = await journal(worker);
    assert.equal(waiting.length, 1);
    assert.equal(waiting[0].sealed, true);
    assert.equal(waiting[0].length > 0, encryptedBytes);
    await context.close();
    await open(true);
    assert.deepEqual(await journal(worker), waiting);
    await press(action, "Retry attachment change");
    await proof(action, config.password);
    await status(expected);
    assert.deepEqual(await journal(worker), []);
  }
  try {
    await open(false);
    if (stock) {
      const capability = await action.inspect(async (origin) => {
        const result = await fetch(origin + "/api/config");
        const config = await result.json();
        return { status: result.status, advertised: config.featureStates?.["claviger-attachment-write"] === true };
      }, origin);
      assert.deepEqual(capability, { status: 200, advertised: false });
      assert.equal(await action.inspect(() => !!document.querySelector('section[aria-label="Attachment changes"]')), false);
      console.log("Stock Vaultwarden signed in and kept attachment changes hidden.");
      return;
    }
    if (process.env.CLAVIGER_ATTACHMENT_TRANSPORT_ONLY === "1") {
      const guarded = await action.inspect(async (origin) => {
        const route = origin + "/api/ciphers/00112233-4455-4677-8899-aabbccddeeff/claviger-attachments-v1";
        let blockedXHR = false;
        let blockedFetch = false;
        try { new XMLHttpRequest().open("POST", route); } catch { blockedXHR = true; }
        try { await fetch(route, { method: "POST" }); } catch { blockedFetch = true; }
        return blockedXHR && blockedFetch;
      }, origin);
      assert.equal(guarded, true);
      console.log("The popup could not use raw XHR or fetch to reach the attachment write endpoint.");
      return;
    }
    await chooseFile();
    await proof(action, "incorrect synthetic password");
    await status("The master password did not match.");
    assert.deepEqual(await journal(worker), []);
    await armFault();
    await chooseFile();
    await proof(action, config.password);
    await status(uncertain);
    await reopenAndRecover("Attachment uploaded.", true);
    officialReadback("uploaded");
    await armFault();
    await press(action, "Remove");
    await proof(action, config.password);
    await status(uncertain);
    await reopenAndRecover("Attachment removed.", false);
    officialReadback("removed");
    console.log("Installed extension recovered upload and removal across browser restarts.");
  } finally {
    await context?.close().catch(() => {});
    await fs.rm(profile, { recursive: true, force: true });
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
