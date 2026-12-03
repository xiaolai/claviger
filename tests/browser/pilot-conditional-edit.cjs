const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const { config, fixture, launch, login, openAction, origin } = require("./upstream-explicit-fill.cjs");

async function wait(action, message, check, arg) {
  for (let attempt = 0; attempt < 75; attempt++) {
    const result = await action.inspect(check, arg);
    if (result) return result;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(message);
}

async function click(action, selector) {
  await wait(action, "Missing popup control " + selector, (selector) => {
    const target = document.querySelector(selector);
    if (!target || target.disabled || target.getAttribute("aria-disabled") === "true" || !target.getClientRects().length) return false;
    target.click();
    return true;
  }, selector);
}

async function fill(action, selector, text) {
  await wait(action, "Missing input " + selector, ({ selector, text }) => {
    const target = document.querySelector(selector);
    if (!target) return false;
    target.value = text;
    target.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  }, { selector, text });
}

const updated = "Claviger protected fixture browser edit";
const notesOnly = process.env.CLAVIGER_EDIT_NOTES_AFTER_RENAME === "1";
const metadataOnly = process.env.CLAVIGER_EDIT_METADATA === "1";
const loginChange = process.env.CLAVIGER_EDIT_LOGIN_PASSWORD === "1";
const hideLoginChange = process.env.CLAVIGER_EDIT_NO_LOGIN_PASSWORD === "1";
const title = notesOnly ? updated : "Claviger protected fixture";
const tracePath = process.env.CLAVIGER_EDIT_TRACE;
const dropResponse = process.env.CLAVIGER_EXPECTED_EDIT_RESPONSE_LOSS === "1";

async function trace() {
  const lines = (await fs.readFile(tracePath, "utf8")).trim();
  return lines ? lines.split("\n").map(JSON.parse) : [];
}

async function run() {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-browser-edit."));
  let context;
  assert(!dropResponse || tracePath, "Pass CLAVIGER_EDIT_TRACE for the lost-response test");
  assert(!notesOnly || !dropResponse, "The notes test expects a delivered response");
  assert(!metadataOnly || (!notesOnly && tracePath), "The metadata case needs its own trace");
  const traceStart = tracePath ? (await trace()).length : 0;
  try {
    context = await launch(profile);
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
    const extension = new URL(worker.url()).host;
    const signIn = await login(context, extension);
    await signIn.close();

    const web = await context.newPage();
    await web.goto(origin + "/fixture/protected");
    const action = await openAction(context, worker, web);
    const selectItem = async () => {
      await wait(action, "Missing protected fixture row", (title) => {
        const item = Array.from(document.querySelectorAll('[data-testid="item-name"]'))
          .find((item) => item.textContent.trim() === title);
        if (!item) return false;
        item.click();
        return true;
      }, title);
      await fill(action, "vault-password-reprompt input[type=password]", config.password);
      await click(action, "vault-password-reprompt button[type=submit]");
    };
    await selectItem();
    if (!notesOnly) {
      await click(action, '[data-testid="pilot-edit-item"]');
      await fill(action, "vault-password-reprompt input[type=password]", "incorrect synthetic password");
      await click(action, "vault-password-reprompt button[type=submit]");
      await wait(action, "Expected failed proof to close without an editor", () =>
        !document.querySelector("vault-password-reprompt") &&
        !document.querySelector('[data-testid="pilot-edit-name"]') &&
        document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("The master password did not match"));
    }
    const openEditor = async () => {
      await click(action, '[data-testid="pilot-edit-item"]');
      await fill(action, "vault-password-reprompt input[type=password]", config.password);
      await click(action, "vault-password-reprompt button[type=submit]");
      await wait(action, "Verified editor did not display the original name", (title) =>
        document.querySelector('[data-testid="pilot-edit-name"]')?.value === title, title);
    };
    await openEditor();
    const id = await action.inspect(() => new URLSearchParams(location.hash.split("?")[1]).get("cipherId"));
    assert(id);

    const cli = { ...process.env, BITWARDENCLI_APPDATA_DIR: path.join(profile, "official"),
      NODE_EXTRA_CA_CERTS: fixture.certificate, CLAVIGER_FIXTURE_PASSWORD: config.password };
    assert(config.email.endsWith("@claviger.invalid"));
    delete cli.BW_SESSION;
    const bw = (...args) => {
      try {
        return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
          env: cli, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000,
        }).trim();
      } catch {
        throw new Error("Official CLI fixture command failed: " + args.slice(0, 2).join(" "));
      }
    };
    bw("config", "server", origin);
    cli.BW_SESSION = bw("login", config.email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    const original = JSON.parse(bw("get", "item", id));
    if (loginChange || hideLoginChange) {
      assert(original.login?.password && original.reprompt === 1 && tracePath);
      const field = 'select[name="editField"]';
      const passwordInput = '[data-testid="pilot-edit-password"]';
      const changeOption = () => action.inspect(() => Boolean(document.querySelector('select[name="editField"] option[value="password"]')));
      if (hideLoginChange) {
        assert.equal(await changeOption(), false);
        assert.equal((await trace()).slice(traceStart).filter(({ method }) => method === "PATCH").length, 0);
        console.log("The browser hid the password editor on the previous server and sent no edit.");
        return;
      }
      assert.equal(await changeOption(), true);
      const selectPassword = async () => {
        await wait(action, "Missing Password field option", (selector) => {
          const select = document.querySelector(selector);
          if (!select?.querySelector('option[value="password"]')) return false;
          select.value = "password";
          select.dispatchEvent(new Event("change", { bubbles: true }));
          return true;
        }, field);
        await wait(action, "Password edit must start masked and empty", (selector) => {
          const input = document.querySelector(selector);
          return input?.type === "password" && input.autocomplete === "new-password" && input.value === "";
        }, passwordInput);
      };
      const editTrace = async () => (await trace()).slice(traceStart).filter(({ method }) => method === "PATCH");
      await selectPassword();
      await fill(action, passwordInput, "cancelled synthetic replacement");
      await click(action, 'form:has([data-testid="pilot-edit-save"]) button[type=button]');
      assert.equal((await editTrace()).length, 0);
      await openEditor();
      await selectPassword();
      const replacementValue = "Synthetic login update for the browser fixture";
      await fill(action, passwordInput, replacementValue);
      if (dropResponse) {
        assert.equal(await web.evaluate(async () =>
          (await fetch("/fixture/fault/gateway-edit-error", { method: "POST" })).status), 204);
      }
      assert.equal((await editTrace()).length, 0);
      await click(action, '[data-testid="pilot-edit-save"]');
      await wait(action, "The password change did not confirm", () =>
        !document.querySelector('[data-testid="pilot-edit-password"]') &&
        (location.hash.includes("/tabs/vault") ||
          document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("Item saved.")));
      bw("sync", "--force");
      const saved = JSON.parse(bw("get", "item", id));
      assert.equal(saved.login.password, replacementValue);
      assert.equal(saved.passwordHistory[0].password, original.login.password);
      assert.deepEqual(saved.passwordHistory.slice(1), (original.passwordHistory ?? []).slice(0, 4));
      for (const key of ["username", "uris", "totp", "fido2Credentials"]) assert.deepEqual(saved.login[key], original.login[key]);
      for (const key of ["name", "notes", "fields", "folderId", "favorite", "reprompt"]) assert.deepEqual(saved[key], original[key]);
      assert.deepEqual((await editTrace()).map(({ status, delivered }) => [status, delivered]),
        dropResponse ? [[502, true], [200, true]] : [[200, true]]);
      console.log("The toolbar changed a protected login after proof. Cancellation wrote nothing, and the official CLI verified the new password and preserved history.");
      return;
    }
    if (metadataOnly) {
      const folder = JSON.parse(bw("list", "folders")).find((item) => item.name === "Claviger folder fixture");
      assert(folder?.id);
      const select = async (selector, value) => {
        await wait(action, "Missing metadata option " + selector, ({ selector, value }) => {
          const control = document.querySelector(selector);
          if (!control || !Array.from(control.options).some((option) => option.value === value)) return false;
          control.value = value;
          control.dispatchEvent(new Event("change", { bubbles: true }));
          return true;
        }, { selector, value });
      };
      const save = async (folderId, favorite) => {
        await click(action, '[data-testid="pilot-edit-save"]');
        await wait(action, "Metadata edit did not confirm", () =>
          !document.querySelector('[data-testid="pilot-edit-save"]') &&
          (location.hash.includes("/tabs/vault") ||
           document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("Item saved.")));
        bw("sync", "--force");
        const item = JSON.parse(bw("get", "item", id));
        assert.equal(item.folderId ?? null, folderId);
        assert.equal(item.favorite, favorite);
        assert.equal(item.name, original.name);
        assert.equal(item.notes, original.notes);
        assert.deepEqual(item.login, original.login);
        assert.equal(item.reprompt, 1);
      };
      assert.notEqual(original.folderId, folder.id);
      await select('select[name="editField"]', "folder");
      await select('[data-testid="pilot-edit-folder"]', folder.id);
      const armed = await web.evaluate(async () =>
        (await fetch("/fixture/fault/lost-edit-response", { method: "POST" })).status);
      assert.equal(armed, 204);
      await save(folder.id, original.favorite);
      await selectItem();
      await openEditor();
      await select('select[name="editField"]', "favorite");
      await click(action, '[data-testid="pilot-edit-favorite"]');
      await save(folder.id, !original.favorite);
      await selectItem();
      await openEditor();
      await select('select[name="editField"]', "folder");
      await select('[data-testid="pilot-edit-folder"]', "");
      await save(null, !original.favorite);
      const committedFolder = await worker.evaluate(async (folderId) => {
        const storage = await chrome.storage.local.get(null);
        const entry = Object.entries(storage).find(([key]) => key.endsWith("_clavigerCommittedVault"));
        const raw = entry?.[1];
        const cached = raw?.__json__ ? JSON.parse(raw.value) : raw;
        const folder = cached?.folders?.[folderId];
        return folder?.id === folderId && folder.name?.startsWith("2.");
      }, folder.id);
      assert(committedFolder, "The folder and item must share the committed encrypted snapshot");
      const edits = (await trace()).slice(traceStart).filter(({ method }) => method === "PATCH");
      assert.deepEqual(edits.map(({ status, delivered }) => [status, delivered]), [[200, false], [200, true], [200, true]]);
      console.log("Toolbar recovered a folder move after response loss without replay, changed favorite, and removed the folder. Official CLI readback preserved the existing fields.");
      return;
    }
    const note = "Claviger official concurrent fixture edit";
    if (notesOnly) {
      assert(original.name === title && original.reprompt === 1,
        "The notes test expects the retained protected rename fixture");
      const multiline = "Claviger browser note fixture\nSecond line";
      const replacement = original.notes === multiline ? multiline + " updated" : multiline;
      let previousNote = original.notes ?? "";
      for (const value of [replacement, ""]) {
        await wait(action, "Missing field picker", () => {
          const field = document.querySelector('select[name="editField"]');
          if (!field) return false;
          field.value = "notes";
          field.dispatchEvent(new Event("change", { bubbles: true }));
          return true;
        });
        await wait(action, "Editor did not display the prior note", (previousNote) =>
          document.querySelector('[data-testid="pilot-edit-notes"]')?.value === previousNote, previousNote);
        await fill(action, '[data-testid="pilot-edit-notes"]', value);
        await click(action, '[data-testid="pilot-edit-save"]');
        await wait(action, "Notes editor did not close after saving", () =>
          !document.querySelector('[data-testid="pilot-edit-save"]'));
        bw("sync");
        const saved = JSON.parse(bw("get", "item", id));
        assert(saved.name === title && (saved.notes ?? "") === value && saved.reprompt === 1,
          "The official CLI must see the changed note, unchanged title, and protected flag");
        previousNote = value;
        if (value) {
          await selectItem();
          await openEditor();
        }
      }
      if (tracePath) {
        const edits = (await trace()).slice(traceStart).filter(({ method }) => method === "PATCH");
        assert.deepEqual(edits.map(({ status, delivered }) => [status, delivered]), [[200, true], [200, true]]);
      }
      console.log("The real action popup saved and cleared a protected multiline note. The official CLI verified both writes and the preserved title.");
      return;
    }
    const competing = Buffer.from(JSON.stringify({ ...original, notes: note })).toString("base64");
    bw("edit", "item", id, competing);

    await fill(action, '[data-testid="pilot-edit-name"]', "Claviger stale browser draft");
    await click(action, '[data-testid="pilot-edit-save"]');
    await wait(action, "Expected stale edit to remain visible and disabled", () =>
      document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("The item changed") &&
      document.querySelector('[data-testid="pilot-edit-name"]')?.value === "Claviger stale browser draft" &&
      document.querySelector('[data-testid="pilot-edit-save"]')?.getAttribute("aria-disabled") === "true");
    await click(action, 'form:has([data-testid="pilot-edit-save"]) button[type=button]');
    await openEditor();

    if (dropResponse) {
      const armed = await web.evaluate(async () =>
        (await fetch("/fixture/fault/lost-edit-response", { method: "POST" })).status);
      assert.equal(armed, 204);
    }
    await fill(action, '[data-testid="pilot-edit-name"]', updated);
    await click(action, '[data-testid="pilot-edit-save"]');
    await wait(action, "Saved name did not appear after syncing", (title) =>
      Array.from(document.querySelectorAll('[data-testid="item-name"]')).some(
        (item) => item.textContent.trim() === title,
      ), updated);
    await action.close();

    bw("sync");
    const saved = JSON.parse(bw("get", "item", id));
    assert(saved.name === updated && saved.notes === note && saved.reprompt === 1,
      "The official CLI must read the new title, preserved note, and protected flag");

    const direct = await context.newPage();
    await direct.goto(`chrome-extension://${extension}/popup/index.html`);
    const denied = await direct.evaluate(async ({ id, origin, password }) => {
      const reply = await chrome.runtime.sendMessage({ command: "pilotBeginEdit", cipherId: id, password });
      let genericFetchDenied = false;
      try {
        await fetch(origin + "/api/ciphers/" + id + "/claviger-edit-v1", { method: "PATCH" });
      } catch { genericFetchDenied = true; }
      return { status: reply?.result?.status, genericFetchDenied };
    }, { id, origin, password: config.password });
    assert.deepEqual(denied, { status: "unavailable", genericFetchDenied: true });
    if (tracePath) {
      const requests = (await trace()).slice(traceStart);
      const edits = requests.filter(({ method }) => method === "PATCH");
      assert.deepEqual(edits.map(({ status, delivered }) => [status, delivered]), [
        [409, true], [200, !dropResponse],
      ]);
      if (dropResponse) {
        const afterLost = requests.slice(requests.indexOf(edits[1]) + 1);
        const reads = afterLost.filter(({ method, category, status }) =>
          method === "GET" && category === "vault-record" && status === 200);
        assert.equal(reads.length, 1, "The worker must reconcile once without a replay");
      }
    }
    console.log("The real action popup required proof, refused a stale draft, saved a protected rename, and rejected the direct popup tab and generic write. The official CLI verified both edits.");
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
