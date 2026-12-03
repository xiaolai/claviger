import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

export async function qualifyConditionalEdit({
  config, endpoint, profile, setupToolbar, evaluate, waitFor, version,
}) {
  const tracePath = process.env.CLAVIGER_EDIT_TRACE;
  assert(tracePath, "Pass the disposable vault trace.");
  const writes = async () => (await readFile(tracePath, "utf8")).trim().split("\n")
    .filter(Boolean).map(JSON.parse).filter(({ method }) => method === "PATCH");
  const { action, closeToolbar, select, context, popupHandle } = await setupToolbar("/fixture/protected");
  const originalTitle = "Claviger protected fixture";
  const newTitle = "Claviger protected Firefox edit";
  const note = "Claviger Firefox protected note\nSecond line";
  const edit = (control) => `[data-testid="pilot-edit-${control}"]`;
  const press = (selector) => action((css) => {
    const el = document.querySelector(css);
    if (!el || !el.getClientRects().length || el.disabled || el.getAttribute("aria-disabled") === "true") return false;
    el.click();
    return true;
  }, selector);
  const enter = (selector, value, event = "input") => action((css, text, type) => {
    const el = document.querySelector(css);
    if (!el) return false;
    if (el instanceof HTMLSelectElement && ![...el.options].some((option) => option.value === text)) return false;
    el.value = text;
    el.dispatchEvent(new Event(type, { bubbles: true }));
    return true;
  }, selector, value, event);
  const prove = async (password) => {
    await waitFor("Master-password proof field", () => enter("vault-password-reprompt input[type=password]", password));
    await waitFor("Master-password proof submit", () => press("vault-password-reprompt button[type=submit]"));
  };
  const selectItem = async (title) => {
    await waitFor("Protected item row", () => action((name) => {
      const row = [...document.querySelectorAll('[data-testid="item-name"]')]
        .find((element) => element.textContent.trim() === name && element.getClientRects().length);
      row?.click();
      return Boolean(row);
    }, title));
    await prove(config.password);
  };
  const openEditor = async (title) => {
    await waitFor("Edit item control", () => press(edit("item")));
    await prove(config.password);
    await waitFor("Edit item draft", () => action((name) =>
      document.querySelector('[data-testid="pilot-edit-name"]')?.value === name, title));
  };
  async function save() {
    await waitFor("Save edit control", () => press(edit("save")));
    await waitFor("Edit saved and returned to vault", () => action(() =>
      location.hash.includes("/tabs/vault") && !document.querySelector('[data-testid="pilot-edit-save"]')));
  }
  const choose = (field) => waitFor(`Select ${field}`, () => enter('select[name="editField"]', field, "change"));
  const faultNextReply = async (fault) => {
    const armed = await fetch(new URL(`/fixture/fault/${fault}`, endpoint), { method: "POST" });
    assert.equal(armed.status, 204);
  };
  await selectItem(originalTitle);
  await waitFor("Open protected edit", () => press(edit("item")));
  await prove("incorrect fixture password");
  await waitFor("Wrong proof refused", () => action(() =>
    !document.querySelector('[data-testid="pilot-edit-name"]') &&
    document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("password did not match")));
  assert.equal((await writes()).length, 0);
  if (process.env.CLAVIGER_EDIT_LOGIN_PASSWORD === "1") {
    const replacement = "Synthetic login update for the browser fixture";
    const openPasswordEditor = async () => {
      await openEditor(originalTitle);
      await choose("password");
      await waitFor("Blank masked password field", () => action((selector) => {
        const input = document.querySelector(selector);
        return input?.type === "password" && input.autocomplete === "new-password" && input.value === "";
      }, edit("password")));
    };
    await openPasswordEditor();
    await waitFor("Enter cancelled replacement", () => enter(edit("password"), "cancelled synthetic replacement"));
    await waitFor("Cancel password edit", () => press('form:has([data-testid="pilot-edit-save"]) button[type=button]'));
    assert.equal((await writes()).length, 0);
    await openPasswordEditor();
    await waitFor("Enter replacement password", () => enter(edit("password"), replacement));
    await faultNextReply("gateway-edit-error");
    await save();
    assert.deepEqual((await writes()).map(({ status, delivered }) => [status, delivered]), [[502, true], [200, true]]);
    console.log(`Firefox ${version} accepted the protected password change after an HTTP 502. Wrong proof and cancellation wrote nothing.`);
    return;
  }
  const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: join(profile, "edit-official"),
    NODE_EXTRA_CA_CERTS: config.certificate, CLAVIGER_TEST_MASTER: config.password };
  delete env.BW_SESSION;
  const bw = (...args) => {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 35_000,
      }).trim();
    } catch {
      throw Error(`Official Bitwarden CLI failed at ${args.slice(0, 2).join(" ")}.`);
    }
  };
  bw("config", "server", endpoint.origin);
  env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_TEST_MASTER", "--raw");
  const original = JSON.parse(bw("list", "items")).find((item) => item.name === originalTitle);
  assert(original?.id && original.reprompt === 1);
  const folder = JSON.parse(bw("list", "folders")).find((item) => item.name === "Claviger folder fixture");
  assert(folder?.id && original.folderId !== folder.id);
  await openEditor(originalTitle);
  const competingNote = "Concurrent official Firefox verification note";
  bw("edit", "item", original.id,
    Buffer.from(JSON.stringify({ ...original, notes: competingNote })).toString("base64"));
  await waitFor("Enter stale rename", () => enter(edit("name"), "Firefox stale rename"));
  await waitFor("Submit stale draft", () => press(edit("save")));
  await waitFor("Stale draft refused", () => action(() =>
    document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("The item changed")));
  await waitFor("Close stale editor", () => press('form:has([data-testid="pilot-edit-save"]) button[type=button]'));
  await openEditor(originalTitle);
  await waitFor("Enter rename", () => enter(edit("name"), newTitle));
  await faultNextReply("gateway-edit-error");
  await save();

  await selectItem(newTitle);
  await openEditor(newTitle);
  await choose("notes");
  await waitFor("Enter multiline note", () => enter(edit("notes"), note));
  await save();
  await selectItem(newTitle);
  await openEditor(newTitle);
  await choose("folder");
  await waitFor("Choose owned folder", () => enter(edit("folder"), folder.id, "change"));
  await faultNextReply("lost-edit-response");
  await save();
  await selectItem(newTitle);
  await openEditor(newTitle);
  await choose("favorite");
  await waitFor("Toggle favorite", () => press(edit("favorite")));
  await save();
  bw("sync", "--force");
  const item = JSON.parse(bw("get", "item", original.id));
  assert(item.name === newTitle && item.notes === note && item.folderId === folder.id &&
    item.favorite !== original.favorite && item.reprompt === 1);
  assert(JSON.stringify(item.login) === JSON.stringify(original.login), "The protected login fields changed.");

  await closeToolbar();
  await select(popupHandle);
  await context("content");
  const direct = await evaluate(async (id, password, origin) => {
    const reply = await chrome.runtime.sendMessage({ command: "pilotBeginEdit", cipherId: id, password });
    try { await fetch(`${origin}/api/ciphers/${id}/claviger-edit-v1`, { method: "PATCH" }); }
    catch { return { status: reply?.result?.status, blocked: true }; }
    return { status: reply?.result?.status, blocked: false };
  }, original.id, config.password, endpoint.origin);
  assert.deepEqual(direct, { status: "unavailable", blocked: true });
  const observed = await writes();
  assert.equal(observed[1]?.category, "fixture-edit-gateway-error");
  assert.equal(observed[4]?.category, "fixture-edit-response-lost");
  assert.deepEqual(observed.map(({ status, delivered }) => [status, delivered]), [
    [409, true], [502, true], [200, true], [200, true],
    [200, false], [200, true], [200, true],
  ]);
  console.log(`Firefox ${version} refused wrong proof, a stale draft and an ordinary popup tab. Its real toolbar recovered a committed rename after HTTP 502 and a folder move after a lost connection. It also saved a note and changed favorite. The official CLI verified the item and its preserved login fields.`);
}
