const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { config, launch, login, openAction, origin } = require("./upstream-explicit-fill.cjs");

const name = process.env.CLAVIGER_LIFECYCLE_ITEM ?? "Claviger protected fixture";
const tracePath = process.env.CLAVIGER_LIFECYCLE_TRACE;
assert(tracePath, "Pass the disposable fixture trace path");

async function writes() {
  return (await fs.readFile(tracePath, "utf8")).split("\n").filter(Boolean)
    .map(JSON.parse).filter((record) => record.method === "PATCH");
}

async function wait(action, label, check, argument) {
  for (let attempt = 0; attempt < 90; attempt++) {
    if (await action.inspect(check, argument)) return;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw Error(label);
}

function click(action, text, selector = "button") {
  return wait(action, "Missing control " + text, ({ text, selector }) => {
    const control = [...document.querySelectorAll(selector)].find(
      (entry) => entry.textContent.trim() === text && entry.getClientRects().length,
    );
    if (!control || control.disabled) return false;
    control.click();
    return true;
  }, { text, selector });
}

function lifecycleRowHas(action, control, waitLabel, clickControl = false) {
  return wait(action, waitLabel, ({ name, control, clickControl }) => {
    const rows = [...document.querySelectorAll('[data-testid="pilot-lifecycle-item"]')]
      .filter((entry) => entry.querySelector("p")?.textContent.trim() === name);
    if (rows.length !== 1) return false;
    const button = [...rows[0].querySelectorAll("button")]
      .find((entry) => entry.textContent.trim() === control && !entry.disabled);
    if (!button) return false;
    if (clickControl) button.click();
    return true;
  }, { name, control, clickControl });
}

async function prove(action, password) {
  await wait(action, "Missing password proof", (password) => {
    const input = document.querySelector("vault-password-reprompt input[type=password]");
    if (!input) return false;
    input.value = password;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  }, password);
  await wait(action, "Missing proof confirmation", () => {
    const button = document.querySelector("vault-password-reprompt button[type=submit]");
    if (!button || button.disabled) return false;
    button.click();
    return true;
  });
}

async function run() {
  const start = (await writes()).length;
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-lifecycle-extension."));
  let context;
  try {
    context = await launch(profile);
    const manifest = JSON.parse(await fs.readFile(path.join(process.env.CLAVIGER_EXTENSION, "manifest.json"), "utf8"));
    const extensionId = createHash("sha256").update(Buffer.from(manifest.key, "base64"))
      .digest("hex").slice(0, 32).replace(/[0-9a-f]/g, (digit) => String.fromCharCode(97 + parseInt(digit, 16)));
    const signIn = await login(context, extensionId);
    const worker = context.serviceWorkers().find((entry) => new URL(entry.url()).host === extensionId) ??
      await context.waitForEvent("serviceworker", { predicate: (entry) => new URL(entry.url()).host === extensionId, timeout: 10_000 });
    await signIn.close();
    const web = await context.newPage();
    // The matching login row opens Autofill and closes the action popup.
    // Use the unrelated path so clicking the row opens its item details.
    await web.goto(origin + "/fixture/wrong");
    const action = await openAction(context, worker, web);
    await click(action, name, '[data-testid="item-name"]');
    await prove(action, config.password);
    await click(action, "Archive");
    await prove(action, "incorrect fixture password");
    await wait(action, "Wrong proof should close its prompt", () =>
      !document.querySelector("vault-password-reprompt") &&
      document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("The master password did not match."));
    assert.equal((await writes()).length, start);

    assert.equal(await web.evaluate(async () =>
      (await fetch("/fixture/fault/lost-lifecycle-response", { method: "POST" })).status), 204);
    await click(action, "Archive");
    await prove(action, config.password);
    await lifecycleRowHas(action, "Unarchive", "Archived row should appear in management");
    await action.inspect(() => { location.hash = "/tabs/vault"; });
    await wait(action, "The archived item should disappear from the ordinary vault", (name) => {
      const visible = [...document.querySelectorAll('[data-testid="item-name"]')]
        .filter((row) => row.getClientRects().length).map((row) => row.textContent.trim());
      return visible.includes("Claviger TOTP fixture") && !visible.includes(name);
    }, name);
    await action.inspect(() => { location.hash = "/pilot-lifecycle"; });
    await lifecycleRowHas(action, "Move to Trash", "Archive should survive navigation", true);
    await prove(action, config.password);
    await lifecycleRowHas(action, "Restore", "Trash row should offer Restore", true);
    await prove(action, config.password);
    await lifecycleRowHas(action, "Unarchive", "Restored archived row should offer Unarchive", true);
    await prove(action, config.password);
    await wait(action, "Unarchived row should leave management", (name) =>
      ![...document.querySelectorAll('[data-testid="pilot-lifecycle-item"]')].some((row) => row.textContent.includes(name)), name);
    await action.inspect(() => { location.hash = "/tabs/vault"; });
    await wait(action, "Unarchived row should return to the ordinary vault", (name) =>
      [...document.querySelectorAll('[data-testid="item-name"]')].some(
        (row) => row.textContent.trim() === name && row.getClientRects().length), name);
    const observed = (await writes()).slice(start);
    assert.equal(observed.length, 4);
    assert(observed.every((row) => row.status === 200));
    assert.equal(observed[0].category, "fixture-lifecycle-response-lost");
    assert.equal(observed[0].delivered, false);
    assert(observed.slice(1).every((row) => row.delivered));
    console.log("Toolbar lifecycle passed all four actions, wrong proof and a lost Archive response without replay.");
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
