const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { setGrantedCollection } = require("../fixtures/shared-grant.cjs");
const { config, launch, login, origin } = require("./upstream-explicit-fill.cjs");

async function background(context) {
  return context.serviceWorkers().find((worker) => worker.url().endsWith("background.js"))
    ?? context.waitForEvent("serviceworker", { predicate: (worker) => worker.url().endsWith("background.js") });
}

async function main() {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-shared-browser-"));
  let context;
  let grantRevoked = false;
  const database = process.env.CLAVIGER_SHARED_FIXTURE_DB;
  try {
    context = await launch(profile);
    const worker = await background(context);
    const id = new URL(worker.url()).host;
    const popup = await login(context, id);
    const panel = popup.getByTestId("pilot-shared-collections");
    await panel.waitFor({ timeout: 25_000 });
    await panel.locator("summary").click();
    const scope = panel.getByLabel("Collection");
    assert.equal(await scope.locator("option").count(), 2);
    await scope.selectOption({ label: "Claviger shared collection" });
    const row = panel.getByRole("button", { name: "Claviger shared visible", exact: true });
    assert(await row.isVisible());
    assert.equal(await panel.getByText("Claviger shared hidden", { exact: true }).count(), 0);
    const passwordField = panel.locator('[data-shared-field="Password"]');
    await row.click();
    const prompt = popup.locator("vault-password-reprompt");
    const passwordInput = prompt.locator('input[type="password"]');
    await passwordInput.waitFor();
    assert.equal(await passwordField.count(), 0);
    await passwordInput.fill("incorrect fixture proof");
    await prompt.getByRole("button", { name: /^ok$/i }).click();
    await popup.getByText("Invalid master password", { exact: true }).waitFor();
    assert.equal(await passwordField.count(), 0);
    await passwordInput.fill(config.password);
    await prompt.getByRole("button", { name: /^ok$/i }).click();
    await passwordField.waitFor();
    assert.equal(await passwordField.textContent(), "fixture-shared-password");
    await panel.getByRole("button", { name: "Hide item" }).click();
    await passwordField.waitFor({ state: "hidden" });
    assert.equal(await panel.getByRole("button", { name: /edit|fill/i }).count(), 0);
    console.log("Shared collection filtered the granted row and required master-password proof.");

    const storage = await worker.evaluate(async () => {
      const disk = await chrome.storage.local.get(null);
      const session = await chrome.storage.session.get(null);
      const snapshots = Object.entries(disk).filter(([key]) => key.endsWith("_clavigerCommittedVault"));
      const raw = snapshots[0]?.[1];
      const cached = raw?.__json__ ? JSON.parse(raw.value) : raw;
      const items = Object.values(cached?.ciphers ?? {});
      return {
        snapshots: snapshots.length,
        personalItems: items.filter((item) => !item.organizationId).length,
        sharedItems: items.filter((item) => item.organizationId).length,
        sharedCache: Object.keys(disk).some((key) => key.endsWith("_clavigerSharedVault")),
        sharedSession: Object.keys(session).some((key) => key.endsWith("_clavigerSharedVault")),
      };
    });
    assert.deepEqual(storage,
      { snapshots: 1, personalItems: 6, sharedItems: 0, sharedCache: false, sharedSession: true },
      "Shared rows must stay out of the durable personal vault");

    setGrantedCollection(database, true);
    grantRevoked = true;
    await popup.getByRole("button", { name: "Sync vault" }).click();
    await popup.getByRole("button", { name: "Sync vault" }).waitFor();
    await panel.waitFor({ state: "hidden" });
    assert.match((await popup.getByTestId("pilot-sync-status").textContent()).trim(), /^Last synced\b/);
    console.log("After the server withdrew permission, sync removed the shared panel.");

    setGrantedCollection(database, false);
    grantRevoked = false;
    await popup.getByRole("button", { name: "Sync vault" }).click();
    await panel.waitFor();
    await context.close();
    context = await launch(profile, { offline: true });
    const offlineWorker = await background(context);
    assert.equal(new URL(offlineWorker.url()).host, id);
    assert(await offlineWorker.evaluate(async (server) => {
      try {
        await fetch(new URL("/api/config", server));
        return false;
      } catch {
        return true;
      }
    }, origin), "The fixture server must be unreachable after restart");
    const offline = await context.newPage();
    await offline.goto(`chrome-extension://${id}/popup/index.html`);
    await offline.locator('input[type="password"]').first().fill(config.password);
    await offline.getByRole("button", { name: /^unlock$/i }).click();
    await offline.getByText("Claviger card fixture", { exact: true }).first().waitFor();
    assert.equal(await offline.getByTestId("pilot-shared-collections").count(), 0);
    console.log("Offline restart opened the personal cache without shared collections.");
  } finally {
    if (grantRevoked) {
      setGrantedCollection(database, false);
    }
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
