const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const {
  config,
  launch,
  login,
  origin,
} = require("./upstream-explicit-fill.cjs");

async function workerFor(context) {
  return (
    context
      .serviceWorkers()
      .find((worker) => worker.url().endsWith("background.js")) ||
    context.waitForEvent("serviceworker", {
      predicate: (worker) => worker.url().endsWith("background.js"),
      timeout: 15_000,
    })
  );
}

async function readCommit(worker) {
  return worker.evaluate(async () => {
    const store = await chrome.storage.local.get(null);
    const records = Object.entries(store).filter(([key]) =>
      key.includes("clavigerCommittedVault"),
    );
    if (records.length !== 1)
      throw new Error("Expected one committed vault record for this profile");
    const [, stored] = records[0];
    const value = stored.__json__ ? JSON.parse(stored.value) : stored;
    return {
      version: value.version,
      generation: value.generation,
      itemCount: Object.keys(value.ciphers).length,
    };
  });
}

async function noteShows(popup, expected) {
  await popup
    .getByText("Claviger secure note fixture", { exact: true })
    .last()
    .click();
  await popup.waitForURL(/view-cipher/);
  await popup.getByText(expected, { exact: true }).waitFor();
  await popup.getByRole("button", { name: "Back", exact: true }).click();
  await popup.waitForURL(/#\/tabs\//);
}

async function lock(popup) {
  await popup.getByTestId("current-account-button").click();
  await popup.getByTestId("account-switcher-lock-now-button").click();
  try {
    await popup
      .locator('input[type="password"]')
      .first()
      .waitFor({ timeout: 8000 });
  } catch (error) {
    if (!popup.isClosed()) throw error;
  }
}

async function unlock(context, extensionId) {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup/index.html`);
  await popup.locator('input[type="password"]').first().fill(config.password);
  await popup.getByRole("button", { name: /^unlock$/i }).click();
  await popup.waitForURL(/#\/tabs\//);
  return popup;
}

async function pauseFixtureBackgroundSync(worker) {
  await worker.evaluate(async () => {
    for (let attempt = 0; !self.bitwardenMain?.syncService && attempt < 100; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    const sync = self.bitwardenMain.syncService;
    const original = sync.fullSync.bind(sync);
    self.clavigerFixtureSyncAllowed = false;
    sync.fullSync = (...args) => self.clavigerFixtureSyncAllowed ? original(...args) : Promise.resolve(false);
  });
}

async function main() {
  const mutationScript = process.env.CLAVIGER_FIXTURE_MUTATION_SCRIPT;
  assert(
    mutationScript,
    "Pass the official CLI fixture mutator for a fresh disposable fixture",
  );
  const profile = await fs.mkdtemp(
    path.join(os.tmpdir(), "claviger-snapshot-"),
  );
  let context;
  try {
    context = await launch(profile);
    const worker = await workerFor(context);
    const extensionId = new URL(worker.url()).host;
    const popup = await login(context, extensionId);
    await noteShows(popup, "Synthetic secure note");
    await popup
      .getByText("Claviger card fixture", { exact: true })
      .first()
      .waitFor();
    const old = await readCommit(worker);
    assert.equal(old.version, 1);
    assert.equal(old.itemCount, 6);

    const commitOnly = process.env.CLAVIGER_FIXTURE_SNAPSHOT_MODE === "commit";
    if (commitOnly) await pauseFixtureBackgroundSync(worker);
    let online = worker;
    let onlinePopup = popup;

    const edited = spawnSync(
      process.execPath,
      [mutationScript, process.env.CLAVIGER_FIXTURE_CONFIG],
      {
        stdio: ["ignore", "inherit", "inherit"],
        timeout: 120_000,
      },
    );
    assert.equal(
      edited.status,
      0,
      "The official CLI fixture update must succeed",
    );

    if (!commitOnly) {
      await worker.evaluate(() => {
        const backing = chrome.storage.local;
        const original = backing.set.bind(backing);
        backing.set = (value, ...options) => {
          if (
            Object.keys(value).some((key) =>
              key.includes("clavigerCommittedVault"),
            )
          ) {
            throw new Error(
              "Synthetic interruption of the next committed generation write",
            );
          }
          return original(value, ...options);
        };
      });
      await popup
        .getByRole("button", { name: "Sync vault", exact: true })
        .click();
      await popup
        .getByTestId("pilot-sync-status")
        .getByText(/sync failed/i)
        .waitFor();
      assert.deepEqual(
        await readCommit(worker),
        old,
        "An interrupted write must retain the previous generation",
      );
      await noteShows(popup, "Synthetic secure note");
      console.log(
        "Interrupted generation replacement preserved the old note and encrypted generation",
      );

      await lock(popup);
      await context.close();
      context = await launch(profile, { offline: true });
      const offline = await workerFor(context);
      const unreachable = await offline.evaluate(async (base) => {
        try {
          await fetch(new URL("/api/config", base));
          return false;
        } catch {
          return true;
        }
      }, origin);
      assert(
        unreachable,
        "The fixture server must be unreachable during recovery",
      );
      const offlinePopup = await unlock(context, extensionId);
      await noteShows(offlinePopup, "Synthetic secure note");
      assert.deepEqual(
        await readCommit(offline),
        old,
        "Offline restart must recover the previous generation",
      );
      console.log(
        "Disconnected browser restart recovered the old committed generation",
      );

      await lock(offlinePopup);
      await context.close();
      context = await launch(profile);
      online = await workerFor(context);
      await pauseFixtureBackgroundSync(online);
      onlinePopup = await unlock(context, extensionId);
    }
    const oldDetail = await context.newPage();
    await oldDetail.goto(`chrome-extension://${extensionId}/popup/index.html`);
    await oldDetail
      .getByText("Claviger secure note fixture", { exact: true })
      .last()
      .click();
    await oldDetail.getByText("Synthetic secure note", { exact: true }).waitFor();
    await online.evaluate(() => { self.clavigerFixtureSyncAllowed = true; });
    await onlinePopup.getByRole("button", { name: "Sync vault", exact: true }).click();
    let current = old;
    for (let attempt = 0; attempt < 60 && current.generation === old.generation; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 200));
      current = await readCommit(onlinePopup);
    }
    assert.notEqual(
      current.generation,
      old.generation,
      "Successful retry must advance generation",
    );
    await oldDetail.waitForURL(/#\/tabs\/vault/);
    await oldDetail.close();
    const freshView = await context.newPage();
    await freshView.goto(`chrome-extension://${extensionId}/popup/index.html`);
    await noteShows(freshView, "Synthetic secure note updated remotely");
    assert.equal(
      await freshView.getByText("Claviger card fixture", { exact: true }).count(),
      0,
    );
    await freshView.close();
    console.log(
      "Successful retry committed the remote note edit, closed the old detail, and removed the deleted card",
    );
    if (process.env.CLAVIGER_FIXTURE_TRUST_FAULT === "both") {
      await online.evaluate(async () => {
        const keys = (await chrome.storage.local.getKeys()).filter(
          (key) =>
            key.includes("clavigerCommittedVault") ||
            key.includes("clavigerVaultSecurityBaseline"),
        );
        if (keys.length !== 2)
          throw new Error("Expected both persisted pilot records");
        await chrome.storage.local.remove(keys);
      });
      await lock(onlinePopup);
      await context.close();

      context = await launch(profile);
      const restarted = await workerFor(context);
      const unlockedWithoutLogin = await unlock(context, extensionId);
      await unlockedWithoutLogin
        .getByRole("button", { name: "Sync vault", exact: true })
        .click();
      await unlockedWithoutLogin
        .getByTestId("pilot-sync-status")
        .getByText(/sync failed/i)
        .waitFor();
      const recreated = await restarted.evaluate(async () =>
        (await chrome.storage.local.getKeys()).some(
          (key) =>
            key.includes("clavigerCommittedVault") ||
            key.includes("clavigerVaultSecurityBaseline"),
        ),
      );
      assert.equal(
        recreated,
        false,
        "Unlock without a fresh server sign-in must not re-enroll",
      );
      console.log(
        "After both persisted records were lost, restart and unlock did not re-enroll",
      );
    }
    if (process.env.CLAVIGER_FIXTURE_TRUST_FAULT === "1") {
      await online.evaluate(async () => {
        const store = await chrome.storage.local.get(null);
        const [key] = Object.keys(store).filter((entry) =>
          entry.includes("clavigerCommittedVault"),
        );
        if (!key) throw new Error("Expected a committed vault to corrupt");
        await chrome.storage.local.set({ [key]: { version: 999 } });
      });
      await onlinePopup
        .getByRole("button", { name: "Sync vault", exact: true })
        .click();
      await onlinePopup.getByTestId("login-email-input").waitFor();
      console.log(
        "A lost committed generation under existing trust required a fresh sign-in",
      );
    }
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
