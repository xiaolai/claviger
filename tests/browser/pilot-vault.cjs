const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const tokenFormCases = require("./token-form-cases.json");
const fixtureManifest = require("../fixtures/fixture-manifest.json");

const {
  config,
  connectTarget,
  launch,
  login,
  origin,
  totp,
} = require("./upstream-explicit-fill.cjs");

const expected = [
  "Claviger exact fill fixture",
  "Claviger protected fixture",
  "Claviger secure note fixture",
  "Claviger card fixture",
  "Claviger identity fixture",
  "Claviger TOTP fixture",
];

async function popupPage(context, extensionId) {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup/index.html`);
  return popup;
}

async function checkQuickCopy(popup) {
  await popup.evaluate(() => {
    window.fixtureClipboard = [];
    Object.defineProperty(navigator.clipboard, "writeText", {
      value: async (value) => window.fixtureClipboard.push(value),
    });
  });
  const itemLabel = (item) => popup.getByText(item, { exact: true }).last();
  async function tabToAction(item, action) {
    const control = itemLabel(item)
      .locator(`xpath=ancestor::*[.//button[@data-testid='pilot-copy-${action}']][1]`)
      .getByTestId(`pilot-copy-${action}`);
    await itemLabel(item).locator("xpath=ancestor::button[1]").focus();
    for (let advance = 0; advance < 10; advance++) {
      if (await control.evaluate((button) => button === document.activeElement)) {
        return control;
      }
      await popup.keyboard.press("Tab");
    }
    assert.fail("Tab navigation did not reach the requested copy action");
  }

  const username = await tabToAction("Claviger exact fill fixture", "username");
  await username.press("Enter");
  await popup.waitForFunction(() => window.fixtureClipboard[0] === "fixture-fill-user");

  const code = await tabToAction("Claviger TOTP fixture", "totp");
  const before = Math.floor(Date.now() / 1000);
  await code.press("Enter");
  await popup.waitForFunction(() => window.fixtureClipboard.length === 2);
  const after = Math.floor(Date.now() / 1000);
  const { base32, digits } = fixtureManifest.otpVector;
  const acceptable = [totp(base32, before, digits), totp(base32, after, digits)];
  assert(await popup.evaluate((values) => values.includes(window.fixtureClipboard[1]), acceptable));

  const protectedCopy = await tabToAction("Claviger protected fixture", "password");
  await protectedCopy.press("Enter");
  const prompt = popup.locator("vault-password-reprompt");
  await prompt.getByRole("button", { name: "Cancel", exact: true }).press("Enter");
  assert.equal(await popup.evaluate(() => window.fixtureClipboard.length), 2);
  await popup.evaluate(() =>
    chrome.storage.local.set({
      global_vaultAppearance_copyButtons: { __json__: true, value: JSON.stringify("combined") },
    }),
  );
  await popup.getByTestId("pilot-copy-username").first().waitFor({ state: "hidden" });
  console.log("Keyboard quick copy matched the synthetic username and OTP, and cancelled protected copy disclosed nothing");
  console.log("An explicit combined-copy preference hid the direct controls");
}

async function workerFor(context) {
  return (
    context
      .serviceWorkers()
      .find((worker) => worker.url().endsWith("background.js")) ||
    context.waitForEvent("serviceworker", {
      predicate: (worker) => worker.url().endsWith("background.js"),
      timeout: 10_000,
    })
  );
}

function probeNativeXhr(base) {
  const xhr = (relative, method) =>
    new Promise((resolve, reject) => {
      const request = new XMLHttpRequest();
      request.onload = () => resolve(request.status);
      request.onerror = () => resolve(0);
      request.ontimeout = () => reject(new Error("Raw XHR timed out"));
      try {
        request.open(method, new URL(relative, base));
      } catch (error) {
        if (/token requests require validated fetch/.test(error.message)) {
          resolve(-1);
          return;
        }
        reject(error);
        return;
      }
      request.timeout = 3000;
      request.send();
    });
  return Promise.all([
    xhr("/api/config", "GET"),
    xhr("/api/ciphers/claviger-fixture-probe", "PUT"),
    xhr("/identity/connect/token", "POST"),
  ]);
}

async function checkReadOnlyTransport(context, worker, popup) {
  const checks = await worker.evaluate(async ({ base, tokenForms }) => {
    const requests = [
      ["/api/ciphers", "POST"],
      ["/api/ciphers/claviger-fixture-probe", "PUT"],
      ["/api/folders", "POST"],
      ["/api/ciphers/claviger-fixture-probe/attachment/v2", "POST"],
      ["/api/sends", "POST"],
      ["/api/config?unexpected=true", "GET"],
      ...tokenForms.map(([body, type]) => ["/identity/connect/token", "POST", body, type]),
    ];
    return Promise.all(
      requests.map(async ([route, method, body, type]) => {
        try {
          await fetch(new URL(route, base), {
            method, body, headers: type ? { "Content-Type": type } : undefined,
          });
          return false;
        } catch (error) {
          return /Claviger read-only policy denied/.test(error.message);
        }
      }),
    );
  }, { base: origin, tokenForms: tokenFormCases });
  assert(
    checks.every(Boolean),
    "Worker write and unexpected grant attempts must fail at the fetch policy",
  );

  if (process.env.CLAVIGER_FIXTURE_REDIRECTS === "1") {
    const blocked = await worker.evaluate(async (base) => {
      const tests = [
        ["/api/config", "GET", "302-same", undefined],
        ["/api/config", "GET", "302-cross", undefined],
        ["/identity/connect/token", "POST", "307-same", "grant_type=password"],
        ["/identity/connect/token", "POST", "307-cross", "grant_type=password"],
      ];
      return Promise.all(
        tests.map(async ([route, method, redirect, body]) => {
          try {
            await fetch(new URL(route, base), {
              method,
              headers: {
                "X-Claviger-Redirect": redirect,
                ...(body === undefined ? {} : { "Content-Type": "application/x-www-form-urlencoded" }),
              },
              body,
            });
            return false;
          } catch {
            return true;
          }
        }),
      );
    }, origin);
    assert(
      blocked.every(Boolean),
      "Configured-origin redirects must be rejected",
    );
    console.log(
      "Same-origin and cross-origin redirects rejected for reads and token POSTs",
    );
  }

  const popupRequests = await popup.evaluate(probeNativeXhr, origin);
  assert.deepEqual(
    popupRequests,
    [200, 0, -1],
    "DNR must allow the read and block raw popup XHR writes",
  );

  const offscreenUrl = await worker.evaluate(async () => {
    const page = "offscreen-document/index.html";
    await chrome.offscreen.createDocument({
      url: page,
      reasons: ["CLIPBOARD"],
      justification:
        "Exercise read-only transport from the disposable offscreen fixture",
    });
    return chrome.runtime.getURL(page);
  });
  const offscreen = await connectTarget(context, popup, offscreenUrl);
  try {
    const offscreenRequests = await offscreen.inspect(probeNativeXhr, origin);
    assert.deepEqual(
      offscreenRequests,
      [200, 0, -1],
      "DNR must block raw offscreen XHR writes",
    );
  } finally {
    await offscreen.detach();
    await worker.evaluate(() => chrome.offscreen.closeDocument());
  }
  console.log(
    "Worker fetch and direct popup and offscreen XHR enforced the read-only policy",
  );
}

async function checkTokenRenewal(worker, popup, fixtureOrigin) {
  await worker.evaluate((base) => {
    const tokenService = self.bitwardenMain.tokenService;
    const remaining = tokenService.tokenSecondsRemaining.bind(tokenService);
    const priorFetch = globalThis.fetch.bind(globalThis);
    const receipt = { checked: 0, successfulRefresh: 0 };
    self.fixtureRenewal = receipt;
    tokenService.tokenSecondsRemaining = async () => {
      receipt.checked++;
      return 0;
    };
    globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      if (request.url === base + "/identity/connect/token") {
        const grant = new URLSearchParams(await request.clone().text()).get(
          "grant_type",
        );
        const response = await priorFetch(request);
        if (grant === "refresh_token" && response.ok)
          receipt.successfulRefresh++;
        return response;
      }
      return priorFetch(request);
    };
    self.fixtureResetRenewal = () => {
      tokenService.tokenSecondsRemaining = remaining;
      globalThis.fetch = priorFetch;
    };
  }, fixtureOrigin);
  try {
    await popup
      .getByRole("button", { name: "Sync vault", exact: true })
      .click();
    await popup
      .getByTestId("pilot-sync-status")
      .getByText(/last synced/i)
      .waitFor();
    let receipt;
    for (let attempt = 0; attempt < 60; attempt++) {
      receipt = await worker.evaluate(() => self.fixtureRenewal);
      if (receipt.checked > 0 && receipt.successfulRefresh > 0) break;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    assert(
      receipt.checked > 0 && receipt.successfulRefresh > 0,
      "Simulated access expiry must exercise a real successful refresh grant",
    );
    await popup.getByRole("button", { name: "Sync vault", exact: true }).waitFor();
    console.log(
      "Simulated access-token expiry renewed through the fixture server",
    );
  } finally {
    await worker.evaluate(() => self.fixtureResetRenewal());
  }
}

async function assertPilotItems(popup) {
  for (const title of expected) {
    await popup.getByText(title, { exact: true }).first().waitFor();
  }
}

async function checkReadAndGenerate(popup) {
  const view = async (item) => {
    await popup.getByText(item, { exact: true }).last().click();
    await popup.waitForURL(/view-cipher/);
  };
  const vault = async () => {
    await popup.getByRole("button", { name: "Back", exact: true }).click();
    await popup.waitForURL(/#\/tabs\//);
  };

  const protectedTitle = popup
    .getByText("Claviger protected fixture", { exact: true })
    .last();
  const secretPrompt = popup.locator("vault-password-reprompt");
  const submitProof = async () => {
    await secretPrompt.locator('input[type="password"]').fill(config.password);
    await secretPrompt.locator('button[type="submit"]').click();
  };

  await protectedTitle.click();
  await secretPrompt
    .getByRole("button", { name: "Cancel", exact: true })
    .click();
  assert(
    /#\/tabs\//.test(popup.url()),
    "Cancelling protected view must retain the vault route",
  );
  await protectedTitle.click();
  await submitProof();
  await popup.waitForURL(/view-cipher/);
  await popup.getByTestId("toggle-password").click();
  await secretPrompt
    .getByRole("button", { name: "Cancel", exact: true })
    .click();
  assert.equal(await popup.getByTestId("login-password-color").count(), 0);
  await popup.getByTestId("toggle-password").click();
  await submitProof();
  await popup.waitForFunction((expectedPassword) => {
    const revealed = document.querySelector('[data-testid="login-password-color"]');
    return [...(revealed?.querySelectorAll("[data-password-character]") ?? [])]
      .map((character) => character.textContent.trim())
      .join("") === expectedPassword;
  }, "fixture-protected-password");

  // Intercept the popup clipboard method so this fixture never alters the host clipboard.
  await popup.evaluate(() => {
    window.fixtureClipboard = [];
    Object.defineProperty(navigator.clipboard, "writeText", {
      value: async (value) => {
        window.fixtureClipboard.push(value);
      },
    });
  });
  await popup.getByTestId("copy-password").click();
  await secretPrompt
    .getByRole("button", { name: "Cancel", exact: true })
    .click();
  assert.equal(await popup.evaluate(() => window.fixtureClipboard.length), 0);
  await popup.getByTestId("copy-password").click();
  await submitProof();
  await popup.waitForFunction(() => window.fixtureClipboard.length === 1);
  assert(
    await popup.evaluate(
      () => window.fixtureClipboard[0] === "fixture-protected-password",
    ),
  );
  console.log(
    "Protected login view, reveal, and copy each required separate approval",
  );
  await vault();

  await view("Claviger secure note fixture");
  await popup.getByText("Synthetic secure note", { exact: true }).waitFor();
  await vault();
  await view("Claviger identity fixture");
  await popup.waitForFunction(() =>
    [...document.querySelectorAll("input")].some(
      (field) => field.value === "identity@claviger.invalid",
    ),
  );
  await vault();
  await view("Claviger card fixture");
  await popup.waitForFunction(
    () => document.querySelector('[data-testid="cardholder-name"]')?.value === "Fixture User",
  );
  await vault();
  await view("Claviger TOTP fixture");
  const totpField = popup.getByTestId("login-totp");
  await popup.waitForFunction(() =>
    /^[\d\s]+$/.test(
      document.querySelector('[data-testid="login-totp"]')?.value || "",
    ),
  );
  const now = Math.floor(Date.now() / 1000);
  const vectorSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  const candidateCodes = [-30, 0, 30].map((offset) =>
    totp(vectorSeed, now + offset, 8),
  );
  assert(
    candidateCodes.includes((await totpField.inputValue()).replace(/\s/g, "")),
    "Displayed item TOTP must match the independent time-window oracle",
  );
  await vault();

  await popup.getByRole("link", { name: "Generator", exact: true }).click();
  const generated = popup.locator(
    "bit-color-password [data-password-character] > span:first-child",
  );
  await generated.first().waitFor();
  const previous = (await generated.allTextContents()).join("");
  const length = popup.locator('input[formControlName="length"]');
  await length.fill("22");
  await length.dispatchEvent("change");
  await popup
    .getByRole("button", { name: /(?:re)?generate password/i })
    .click();
  await popup.waitForFunction((value) => {
    const text = Array.from(
      document.querySelectorAll(
        "bit-color-password [data-password-character] > span:first-child",
      ),
      (character) => character.textContent,
    ).join("");
    return text.length === 22 && text !== value;
  }, previous);
  const next = (await generated.allTextContents()).join("");
  assert(
    previous && next.length === 22 && previous !== next,
    "Generator must produce a fresh password at the selected length",
  );
  await popup.getByRole("button", { name: /copy password/i }).click();
  await popup.waitForFunction(
    (expected) => window.fixtureClipboard.at(-1) === expected,
    next,
  );
  console.log(
    "Secure note, card, identity, TOTP and configurable password generation/copy exercised",
  );
  await popup.getByRole("link", { name: "Vault", exact: true }).click();
  await popup.waitForURL(/#\/tabs\/vault/);
}

async function checkClipboardExpiry(worker) {
  // Test the actual worker's delay and ownership check with an isolated clipboard and clock.
  const result = await worker.evaluate(async () => {
    const main = self.bitwardenMain;
    const system = main.systemService;
    const platform = system.platformUtilsService;
    const scheduler = system.taskSchedulerService;
    const originalRead = platform.readFromClipboard;
    const originalWrite = platform.copyToClipboard;
    const originalTimeout = scheduler.setTimeout;
    let clipboard = "synthetic clipboard fixture";
    const scheduled = [];
    let cleared = 0;
    platform.readFromClipboard = async () => clipboard;
    platform.copyToClipboard = (value, options) => {
      if (value === "" && options?.clearing) ++cleared;
      clipboard = value;
    };
    scheduler.setTimeout = (name, ms, ...options) => {
      if (name !== "systemClearClipboardTimeout") {
        return originalTimeout.call(scheduler, name, ms, ...options);
      }
      scheduled.push(ms);
      return { unsubscribe() {} };
    };
    try {
      await main.clearClipboard(clipboard, 120_000);
      await system.clearPendingClipboard();
      const clearedOriginal = cleared === 1 && clipboard === "";
      await main.clearClipboard("synthetic previous value", null);
      clipboard = "synthetic later value";
      await system.clearPendingClipboard();
      return {
        scheduled,
        clearedOriginal,
        preservedReplacement: cleared === 1 && clipboard === "synthetic later value",
      };
    } finally {
      platform.readFromClipboard = originalRead;
      platform.copyToClipboard = originalWrite;
      scheduler.setTimeout = originalTimeout;
    }
  });
  assert.deepEqual(result, {
    scheduled: [30_000, 30_000],
    clearedOriginal: true,
    preservedReplacement: true,
  });
  console.log("Clipboard expiry cleared its own test value and preserved a replacement");
}

async function main() {
  assert.equal(totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, 8), "94287082");
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-vault-"));
  let context;
  try {
    context = await launch(profile);
    const worker = await workerFor(context);
    const extensionId = new URL(worker.url()).host;
    const popup = await login(context, extensionId);
    if (process.env.CLAVIGER_FIXTURE_MFA === "1") {
      assert.equal(
        await popup.getByText(expected[0], { exact: true }).count(),
        0,
      );
      console.log(
        "Authenticator MFA completed in its separate synthetic account",
      );
      return;
    }
    await assertPilotItems(popup);
    if (process.env.CLAVIGER_FIXTURE_QUICK_COPY === "1") {
      await checkQuickCopy(popup);
      return;
    }
    console.log(
      "Six official-CLI fixture titles decrypted in the read-only vault",
    );
    if (process.env.CLAVIGER_FIXTURE_OFFLINE_ONLY !== "1") {
      await checkReadOnlyTransport(context, worker, popup);
    }
    if (process.env.CLAVIGER_FIXTURE_REFRESH === "1") {
      await checkTokenRenewal(worker, popup, origin);
    }
    if (process.env.CLAVIGER_FIXTURE_INTERACTIVE_READS === "1") {
      await checkReadAndGenerate(popup);
      await checkClipboardExpiry(worker);
    }

    const exposed = await popup.evaluate(
      async (synthetic) => {
        const stored = JSON.stringify(await chrome.storage.local.get(null));
        return synthetic.some((needle) => stored.includes(needle));
      },
      [
        config.password,
        config.loginPassword,
        config.username,
        "Synthetic secure note",
      ],
    );
    assert(
      !exposed,
      "Encrypted browser-local state must not contain known fixture plaintext",
    );
    console.log(
      "Known synthetic values absent from browser-local extension storage",
    );

    const unlockUrl = `chrome-extension://${extensionId}/popup/index.html`;
    await popup.getByTestId("current-account-button").click();
    await popup.getByTestId("account-switcher-lock-now-button").click();
    try {
      await popup
        .locator('input[type="password"]')
        .first()
        .waitFor({ timeout: 8000 });
    } catch (error) {
      // Locking can reload the extension and close its current popup document.
      if (!popup.isClosed()) throw error;
    }
    // Seed only disposable state to exercise migration of an older pilot profile.
    const legacyUser = await worker.evaluate(async () => {
      const key = (await chrome.storage.local.getKeys()).find((name) => name.endsWith("_clavigerCommittedVault"));
      const userId = /^user_([^_]+)_/.exec(key ?? "")?.[1];
      if (!userId) throw new Error("Expected one cached fixture account");
      const background = self.bitwardenMain;
      await background.stateService.setUserKeyAutoUnlock("fixture-only-sentinel", { userId });
      await background.biometricStateService.setBiometricUnlockEnabled(true, userId);
      await background.biometricStateService.setBiometricEnrolledKeyId(userId, "fixture-only-sentinel");
      await background.sharedUnlockSettingsService.setAllowSharingUnlockStateWithDesktop(true, userId);
      const timeout = `user_${userId}_vaultTimeoutSettings_vaultTimeout`;
      const pin = `user_${userId}_pinUnlock_pinProtectedUserKeyEnvelopePersistent`;
      await chrome.storage.local.set({
        [timeout]: { __json__: true, value: JSON.stringify("never") },
        [pin]: { __json__: true, value: JSON.stringify({ fixture: "legacy PIN envelope" }) },
      });
      return userId;
    });
    await context.close();

    context = await launch(profile, { offline: true });
    const offlineWorker = await workerFor(context);
    assert.equal(new URL(offlineWorker.url()).host, extensionId);
    const serverUnreachable = await offlineWorker.evaluate(async (base) => {
      try {
        await fetch(new URL("/api/config", base));
        return false;
      } catch {
        return true;
      }
    }, origin);
    assert(
      serverUnreachable,
      "Fixture server must be unreachable after offline restart",
    );
    const locked = await popupPage(context, extensionId);
    assert.equal(new URL(locked.url()).origin, new URL(unlockUrl).origin);
    const password = locked.locator('input[type="password"]').first();
    await password.waitFor();
    const migrated = await offlineWorker.evaluate(async (userId) => {
      const background = self.bitwardenMain;
      const key = `user_${userId}_vaultTimeoutSettings_vaultTimeout`;
      const pin = `user_${userId}_pinUnlock_pinProtectedUserKeyEnvelopePersistent`;
      const storage = await chrome.storage.local.get([key, pin]);
      const decode = (value) => value?.__json__ ? JSON.parse(value.value) : value;
      const storedKey = await background.stateService.getUserKeyAutoUnlock({ userId });
      const biometric = await background.biometricStateService.getBiometricUnlockEnabled(userId);
      const enrollment = await background.biometricStateService.getBiometricEnrolledKeyId(userId);
      const sharedKey = (await chrome.storage.local.getKeys()).find(
        (name) => name.startsWith(`user_${userId}_`) && name.endsWith("_allowSharingUnlockStateWithDesktop"),
      );
      const shared = sharedKey && decode((await chrome.storage.local.get(sharedKey))[sharedKey]);
      return storedKey == null && decode(storage[key]) === 5 && decode(storage[pin]) == null &&
        !biometric && enrollment == null && !shared;
    }, legacyUser);
    assert(migrated, "Legacy auto-unlock, PIN, biometric, shared unlock, and Never timeout must be cleared");
    assert.equal(await locked.getByRole("button", { name: /unlock with (pin|biometrics)/i }).count(), 0);
    await password.fill(config.password);
    await locked.getByRole("button", { name: /^unlock$/i }).click();
    await assertPilotItems(locked);
    await locked.getByTestId("pilot-sync-status").getByText(/cached vault/i).waitFor();
    console.log(
      "Master password unlocked the cached vault after disconnected profile restart",
    );
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
