const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { clickFill, config, connectTarget, launch, login, origin, readFields } =
  require("./upstream-explicit-fill.cjs");

async function until(probe, description) {
  const end = Date.now() + 12_000;
  do {
    if (await probe()) return;
    await new Promise((resolve) => setTimeout(resolve, 150));
  } while (Date.now() < end);
  assert.fail(description);
}

async function run() {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-sidebar-"));
  let context;
  try {
    context = await launch(profile);
    const browser = await context.browser().newBrowserCDPSession();
    const { extensions } = await browser.send("Extensions.getExtensions");
    const unpacked = await fs.realpath(process.env.CLAVIGER_EXTENSION);
    const extensionId = extensions.find((extension) => extension.enabled && extension.path === unpacked)?.id;
    assert(extensionId, "The browser did not install the exact unpacked extension");
    await browser.detach();
    const popup = await login(context, extensionId);
    const worker = context.serviceWorkers().find((entry) => entry.url().startsWith("chrome-extension:")) ??
      await context.waitForEvent("serviceworker", {
        predicate: (entry) => entry.url().startsWith("chrome-extension:"), timeout: 12_000,
      });
    assert.equal(new URL(worker.url()).host, extensionId);
    const entry = "popup/index.html?uilocation=sidebar";
    const sideUrl = `chrome-extension://${extensionId}/${entry}`;
    const options = await popup.evaluate(async () => ({
      manifest: chrome.runtime.getManifest().side_panel?.default_path,
      settings: await chrome.sidePanel.getOptions({}),
      popup: await chrome.action.getPopup({}),
    }));
    assert.equal(options.manifest, entry);
    assert.equal(options.settings.path, entry);
    assert.equal(options.settings.enabled, true);
    assert.equal(options.popup, `chrome-extension://${extensionId}/popup/index.html`);

    const web = await context.newPage();
    await web.goto(`${origin}/fixture/fill`);
    const [tab] = await worker.evaluate(async (url) => chrome.tabs.query({ url }), web.url());
    assert(tab && Number.isInteger(tab.id));
    const gesture = await context.newCDPSession(popup);
    const opened = await gesture.send("Runtime.evaluate", {
      expression: `chrome.sidePanel.open({windowId: ${tab.windowId}})`,
      awaitPromise: true, userGesture: true, returnByValue: true,
    });
    assert(!opened.exceptionDetails, "The installed browser did not open the sidebar");
    await gesture.detach();
    await until(() => popup.evaluate(async (url) =>
      (await chrome.runtime.getContexts({ contextTypes: ["SIDE_PANEL"] }))
        .some((panel) => panel.documentUrl?.startsWith(url)), sideUrl),
    "The browser did not create a native SIDE_PANEL context");
    const panel = await connectTarget(context, web, sideUrl);
    await until(() => panel.inspect((name) => document.body.innerText.includes(name), config.item),
      "The signed-in vault did not appear in the browser sidebar");
    console.log("The browser created a native SIDE_PANEL context and the existing vault appeared there.");

    const copiedUser = await panel.inspect(async (name) => {
      const label = [...document.querySelectorAll('[data-testid="item-name"]')]
        .find((element) => element.textContent.trim() === name);
      let container = label?.parentElement;
      while (container && !container.querySelector('[data-testid="pilot-copy-username"]')) {
        container = container.parentElement;
      }
      const copy = container?.querySelector('[data-testid="pilot-copy-username"]');
      if (!copy) return null;
      window.sidebarCopies = [];
      Object.defineProperty(navigator.clipboard, "writeText", {
        value: async (value) => window.sidebarCopies.push(value),
      });
      copy.click();
      for (let tries = 0; tries < 30 && window.sidebarCopies.length === 0; tries++) {
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      return window.sidebarCopies[0];
    }, config.item);
    assert.equal(copiedUser, config.username);

    const clickedProtectedCopy = await panel.inspect(() => {
      const label = [...document.querySelectorAll('[data-testid="item-name"]')]
        .find((element) => element.textContent.trim() === "Claviger sidebar protected fixture");
      let container = label?.parentElement;
      while (container && !container.querySelector('[data-testid="pilot-copy-password"]')) {
        container = container.parentElement;
      }
      const copy = container?.querySelector('[data-testid="pilot-copy-password"]');
      if (!copy) return false;
      copy.click();
      return true;
    });
    assert(clickedProtectedCopy, "The protected fixture row did not expose its copy button");
    await until(() => panel.inspect(() => !!document.querySelector("vault-password-reprompt")),
      "The sidebar did not protect password copy with a master-password prompt");
    await panel.inspect(() => {
      [...document.querySelectorAll("vault-password-reprompt button")]
        .find((button) => button.textContent.trim() === "Cancel")?.click();
    });
    assert.equal(await panel.inspect(() => window.sidebarCopies.length), 1);
    console.log("The sidebar copied the synthetic username and withheld protected copy after cancellation.");

    await popup.close();
    await web.bringToFront();
    const actionUrl = `chrome-extension://${extensionId}/popup/index.html`;
    await worker.evaluate(() => chrome.action.openPopup());
    const action = await connectTarget(context, web, actionUrl, (url) => url.split("#", 1)[0] === actionUrl);
    const itemId = await worker.evaluate(async (name) => {
      const main = self.bitwardenMain;
      const account = await new Promise((resolve) => {
        const subscription = main.accountService.activeAccount$.subscribe((value) => {
          if (!value?.id) return;
          resolve(value);
          queueMicrotask(() => subscription.unsubscribe());
        });
      });
      return (await main.cipherService.getAllDecrypted(account.id)).find((item) => item.name === name)?.id;
    }, config.item);
    assert(itemId);
    const requested = await panel.inspect(async ({ itemId, tab }) => {
      const fillVisible = [...document.querySelectorAll("button")]
        .some((button) => button.getAttribute("aria-label")?.startsWith("Autofill -"));
      const response = await chrome.runtime.sendMessage({
        command: "pilotBeginFill", tabId: tab.id, tabUrl: tab.url, cipherId: itemId,
      });
      return { fillVisible, token: response?.result?.token ?? null };
    }, { itemId, tab });
    assert.deepEqual(requested, { fillVisible: false, token: null });
    assert.deepEqual(await readFields(web), ["", ""]);
    await clickFill(action, config.item);
    await until(async () => (await readFields(web)).every((field) => field.length > 0),
      "The same matching site did not fill through the toolbar action");
    assert.deepEqual(await readFields(web), [config.username, config.loginPassword]);
    await action.detach();

    const controls = await context.newPage();
    await controls.goto(actionUrl);
    await controls.getByTestId("current-account-button").click();
    await controls.getByTestId("account-switcher-lock-now-button").click();
    await until(() => panel.inspect((name) => !!document.querySelector('input[type="password"]') &&
      !document.body.innerText.includes(name), config.item),
    "The sidebar did not remove vault data when the toolbar locked the account");
    await panel.detach();
    console.log("Native side panel shared sign-in and lock, protected copying, and refused website fill while toolbar fill remained available.");
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

run().catch((error) => { console.error(error.message); process.exitCode = 1; });
