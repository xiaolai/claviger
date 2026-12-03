const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const { readFileSync } = require("node:fs");
const { createHash, createHmac, X509Certificate } = require("node:crypto");
const os = require("node:os");
const path = require("node:path");

const { chromium } = require(process.env.CLAVIGER_PLAYWRIGHT || "playwright");
const required = (name) => {
  assert(process.env[name], `${name} is required`);
  return process.env[name];
};
const extension = path.resolve(required("CLAVIGER_EXTENSION"));
const fixture = JSON.parse(
  readFileSync(required("CLAVIGER_FIXTURE_CONFIG"), "utf8"),
);
const origin = new URL(fixture.url).origin;
assert(
  /^https:\/\/(localhost|127\.0\.0\.1):[0-9]+$/.test(origin),
  "Use the disposable loopback fixture",
);
const certificate = new X509Certificate(
  readFileSync(fixture.leafCertificate || fixture.certificate),
);
const spki = createHash("sha256")
  .update(certificate.publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const item = process.env.CLAVIGER_FILL_ITEM || "Claviger exact fill fixture";
const nativeCreated = item === "Claviger created login";
const config = {
  email: fixture.primaryEmail,
  password: fixture.password,
  item,
  username: nativeCreated ? "new-fixture-user" : "fixture-fill-user",
  loginPassword: nativeCreated ? "fixture-login-value" : "fixture-fill-password",
};

async function login(context, id) {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${id}/popup/index.html`);
  const email = popup.getByTestId("login-email-input");
  for (let i = 0; i < 30 && !(await email.isVisible()); i++) {
    const skip = popup.getByRole("button", { name: "Skip", exact: true });
    const logIn = popup.getByRole("button", { name: "Log in", exact: true });
    if (await skip.isVisible()) {
      await skip.click();
    } else if (await logIn.isVisible()) {
      await logIn.click();
    } else {
      await popup.waitForTimeout(300);
    }
  }
  await email.waitFor();
  const environment = popup.locator(
    'environment-selector button[aria-haspopup="menu"]',
  );
  if (await environment.isVisible()) {
    await environment.click();
    await popup.getByRole("menuitem", { name: /self-hosted/i }).click();
    await popup
      .locator("#self_hosted_env_settings_form_input_base_url")
      .fill(origin);
    await popup.getByRole("button", { name: "Save", exact: true }).click();
  }
  const useMfa = process.env.CLAVIGER_FIXTURE_MFA === "1";
  await email.fill(useMfa ? fixture.mfaEmail : config.email);
  await popup.getByTestId("login-continue-button").click();
  await popup.getByTestId("login-master-password-input").fill(config.password);
  await popup.getByTestId("login-submit-button").click();
  if (useMfa) {
    const code = popup.locator("app-two-factor-auth-authenticator input");
    await code.fill(totp(fixture.mfaSecret));
    await popup.getByRole("button", { name: /continue/i }).click();
  }
  await popup.waitForURL(/#\/tabs\//, { timeout: 25_000 });
  return popup;
}

function totp(base32, unixTime = Math.floor(Date.now() / 1000), digits = 6) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = Array.from(
    base32.replace(/=+$/, "").toUpperCase(),
    (character) => {
      const digit = alphabet.indexOf(character);
      assert(digit >= 0, "The synthetic TOTP seed must be Base32");
      return digit.toString(2).padStart(5, "0");
    },
  ).join("");
  const secret = Buffer.from(
    (bits.match(/.{8}/g) || []).map((byte) => parseInt(byte, 2)),
  );
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(unixTime / 30)));
  const hmac = createHmac("sha1", secret).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  return String(
    (hmac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits,
  ).padStart(digits, "0");
}

async function launch(profile, options = {}) {
  const stockBrowser = !!process.env.CLAVIGER_BROWSER_EXECUTABLE;
  const context = await chromium.launchPersistentContext(profile, {
    channel:
      process.env.CLAVIGER_BROWSER_CHANNEL ||
      (stockBrowser ? undefined : "chromium"),
    executablePath: process.env.CLAVIGER_BROWSER_EXECUTABLE || undefined,
    headless: process.env.CLAVIGER_FIXTURE_HEADED !== "1",
    chromiumSandbox: true,
    ignoreDefaultArgs: stockBrowser ? ["--disable-extensions"] : [],
    args: [
      "--disable-sync",
      ...(process.env.CLAVIGER_FIXTURE_BROWSER_USER_AGENT
        ? [`--user-agent=${process.env.CLAVIGER_FIXTURE_BROWSER_USER_AGENT}`]
        : []),
      ...(stockBrowser
        ? ["--enable-unsafe-extension-debugging"]
        : [
            `--disable-extensions-except=${extension}`,
            `--load-extension=${extension}`,
          ]),
      `--ignore-certificate-errors-spki-list=${spki}`,
      ...(options.offline
        ? ["--proxy-server=127.0.0.1:1", "--proxy-bypass-list=<-loopback>"]
        : []),
    ],
  });
  try {
    if (stockBrowser) {
      const cdp = await context.browser().newBrowserCDPSession();
      const extensionPath = await fs.realpath(extension);
      const { extensions } = await cdp.send("Extensions.getExtensions");
      if (
        !extensions.some(
          (entry) => entry.enabled && entry.path === extensionPath,
        )
      ) {
        await cdp.send("Extensions.loadUnpacked", { path: extensionPath });
      }
      await cdp.detach();
    }
    return context;
  } catch (error) {
    await context.close();
    throw error;
  }
}

async function openAction(context, worker, web) {
  await web.bringToFront();
  await worker.evaluate(() => chrome.action.openPopup());
  return connectTarget(context, web, chromePopupUrl(worker));
}

async function connectTarget(context, page, targetUrl, match = (url) => url.startsWith(targetUrl)) {
  const cdp = await context.newCDPSession(page);
  let target;
  for (let attempt = 0; attempt < 25 && !target; attempt++) {
    const { targetInfos } = await cdp.send("Target.getTargets");
    target = targetInfos.find((info) => match(info.url));
    if (!target) await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert(target, "The expected extension CDP target must be open");
  const { sessionId } = await cdp.send("Target.attachToTarget", {
    targetId: target.targetId,
  });
  let nextId = 0;
  const pending = new Map();
  cdp.on(
    "Target.receivedMessageFromTarget",
    ({ message, sessionId: sender }) => {
      if (sender !== sessionId) return;
      const result = JSON.parse(message);
      const callback = pending.get(result.id);
      if (callback) {
        pending.delete(result.id);
        callback(result);
      }
    },
  );
  const send = async (method, params = {}) => {
    const id = ++nextId;
    const message = JSON.stringify({ id, method, params });
    let timeout;
    const result = new Promise((resolve, reject) => {
      timeout = setTimeout(() => {
        reject(new Error(`Popup CDP command timed out: ${method}`));
      }, 5000);
      pending.set(id, (reply) => {
        if (reply.error) reject(new Error(reply.error.message));
        else resolve(reply.result);
      });
    });
    try {
      const [, reply] = await Promise.all([
        cdp.send("Target.sendMessageToTarget", { message, sessionId }),
        result,
      ]);
      return reply;
    } finally {
      clearTimeout(timeout);
      pending.delete(id);
    }
  };
  const inspect = async (fn, args) => {
    // Source and arguments are sent through CDP to the synthetic browser popup.
    const expression = `(${fn.toString()})(${JSON.stringify(args)})`;
    const reply = await send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (reply.exceptionDetails)
      throw new Error("Could not inspect the browser action popup");
    return reply.result.value;
  };
  return {
    send,
    inspect,
    async detach() {
      await cdp.detach();
    },
    async close() {
      try {
        // A successful Fill can close the popup itself. Wait for the actual
        // target to disappear before trying to open another toolbar popup.
        const isOpen = async () => {
          const { targetInfos } = await cdp.send("Target.getTargets");
          return targetInfos.some((info) => info.targetId === target.targetId);
        };
        if (await isOpen()) {
          try {
            await cdp.send("Target.closeTarget", { targetId: target.targetId });
          } catch (error) {
            if (await isOpen()) throw error;
          }
        }
        for (let attempt = 0; attempt < 25; attempt++) {
          if (!(await isOpen())) return;
          await new Promise((resolve) => setTimeout(resolve, 100));
        }
        assert.fail("The toolbar popup target did not close");
      } finally {
        await cdp.detach();
      }
    },
  };
}

function chromePopupUrl(worker) {
  return `chrome-extension://${new URL(worker.url()).host}/popup/index.html`;
}

async function clickFill(action, itemName) {
  let point;
  for (let retry = 0; retry < 50 && !point; retry++) {
    point = await action.inspect((name) => {
      const fill = Array.from(document.querySelectorAll("button")).find(
        (button) =>
          button.getAttribute("aria-label")?.startsWith(`Autofill - ${name}`),
      );
      if (!fill) return null;
      const rect = fill.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0
        ? { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 }
        : null;
    }, itemName);
    if (!point) await new Promise((resolve) => setTimeout(resolve, 150));
  }
  assert(point, "Missing Fill control for synthetic item");
  await action.send("Input.dispatchMouseEvent", {
    ...point,
    type: "mouseMoved",
  });
  await action.send("Input.dispatchMouseEvent", {
    ...point,
    type: "mousePressed",
    button: "left",
    clickCount: 1,
  });
  await action.send("Input.dispatchMouseEvent", {
    ...point,
    type: "mouseReleased",
    button: "left",
    clickCount: 1,
  });
}

async function readFields(web) {
  return [
    await web.locator('input[autocomplete="username"]').inputValue(),
    await web.locator('input[autocomplete="current-password"]').inputValue(),
  ];
}

async function run() {
  const profile = await fs.mkdtemp(
    path.join(os.tmpdir(), "claviger-chromium-"),
  );
  let context;
  try {
    context = await launch(profile);
    const worker =
      context.serviceWorkers()[0] ||
      (await context.waitForEvent("serviceworker"));
    const id = new URL(worker.url()).host;
    console.log("Browser", await worker.evaluate(() => navigator.userAgent));
    await (await login(context, id)).close();
    console.log("Authenticated to the synthetic fixture over TLS");
    const web = await context.newPage();
    await web.goto(`${origin}/fixture/fill`);
    assert.deepEqual(await readFields(web), ["", ""]);
    const action = await openAction(context, worker, web);
    await clickFill(action, config.item);
    await web.waitForFunction(
      () =>
        Array.from(document.querySelectorAll("input")).filter(
          (input) =>
            ["username", "current-password"].includes(input.autocomplete) &&
            input.value,
        ).length === 2,
    );
    assert.equal(
      JSON.stringify(await readFields(web)),
      JSON.stringify([config.username, config.loginPassword]),
      "Username and password must match the fixture",
    );
    console.log("User-initiated popup Fill populated both fields");
    await action.close();

    await web.goto(`${origin}/fixture/wrong`);
    const wrongPopup = await openAction(context, worker, web);
    await wrongPopup.inspect(
      () => new Promise((resolve) => setTimeout(resolve, 800)),
    );
    assert.equal(
      await wrongPopup.inspect(
        (name) =>
          [...document.querySelectorAll("button")].some((button) =>
            button.getAttribute("aria-label")?.startsWith(`Autofill - ${name}`),
          ),
        config.item,
      ),
      false,
      "An exact match must not be offered on another path",
    );
    assert.deepEqual(await readFields(web), ["", ""]);
    await wrongPopup.close();

    const crossOrigin = new URL(origin);
    crossOrigin.hostname =
      crossOrigin.hostname === "localhost" ? "127.0.0.1" : "localhost";
    await web.goto(new URL("/fixture/fill", crossOrigin).href);
    const crossOriginPopup = await openAction(context, worker, web);
    await crossOriginPopup.inspect(
      () => new Promise((resolve) => setTimeout(resolve, 800)),
    );
    assert.equal(
      await crossOriginPopup.inspect(
        (name) =>
          [...document.querySelectorAll("button")].some((button) =>
            button.getAttribute("aria-label")?.startsWith(`Autofill - ${name}`),
          ),
        config.item,
      ),
      false,
      "An exact match must not be offered on another origin",
    );
    await crossOriginPopup.close();
    assert.deepEqual(await readFields(web), ["", ""]);
    await web.goto(`${origin}/fixture/iframe`);
    assert.deepEqual(
      await readFields(web.frameLocator('iframe[title="Fixture frame"]')),
      ["", ""],
    );
    console.log(
      "Wrong path, cross-origin page and iframe retained empty fields",
    );
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

if (require.main === module) {
  run().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  clickFill,
  config,
  connectTarget,
  fixture,
  launch,
  login,
  openAction,
  origin,
  readFields,
  totp,
};
