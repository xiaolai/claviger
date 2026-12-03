const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const {
  clickFill,
  config,
  launch,
  login,
  openAction,
  origin,
  readFields,
} = require("./upstream-explicit-fill.cjs");

async function clickPopup(action, selector) {
  const point = await action.inspect((selector) => {
    const element = document.querySelector(selector);
    if (!element) return null;
    const { x, y, width, height } = element.getBoundingClientRect();
    return { x: x + width / 2, y: y + height / 2 };
  }, selector);
  assert(point, "Expected popup control");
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

async function waitForPrompt(action) {
  for (let retry = 0; retry < 40; retry++) {
    if (
      await action.inspect(
        () => !!document.querySelector("vault-password-reprompt"),
      )
    )
      return;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error("Master password prompt did not open");
}

async function protectedFill(context, worker, web, mode) {
  await web.goto(`${origin}/fixture/protected`);
  const action = await openAction(context, worker, web);
  await clickFill(action, "Claviger protected fixture");
  await waitForPrompt(action);
  assert.deepEqual(await readFields(web), ["", ""]);

  if (mode === "cancel") {
    await clickPopup(action, "vault-password-reprompt button[bitDialogClose]");
    await action.close();
  } else {
    if (mode === "stale") {
      await web.evaluate(() => history.pushState({}, "", "/fixture/wrong"));
    }
    if (mode === "generation") {
      const committed = await worker.evaluate(() =>
        self.bitwardenMain.syncService.fullSync(true),
      );
      assert(
        committed,
        "A successful sync must advance the generation during the prompt",
      );
    }
    await clickPopup(action, "vault-password-reprompt input[type=password]");
    await action.send("Input.insertText", {
      text:
        mode === "wrong-password"
          ? "incorrect synthetic re-prompt password"
          : config.password,
    });
    await clickPopup(action, "vault-password-reprompt button[type=submit]");
    if (mode !== "allow") {
      await new Promise((resolve) => setTimeout(resolve, 750));
      await action.close();
    }
  }

  if (mode === "allow") {
    await web.waitForFunction(
      () =>
        document.querySelector('input[autocomplete="current-password"]').value
          .length > 0,
    );
    assert.equal(
      JSON.stringify(await readFields(web)),
      JSON.stringify(["fixture-protected-user", "fixture-protected-password"]),
      "The protected fill must disclose only the intended matching fixture",
    );
  } else {
    assert.deepEqual(
      await readFields(web),
      ["", ""],
      "Denied fill must retain empty fields",
    );
  }
  console.log("Protected request", mode);
}

async function readOnlyWebsiteActions(context, web) {
  await web.goto(`${origin}/fixture/wrong`);
  await web
    .locator('input[autocomplete="username"]')
    .fill("claviger-fixture-form-user");
  await web
    .locator('input[autocomplete="current-password"]')
    .fill("claviger-fixture-form-password");
  const submitted = web.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/fixture/submitted" &&
      response.status() === 204,
  );
  // The fixture returns 204, so there is no committed navigation for Playwright to await.
  await web
    .getByRole("button", { name: "Sign in", exact: true })
    .click({ noWaitAfter: true });
  await submitted;
  assert(
    !web
      .frames()
      .some((frame) =>
        /^chrome-extension:\/\/.*\/notification\//.test(frame.url()),
      ),
    "The extension must leave save prompts inactive",
  );

  const cdp = await context.newCDPSession(web);
  await cdp.send("WebAuthn.enable");
  try {
    const { authenticatorId } = await cdp.send(
      "WebAuthn.addVirtualAuthenticator",
      {
        options: {
          protocol: "ctap2",
          transport: "internal",
          hasResidentKey: true,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      },
    );
    const nativeAccepted = await web.evaluate(async () => {
      const credential = await navigator.credentials.create({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rp: { name: "Claviger synthetic fixture", id: location.hostname },
          user: {
            id: Uint8Array.of(1, 2, 3, 4),
            name: "synthetic@claviger.invalid",
            displayName: "Synthetic fixture",
          },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "required" },
          timeout: 8000,
        },
      });
      return credential instanceof PublicKeyCredential;
    });
    assert(
      nativeAccepted,
      "The synthetic page should only reach the browser's virtual authenticator",
    );
    const { credentials } = await cdp.send("WebAuthn.getCredentials", {
      authenticatorId,
    });
    assert.equal(
      credentials.length,
      1,
      "The only registration should live in the isolated CDP authenticator",
    );
    await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    console.log(
      "Login submission and synthetic passkey creation raised no extension write workflows",
    );
  } finally {
    await cdp.send("WebAuthn.disable");
    await cdp.detach();
  }
}

async function main() {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-fill-"));
  let context;
  try {
    context = await launch(profile);
    const worker =
      context.serviceWorkers()[0] ||
      (await context.waitForEvent("serviceworker"));
    await (await login(context, new URL(worker.url()).host)).close();
    const web = await context.newPage();
    const protectedMode = process.env.CLAVIGER_FIXTURE_PROTECTED_MODE;
    if (protectedMode && protectedMode !== "ordinary") {
      assert(["cancel", "wrong-password", "stale", "generation", "allow"].includes(protectedMode));
      await protectedFill(context, worker, web, protectedMode);
      return;
    }
    await web.goto(`${origin}/fixture/fill`);
    await web.waitForTimeout(650);
    assert.deepEqual(
      await readFields(web),
      ["", ""],
      "Page-load fill is disabled",
    );

    const frameURL = new URL("/fixture/fill", origin);
    frameURL.hostname =
      frameURL.hostname === "localhost" ? "127.0.0.1" : "localhost";
    await web.evaluate((url) => {
      const iframe = document.createElement("iframe");
      iframe.title = "Cross-origin synthetic login";
      iframe.src = url;
      document.body.append(iframe);
    }, frameURL.href);
    const frame = web.frameLocator(
      'iframe[title="Cross-origin synthetic login"]',
    );
    assert.deepEqual(await readFields(frame), ["", ""]);

    const action = await openAction(context, worker, web);
    if (process.env.CLAVIGER_FIXTURE_VISIBLE_FILL === "1") {
      let visibleFill = false;
      for (let attempt = 0; attempt < 40 && !visibleFill; attempt++) {
        visibleFill = await action.inspect(() =>
          Array.from(document.querySelectorAll("button")).some(
            (button) =>
              button.textContent.trim() === "Fill" &&
              button.getBoundingClientRect().width > 0 &&
              getComputedStyle(button).opacity === "1",
          ),
        );
        if (!visibleFill) await web.waitForTimeout(150);
      }
      assert(visibleFill, "The action popup must show its explicit Fill control before hover");
    }
    const rawPopupWriteDenied = await action.inspect(
      (base) =>
        new Promise((resolve) => {
          const xhr = new XMLHttpRequest();
          xhr.open("PUT", new URL("/api/ciphers/claviger-fixture-probe", base));
          xhr.onload = () => resolve(false);
          xhr.onerror = () => resolve(true);
          xhr.send("{}");
        }),
      origin,
    );
    assert(
      rawPopupWriteDenied,
      "The browser's actual action popup must reject a raw write",
    );
    await clickFill(action, config.item);
    await web.waitForFunction(
      () =>
        document.querySelector('input[autocomplete="current-password"]').value
          .length > 0,
    );
    assert.equal(
      JSON.stringify(await readFields(web)),
      JSON.stringify([config.username, config.loginPassword]),
      "Main-frame fill must match the fixture",
    );
    assert.deepEqual(
      await readFields(frame),
      ["", ""],
      "Cross-origin iframe must remain empty",
    );
    console.log(
      "Explicit top-level fill succeeded and the cross-origin iframe stayed empty",
    );
    if (protectedMode === "ordinary") {
      if (process.env.CLAVIGER_FIXTURE_WEBSITE_ACTIONS === "1") {
        await readOnlyWebsiteActions(context, web);
      }
      return;
    }

    for (const mode of [
      "cancel",
      "wrong-password",
      "stale",
      "generation",
      "allow",
    ]) {
      await protectedFill(context, worker, web, mode);
    }
    if (process.env.CLAVIGER_FIXTURE_WEBSITE_ACTIONS === "1") {
      await readOnlyWebsiteActions(context, web);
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
