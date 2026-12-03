const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, createPublicKey, randomBytes, randomUUID, verify } = require("node:crypto");
const { readFileSync } = require("node:fs");
const fs = require("node:fs/promises");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { config, fixture, launch, login } = require("./upstream-explicit-fill.cjs");

const digest = (data) => createHash("sha256").update(data).digest();

function withOfficialCLI(profile, callback) {
  assert(config.email.endsWith("@claviger.invalid"));
  const env = {
    ...process.env, BITWARDENCLI_APPDATA_DIR: profile, NODE_EXTRA_CA_CERTS: fixture.certificate,
    CLAVIGER_FIXTURE_PASSWORD: config.password,
  };
  delete env.BW_SESSION;
  function bw(...args) {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    } catch {
      throw new Error(`Official fixture CLI failed during ${args[0]}`);
    }
  }
  bw("config", "server", fixture.url);
  env.BW_SESSION = bw("login", config.email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  try {
    return callback(bw);
  } finally {
    bw("logout");
  }
}

async function requestCredential(site, parameters) {
  await site.evaluate(({ challenge, user, allowedId }) => {
    const decode = (value) => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
    const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
    document.querySelector("button").onclick = () => { window.fixtureResult = proceed(); };
    async function proceed() {
      try {
        const common = { challenge: decode(challenge), timeout: 60_000 };
        const credential = allowedId
          ? await navigator.credentials.get({ mediation: "required", publicKey: {
            ...common, rpId: location.hostname, userVerification: "required",
            allowCredentials: [{ id: decode(allowedId), type: "public-key", transports: ["internal"] }],
          } })
          : await navigator.credentials.create({ publicKey: {
            ...common, rp: { id: location.hostname, name: "Claviger registration fixture" },
            user: { id: decode(user), name: "fixture-passkey-user", displayName: "Fixture User" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { residentKey: "required", userVerification: "required" },
            attestation: "none",
          } });
        const response = credential.response;
        return {
          id: encode(credential.rawId), client: encode(response.clientDataJSON),
          auth: encode(allowedId ? response.authenticatorData : response.getAuthenticatorData()),
          proof: encode(allowedId ? response.signature : response.getPublicKey()),
        };
      } catch (error) {
        return { error: error.name };
      }
    }
  }, parameters);
  await site.getByRole("button", { name: "Request passkey" }).click();
  return site.evaluate(() => window.fixtureResult);
}

function verifyClient(response, challenge, origin, type) {
  assert(response && !response.error, `Expected a WebAuthn result. Received ${response?.error}.`);
  const client = Buffer.from(response.client, "base64");
  const data = JSON.parse(client);
  assert.equal(data.type, type);
  assert.equal(data.origin, origin);
  assert.equal(data.challenge, challenge);
  assert.equal(data.crossOrigin, false);
  const auth = Buffer.from(response.auth, "base64");
  assert.deepEqual(auth.subarray(0, 32), digest("localhost"));
  assert.equal(auth[32] & 0x05, 0x05);
  assert.equal(auth.readUInt32BE(33), 0);
  return { client, auth };
}

async function confirm(context, site, params, title, wrongProof = false, resume = false) {
  const promptPromise = context.waitForEvent("page", { timeout: 20_000 });
  let outcome;
  const result = requestCredential(site, params).then((value) => {
    outcome = value?.error || "completed";
    return value;
  }).catch((error) => ({ error: error.name }));
  const prompt = await promptPromise.catch((error) => {
    throw new Error(`${error.message} (${outcome ?? "request pending"})`);
  });
  if (resume) {
    const action = prompt.getByRole("button", { name: "Resume passkey save", exact: true });
    await action.waitFor();
    assert.equal(await prompt.locator("app-fido2-cipher-row button").count(), 0);
    await action.click();
  }
  else if (title) await prompt.locator("app-fido2-cipher-row button").filter({ hasText: title }).click();
  else {
    try {
      await prompt.locator("button").filter({ hasText: /^\s*(New|Save passkey as new login)\s*$/ }).first().click();
    } catch (error) {
      const labels = await prompt.getByRole("button").allTextContents().catch(() => []);
      throw new Error(`${error.message} (available buttons: ${JSON.stringify(labels)})`);
    }
  }
  const password = prompt.locator("vault-password-reprompt input[type=password]");
  const submit = prompt.locator("vault-password-reprompt button[type=submit]");
  if (wrongProof) {
    await password.fill("incorrect fixture password");
    await submit.click();
    await prompt.getByText("Invalid master password", { exact: false }).waitFor();
    assert.equal(outcome, undefined);
  }
  await password.fill(config.password);
  await submit.click();
  return result;
}

async function armFault(route) {
  await new Promise((resolve, reject) => {
    const req = https.request(new URL("/fixture/fault/" + route, fixture.url), {
      method: "POST", ca: readFileSync(fixture.certificate), timeout: 5_000,
    }, (response) => {
      response.resume();
      response.on("end", () => response.statusCode === 204 ? resolve() : reject(new Error("Test fault was unavailable")));
    });
    req.on("error", reject);
    req.end();
  });
}

async function run() {
  const restart = process.env.CLAVIGER_PASSKEY_RESTART === "1";
  const port = Number(process.env.CLAVIGER_PASSKEY_RP_PORT || "19426");
  assert(Number.isInteger(port) && port > 1024 && port < 65536);
  const origin = `https://localhost:${port}`;
  assert.notEqual(origin, fixture.url);
  const trace = process.env.CLAVIGER_PASSKEY_TRACE;
  const key = readFileSync(process.env.CLAVIGER_PASSKEY_TLS_KEY);
  assert(trace);
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-passkey-register-"));
  const cliProfile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-passkey-cli-"));
  const server = https.createServer({
    cert: readFileSync(fixture.leafCertificate || fixture.certificate), key,
  }, (_req, response) => {
    response.writeHead(200, { "content-type": "text/html" });
    response.end("<!doctype html><title>Claviger WebAuthn fixture</title><button>Request passkey</button>");
  });
  const title = "Claviger passkey append " + randomUUID().slice(0, 8);
  let context;
  try {
    await new Promise((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", resolve));
    const target = withOfficialCLI(cliProfile, (bw) => {
      const template = JSON.parse(bw("get", "template", "item"));
      return JSON.parse(bw("create", "item", Buffer.from(JSON.stringify({
        ...template, name: title, type: 1, notes: "fixture note",
        login: { username: "fixture-existing-user", password: "fixture-existing-value", uris: [
          { uri: origin + "/", match: 3 },
        ] },
      })).toString("base64")));
    });
    const traceStart = (await fs.stat(trace)).size;
    context = await launch(profile);
    let worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
    const extensionId = new URL(worker.url()).host;
    worker.on("console", (entry) => {
      if (entry.text().includes("[Fido2")) console.log(entry.text());
    });
    await login(context, new URL(worker.url()).host);
    await worker.evaluate(async () => {
      for (let attempt = 0; attempt < 40; attempt++) {
        if ((await chrome.scripting.getRegisteredContentScripts()).some(
          (entry) => entry.id === "fido2-content-script-registration",
        )) return;
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
      throw new Error("Credential scripts did not register");
    });
    let site = await context.newPage();
    await site.goto(origin);
    console.log("Installed browser signed in and opened the separate HTTPS relying party.");

    const registered = [];
    for (const [kind, name] of [["edit", title], ["create", null]]) {
      await armFault(restart ? `lost-${kind}-and-replay-responses` : `lost-${kind}-response`);
      const challenge = randomBytes(32).toString("base64url");
      const params = { challenge, user: randomBytes(24).toString("base64url") };
      let result = await confirm(context, site, params, name, Boolean(name) && !restart);
      if (restart) {
        assert.equal(result.error, "NotAllowedError");
        const before = await browserPID(context);
        const sealed = await journals(worker);
        assert.equal(Object.keys(sealed).length, registered.length + 1);
        await context.close();
        context = await launch(profile);
        const after = await browserPID(context);
        assert.notEqual(after, before);
        worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
        assert.equal(new URL(worker.url()).host, extensionId);
        const popup = await context.newPage();
        await popup.goto(`chrome-extension://${extensionId}/popup/index.html`);
        await popup.locator('input[type="password"]').first().fill(config.password);
        await popup.getByRole("button", { name: /^unlock$/i }).click();
        await popup.waitForURL(/#\/tabs\//);
        await popup.close();
        assert.deepEqual(await journals(worker), sealed);
        site = await context.newPage();
        await site.goto(origin);
        result = await confirm(context, site, params, null, true, true);
        assert.deepEqual(await journals(worker), sealed);
        console.log(`Resumed ${kind} on browser PID ${after} after closing PID ${before}.`);
      }
      const { auth } = verifyClient(result, challenge, origin, "webauthn.create");
      assert.equal(auth[32] & 0x40, 0x40, "The registration must contain attested credential data");
      registered.push({
        id: Buffer.from(result.id, "base64").toString("base64url"),
        key: createPublicKey({ key: Buffer.from(result.proof, "base64"), format: "der", type: "spki" }),
      });
      console.log(`Browser returned the ${name ? "existing-login" : "new-login"} passkey after the dropped save response.`);
    }
    assert.notEqual(registered[0].id, registered[1].id);
    const entries = (await fs.readFile(trace)).subarray(traceStart).toString("utf8").trim().split("\n")
      .filter(Boolean).map((line) => JSON.parse(line));
    for (const [method, prefix] of [["PATCH", "edit"], ["POST", "create"]]) {
      const lost = entries.filter((entry) => entry.method === method &&
        entry.category === `fixture-${prefix}-response-lost` && entry.status === 200 && !entry.delivered);
      const retried = entries.filter((entry) => entry.method === method &&
        entry.category === "vault-record" && entry.status === 200 && entry.delivered);
      assert.equal(lost.length, restart ? 2 : 1);
      assert.equal(retried.length, 1);
    }

    withOfficialCLI(cliProfile, (bw) => {
      bw("sync", "--force");
      const existing = JSON.parse(bw("get", "item", target.id));
      assert.equal(existing.notes, "fixture note");
      assert.equal(existing.login.password, "fixture-existing-value");
      assert.equal(existing.login.username, "fixture-existing-user");
      const items = JSON.parse(bw("list", "items"));
      const ids = items.flatMap((item) => item.type === 1 ? (item.login.fido2Credentials ?? [])
        .map((key) => [Buffer.from(key.credentialId.replaceAll("-", ""), "hex").toString("base64url"), item]) : []);
      for (const [index, { id }] of registered.entries()) {
        const matches = ids.filter(([record]) => record === id);
        assert.equal(matches.length, 1);
        assert.equal(matches[0][1].login.fido2Credentials.length, 1);
        if (index === 0) assert.equal(matches[0][1].id, target.id);
        else assert.equal(matches[0][1].login.password ?? null, null);
      }
    });
    console.log("Official CLI read back both new passkeys and the intact existing login.");

    await worker.evaluate(() => self.bitwardenMain.syncService.fullSync(true));
    for (const [index, publicKey] of registered.entries()) {
      if (!restart && index === 0) continue;
      const challenge = randomBytes(32).toString("base64url");
      const signature = await confirm(context, site, { challenge, allowedId: publicKey.id }, index === 0 ? title : "localhost");
      const { auth, client } = verifyClient(signature, challenge, origin, "webauthn.get");
      assert.equal(Buffer.from(signature.id, "base64").toString("base64url"), publicKey.id);
      assert(verify("sha256", Buffer.concat([auth, digest(client)]), publicKey.key, Buffer.from(signature.proof, "base64")));
      console.log("The relying party authenticated against the public key returned at registration.");
    }
  } finally {
    await context?.close();
    server.close();
    await Promise.all([profile, cliProfile].map((dir) => fs.rm(dir, { recursive: true, force: true })));
  }
}

async function browserPID(context) {
  const cdp = await context.browser().newBrowserCDPSession();
  try {
    const { processInfo } = await cdp.send("SystemInfo.getProcessInfo");
    const pid = processInfo.find((entry) => entry.type === "browser")?.id;
    assert(Number.isInteger(pid));
    return pid;
  } finally {
    await cdp.detach();
  }
}

async function journals(worker) {
  const state = await worker.evaluate(async () => Object.fromEntries(
    Object.entries(await chrome.storage.local.get()).filter(([key]) => key.startsWith("clavigerPasskeyRegistration:")),
  ));
  assert(Object.values(state).every((entry) => typeof entry === "string" && /^2\.[\w+/=]+\|[\w+/=]+\|[\w+/=]+$/.test(entry)));
  return state;
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
