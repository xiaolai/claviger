const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, generateKeyPairSync, randomBytes, randomUUID, verify } = require("node:crypto");
const { readFileSync } = require("node:fs");
const fs = require("node:fs/promises");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { config, fixture, launch, login } = require("./upstream-explicit-fill.cjs");

const fixtureTitle = `Claviger website passkey fixture ${randomUUID().slice(0, 8)}`;
const digest = (data) => createHash("sha256").update(data).digest();

function runOfficialCLI(profile, relyingParty) {
  assert(config.email.endsWith("@claviger.invalid"), "Use an isolated fixture account");
  const environment = {
    ...process.env,
    BITWARDENCLI_APPDATA_DIR: profile,
    NODE_EXTRA_CA_CERTS: fixture.certificate,
    CLAVIGER_FIXTURE_PASSWORD: config.password,
  };
  delete environment.BW_SESSION;
  const cli = (...args) => {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env: environment, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    } catch {
      throw new Error(`Official fixture CLI failed during ${args[0]}`);
    }
  };
  cli("config", "server", fixture.url);
  environment.BW_SESSION = cli("login", config.email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  try {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const privateBytes = privateKey.export({ type: "pkcs8", format: "der" });
    const credentialId = randomUUID();
    const userHandle = randomBytes(32).toString("base64url");
    const login = {
      uris: [{ uri: relyingParty, match: 1 }],
      username: "fixture-passkey-user",
      fido2Credentials: [{
        credentialId, userHandle, keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256",
        keyValue: privateBytes.toString("base64url"), rpId: "localhost", rpName: "Claviger RP fixture",
        userName: "fixture-passkey-user", userDisplayName: "Fixture User",
        counter: "0", discoverable: "true", creationDate: new Date().toISOString(),
      }],
    };
    privateBytes.fill(0);
    const template = JSON.parse(cli("get", "template", "item"));
    const payload = Buffer.from(JSON.stringify({ ...template, type: 1, name: fixtureTitle, login }));
    const created = JSON.parse(cli("create", "item", payload.toString("base64")));
    payload.fill(0);
    cli("sync", "--force");
    const readback = JSON.parse(cli("get", "item", created.id));
    assert.equal(readback.login.fido2Credentials[0].credentialId, credentialId);
    return {
      userHandle, publicKey,
      allowedId: Buffer.from(credentialId.replaceAll("-", ""), "hex").toString("base64url"),
    };
  } finally {
    cli("logout");
  }
}

async function askForAssertion(site, challenge, allowedId, rpId) {
  await site.evaluate(({ challenge, allowedId, rpId }) => {
    const dec = (value) => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
    const enc = (data) => btoa(String.fromCharCode(...new Uint8Array(data)));
    document.querySelector("button").onclick = () => { window.fixtureAssertion = run(); };
    async function run() {
      try {
      const assertion = await navigator.credentials.get({
        mediation: "required",
        publicKey: {
          challenge: dec(challenge), rpId, userVerification: "required", timeout: 20_000,
          allowCredentials: [{ id: dec(allowedId), type: "public-key", transports: ["internal"] }],
        },
      });
      return {
        id: enc(assertion.rawId),
        client: enc(assertion.response.clientDataJSON),
        authenticator: enc(assertion.response.authenticatorData),
        signature: enc(assertion.response.signature),
        user: enc(assertion.response.userHandle),
      };
      } catch (error) {
        return { error: error.name };
      }
    }
  }, { challenge, allowedId, rpId });
  await site.getByRole("button", { name: "Use passkey" }).click();
  return site.evaluate(() => window.fixtureAssertion);
}

function checkAssertion(response, challenge, origin, registered) {
  assert(!response.error, `Expected a WebAuthn assertion. Received ${response.error}.`);
  const client = Buffer.from(response.client, "base64");
  const data = JSON.parse(client);
  const authenticator = Buffer.from(response.authenticator, "base64");
  assert.equal(data.type, "webauthn.get");
  assert.equal(data.origin, origin);
  assert.equal(data.challenge, challenge);
  assert.equal(data.crossOrigin, false);
  assert.equal(Buffer.from(response.id, "base64").toString("base64url"), registered.allowedId);
  assert.equal(Buffer.from(response.user, "base64").toString("base64url"), registered.userHandle);
  assert.deepEqual(authenticator.subarray(0, 32), digest("localhost"));
  assert.equal(authenticator[32] & 0x05, 0x05, "Presence and verification must be signed");
  assert.equal(authenticator.readUInt32BE(33), 0);
  assert(verify("sha256", Buffer.concat([authenticator, digest(client)]), registered.publicKey,
    Buffer.from(response.signature, "base64")), "The RP must verify the assertion under the registered public key");
}

async function run() {
  const port = Number(process.env.CLAVIGER_PASSKEY_RP_PORT || "19421");
  assert(Number.isInteger(port) && port > 1024 && port < 65536);
  const origin = `https://localhost:${port}`;
  assert.notEqual(origin, fixture.url, "Use separate vault and relying-party origins");
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-passkey-browser-"));
  const cliProfile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-passkey-cli-"));
  const trace = process.env.CLAVIGER_PASSKEY_TRACE;
  assert(trace, "Pass the disposable Vaultwarden proxy trace");
  const server = https.createServer({
    cert: readFileSync(fixture.leafCertificate || fixture.certificate),
    key: readFileSync(process.env.CLAVIGER_PASSKEY_TLS_KEY),
  }, (_req, response) => {
    response.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" });
    response.end("<!doctype html><title>Claviger WebAuthn RP fixture</title><button>Use passkey</button>");
  });

  let context;
  try {
    await new Promise((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", resolve));
    const registered = runOfficialCLI(cliProfile, origin);
    console.log("Official CLI read back the encrypted passkey fixture.");
    const traceStart = (await fs.stat(trace)).size;
    context = await launch(profile);
    const worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
    worker.on("console", (entry) => {
      if (entry.text().includes("[Fido2")) console.log(entry.text());
    });
    const id = new URL(worker.url()).host;
    const popup = await login(context, id);
    await popup.getByText(fixtureTitle, { exact: true }).waitFor();
    await worker.evaluate(async () => {
      for (let attempt = 0; attempt < 40; attempt++) {
        const scripts = await chrome.scripting.getRegisteredContentScripts();
        if (scripts.some((entry) => entry.id === "fido2-content-script-registration")) return;
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
      throw new Error("The WebAuthn content scripts did not register.");
    });
    console.log("The installed extension signed in and registered its WebAuthn scripts.");
    const site = await context.newPage();
    await site.goto(origin);
    assert(await site.evaluate(() => isSecureContext));
    const challenge = randomBytes(32).toString("base64url");
    const nextPage = context.waitForEvent("page", { timeout: 12_000 });
    let outcome;
    const assertion = askForAssertion(site, challenge, registered.allowedId, "localhost")
      .then((value) => { outcome = value?.error ?? "assertion"; return value; })
      .catch((error) => ({ error: error.name }));
    const prompt = await nextPage.catch(async (error) => {
      const reports = await worker.evaluate(async () => ({
        auth: await self.bitwardenMain.authService.getAuthStatus(),
        windows: (await chrome.windows.getAll({ populate: true })).map((window) => ({
          type: window.type,
          hasFido2Prompt: window.tabs?.some((tab) => tab.url?.includes("#/fido2")),
        })),
      }));
      throw new Error(`${error.message} (${JSON.stringify({ outcome, ...reports })})`);
    });
    await prompt.locator("app-fido2-cipher-row button").filter({ hasText: fixtureTitle }).click();
    const password = prompt.locator("vault-password-reprompt input[type=password]");
    await password.waitFor();
    const submit = prompt.locator("vault-password-reprompt button[type=submit]");
    await password.fill("incorrect fixture proof");
    await submit.click();
    await prompt.getByText("Invalid master password", { exact: false }).waitFor();
    assert.equal(outcome, undefined, "Incorrect proof must leave the assertion pending");
    await password.fill(config.password);
    await submit.click();

    checkAssertion(await assertion, challenge, origin, registered);
    console.log("RP verified the browser assertion, challenge, origin, user proof flags and signature.");

    const wrong = await askForAssertion(site, randomBytes(32).toString("base64url"), registered.allowedId, "outside.invalid");
    assert.equal(wrong.error, "SecurityError", "A foreign relying party must not receive an assertion");
    console.log("A foreign relying party received no assertion.");

    const entries = (await fs.readFile(trace)).subarray(traceStart).toString("utf8").trim().split("\n")
      .filter(Boolean).map((line) => JSON.parse(line));
    assert(entries.some((entry) => entry.route === "/api/sync" && entry.status === 200));
    const allowed = new Set([
      "GET /api/config",
      "GET /api/accounts/revision-date",
      "GET /api/devices/knowndevice",
      "GET /api/sync",
      "GET /api/sync?excludeDomains=true",
      "POST /identity/accounts/prelogin/password",
      "POST /identity/connect/token",
    ]);
    assert(entries.every((entry) => allowed.has(`${entry.method} ${entry.route}`)),
      "Website passkey use must only send permitted sign-in and sync requests");
    console.log("The extension made no vault mutations.");
  } finally {
    await context?.close();
    server.close();
    await Promise.all([profile, cliProfile].map((directory) => fs.rm(directory, { recursive: true, force: true })));
  }
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
