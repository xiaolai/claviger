import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";
import { mkdir, readFile, stat } from "node:fs/promises";
import { createServer } from "node:https";
import { join } from "node:path";

export const passkeyFixturePage = `<!doctype html><title>Claviger passkey fixture</title>
<button id="request">Request passkey</button><pre id="result"></pre>
<script>
const button = document.querySelector("#request");
button.addEventListener("click", async () => {
  const status = document.querySelector("#result");
  const { challenge, user, userName, allowedId, rpId, diagnostic } = JSON.parse(button.dataset.request);
  const decode = (value) => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
  try {
    const common = { challenge: decode(challenge), timeout: 40_000 };
    const credential = allowedId
      ? await navigator.credentials.get({ mediation: "required", publicKey: {
        ...common, rpId: rpId || location.hostname, userVerification: "required",
        allowCredentials: [{ id: decode(allowedId), type: "public-key", transports: ["internal"] }],
      } })
      : await navigator.credentials.create({ publicKey: {
        ...common, rp: { id: location.hostname, name: "Claviger passkey fixture" },
        user: { id: decode(user), name: userName || "firefox-passkey-user", displayName: "Claviger Fixture" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
      } });
    const response = credential.response;
    status.textContent = JSON.stringify({
      id: encode(credential.rawId), client: encode(response.clientDataJSON),
      auth: encode(allowedId ? response.authenticatorData : response.getAuthenticatorData()),
      proof: encode(allowedId ? response.signature : response.getPublicKey()),
    });
  } catch (error) {
    status.textContent = JSON.stringify({ error: error.name, message: diagnostic ? error.message : undefined });
  }
});
</script>`;

const digest = (data) => createHash("sha256").update(data).digest();

export function checkWebAuthn(result, challenge, origin, type) {
  assert(result && !result.error, `The fixture website received ${result?.error ?? "no credential"}.`);
  const client = Buffer.from(result.client, "base64");
  const auth = Buffer.from(result.auth, "base64");
  const data = JSON.parse(client);
  assert.equal(data.type, type);
  assert.equal(data.origin, origin);
  assert.equal(data.challenge, challenge);
  assert.equal(data.crossOrigin, false);
  assert.deepEqual(auth.subarray(0, 32), digest("localhost"));
  assert.equal(auth[32] & 0x05, 0x05);
  assert.equal(auth.readUInt32BE(33), 0);
  return { client, auth };
}

export async function qualifyFirefoxPasskey({ config, endpoint, evaluate, request, sessionPath, waitFor, profile, write, restart }) {
  const take = (method, suffix, body) => request(method, sessionPath() + suffix, body);
  const select = (handle) => take("POST", "/window", { handle });
  const handles = () => take("GET", "/window/handles");
  async function click(selector) {
    const element = await take("POST", "/element", { using: "css selector", value: selector });
    await take("POST", `/element/${element["element-6066-11e4-a52e-4f735466cecf"]}/click`, {});
  }
  const passkeyTrace = process.env.CLAVIGER_PASSKEY_TRACE;
  assert(passkeyTrace && process.env.CLAVIGER_PASSKEY_TLS_KEY && process.env.NODE_EXTRA_CA_CERTS);
  const port = Number(process.env.CLAVIGER_PASSKEY_RP_PORT || "19426");
  assert(Number.isInteger(port) && port > 1024 && port < 65536);
  const siteOrigin = `https://localhost:${port}`;
  assert.notEqual(siteOrigin, endpoint.origin);
  const server = createServer({
    key: await readFile(process.env.CLAVIGER_PASSKEY_TLS_KEY),
    cert: await readFile(config.leafCertificate || config.certificate),
  }, (_request, response) => {
    response.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" });
    response.end(passkeyFixturePage);
  });
  const cliProfile = join(profile, "passkey-cli");
  await mkdir(cliProfile, { mode: 0o700 });
  const env = {
    ...process.env, BITWARDENCLI_APPDATA_DIR: cliProfile,
    NODE_EXTRA_CA_CERTS: config.certificate, CLAVIGER_FIXTURE_PASSWORD: config.password,
  };
  delete env.BW_SESSION;
  function bw(...args) {
    try {
      return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
        env, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    } catch {
      throw new Error(`Official Firefox fixture CLI failed during ${args[0]}`);
    }
  }

  await new Promise((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", resolve));
  try {
    bw("config", "server", endpoint.origin);
    env.BW_SESSION = bw("login", config.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    let target;
    const title = "Claviger Firefox passkey append " + randomUUID().slice(0, 8);
    if (write) {
      const template = JSON.parse(bw("get", "template", "item"));
      target = JSON.parse(bw("create", "item", Buffer.from(JSON.stringify({
        ...template, type: 1, name: title, notes: "Firefox fixture note",
        login: { username: "firefox-fixture", password: "firefox-fixture-password",
          uris: [{ uri: siteOrigin + "/", match: 3 }] },
      })).toString("base64")));
    }
    const traceStart = (await stat(passkeyTrace)).size;
    async function openSite() {
      await waitFor("Registered Firefox WebAuthn content script", () => evaluate(async () =>
        (await chrome.scripting.getRegisteredContentScripts()).some((script) =>
          script.id === "fido2-content-script-registration"),
      ));
      const { handle } = await take("POST", "/window/new", { type: "tab" });
      await select(handle);
      await take("POST", "/url", { url: siteOrigin });
      assert(await evaluate(() => isSecureContext));
      return handle;
    }
    let site = await openSite();
    console.log("Firefox opened the isolated HTTPS relying party with the installed XPI.");

    async function interact(params, name, wrongProof, resume = false) {
      await select(site);
      const before = await handles();
      await evaluate((data) => {
        document.querySelector("#result").textContent = "";
        document.querySelector("#request").dataset.request = JSON.stringify(data);
      }, params);
      await click("#request");
      let popup;
      await waitFor("Firefox passkey popout", async () => {
        popup = (await handles()).find((handle) => !before.includes(handle));
        if (popup) return true;
        const result = await evaluate(() => document.querySelector("#result").textContent);
        if (result) throw Error(`The website returned before a confirmation window opened: ${result}`);
        return false;
      });
      await select(popup);
      await waitFor("Firefox passkey confirmation action", () => evaluate(({ label, resume }) => {
        const rows = label ? "app-fido2-cipher-row button" : "app-fido2 button";
        const controls = [...document.querySelectorAll(rows)];
        const choice = controls.find((button) => button.getClientRects().length && !button.disabled &&
          (label ? button.textContent.includes(label) : resume ? button.textContent.trim() === "Resume passkey save" :
            /^(New|Save passkey as new login)$/.test(button.textContent.trim())));
        if (!choice) return false;
        choice.id = "claviger-fixture-choice";
        return true;
      }, { label: name, resume }));
      await click("#claviger-fixture-choice");
      async function prove(value) {
        await waitFor("Firefox passkey master-password proof", () => evaluate((password) => {
          const dialog = document.querySelector("vault-password-reprompt");
          const input = dialog?.querySelector("input[type=password]");
          if (!input) return false;
          input.value = password;
          input.dispatchEvent(new Event("input", { bubbles: true }));
          return true;
        }, value));
        await click('vault-password-reprompt button[type="submit"]');
      }
      if (wrongProof) {
        await prove("incorrect fixture password");
        await waitFor("Firefox wrong proof refusal", () => evaluate(() =>
          document.body.textContent.includes("Invalid master password")));
      }
      await prove(config.password);
      await select(site);
      let outcome;
      await waitFor("Website passkey result", async () => {
        const status = await evaluate(() => document.querySelector("#result").textContent);
        if (status) outcome = JSON.parse(status);
        return !!outcome;
      });
      return outcome;
    }

    if (!write) {
      bw("sync", "--force");
      const items = JSON.parse(bw("list", "items"));
      const stored = items.filter((item) => item.name === "localhost" && !item.login?.password)
        .flatMap((item) => item.login?.fido2Credentials ?? [])
        .find((credential) => credential.rpId === "localhost" && credential.userName === "firefox-passkey-user");
      assert(stored, "Register a disposable Firefox passkey before testing the read-only package");
      const id = Buffer.from(stored.credentialId.replaceAll("-", ""), "hex").toString("base64url");
      const privateBytes = Buffer.from(stored.keyValue, "base64url");
      const publicKey = createPublicKey(createPrivateKey({ key: privateBytes, format: "der", type: "pkcs8" }));
      privateBytes.fill(0);
      const challenge = randomBytes(32).toString("base64url");
      const result = await interact({ challenge, allowedId: id }, "localhost", true);
      const { auth, client } = checkWebAuthn(result, challenge, siteOrigin, "webauthn.get");
      assert.equal(Buffer.from(result.id, "base64").toString("base64url"), id);
      assert(verify("sha256", Buffer.concat([auth, digest(client)]), publicKey, Buffer.from(result.proof, "base64")));

      await select(site);
      const before = await handles();
      await evaluate((params) => {
        document.querySelector("#result").textContent = "";
        document.querySelector("#request").dataset.request = JSON.stringify(params);
      }, { challenge: randomBytes(32).toString("base64url"), allowedId: id, rpId: "outside.invalid" });
      await click("#request");
      let refusal;
      await waitFor("A foreign relying party is refused", async () => {
        const result = await evaluate(() => document.querySelector("#result").textContent);
        if (result) refusal = JSON.parse(result);
        return !!refusal;
      });
      assert.deepEqual(refusal, { error: "SecurityError" });
      assert.deepEqual((await handles()).sort(), before.sort());
      const traffic = (await readFile(passkeyTrace)).subarray(traceStart).toString("utf8")
        .trim().split("\n").filter(Boolean).map(JSON.parse);
      assert(traffic.every((entry) => entry.method === "GET" ||
        (entry.method === "POST" && ["prelogin", "identity-password", "identity-refresh"].includes(entry.category))));
      console.log("The read-only Firefox XPI verified the stored passkey, refused a foreign relying party, and made zero vault writes.");
      return;
    }

    const registered = [];
    for (const [kind, name] of [["edit", title], ["create", null]]) {
      const fault = restart ? "hold-save-acknowledgements" : `lost-${kind}-response`;
      assert.equal((await fetch(new URL("/fixture/fault/" + fault, endpoint), { method: "POST" })).status, 204);
      const challenge = randomBytes(32).toString("base64url");
      const params = { challenge, user: randomBytes(24).toString("base64url") };
      let result = await interact(params, name, Boolean(name) && !restart);
      if (restart) {
        assert.equal((await fetch(new URL("/fixture/fault/restore-save-acknowledgements", endpoint), { method: "POST" })).status, 204);
        assert.equal(result.error, "NotAllowedError");
        const { before, after } = await restart();
        site = await openSite();
        result = await interact(params, null, true, true);
        console.log(`Resumed ${kind} on browser PID ${after} after closing PID ${before}.`);
      }
      const { auth } = checkWebAuthn(result, challenge, siteOrigin, "webauthn.create");
      assert.equal(auth[32] & 0x40, 0x40);
      registered.push({
        id: Buffer.from(result.id, "base64").toString("base64url"),
        publicKey: createPublicKey({ key: Buffer.from(result.proof, "base64"), type: "spki", format: "der" }),
      });
      console.log(`Firefox confirmed the ${name ? "existing login" : "new login"} after a lost reply.`);
    }

    const trace = (await readFile(passkeyTrace)).subarray(traceStart).toString("utf8").trim().split("\n").map(JSON.parse);
    for (const [method, route] of [["PATCH", "edit"], ["POST", "create"]]) {
      const dropped = trace.filter((row) => row.method === method &&
        row.category === `fixture-${route}-response-lost` && row.status === 200 && !row.delivered);
      if (restart) assert(dropped.length >= 2);
      else assert.equal(dropped.length, 1);
      assert.equal(trace.filter((row) => row.method === method &&
        row.category === "vault-record" && row.status === 200 && row.delivered).length, 1);
    }
    bw("sync", "--force");
    const items = JSON.parse(bw("list", "items"));
    const original = items.find((item) => item.id === target.id);
    assert.equal(original.login.username, "firefox-fixture");
    assert.equal(original.login.password, "firefox-fixture-password");
    assert.equal(original.notes, "Firefox fixture note");
    for (const [index, registeredKey] of registered.entries()) {
      const matching = items.filter((item) => item.login?.fido2Credentials?.some((passkey) =>
        Buffer.from(passkey.credentialId.replaceAll("-", ""), "hex").toString("base64url") === registeredKey.id));
      assert.equal(matching.length, 1);
      assert.equal(matching[0].login.fido2Credentials.length, 1);
      if (index === 0) assert.equal(matching[0].id, original.id);
      else assert.equal(matching[0].login.password ?? null, null);
    }
    console.log("Official CLI decrypted exactly one new item passkey per Firefox registration.");

    for (const [index, { id, publicKey }] of registered.entries()) {
      if (!restart && index === 0) continue;
      const challenge = randomBytes(32).toString("base64url");
      const result = await interact({ challenge, allowedId: id }, index === 0 ? title : "localhost", false);
      const { auth, client } = checkWebAuthn(result, challenge, siteOrigin, "webauthn.get");
      assert.equal(Buffer.from(result.id, "base64").toString("base64url"), id);
      assert(verify("sha256", Buffer.concat([auth, digest(client)]), publicKey, Buffer.from(result.proof, "base64")));
      console.log("The relying party verified authentication with the Firefox-registered public key.");
    }
  } finally {
    if (env.BW_SESSION) bw("logout");
    await new Promise((resolve) => server.close(resolve));
  }
}
