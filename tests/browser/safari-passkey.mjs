import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkWebAuthn, passkeyFixturePage } from "./firefox-passkey.mjs";

const [probe, extensionPath, fixturePath, tlsKey, assertionPath, tracePath] = process.argv.slice(2);
assert(probe && extensionPath && fixturePath && tlsKey && assertionPath && tracePath,
  "Usage: safari-passkey.mjs <WebKit probe> <writer resources> <fixture config> <fixture TLS key> <assertion resources> <proxy trace>");
const fixture = JSON.parse(await readFile(fixturePath, "utf8"));
const vault = new URL(fixture.url);
assert(vault.protocol === "https:" && vault.hostname === "localhost" && vault.port &&
  fixture.primaryEmail.endsWith("@claviger.invalid"), "A disposable local vault is required.");

let request;
const webKitProfile = process.env.CLAVIGER_SAFARI_PASSKEY_RESTART === "1" ? randomUUID() : null;
const server = createServer({
  key: await readFile(tlsKey),
  cert: await readFile(fixture.leafCertificate || fixture.certificate),
}, (_request, response) => {
  response.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" });
  response.end(passkeyFixturePage.replace('<button id="request">',
    `<button id="request" data-request='${JSON.stringify(request)}'>`));
});

async function interact(resources, origin, title, { allowedId, trial, phase } = {}) {
  request = { ...(trial ?? registrationTrial()), userName: "safari-passkey-user", allowedId, diagnostic: true };
  const profile = resources === extensionPath ? webKitProfile : null;
  const args = [resources, vault.origin, "--fixture-passkey", fixturePath];
  if (profile) args.push(profile);
  const child = spawn(probe, args, {
    env: { ...process.env, CLAVIGER_SAFARI_SITE_ORIGIN: origin, CLAVIGER_SAFARI_PASSKEY_CHOICE: title,
      CLAVIGER_SAFARI_PASSKEY_PHASE: phase || "",
      CLAVIGER_SAFARI_PASSKEY_TEST_FOREIGN_RP: allowedId ? "1" : "0" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  let stdout = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  const [status] = await once(child, "close");
  assert.equal(status, 0, "The packaged Safari extension did not complete the ceremony in the WebKit host.");
  const result = JSON.parse(stdout.trim());
  if (phase === "drop") {
    assert.equal(result.error, "NotAllowedError");
    return { pid: child.pid };
  }
  const { auth, client } = checkWebAuthn(result, request.challenge, origin, allowedId ? "webauthn.get" : "webauthn.create");
  const id = Buffer.from(result.id, "base64").toString("base64url");
  if (allowedId) {
    assert.equal(id, allowedId);
    return { auth, client, signature: Buffer.from(result.proof, "base64") };
  }
  assert.equal(auth[32] & 0x40, 0x40);
  const publicKey = createPublicKey({ key: Buffer.from(result.proof, "base64"), type: "spki", format: "der" });
  assert.equal(publicKey.asymmetricKeyDetails.namedCurve, "prime256v1");
  return { id, publicKey, pid: child.pid };
}

function registrationTrial() {
  return { challenge: randomBytes(32).toString("base64url"), user: randomBytes(24).toString("base64url") };
}

async function fault(name) {
  const reply = await fetch(new URL("/fixture/fault/" + name, vault), { method: "POST" });
  assert.equal(reply.status, 204);
}

async function traceSince(start) {
  return (await readFile(tracePath)).subarray(start).toString("utf8").trim().split("\n")
    .filter(Boolean).map(JSON.parse);
}

const profile = await mkdtemp(join(tmpdir(), "claviger-safari-passkey-"));
const env = {
  ...process.env, BITWARDENCLI_APPDATA_DIR: profile, NODE_EXTRA_CA_CERTS: fixture.certificate,
  CLAVIGER_FIXTURE_PASSWORD: fixture.password,
};
delete env.BW_SESSION;
function bw(...args) {
  try {
    return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
      env, encoding: "utf8", timeout: 45_000, stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    throw new Error(`Official Safari fixture CLI failed during ${args[0]}`);
  }
}

try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = `https://localhost:${server.address().port}`;
  bw("config", "server", vault.origin);
  env.BW_SESSION = bw("login", fixture.primaryEmail, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
  const title = "Claviger Safari login " + randomBytes(6).toString("hex");
  const originalLogin = { username: "safari-fixture", password: "safari-fixture-password",
    uris: [{ uri: origin + "/passkey", match: 3 }] };
  const notes = "Safari fixture note";
  const template = JSON.parse(bw("get", "template", "item"));
  const target = JSON.parse(bw("create", "item", Buffer.from(JSON.stringify({
    ...template, type: 1, name: title, notes, login: originalLogin,
  })).toString("base64")));

  const writeStart = (await stat(tracePath)).size;
  const registered = [];
  for (const [kind, choice] of [["edit", title], ["create", ""]]) {
    const trial = registrationTrial();
    if (webKitProfile) {
      await fault("hold-save-acknowledgements");
      let dropped;
      try {
        dropped = await interact(extensionPath, origin, choice, { trial, phase: "drop" });
      } finally {
        await fault("restore-save-acknowledgements");
      }
      const resumed = await interact(extensionPath, origin, choice, { trial, phase: "resume" });
      assert(Number.isInteger(resumed.pid) && Number.isInteger(dropped.pid) && resumed.pid !== dropped.pid);
      console.log(`Resumed ${kind} in WebKit host PID ${resumed.pid} after closing PID ${dropped.pid}.`);
      registered.push(resumed);
    } else {
      await fault(`lost-${kind}-response`);
      registered.push(await interact(extensionPath, origin, choice, { trial }));
    }
    console.log(`Safari confirmed the ${choice ? "existing login" : "new login"} after a lost reply.`);
  }
  assert.notEqual(registered[0].id, registered[1].id);
  const trace = await traceSince(writeStart);
  for (const [method, route] of [["PATCH", "edit"], ["POST", "create"]]) {
    const lost = trace.filter((row) => row.method === method &&
      row.category === `fixture-${route}-response-lost` && row.status === 200 && !row.delivered);
    if (webKitProfile) assert(lost.length >= 2);
    else assert.equal(lost.length, 1);
    assert.equal(trace.filter((row) => row.method === method &&
      row.category === "vault-record" && row.status === 200 && row.delivered).length, 1);
  }
  bw("sync", "--force");
  const items = JSON.parse(bw("list", "items"));
  const modified = items.find((item) => item.id === target.id);
  assert.equal(modified.notes, notes);
  assert.equal(modified.login.username, originalLogin.username);
  assert.equal(modified.login.password, originalLogin.password);
  for (const [index, key] of registered.entries()) {
    const matching = items.filter((item) => item.login?.fido2Credentials?.some((passkey) =>
      Buffer.from(passkey.credentialId.replaceAll("-", ""), "hex").toString("base64url") === key.id));
    assert.equal(matching.length, 1);
    assert.equal(matching[0].login.fido2Credentials.length, 1);
    if (index === 0) assert.equal(matching[0].id, target.id);
    else assert.equal(matching[0].login.password ?? null, null);
  }
  console.log("The official CLI verified both Safari saves and the existing login fields.");

  const readStart = (await stat(tracePath)).size;
  for (const [index, { id, publicKey }] of registered.entries()) {
    if (!webKitProfile && index === 0) continue;
    const { auth, client, signature } = await interact(assertionPath, origin, index === 0 ? title : "localhost",
      { allowedId: id });
    const digest = createHash("sha256").update(client).digest();
    assert(verify("sha256", Buffer.concat([auth, digest]), publicKey, signature));
    console.log("The relying party verified the recovered Safari passkey.");
  }
  assert((await traceSince(readStart)).every((row) => row.method === "GET" ||
    (row.method === "POST" && ["prelogin", "identity-password", "identity-refresh"].includes(row.category))));
  console.log("The assertion package signed in to the HTTPS fixture and made zero vault writes.");
} finally {
  server.closeAllConnections();
  server.close();
  try {
    if (webKitProfile) {
      const child = spawn(probe, ["--fixture-passkey-cleanup", webKitProfile], { stdio: "inherit" });
      const [status] = await once(child, "close");
      assert.equal(status, 0, "The disposable WebKit profile could not be removed.");
    }
  } finally {
    await rm(profile, { recursive: true, force: true });
  }
}
