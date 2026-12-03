import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { firefoxDriver } from "./firefox-driver.mjs";

const temporary = await mkdtemp(join(tmpdir(), "claviger-firefox-policy."));
const profile = join(temporary, "profile");
const extension = join(temporary, "extension");
let driver;
let unexpectedRequests = 0;
const outcome = Promise.withResolvers();
const server = createServer(async (request, response) => {
  if (request.method === "POST" && request.url === "/report") {
    let body = "";
    for await (const chunk of request) body += chunk;
    response.writeHead(204).end();
    try { outcome.resolve(JSON.parse(body)); }
    catch (error) { outcome.reject(error); }
    return;
  }
  if (request.url === "/denied") unexpectedRequests++;
  response.writeHead(200).end();
});

try {
  await Promise.all([mkdir(profile), mkdir(extension)]);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  const manifest = {
    manifest_version: 3,
    name: "Claviger fixture policy probe",
    version: "1.0.0",
    browser_specific_settings: {
      gecko: {
        id: "claviger-policy-fixture@claviger.invalid",
        data_collection_permissions: { required: ["none"] },
      },
    },
    permissions: ["storage", "declarativeNetRequest"],
    host_permissions: ["http://127.0.0.1/*"],
    background: { scripts: ["store.js", "probe.js"] },
    content_scripts: [{
      matches: ["http://127.0.0.1/*"],
      js: ["store.js", "content.js"],
    }],
  };
  await Promise.all([
    writeFile(join(extension, "manifest.json"), JSON.stringify(manifest)),
    writeFile(join(extension, "store.js"), `
      globalThis.fixtureStore = () => new Promise((resolve, reject) => {
        const request = indexedDB.open("claviger-fixture-policy", 1);
        request.onupgradeneeded = () => request.result.createObjectStore("capability");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
    `),
    writeFile(join(extension, "content.js"), `
      (async () => {
        const raw = await browser.storage.local.get("fixtureMarker");
        const store = await fixtureStore();
        const indexed = await new Promise((resolve, reject) => {
          const request = store.transaction("capability").objectStore("capability").get("fixtureMarker");
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        });
        store.close();
        await browser.runtime.sendMessage({
          sharedDiskVisibleToContentScript: raw.fixtureMarker === "synthetic",
          originDatabaseVisibleToContentScript: indexed === "synthetic",
        });
      })();
    `),
    writeFile(join(extension, "probe.js"), `
      (async () => {
        const origin = ${JSON.stringify(origin)};
        const result = { trustedLocalStorage: false, ruleInstalled: false, allowedRead: false, deniedRead: false };
        try {
          await browser.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
          result.trustedLocalStorage = true;
        } catch {}
        try {
          const initiator = new URL(browser.runtime.getURL("/")).hostname;
          await browser.declarativeNetRequest.updateSessionRules({
            addRules: [{
              id: 1,
              priority: 1,
              action: { type: "block" },
              condition: {
                initiatorDomains: [initiator],
                resourceTypes: ["xmlhttprequest"],
                urlFilter: "|" + origin + "/denied|",
              },
            }],
          });
          result.ruleInstalled = true;
          result.allowedRead = (await fetch(origin + "/allowed")).ok;
          try { await fetch(origin + "/denied"); }
          catch { result.deniedRead = true; }
        } catch {}
        await browser.storage.local.set({ fixtureMarker: "synthetic" });
        const store = await fixtureStore();
        await new Promise((resolve, reject) => {
          const transaction = store.transaction("capability", "readwrite");
          transaction.objectStore("capability").put("synthetic", "fixtureMarker");
          transaction.oncomplete = resolve;
          transaction.onerror = () => reject(transaction.error);
        });
        store.close();
        const content = new Promise((resolve) => {
          browser.runtime.onMessage.addListener((message, sender) => {
            if (sender.url === origin + "/fixture") resolve(message);
          });
        });
        await browser.tabs.create({ url: origin + "/fixture" });
        await fetch(origin + "/report", {
          method: "POST", body: JSON.stringify({ ...result, ...await content }),
        });
      })();
    `),
  ]);
  driver = await firefoxDriver(profile);
  const { send, session } = driver;
  await send("webExtension.install", { extensionData: { type: "path", path: extension } });
  let timer;
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error("Firefox fixture did not report")), 12_000);
    });
    const report = await Promise.race([outcome.promise, timeout]);
    for (const value of Object.values(report)) assert.equal(typeof value, "boolean");
    console.log(JSON.stringify({ browser: session.capabilities.browserVersion, ...report, unexpectedRequests }));
  } finally {
    clearTimeout(timer);
  }
} finally {
  await driver?.close();
  server.close();
  await rm(temporary, { recursive: true, force: true });
}
