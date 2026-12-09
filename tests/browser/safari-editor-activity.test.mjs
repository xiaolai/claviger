import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";

const patch = readFileSync(new URL("../../extensions/legacy-bitwarden/safari-writer.patch", import.meta.url), "utf8");
const identityPatch = patch.split("+++ b/apps/browser/src/pilot/safari-popup-identity.ts\n")[1];
assert.ok(identityPatch, "the writer includes the Safari popup runtime");
const source = identityPatch.split("\ndiff --git ")[0].split("\n")
  .filter((line) => line.startsWith("+")).map((line) => line.slice(1)).join("\n");
const script = stripTypeScriptTypes(source).replace(/^export /gm, "");
const popupUrl = "safari-web-extension://fixture/popup/index.html";

function makePopupRuntime() {
  const listeners = [];
  const kinds = [];
  const intervals = new Map();
  const document = { visibilityState: "visible" };
  let time = 0;
  const chromeRuntime = {
    id: "fixture",
    getURL: () => popupUrl,
    onMessage: { addListener: (listener) => listeners.push(listener) },
  };
  const runtime = runInNewContext(`${script}\n({ keepSafariEditorActive, installSafariPopupReceiver })`, {
    browser: { runtime: { sendMessage: async ({ kind }) => kinds.push(kind) } },
    chrome: { runtime: chromeRuntime },
    Date: { now: () => time },
    document,
    window: {
      setInterval: (callback, delay) => {
        assert.equal(delay, 10_000);
        const handle = Symbol();
        intervals.set(handle, callback);
        return handle;
      },
      clearInterval: (handle) => intervals.delete(handle),
    },
  });
  return {
    runtime, listeners, kinds, intervals, document,
    tick(now) {
      time = now;
      for (const callback of intervals.values()) callback();
    },
  };
}

test("Safari editor activity is visible-only and stops at the edit lease deadline", () => {
  const popup = makePopupRuntime();
  popup.runtime.keepSafariEditorActive();
  popup.tick(10_000);
  popup.document.visibilityState = "hidden";
  popup.tick(20_000);
  popup.document.visibilityState = "visible";
  popup.tick(70_000);
  popup.tick(120_000);
  assert.deepEqual(popup.kinds, ["claviger-edit-heartbeat", "claviger-edit-heartbeat"]);
  assert.equal(popup.intervals.size, 0);
});

test("disposing the Safari editor stops its activity immediately", () => {
  const popup = makePopupRuntime();
  const stop = popup.runtime.keepSafariEditorActive();
  stop();
  popup.tick(10_000);
  assert.equal(popup.intervals.size, 0);
  assert.deepEqual(popup.kinds, []);
});

test("the background acknowledges editor activity only from the extension popup", () => {
  const popup = makePopupRuntime();
  popup.runtime.installSafariPopupReceiver();
  const [listener] = popup.listeners;
  const good = { id: "fixture", url: popupUrl, documentId: "popup-document" };
  const replies = [];
  for (const sender of [
    { ...good, id: "other-extension" },
    { ...good, tab: { id: 1 } },
    { ...good, url: "https://example.invalid/" },
    { ...good, documentId: undefined },
    good,
  ]) {
    listener({ kind: "claviger-edit-heartbeat" }, sender, (reply) => replies.push(reply));
  }
  assert.deepEqual(replies, [true]);
});
