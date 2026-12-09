import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";

const patch = readFileSync(new URL("../../extensions/legacy-bitwarden/safari-site-save-lease.patch", import.meta.url), "utf8");
const start = patch.indexOf("+function watchSiteSaveHeartbeat(");
const end = patch.indexOf("\n+}", start);
assert.ok(start >= 0 && end > start, "the Safari writer injects a heartbeat into the armed document");
const source = patch.slice(start, end + 3).split("\n").map((line) => line.slice(1)).join("\n");
const script = stripTypeScriptTypes(source + "\nwatchSiteSaveHeartbeat;");

function fixture() {
  let now = 0;
  let acknowledge = true;
  let pagehide;
  const document = { visibilityState: "visible" };
  const messages = [];
  const timers = new Map();
  const watch = runInNewContext(script, {
    Date: { now: () => now },
    document,
    chrome: {
      runtime: {
        async sendMessage(message) {
          messages.push({ ...message });
          return { result: acknowledge };
        },
      },
    },
    window: {
      addEventListener(name, listener) {
        assert.equal(name, "pagehide");
        pagehide = listener;
      },
      setTimeout(callback, delay) {
        const timer = Symbol();
        timers.set(timer, { callback, delay });
        return timer;
      },
      clearTimeout(timer) {
        timers.delete(timer);
      },
    },
  });
  assert.equal(watch("fixture-grant", 90_000), true);
  return {
    document, messages, timers,
    navigate: () => pagehide(),
    revoke: () => { acknowledge = false; },
    async tick() {
      const [[timer, next]] = timers;
      timers.delete(timer);
      now += next.delay;
      await next.callback();
    },
  };
}

const heartbeat = { command: "pilotSiteHeartbeat", nonce: "fixture-grant" };

test("a visible document uses the original deadline and sends only the grant identifier", async () => {
  const page = fixture();
  for (let tick = 0; tick < 9; tick++) await page.tick();
  assert.deepEqual(page.messages, Array(8).fill(heartbeat));
  assert.equal(page.timers.size, 0);
});

test("the armed document skips hidden intervals and stops on navigation", async () => {
  const page = fixture();
  page.document.visibilityState = "hidden";
  await page.tick();
  assert.deepEqual(page.messages, []);
  page.document.visibilityState = "visible";
  await page.tick();
  assert.deepEqual(page.messages, [heartbeat]);
  page.navigate();
  assert.equal(page.timers.size, 0);
});

test("a revoked or missing grant stops the document heartbeat", async () => {
  const page = fixture();
  page.revoke();
  await page.tick();
  assert.deepEqual(page.messages, [heartbeat]);
  assert.equal(page.timers.size, 0);
});
