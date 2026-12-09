import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";

const patch = readFileSync(new URL("../../extensions/legacy-bitwarden/safari-storage.patch", import.meta.url), "utf8");
const additions = patch.split("\n").filter((line) => line.startsWith("+") && !line.startsWith("+++"))
  .map((line) => line.slice(1)).join("\n");
const implementation = additions.split("\nasync function performTransaction")[0];
assert.match(implementation, /function transact</);
const source = stripTypeScriptTypes(implementation + "\ntransact;");

function storageContext(navigator, performTransaction) {
  return runInNewContext(source, {
    databaseName: "claviger-private-storage-v1",
    navigator,
    performTransaction,
  });
}

function lockManager() {
  const tails = new Map();
  return {
    request(name, task) {
      assert.equal(name, "claviger-private-storage-v1");
      const next = (tails.get(name) ?? Promise.resolve()).then(task);
      tails.set(name, next.catch(() => {}));
      return next;
    },
  };
}

async function expectReadAfterAbortedWrite(transactWrite, transactRead, events) {
  const finished = Promise.withResolvers();
  const started = Promise.withResolvers();
  const failure = new Error("synthetic transaction abort");
  const write = transactWrite("readwrite", async () => {
    events.push("write started");
    started.resolve();
    await finished.promise;
    events.push("write aborted");
    throw failure;
  });
  const rejected = assert.rejects(write, (error) => error === failure);
  await started.promise;
  const read = transactRead("readonly", () => {
    events.push("read started");
    return "fixture";
  });
  await new Promise(setImmediate);
  try {
    assert.deepEqual(events, ["write started"]);
  } finally {
    finished.resolve();
  }
  await rejected;
  assert.equal(await read, "fixture");
  assert.deepEqual(events, ["write started", "write aborted", "read started"]);
}

test("Safari holds one database lock across popup and background contexts until abort completes", async () => {
  const navigator = { locks: lockManager() };
  const perform = (_mode, run) => run();
  await expectReadAfterAbortedWrite(storageContext(navigator, perform), storageContext(navigator, perform), []);
});

test("Safari without Web Locks releases its local queue after an abort", async () => {
  const transact = storageContext({}, (_mode, run) => run());
  await expectReadAfterAbortedWrite(transact, transact, []);
});
