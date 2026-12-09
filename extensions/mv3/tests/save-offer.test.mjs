import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SAVE_OFFER_TTL_MS, SaveOfferManager } from "../src/save-offer.js";

function createFakeTimers() {
  let now = 1_000_000;
  let nextId = 1;
  const scheduled = new Map();
  return {
    now: () => now,
    setTimeout: (fn, ms) => {
      const id = nextId++;
      scheduled.set(id, { fn, runAt: now + ms });
      return id;
    },
    clearTimeout: (id) => { scheduled.delete(id); },
    advance(ms) {
      now += ms;
      for (const [id, entry] of Array.from(scheduled.entries())) {
        if (entry.runAt <= now) {
          scheduled.delete(id);
          entry.fn();
        }
      }
    },
  };
}

describe("90-second Save / Update offer manager & zeroization", () => {
  it("arms 'save' for new login, strips query/fragment, and zeroizes after 90s TTL", async () => {
    const timers = createFakeTimers();
    const badges = [];
    const mgr = new SaveOfferManager(
      { setBadgeText: (d) => badges.push(d) },
      { timers },
    );

    const summary = await mgr.armFromSubmission(
      7,
      { origin: "https://app.example.com", url: "https://app.example.com/login?next=/home#top", username: "alice", password: "pw1" },
      [],
      { frameId: 0, url: "https://app.example.com/login?next=/home#top", tab: { id: 7 } },
    );

    assert.equal(summary.mode, "save");
    assert.equal(summary.url, "https://app.example.com/login");
    assert.equal(summary.remainingMs, SAVE_OFFER_TTL_MS);
    assert.equal(badges.at(-1).text, "+");

    timers.advance(SAVE_OFFER_TTL_MS);
    assert.equal(mgr.getSummary(7), null);
    assert.equal(badges.at(-1).text, "");
    assert.equal(mgr.lastZeroized.at(-1).zeroized, true);
    assert.equal(mgr.lastZeroized.at(-1).password, "");
  });

  it("detects 'update' on changed password, no-ops on identical password, and correlates Step-1 username", async () => {
    const timers = createFakeTimers();
    const mgr = new SaveOfferManager({ setBadgeText: () => {} }, { timers });
    const existing = [{ id: "item_1", name: "Example", username: "alice@example.com", password: "old-password" }];
    const sender = { frameId: 0, url: "https://accounts.example.com/step2", tab: { id: 9 } };

    // Step-1 email remembered on subdomain
    mgr.rememberStepOneUsername(9, "https://login.example.com/step1", "alice@example.com");

    // Identical password -> silent no-op
    const unchanged = await mgr.armFromSubmission(9, { username: "", password: "old-password" }, existing, sender);
    assert.equal(unchanged, null);

    // Changed password -> arms 'update' using Step-1 username
    const updated = await mgr.armFromSubmission(9, { username: "", password: "new-password" }, existing, sender);
    assert.equal(updated.mode, "update");
    assert.equal(updated.existingItemId, "item_1");
    assert.equal(updated.username, "alice@example.com");

    let calledUpdate = null;
    await mgr.commit(9, {
      createLogin: async () => { throw new Error("should not call createLogin"); },
      updateLoginPassword: async (p) => { calledUpdate = p; return { id: p.itemId }; },
    });
    assert.equal(calledUpdate.password, "new-password");
    assert.equal(mgr.getSummary(9), null);
  });

  it("rejects subframe submissions", async () => {
    const mgr = new SaveOfferManager({ setBadgeText: () => {} });
    const res = await mgr.armFromSubmission(
      5,
      { username: "bob", password: "secret" },
      [],
      { frameId: 2, url: "https://example.com/iframe", tab: { id: 5 } },
    );
    assert.equal(res, null);
  });

  it("commits custom Item Title and Folder overrides and defaults to No Folder when omitted", async () => {
    const timers = createFakeTimers();
    const mgr = new SaveOfferManager({ setBadgeText: () => {} }, { timers });
    const sender = { frameId: 0, url: "https://portal.example.com/signin", tab: { id: 12 } };

    const offer = await mgr.armFromSubmission(
      12,
      { username: "caesar", password: "strong-password", title: "Example Portal" },
      [],
      sender,
    );
    assert.equal(offer.defaultName, "Example Portal");
    assert.equal(offer.folderId, null);

    let savedPayload = null;
    await mgr.commit(
      12,
      {
        createLogin: async (p) => { savedPayload = p; return { saved: true, id: "new-1" }; },
        updateLoginPassword: async () => { throw new Error("unexpected update"); },
      },
      offer.offerId,
      { name: "Work Portal", folderId: "folder-work-1" },
    );
    assert.equal(savedPayload.name, "Work Portal");
    assert.equal(savedPayload.folderId, "folder-work-1");
    assert.equal(mgr.lastZeroized.at(-1).defaultName, "");
    assert.equal(mgr.lastZeroized.at(-1).folderId, null);

    // No Folder (empty string) omits folderId cleanly
    const offer2 = await mgr.armFromSubmission(
      12,
      { username: "caesar2", password: "strong-password-2" },
      [],
      sender,
    );
    let savedNoFolder = null;
    await mgr.commit(
      12,
      {
        createLogin: async (p) => { savedNoFolder = p; return { saved: true, id: "new-2" }; },
        updateLoginPassword: async () => { throw new Error("unexpected update"); },
      },
      offer2.offerId,
      { name: "Personal Portal", folderId: "" },
    );
    assert.equal(savedNoFolder.name, "Personal Portal");
    assert.equal("folderId" in savedNoFolder, false);
  });
});
