import assert from "node:assert/strict";
import test from "node:test";

import {
  PREARMED_SAVE_TTL_MS,
  PreArmedSaveOfferManager,
} from "../../extensions/legacy-bitwarden/prearmed-save-offer.ts";
import { buildSaveOfferBannerViewModel } from "../../extensions/legacy-bitwarden/popup-save-offer-banner.ts";

function makeFakeClock() {
  let now = 1_000_000;
  let nextId = 1;
  const timers = new Map();
  return {
    now: () => now,
    setTimeout(callback, delayMs) {
      const id = nextId++;
      timers.set(id, { callback, runAt: now + delayMs });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    advance(ms) {
      now += ms;
      for (const [id, entry] of Array.from(timers.entries())) {
        if (entry.runAt <= now) {
          timers.delete(id);
          entry.callback();
        }
      }
    },
    pendingCount: () => timers.size,
  };
}

function makeBadgeSpy() {
  const texts = [];
  const colors = [];
  return {
    texts,
    colors,
    setBadgeText(details) {
      texts.push({ ...details });
    },
    setBadgeBackgroundColor(details) {
      colors.push({ ...details });
    },
  };
}

function topFrameSender(tabId, url) {
  return { frameId: 0, url, tab: { id: tabId, url } };
}

test("arms 90s save offer for new credentials, sets badge, strips query, and saves + zeroizes on click", async () => {
  const clock = makeFakeClock();
  const badge = makeBadgeSpy();
  const mgr = new PreArmedSaveOfferManager(badge, { timers: clock });

  const summary = await mgr.armFromSubmission(
    42,
    {
      origin: "https://app.example.com",
      url: "https://app.example.com/signup?invite=secret#frag",
      username: "alice@example.com",
      password: "NewPassword!123",
      isSignup: true,
    },
    [],
    topFrameSender(42, "https://app.example.com/signup?invite=secret#frag"),
  );

  assert.ok(summary);
  assert.equal(summary.mode, "save");
  assert.equal(summary.url, "https://app.example.com/signup");
  assert.equal(summary.remainingMs, PREARMED_SAVE_TTL_MS);
  assert.equal("password" in summary, false, "popup summary must never expose raw password");
  assert.deepEqual(badge.texts.at(-1), { tabId: 42, text: "+" });

  const vm = buildSaveOfferBannerViewModel(mgr.getPopupOfferSummary(42));
  assert.equal(vm.visible, true);
  assert.equal(vm.primaryLabel, "Save to Claviger");
  assert.equal(vm.dismissLabel, "Dismiss");

  const created = [];
  const res = await mgr.saveOffer(42, {
    async createLogin(entry) {
      created.push(entry);
      return { id: "new-item-1" };
    },
    async updateLoginPassword() {
      throw new Error("should not call update");
    },
  });

  assert.deepEqual(res, { saved: true, mode: "save", id: "new-item-1" });
  assert.equal(created.length, 1);
  assert.equal(created[0].url, "https://app.example.com/signup");
  assert.equal(created[0].password, "NewPassword!123");
  assert.equal(mgr.hasPendingOffer(42), false);
  assert.deepEqual(badge.texts.at(-1), { tabId: 42, text: "" });
  assert.equal(clock.pendingCount(), 0);

  const zeroized = mgr.getLastZeroizedSnapshotForAudit();
  assert.equal(zeroized.length, 1);
  assert.deepEqual(zeroized[0], { password: "", username: "", zeroized: true });
});

test("P1 #9: rejects subframes, origin mismatches, and tabId mismatches from sender", async () => {
  const clock = makeFakeClock();
  const badge = makeBadgeSpy();
  const mgr = new PreArmedSaveOfferManager(badge, { timers: clock });

  const capture = {
    origin: "https://bank.example.com",
    url: "https://bank.example.com/login",
    username: "alice",
    password: "SecretPassword",
    isSignup: false,
  };

  // Subframe sender (frameId !== 0) rejected
  assert.equal(
    await mgr.armFromSubmission(5, capture, [], {
      frameId: 2,
      url: "https://bank.example.com/login",
      tab: { id: 5, url: "https://bank.example.com/login" },
    }),
    null,
  );

  // Origin mismatch (spoofed capture.origin vs trusted sender.url) rejected
  assert.equal(
    await mgr.armFromSubmission(
      5,
      capture,
      [],
      topFrameSender(5, "https://evil.example.com/phish"),
    ),
    null,
  );

  // Tab ID mismatch rejected
  assert.equal(
    await mgr.armFromSubmission(
      5,
      capture,
      [],
      topFrameSender(99, "https://bank.example.com/login"),
    ),
    null,
  );

  assert.equal(badge.texts.length, 0);
  assert.equal(mgr.hasPendingOffer(5), false);
});

test("arms update offer for changed password, ignores unchanged credentials", async () => {
  const clock = makeFakeClock();
  const badge = makeBadgeSpy();
  const mgr = new PreArmedSaveOfferManager(badge, { timers: clock });

  const existing = [
    {
      id: "item-99",
      name: "Example App",
      username: "alice@example.com",
      password: "OldPassword!1",
      origin: "https://app.example.com",
    },
  ];
  const sender = topFrameSender(7, "https://app.example.com/login");

  // Unchanged password -> no-op
  const unchanged = await mgr.armFromSubmission(
    7,
    {
      origin: "https://app.example.com",
      url: "https://app.example.com/login",
      username: "alice@example.com",
      password: "OldPassword!1",
      isSignup: false,
    },
    existing,
    sender,
  );
  assert.equal(unchanged, null);
  assert.equal(badge.texts.length, 0);

  // Changed password -> arms update offer
  const summary = await mgr.armFromSubmission(
    7,
    {
      origin: "https://app.example.com",
      url: "https://app.example.com/login",
      username: "alice@example.com",
      password: "UpdatedPassword!2",
      isSignup: false,
    },
    existing,
    sender,
  );
  assert.ok(summary);
  assert.equal(summary.mode, "update");
  assert.equal(summary.existingItemId, "item-99");
  assert.deepEqual(badge.texts.at(-1), { tabId: 7, text: "1" });

  const vm = buildSaveOfferBannerViewModel(summary);
  assert.equal(vm.primaryLabel, "Update in Claviger");

  const updated = [];
  const res = await mgr.saveOffer(7, {
    async createLogin() {
      throw new Error("should not call create");
    },
    async updateLoginPassword(entry) {
      updated.push(entry);
      return { id: entry.itemId };
    },
  });
  assert.deepEqual(res, { saved: true, mode: "update", id: "item-99" });
  assert.equal(updated[0].password, "UpdatedPassword!2");
  assert.equal(mgr.hasPendingOffer(7), false);
});

test("dismissing an offer immediately clears badge and zeroizes credential", async () => {
  const clock = makeFakeClock();
  const badge = makeBadgeSpy();
  const mgr = new PreArmedSaveOfferManager(badge, { timers: clock });

  await mgr.armFromSubmission(
    11,
    {
      origin: "https://site.example.com",
      url: "https://site.example.com/login",
      username: "bob",
      password: "SecretPassword",
      isSignup: false,
    },
    [],
    topFrameSender(11, "https://site.example.com/login"),
  );

  assert.equal(await mgr.dismissOffer(11), true);
  assert.equal(mgr.hasPendingOffer(11), false);
  assert.deepEqual(badge.texts.at(-1), { tabId: 11, text: "" });
  assert.deepEqual(mgr.getLastZeroizedSnapshotForAudit().at(-1), {
    password: "",
    username: "",
    zeroized: true,
  });
});

test("pending offer automatically expires and zeroizes after 90 seconds", async () => {
  const clock = makeFakeClock();
  const badge = makeBadgeSpy();
  const mgr = new PreArmedSaveOfferManager(badge, { timers: clock });

  await mgr.armFromSubmission(
    21,
    {
      origin: "https://bank.example.com",
      url: "https://bank.example.com/login",
      username: "carol",
      password: "VerySecretPassword",
      isSignup: false,
    },
    [],
    topFrameSender(21, "https://bank.example.com/login"),
  );

  // Still alive at 89 seconds
  clock.advance(89_000);
  const mid = mgr.getPopupOfferSummary(21);
  assert.ok(mid);
  assert.equal(mid.remainingMs, 1_000);

  // Expires and zeroizes at 90 seconds
  clock.advance(1_000);
  assert.equal(mgr.getPopupOfferSummary(21), null);
  assert.equal(mgr.hasPendingOffer(21), false);
  assert.deepEqual(badge.texts.at(-1), { tabId: 21, text: "" });
  assert.deepEqual(mgr.getLastZeroizedSnapshotForAudit().at(-1), {
    password: "",
    username: "",
    zeroized: true,
  });
});

test("vault lock and cross-origin navigation immediately clear and zeroize offers", async () => {
  const clock = makeFakeClock();
  const badge = makeBadgeSpy();
  const mgr = new PreArmedSaveOfferManager(badge, { timers: clock });

  await mgr.armFromSubmission(
    30,
    {
      origin: "https://one.example.com",
      url: "https://one.example.com/login",
      username: "u1",
      password: "p1",
      isSignup: false,
    },
    [],
    topFrameSender(30, "https://one.example.com/login"),
  );

  // Same-origin navigation keeps offer alive
  await mgr.onTabNavigated(30, "https://one.example.com/dashboard");
  assert.equal(mgr.hasPendingOffer(30), true);

  // Cross-origin navigation clears and zeroizes
  await mgr.onTabNavigated(30, "https://two.example.com/");
  assert.equal(mgr.hasPendingOffer(30), false);

  await mgr.armFromSubmission(
    31,
    {
      origin: "https://three.example.com",
      url: "https://three.example.com/login",
      username: "u3",
      password: "p3",
      isSignup: false,
    },
    [],
    topFrameSender(31, "https://three.example.com/login"),
  );
  await mgr.onVaultLocked();
  assert.equal(mgr.hasPendingOffer(31), false);
});
