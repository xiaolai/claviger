import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  attachFieldIcon,
  computeFieldIconRect,
  detachAllFieldIcons,
  showSaveOfferToast,
  syncFieldIcons,
} from "../src/content.js";

function createFakeElement(tagName, doc) {
  const listeners = new Map();
  const attrs = new Map();
  const children = [];
  let _value = "";
  const el = {
    tagName: tagName.toUpperCase(),
    ownerDocument: doc,
    parentNode: null,
    children,
    style: {},
    className: "",
    textContent: "",
    type: "",
    isConnected: true,
    shadowMode: null,
    _shadow: null,
    get value() {
      return _value;
    },
    set value(v) {
      _value = String(v ?? "");
    },
    get options() {
      return children.filter((c) => c.tagName === "OPTION");
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
    },
    getAttribute(k) {
      return attrs.get(k) ?? null;
    },
    appendChild(child) {
      child.parentNode = el;
      children.push(child);
      return child;
    },
    append(...nodes) {
      for (const n of nodes) el.appendChild(n);
    },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx >= 0) children.splice(idx, 1);
      child.parentNode = null;
      return child;
    },
    attachShadow(opts) {
      el.shadowMode = opts.mode;
      const root = createFakeElement("#shadow-root", doc);
      el._shadow = root;
      return root;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type, evt = {}) {
      const e = {
        type,
        isTrusted: true,
        preventDefault() {},
        stopPropagation() {},
        ...evt,
      };
      for (const fn of listeners.get(type) || []) {
        fn(e);
      }
      return e;
    },
  };
  return el;
}

function createFakeDocument(inputs = []) {
  const resizeObservers = [];
  class FakeResizeObserver {
    constructor(cb) {
      this.cb = cb;
      this.observed = [];
      this.disconnected = false;
      resizeObservers.push(this);
    }
    observe(target) {
      this.observed.push(target);
    }
    disconnect() {
      this.disconnected = true;
    }
  }

  const doc = {
    body: null,
    documentElement: null,
    defaultView: {
      innerWidth: 1280,
      innerHeight: 800,
      ResizeObserver: FakeResizeObserver,
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" }),
    },
    createElement(tag) {
      return createFakeElement(tag, doc);
    },
    createElementNS(_ns, tag) {
      return createFakeElement(tag, doc);
    },
    contains(el) {
      return Boolean(el?.isConnected);
    },
    querySelectorAll(sel) {
      if (sel === "input") return inputs;
      if (sel === "*") return inputs;
      return [];
    },
    _resizeObservers: resizeObservers,
  };
  doc.body = createFakeElement("body", doc);
  doc.documentElement = doc.body;
  return doc;
}

function createClassifiedInput(doc, overrides = {}) {
  const rect = overrides.rect ?? { top: 100, left: 40, width: 260, height: 36, right: 300, bottom: 136 };
  return {
    tagName: "INPUT",
    type: overrides.type ?? "text",
    name: overrides.name ?? "",
    id: overrides.id ?? "",
    placeholder: overrides.placeholder ?? "",
    autocomplete: overrides.autocomplete ?? "",
    disabled: false,
    readOnly: false,
    isConnected: true,
    style: {},
    ownerDocument: doc,
    getAttribute: (k) => (k === "aria-label" ? overrides.ariaLabel || "" : ""),
    getBoundingClientRect: () => rect,
    ...overrides,
  };
}

describe("MV3 Persistent In-Field Claviger Icon & Save Banner Title/Folder Picker", () => {
  it("computes right-edge trailing icon coordinates and hides tiny or off-viewport inputs", () => {
    const pos = computeFieldIconRect(
      { top: 100, left: 40, width: 260, height: 36, right: 300, bottom: 136 },
      { width: 1280, height: 800 },
    );
    assert.deepEqual(pos, { top: 108, left: 272, size: 20 });

    // Too small
    assert.equal(computeFieldIconRect({ top: 10, left: 10, width: 32, height: 32 }, { width: 1280, height: 800 }), null);
    // Scrolled off-screen above viewport
    assert.equal(computeFieldIconRect({ top: -40, left: 10, width: 200, height: 30, bottom: -10 }, { width: 1280, height: 800 }), null);
  });

  it("attaches closed Shadow-DOM trailing icons to login, OTP, Card, and Identity inputs without mutating input styles", () => {
    detachAllFieldIcons();
    const doc = createFakeDocument();
    const loginPw = createClassifiedInput(doc, { type: "password", autocomplete: "current-password" });
    const otpField = createClassifiedInput(doc, { type: "text", autocomplete: "one-time-code" });
    const ccField = createClassifiedInput(doc, { type: "text", autocomplete: "cc-number" });
    const idField = createClassifiedInput(doc, { type: "text", autocomplete: "postal-code" });
    const searchField = createClassifiedInput(doc, { type: "text", name: "search_query" });

    doc.querySelectorAll = (sel) => (sel === "input" || sel === "*" ? [loginPw, otpField, ccField, idField, searchField] : []);

    const activated = [];
    const count = syncFieldIcons(doc, {
      document: doc,
      skipTopFrameCheck: true,
      skipOriginCheck: true,
      onClick: (el) => activated.push(el),
    });

    assert.equal(count, 4, "should attach trailing icons to login, OTP, card, and identity inputs only");
    assert.equal(doc.body.children.length, 4);

    // Verify closed Shadow DOM, inline SVG, zero external assets, zero input style mutation
    for (const host of doc.body.children) {
      assert.equal(host.tagName, "CLAVIGER-FIELD-ICON");
      assert.equal(host.shadowMode, "closed");
      const [styleEl, btnEl] = host._shadow.children;
      assert.equal(styleEl.tagName, "STYLE");
      assert.doesNotMatch(styleEl.textContent, /https?:\/\//);
      assert.equal(btnEl.tagName, "BUTTON");
      assert.equal(btnEl.children[0].tagName, "SVG");
    }
    assert.deepEqual(loginPw.style, {}, "must never destructively mutate page input inline styles");
    assert.equal(doc._resizeObservers.length, 4, "must observe each input via ResizeObserver");

    // Untrusted click is rejected; trusted click opens dropdown immediately
    const ccEntry = attachFieldIcon(ccField, { document: doc, onClick: (el) => activated.push(el) });
    ccEntry.btn.dispatch("mousedown", { isTrusted: false });
    assert.equal(activated.length, 0);
    ccEntry.btn.dispatch("mousedown", { isTrusted: true });
    assert.deepEqual(activated, [ccField]);

    // Cleanup disconnects ResizeObservers and removes hosts
    detachAllFieldIcons();
    assert.equal(doc.body.children.length, 0);
    assert.ok(doc._resizeObservers.every((ro) => ro.disconnected));
  });

  it("renders Save/Update banner with editable Item Title and Folder picker and commits chosen values", () => {
    const doc = createFakeDocument();
    const committed = [];
    let dismissed = false;

    const ui = showSaveOfferToast(
      {
        offerId: 42,
        mode: "save",
        username: "caesar@rome.example",
        defaultName: "Senate Portal",
        folderId: null,
      },
      [
        { id: "f-personal", name: "Personal" },
        { id: "f-work", name: "Work" },
      ],
      {
        document: doc,
        hostname: "senate.example.com",
        onCommit: (payload) => committed.push(payload),
        onDismiss: () => { dismissed = true; },
      },
    );

    assert.equal(ui.host.shadowMode, "closed");
    assert.equal(ui.titleInput.value, "Senate Portal");
    assert.deepEqual(
      ui.folderSelect.options.map((o) => [o.value, o.textContent]),
      [
        ["", "No Folder"],
        ["f-personal", "Personal"],
        ["f-work", "Work"],
      ],
    );

    // Edit title & select Work folder
    ui.titleInput.value = "Roman Senate Admin";
    ui.folderSelect.value = "f-work";

    // Untrusted click ignored
    ui.saveBtn.dispatch("click", { isTrusted: false });
    assert.equal(committed.length, 0);

    // Trusted click commits edited Title + Folder
    ui.saveBtn.dispatch("click", { isTrusted: true });
    assert.deepEqual(committed, [
      { offerId: 42, name: "Roman Senate Admin", folderId: "f-work" },
    ]);
    assert.equal(dismissed, false);
  });

  it("routes Card/Identity category queries and Save banner Title/Folder commits through background.js over Native Messaging", async () => {
    const bg = await import(`../src/background.js?test_wave2a=${Date.now()}`);
    const sentRpcs = [];
    const listeners = [];
    const prevChrome = globalThis.chrome;

    globalThis.chrome = {
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      runtime: {
        connectNative: () => ({
          onMessage: { addListener: (fn) => listeners.push(fn) },
          onDisconnect: { addListener: () => {} },
          postMessage: (req) => {
            sentRpcs.push(req);
            queueMicrotask(() => {
              let result = {};
              if (req.method === "vault.status") {
                result = {
                  phase: "open",
                  unlocked: true,
                  folders: [
                    { id: "f-fin", name: "Finance" },
                    { id: "f-work", name: "Work" },
                  ],
                };
              } else if (req.method === "vault.search") {
                result = {
                  items: [
                    { id: "card-1", name: "Corporate Visa", brand: "Visa •••• 1111" },
                  ],
                };
              } else if (req.method === "vault.queryOrigin") {
                result = { items: [], folders: [{ id: "f-fin", name: "Finance" }] };
              } else if (req.method === "vault.saveLogin") {
                result = { saved: true, itemId: "item-99" };
              }
              for (const fn of listeners) fn({ id: req.id, ok: true, result });
            });
          },
        }),
      },
    };

    try {
      bg.handleNativeMessage({
        type: "event",
        event: "vault.stateChanged",
        phase: "open",
        unlocked: true,
      });

      const sender = {
        frameId: 0,
        url: "https://checkout.example.com/pay",
        tab: { id: 77, url: "https://checkout.example.com/pay" },
      };

      // 1. Card query routes via vault.search with type:card
      const cardRes = await bg.handleRuntimeMessage({ type: "claviger:queryCategory", category: "card" }, sender);
      assert.equal(cardRes.ok, true);
      assert.equal(cardRes.items.length, 1);
      assert.equal(cardRes.items[0].name, "Corporate Visa");
      const searchRpc = sentRpcs.find((r) => r.method === "vault.search");
      assert.equal(searchRpc.params.query, "type:card");

      // 2. Submit returns folders + Save offer; commit forwards Title + Folder
      const submitRes = await bg.handleRuntimeMessage(
        {
          type: "claviger:reportSubmit",
          capture: {
            origin: "https://checkout.example.com",
            url: "https://checkout.example.com/pay",
            title: "Checkout",
            username: "caesar@example.com",
            password: "new-password-123",
          },
        },
        sender,
      );
      assert.equal(submitRes.ok, true);
      assert.ok(submitRes.offer?.offerId);
      assert.deepEqual(submitRes.folders, [
        { id: "f-fin", name: "Finance" },
        { id: "f-work", name: "Work" },
      ]);

      const commitRes = await bg.handleRuntimeMessage(
        {
          type: "claviger:commitSaveOffer",
          offerId: submitRes.offer.offerId,
          name: "Checkout Account",
          folderId: "f-fin",
        },
        sender,
      );
      assert.equal(commitRes.ok, true);
      const saveRpc = sentRpcs.find((r) => r.method === "vault.saveLogin");
      assert.equal(saveRpc.params.name, "Checkout Account");
      assert.equal(saveRpc.params.folderId, "f-fin");
    } finally {
      bg.handleNativeMessage({
        type: "event",
        event: "vault.stateChanged",
        phase: "locked",
        unlocked: false,
      });
      globalThis.chrome = prevChrome;
    }
  });
});
