import assert from "node:assert/strict";
import test from "node:test";

import {
  InlineAutofillController,
  detectLoginForms,
  fillDetectedForm,
  matchCredentialsForOrigin,
} from "../../extensions/legacy-bitwarden/inline-autofill.ts";

function makeFakeElement(tagName, props = {}) {
  const attrs = new Map();
  const listeners = new Map();
  const children = [];
  let shadowMode = null;
  let closedShadow = null;
  const el = {
    tagName: tagName.toUpperCase(),
    type: props.type ?? "",
    method: props.method ?? "",
    name: props.name ?? "",
    id: props.id ?? "",
    placeholder: props.placeholder ?? "",
    autocomplete: props.autocomplete ?? "",
    value: props.value ?? "",
    disabled: props.disabled ?? false,
    readOnly: props.readOnly ?? false,
    form: props.form ?? null,
    style: {},
    className: "",
    textContent: "",
    parentNode: null,
    isConnected: true,
    children,
    shadowRoot: null,
    dispatchedEvents: [],
    getLastShadowMode: () => shadowMode,
    getClosedShadowForTest: () => closedShadow,
    getBoundingClientRect() {
      return props.rect ?? { left: 100, top: 200, width: 260, height: 36, bottom: 236, right: 360 };
    },
    getAttribute(name) {
      return attrs.get(name) ?? null;
    },
    setAttribute(name, value) {
      attrs.set(name, String(value));
    },
    appendChild(child) {
      child.parentNode = el;
      children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx >= 0) children.splice(idx, 1);
      child.parentNode = null;
      return child;
    },
    attachShadow(init) {
      shadowMode = init?.mode ?? "open";
      const root = makeFakeRoot([]);
      if (shadowMode === "open") {
        el.shadowRoot = root;
      } else {
        closedShadow = root;
        el.shadowRoot = null;
      }
      return root;
    },
    addEventListener(event, fn) {
      const list = listeners.get(event) ?? [];
      list.push(fn);
      listeners.set(event, list);
    },
    dispatchEvent(event) {
      el.dispatchedEvents.push(event.type);
      for (const fn of listeners.get(event.type) ?? []) {
        fn(event);
      }
      return true;
    },
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const c of node.children ?? []) {
          if (selector === "*" || c.tagName.toLowerCase() === selector.toLowerCase()) {
            out.push(c);
          }
          walk(c);
        }
      };
      walk(el);
      return out;
    },
  };
  return el;
}

function makeFakeRoot(initialElements = []) {
  const root = {
    children: [...initialElements],
    appendChild(child) {
      child.parentNode = root;
      root.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = root.children.indexOf(child);
      if (idx >= 0) root.children.splice(idx, 1);
      child.parentNode = null;
      return child;
    },
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const c of node.children ?? []) {
          if (selector === "*" || c.tagName.toLowerCase() === selector.toLowerCase()) {
            out.push(c);
          }
          walk(c);
        }
      };
      walk(root);
      return out;
    },
  };
  return root;
}

function makeFakeDocument(elements, href = "https://app.example.com/login") {
  const body = makeFakeElement("body");
  for (const el of elements) {
    body.appendChild(el);
  }
  return {
    location: { href },
    body,
    createElement(tag) {
      return makeFakeElement(tag);
    },
    querySelectorAll(selector) {
      return body.querySelectorAll(selector);
    },
  };
}

test("detectLoginForms finds standard DOM and open Shadow DOM login fields", () => {
  const form = makeFakeElement("form", { method: "post" });
  const userInput = makeFakeElement("input", { type: "email", autocomplete: "username", form });
  const passInput = makeFakeElement("input", { type: "password", autocomplete: "current-password", form });
  form.appendChild(userInput);
  form.appendChild(passInput);

  const shadowHost = makeFakeElement("div");
  const shadow = shadowHost.attachShadow({ mode: "open" });
  const shadowUser = makeFakeElement("input", { type: "text", name: "username" });
  const shadowPass = makeFakeElement("input", { type: "password" });
  shadow.appendChild(shadowUser);
  shadow.appendChild(shadowPass);

  const doc = makeFakeDocument([form, shadowHost]);
  const detected = detectLoginForms(doc);

  assert.equal(detected.length, 2);
  assert.equal(detected[0].usernameInput, userInput);
  assert.equal(detected[0].passwordInput, passInput);
  assert.equal(detected[1].usernameInput, shadowUser);
  assert.equal(detected[1].passwordInput, shadowPass);
});

test("matchCredentialsForOrigin enforces strict HTTPS origin matching and strips passwords", () => {
  const creds = [
    { id: "1", name: "App", username: "alice", password: "pw1", origin: "https://app.example.com" },
    { id: "2", name: "Other", username: "bob", password: "pw2", origin: "https://other.example.com" },
    { id: "3", name: "Insecure", username: "carol", password: "pw3", origin: "http://app.example.com" },
  ];

  const matched = matchCredentialsForOrigin(creds, "https://app.example.com/signin?next=/home");
  assert.deepEqual(matched.map((c) => c.id), ["1"]);
  assert.equal("password" in matched[0], false, "metadata must not retain password");
  assert.deepEqual(matchCredentialsForOrigin(creds, "http://app.example.com/signin"), []);
});

test("P1 #7 & #8: closed shadow root, metadata-only on focus, trusted click + visible host required, metadata cleared on close", async () => {
  const form = makeFakeElement("form", { method: "post" });
  const userInput = makeFakeElement("input", { type: "email", autocomplete: "username", form });
  const passInput = makeFakeElement("input", { type: "password", autocomplete: "current-password", form });
  form.appendChild(userInput);
  form.appendChild(passInput);
  const doc = makeFakeDocument([form], "https://vault.example.com/login");

  const resolvedCalls = [];
  const controller = new InlineAutofillController(doc, {
    async queryCredentials() {
      return [
        { id: "cred-1", name: "Example Vault", username: "alice@example.com", origin: "https://vault.example.com" },
      ];
    },
    async resolveCredentialSecret(id, origin) {
      resolvedCalls.push({ id, origin });
      return {
        id,
        username: "alice@example.com",
        password: "correct-horse-battery",
        origin,
      };
    },
  });

  // Focus queries metadata ONLY (never resolves password, never auto-fills).
  const matched = await controller.handleFieldFocus(userInput);
  assert.equal(matched.length, 1);
  assert.equal("password" in matched[0], false);
  assert.equal(resolvedCalls.length, 0);
  assert.equal(controller.isDropdownOpen(), true);
  assert.equal(userInput.value, "");
  assert.equal(passInput.value, "");

  // P1 #7: Picker uses closed shadow root (host.shadowRoot === null).
  const host = doc.body.children.find((c) => c.tagName === "CLAVIGER-INLINE-AUTOFILL-HOST");
  assert.ok(host);
  assert.equal(host.getLastShadowMode(), "closed");
  assert.equal(host.shadowRoot, null);

  // P1 #7: Untrusted click MUST be rejected.
  assert.equal(await controller.selectCredential("cred-1", { isTrusted: false }), false);
  assert.equal(resolvedCalls.length, 0);
  assert.equal(passInput.value, "");

  // P1 #7: Hidden host MUST reject clicks even if isTrusted is true.
  host.style.display = "none";
  assert.equal(await controller.selectCredential("cred-1", { isTrusted: true }), false);
  assert.equal(resolvedCalls.length, 0);
  host.style.display = "";

  // Trusted click while visible fetches single secret, fills, and clears cached metadata.
  const filled = await controller.selectCredential("cred-1", { isTrusted: true });
  assert.equal(filled, true);
  assert.equal(resolvedCalls.length, 1);
  assert.equal(userInput.value, "alice@example.com");
  assert.equal(passInput.value, "correct-horse-battery");
  assert.equal(controller.isDropdownOpen(), false);
  assert.equal(controller.getCachedMetadataCountForAudit(), 0);
  assert.deepEqual(userInput.dispatchedEvents, ["input", "change"]);
  assert.deepEqual(passInput.dispatchedEvents, ["input", "change"]);
});

test("P1 #9: handleFormSubmit requires trusted POST submission and strips query/fragment", async () => {
  const getForm = makeFakeElement("form", { method: "get" });
  const getUser = makeFakeElement("input", { type: "email", autocomplete: "username", value: "a@b.com", form: getForm });
  const getPass = makeFakeElement("input", { type: "password", value: "pw", form: getForm });
  getForm.appendChild(getUser);
  getForm.appendChild(getPass);

  const postForm = makeFakeElement("form", { method: "POST" });
  const userInput = makeFakeElement("input", { type: "email", autocomplete: "username", value: "new@example.com", form: postForm });
  const pass1 = makeFakeElement("input", { type: "password", autocomplete: "new-password", value: "S3cure!Pass", form: postForm });
  const pass2 = makeFakeElement("input", { type: "password", autocomplete: "new-password", value: "S3cure!Pass", form: postForm });
  postForm.appendChild(userInput);
  postForm.appendChild(pass1);
  postForm.appendChild(pass2);

  const doc = makeFakeDocument(
    [getForm, postForm],
    "https://signup.example.com/register?token=secret123#step2",
  );

  const captured = [];
  const controller = new InlineAutofillController(doc, {
    async queryCredentials() {
      return [];
    },
    async resolveCredentialSecret() {
      return null;
    },
    reportFormSubmission(cap) {
      captured.push(cap);
    },
  });

  const [detectedGet, detectedPost] = detectLoginForms(doc);

  // Reject GET form even if trusted.
  assert.equal(await controller.handleFormSubmit(detectedGet, { isTrusted: true }), null);
  // Reject untrusted POST submit.
  assert.equal(await controller.handleFormSubmit(detectedPost, { isTrusted: false }), null);

  // Accept trusted POST submit and strip query string & fragment.
  const result = await controller.handleFormSubmit(detectedPost, { isTrusted: true });
  assert.ok(result);
  assert.equal(result.origin, "https://signup.example.com");
  assert.equal(result.url, "https://signup.example.com/register");
  assert.equal(result.username, "new@example.com");
  assert.equal(result.password, "S3cure!Pass");
  assert.equal(result.isSignup, true);
  assert.equal(captured.length, 1);

  assert.equal(
    fillDetectedForm(detectedPost, {
      id: "x",
      username: "u",
      password: "p",
      origin: "https://signup.example.com",
    }),
    true,
  );
});
