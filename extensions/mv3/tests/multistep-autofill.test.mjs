import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  classifyInput,
  detectStepState,
  fillCredentialFields,
  fillOtpFields,
  findBestLoginTarget,
  findFormPair,
  findOtpInputGroup,
  normalizeHintText,
} from "../src/dom-autofill.js";

function makeMockInput(overrides = {}) {
  let internalValue = overrides.value ?? "";
  let protoSetterCalled = false;
  const dispatched = [];
  const trackerValues = [];
  const attrs = { ...(overrides.attrs || {}) };
  if (overrides.ariaLabel) attrs["aria-label"] = overrides.ariaLabel;
  if (overrides.role) attrs["role"] = overrides.role;
  if (overrides.maxlength !== undefined) attrs["maxlength"] = String(overrides.maxlength);
  if (overrides.inputmode) attrs["inputmode"] = overrides.inputmode;
  if (overrides.pattern) attrs["pattern"] = overrides.pattern;

  class FakeHTMLInputElement {}
  Object.defineProperty(FakeHTMLInputElement.prototype, "value", {
    get() { return internalValue; },
    set(v) {
      protoSetterCalled = true;
      internalValue = String(v);
    },
    configurable: true,
  });

  const input = Object.create(FakeHTMLInputElement.prototype);
  Object.assign(input, {
    tagName: "INPUT",
    type: "text",
    name: "",
    id: "",
    placeholder: "",
    autocomplete: "",
    maxLength: overrides.maxLength ?? (overrides.maxlength ? Number(overrides.maxlength) : -1),
    inputMode: overrides.inputMode ?? overrides.inputmode ?? "",
    pattern: overrides.pattern ?? "",
    disabled: false,
    readOnly: false,
    isConnected: true,
    form: null,
    parentElement: null,
    _valueTracker: { setValue: (v) => trackerValues.push(v) },
    focus: () => {},
    getAttribute: (attr) => (attr in attrs ? attrs[attr] : ""),
    getBoundingClientRect: () => overrides.rect ?? { width: 220, height: 34, top: 10, left: 10, bottom: 44 },
    dispatchEvent: (evt) => { dispatched.push(evt); return true; },
    ownerDocument: overrides.ownerDocument ?? {
      getElementById: () => null,
      defaultView: {
        HTMLInputElement: FakeHTMLInputElement,
        getComputedStyle: () => overrides.style ?? { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" },
        Event: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
        InputEvent: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
        KeyboardEvent: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
      },
    },
    ...overrides,
  });

  return {
    input,
    get protoSetterCalled() { return protoSetterCalled; },
    dispatched,
    trackerValues,
  };
}

describe("1Password-grade DOM classifier, name.com searchbox exclusion, Shadow DOM & 6-box OTP", () => {
  it("excludes name.com searchbox and targets acct_name + password via findBestLoginTarget", () => {
    const searchbox = makeMockInput({
      id: "n-input-v-0-0-0",
      type: "text",
      role: "searchbox",
      placeholder: "Find a domain",
      ariaLabel: "Search domains",
    });
    const acctName = makeMockInput({
      id: "n-input-v-0-2-0",
      type: "text",
      name: "acct_name",
      autocomplete: "username",
    });
    const password = makeMockInput({
      id: "n-input-v-0-2-1",
      type: "password",
      name: "password",
      autocomplete: "current-password",
    });

    const loginForm = {
      id: "login-form",
      querySelectorAll: (sel) => {
        if (sel.includes("input")) return [acctName.input, password.input];
        return [];
      },
    };
    acctName.input.form = loginForm;
    password.input.form = loginForm;

    const fakeDoc = {
      querySelectorAll: (sel) => {
        if (sel === "*") return [searchbox.input, loginForm, acctName.input, password.input];
        return [searchbox.input, acctName.input, password.input];
      },
    };

    assert.equal(classifyInput(searchbox.input), null);
    assert.equal(classifyInput(acctName.input), "usernameStep");
    assert.equal(classifyInput(password.input), "loginPassword");

    const best = findBestLoginTarget(fakeDoc, null);
    assert.equal(best, password.input, "must skip searchbox and select login form input");

    const res = fillCredentialFields(best, { username: "caesar@name.example", password: "xiii-password!" });
    assert.equal(res.filledUsername, true);
    assert.equal(res.filledPassword, true);
    assert.equal(searchbox.input.value, "");
    assert.equal(acctName.input.value, "caesar@name.example");
    assert.equal(password.input.value, "xiii-password!");
    assert.equal(acctName.protoSetterCalled, true);
    assert.equal(password.protoSetterCalled, true);
    assert.deepEqual(acctName.dispatched.map((e) => e.type), ["input", "change"]);
    assert.deepEqual(password.dispatched.map((e) => e.type), ["input", "change"]);
  });

  it("splits snake_case and camelCase hints, reads aria-describedby/data-testid, and detects Step-1 email login", () => {
    assert.equal(classifyInput(makeMockInput({ name: "acct_name" }).input), "usernameStep");
    assert.equal(classifyInput(makeMockInput({ name: "userNameLogin" }).input), "usernameStep");
    assert.equal(classifyInput(makeMockInput({ id: "loginId" }).input), "usernameStep");
    assert.equal(classifyInput(makeMockInput({ name: "otp_code" }).input), "totpOtp");
    assert.equal(classifyInput(makeMockInput({ name: "totpCode" }).input), "totpOtp");
    assert.equal(classifyInput(makeMockInput({ name: "twoFactorCode" }).input), "totpOtp");
    assert.equal(classifyInput(makeMockInput({ name: "mfa_token" }).input), "totpOtp");

    const describedInput = makeMockInput({
      attrs: { "aria-describedby": "otp-help", "data-testid": "mfa-input" },
      ownerDocument: {
        getElementById: (id) => (id === "otp-help" ? { textContent: "Enter authenticator code" } : null),
        defaultView: {
          getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" }),
        },
      },
    }).input;
    assert.match(normalizeHintText(describedInput), /authenticator/);
    assert.equal(classifyInput(describedInput), "totpOtp");

    // Step-1 login form with autocomplete="email" + "Continue" CTA must be usernameStep (NOT Identity email)
    const step1Email = makeMockInput({ type: "email", autocomplete: "email" }).input;
    const step1Form = {
      id: "signin-step1",
      querySelectorAll: (sel) => {
        if (sel.includes("button")) return [{ textContent: "Continue" }];
        if (sel.includes("input")) return [step1Email];
        return [];
      },
    };
    step1Email.form = step1Form;
    assert.equal(classifyInput(step1Email), "usernameStep");

    // Search type/role/inputmode rejected
    assert.equal(classifyInput(makeMockInput({ type: "search", name: "acct_search" }).input), null);
    assert.equal(classifyInput(makeMockInput({ type: "text", inputmode: "search" }).input), null);
    assert.equal(classifyInput(makeMockInput({ type: "text", attrs: { "aria-autocomplete": "list" } }).input), null);
  });

  it("detects and fills 6-box segmented OTP inputs digit-by-digit as well as single OTP inputs", () => {
    const boxes = Array.from({ length: 6 }, (_, i) =>
      makeMockInput({
        id: `otp-digit-${i}`,
        type: "tel",
        maxLength: 1,
        inputMode: "numeric",
        rect: { width: 42, height: 48, top: 10, left: 10 + i * 50, bottom: 58 },
      }),
    );
    const otpContainer = {
      id: "two-factor-code-group",
      querySelectorAll: (sel) => (sel === "*" || sel.includes("input") ? boxes.map((b) => b.input) : []),
    };
    for (const b of boxes) {
      b.input.parentElement = otpContainer;
    }

    assert.equal(findOtpInputGroup(boxes[2].input).length, 6);
    assert.equal(classifyInput(boxes[0].input), "totpOtp");
    assert.equal(classifyInput(boxes[5].input), "totpOtp");

    const stepState = detectStepState(otpContainer);
    assert.equal(stepState.hasOtp, true);
    assert.equal(stepState.emptyOtpTarget, boxes[0].input);

    const fillRes = fillOtpFields(boxes[3].input, "654 321");
    assert.equal(fillRes.filledOtp, true);
    assert.equal(fillRes.segmented, true);
    assert.equal(fillRes.filledCount, 6);
    assert.deepEqual(boxes.map((b) => b.input.value), ["6", "5", "4", "3", "2", "1"]);
    assert.equal(boxes[0].protoSetterCalled, true);

    // Single OTP field
    const singleOtp = makeMockInput({ type: "text", autocomplete: "one-time-code" });
    const singleRes = fillCredentialFields(singleOtp.input, { totp: "987654" });
    assert.equal(singleRes.filledOtp, true);
    assert.equal(singleRes.segmentedOtp, false);
    assert.equal(singleOtp.input.value, "987654");
  });

  it("pairs username and password across nested open ShadowRoots", () => {
    const userMock = makeMockInput({ type: "text", name: "acct_name", autocomplete: "username" });
    const passMock = makeMockInput({ type: "password", name: "password", autocomplete: "current-password" });
    const shadow = {
      querySelectorAll: (sel) => (sel === "*" || sel.includes("input") ? [passMock.input] : []),
    };
    const shadowHost = { shadowRoot: shadow };
    const form = {
      querySelectorAll: (sel) => {
        if (sel === "*") return [userMock.input, shadowHost];
        if (sel.includes("input")) return [userMock.input];
        return [];
      },
    };
    userMock.input.form = form;
    passMock.input.form = form;

    const pair = findFormPair(userMock.input);
    assert.equal(pair.usernameInput, userMock.input);
    assert.equal(pair.passwordInput, passMock.input);
  });
});

describe("Memory-only 3-step pendingMultiStepFlow state machine & post-autofill save suppression", () => {
  it("orchestrates Step 1 Username -> Step 2 Password -> Step 3 live TOTP, suppresses false update offer, and fails closed", async () => {
    const bg = await import(`../src/background.js?test_multistep=${Date.now()}`);
    const sentRpc = [];
    const sentTabMessages = [];
    const nativeListeners = [];
    let activeTabUrl = "https://www.name.com/account/login";
    let currentDocId = "doc-step-1";

    const prevChrome = globalThis.chrome;
    globalThis.chrome = {
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      tabs: {
        async get(tabId) {
          return { id: tabId, url: activeTabUrl };
        },
        async sendMessage(tabId, payload, opts) {
          sentTabMessages.push({ tabId, payload, opts });
          return { ok: true, filledCount: 2, filledUsername: true, filledPassword: true, hasPasswordField: true };
        },
      },
      webNavigation: {
        async getFrame({ tabId, frameId }) {
          if (frameId === 0) return { url: activeTabUrl, documentId: currentDocId };
          return null;
        },
      },
      runtime: {
        connectNative: () => ({
          onMessage: { addListener: (fn) => nativeListeners.push(fn) },
          onDisconnect: { addListener: () => {} },
          postMessage: (req) => {
            sentRpc.push(req);
            queueMicrotask(() => {
              let result = { ok: true };
              if (req.method === "vault.status") {
                result = { phase: "open", unlocked: true };
              } else if (req.method === "vault.queryOrigin") {
                result = {
                  items: [
                    {
                      id: "11111111-1111-1111-1111-111111111111",
                      name: "Name.com",
                      username: "caesar",
                      host: "name.com",
                      hasTOTP: true,
                      reprompt: false,
                    },
                  ],
                };
              } else if (req.method === "vault.resolveFill") {
                if (req.params?.userAction === "fillUsername") {
                  result = {
                    itemId: req.params.itemId,
                    username: "caesar",
                    password: "",
                    totp: null,
                    totpCopied: false,
                  };
                } else {
                  result = {
                    itemId: req.params.itemId,
                    username: "caesar",
                    password: "S3cur3-NameCom-Password!",
                    totp: "123456",
                    totpCopied: true,
                  };
                }
              } else if (req.method === "vault.totp") {
                result = { code: "789012", totp: "789012" };
              } else if (req.method === "quickAccess.fillResult") {
                result = { ok: true, acknowledged: true };
              }
              for (const fn of nativeListeners) {
                fn({ id: req.id, ok: true, result });
              }
            });
          },
        }),
      },
    };

    try {
      const senderStep1 = {
        tab: { id: 42, url: activeTabUrl },
        frameId: 0,
        url: activeTabUrl,
        documentId: currentDocId,
      };

      // Open vault state
      bg.handleNativeMessage({
        type: "event",
        event: "vault.stateChanged",
        unlocked: true,
        phase: "open",
      });

      // Seed knownVaultItems via queryOrigin
      const q = await bg.handleRuntimeMessage({ type: "claviger:queryOrigin" }, senderStep1);
      assert.equal(q.ok, true);
      assert.equal(q.items.length, 1);

      // Step 1: Username-only fill
      const step1Res = await bg.handleRuntimeMessage(
        {
          type: "claviger:resolveFill",
          itemId: "11111111-1111-1111-1111-111111111111",
          itemName: "Name.com",
          hasTOTP: true,
          fieldKind: "usernameStep",
          hasPasswordField: false,
          userAction: "fillUsername",
        },
        senderStep1,
      );
      assert.equal(step1Res.ok, true);
      assert.equal(step1Res.secret.username, "caesar");
      assert.equal(step1Res.secret.password, "");
      assert.equal(step1Res.secret.totpCopied, false);

      const flow1 = bg.getPendingMultiStepFlow(42);
      assert.ok(flow1);
      assert.equal(flow1.stage, "awaiting_password");
      assert.equal(flow1.baseDomain, "name.com");
      assert.equal("password" in flow1, false, "must never store password in pendingMultiStepFlows");
      assert.equal("totp" in flow1, false, "must never store totp in pendingMultiStepFlows");

      // Navigate within same eTLD+1 subdomain -> flow MUST survive!
      activeTabUrl = "https://auth.name.com/account/password";
      currentDocId = "doc-step-2";
      assert.equal(bg.handleTabUrlChanged(42, activeTabUrl), false);
      assert.equal(bg.getPendingMultiStepFlow(42)?.stage, "awaiting_password");

      // Step 2: Probe detects empty password field -> fills password & advances to awaiting_otp
      const senderStep2 = {
        tab: { id: 42, url: activeTabUrl },
        frameId: 0,
        url: activeTabUrl,
        documentId: currentDocId,
      };
      const step2Res = await bg.handleRuntimeMessage(
        { type: "claviger:probeMultiStep", hasEmptyPassword: true, hasEmptyOtp: false },
        senderStep2,
      );
      assert.equal(step2Res.ok, true);
      assert.equal(step2Res.action, "fillPassword");
      assert.equal(step2Res.secret.password, "S3cur3-NameCom-Password!");
      assert.equal(bg.getPendingMultiStepFlow(42)?.stage, "awaiting_otp");

      // Submitting Claviger's own filled credential MUST suppress false "Update password?" offer!
      const submitRes = await bg.handleRuntimeMessage(
        {
          type: "claviger:reportSubmit",
          capture: {
            origin: "https://auth.name.com",
            url: activeTabUrl,
            username: "caesar",
            password: "S3cur3-NameCom-Password!",
          },
        },
        senderStep2,
      );
      assert.equal(submitRes.ok, true);
      assert.equal(submitRes.offer, null);
      assert.equal(submitRes.suppressed, true);

      // Step 3: Probe detects empty 6-box OTP -> fetches fresh live TOTP via vault.totp & clears flow
      activeTabUrl = "https://auth.name.com/account/mfa";
      currentDocId = "doc-step-3";
      const senderStep3 = {
        tab: { id: 42, url: activeTabUrl },
        frameId: 0,
        url: activeTabUrl,
        documentId: currentDocId,
      };
      const step3Res = await bg.handleRuntimeMessage(
        { type: "claviger:probeMultiStep", hasEmptyPassword: false, hasEmptyOtp: true },
        senderStep3,
      );
      assert.equal(step3Res.ok, true);
      assert.equal(step3Res.action, "fillOtp");
      assert.equal(step3Res.totp, "789012");
      assert.equal(bg.getPendingMultiStepFlow(42), null, "flow must clear after Step 3 OTP fill");

      // Cross-eTLD+1 navigation MUST clear any active flow immediately (fail closed)
      await bg.handleRuntimeMessage(
        {
          type: "claviger:resolveFill",
          itemId: "11111111-1111-1111-1111-111111111111",
          itemName: "Name.com",
          hasTOTP: true,
          fieldKind: "usernameStep",
          hasPasswordField: false,
          userAction: "fillUsername",
        },
        senderStep1,
      );
      assert.equal(bg.getPendingMultiStepFlow(42)?.stage, "awaiting_password");
      assert.equal(bg.handleTabUrlChanged(42, "https://phish.evil.example/login"), true);
      assert.equal(bg.getPendingMultiStepFlow(42), null);

      // Quick Access extension-assisted fill event -> applies fill, arms awaiting_otp, sends quickAccess.fillResult
      activeTabUrl = "https://www.name.com/account/login";
      currentDocId = "doc-qa-1";
      bg.handleNativeMessage({
        type: "event",
        event: "quickAccess.fillRequested",
        requestId: "qa_req_1",
        tabId: 42,
        origin: "https://www.name.com",
        itemId: "11111111-1111-1111-1111-111111111111",
      });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(sentTabMessages.length, 1);
      assert.equal(sentTabMessages[0].payload.type, "claviger:applyFill");
      assert.equal(bg.getPendingMultiStepFlow(42)?.stage, "awaiting_otp");
      const qaReply = sentRpc.find((r) => r.method === "quickAccess.fillResult");
      assert.ok(qaReply, "must send quickAccess.fillResult back to native host");
      assert.equal(qaReply.params.requestId, "qa_req_1");
      assert.equal(qaReply.params.ok, true);

      // Vault lock clears all flows immediately
      bg.handleNativeMessage({ type: "event", event: "vault.stateChanged", unlocked: false, phase: "locked" });
      assert.equal(bg.getPendingMultiStepFlow(42), null);
    } finally {
      bg.clearAllMultiStepFlows();
      globalThis.chrome = prevChrome;
    }
  });
});
