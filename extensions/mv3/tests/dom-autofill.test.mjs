import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  classifyInput,
  collectSearchRoots,
  fillCredentialFields,
  isEligibleInput,
  setNativeInputValue,
} from "../src/dom-autofill.js";

function makeMockInput(overrides = {}) {
  let internalValue = overrides.value ?? "";
  let protoSetterCalled = false;
  const dispatched = [];
  const trackerValues = [];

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
    type: "text",
    name: "",
    id: "",
    placeholder: "",
    autocomplete: "",
    disabled: false,
    readOnly: false,
    form: null,
    _valueTracker: { setValue: (v) => trackerValues.push(v) },
    getAttribute: (attr) => (attr === "aria-label" ? overrides.ariaLabel || "" : ""),
    getBoundingClientRect: () => overrides.rect ?? { width: 220, height: 34, top: 10, left: 10, bottom: 44 },
    dispatchEvent: (evt) => { dispatched.push(evt); return true; },
    ownerDocument: {
      defaultView: {
        HTMLInputElement: FakeHTMLInputElement,
        getComputedStyle: () => overrides.style ?? { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" },
        Event: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
        InputEvent: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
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

describe("DOM field classifier, anti-clickjacking & React-safe filler", () => {
  it("classifies multi-step username, login password, signup new-password, and TOTP OTP fields", () => {
    assert.equal(classifyInput(makeMockInput({ type: "email", autocomplete: "username" }).input), "usernameStep");
    assert.equal(classifyInput(makeMockInput({ type: "password", autocomplete: "current-password" }).input), "loginPassword");
    assert.equal(classifyInput(makeMockInput({ type: "password", autocomplete: "new-password" }).input), "signupNewPassword");
    assert.equal(classifyInput(makeMockInput({ type: "text", autocomplete: "one-time-code" }).input), "totpOtp");
    assert.equal(classifyInput(makeMockInput({ type: "text", name: "search_query" }).input), null);
  });

  it("rejects hidden, zero-size, opacity-0, and pointer-events:none honeypot inputs", () => {
    assert.equal(isEligibleInput(makeMockInput({ type: "hidden" }).input), false);
    assert.equal(isEligibleInput(makeMockInput({ disabled: true }).input), false);
    assert.equal(isEligibleInput(makeMockInput({ rect: { width: 0, height: 0 } }).input), false);
    assert.equal(isEligibleInput(makeMockInput({ style: { display: "block", visibility: "hidden", opacity: "1" } }).input), false);
    assert.equal(isEligibleInput(makeMockInput({ style: { display: "block", visibility: "visible", opacity: "0" } }).input), false);
    assert.equal(isEligibleInput(makeMockInput({ style: { display: "block", visibility: "visible", opacity: "1", pointerEvents: "none" } }).input), false);
  });

  it("sets values via HTMLInputElement.prototype setter, resets React _valueTracker, and dispatches input + change", () => {
    const mock = makeMockInput({ type: "password", value: "old" });
    const ok = setNativeInputValue(mock.input, "S3cur3-P@ss!");
    assert.equal(ok, true);
    assert.equal(mock.protoSetterCalled, true);
    assert.equal(mock.input.value, "S3cur3-P@ss!");
    assert.deepEqual(mock.trackerValues, ["old"]);
    assert.deepEqual(mock.dispatched.map((e) => e.type), ["input", "change"]);
    assert.equal(mock.dispatched[0].bubbles, true);
    assert.equal(mock.dispatched[0].composed, true);
  });

  it("fills paired username + password inputs and traverses open ShadowRoots", () => {
    const userMock = makeMockInput({ type: "email", autocomplete: "username" });
    const passMock = makeMockInput({ type: "password", autocomplete: "current-password" });
    const fakeForm = { querySelectorAll: () => [userMock.input, passMock.input] };
    userMock.input.form = fakeForm;
    passMock.input.form = fakeForm;

    const res = fillCredentialFields(passMock.input, { username: "caesar@rome.example", password: "xiii-legion" });
    assert.equal(res.filledUsername, true);
    assert.equal(res.filledPassword, true);
    assert.equal(userMock.input.value, "caesar@rome.example");
    assert.equal(passMock.input.value, "xiii-legion");

    const innerShadow = { querySelectorAll: () => [] };
    const hostEl = { shadowRoot: innerShadow };
    const doc = { querySelectorAll: () => [hostEl] };
    assert.equal(collectSearchRoots(doc).length, 2);
  });
});
