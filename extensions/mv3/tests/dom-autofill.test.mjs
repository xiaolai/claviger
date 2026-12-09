import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  classifyInput,
  collectSearchRoots,
  fillCardFields,
  fillCredentialFields,
  fillIdentityFields,
  getFieldCategory,
  isEligibleInput,
  setNativeInputValue,
  setNativeSelectValue,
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

function makeMockSelect(optionsList, overrides = {}) {
  let internalValue = overrides.value ?? (optionsList[0]?.value ?? "");
  let protoSetterCalled = false;
  const dispatched = [];
  const trackerValues = [];

  class FakeHTMLSelectElement {}
  Object.defineProperty(FakeHTMLSelectElement.prototype, "value", {
    get() { return internalValue; },
    set(v) {
      protoSetterCalled = true;
      internalValue = String(v);
    },
    configurable: true,
  });

  const select = Object.create(FakeHTMLSelectElement.prototype);
  Object.assign(select, {
    tagName: "SELECT",
    name: "",
    id: "",
    autocomplete: "",
    disabled: false,
    readOnly: false,
    form: null,
    options: optionsList.map((o) => ({ value: o.value, text: o.text ?? o.value, textContent: o.text ?? o.value })),
    _valueTracker: { setValue: (v) => trackerValues.push(v) },
    getAttribute: (attr) => (attr === "aria-label" ? overrides.ariaLabel || "" : ""),
    getBoundingClientRect: () => overrides.rect ?? { width: 140, height: 34, top: 10, left: 10, bottom: 44 },
    dispatchEvent: (evt) => { dispatched.push(evt); return true; },
    ownerDocument: {
      defaultView: {
        HTMLSelectElement: FakeHTMLSelectElement,
        getComputedStyle: () => overrides.style ?? { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" },
        Event: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
      },
    },
    ...overrides,
  });

  return {
    select,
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

  it("classifies Credit Card fields via autocomplete tokens and safe heuristics", () => {
    assert.equal(classifyInput(makeMockInput({ autocomplete: "billing cc-name" }).input), "cc-name");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "cc-number" }).input), "cc-number");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "cc-exp" }).input), "cc-exp");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "cc-exp-month" }).input), "cc-exp-month");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "cc-exp-year" }).input), "cc-exp-year");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "cc-csc" }).input), "cc-csc");

    // Heuristics without autocomplete
    assert.equal(classifyInput(makeMockInput({ name: "cardholder_name" }).input), "cc-name");
    assert.equal(classifyInput(makeMockInput({ id: "credit-card-number" }).input), "cc-number");
    assert.equal(classifyInput(makeMockInput({ placeholder: "MM / YY" }).input), "cc-exp");
    assert.equal(classifyInput(makeMockInput({ name: "cvv" }).input), "cc-csc");
    assert.equal(getFieldCategory("cc-number"), "card");
  });

  it("classifies Identity fields via autocomplete tokens and heuristics without breaking login email", () => {
    assert.equal(classifyInput(makeMockInput({ autocomplete: "shipping given-name" }).input), "given-name");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "family-name" }).input), "family-name");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "name" }).input), "name");
    assert.equal(classifyInput(makeMockInput({ type: "email", autocomplete: "email" }).input), "email");
    assert.equal(classifyInput(makeMockInput({ type: "tel", autocomplete: "tel" }).input), "tel");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "street-address" }).input), "street-address");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "address-level2" }).input), "address-level2");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "address-level1" }).input), "address-level1");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "postal-code" }).input), "postal-code");
    assert.equal(classifyInput(makeMockInput({ autocomplete: "country" }).input), "country");
    assert.equal(getFieldCategory("postal-code"), "identity");

    // Heuristics
    assert.equal(classifyInput(makeMockInput({ name: "first_name" }).input), "given-name");
    assert.equal(classifyInput(makeMockInput({ name: "last_name" }).input), "family-name");
    assert.equal(classifyInput(makeMockInput({ name: "zip_code" }).input), "postal-code");
    assert.equal(classifyInput(makeMockInput({ labels: [{ textContent: "Phone Number" }] }).input), "tel");

    // Login form with password keeps email input as usernameStep
    const loginEmail = makeMockInput({ type: "email", autocomplete: "email" }).input;
    const loginPw = makeMockInput({ type: "password", autocomplete: "current-password" }).input;
    const loginForm = { querySelectorAll: () => [loginEmail, loginPw] };
    loginEmail.form = loginForm;
    loginPw.form = loginForm;
    assert.equal(classifyInput(loginEmail), "usernameStep");
  });

  it("fills Credit Card inputs and <select> month/year via React-safe setters", () => {
    const ccName = makeMockInput({ autocomplete: "cc-name" });
    const ccNum = makeMockInput({ autocomplete: "cc-number" });
    const ccExp = makeMockInput({ autocomplete: "cc-exp" });
    const ccMonth = makeMockSelect(
      [
        { value: "", text: "Month" },
        { value: "04", text: "04 - April" },
      ],
      { autocomplete: "cc-exp-month" },
    );
    const ccYear = makeMockSelect(
      [
        { value: "", text: "Year" },
        { value: "28", text: "2028" },
      ],
      { autocomplete: "cc-exp-year" },
    );
    const ccCsc = makeMockInput({ autocomplete: "cc-csc" });

    const all = [ccName.input, ccNum.input, ccExp.input, ccMonth.select, ccYear.select, ccCsc.input];
    const form = { querySelectorAll: () => all };
    for (const el of all) el.form = form;

    const res = fillCardFields(ccNum.input, {
      card: {
        cardholderName: "Gaius Julius Caesar",
        number: "4111111111111111",
        expMonth: "4",
        expYear: "2028",
        code: "731",
      },
    });

    assert.equal(res.filledCount, 6);
    assert.equal(ccName.input.value, "Gaius Julius Caesar");
    assert.equal(ccNum.input.value, "4111111111111111");
    assert.equal(ccExp.input.value, "04/28");
    assert.equal(ccMonth.select.value, "04");
    assert.equal(ccYear.select.value, "28");
    assert.equal(ccCsc.input.value, "731");
    assert.equal(ccMonth.protoSetterCalled, true);
    assert.equal(ccYear.protoSetterCalled, true);
    assert.deepEqual(ccMonth.dispatched.map((e) => e.type), ["input", "change"]);
  });

  it("fills Identity inputs and country <select> alias via React-safe setters", () => {
    const given = makeMockInput({ autocomplete: "given-name" });
    const family = makeMockInput({ autocomplete: "family-name" });
    const email = makeMockInput({ type: "email", autocomplete: "email" });
    const tel = makeMockInput({ type: "tel", autocomplete: "tel" });
    const street = makeMockInput({ autocomplete: "street-address" });
    const city = makeMockInput({ autocomplete: "address-level2" });
    const state = makeMockInput({ autocomplete: "address-level1" });
    const postal = makeMockInput({ autocomplete: "postal-code" });
    const country = makeMockSelect(
      [
        { value: "", text: "Select Country" },
        { value: "USA", text: "United States" },
      ],
      { autocomplete: "country" },
    );

    const all = [
      given.input, family.input, email.input, tel.input,
      street.input, city.input, state.input, postal.input, country.select,
    ];
    const form = { querySelectorAll: () => all };
    for (const el of all) el.form = form;

    const res = fillIdentityFields(given.input, {
      identity: {
        firstName: "Lucius",
        lastName: "Vorenus",
        email: "vorenus@legion13.example",
        phone: "+1-555-0113",
        address1: "13 Via Appia",
        city: "Rome",
        state: "Lazio",
        postalCode: "00100",
        country: "US",
      },
    });

    assert.equal(res.filledCount, 9);
    assert.equal(given.input.value, "Lucius");
    assert.equal(family.input.value, "Vorenus");
    assert.equal(email.input.value, "vorenus@legion13.example");
    assert.equal(tel.input.value, "+1-555-0113");
    assert.equal(street.input.value, "13 Via Appia");
    assert.equal(city.input.value, "Rome");
    assert.equal(state.input.value, "Lazio");
    assert.equal(postal.input.value, "00100");
    assert.equal(country.select.value, "USA");
    assert.equal(setNativeSelectValue(country.select, "United States", "country"), true);
  });
});
