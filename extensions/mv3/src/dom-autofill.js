/**
 * Claviger MV3 Extension — DOM Field Classifier, Shadow DOM Traversal & React-Safe Filler
 *
 * Supports Login, Signup, TOTP OTP, Credit Card (cc-*), and Identity (name/email/tel/address)
 * classification and React `_valueTracker`-safe filling across `<input>` and `<select>` elements.
 */

const USERNAME_HINT_RE = /\b(user(name)?|email|e-mail|login|account|identifier|apple[-_]?id)\b/i;
const OTP_HINT_RE = /\b(otp|totp|2fa|mfa|one[-_]?time|verification[-_]?code|auth[-_]?code|token)\b/i;
const SIGNUP_HINT_RE = /\b(new[-_]?pass|confirm[-_]?pass|repeat[-_]?pass|signup|register|create[-_]?account)\b/i;

// Credit Card heuristics
const CC_NUMBER_RE = /\b(card[-_\s]?num(ber)?|cc[-_\s]?num(ber)?|credit[-_\s]?card([-_\s]?num(ber)?)?|cardnumber)\b/i;
const CC_NAME_RE = /\b(card[-_\s]?holder([-_\s]?name)?|name[-_\s]?on[-_\s]?card|cc[-_\s]?name|card[-_\s]?name)\b/i;
const CC_EXP_MONTH_RE = /\b(cc[-_\s]?exp[-_\s]?month|exp(ir(y|ation))?[-_\s]?month|card[-_\s]?month)\b/i;
const CC_EXP_YEAR_RE = /\b(cc[-_\s]?exp[-_\s]?year|exp(ir(y|ation))?[-_\s]?year|card[-_\s]?year)\b/i;
const CC_EXP_RE = /\b(cc[-_\s]?exp(iry|iration)?|card[-_\s]?exp(iry|iration)?|expir(y|ation)[-_\s]?date|mm\s*\/\s*yy)\b/i;
const CC_CSC_RE = /\b(cvv2?|cvc2?|cc[-_\s]?csc|csc|security[-_\s]?code|card[-_\s]?code)\b/i;

// Identity heuristics
const ID_GIVEN_NAME_RE = /\b(first[-_\s]?name|given[-_\s]?name|fname)\b/i;
const ID_FAMILY_NAME_RE = /\b(last[-_\s]?name|family[-_\s]?name|surname|lname)\b/i;
const ID_FULL_NAME_RE = /\b(full[-_\s]?name|your[-_\s]?name|recipient[-_\s]?name)\b/i;
const ID_STREET_RE = /\b(street([-_\s]?address)?|address[-_\s]?1|address[-_\s]?line[-_\s]?1|addr1)\b/i;
const ID_CITY_RE = /\b(city|locality|town)\b/i;
const ID_STATE_RE = /\b(state|province|region|prefecture)\b/i;
const ID_POSTAL_RE = /\b(postal[-_\s]?code|zip([-_\s]?code)?|post[-_\s]?code)\b/i;
const ID_COUNTRY_RE = /\b(country([-_\s]?(code|name))?)\b/i;
const ID_TEL_RE = /\b(phone([-_\s]?num(ber)?)?|mobile([-_\s]?num(ber)?)?|telephone)\b/i;

const NON_TEXT_TYPES = new Set([
  "hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset", "range", "color",
]);

export const CARD_FIELD_KINDS = new Set([
  "cc-name", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc",
]);

export const IDENTITY_FIELD_KINDS = new Set([
  "given-name", "family-name", "name", "email", "tel",
  "street-address", "address-level2", "address-level1", "postal-code", "country",
]);

const MONTH_NAMES = [
  ["jan", "january"],
  ["feb", "february"],
  ["mar", "march"],
  ["apr", "april"],
  ["may", "may"],
  ["jun", "june"],
  ["jul", "july"],
  ["aug", "august"],
  ["sep", "sept", "september"],
  ["oct", "october"],
  ["nov", "november"],
  ["dec", "december"],
];

const COUNTRY_ALIASES = {
  us: ["united states", "united states of america", "usa", "us"],
  gb: ["united kingdom", "great britain", "uk", "gb"],
  ca: ["canada", "ca"],
  au: ["australia", "au"],
  de: ["germany", "deutschland", "de"],
  fr: ["france", "fr"],
  jp: ["japan", "jp"],
  cn: ["china", "cn"],
  sg: ["singapore", "sg"],
  hk: ["hong kong", "hk"],
};

function isSelectElement(el) {
  return Boolean(el && (el.tagName?.toUpperCase() === "SELECT" || Array.isArray(el.options) || el.options?.length !== undefined));
}

function parseAutocompleteToken(raw) {
  const tokens = String(raw || "").toLowerCase().trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return "";
  // Ignore leading section-*, shipping, billing, home, work, mobile prefixes
  for (let i = tokens.length - 1; i >= 0; i--) {
    const t = tokens[i];
    if (t === "webauthn") continue;
    return t;
  }
  return "";
}

function getFieldHintText(el) {
  const parts = [
    el.name || "",
    el.id || "",
    el.placeholder || "",
    el.getAttribute?.("aria-label") || "",
  ];
  if (el.labels && el.labels.length > 0) {
    for (const lbl of el.labels) {
      if (lbl?.textContent) parts.push(lbl.textContent);
    }
  }
  return parts.join(" ");
}

/** Return high-level autofill category for a classified field kind. */
export function getFieldCategory(kind) {
  if (!kind) return null;
  if (kind === "totpOtp") return "otp";
  if (kind === "loginPassword" || kind === "signupNewPassword" || kind === "usernameStep") return "login";
  if (CARD_FIELD_KINDS.has(kind)) return "card";
  if (IDENTITY_FIELD_KINDS.has(kind)) return "identity";
  return null;
}

/** Recursively collect Document + all open ShadowRoots. */
export function collectSearchRoots(root) {
  const roots = [root];
  const queue = [root];
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || typeof current.querySelectorAll !== "function") continue;
    for (const el of current.querySelectorAll("*")) {
      if (el.shadowRoot) {
        roots.push(el.shadowRoot);
        queue.push(el.shadowRoot);
      }
    }
  }
  return roots;
}

/** Anti-clickjacking visibility and editability check for input and select elements. */
export function isEligibleInput(input) {
  if (!input || input.disabled || input.readOnly) return false;
  if (!isSelectElement(input)) {
    const type = (input.type || "text").toLowerCase();
    if (NON_TEXT_TYPES.has(type)) return false;
  }

  if (typeof input.checkVisibility === "function") {
    if (!input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
  }
  const win = input.ownerDocument?.defaultView || globalThis;
  if (typeof win?.getComputedStyle === "function") {
    const style = win.getComputedStyle(input);
    if (style) {
      if (style.display === "none" || style.visibility === "hidden" || style.pointerEvents === "none") {
        return false;
      }
      if (style.opacity !== "" && Number.parseFloat(style.opacity) <= 0.01) {
        return false;
      }
    }
  }
  if (typeof input.getBoundingClientRect === "function") {
    const rect = input.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) return false;
  }
  return true;
}

function formHasPasswordInput(el) {
  const form = el?.form;
  if (!form || typeof form.querySelectorAll !== "function") return false;
  for (const candidate of form.querySelectorAll("input")) {
    if (candidate === el || !isEligibleInput(candidate)) continue;
    const t = (candidate.type || "").toLowerCase();
    const ac = parseAutocompleteToken(candidate.autocomplete);
    if (t === "password" || ac === "current-password" || ac === "new-password") {
      return true;
    }
  }
  return false;
}

function formHasNonEmailIdentityField(el) {
  const form = el?.form;
  if (!form || typeof form.querySelectorAll !== "function") return false;
  for (const candidate of form.querySelectorAll("input, select")) {
    if (candidate === el || !isEligibleInput(candidate)) continue;
    const ac = parseAutocompleteToken(candidate.autocomplete);
    if (
      ac === "given-name" || ac === "family-name" || ac === "name" ||
      ac === "street-address" || ac === "address-line1" || ac === "address-level2" ||
      ac === "address-level1" || ac === "postal-code" || ac === "country" || ac === "country-name" ||
      ac === "tel" || ac === "tel-national"
    ) {
      return true;
    }
    const hint = getFieldHintText(candidate);
    if (ID_GIVEN_NAME_RE.test(hint) || ID_FAMILY_NAME_RE.test(hint) || ID_STREET_RE.test(hint) || ID_POSTAL_RE.test(hint)) {
      return true;
    }
  }
  return false;
}

/**
 * Classify an `<input>` or `<select>` into:
 * - Login/OTP: `loginPassword`, `signupNewPassword`, `totpOtp`, `usernameStep`
 * - Credit Card: `cc-name`, `cc-number`, `cc-exp`, `cc-exp-month`, `cc-exp-year`, `cc-csc`
 * - Identity: `given-name`, `family-name`, `name`, `email`, `tel`,
 *             `street-address`, `address-level2`, `address-level1`, `postal-code`, `country`
 * - Or `null`
 */
export function classifyInput(input) {
  if (!isEligibleInput(input)) return null;
  const isSelect = isSelectElement(input);
  const type = isSelect ? "select" : (input.type || "text").toLowerCase();
  const ac = parseAutocompleteToken(input.autocomplete);
  const hint = getFieldHintText(input);

  // 1. OTP / 2FA
  if (!isSelect && (ac === "one-time-code" || (type !== "password" && OTP_HINT_RE.test(hint)))) {
    return "totpOtp";
  }

  // 2. Password / Signup password
  if (!isSelect && (type === "password" || ac === "current-password" || ac === "new-password")) {
    if (ac === "new-password" || SIGNUP_HINT_RE.test(hint)) {
      return "signupNewPassword";
    }
    return "loginPassword";
  }

  // 3. Credit Card (autocomplete first, then safe heuristics)
  if (ac === "cc-number") return "cc-number";
  if (ac === "cc-name" || ac === "cc-given-name" || ac === "cc-family-name") return "cc-name";
  if (ac === "cc-exp") return "cc-exp";
  if (ac === "cc-exp-month") return "cc-exp-month";
  if (ac === "cc-exp-year") return "cc-exp-year";
  if (ac === "cc-csc") return "cc-csc";

  if (CC_NUMBER_RE.test(hint)) return "cc-number";
  if (CC_NAME_RE.test(hint)) return "cc-name";
  if (CC_EXP_MONTH_RE.test(hint)) return "cc-exp-month";
  if (CC_EXP_YEAR_RE.test(hint)) return "cc-exp-year";
  if (CC_EXP_RE.test(hint)) return "cc-exp";
  if (CC_CSC_RE.test(hint)) return "cc-csc";

  // 4. Explicit login username
  if (!isSelect && ac === "username") {
    return "usernameStep";
  }

  // 5. Identity (autocomplete first)
  if (ac === "given-name") return "given-name";
  if (ac === "family-name") return "family-name";
  if (ac === "name") return "name";
  if (ac === "street-address" || ac === "address-line1") return "street-address";
  if (ac === "address-level2") return "address-level2";
  if (ac === "address-level1") return "address-level1";
  if (ac === "postal-code") return "postal-code";
  if (ac === "country" || ac === "country-name") return "country";
  if (ac === "tel" || ac === "tel-national") return "tel";
  if (!isSelect && ac === "email") {
    return formHasPasswordInput(input) ? "usernameStep" : "email";
  }

  // 6. Identity safe heuristics (before generic username fallback so "first_name" isn't lost)
  if (ID_GIVEN_NAME_RE.test(hint)) return "given-name";
  if (ID_FAMILY_NAME_RE.test(hint)) return "family-name";
  if (ID_FULL_NAME_RE.test(hint)) return "name";
  if (ID_STREET_RE.test(hint)) return "street-address";
  if (ID_CITY_RE.test(hint)) return "address-level2";
  if (ID_STATE_RE.test(hint)) return "address-level1";
  if (ID_POSTAL_RE.test(hint)) return "postal-code";
  if (ID_COUNTRY_RE.test(hint)) return "country";
  if (!isSelect && (ID_TEL_RE.test(hint) || (type === "tel" && !USERNAME_HINT_RE.test(hint)))) {
    return "tel";
  }

  // 7. Login email / username heuristics
  if (!isSelect && type === "email") {
    if (!formHasPasswordInput(input) && formHasNonEmailIdentityField(input)) {
      return "email";
    }
    return "usernameStep";
  }
  if (!isSelect && (type === "text" || type === "tel") && USERNAME_HINT_RE.test(hint)) {
    return "usernameStep";
  }

  return null;
}

/** Find paired username/password/confirm inputs around a focused or submitted input. */
export function findFormPair(anchorInput) {
  const root = anchorInput.form || anchorInput.getRootNode?.() || anchorInput.ownerDocument;
  if (!root || typeof root.querySelectorAll !== "function") {
    return { usernameInput: null, passwordInput: null, confirmInput: null, isSignup: false };
  }
  const inputs = Array.from(root.querySelectorAll("input")).filter(isEligibleInput);
  const passwords = inputs.filter((el) => {
    const kind = classifyInput(el);
    return kind === "loginPassword" || kind === "signupNewPassword";
  });
  const usernames = inputs.filter((el) => classifyInput(el) === "usernameStep");

  const passwordInput = passwords[0] || null;
  const confirmInput = passwords.length > 1 ? passwords[1] : null;
  const isSignup =
    passwords.length > 1 ||
    passwords.some((el) => classifyInput(el) === "signupNewPassword");

  let usernameInput = null;
  if (passwordInput) {
    const pwIdx = inputs.indexOf(passwordInput);
    for (let i = pwIdx - 1; i >= 0; i--) {
      if (classifyInput(inputs[i]) === "usernameStep") {
        usernameInput = inputs[i];
        break;
      }
    }
  }
  if (!usernameInput && usernames.length > 0) {
    usernameInput = usernames[0];
  }
  return { usernameInput, passwordInput, confirmInput, isSignup };
}

/**
 * React 16+ / Vue / Angular / Web-Component safe value setter for `<input>`.
 * Resets React's internal `_valueTracker`, invokes `HTMLInputElement.prototype.value`
 * setter, and dispatches composed `input` + `change` events.
 */
export function setNativeInputValue(input, value) {
  if (!input || !isEligibleInput(input)) return false;
  const nextVal = String(value ?? "");
  const prevVal = input.value;

  // Reset React's _valueTracker so React's synthetic onChange sees a real delta
  if (input._valueTracker && typeof input._valueTracker.setValue === "function") {
    input._valueTracker.setValue(prevVal === nextVal ? "" : prevVal);
  }

  const win = input.ownerDocument?.defaultView || globalThis;
  const proto = win?.HTMLInputElement?.prototype || Object.getPrototypeOf(input);
  const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
  if (descriptor && typeof descriptor.set === "function") {
    descriptor.set.call(input, nextVal);
  } else {
    input.value = nextVal;
  }

  if (typeof input.dispatchEvent === "function") {
    const InputEvt = win?.InputEvent || globalThis.InputEvent;
    const Evt = win?.Event || globalThis.Event;
    const inputEvent = InputEvt
      ? new InputEvt("input", { bubbles: true, composed: true, data: nextVal, inputType: "insertText" })
      : new Evt("input", { bubbles: true, composed: true });
    input.dispatchEvent(inputEvent);
    input.dispatchEvent(new Evt("change", { bubbles: true, composed: true }));
  }
  return true;
}

function matchSelectOptionValue(select, rawValue, kind) {
  const options = Array.from(select.options || []);
  if (options.length === 0) return null;
  const target = String(rawValue ?? "").trim();
  if (!target) return null;
  const lower = target.toLowerCase();

  // Exact value match first
  for (const opt of options) {
    if (String(opt.value ?? "").trim().toLowerCase() === lower) return opt.value;
  }
  // Exact text match
  for (const opt of options) {
    const label = String(opt.text ?? opt.textContent ?? "").trim().toLowerCase();
    if (label === lower) return opt.value;
  }

  if (kind === "cc-exp-month") {
    const monthNum = Number.parseInt(target, 10);
    if (monthNum >= 1 && monthNum <= 12) {
      const padded = String(monthNum).padStart(2, "0");
      const unpadded = String(monthNum);
      const names = MONTH_NAMES[monthNum - 1] || [];
      for (const opt of options) {
        const v = String(opt.value ?? "").trim().toLowerCase();
        const t = String(opt.text ?? opt.textContent ?? "").trim().toLowerCase();
        if (v === padded || v === unpadded) return opt.value;
        if (t === padded || t === unpadded || t.startsWith(`${padded} `) || t.startsWith(`${unpadded} `) || t.startsWith(`${padded}-`) || t.startsWith(`${unpadded}-`)) {
          return opt.value;
        }
        if (names.some((n) => t.includes(n) || v === n)) return opt.value;
      }
    }
  }

  if (kind === "cc-exp-year") {
    const digits = target.replace(/\D/g, "");
    if (digits.length === 2 || digits.length === 4) {
      const shortY = digits.slice(-2);
      const fullY = digits.length === 2 ? `20${digits}` : digits;
      for (const opt of options) {
        const v = String(opt.value ?? "").trim();
        const t = String(opt.text ?? opt.textContent ?? "").trim();
        if (v === fullY || v === shortY || t === fullY || t === shortY) return opt.value;
      }
    }
  }

  if (kind === "country") {
    const aliases = new Set([lower]);
    for (const [code, list] of Object.entries(COUNTRY_ALIASES)) {
      if (code === lower || list.includes(lower)) {
        aliases.add(code);
        for (const alias of list) aliases.add(alias);
      }
    }
    for (const opt of options) {
      const v = String(opt.value ?? "").trim().toLowerCase();
      const t = String(opt.text ?? opt.textContent ?? "").trim().toLowerCase();
      if (aliases.has(v) || aliases.has(t)) return opt.value;
    }
  }

  return null;
}

/** React-safe value setter for `<select>` elements (exp month/year, country, state). */
export function setNativeSelectValue(select, value, kind = "") {
  if (!select || !isEligibleInput(select)) return false;
  const matched = matchSelectOptionValue(select, value, kind);
  if (matched === null) return false;

  const prevVal = select.value;
  if (select._valueTracker && typeof select._valueTracker.setValue === "function") {
    select._valueTracker.setValue(prevVal === matched ? "" : prevVal);
  }

  const win = select.ownerDocument?.defaultView || globalThis;
  const proto = win?.HTMLSelectElement?.prototype || Object.getPrototypeOf(select);
  const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
  if (descriptor && typeof descriptor.set === "function") {
    descriptor.set.call(select, matched);
  } else {
    select.value = matched;
  }

  if (typeof select.dispatchEvent === "function") {
    const Evt = win?.Event || globalThis.Event;
    select.dispatchEvent(new Evt("input", { bubbles: true, composed: true }));
    select.dispatchEvent(new Evt("change", { bubbles: true, composed: true }));
  }
  return true;
}

function setFieldValue(el, value, kind) {
  if (value === undefined || value === null || String(value).trim() === "") return false;
  if (isSelectElement(el)) {
    return setNativeSelectValue(el, value, kind);
  }
  return setNativeInputValue(el, value);
}

function collectFormFields(anchorEl) {
  const root = anchorEl?.form || anchorEl?.getRootNode?.() || anchorEl?.ownerDocument;
  if (!root || typeof root.querySelectorAll !== "function") {
    return anchorEl ? [anchorEl] : [];
  }
  const fields = Array.from(root.querySelectorAll("input, select")).filter(isEligibleInput);
  if (anchorEl && !fields.includes(anchorEl) && isEligibleInput(anchorEl)) {
    fields.unshift(anchorEl);
  }
  return fields;
}

/** Fill Credit Card fields (cc-name, cc-number, cc-exp, cc-exp-month, cc-exp-year, cc-csc). */
export function fillCardFields(targetEl, rawCard) {
  const card = rawCard?.card && typeof rawCard.card === "object" ? rawCard.card : (rawCard || {});
  const monthRaw = String(card.expMonth ?? card.exp_month ?? "").trim();
  const yearRaw = String(card.expYear ?? card.exp_year ?? "").trim();
  const monthPadded = monthRaw ? String(Number.parseInt(monthRaw, 10) || monthRaw).padStart(2, "0") : "";
  const yearShort = yearRaw ? yearRaw.replace(/\D/g, "").slice(-2) : "";
  const combinedExp = card.exp || (monthPadded && yearShort ? `${monthPadded}/${yearShort}` : "");

  const valueByKind = {
    "cc-name": card.cardholderName ?? card.name ?? "",
    "cc-number": card.number ?? card.cardNumber ?? "",
    "cc-exp": combinedExp,
    "cc-exp-month": monthPadded || monthRaw,
    "cc-exp-year": yearRaw,
    "cc-csc": card.code ?? card.cvv ?? card.csc ?? "",
  };

  const fields = collectFormFields(targetEl);
  const filled = [];
  for (const el of fields) {
    const kind = classifyInput(el);
    if (!kind || !CARD_FIELD_KINDS.has(kind)) continue;
    const val = valueByKind[kind];
    if (val && setFieldValue(el, val, kind)) {
      filled.push(kind);
    }
  }
  return { filledCount: filled.length, fields: filled };
}

/** Fill Identity fields (name, given-name, family-name, email, tel, address, city, state, postal-code, country). */
export function fillIdentityFields(targetEl, rawIdentity) {
  const id = rawIdentity?.identity && typeof rawIdentity.identity === "object" ? rawIdentity.identity : (rawIdentity || {});
  const firstName = String(id.firstName ?? id.givenName ?? "").trim();
  const lastName = String(id.lastName ?? id.familyName ?? "").trim();
  const fullName = String(id.fullName ?? id.name ?? `${firstName} ${lastName}`.trim()).trim();
  const street = [id.address1 ?? id.streetAddress ?? "", id.address2 ?? ""].filter(Boolean).join(", ");

  const valueByKind = {
    "given-name": firstName,
    "family-name": lastName,
    name: fullName,
    email: id.email ?? "",
    tel: id.phone ?? id.tel ?? "",
    "street-address": street,
    "address-level2": id.city ?? id.addressLevel2 ?? "",
    "address-level1": id.state ?? id.addressLevel1 ?? "",
    "postal-code": id.postalCode ?? id.zip ?? "",
    country: id.country ?? "",
  };

  const fields = collectFormFields(targetEl);
  const filled = [];
  for (const el of fields) {
    const kind = classifyInput(el);
    if (!kind || !IDENTITY_FIELD_KINDS.has(kind)) continue;
    const val = valueByKind[kind];
    if (val && setFieldValue(el, val, kind)) {
      filled.push(kind);
    }
  }
  return { filledCount: filled.length, fields: filled };
}

/** Fill username and/or password (or OTP, Card, Identity) safely on a form. */
export function fillCredentialFields(targetInput, secret) {
  const kind = classifyInput(targetInput);
  if (!kind) return { filledUsername: false, filledPassword: false, filledOtp: false, filledCount: 0 };

  if (CARD_FIELD_KINDS.has(kind)) {
    const cardRes = fillCardFields(targetInput, secret);
    return {
      filledUsername: false,
      filledPassword: false,
      filledOtp: false,
      filledCard: cardRes.filledCount > 0,
      filledCount: cardRes.filledCount,
      fields: cardRes.fields,
    };
  }

  if (IDENTITY_FIELD_KINDS.has(kind)) {
    const idRes = fillIdentityFields(targetInput, secret);
    return {
      filledUsername: false,
      filledPassword: false,
      filledOtp: false,
      filledIdentity: idRes.filledCount > 0,
      filledCount: idRes.filledCount,
      fields: idRes.fields,
    };
  }

  if (kind === "totpOtp" && secret.totp) {
    const filledOtp = setNativeInputValue(targetInput, secret.totp);
    return {
      filledUsername: false,
      filledPassword: false,
      filledOtp,
      filledCount: filledOtp ? 1 : 0,
    };
  }

  const pair = findFormPair(targetInput);
  let filledUsername = false;
  let filledPassword = false;

  if (pair.usernameInput && secret.username) {
    filledUsername = setNativeInputValue(pair.usernameInput, secret.username);
  } else if (kind === "usernameStep" && secret.username) {
    filledUsername = setNativeInputValue(targetInput, secret.username);
  }

  if (pair.passwordInput && secret.password) {
    filledPassword = setNativeInputValue(pair.passwordInput, secret.password);
    if (pair.confirmInput && secret.fillConfirm) {
      setNativeInputValue(pair.confirmInput, secret.password);
    }
  }
  const filledCount = (filledUsername ? 1 : 0) + (filledPassword ? 1 : 0);
  return { filledUsername, filledPassword, filledOtp: false, filledCount };
}
