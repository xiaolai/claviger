/**
 * Claviger MV3 Extension — DOM Field Classifier, Shadow DOM Traversal & React-Safe Filler
 *
 * Supports Login, Signup, TOTP OTP, Credit Card (cc-*), and Identity (name/email/tel/address)
 * classification and React `_valueTracker`-safe filling across `<input>` and `<select>` elements.
 */

const USERNAME_HINT_RE = /\b(user\s*name|username|user|email|e\s*mail|login|acct|account|identifier|apple\s*id|uname|user\s*id|login\s*id|member\s*id|sign\s*in)\b/i;
const OTP_HINT_RE = /\b(otp|totp|2fa|mfa|one\s*time|verification\s*code|verify\s*code|auth\s*code|two\s*factor|passcode|authenticator|token)\b/i;
const OTP_SECURITY_CODE_RE = /\bsecurity\s*code\b/i;
const OTP_GROUP_CONTEXT_RE = /\b(otp|totp|2fa|mfa|one\s*time|verif|code|pin|digit|passcode|auth|token|security)\b/i;
const SIGNUP_HINT_RE = /\b(new\s*pass|confirm\s*pass|repeat\s*pass|password\s*confirm|signup|sign\s*up|register|create\s*account)\b/i;
const LOGIN_CTA_RE = /\b(sign\s*in|log\s*in|continue|next|verify)\b/i;
const LOGIN_FORM_RE = /\b(login|log\s*in|signin|sign\s*in|auth|account)\b/i;
const SEARCH_HINT_RE = /\b(search|searchbox|find\s+a\s+domain|domain\s+search)\b/i;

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

function tokenizeHintString(raw) {
  return String(raw || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[_\-./:]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function getDescribedByText(el) {
  const ids = String(el?.getAttribute?.("aria-describedby") || "").trim().split(/\s+/).filter(Boolean);
  if (ids.length === 0) return "";
  const root = el.getRootNode?.() || el.ownerDocument;
  const doc = el.ownerDocument;
  const texts = [];
  for (const id of ids) {
    const node =
      (typeof root?.getElementById === "function" ? root.getElementById(id) : null) ||
      (typeof doc?.getElementById === "function" ? doc.getElementById(id) : null);
    if (node?.textContent) texts.push(node.textContent);
  }
  return texts.join(" ");
}

export function normalizeHintText(el) {
  const parts = [
    el?.name || "",
    el?.id || "",
    el?.placeholder || "",
    el?.getAttribute?.("aria-label") || "",
    el?.getAttribute?.("data-testid") || "",
    el?.getAttribute?.("data-test") || "",
    el?.getAttribute?.("data-cy") || "",
    el?.getAttribute?.("data-pw") || "",
    getDescribedByText(el),
  ];
  if (el?.labels && el.labels.length > 0) {
    for (const lbl of el.labels) {
      if (lbl?.textContent) parts.push(lbl.textContent);
    }
  }
  const raw = parts.filter(Boolean).join(" ");
  const normalized = tokenizeHintString(raw);
  return normalized && normalized !== raw ? `${raw} ${normalized}` : raw;
}

function getFieldHintText(el) {
  return normalizeHintText(el);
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
  for (const candidate of collectElementsInRoot(form, "input")) {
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
  for (const candidate of collectElementsInRoot(form, "input, select")) {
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

function formHasCreditCardContext(el) {
  const form = el?.form;
  if (!form || typeof form.querySelectorAll !== "function") return false;
  for (const candidate of collectElementsInRoot(form, "input, select")) {
    if (candidate === el) continue;
    const ac = parseAutocompleteToken(candidate.autocomplete);
    if (ac.startsWith("cc-")) return true;
    const hint = getFieldHintText(candidate);
    if (CC_NUMBER_RE.test(hint) || CC_EXP_RE.test(hint) || CC_EXP_MONTH_RE.test(hint) || CC_EXP_YEAR_RE.test(hint)) {
      return true;
    }
  }
  return false;
}

function formHasLoginCta(el) {
  const container = el?.form;
  if (!container || typeof container.querySelectorAll !== "function") return false;
  const controls = container.querySelectorAll("button, input[type='submit'], input[type='button'], [role='button']");
  for (const ctrl of controls) {
    const label = `${ctrl?.textContent || ""} ${ctrl?.value || ""} ${ctrl?.getAttribute?.("aria-label") || ""}`.trim();
    if (LOGIN_CTA_RE.test(label)) return true;
  }
  return false;
}

function formLooksLikeLogin(el) {
  const form = el?.form;
  if (!form) return false;
  const meta = tokenizeHintString([
    form.id || "",
    form.name || "",
    typeof form.className === "string" ? form.className : "",
    form.getAttribute?.("action") || "",
    form.getAttribute?.("data-testid") || "",
    form.getAttribute?.("aria-label") || "",
  ].join(" "));
  return LOGIN_FORM_RE.test(meta);
}

function collectElementsInRoot(root, selector) {
  const seen = new Set();
  const out = [];
  for (const searchRoot of collectSearchRoots(root)) {
    if (!searchRoot || typeof searchRoot.querySelectorAll !== "function") continue;
    for (const el of searchRoot.querySelectorAll(selector)) {
      if (el && !seen.has(el)) {
        seen.add(el);
        out.push(el);
      }
    }
  }
  return out;
}

function getEffectiveMaxLength(el) {
  if (!el) return -1;
  if (typeof el.maxLength === "number" && el.maxLength > 0) return el.maxLength;
  const attr = el.getAttribute?.("maxlength");
  if (attr !== null && attr !== undefined && attr !== "") {
    const parsed = Number.parseInt(String(attr), 10);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return -1;
}

function isSingleCharOtpCandidate(el) {
  if (!el || isSelectElement(el) || !isEligibleInput(el)) return false;
  const type = (el.type || "text").toLowerCase();
  if (type === "password" || type === "search" || type === "email" || type === "url") return false;
  const role = (el.getAttribute?.("role") || "").toLowerCase();
  if (role === "searchbox") return false;
  return getEffectiveMaxLength(el) === 1;
}

/**
 * Detect a 4-to-8 box segmented OTP group (`maxlength="1"`) containing `anchorEl`.
 * Returns the ordered array of box inputs, or `[]` if `anchorEl` is not part of a segmented OTP group.
 */
export function findOtpInputGroup(anchorEl) {
  if (!isSingleCharOtpCandidate(anchorEl)) return [];

  const containers = [];
  if (anchorEl.form) containers.push(anchorEl.form);
  let cursor = anchorEl.parentElement || anchorEl.parentNode;
  for (let depth = 0; depth < 4 && cursor; depth++) {
    if (typeof cursor.querySelectorAll === "function" && !containers.includes(cursor)) {
      containers.push(cursor);
    }
    cursor = cursor.parentElement || cursor.parentNode;
  }
  const rootNode = anchorEl.getRootNode?.();
  if (rootNode && typeof rootNode.querySelectorAll === "function" && !containers.includes(rootNode)) {
    containers.push(rootNode);
  }

  for (const container of containers) {
    const candidates = collectElementsInRoot(container, "input").filter(isSingleCharOtpCandidate);
    if (candidates.length < 4 || candidates.length > 8) continue;
    if (!candidates.includes(anchorEl)) continue;

    const containerMeta = tokenizeHintString([
      container.id || "",
      typeof container.className === "string" ? container.className : "",
      container.getAttribute?.("aria-label") || "",
      container.getAttribute?.("data-testid") || "",
    ].join(" "));

    const hasOtpSignal =
      OTP_GROUP_CONTEXT_RE.test(containerMeta) ||
      candidates.some((box) => {
        const ac = parseAutocompleteToken(box.autocomplete);
        const type = (box.type || "text").toLowerCase();
        const inputMode = (box.inputMode || box.getAttribute?.("inputmode") || "").toLowerCase();
        const pattern = String(box.pattern || box.getAttribute?.("pattern") || "");
        const hint = getFieldHintText(box);
        return (
          ac === "one-time-code" ||
          inputMode === "numeric" ||
          type === "tel" ||
          type === "number" ||
          /\[0-9\]|\\d/.test(pattern) ||
          OTP_GROUP_CONTEXT_RE.test(hint)
        );
      });

    if (hasOtpSignal) {
      return candidates;
    }
  }
  return [];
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

  // 0. Reject search boxes & combobox site-search fields unless explicitly tagged with auth autocomplete
  if (!isSelect) {
    const role = (input.getAttribute?.("role") || "").toLowerCase();
    const inputMode = (input.inputMode || input.getAttribute?.("inputmode") || "").toLowerCase();
    const ariaAuto = (input.getAttribute?.("aria-autocomplete") || "").toLowerCase();
    const hasExplicitAuthAC =
      ac === "username" || ac === "current-password" || ac === "new-password" || ac === "one-time-code";
    if (!hasExplicitAuthAC) {
      if (type === "search" || role === "searchbox" || inputMode === "search" || ariaAuto === "list") {
        return null;
      }
      if (type === "text" && SEARCH_HINT_RE.test(hint) && !formHasPasswordInput(input)) {
        return null;
      }
    }
  }

  // 1. OTP / 2FA (single field or 4-to-8 box segmented OTP group)
  if (!isSelect) {
    if (ac === "one-time-code" || (type !== "password" && OTP_HINT_RE.test(hint))) {
      return "totpOtp";
    }
    if (type !== "password" && OTP_SECURITY_CODE_RE.test(hint) && !formHasCreditCardContext(input) && formLooksLikeLogin(input)) {
      return "totpOtp";
    }
    if (findOtpInputGroup(input).length >= 4) {
      return "totpOtp";
    }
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
    if (formHasPasswordInput(input)) return "usernameStep";
    if (
      !formHasNonEmailIdentityField(input) &&
      (formHasLoginCta(input) || formLooksLikeLogin(input) || /\b(login|sign\s*in|user|acct|account)\b/i.test(hint))
    ) {
      return "usernameStep";
    }
    return "email";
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

/** Find paired username/password/confirm inputs around a focused or submitted input (Shadow DOM aware). */
export function findFormPair(anchorInput) {
  const root = anchorInput?.form || anchorInput?.getRootNode?.() || anchorInput?.ownerDocument;
  if (!root || typeof root.querySelectorAll !== "function") {
    return { usernameInput: null, passwordInput: null, confirmInput: null, isSignup: false };
  }
  const inputs = collectElementsInRoot(root, "input").filter(isEligibleInput);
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
 * Find the highest-priority login/OTP input in `root`, skipping searchboxes and non-auth inputs.
 * Priority: valid classified `active` -> empty OTP -> login/signup password -> usernameStep -> any OTP.
 */
export function findBestLoginTarget(root = typeof document !== "undefined" ? document : null, active = null) {
  if (active && active.isConnected !== false && classifyInput(active)) {
    return active;
  }
  if (!root) return null;
  const inputs = collectElementsInRoot(root, "input").filter(isEligibleInput);
  let emptyOtp = null;
  let anyOtp = null;
  let emptyPass = null;
  let anyPass = null;
  let emptyUser = null;
  let anyUser = null;

  for (const el of inputs) {
    const kind = classifyInput(el);
    if (!kind) continue;
    const isEmpty = !String(el.value || "").trim();
    if (kind === "totpOtp") {
      const group = findOtpInputGroup(el);
      const firstBox = group.length >= 4 ? group[0] : el;
      const groupEmpty = group.length >= 4 ? group.every((b) => !String(b.value || "").trim()) : isEmpty;
      if (!anyOtp) anyOtp = firstBox;
      if (!emptyOtp && groupEmpty) emptyOtp = firstBox;
    } else if (kind === "loginPassword" || kind === "signupNewPassword") {
      if (!anyPass) anyPass = el;
      if (!emptyPass && isEmpty) emptyPass = el;
    } else if (kind === "usernameStep") {
      if (!anyUser) anyUser = el;
      if (!emptyUser && isEmpty) emptyUser = el;
    }
  }
  return emptyOtp || emptyPass || anyPass || emptyUser || anyUser || anyOtp || null;
}

/** Inspect current DOM (including open ShadowRoots) for multi-step login progression state. */
export function detectStepState(root = typeof document !== "undefined" ? document : null) {
  const empty = {
    hasUsername: false,
    hasPassword: false,
    hasOtp: false,
    emptyUsernameTarget: null,
    emptyPasswordTarget: null,
    emptyOtpTarget: null,
  };
  if (!root) return empty;
  const inputs = collectElementsInRoot(root, "input").filter(isEligibleInput);
  for (const el of inputs) {
    const kind = classifyInput(el);
    if (!kind) continue;
    const isEmpty = !String(el.value || "").trim();
    if (kind === "usernameStep") {
      empty.hasUsername = true;
      if (!empty.emptyUsernameTarget && isEmpty) empty.emptyUsernameTarget = el;
    } else if (kind === "loginPassword" || kind === "signupNewPassword") {
      empty.hasPassword = true;
      if (!empty.emptyPasswordTarget && isEmpty) empty.emptyPasswordTarget = el;
    } else if (kind === "totpOtp") {
      empty.hasOtp = true;
      if (!empty.emptyOtpTarget) {
        const group = findOtpInputGroup(el);
        if (group.length >= 4) {
          if (group.every((b) => !String(b.value || "").trim())) {
            empty.emptyOtpTarget = group[0];
          }
        } else if (isEmpty) {
          empty.emptyOtpTarget = el;
        }
      }
    }
  }
  return empty;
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
  const fields = collectElementsInRoot(root, "input, select").filter(isEligibleInput);
  if (anchorEl && !fields.includes(anchorEl) && isEligibleInput(anchorEl)) {
    fields.unshift(anchorEl);
  }
  return fields;
}

/**
 * Fill either a single OTP input or a 4-to-8 box segmented OTP input group digit-by-digit.
 */
export function fillOtpFields(targetInput, rawCode) {
  const code = String(rawCode ?? "").replace(/\s+/g, "");
  if (!targetInput || !code) {
    return { filledOtp: false, filledCount: 0, segmented: false };
  }
  const group = findOtpInputGroup(targetInput);
  if (group.length >= 4 && code.length >= 4) {
    const count = Math.min(group.length, code.length);
    let filled = 0;
    const win = targetInput.ownerDocument?.defaultView || globalThis;
    const KeyEvt = win?.KeyboardEvent || globalThis.KeyboardEvent;
    for (let i = 0; i < count; i++) {
      const box = group[i];
      const ch = code[i];
      try {
        box.focus?.();
      } catch {
        // Ignore focus errors in mock DOM
      }
      if (setNativeInputValue(box, ch)) {
        filled++;
        if (typeof box.dispatchEvent === "function" && typeof KeyEvt === "function") {
          try {
            box.dispatchEvent(new KeyEvt("keydown", { key: ch, bubbles: true, composed: true }));
            box.dispatchEvent(new KeyEvt("keyup", { key: ch, bubbles: true, composed: true }));
          } catch {
            // Ignore KeyboardEvent constructor issues in mock DOM
          }
        }
      }
    }
    return { filledOtp: filled > 0, filledCount: filled, segmented: true };
  }
  const ok = setNativeInputValue(targetInput, code);
  return { filledOtp: ok, filledCount: ok ? 1 : 0, segmented: false };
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
    const otpRes = fillOtpFields(targetInput, secret.totp);
    return {
      filledUsername: false,
      filledPassword: false,
      filledOtp: otpRes.filledOtp,
      segmentedOtp: otpRes.segmented,
      filledCount: otpRes.filledCount,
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
