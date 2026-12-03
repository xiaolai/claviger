/**
 * Claviger MV3 Extension — DOM Field Classifier, Shadow DOM Traversal & React-Safe Filler
 */

const USERNAME_HINT_RE = /\b(user(name)?|email|e-mail|login|account|identifier|apple[-_]?id)\b/i;
const OTP_HINT_RE = /\b(otp|totp|2fa|mfa|one[-_]?time|verification[-_]?code|auth[-_]?code|token)\b/i;
const SIGNUP_HINT_RE = /\b(new[-_]?pass|confirm[-_]?pass|repeat[-_]?pass|signup|register|create[-_]?account)\b/i;
const NON_TEXT_TYPES = new Set([
  "hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset", "range", "color",
]);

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

/** Anti-clickjacking visibility and editability check for input elements. */
export function isEligibleInput(input) {
  if (!input || input.disabled || input.readOnly) return false;
  const type = (input.type || "text").toLowerCase();
  if (NON_TEXT_TYPES.has(type)) return false;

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

/** Classify an input into loginPassword, signupNewPassword, totpOtp, usernameStep, or null. */
export function classifyInput(input) {
  if (!isEligibleInput(input)) return null;
  const type = (input.type || "text").toLowerCase();
  const ac = (input.autocomplete || "").toLowerCase().trim();
  const hint = [
    input.name || "",
    input.id || "",
    input.placeholder || "",
    input.getAttribute?.("aria-label") || "",
  ].join(" ");

  if (ac === "one-time-code" || (type !== "password" && OTP_HINT_RE.test(hint))) {
    return "totpOtp";
  }
  if (type === "password" || ac === "current-password" || ac === "new-password") {
    if (ac === "new-password" || SIGNUP_HINT_RE.test(hint)) {
      return "signupNewPassword";
    }
    return "loginPassword";
  }
  if (type === "email" || ac === "username" || ac === "email") {
    return "usernameStep";
  }
  if ((type === "text" || type === "tel") && USERNAME_HINT_RE.test(hint)) {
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
 * React 16+ / Vue / Angular / Web-Component safe value setter.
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

/** Fill username and/or password (or OTP) safely on a form pair. */
export function fillCredentialFields(targetInput, secret) {
  const kind = classifyInput(targetInput);
  if (!kind) return { filledUsername: false, filledPassword: false, filledOtp: false };

  if (kind === "totpOtp" && secret.totp) {
    return {
      filledUsername: false,
      filledPassword: false,
      filledOtp: setNativeInputValue(targetInput, secret.totp),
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
  return { filledUsername, filledPassword, filledOtp: false };
}
