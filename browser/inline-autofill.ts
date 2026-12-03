/**
 * Claviger Browser Extension — Inline Autofill Content Module
 *
 * Detects login/password form fields across standard DOM and open Shadow DOM,
 * anchors a closed Shadow DOM dropdown to the focused username/password input
 * (zero page layout breakage), queries metadata ONLY on focus (no passwords),
 * and fetches + fills the single selected credential ONLY on a trusted user
 * click (`event.isTrusted === true`) while the picker host is visible.
 */

export interface AutofillCredentialMetadata {
  readonly id: string;
  readonly name: string;
  readonly username: string;
  readonly origin: string;
}

export interface AutofillCredentialSecret {
  readonly id: string;
  readonly username: string;
  readonly password: string;
  readonly origin: string;
}

export interface AutofillCredential extends AutofillCredentialMetadata {
  readonly password: string;
}

export interface DetectedLoginForm {
  readonly root: Document | ShadowRoot;
  readonly form: HTMLFormElement | null;
  readonly usernameInput: HTMLInputElement | null;
  readonly passwordInput: HTMLInputElement;
}

export interface SubmittedCredentialCapture {
  readonly origin: string;
  readonly url: string;
  readonly username: string;
  readonly password: string;
  readonly isSignup: boolean;
}

export interface InlineAutofillTransport {
  /** Returns metadata ONLY (no passwords) for the given HTTPS origin. */
  queryCredentials(origin: string): Promise<readonly AutofillCredentialMetadata[]>;
  /** Fetches the single selected credential's secret on trusted user click. */
  resolveCredentialSecret(
    credentialId: string,
    origin: string,
  ): Promise<AutofillCredentialSecret | null>;
  reportFormSubmission?(capture: SubmittedCredentialCapture): Promise<void> | void;
}

const USERNAME_HINT_RE = /\b(user(name)?|email|login|account|identifier|id)\b/i;
const HOST_TAG = "claviger-inline-autofill-host";

/**
 * Recursively collect all open ShadowRoots starting from a document or element.
 */
export function collectSearchRoots(root: Document | ShadowRoot): Array<Document | ShadowRoot> {
  const roots: Array<Document | ShadowRoot> = [root];
  const queue: Array<Document | ShadowRoot> = [root];
  while (queue.length > 0) {
    const current = queue.shift()!;
    const elements = current.querySelectorAll ? Array.from(current.querySelectorAll("*")) : [];
    for (const el of elements) {
      const shadow = (el as HTMLElement).shadowRoot;
      if (shadow) {
        roots.push(shadow);
        queue.push(shadow);
      }
    }
  }
  return roots;
}

export function isEligibleInput(input: HTMLInputElement | null | undefined): input is HTMLInputElement {
  if (!input) return false;
  if (input.disabled || input.readOnly) return false;
  const type = (input.type || "text").toLowerCase();
  if (type === "hidden" || type === "submit" || type === "button" || type === "checkbox" || type === "radio") {
    return false;
  }
  if (typeof input.getBoundingClientRect === "function") {
    const rect = input.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) {
      return false;
    }
  }
  return true;
}

export function isPasswordInput(input: HTMLInputElement): boolean {
  if (!isEligibleInput(input)) return false;
  const type = (input.type || "").toLowerCase();
  const ac = (input.autocomplete || "").toLowerCase();
  return type === "password" || ac === "current-password" || ac === "new-password";
}

export function isUsernameInput(input: HTMLInputElement): boolean {
  if (!isEligibleInput(input)) return false;
  if (isPasswordInput(input)) return false;
  const type = (input.type || "text").toLowerCase();
  if (type !== "text" && type !== "email" && type !== "tel") return false;
  const ac = (input.autocomplete || "").toLowerCase();
  if (ac === "username" || ac === "email") return true;
  if (type === "email") return true;
  const hint = `${input.name || ""} ${input.id || ""} ${input.placeholder || ""} ${input.getAttribute?.("aria-label") || ""}`;
  return USERNAME_HINT_RE.test(hint);
}

/**
 * Detect login/password forms across standard DOM and open Shadow DOM.
 */
export function detectLoginForms(doc: Document): DetectedLoginForm[] {
  const results: DetectedLoginForm[] = [];
  const roots = collectSearchRoots(doc);

  for (const root of roots) {
    const inputs = Array.from(root.querySelectorAll("input")) as HTMLInputElement[];
    const passwordInputs = inputs.filter(isPasswordInput);
    const seenForms = new Set<HTMLFormElement>();

    for (const passwordInput of passwordInputs) {
      const form = passwordInput.form ?? null;
      if (form && seenForms.has(form)) {
        continue;
      }
      if (form) {
        seenForms.add(form);
      }

      const scopeInputs = form
        ? (Array.from(form.querySelectorAll("input")) as HTMLInputElement[])
        : inputs;
      const pwIndex = scopeInputs.indexOf(passwordInput);
      const candidates = pwIndex >= 0 ? scopeInputs.slice(0, pwIndex) : scopeInputs;

      let usernameInput: HTMLInputElement | null = null;
      for (let i = candidates.length - 1; i >= 0; i--) {
        if (isUsernameInput(candidates[i])) {
          usernameInput = candidates[i];
          break;
        }
      }

      results.push({ root, form, usernameInput, passwordInput });
    }
  }

  return results;
}

/**
 * Normalize an origin string for strict HTTPS credential matching.
 */
export function normalizeHttpsOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Strip query strings and fragments from an HTTPS URL before saving.
 */
export function stripUrlQueryAndFragment(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    return `${parsed.origin.toLowerCase()}${parsed.pathname}`;
  } catch {
    return null;
  }
}

/**
 * Match credential metadata strictly against the current HTTPS origin.
 * Strips any accidental password field so metadata never retains secrets.
 */
export function matchCredentialsForOrigin(
  credentials: readonly AutofillCredentialMetadata[],
  pageUrl: string,
): AutofillCredentialMetadata[] {
  const origin = normalizeHttpsOrigin(pageUrl);
  if (!origin) return [];
  return credentials
    .filter((cred) => normalizeHttpsOrigin(cred.origin) === origin)
    .map((cred) => ({
      id: cred.id,
      name: cred.name,
      username: cred.username,
      origin: cred.origin,
    }));
}

/**
 * Verify that the picker host element is currently attached and visible.
 */
export function isHostElementVisible(host: HTMLElement | null): boolean {
  if (!host || !host.parentNode) return false;
  if ("isConnected" in host && host.isConnected === false) return false;
  if (host.style?.display === "none" || host.style?.visibility === "hidden" || host.style?.opacity === "0") {
    return false;
  }
  if (typeof host.getBoundingClientRect === "function") {
    const rect = host.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) {
      return false;
    }
  }
  return true;
}

/**
 * Set an input value cleanly so React/Vue/Angular and native listeners all observe it.
 */
export function setNativeInputValue(input: HTMLInputElement, value: string): void {
  const proto = Object.getPrototypeOf(input);
  const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : undefined;
  if (descriptor && typeof descriptor.set === "function") {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
  if (typeof input.dispatchEvent === "function") {
    const EventCtor = (globalThis as { Event?: typeof Event }).Event;
    if (typeof EventCtor === "function") {
      input.dispatchEvent(new EventCtor("input", { bubbles: true, composed: true }));
      input.dispatchEvent(new EventCtor("change", { bubbles: true, composed: true }));
    }
  }
}

/**
 * Fill a detected login form with the user-selected credential secret.
 */
export function fillDetectedForm(form: DetectedLoginForm, credential: AutofillCredentialSecret): boolean {
  if (!isEligibleInput(form.passwordInput)) return false;
  if (form.usernameInput && isEligibleInput(form.usernameInput)) {
    setNativeInputValue(form.usernameInput, credential.username);
  }
  setNativeInputValue(form.passwordInput, credential.password);
  return true;
}

/**
 * Controller that manages inline autofill dropdowns and submission capture
 * without ever auto-filling silently on page load or caching passwords on focus.
 */
export class InlineAutofillController {
  private readonly doc: Document;
  private readonly transport: InlineAutofillTransport;
  private readonly pageUrl: () => string;
  private hostEl: HTMLElement | null = null;
  private activeForm: DetectedLoginForm | null = null;
  private activeAnchor: HTMLInputElement | null = null;
  private matchedCredentials: AutofillCredentialMetadata[] = [];
  private disposed = false;

  constructor(
    doc: Document,
    transport: InlineAutofillTransport,
    pageUrl: () => string = () => doc.location?.href ?? "",
  ) {
    this.doc = doc;
    this.transport = transport;
    this.pageUrl = pageUrl;
  }

  /**
   * Handle user focus on a username or password input.
   * Queries metadata ONLY (no passwords) and renders the closed Shadow DOM dropdown.
   * Never fills inputs automatically.
   */
  async handleFieldFocus(input: HTMLInputElement): Promise<readonly AutofillCredentialMetadata[]> {
    if (this.disposed) return [];
    const forms = detectLoginForms(this.doc);
    const matchedForm = forms.find(
      (f) => f.usernameInput === input || f.passwordInput === input,
    );
    if (!matchedForm) {
      this.closeDropdown();
      return [];
    }

    const origin = normalizeHttpsOrigin(this.pageUrl());
    if (!origin) {
      this.closeDropdown();
      return [];
    }

    const all = await this.transport.queryCredentials(origin);
    const matched = matchCredentialsForOrigin(all, this.pageUrl());

    if (matched.length === 0) {
      this.closeDropdown();
      return [];
    }

    this.activeForm = matchedForm;
    this.activeAnchor = input;
    this.matchedCredentials = matched;
    this.renderDropdown(input, matched);
    return matched;
  }

  /**
   * Explicitly fetch and fill a single credential ONLY on a trusted user click
   * while the picker host is visible and the origin still matches.
   */
  async selectCredential(
    credentialId: string,
    event: { readonly isTrusted?: boolean } | null | undefined,
  ): Promise<boolean> {
    if (this.disposed || !this.activeForm) return false;
    if (!event || event.isTrusted !== true) return false;
    if (!isHostElementVisible(this.hostEl)) return false;

    const currentOrigin = normalizeHttpsOrigin(this.pageUrl());
    if (!currentOrigin) {
      this.closeDropdown();
      return false;
    }

    const meta = this.matchedCredentials.find((c) => c.id === credentialId);
    if (!meta || normalizeHttpsOrigin(meta.origin) !== currentOrigin) {
      this.closeDropdown();
      return false;
    }

    const formToFill = this.activeForm;
    const secret = await this.transport.resolveCredentialSecret(credentialId, currentOrigin);
    this.closeDropdown();

    if (!secret || normalizeHttpsOrigin(secret.origin) !== currentOrigin) {
      return false;
    }

    return fillDetectedForm(formToFill, secret);
  }

  /**
   * Capture a user-triggered (`isTrusted`) POST login/signup form submission
   * and strip query strings/fragments from the saved URI before forwarding.
   */
  async handleFormSubmit(
    form: DetectedLoginForm,
    submitEvent: { readonly isTrusted?: boolean } | null | undefined,
  ): Promise<SubmittedCredentialCapture | null> {
    if (this.disposed) return null;
    if (!submitEvent || submitEvent.isTrusted !== true) return null;
    if (!form.form || (form.form.method || "").toLowerCase() !== "post") return null;

    const origin = normalizeHttpsOrigin(this.pageUrl());
    const cleanUrl = stripUrlQueryAndFragment(this.pageUrl());
    if (!origin || !cleanUrl) return null;

    const password = form.passwordInput.value ?? "";
    const username = form.usernameInput?.value?.trim() ?? "";
    if (!password) return null;

    const passwordInputs = (Array.from(form.form.querySelectorAll("input")) as HTMLInputElement[]).filter(
      isPasswordInput,
    );
    const isSignup =
      passwordInputs.length >= 2 ||
      (form.passwordInput.autocomplete || "").toLowerCase() === "new-password";

    const capture: SubmittedCredentialCapture = {
      origin,
      url: cleanUrl,
      username,
      password,
      isSignup,
    };

    if (this.transport.reportFormSubmission) {
      await this.transport.reportFormSubmission(capture);
    }
    return capture;
  }

  closeDropdown(): void {
    if (this.hostEl && this.hostEl.parentNode) {
      this.hostEl.parentNode.removeChild(this.hostEl);
    }
    this.hostEl = null;
    this.activeForm = null;
    this.activeAnchor = null;
    this.matchedCredentials = [];
  }

  dispose(): void {
    this.disposed = true;
    this.closeDropdown();
  }

  isDropdownOpen(): boolean {
    return this.hostEl !== null;
  }

  getCachedMetadataCountForAudit(): number {
    return this.matchedCredentials.length;
  }

  private renderDropdown(anchor: HTMLInputElement, credentials: readonly AutofillCredentialMetadata[]): void {
    if (this.hostEl && this.hostEl.parentNode) {
      this.hostEl.parentNode.removeChild(this.hostEl);
    }
    this.hostEl = null;

    if (!this.doc.body || typeof this.doc.createElement !== "function") {
      return;
    }

    const rect = anchor.getBoundingClientRect();
    const host = this.doc.createElement(HOST_TAG);
    host.setAttribute("data-claviger-inline-autofill", "true");
    host.style.position = "fixed";
    host.style.left = `${Math.max(0, Math.round(rect.left))}px`;
    host.style.top = `${Math.max(0, Math.round(rect.bottom + 4))}px`;
    host.style.width = `${Math.max(220, Math.round(rect.width))}px`;
    host.style.zIndex = "2147483647";
    host.style.pointerEvents = "auto";

    const container: ShadowRoot | HTMLElement =
      typeof host.attachShadow === "function" ? host.attachShadow({ mode: "closed" }) : host;

    const style = this.doc.createElement("style");
    style.textContent = [
      ":host { all: initial; display: block; font-family: system-ui, -apple-system, sans-serif; }",
      ".claviger-menu { background: #16181d; color: #f3f4f6; border: 1px solid #2e3340; border-radius: 8px; box-shadow: 0 8px 24px rgba(0,0,0,0.32); overflow: hidden; }",
      ".claviger-header { font-size: 11px; letter-spacing: 0.04em; text-transform: uppercase; color: #9ca3af; padding: 6px 10px; border-bottom: 1px solid #262a34; }",
      ".claviger-item { display: flex; flex-direction: column; width: 100%; text-align: left; background: transparent; border: 0; color: inherit; padding: 8px 10px; cursor: pointer; }",
      ".claviger-item:hover, .claviger-item:focus { background: #232734; outline: none; }",
      ".claviger-name { font-size: 13px; font-weight: 600; }",
      ".claviger-user { font-size: 12px; color: #9ca3af; }",
    ].join("\n");
    container.appendChild(style);

    const menu = this.doc.createElement("div");
    menu.className = "claviger-menu";
    menu.setAttribute("role", "listbox");
    menu.setAttribute("aria-label", "Claviger autofill suggestions");

    const header = this.doc.createElement("div");
    header.className = "claviger-header";
    header.textContent = "Claviger Autofill";
    menu.appendChild(header);

    for (const cred of credentials) {
      const btn = this.doc.createElement("button");
      btn.type = "button";
      btn.className = "claviger-item";
      btn.setAttribute("role", "option");
      btn.setAttribute("data-credential-id", cred.id);

      const nameEl = this.doc.createElement("span");
      nameEl.className = "claviger-name";
      nameEl.textContent = cred.name;
      btn.appendChild(nameEl);

      const userEl = this.doc.createElement("span");
      userEl.className = "claviger-user";
      userEl.textContent = cred.username;
      btn.appendChild(userEl);

      btn.addEventListener("click", (event) => {
        if (!event || event.isTrusted !== true) {
          return;
        }
        event.preventDefault();
        event.stopPropagation();
        void this.selectCredential(cred.id, event);
      });
      menu.appendChild(btn);
    }

    container.appendChild(menu);
    this.doc.body.appendChild(host);
    this.hostEl = host;
  }
}
