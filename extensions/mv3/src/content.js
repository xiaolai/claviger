/**
 * Claviger MV3 Content Script — Inline Field Badge, Adaptive Light/Dark Closed-Shadow Dropdown,
 * Interactive Password Suggestion Popover, ⌘\ / Ctrl+\ Shortcut, Multi-Step Capture & 90s Save/Update Toast
 */

import { mv3T } from "./i18n.js";
import { normalizeAllowedOrigin } from "./origin.js";
import {
  classifyInput,
  collectSearchRoots,
  detectStepState,
  fillCardFields,
  fillCredentialFields,
  fillIdentityFields,
  fillOtpFields,
  findBestLoginTarget,
  findFormPair,
  findOtpInputGroup,
  getFieldCategory,
} from "./dom-autofill.js";

const HOST_TAG = "claviger-inline-host";
const FIELD_ICON_TAG = "claviger-field-icon";
const TOAST_TAG = "claviger-toast-host";
const PASSKEY_HOST_TAG = "claviger-passkey-host";
const WEBAUTHN_CHANNEL = "claviger:webauthn:v1";
const FIELD_ICON_SIZE = 20;
const FIELD_ICON_RIGHT_INSET = 8;

const SHARED_HOST_CSS = `
  :host {
    all: initial;
    color-scheme: light dark;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
    --bg: #ffffff;
    --surface: #f1f5f9;
    --hover: #e2e8f0;
    --border: #cbd5e1;
    --border-subtle: #e2e8f0;
    --fg: #0f172a;
    --muted: #475569;
    --accent: #1d4ed8;
    --accent-hover: #1e40af;
    --accent-fg: #ffffff;
    --badge-bg: #e2e8f0;
    --badge-fg: #1e293b;
    --tok-letter: #0f172a;
    --tok-digit: #1d4ed8;
    --tok-symbol: #b45309;
    --shadow: rgba(15, 23, 42, 0.2);
  }
  @media (prefers-color-scheme: dark) {
    :host {
      --bg: #0f172a;
      --surface: #1e293b;
      --hover: #293548;
      --border: #334155;
      --border-subtle: #1e293b;
      --fg: #f8fafc;
      --muted: #94a3b8;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --accent-fg: #ffffff;
      --badge-bg: #334155;
      --badge-fg: #f1f5f9;
      --tok-letter: #f8fafc;
      --tok-digit: #60a5fa;
      --tok-symbol: #fbbf24;
      --shadow: rgba(0, 0, 0, 0.42);
    }
  }
`;

const DROPDOWN_CSS = `${SHARED_HOST_CSS}
  .menu {
    position: fixed; z-index: 2147483647; min-width: 270px; max-width: 340px;
    background: var(--bg); color: var(--fg); border: 1px solid var(--border);
    border-radius: 10px; box-shadow: 0 12px 32px var(--shadow); overflow: hidden;
  }
  .hdr {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 8px 12px; font-size: 11px; font-weight: 600; color: var(--muted);
    border-bottom: 1px solid var(--border-subtle); background: var(--surface);
  }
  .row {
    display: flex; align-items: center; gap: 10px; width: 100%; padding: 9px 12px;
    background: transparent; border: 0; color: inherit; text-align: left; cursor: pointer;
  }
  .row:hover, .row[data-active="true"] { background: var(--hover); }
  .row:focus-visible, .btn:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .badge {
    width: 26px; height: 26px; border-radius: 7px; flex-shrink: 0;
    background: var(--badge-bg); color: var(--badge-fg);
    font-size: 12px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center;
  }
  .row-body { min-width: 0; flex: 1; display: flex; flex-direction: column; }
  .title { font-size: 13px; font-weight: 600; color: var(--fg); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sub { font-size: 11px; color: var(--muted); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .cta { color: var(--accent); font-weight: 600; }
  .gen-box {
    padding: 10px 12px; display: flex; flex-direction: column; gap: 8px;
    border-bottom: 1px solid var(--border-subtle);
  }
  .gen-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .gen-label { font-size: 11px; font-weight: 600; color: var(--muted); }
  .gen-toggle {
    display: inline-flex; align-items: center; gap: 5px; font-size: 11px; color: var(--fg); cursor: pointer;
  }
  .gen-preview {
    padding: 8px 10px; border-radius: 7px; background: var(--surface); border: 1px solid var(--border);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; font-weight: 600;
    word-break: break-all; line-height: 1.4;
  }
  .tok-letter { color: var(--tok-letter); }
  .tok-digit { color: var(--tok-digit); }
  .tok-symbol { color: var(--tok-symbol); }
  .gen-acts { display: flex; gap: 6px; }
  .btn {
    border: 0; border-radius: 6px; padding: 6px 10px; font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .btn.primary { flex: 1; background: var(--accent); color: var(--accent-fg); }
  .btn.primary:hover { background: var(--accent-hover); }
  .btn.ghost { background: var(--surface); color: var(--fg); border: 1px solid var(--border); }
  .btn.ghost:hover { background: var(--hover); }
`;

const FIELD_ICON_CSS = `${SHARED_HOST_CSS}
  .field-btn {
    position: fixed; z-index: 2147483646;
    width: 20px; height: 20px; padding: 0; margin: 0; border: 0;
    border-radius: 5px; background: transparent; color: var(--accent);
    display: inline-flex; align-items: center; justify-content: center;
    cursor: pointer; opacity: 0.78;
    transition: opacity 120ms ease, background-color 120ms ease, transform 120ms ease;
  }
  .field-btn:hover {
    opacity: 1; background: var(--surface); transform: scale(1.06);
  }
  .field-btn:focus-visible {
    opacity: 1; outline: 2px solid var(--accent); outline-offset: 1px;
  }
  .field-btn svg {
    width: 14px; height: 14px; display: block; pointer-events: none;
  }
`;

const TOAST_CSS = `${SHARED_HOST_CSS}
  .toast {
    position: fixed; top: 14px; right: 14px; z-index: 2147483647; width: 320px;
    background: var(--bg); color: var(--fg); border: 1px solid var(--border);
    border-radius: 12px; padding: 12px 14px; box-shadow: 0 12px 32px var(--shadow);
  }
  .t-title { font-size: 13px; font-weight: 600; }
  .t-sub { font-size: 12px; color: var(--muted); margin: 4px 0 10px; }
  .t-form { display: flex; flex-direction: column; gap: 7px; margin: 8px 0 11px; }
  .t-field { display: flex; flex-direction: column; gap: 3px; }
  .t-label { font-size: 11px; font-weight: 600; color: var(--muted); }
  .t-input, .t-select {
    width: 100%; box-sizing: border-box;
    padding: 6px 8px; border-radius: 7px;
    border: 1px solid var(--border); background: var(--surface); color: var(--fg);
    font-size: 12px; font-family: inherit;
  }
  .t-input:focus-visible, .t-select:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 1px;
  }
  .t-actions { display: flex; gap: 8px; }
  button {
    flex: 1; padding: 6px 10px; border-radius: 7px; border: 0; font-size: 12px;
    font-weight: 600; cursor: pointer;
  }
  button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .primary { background: var(--accent); color: var(--accent-fg); }
  .primary:hover { background: var(--accent-hover); }
  .ghost { background: var(--surface); color: var(--fg); border: 1px solid var(--border); }
  .ghost:hover { background: var(--hover); }
`;

const PASSKEY_CSS = `${SHARED_HOST_CSS}
  .backdrop {
    position: fixed; inset: 0; z-index: 2147483647;
    background: rgba(15, 23, 42, 0.36);
    display: flex; align-items: flex-start; justify-content: flex-end;
    padding: 16px;
  }
  .sheet {
    width: 340px; max-width: calc(100vw - 32px);
    background: var(--bg); color: var(--fg); border: 1px solid var(--border);
    border-radius: 14px; box-shadow: 0 18px 42px var(--shadow); overflow: hidden;
  }
  .pk-hdr {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 12px 14px; background: var(--surface); border-bottom: 1px solid var(--border-subtle);
  }
  .pk-brand { font-size: 12px; font-weight: 700; color: var(--accent); letter-spacing: 0.01em; }
  .pk-close {
    border: 0; background: transparent; color: var(--muted); cursor: pointer;
    font-size: 16px; line-height: 1; padding: 2px 6px; border-radius: 6px;
  }
  .pk-close:hover { background: var(--hover); color: var(--fg); }
  .pk-body { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
  .pk-title { font-size: 14px; font-weight: 600; color: var(--fg); }
  .pk-sub { font-size: 12px; color: var(--muted); line-height: 1.4; }
  .pk-list { display: flex; flex-direction: column; gap: 6px; max-height: 220px; overflow-y: auto; }
  .pk-item {
    display: flex; align-items: center; gap: 10px; width: 100%; padding: 9px 10px;
    background: var(--surface); border: 1px solid var(--border-subtle); border-radius: 9px;
    color: inherit; text-align: left; cursor: pointer;
  }
  .pk-item:hover { background: var(--hover); border-color: var(--border); }
  .pk-item:focus-visible, .pk-btn:focus-visible, .pk-close:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 2px;
  }
  .pk-avatar {
    width: 28px; height: 28px; border-radius: 8px; flex-shrink: 0;
    background: var(--badge-bg); color: var(--badge-fg);
    display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700;
  }
  .pk-meta { min-width: 0; flex: 1; display: flex; flex-direction: column; }
  .pk-name { font-size: 13px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .pk-user { font-size: 11px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .pk-actions { display: flex; flex-direction: column; gap: 7px; padding-top: 2px; }
  .pk-btn {
    width: 100%; padding: 8px 12px; border-radius: 8px; border: 0; font-size: 12px;
    font-weight: 600; cursor: pointer;
  }
  .pk-btn.primary { background: var(--accent); color: var(--accent-fg); }
  .pk-btn.primary:hover { background: var(--accent-hover); }
  .pk-btn.ghost { background: var(--surface); color: var(--fg); border: 1px solid var(--border); }
  .pk-btn.ghost:hover { background: var(--hover); }
`;

let activeInput = null;
let dropdownHost = null;
let dropdownShadow = null;
let dropdownMenu = null;
let toastHost = null;
let passkeyHost = null;
let activeIndex = 0;
let currentRows = [];
const fieldIcons = new Map();
let iconRepositionRaf = null;
let iconSyncRaf = null;
let multiStepProbeTimer = null;
let multiStepProbeInFlight = false;
let suppressFocusDropdownUntil = 0;
let lastCapturedSubmit = { key: "", at: 0 };

function isAllowedFrameForAutofill() {
  if (typeof window === "undefined") return false;
  if (!normalizeAllowedOrigin(window.location.href)) return false;
  if (window === window.top) return true;
  try {
    // Fast same-origin subframe check; same-site cross-subdomain subframes are also verified by background.js
    const topOrigin = window.top?.location?.origin;
    if (topOrigin && normalizeAllowedOrigin(topOrigin) === normalizeAllowedOrigin(window.location.origin)) {
      return true;
    }
  } catch {
    // Cross-origin or same-site subdomain iframe: allow messaging background.js which enforces verifyFrameContext
  }
  return true;
}

function sendBg(msg) {
  return chrome.runtime.sendMessage(msg);
}

/**
 * Compute fixed viewport coordinates for the trailing in-field Claviger icon.
 * Returns null if the input is too small or outside the visible viewport.
 */
export function computeFieldIconRect(inputRect, viewport = {}) {
  if (!inputRect) return null;
  const width = Number(inputRect.width) || 0;
  const height = Number(inputRect.height) || 0;
  const leftEdge = Number(inputRect.left) || 0;
  const topEdge = Number(inputRect.top) || 0;
  const rightEdge = inputRect.right !== undefined ? Number(inputRect.right) : leftEdge + width;
  const bottomEdge = inputRect.bottom !== undefined ? Number(inputRect.bottom) : topEdge + height;
  if (width < 48 || height < 18) return null;

  const vw = Number(viewport.width ?? (typeof window !== "undefined" ? window.innerWidth : 1280)) || 1280;
  const vh = Number(viewport.height ?? (typeof window !== "undefined" ? window.innerHeight : 800)) || 800;
  if (bottomEdge <= 0 || topEdge >= vh || rightEdge <= 0 || leftEdge >= vw) return null;

  const top = Math.round(topEdge + (height - FIELD_ICON_SIZE) / 2);
  const left = Math.round(Math.max(leftEdge + 4, rightEdge - FIELD_ICON_SIZE - FIELD_ICON_RIGHT_INSET));
  return { top, left, size: FIELD_ICON_SIZE };
}

function buildClavigerGlyphSvg(doc) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = doc.createElementNS ? doc.createElementNS(ns, "svg") : doc.createElement("svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  const path = doc.createElementNS ? doc.createElementNS(ns, "path") : doc.createElement("path");
  path.setAttribute(
    "d",
    "M8 1.5L13.2 3.7V7.6C13.2 10.9 11 13.7 8 14.6C5 13.7 2.8 10.9 2.8 7.6V3.7L8 1.5ZM8 5.2C6.9 5.2 6 6.1 6 7.2C6 8 6.5 8.7 7.2 9V11.2H8.8V9C9.5 8.7 10 8 10 7.2C10 6.1 9.1 5.2 8 5.2Z",
  );
  path.setAttribute("fill", "currentColor");
  svg.appendChild(path);
  return svg;
}

function positionFieldIconEntry(input, entry) {
  const doc = input.ownerDocument || (typeof document !== "undefined" ? document : null);
  const connected = typeof input.isConnected === "boolean" ? input.isConnected : Boolean(doc?.contains?.(input));
  if (!connected || !classifyInput(input)) {
    detachFieldIcon(input);
    return false;
  }
  const rect = typeof input.getBoundingClientRect === "function" ? input.getBoundingClientRect() : null;
  const win = doc?.defaultView || (typeof window !== "undefined" ? window : null);
  const pos = computeFieldIconRect(rect, { width: win?.innerWidth, height: win?.innerHeight });
  if (!pos) {
    entry.btn.style.display = "none";
    return false;
  }
  entry.btn.style.display = "inline-flex";
  entry.btn.style.top = `${pos.top}px`;
  entry.btn.style.left = `${pos.left}px`;
  return true;
}

export function detachFieldIcon(input) {
  const entry = fieldIcons.get(input);
  if (!entry) return;
  try {
    entry.resizeObserver?.disconnect?.();
  } catch {
    // Ignore observer disconnect errors
  }
  if (entry.host?.parentNode) {
    entry.host.parentNode.removeChild(entry.host);
  }
  fieldIcons.delete(input);
}

export function detachAllFieldIcons() {
  for (const input of Array.from(fieldIcons.keys())) {
    detachFieldIcon(input);
  }
}

/**
 * Attach a subtle, closed Shadow-DOM trailing Claviger icon inside the right edge
 * of a classified `<input>` without mutating page DOM styles.
 */
export function attachFieldIcon(input, options = {}) {
  if (!input || input.tagName?.toUpperCase() === "SELECT") return null;
  const kind = classifyInput(input);
  if (!kind) return null;
  // Never overlay trailing icons inside 1-character segmented OTP boxes (they collide with centered digits).
  if (kind === "totpOtp" && (input.maxLength === 1 || findOtpInputGroup(input).length >= 4)) {
    return null;
  }

  if (fieldIcons.has(input)) {
    const existing = fieldIcons.get(input);
    positionFieldIconEntry(input, existing);
    return existing;
  }

  const doc = options.document || input.ownerDocument || document;
  const mount = doc.body || doc.documentElement;
  if (!mount || typeof doc.createElement !== "function") return null;

  const host = doc.createElement(FIELD_ICON_TAG);
  const shadow = host.attachShadow({ mode: "closed" });
  const style = doc.createElement("style");
  style.textContent = FIELD_ICON_CSS;

  const btn = doc.createElement("button");
  btn.type = "button";
  btn.className = "field-btn";
  btn.setAttribute("tabindex", "-1");
  const category = getFieldCategory(kind);
  const label =
    category === "card"
      ? "Fill card with Claviger"
      : category === "identity"
        ? "Fill identity with Claviger"
        : "Fill with Claviger";
  btn.setAttribute("aria-label", label);
  btn.setAttribute("title", label);
  btn.appendChild(buildClavigerGlyphSvg(doc));

  const onActivate = options.onClick || ((el) => openForInput(el));
  btn.addEventListener("mousedown", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!e.isTrusted) return;
    void onActivate(input);
  });
  btn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
  });

  shadow.append(style, btn);
  mount.appendChild(host);

  let resizeObserver = null;
  const RO = doc.defaultView?.ResizeObserver || globalThis.ResizeObserver;
  if (typeof RO === "function") {
    resizeObserver = new RO(() => scheduleRepositionFieldIcons());
    try {
      resizeObserver.observe(input);
    } catch {
      resizeObserver = null;
    }
  }

  const entry = { host, shadow, btn, kind, resizeObserver };
  fieldIcons.set(input, entry);
  positionFieldIconEntry(input, entry);
  return entry;
}

export function repositionAllFieldIcons() {
  for (const [input, entry] of Array.from(fieldIcons.entries())) {
    positionFieldIconEntry(input, entry);
  }
}

function scheduleRepositionFieldIcons() {
  if (iconRepositionRaf !== null) return;
  const raf = typeof requestAnimationFrame === "function" ? requestAnimationFrame : (fn) => setTimeout(fn, 0);
  iconRepositionRaf = raf(() => {
    iconRepositionRaf = null;
    repositionAllFieldIcons();
  });
}

/** Scan document + open ShadowRoots and attach/reposition trailing icons on all classified inputs. */
export function syncFieldIcons(root = typeof document !== "undefined" ? document : null, options = {}) {
  if (!root) return 0;
  if (typeof window !== "undefined" && !options.skipTopFrameCheck && !isAllowedFrameForAutofill()) return 0;
  if (typeof window !== "undefined" && !options.skipOriginCheck && !normalizeAllowedOrigin(window.location.href)) return 0;

  const seen = new Set();
  for (const searchRoot of collectSearchRoots(root)) {
    if (!searchRoot || typeof searchRoot.querySelectorAll !== "function") continue;
    for (const input of searchRoot.querySelectorAll("input")) {
      if (classifyInput(input)) {
        seen.add(input);
        attachFieldIcon(input, options);
      }
    }
  }
  for (const tracked of Array.from(fieldIcons.keys())) {
    if (!seen.has(tracked)) {
      detachFieldIcon(tracked);
    }
  }
  return fieldIcons.size;
}

function scheduleSyncFieldIcons() {
  if (iconSyncRaf !== null) return;
  const raf = typeof requestAnimationFrame === "function" ? requestAnimationFrame : (fn) => setTimeout(fn, 16);
  iconSyncRaf = raf(() => {
    iconSyncRaf = null;
    syncFieldIcons();
  });
}

function closeDropdown() {
  if (dropdownHost?.parentNode) dropdownHost.parentNode.removeChild(dropdownHost);
  dropdownHost = null;
  dropdownShadow = null;
  dropdownMenu = null;
  currentRows = [];
  activeIndex = 0;
}

function repositionDropdown() {
  if (!dropdownMenu || !activeInput) return;
  const connected = typeof activeInput.isConnected === "boolean" ? activeInput.isConnected : document.contains(activeInput);
  if (!connected) {
    closeDropdown();
    return;
  }
  positionMenu(dropdownMenu, activeInput);
}

function monogramText(label) {
  const match = String(label || "C").trim().match(/[A-Za-z0-9]/);
  return (match ? match[0] : "C").toUpperCase();
}

function renderColorizedPreview(container, value) {
  container.textContent = "";
  for (const ch of String(value ?? "")) {
    const span = document.createElement("span");
    if (/[0-9]/.test(ch)) span.className = "tok-digit";
    else if (/[A-Za-z]/.test(ch)) span.className = "tok-letter";
    else span.className = "tok-symbol";
    span.textContent = ch;
    container.appendChild(span);
  }
}

function showToast(title, subtitle, actions = []) {
  if (toastHost?.parentNode) toastHost.parentNode.removeChild(toastHost);
  toastHost = document.createElement(TOAST_TAG);
  const shadow = toastHost.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = TOAST_CSS;
  const box = document.createElement("div");
  box.className = "toast";

  const t = document.createElement("div");
  t.className = "t-title";
  t.textContent = title;
  box.appendChild(t);

  if (subtitle) {
    const s = document.createElement("div");
    s.className = "t-sub";
    s.textContent = subtitle;
    box.appendChild(s);
  }

  if (actions.length > 0) {
    const row = document.createElement("div");
    row.className = "t-actions";
    for (const act of actions) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = act.primary ? "primary" : "ghost";
      btn.textContent = act.label;
      btn.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        void act.onClick();
        if (toastHost?.parentNode) toastHost.parentNode.removeChild(toastHost);
      });
      row.appendChild(btn);
    }
    box.appendChild(row);
  } else {
    setTimeout(() => {
      if (toastHost?.parentNode) toastHost.parentNode.removeChild(toastHost);
    }, 3500);
  }

  shadow.append(style, box);
  (document.body || document.documentElement).appendChild(toastHost);
}

/**
 * Show floating Save / Update toast with inline editable Item Title and Folder picker.
 */
export function showSaveOfferToast(offer, folders = [], handlers = {}) {
  const doc = handlers.document || document;
  if (toastHost?.parentNode) toastHost.parentNode.removeChild(toastHost);
  toastHost = doc.createElement(TOAST_TAG);
  const shadow = toastHost.attachShadow({ mode: "closed" });
  const style = doc.createElement("style");
  style.textContent = TOAST_CSS;

  const box = doc.createElement("div");
  box.className = "toast";
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-label", offer?.mode === "update" ? "Update login in Claviger" : "Save login in Claviger");

  const isUpdate = offer?.mode === "update";
  const hostLabel = handlers.hostname || (typeof location !== "undefined" ? location.hostname : "") || "site";

  const titleEl = doc.createElement("div");
  titleEl.className = "t-title";
  titleEl.textContent = isUpdate
    ? `Update password for ${offer.existingItemName || hostLabel}?`
    : `Save login for ${hostLabel}?`;
  box.appendChild(titleEl);

  const subEl = doc.createElement("div");
  subEl.className = "t-sub";
  subEl.textContent = offer?.username || "New login captured (90s)";
  box.appendChild(subEl);

  const formEl = doc.createElement("div");
  formEl.className = "t-form";

  // Inline Item Title editor
  const titleWrap = doc.createElement("label");
  titleWrap.className = "t-field";
  const titleLbl = doc.createElement("span");
  titleLbl.className = "t-label";
  titleLbl.textContent = "Item Title";
  const titleInput = doc.createElement("input");
  titleInput.type = "text";
  titleInput.className = "t-input";
  titleInput.setAttribute("aria-label", "Item title");
  titleInput.value = offer?.defaultName || offer?.existingItemName || hostLabel;
  titleWrap.append(titleLbl, titleInput);

  // Inline Folder picker
  const folderWrap = doc.createElement("label");
  folderWrap.className = "t-field";
  const folderLbl = doc.createElement("span");
  folderLbl.className = "t-label";
  folderLbl.textContent = "Folder";
  const folderSelect = doc.createElement("select");
  folderSelect.className = "t-select";
  folderSelect.setAttribute("aria-label", "Folder");

  const noneOpt = doc.createElement("option");
  noneOpt.value = "";
  noneOpt.textContent = "No Folder";
  folderSelect.appendChild(noneOpt);

  for (const folder of Array.isArray(folders) ? folders : []) {
    if (!folder?.id || !folder?.name) continue;
    const opt = doc.createElement("option");
    opt.value = String(folder.id);
    opt.textContent = String(folder.name);
    folderSelect.appendChild(opt);
  }
  if (offer?.folderId) {
    folderSelect.value = String(offer.folderId);
  }
  folderWrap.append(folderLbl, folderSelect);

  formEl.append(titleWrap, folderWrap);
  box.appendChild(formEl);

  const actionsRow = doc.createElement("div");
  actionsRow.className = "t-actions";

  const saveBtn = doc.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = "primary";
  saveBtn.textContent = isUpdate ? "Update" : "Save";
  saveBtn.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const chosenName = String(titleInput.value || "").trim() || offer?.defaultName || hostLabel;
    const chosenFolderId = String(folderSelect.value || "").trim() || null;
    if (toastHost?.parentNode) toastHost.parentNode.removeChild(toastHost);
    if (typeof handlers.onCommit === "function") {
      void handlers.onCommit({
        offerId: offer?.offerId ?? null,
        name: chosenName,
        folderId: chosenFolderId,
      });
    }
  });

  const dismissBtn = doc.createElement("button");
  dismissBtn.type = "button";
  dismissBtn.className = "ghost";
  dismissBtn.textContent = "Not now";
  dismissBtn.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    if (toastHost?.parentNode) toastHost.parentNode.removeChild(toastHost);
    if (typeof handlers.onDismiss === "function") {
      void handlers.onDismiss();
    }
  });

  actionsRow.append(saveBtn, dismissBtn);
  box.appendChild(actionsRow);
  shadow.append(style, box);
  (doc.body || doc.documentElement).appendChild(toastHost);
  return { host: toastHost, shadow, titleInput, folderSelect, saveBtn, dismissBtn };
}

function positionMenu(menu, input) {
  const rect = input.getBoundingClientRect();
  const top = rect.bottom + 6 + 240 > window.innerHeight ? Math.max(8, rect.top - 180) : rect.bottom + 6;
  menu.style.top = `${Math.round(top)}px`;
  menu.style.left = `${Math.round(Math.max(8, Math.min(rect.left, window.innerWidth - 320)))}px`;
  menu.style.width = `${Math.round(Math.max(270, Math.min(rect.width, 340)))}px`;
}

function buildGeneratorPopover(input) {
  const box = document.createElement("div");
  box.className = "gen-box";

  const head = document.createElement("div");
  head.className = "gen-head";

  const label = document.createElement("span");
  label.className = "gen-label";
  label.textContent = "Suggested Password";

  const toggleLabel = document.createElement("label");
  toggleLabel.className = "gen-toggle";
  const toggle = document.createElement("input");
  toggle.type = "checkbox";
  const toggleText = document.createElement("span");
  toggleText.textContent = "Memorable";
  toggleLabel.append(toggle, toggleText);
  head.append(label, toggleLabel);

  const preview = document.createElement("div");
  preview.className = "gen-preview";
  preview.textContent = "Generating…";

  const acts = document.createElement("div");
  acts.className = "gen-acts";

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn ghost";
  refreshBtn.textContent = "Refresh";

  const fillBtn = document.createElement("button");
  fillBtn.type = "button";
  fillBtn.className = "btn primary";
  fillBtn.textContent = "Fill Password";

  acts.append(refreshBtn, fillBtn);
  box.append(head, preview, acts);

  let candidate = "";
  async function loadCandidate() {
    const mode = toggle.checked ? "passphrase" : "password";
    const gen = await sendBg({ type: "claviger:generatePassword", mode });
    if (gen?.ok && gen.password) {
      candidate = gen.password;
      renderColorizedPreview(preview, candidate);
    } else {
      preview.textContent = "Unavailable";
    }
  }

  toggle.addEventListener("change", () => void loadCandidate());
  refreshBtn.addEventListener("mousedown", (e) => {
    e.preventDefault();
    if (!e.isTrusted) return;
    void loadCandidate();
  });
  fillBtn.addEventListener("mousedown", (e) => {
    e.preventDefault();
    if (!e.isTrusted || !candidate) return;
    fillCredentialFields(input, { password: candidate, fillConfirm: true });
    closeDropdown();
  });

  void loadCandidate();
  return box;
}

function renderDropdown(input, kind, response, options = {}) {
  closeDropdown();
  if (!input || !document.contains(input)) return;

  dropdownHost = document.createElement(HOST_TAG);
  dropdownShadow = dropdownHost.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = DROPDOWN_CSS;
  const menu = document.createElement("div");
  menu.className = "menu";
  dropdownMenu = menu;
  positionMenu(menu, input);

  const category = getFieldCategory(kind);
  const hdr = document.createElement("div");
  hdr.className = "hdr";
  hdr.textContent =
    category === "card"
      ? "Claviger · Credit Cards"
      : category === "identity"
        ? "Claviger · Identities"
        : "Claviger";
  menu.appendChild(hdr);

  const rows = [];
  const showInlineGen =
    Boolean(options.showGenerator) ||
    (response?.ok && response.state?.phase === "open" && kind === "signupNewPassword");

  if (!response?.ok || response.state?.phase !== "open") {
    rows.push({
      badge: "🔒",
      title: "Unlock Claviger with Touch ID",
      sub: response?.state?.connected ? "Vault is locked" : "Open Claviger Desktop",
      cta: true,
      onSelect: async () => {
        if (!response?.state?.connected) {
          showToast(
            "Claviger Desktop bridge not connected",
            "Check Claviger Settings > AutoFill to install the browser native host.",
          );
          closeDropdown();
          return;
        }
        const res = await sendBg({ type: "claviger:unlockTouchID" });
        if (res?.ok && res.state?.phase === "open") {
          void openForInput(input);
        } else {
          showToast(
            "Could not unlock Claviger",
            res?.error || "Unlock Claviger Desktop and try again.",
          );
          closeDropdown();
        }
      },
    });
  } else {
    if (showInlineGen) {
      menu.appendChild(buildGeneratorPopover(input));
    }

    const activeFlowItemId = response.activeMultiStepFlow?.itemId || null;
    const rawItems = response.items || [];
    const items =
      kind === "totpOtp" && activeFlowItemId
        ? [...rawItems].sort((a, b) => (a.id === activeFlowItemId ? -1 : b.id === activeFlowItemId ? 1 : 0))
        : rawItems;

    for (const item of items) {
      const label = item.name || item.username || (category === "card" ? "Card" : category === "identity" ? "Identity" : "Login");
      const isActiveFlowItem = kind === "totpOtp" && activeFlowItemId && item.id === activeFlowItemId;
      const subText =
        category === "card"
          ? item.brand || item.username || "Fill credit card"
          : category === "identity"
            ? item.username || "Fill identity"
            : isActiveFlowItem
              ? "Fill 1-time code (active sign-in)"
              : kind === "totpOtp" && item.hasTOTP
                ? `${item.username} · Fill 1-time code`
                : item.username || "";
      rows.push({
        badge: category === "card" ? "💳" : category === "identity" ? "🪪" : monogramText(label),
        title: label,
        sub: subText,
        onSelect: async () => {
          const initialHref = window.location.href;
          if (category === "card") {
            const res = await sendBg({ type: "claviger:resolveFill", itemId: item.id, userAction: "fillCard" });
            if (res?.ok && res.secret && window.location.href === initialHref) {
              fillCardFields(input, res.secret);
            }
            closeDropdown();
            return;
          }
          if (category === "identity") {
            const res = await sendBg({ type: "claviger:resolveFill", itemId: item.id, userAction: "fillIdentity" });
            if (res?.ok && res.secret && window.location.href === initialHref) {
              fillIdentityFields(input, res.secret);
            }
            closeDropdown();
            return;
          }
          if (kind === "totpOtp") {
            const otp = await sendBg({ type: "claviger:getTotp", itemId: item.id });
            const code = otp?.totp?.code || otp?.totp?.totp || otp?.totp?.value;
            if (otp?.ok && code && window.location.href === initialHref) {
              const otpRes = fillOtpFields(input, code);
              if (otpRes.filledOtp) {
                showToast("Filled 1-time code", `Filled 1-time code for ${label}`);
              }
            }
            closeDropdown();
            return;
          }
          const pair = findFormPair(input);
          const hasPasswordField = Boolean(pair.passwordInput);
          const userAction = kind === "usernameStep" && !hasPasswordField ? "fillUsername" : "fill";
          const res = await sendBg({
            type: "claviger:resolveFill",
            itemId: item.id,
            itemName: label,
            hasTOTP: Boolean(item.hasTOTP),
            fieldKind: kind,
            hasPasswordField,
            userAction,
          });
          if (res?.ok && res.secret && window.location.href === initialHref) {
            fillCredentialFields(input, res.secret);
            if (res.secret.username) {
              void sendBg({ type: "claviger:stepOneUsername", username: res.secret.username });
            }
            if (res.secret.totpCopied) {
              showToast("1-time code copied", "Ready to paste (auto-clears in 30s)");
            }
          }
          closeDropdown();
        },
      });
    }

    if (items.length === 0) {
      if (!showInlineGen && (category === "login" || category === "otp")) {
        rows.push({
          badge: "✦",
          title: "Open generator",
          sub: "Create a strong or memorable password",
          cta: true,
          onSelect: async () => {
            renderDropdown(input, kind, response, { showGenerator: true });
          },
        });
      }
      rows.push({
        badge: "⌕",
        title: "Search vault",
        sub:
          category === "card"
            ? "No saved cards found — add one in Claviger"
            : category === "identity"
              ? "No saved identities found — add one in Claviger"
              : "Open the Claviger toolbar popup to search all logins",
        onSelect: async () => {
          showToast("Search your vault", "Click the Claviger icon in the browser toolbar to search your vault.");
          closeDropdown();
        },
      });
    }
  }

  if (rows.length === 0 && !showInlineGen) {
    closeDropdown();
    return;
  }

  currentRows = rows;
  activeIndex = 0;
  rows.forEach((row, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "row";
    btn.dataset.active = String(idx === 0);

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.setAttribute("aria-hidden", "true");
    badge.textContent = row.badge || monogramText(row.title);

    const body = document.createElement("span");
    body.className = "row-body";
    const t = document.createElement("span");
    t.className = row.cta ? "title cta" : "title";
    t.textContent = row.title;
    body.appendChild(t);
    if (row.sub) {
      const s = document.createElement("span");
      s.className = "sub";
      s.textContent = row.sub;
      body.appendChild(s);
    }

    btn.append(badge, body);
    btn.addEventListener("mousedown", (e) => {
      e.preventDefault();
      if (!e.isTrusted) return;
      void row.onSelect();
    });
    menu.appendChild(btn);
  });

  dropdownShadow.append(style, menu);
  (document.body || document.documentElement).appendChild(dropdownHost);
}

export async function openForInput(input) {
  if (!isAllowedFrameForAutofill()) return;
  if (!normalizeAllowedOrigin(window.location.href)) return;
  const kind = classifyInput(input);
  if (!kind) return;
  activeInput = input;
  const category = getFieldCategory(kind);
  const response =
    category === "card" || category === "identity"
      ? await sendBg({ type: "claviger:queryCategory", category })
      : await sendBg({ type: "claviger:queryOrigin" });
  if (response?.ok === false) return;
  if (activeInput === input) {
    renderDropdown(input, kind, response);
  }
}

export async function probeMultiStepNow() {
  if (multiStepProbeInFlight) return null;
  if (!isAllowedFrameForAutofill()) return null;
  const step = detectStepState(document);
  if (!step.emptyPasswordTarget && !step.emptyOtpTarget) return null;
  multiStepProbeInFlight = true;
  try {
    const res = await sendBg({
      type: "claviger:probeMultiStep",
      hasEmptyPassword: Boolean(step.emptyPasswordTarget),
      hasEmptyOtp: Boolean(step.emptyOtpTarget),
    });
    if (!res?.ok || !res.action) return null;
    const fresh = detectStepState(document);
    if (res.action === "fillPassword" && res.secret?.password && fresh.emptyPasswordTarget) {
      suppressFocusDropdownUntil = Date.now() + 400;
      const filled = fillCredentialFields(fresh.emptyPasswordTarget, res.secret);
      closeDropdown();
      if (filled.filledPassword) {
        if (res.secret.totpCopied) {
          showToast("Password filled · 1-time code copied", "Ready to paste (auto-clears in 30s)");
        } else {
          showToast("Password filled", res.itemName ? `Filled password for ${res.itemName}` : "Filled saved password");
        }
      }
      return { action: "fillPassword", filled };
    }
    if (res.action === "fillOtp" && res.totp && fresh.emptyOtpTarget) {
      suppressFocusDropdownUntil = Date.now() + 400;
      const filled = fillOtpFields(fresh.emptyOtpTarget, res.totp);
      closeDropdown();
      if (filled.filledOtp) {
        showToast("Filled 1-time code", res.itemName ? `Filled 1-time code for ${res.itemName}` : "One-time code filled");
      }
      return { action: "fillOtp", filled };
    }
    return null;
  } catch {
    return null;
  } finally {
    multiStepProbeInFlight = false;
  }
}

function scheduleMultiStepProbe(delayMs = 60) {
  if (multiStepProbeTimer !== null) return;
  multiStepProbeTimer = setTimeout(() => {
    multiStepProbeTimer = null;
    void probeMultiStepNow();
  }, delayMs);
}

function captureFormSubmission(anchor) {
  if (window !== window.top) return;
  const pair = findFormPair(anchor);
  const username = pair.usernameInput?.value?.trim() || "";
  const password = pair.passwordInput?.value || "";
  if (username && !password) {
    void sendBg({ type: "claviger:stepOneUsername", username });
    return;
  }
  if (!password) return;

  const dedupeKey = `${window.location.origin}|${username}|${password.length}`;
  const now = Date.now();
  if (lastCapturedSubmit.key === dedupeKey && now - lastCapturedSubmit.at < 2000) {
    return;
  }
  lastCapturedSubmit = { key: dedupeKey, at: now };

  void sendBg({
    type: "claviger:reportSubmit",
    capture: {
      origin: window.location.origin,
      url: window.location.href,
      title: document.title || location.hostname,
      username,
      password,
      isSignup: pair.isSignup,
    },
  }).then((res) => {
    if (!res?.ok || !res.offer) return;
    const isUpdate = res.offer.mode === "update";
    showSaveOfferToast(res.offer, res.folders || [], {
      hostname: location.hostname,
      onCommit: async ({ offerId, name, folderId }) => {
        const commitRes = await sendBg({
          type: "claviger:commitSaveOffer",
          offerId,
          name,
          folderId,
        });
        if (!commitRes?.ok || !commitRes.saved || commitRes.saved.ok === false || commitRes.saved.saved === false) {
          showToast(
            isUpdate ? "Could not update password" : "Could not save login",
            commitRes?.error || commitRes?.saved?.error || "Please update in Claviger.",
            [],
          );
        }
      },
      onDismiss: () => sendBg({ type: "claviger:dismissSaveOffer" }),
    });
  });
}

function closePasskeyModal() {
  if (passkeyHost?.parentNode) passkeyHost.parentNode.removeChild(passkeyHost);
  passkeyHost = null;
}

function showPasskeyModal({ title, subtitle, candidates = [], primaryLabel = null, fallbackLabel = "Use browser / hardware key" }) {
  closePasskeyModal();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (choice) => {
      if (settled) return;
      settled = true;
      document.removeEventListener("keydown", onKeyDown, true);
      closePasskeyModal();
      resolve(choice);
    };

    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        finish({ action: "fallback" });
      }
    };
    document.addEventListener("keydown", onKeyDown, true);

    passkeyHost = document.createElement(PASSKEY_HOST_TAG);
    const shadow = passkeyHost.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = PASSKEY_CSS;

    const backdrop = document.createElement("div");
    backdrop.className = "backdrop";
    backdrop.addEventListener("click", (e) => {
      if (e.isTrusted && e.target === backdrop) finish({ action: "fallback" });
    });

    const sheet = document.createElement("div");
    sheet.className = "sheet";
    sheet.setAttribute("role", "dialog");
    sheet.setAttribute("aria-modal", "true");
    sheet.setAttribute("aria-label", title);

    const hdr = document.createElement("div");
    hdr.className = "pk-hdr";
    const brand = document.createElement("span");
    brand.className = "pk-brand";
    brand.textContent = "Claviger Passkey";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "pk-close";
    closeBtn.setAttribute("aria-label", "Dismiss");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (e) => {
      if (e.isTrusted) finish({ action: "fallback" });
    });
    hdr.append(brand, closeBtn);

    const body = document.createElement("div");
    body.className = "pk-body";

    const titleEl = document.createElement("div");
    titleEl.className = "pk-title";
    titleEl.textContent = title;
    body.appendChild(titleEl);

    if (subtitle) {
      const subEl = document.createElement("div");
      subEl.className = "pk-sub";
      subEl.textContent = subtitle;
      body.appendChild(subEl);
    }

    if (candidates.length > 0) {
      const list = document.createElement("div");
      list.className = "pk-list";
      for (const cand of candidates) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "pk-item";

        const av = document.createElement("span");
        av.className = "pk-avatar";
        av.setAttribute("aria-hidden", "true");
        av.textContent = monogramText(cand.title || cand.userName || "P");

        const meta = document.createElement("span");
        meta.className = "pk-meta";
        const nameEl = document.createElement("span");
        nameEl.className = "pk-name";
        nameEl.textContent = cand.title || cand.userName || "Passkey";
        const userEl = document.createElement("span");
        userEl.className = "pk-user";
        userEl.textContent = cand.userName || "";
        meta.append(nameEl, userEl);

        btn.append(av, meta);
        btn.addEventListener("click", (e) => {
          if (e.isTrusted) finish({ action: "select", candidate: cand });
        });
        list.appendChild(btn);
      }
      body.appendChild(list);
    }

    const actions = document.createElement("div");
    actions.className = "pk-actions";

    if (primaryLabel) {
      const primaryBtn = document.createElement("button");
      primaryBtn.type = "button";
      primaryBtn.className = "pk-btn primary";
      primaryBtn.textContent = primaryLabel;
      primaryBtn.addEventListener("click", (e) => {
        if (e.isTrusted) finish({ action: "confirm" });
      });
      actions.appendChild(primaryBtn);
    }

    const fallbackBtn = document.createElement("button");
    fallbackBtn.type = "button";
    fallbackBtn.className = "pk-btn ghost";
    fallbackBtn.textContent = fallbackLabel;
    fallbackBtn.addEventListener("click", (e) => {
      if (e.isTrusted) finish({ action: "fallback" });
    });
    actions.appendChild(fallbackBtn);

    body.appendChild(actions);
    sheet.append(hdr, body);
    backdrop.appendChild(sheet);
    shadow.append(style, backdrop);
    (document.body || document.documentElement).appendChild(passkeyHost);
  });
}

function postWebAuthnReply(nonce, requestId, payload) {
  window.postMessage(
    {
      channel: WEBAUTHN_CHANNEL,
      direction: "isolated->main",
      nonce,
      requestId,
      ...payload,
    },
    window.location.origin,
  );
}

async function handleMainWorldWebAuthnMessage(data) {
  if (window !== window.top) return;
  const { nonce, requestId, op } = data;
  if (op === "webauthn.get") {
    const queryRes = await sendBg({
      type: "claviger:passkeyQuery",
      rpId: data.rpId,
      allowedCredentialIds: data.allowedCredentialIds || [],
    });
    const candidates = Array.isArray(queryRes?.candidates) ? queryRes.candidates : [];
    if (!queryRes?.ok || candidates.length === 0) {
      postWebAuthnReply(nonce, requestId, { fallback: true, reason: queryRes?.error || "no_candidates" });
      return;
    }
    postWebAuthnReply(nonce, requestId, { ack: true });
    const choice = await showPasskeyModal({
      title: `Sign in to ${data.rpId} with Claviger`,
      subtitle: candidates.length === 1 ? "Confirm passkey sign-in or fall back to browser/hardware key." : "Choose a saved passkey:",
      candidates,
    });
    if (choice.action !== "select" || !choice.candidate) {
      postWebAuthnReply(nonce, requestId, { fallback: true, reason: "user_dismissed" });
      return;
    }
    const assertRes = await sendBg({
      type: "claviger:passkeyAssert",
      rpId: data.rpId,
      itemId: choice.candidate.itemId,
      credentialId: choice.candidate.credentialId,
      allowedCredentialIds: data.allowedCredentialIds || [],
      clientDataJSON: data.clientDataJSON,
    });
    if (!assertRes?.ok) {
      postWebAuthnReply(nonce, requestId, { fallback: true, reason: assertRes?.error || "assert_failed" });
      return;
    }
    postWebAuthnReply(nonce, requestId, assertRes);
    return;
  }

  if (op === "webauthn.create") {
    const probe = await sendBg({
      type: "claviger:passkeyQuery",
      rpId: data.rpId,
      allowedCredentialIds: [],
    });
    if (!probe?.ok) {
      postWebAuthnReply(nonce, requestId, { fallback: true, reason: probe?.error || "locked" });
      return;
    }
    postWebAuthnReply(nonce, requestId, { ack: true });
    const choice = await showPasskeyModal({
      title: `Save passkey for ${data.rpName || data.rpId}?`,
      subtitle: `${data.userDisplayName || data.userName} (${data.userName}) · Stored encrypted in Claviger.`,
      primaryLabel: "Save passkey in Claviger",
    });
    if (choice.action !== "confirm") {
      postWebAuthnReply(nonce, requestId, { fallback: true, reason: "user_dismissed" });
      return;
    }
    const createRes = await sendBg({
      type: "claviger:passkeyCreate",
      rpId: data.rpId,
      rpName: data.rpName,
      userHandle: data.userHandle,
      userName: data.userName,
      userDisplayName: data.userDisplayName,
      excludedCredentialIds: data.excludedCredentialIds || [],
      clientDataJSON: data.clientDataJSON,
    });
    if (!createRes?.ok) {
      postWebAuthnReply(nonce, requestId, { fallback: true, reason: createRes?.error || "create_failed" });
      return;
    }
    postWebAuthnReply(nonce, requestId, createRes);
  }
}

if (
  typeof document !== "undefined" &&
  typeof chrome !== "undefined" &&
  chrome.runtime &&
  !globalThis.__clavigerContentScriptInstalled
) {
  globalThis.__clavigerContentScriptInstalled = true;
  window.addEventListener("message", (event) => {
    if (window !== window.top) return;
    if (event.source !== window || event.origin !== window.location.origin) return;
    if (!normalizeAllowedOrigin(window.location.href)) return;
    const data = event.data;
    if (!data || typeof data !== "object") return;
    if (data.channel !== WEBAUTHN_CHANNEL || data.direction !== "main->isolated") return;
    if (typeof data.nonce !== "string" || data.nonce.length < 16 || typeof data.requestId !== "string") return;
    if (data.op !== "webauthn.get" && data.op !== "webauthn.create") return;
    void handleMainWorldWebAuthnMessage(data).catch(() => {
      postWebAuthnReply(data.nonce, data.requestId, { fallback: true, reason: "bridge_error" });
    });
  }, false);
  document.addEventListener("focusin", (e) => {
    if (!isAllowedFrameForAutofill()) return;
    if (Date.now() < suppressFocusDropdownUntil) return;
    const target = e.composedPath?.()[0] || e.target;
    if (target instanceof HTMLInputElement && classifyInput(target)) {
      void openForInput(target);
    } else {
      closeDropdown();
    }
  }, true);

  document.addEventListener("mousedown", (e) => {
    if (!dropdownHost) return;
    const path = typeof e.composedPath === "function" ? e.composedPath() : [e.target];
    if (path.includes(dropdownHost) || (activeInput && path.includes(activeInput))) {
      return;
    }
    for (const entry of fieldIcons.values()) {
      if (path.includes(entry.host)) return;
    }
    closeDropdown();
  }, true);

  document.addEventListener("keydown", (e) => {
    if (!isAllowedFrameForAutofill()) return;
    // ⌘\ (macOS) or Ctrl+\ triggers Claviger inline autofill
    if ((e.metaKey || e.ctrlKey) && e.key === "\\") {
      const target = findBestLoginTarget(document, activeInput || document.activeElement);
      if (target instanceof HTMLInputElement && classifyInput(target)) {
        e.preventDefault();
        void openForInput(target);
      }
      return;
    }
    if (!dropdownShadow || currentRows.length === 0) return;
    if (e.key === "Escape") {
      closeDropdown();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      activeIndex = (activeIndex + (e.key === "ArrowDown" ? 1 : -1) + currentRows.length) % currentRows.length;
      dropdownShadow.querySelectorAll(".row").forEach((el, i) => {
        el.dataset.active = String(i === activeIndex);
      });
    } else if (e.key === "Enter" && e.isTrusted && currentRows[activeIndex]) {
      e.preventDefault();
      void currentRows[activeIndex].onSelect();
    }
  }, true);

  document.addEventListener("submit", (e) => {
    if (!e.isTrusted) return;
    const target = findBestLoginTarget(e.target, null);
    if (target) captureFormSubmission(target);
  }, true);

  // Capture SPA Step-1 Next/Continue clicks and Vue/Nuxt onsubmit="return false;" button submissions
  document.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const rawTarget = e.composedPath?.()[0] || e.target;
    const btn = rawTarget?.closest?.("button, [role='button'], input[type='submit'], input[type='button']");
    if (!btn) return;
    const container = btn.form || btn.closest?.("form") || btn.parentElement?.parentElement || document;
    const anchor = findBestLoginTarget(container, null);
    if (!anchor) return;
    const pair = findFormPair(anchor);
    if (pair.usernameInput && !pair.passwordInput && pair.usernameInput.value?.trim()) {
      void sendBg({ type: "claviger:stepOneUsername", username: pair.usernameInput.value.trim() });
    } else if (pair.passwordInput?.value) {
      captureFormSubmission(anchor);
    }
  }, true);

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (window !== window.top) return;
    if (msg?.type === "claviger:applyFill" && msg.secret) {
      const expected = normalizeAllowedOrigin(msg.expectedOrigin || "");
      const actual = normalizeAllowedOrigin(window.location.origin);
      if (!expected || !actual || expected !== actual) {
        sendResponse?.({ ok: false, error: "origin_mismatch" });
        return;
      }
      if (msg.expectedUrl && window.location.href !== msg.expectedUrl) {
        sendResponse?.({ ok: false, error: "url_mismatch" });
        return;
      }
      const target = findBestLoginTarget(document, activeInput);
      if (!target) {
        sendResponse?.({ ok: false, error: "no_target_input" });
        return;
      }
      const pair = findFormPair(target);
      const result = fillCredentialFields(target, msg.secret);
      const filledCount =
        typeof result?.filledCount === "number"
          ? result.filledCount
          : (result?.filledUsername ? 1 : 0) +
            (result?.filledPassword ? 1 : 0) +
            (result?.filledOtp ? 1 : 0);
      sendResponse?.(
        filledCount > 0
          ? {
              ok: true,
              filledCount,
              filledUsername: Boolean(result?.filledUsername),
              filledPassword: Boolean(result?.filledPassword),
              filledOtp: Boolean(result?.filledOtp),
              hasPasswordField: Boolean(pair.passwordInput),
            }
          : { ok: false, error: "no_fields_filled", filledCount: 0 },
      );
    } else if (msg?.type === "claviger:triggerShortcut") {
      const target = findBestLoginTarget(document, activeInput);
      if (target) void openForInput(target);
    }
  });

  // Persistent trailing in-field Claviger icons + SPA / CSS-transition multi-step observer
  if (isAllowedFrameForAutofill() && normalizeAllowedOrigin(window.location.href)) {
    syncFieldIcons();
    scheduleMultiStepProbe(60);
    setTimeout(() => scheduleMultiStepProbe(0), 250);
    window.addEventListener("scroll", () => {
      scheduleRepositionFieldIcons();
      repositionDropdown();
    }, { capture: true, passive: true });
    window.addEventListener("resize", () => {
      scheduleRepositionFieldIcons();
      repositionDropdown();
    }, { passive: true });
    document.addEventListener("transitionend", () => {
      scheduleSyncFieldIcons();
      scheduleMultiStepProbe(60);
    }, true);
    document.addEventListener("animationend", () => {
      scheduleSyncFieldIcons();
      scheduleMultiStepProbe(60);
    }, true);
    if (typeof MutationObserver === "function" && document.documentElement) {
      const domObserver = new MutationObserver(() => {
        scheduleSyncFieldIcons();
        scheduleMultiStepProbe(60);
      });
      domObserver.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["style", "class", "hidden", "disabled"] });
    }
  }
}
