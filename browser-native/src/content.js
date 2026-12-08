/**
 * Claviger MV3 Content Script — Inline Field Badge, Adaptive Light/Dark Closed-Shadow Dropdown,
 * Interactive Password Suggestion Popover, ⌘\ / Ctrl+\ Shortcut, Multi-Step Capture & 90s Save/Update Toast
 */

import { normalizeAllowedOrigin } from "./origin.js";
import { classifyInput, fillCredentialFields, findFormPair } from "./dom-autofill.js";

const HOST_TAG = "claviger-inline-host";
const TOAST_TAG = "claviger-toast-host";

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

const TOAST_CSS = `${SHARED_HOST_CSS}
  .toast {
    position: fixed; top: 14px; right: 14px; z-index: 2147483647; width: 300px;
    background: var(--bg); color: var(--fg); border: 1px solid var(--border);
    border-radius: 12px; padding: 12px 14px; box-shadow: 0 12px 32px var(--shadow);
  }
  .t-title { font-size: 13px; font-weight: 600; }
  .t-sub { font-size: 12px; color: var(--muted); margin: 4px 0 10px; }
  .t-actions { display: flex; gap: 8px; }
  button {
    flex: 1; padding: 6px 10px; border-radius: 7px; border: 0; font-size: 12px;
    font-weight: 600; cursor: pointer;
  }
  button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .primary { background: var(--accent); color: var(--accent-fg); }
  .ghost { background: var(--surface); color: var(--fg); border: 1px solid var(--border); }
`;

let activeInput = null;
let dropdownHost = null;
let dropdownShadow = null;
let toastHost = null;
let activeIndex = 0;
let currentRows = [];

function sendBg(msg) {
  return chrome.runtime.sendMessage(msg);
}

function closeDropdown() {
  if (dropdownHost?.parentNode) dropdownHost.parentNode.removeChild(dropdownHost);
  dropdownHost = null;
  dropdownShadow = null;
  currentRows = [];
  activeIndex = 0;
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
  positionMenu(menu, input);

  const hdr = document.createElement("div");
  hdr.className = "hdr";
  hdr.textContent = "Claviger";
  menu.appendChild(hdr);

  const rows = [];
  const showInlineGen = Boolean(options.showGenerator) || (response?.ok && response.state?.phase === "open" && kind === "signupNewPassword");

  if (!response?.ok || response.state?.phase !== "open") {
    rows.push({
      badge: "🔒",
      title: "Unlock Claviger with Touch ID",
      sub: response?.state?.connected ? "Vault is locked" : "Open Claviger Desktop",
      cta: true,
      onSelect: async () => {
        const res = await sendBg({ type: "claviger:unlockTouchID" });
        if (res?.ok && res.state?.phase === "open") {
          void openForInput(input);
        }
      },
    });
  } else {
    if (showInlineGen) {
      menu.appendChild(buildGeneratorPopover(input));
    }

    const items = response.items || [];
    for (const item of items) {
      const label = item.name || item.username || "Login";
      rows.push({
        badge: monogramText(label),
        title: label,
        sub: kind === "totpOtp" && item.hasTOTP ? `${item.username} · Fill 1-time code` : item.username || "",
        onSelect: async () => {
          const initialHref = window.location.href;
          if (kind === "totpOtp") {
            const otp = await sendBg({ type: "claviger:getTotp", itemId: item.id });
            if (otp?.ok && otp.totp?.code && window.location.href === initialHref) {
              fillCredentialFields(input, { totp: otp.totp.code });
            }
            closeDropdown();
            return;
          }
          const res = await sendBg({ type: "claviger:resolveFill", itemId: item.id, userAction: "fill" });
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
      if (!showInlineGen) {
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
        sub: "Open the Claviger toolbar popup to search all logins",
        onSelect: async () => {
          showToast("Search your vault", "Click the Claviger icon in the browser toolbar to search all logins.");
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

async function openForInput(input) {
  if (window !== window.top) return;
  if (!normalizeAllowedOrigin(window.location.href)) return;
  const kind = classifyInput(input);
  if (!kind) return;
  activeInput = input;
  const response = await sendBg({ type: "claviger:queryOrigin" });
  if (activeInput === input) {
    renderDropdown(input, kind, response);
  }
}

function captureFormSubmission(anchor) {
  const pair = findFormPair(anchor);
  const username = pair.usernameInput?.value?.trim() || "";
  const password = pair.passwordInput?.value || "";
  if (username && !password) {
    void sendBg({ type: "claviger:stepOneUsername", username });
    return;
  }
  if (!password) return;

  void sendBg({
    type: "claviger:reportSubmit",
    capture: {
      origin: window.location.origin,
      url: window.location.href,
      username,
      password,
      isSignup: pair.isSignup,
    },
  }).then((res) => {
    if (!res?.ok || !res.offer) return;
    const isUpdate = res.offer.mode === "update";
    showToast(
      isUpdate ? `Update password for ${res.offer.existingItemName || location.hostname}?` : `Save login for ${location.hostname}?`,
      res.offer.username || "New login captured (90s)",
      [
        {
          label: isUpdate ? "Update" : "Save",
          primary: true,
          onClick: async () => {
            const commitRes = await sendBg({
              type: "claviger:commitSaveOffer",
              offerId: res.offer.offerId ?? null,
            });
            if (!commitRes?.ok || !commitRes.saved || commitRes.saved.ok === false || commitRes.saved.saved === false) {
              showToast(
                isUpdate ? "Could not update password" : "Could not save login",
                commitRes?.error || commitRes?.saved?.error || "Please update in Claviger.",
                [],
              );
            }
          },
        },
        {
          label: "Not now",
          primary: false,
          onClick: () => sendBg({ type: "claviger:dismissSaveOffer" }),
        },
      ],
    );
  });
}

if (typeof document !== "undefined" && typeof chrome !== "undefined" && chrome.runtime) {
  document.addEventListener("focusin", (e) => {
    if (window !== window.top) return;
    const target = e.composedPath?.()[0] || e.target;
    if (target instanceof HTMLInputElement && classifyInput(target)) {
      void openForInput(target);
    } else {
      closeDropdown();
    }
  }, true);

  document.addEventListener("keydown", (e) => {
    if (window !== window.top) return;
    // ⌘\ (macOS) or Ctrl+\ triggers Claviger inline autofill
    if ((e.metaKey || e.ctrlKey) && e.key === "\\") {
      const target = activeInput || document.activeElement;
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
    const input = e.target?.querySelector?.("input[type='password'], input[type='email'], input[type='text']");
    if (input) captureFormSubmission(input);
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
      const target = activeInput || document.querySelector("input[type='password'], input[type='email'], input");
      if (!target) {
        sendResponse?.({ ok: false, error: "no_target_input" });
        return;
      }
      const result = fillCredentialFields(target, msg.secret);
      const filledCount =
        (result?.filledUsername ? 1 : 0) +
        (result?.filledPassword ? 1 : 0) +
        (result?.filledOtp ? 1 : 0);
      sendResponse?.(
        filledCount > 0
          ? { ok: true, filledCount }
          : { ok: false, error: "no_fields_filled", filledCount: 0 },
      );
    } else if (msg?.type === "claviger:triggerShortcut") {
      const target = activeInput || document.querySelector("input[type='password'], input[type='email'], input");
      if (target) void openForInput(target);
    }
  });
}
