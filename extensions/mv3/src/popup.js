/**
 * Claviger MV3 Popup — Touch ID + PIN/Password Fallback Unlock,
 * Global Vault Search, Expandable Item Detail with Live TOTP Ring & Large Type,
 * and Password/Passphrase Generator Tab
 */

import { renderBrandBadge } from "./brand-icons.js";
import { initMv3I18n, mv3T } from "./i18n.js";

const i18nReady =
  typeof document !== "undefined"
    ? initMv3I18n().catch(() => "system")
    : Promise.resolve("system");

export const CLIPBOARD_CLEAR_MS = 30_000;
const TOTP_RING_CIRCUMFERENCE = 2 * Math.PI * 9; // r=9 -> ~56.55

export function formatExtensionVersion(manifest) {
  const raw = typeof manifest?.version === "string" ? manifest.version.trim() : "";
  if (!raw) return "";
  return `Version ${raw}`;
}

export function getExtensionVersion(runtime = globalThis.chrome?.runtime) {
  try {
    if (typeof runtime?.getManifest === "function") {
      return formatExtensionVersion(runtime.getManifest());
    }
  } catch {
    // Ignore runtime lookup failures in non-extension contexts.
  }
  return "";
}

const MEMORABLE_WORDS = [
  "amber", "anchor", "apricot", "atlas", "aurora", "badger", "bamboo", "beacon",
  "birch", "breeze", "canyon", "cedar", "cinder", "clover", "cobalt", "comet",
  "coral", "crane", "crest", "cypress", "delta", "ember", "falcon", "fennel",
  "fjord", "flint", "forest", "garnet", "glacier", "granite", "harbor", "hazel",
  "horizon", "indigo", "island", "ivory", "jasper", "juniper", "kestrel", "lagoon",
  "lantern", "laurel", "linden", "lynx", "maple", "marble", "meadow", "mercury",
  "nebula", "nectar", "nutmeg", "obsidian", "ochre", "olive", "onyx", "orchid",
  "osprey", "otter", "pebble", "pelican", "pepper", "pine", "plover", "quartz",
  "quiver", "raven", "redwood", "ripple", "river", "saffron", "sage", "salmon",
  "sapphire", "sequoia", "shadow", "sierra", "silver", "slate", "solstice", "sparrow",
  "spruce", "starling", "summit", "thistle", "timber", "topaz", "tundra", "umber",
  "valley", "velvet", "verbena", "violet", "walnut", "willow", "wren", "zephyr",
];

export function createClipboardAutoClear(options = {}) {
  const clipboard = options.clipboard ?? globalThis.navigator?.clipboard;
  const setTimer = options.setTimeout ?? ((fn, ms) => globalThis.setTimeout(fn, ms));
  const clearTimer = options.clearTimeout ?? ((id) => globalThis.clearTimeout(id));
  const ttlMs = options.ttlMs ?? CLIPBOARD_CLEAR_MS;

  let timerId = null;
  let lastCopied = "";

  async function clearIfUnchanged(expected) {
    timerId = null;
    if (!clipboard || !expected) {
      lastCopied = "";
      return false;
    }
    try {
      if (typeof clipboard.readText !== "function") {
        lastCopied = "";
        return false;
      }
      const current = await clipboard.readText();
      if (current !== expected) {
        lastCopied = "";
        return false;
      }
    } catch {
      // Never clear clipboard when ownership cannot be verified.
      lastCopied = "";
      return false;
    }
    try {
      await clipboard.writeText("");
      lastCopied = "";
      return true;
    } catch {
      lastCopied = "";
      return false;
    }
  }

  async function copySecret(value) {
    const secret = String(value ?? "");
    if (!secret || !clipboard || typeof clipboard.writeText !== "function") return false;
    await clipboard.writeText(secret);
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
    lastCopied = secret;
    timerId = setTimer(() => {
      void clearIfUnchanged(secret);
    }, ttlMs);
    return true;
  }

  function cancel() {
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
    lastCopied = "";
  }

  return {
    copySecret,
    cancel,
    get hasPendingClear() {
      return timerId !== null;
    },
    get lastCopied() {
      return lastCopied;
    },
  };
}

export function tokenizePassword(value) {
  return Array.from(String(value ?? "")).map((char) => {
    if (/[0-9]/.test(char)) return { char, kind: "digit" };
    if (/[A-Za-z]/.test(char)) return { char, kind: "letter" };
    return { char, kind: "symbol" };
  });
}

export function evaluatePasswordStrength(value) {
  const str = String(value ?? "");
  if (!str) return { level: "weak", label: "Weak", ratio: 0.1 };
  let pool = 0;
  if (/[a-z]/.test(str)) pool += 26;
  if (/[A-Z]/.test(str)) pool += 26;
  if (/[0-9]/.test(str)) pool += 10;
  if (/[^A-Za-z0-9]/.test(str)) pool += 32;
  const entropy = str.length * Math.log2(Math.max(pool, 10));
  if (entropy >= 72) return { level: "strong", label: "Strong", ratio: 1 };
  if (entropy >= 45) return { level: "fair", label: "Fair", ratio: 0.62 };
  return { level: "weak", label: "Weak", ratio: 0.3 };
}

function secureRandomInt(max) {
  if (max <= 1) return 0;
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / max) * max;
  let val = 0;
  do {
    globalThis.crypto.getRandomValues(buf);
    val = buf[0];
  } while (val >= limit);
  return val % max;
}

export function generateLocalPassword(options = {}) {
  const mode = options.mode === "passphrase" ? "passphrase" : "password";
  if (mode === "passphrase") {
    const wordCount = Math.max(3, Math.min(8, Number(options.words) || 4));
    const sep = typeof options.separator === "string" ? options.separator : "-";
    const capitalize = options.capitalize !== false;
    const picked = [];
    for (let i = 0; i < wordCount; i += 1) {
      const w = MEMORABLE_WORDS[secureRandomInt(MEMORABLE_WORDS.length)];
      picked.push(capitalize ? w[0].toUpperCase() + w.slice(1) : w);
    }
    return picked.join(sep);
  }

  const length = Math.max(8, Math.min(64, Number(options.length) || 20));
  const avoidAmbiguous = Boolean(options.avoidAmbiguous);
  const stripAmb = (s) => (avoidAmbiguous ? s.replace(/[Il1O0o]/g, "") : s);

  const lower = stripAmb("abcdefghijklmnopqrstuvwxyz");
  const upper = options.upper !== false ? stripAmb("ABCDEFGHIJKLMNOPQRSTUVWXYZ") : "";
  const digits = options.numbers !== false ? stripAmb("0123456789") : "";
  const symbols = options.symbols !== false ? "!@#$%^&*()-_=+[]{}?" : "";

  const requiredSets = [lower, upper, digits, symbols].filter(Boolean);
  const charset = requiredSets.join("");
  const chars = [];
  for (const set of requiredSets) {
    chars.push(set[secureRandomInt(set.length)]);
  }
  while (chars.length < length) {
    chars.push(charset[secureRandomInt(charset.length)]);
  }
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = secureRandomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function computeTotpProgress(nowMs = Date.now(), periodSec = 30) {
  const secInPeriod = Math.floor(nowMs / 1000) % periodSec;
  const remainingSec = periodSec - secInPeriod;
  const fraction = remainingSec / periodSec;
  return {
    remainingSec,
    fraction,
    step: Math.floor(nowMs / 1000 / periodSec),
    warn: remainingSec <= 5,
  };
}

export function formatTotpCode(code) {
  const clean = String(code ?? "").replace(/\s+/g, "");
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
  return clean || "••• •••";
}

export function monogramFor(item) {
  const src = String(item?.name || item?.username || item?.host || "C").trim();
  const match = src.match(/[A-Za-z0-9]/);
  return (match ? match[0] : "C").toUpperCase();
}

export function buildQuickActionState(item, { otpCode = "", totpProgress = null } = {}) {
  if (!item || !item.id) {
    return {
      visible: false,
      itemId: "",
      label: "",
      hasOtp: false,
      reprompt: false,
      otpDisplay: "••• •••",
      otpRemainingSec: 30,
      otpWarn: false,
      canCopyUser: false,
      canCopyPass: false,
      canOpen: false,
    };
  }
  const reprompt = Boolean(item.reprompt);
  const hasOtp = Boolean(item.hasTOTP);
  const progress = totpProgress || computeTotpProgress();
  return {
    visible: true,
    itemId: String(item.id),
    label: String(item.name || item.username || item.host || "Login"),
    hasOtp,
    reprompt,
    otpDisplay: hasOtp ? (reprompt ? "••• •••" : formatTotpCode(otpCode)) : "",
    otpRemainingSec: progress.remainingSec,
    otpWarn: Boolean(progress.warn),
    canCopyUser: true,
    canCopyPass: true,
    canOpen: true,
  };
}

export function partitionVaultItems(siteItems = [], allItems = [], query = "", options = {}) {
  const tokens = String(query ?? "")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  const trustServerResults = Boolean(options?.trustServerResults);

  const matchesQuery = (item) => {
    if (tokens.length === 0) return true;
    const name = String(item?.name || "").toLowerCase();
    // Respect reprompt redaction: never match username or host for reprompt items
    const username = item?.reprompt ? "" : String(item?.username || "").toLowerCase();
    const host = item?.reprompt ? "" : String(item?.host || "").toLowerCase();
    return tokens.every((tok) => name.includes(tok) || username.includes(tok) || host.includes(tok));
  };

  const suggested = siteItems.filter(matchesQuery);
  const suggestedIds = new Set(suggested.map((i) => i.id));
  const others = allItems.filter(
    (item) => !suggestedIds.has(item.id) && (trustServerResults || matchesQuery(item)),
  );
  return { suggested, others };
}

export function buildRenderedVaultSections(siteItems = [], allItems = [], filter = "", options = {}) {
  const { suggested, others } = partitionVaultItems(siteItems, allItems, filter, options);
  const canFill = Boolean(options?.canFill);
  const siteItemIds = new Set((siteItems || []).map((match) => match?.id).filter((id) => id !== undefined));
  return {
    suggested: suggested.map((item) => ({ item, canFill })),
    others: others.map((item) => ({ item, canFill: canFill && siteItemIds.has(item?.id) })),
  };
}

export function normalizePinLength(value) {
  const n = Number(value);
  return n === 4 || n === 6 ? n : null;
}

export function validatePinInput(secret, pinLength = null) {
  const str = String(secret ?? "");
  const expected = normalizePinLength(pinLength);
  if (expected !== null) {
    if (!new RegExp(`^\\d{${expected}}$`).test(str)) {
      return { ok: false, error: `Enter a ${expected}-digit numeric PIN.` };
    }
    return { ok: true, pin: str };
  }
  if (!/^\d{4}$|^\d{6}$/.test(str)) {
    return { ok: false, error: "Enter a 4- or 6-digit numeric PIN." };
  }
  return { ok: true, pin: str };
}

const $ = (id) => document.getElementById(id);

let currentContext = {
  tabId: null,
  tabTitle: "",
  origin: null,
  items: [],
  allItems: [],
  pendingOffer: null,
  state: null,
};
let activeTabName = "vault";
let selectedItem = null;
let revealedPassword = "";
let detailTotpCode = "";
let detailTotpStep = -1;
let detailTotpTimer = null;
let renderedItems = [];
let qaTotpTimer = null;
let qaTotpItemId = null;
let qaTotpCode = "";
let qaTotpStep = -1;
let fallbackMethod = "password";
let genMode = "password";
let currentGenerated = "";
let searchTimer = null;
let searchRequestSeq = 0;
let lastServerSearchQuery = null;

const clipboardAutoClear = createClipboardAutoClear();

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text ?? ""));
  const hashBuffer = await globalThis.crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function copySecretWithAutoClear(value) {
  const secretStr = String(value ?? "");
  if (!secretStr) return false;
  // P1-8: Hash & persist clipboard state + arm alarm BEFORE writing to clipboard
  if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
    try {
      const expectedDigest = await sha256Hex(secretStr);
      const armed = await chrome.runtime.sendMessage({
        type: "popup:scheduleClipboardClear",
        ttlMs: CLIPBOARD_CLEAR_MS,
        expectedDigest,
      });
      if (armed?.ok !== true) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return clipboardAutoClear.copySecret(secretStr);
}

function wipeSensitiveUI() {
  stopQuickActionTotpTimer();
  closeDetailView();
  clipboardAutoClear.cancel();
  currentGenerated = "";
  const genOut = $("genOutput");
  if (genOut) genOut.textContent = "";
  const ltDialog = $("largeTypeDialog");
  if (ltDialog) {
    ltDialog.dataset.secret = "";
    if (ltDialog.open && typeof ltDialog.close === "function") ltDialog.close();
    else ltDialog.removeAttribute("open");
  }
  const ltGrid = $("ltGrid");
  if (ltGrid) ltGrid.textContent = "";
}

function showFooterToast(text) {
  const el = $("toast");
  if (!el) return;
  el.textContent = text;
  el.hidden = false;
  setTimeout(() => {
    el.hidden = true;
  }, 2200);
}

function renderColorizedTokens(container, value) {
  container.textContent = "";
  for (const tok of tokenizePassword(value)) {
    const span = document.createElement("span");
    span.className = `tok-${tok.kind}`;
    span.textContent = tok.char;
    container.appendChild(span);
  }
}

function stopTotpTimer() {
  if (detailTotpTimer !== null) {
    clearInterval(detailTotpTimer);
    detailTotpTimer = null;
  }
  detailTotpStep = -1;
}

function stopQuickActionTotpTimer() {
  if (qaTotpTimer !== null) {
    clearInterval(qaTotpTimer);
    qaTotpTimer = null;
  }
  qaTotpItemId = null;
  qaTotpCode = "";
  qaTotpStep = -1;
}

async function fetchQuickActionTotp(item) {
  if (!item?.id || item.reprompt) return;
  const res = await safeSendMessage({
    type: "popup:copyField",
    allowCrossOriginRead: true,
    itemId: item.id,
    userAction: "copyTOTP",
  });
  if (qaTotpItemId !== item.id) return;
  if (res?.ok && res.value) {
    qaTotpCode = res.value;
    const codeEl = $("qaOtpCode");
    if (codeEl) codeEl.textContent = formatTotpCode(qaTotpCode);
  }
}

function updateQuickActionBar() {
  const bar = $("quickActionBar");
  if (!bar) return;
  const activeItem = renderedItems[activeRowIndex] || null;
  const detailOpen = Boolean($("detailView") && !$("detailView").hidden);
  if (!activeItem || detailOpen || activeTabName !== "vault") {
    bar.hidden = true;
    stopQuickActionTotpTimer();
    return;
  }

  const progress = computeTotpProgress();
  const isSameOtpItem = qaTotpItemId === activeItem.id;
  const qa = buildQuickActionState(activeItem, {
    otpCode: isSameOtpItem ? qaTotpCode : "",
    totpProgress: progress,
  });

  bar.hidden = !qa.visible;
  bar.dataset.itemId = qa.itemId;
  renderBrandBadge($("qaTargetBadge"), activeItem, monogramFor(activeItem));
  const nameEl = $("qaTargetName");
  if (nameEl) nameEl.textContent = qa.label;

  const otpBtn = $("qaOtpBtn");
  const otpCodeEl = $("qaOtpCode");
  const otpSecsEl = $("qaOtpSecs");
  if (otpBtn) {
    otpBtn.hidden = !qa.hasOtp;
    otpBtn.classList.toggle("warn", qa.hasOtp && !qa.reprompt && qa.otpWarn);
    otpBtn.title = qa.reprompt ? "Copy protected one-time code" : "Copy one-time code";
  }
  if (otpCodeEl && qa.hasOtp) otpCodeEl.textContent = qa.otpDisplay;
  if (otpSecsEl && qa.hasOtp) otpSecsEl.textContent = qa.reprompt ? "Locked" : `${qa.otpRemainingSec}s`;

  if (!qa.hasOtp || qa.reprompt) {
    stopQuickActionTotpTimer();
    return;
  }

  if (!isSameOtpItem || qaTotpTimer === null) {
    stopQuickActionTotpTimer();
    qaTotpItemId = activeItem.id;
    qaTotpStep = progress.step;
    void fetchQuickActionTotp(activeItem);
    qaTotpTimer = setInterval(() => {
      const cur = renderedItems[activeRowIndex] || null;
      const isDetailOpen = Boolean($("detailView") && !$("detailView").hidden);
      if (!cur || cur.id !== activeItem.id || isDetailOpen || activeTabName !== "vault") {
        stopQuickActionTotpTimer();
        return;
      }
      const p = computeTotpProgress();
      const sEl = $("qaOtpSecs");
      const bEl = $("qaOtpBtn");
      if (sEl) sEl.textContent = `${p.remainingSec}s`;
      if (bEl) bEl.classList.toggle("warn", p.warn);
      if (p.step !== qaTotpStep) {
        qaTotpStep = p.step;
        void fetchQuickActionTotp(activeItem);
      }
    }, 250);
  }
}

function setActiveRow(index, { scroll = false } = {}) {
  const rows = Array.from(document.querySelectorAll("#listContainer li.item"));
  if (rows.length === 0) {
    activeRowIndex = 0;
    updateQuickActionBar();
    return;
  }
  activeRowIndex = Math.max(0, Math.min(index, rows.length - 1));
  rows.forEach((row, idx) => row.classList.toggle("active", idx === activeRowIndex));
  if (scroll) rows[activeRowIndex]?.scrollIntoView({ block: "nearest" });
  updateQuickActionBar();
}

function closeDetailView() {
  stopTotpTimer();
  selectedItem = null;
  revealedPassword = "";
  detailTotpCode = "";
  $("detailView").hidden = true;
  $("listContainer").hidden = false;
  updateQuickActionBar();
}

function updateTotpRingVisual(progress) {
  const ring = $("detailTotpRing");
  const secs = $("detailTotpSecs");
  if (!ring || !secs) return;
  const offset = TOTP_RING_CIRCUMFERENCE * (1 - progress.fraction);
  ring.style.strokeDashoffset = offset.toFixed(2);
  ring.classList.toggle("warn", progress.warn);
  secs.textContent = String(progress.remainingSec);
}

async function fetchDetailTotp(item) {
  if (!item?.id) return;
  const res = await safeSendMessage({
    type: "popup:copyField",
    allowCrossOriginRead: true,
    itemId: item.id,
    userAction: "copyTOTP",
  });
  if (selectedItem?.id !== item.id) return;
  if (res?.ok && res.value) {
    detailTotpCode = res.value;
    $("detailTotpCode").textContent = formatTotpCode(detailTotpCode);
    $("detailRevealTotpBtn").hidden = true;
  } else if (res?.error) {
    showFooterToast(res.error);
  }
}

function startDetailTotpLoop(item) {
  stopTotpTimer();
  if (!item?.hasTOTP) {
    $("detailTotpRow").hidden = true;
    return;
  }
  $("detailTotpRow").hidden = false;
  const progress = computeTotpProgress();
  updateTotpRingVisual(progress);

  if (item.reprompt && !detailTotpCode) {
    $("detailTotpCode").textContent = "••• •••";
    $("detailRevealTotpBtn").hidden = false;
  } else {
    $("detailRevealTotpBtn").hidden = true;
    detailTotpStep = progress.step;
    void fetchDetailTotp(item);
  }

  detailTotpTimer = setInterval(() => {
    if (!selectedItem || selectedItem.id !== item.id) {
      stopTotpTimer();
      return;
    }
    const p = computeTotpProgress();
    updateTotpRingVisual(p);
    if ((!item.reprompt || detailTotpCode) && p.step !== detailTotpStep) {
      detailTotpStep = p.step;
      void fetchDetailTotp(item);
    }
  }, 250);
}

function openDetailView(item) {
  stopQuickActionTotpTimer();
  selectedItem = item;
  revealedPassword = "";
  detailTotpCode = "";

  renderBrandBadge($("detailMonogram"), item, monogramFor(item));
  $("detailName").textContent = item.name || item.username || "Login";
  $("detailHost").textContent = item.host || (currentContext.origin ? new URL(currentContext.origin).host : "Vault item");
  $("detailUsername").textContent = item.username || "—";
  $("detailPassword").textContent = "••••••••••••";
  $("detailRevealPwdBtn").textContent = "Reveal";
  $("detailRevealPwdBtn").setAttribute("aria-pressed", "false");
  $("detailFillBtn").disabled =
    !currentContext.origin ||
    currentContext.tabId === null ||
    !currentContext.documentId ||
    !currentContext.items.some((match) => match.id === item.id);

  $("listContainer").hidden = true;
  $("detailView").hidden = false;
  startDetailTotpLoop(item);
}

async function resolveItemSecret(item, userAction) {
  const res = await safeSendMessage({
    type: "popup:copyField",
    allowCrossOriginRead: true,
    itemId: item.id,
    userAction,
  });
  if (!res?.ok) {
    showFooterToast(res?.error || "Could not access item");
    return "";
  }
  return res.value || "";
}

function openLargeTypeDialog(secret) {
  const dialog = $("largeTypeDialog");
  const grid = $("ltGrid");
  grid.textContent = "";
  const tokens = tokenizePassword(secret);
  tokens.forEach((tok, idx) => {
    const cell = document.createElement("div");
    const row = Math.floor(idx / 5);
    const col = idx % 5;
    cell.className = (row + col) % 2 === 1 ? "lt-cell alt" : "lt-cell";

    const ch = document.createElement("span");
    ch.className = `lt-char tok-${tok.kind}`;
    ch.textContent = tok.char;

    const num = document.createElement("span");
    num.className = "lt-idx";
    num.textContent = String(idx + 1);

    cell.append(ch, num);
    grid.appendChild(cell);
  });
  dialog.dataset.secret = secret;
  if (typeof dialog.showModal === "function") {
    dialog.showModal();
  } else {
    dialog.setAttribute("open", "");
  }
}

function renderBanner(offer) {
  const banner = $("saveBanner");
  if (!offer || offer.remainingMs <= 0) {
    banner.hidden = true;
    delete banner.dataset.offerId;
    return;
  }
  banner.dataset.offerId = offer.offerId != null ? String(offer.offerId) : "";
  const secs = Math.ceil(offer.remainingMs / 1000);
  const host = (() => {
    try {
      return new URL(offer.origin).host;
    } catch {
      return offer.origin;
    }
  })();
  $("saveHeadline").textContent =
    offer.mode === "update"
      ? `Update password for ${offer.existingItemName || host}?`
      : `Save login for ${host}?`;
  $("saveSub").textContent = offer.username ? `${offer.username} · ${secs}s` : `Expires in ${secs}s`;
  $("saveAcceptBtn").textContent = offer.mode === "update" ? "Update in Claviger" : "Save to Claviger";
  banner.hidden = false;
}

/**
 * Splits `text` into plain/highlighted segments using UTF-16 code unit spans returned by `claviger-search`.
 * Safe for Hanzi Pinyin highlights (e.g. `zgyh` -> highlight `中国银行` inside `中国银行信用卡`).
 */
export function buildHighlightedSegments(text, ranges) {
  const str = String(text || "");
  if (!str || !Array.isArray(ranges) || ranges.length === 0) {
    return [{ text: str, mark: false }];
  }
  const normalized = ranges
    .map((r) => ({
      start: Math.max(0, Math.min(str.length, Number(r.utf16_start ?? r.utf16Start ?? 0))),
      end: Math.max(0, Math.min(str.length, Number(r.utf16_end ?? r.utf16End ?? 0))),
    }))
    .filter((r) => r.end > r.start)
    .sort((a, b) => a.start - b.start);
  if (normalized.length === 0) {
    return [{ text: str, mark: false }];
  }
  const segments = [];
  let cursor = 0;
  for (const r of normalized) {
    if (r.start > cursor) {
      segments.push({ text: str.slice(cursor, r.start), mark: false });
    }
    const segStart = Math.max(cursor, r.start);
    if (r.end > segStart) {
      segments.push({ text: str.slice(segStart, r.end), mark: true });
      cursor = r.end;
    }
  }
  if (cursor < str.length) {
    segments.push({ text: str.slice(cursor), mark: false });
  }
  return segments;
}

function appendHighlightedText(el, text, ranges) {
  el.textContent = "";
  for (const seg of buildHighlightedSegments(text, ranges)) {
    if (seg.mark) {
      const m = document.createElement("mark");
      m.className = "match-hl";
      m.textContent = seg.text;
      el.appendChild(m);
    } else {
      el.appendChild(document.createTextNode(seg.text));
    }
  }
}

let activeRowIndex = 0;

function createItemRow(item, canFill) {
  const li = document.createElement("li");
  li.className = "item";
  li.dataset.itemId = item.id || "";
  li.dataset.canFill = canFill ? "1" : "0";

  const selectBtn = document.createElement("button");
  selectBtn.type = "button";
  selectBtn.className = "item-select";
  selectBtn.addEventListener("click", () => openDetailView(item));

  const badge = document.createElement("span");
  badge.className = "monogram";
  badge.setAttribute("aria-hidden", "true");
  renderBrandBadge(badge, item, monogramFor(item));

  const meta = document.createElement("span");
  meta.className = "meta";
  const name = document.createElement("span");
  name.className = "name";
  name.style.display = "block";
  appendHighlightedText(name, item.name || item.username || "Login", item.titleRanges);
  const user = document.createElement("span");
  user.className = "user";
  user.style.display = "block";
  const subText = item.reprompt ? "Protected" : (item.username || item.host || "");
  appendHighlightedText(user, subText, item.reprompt ? [] : item.subtitleRanges);
  meta.append(name, user);

  if (!item.reprompt && item.matchReason && item.matchReason.field !== "title" && item.matchReason.snippet) {
    const reason = document.createElement("span");
    reason.className = item.matchReason.redacted ? "reason redacted" : "reason";
    reason.style.display = "block";
    reason.textContent = item.matchReason.snippet;
    meta.appendChild(reason);
  }

  selectBtn.append(badge, meta);

  const acts = document.createElement("div");
  acts.className = "acts";

  if (canFill) {
    const fillBtn = document.createElement("button");
    fillBtn.type = "button";
    fillBtn.className = "btn sm primary";
    fillBtn.textContent = "Fill";
    fillBtn.addEventListener("click", async () => {
      const res = await safeSendMessage({
        type: "popup:fillInTab",
        tabId: currentContext.tabId,
        origin: currentContext.origin,
        documentId: currentContext.documentId,
        itemId: item.id,
      });
      if (res?.ok) {
        showFooterToast(res.totpCopied ? "Filled · 1-time code copied" : "Filled");
        setTimeout(() => window.close(), 450);
      } else if (res?.error) {
        showFooterToast(res.error);
      }
    });
    acts.appendChild(fillBtn);
  }

  const copyUserBtn = document.createElement("button");
  copyUserBtn.type = "button";
  copyUserBtn.className = "btn sm ghost";
  copyUserBtn.textContent = "User";
  copyUserBtn.title = "Copy username";
  copyUserBtn.setAttribute("aria-label", `Copy username for ${item.name || "login"}`);
  copyUserBtn.addEventListener("click", async () => {
    const val = (await resolveItemSecret(item, "copyUsername")) || item.username || "";
    if (val) {
      await navigator.clipboard.writeText(val);
      showFooterToast("Username copied");
    }
  });
  acts.appendChild(copyUserBtn);

  const copyPwdBtn = document.createElement("button");
  copyPwdBtn.type = "button";
  copyPwdBtn.className = "btn sm ghost";
  copyPwdBtn.textContent = "Pass";
  copyPwdBtn.title = "Copy password";
  copyPwdBtn.setAttribute("aria-label", `Copy password for ${item.name || "login"}`);
  copyPwdBtn.addEventListener("click", async () => {
    const val = await resolveItemSecret(item, "copyPassword");
    if (val) {
      const copied = await copySecretWithAutoClear(val);
      if (copied) showFooterToast("Password copied (clears in 30s)");
    }
  });
  acts.appendChild(copyPwdBtn);

  const detailsBtn = document.createElement("button");
  detailsBtn.type = "button";
  detailsBtn.className = "btn sm ghost";
  detailsBtn.textContent = "›";
  detailsBtn.title = "Item details";
  detailsBtn.setAttribute("aria-label", `Details for ${item.name || "login"}`);
  detailsBtn.addEventListener("click", () => openDetailView(item));
  acts.appendChild(detailsBtn);

  li.append(selectBtn, acts);
  return li;
}

function renderItems(filter = "") {
  const suggestedSection = $("suggestedSection");
  const suggestedList = $("suggestedList");
  const allSection = $("allItemsSection");
  const allList = $("allItemsList");
  const empty = $("emptyMsg");

  suggestedList.textContent = "";
  allList.textContent = "";

  const trimmedFilter = String(filter ?? "").trim();
  const trustServerResults = lastServerSearchQuery !== null && lastServerSearchQuery === trimmedFilter;
  const canFill = Boolean(
    currentContext.origin &&
    currentContext.tabId !== null &&
    currentContext.documentId,
  );
  const { suggested, others } = buildRenderedVaultSections(
    currentContext.items,
    currentContext.allItems,
    filter,
    { trustServerResults, canFill },
  );
  renderedItems = [...suggested.map((entry) => entry.item), ...others.map((entry) => entry.item)];

  suggested.forEach(({ item, canFill: rowCanFill }, idx) => {
    const li = createItemRow(item, rowCanFill);
    li.addEventListener("pointerenter", () => setActiveRow(idx));
    li.addEventListener("focusin", () => setActiveRow(idx));
    suggestedList.appendChild(li);
  });
  suggestedSection.hidden = suggested.length === 0;

  others.forEach(({ item, canFill: rowCanFill }, idx) => {
    const rowIdx = suggested.length + idx;
    // Non-matching vault items are rejected by strict origin authorization in NativeMessagingBridge;
    // only offer Fill on items present in currentContext.items (including server-ranked matches).
    const li = createItemRow(item, rowCanFill);
    li.addEventListener("pointerenter", () => setActiveRow(rowIdx));
    li.addEventListener("focusin", () => setActiveRow(rowIdx));
    allList.appendChild(li);
  });
  allSection.hidden = others.length === 0;

  const total = renderedItems.length;
  empty.hidden = total > 0;
  if (total === 0) {
    empty.textContent = trimmedFilter
      ? `No logins matching "${trimmedFilter}".`
      : currentContext.origin
        ? "No logins match this site yet. Type to search your vault."
        : "Type to search your vault.";
  }
  setActiveRow(Math.min(activeRowIndex, Math.max(0, total - 1)));
}

function setActiveTab(name) {
  activeTabName = name === "generate" ? "generate" : "vault";
  const isVault = activeTabName === "vault";
  $("tabVault").setAttribute("aria-selected", String(isVault));
  $("tabGenerate").setAttribute("aria-selected", String(!isVault));
  $("itemsView").hidden = !isVault;
  $("generatorView").hidden = isVault;
  if (!isVault) {
    stopTotpTimer();
    stopQuickActionTotpTimer();
    if (!currentGenerated) {
      void regeneratePassword(true);
    }
    $("genFillBtn").disabled =
      !currentContext.origin || currentContext.tabId === null || !currentContext.documentId;
  } else {
    updateQuickActionBar();
  }
}

function updateGeneratorDisplay(password) {
  currentGenerated = password;
  renderColorizedTokens($("genOutput"), password);
  const strength = evaluatePasswordStrength(password);
  const fill = $("genStrengthFill");
  fill.dataset.level = strength.level;
  fill.style.transform = `scaleX(${strength.ratio})`;
  $("genStrengthLabel").textContent = strength.label;
}

async function regeneratePassword(preferNative = false) {
  const isMemorable = genMode === "passphrase";
  const opts = isMemorable
    ? {
        mode: "passphrase",
        words: Number($("genWordsRange").value),
        separator: $("genSeparator").value,
        capitalize: $("genCapitalize").checked,
      }
    : {
        mode: "password",
        length: Number($("genLengthRange").value),
        upper: $("genUpper").checked,
        numbers: $("genNumbers").checked,
        symbols: $("genSymbols").checked,
        avoidAmbiguous: $("genNoAmbiguous").checked,
      };

  const usesDefaults = isMemorable
    ? opts.words === 4 && opts.separator === "-" && opts.capitalize
    : opts.length === 20 && opts.upper && opts.numbers && opts.symbols && !opts.avoidAmbiguous;

  if (preferNative && usesDefaults && currentContext.state?.connected) {
    try {
      const res = await chrome.runtime.sendMessage({ type: "popup:generatePassword", mode: genMode });
      if (res?.ok && res.password) {
        updateGeneratorDisplay(res.password);
        return;
      }
    } catch {
      // Fall back to local CSPRNG generator
    }
  }
  updateGeneratorDisplay(generateLocalPassword(opts));
}

function setFallbackMode(method) {
  fallbackMethod = method === "pin" ? "pin" : "password";
  const isPin = fallbackMethod === "pin";
  const expectedPinLength = normalizePinLength(currentContext.state?.pinLength);
  $("modePinBtn").setAttribute("aria-pressed", String(isPin));
  $("modePwdBtn").setAttribute("aria-pressed", String(!isPin));

  const input = $("fallbackSecretInput");
  input.value = "";
  input.type = "password";
  input.inputMode = isPin ? "numeric" : "text";
  if (isPin) {
    input.maxLength = expectedPinLength ?? 6;
    input.pattern = expectedPinLength ? `\\d{${expectedPinLength}}` : "\\d{4}|\\d{6}";
    input.placeholder = expectedPinLength ? `Enter ${expectedPinLength}-digit PIN` : "Enter quick PIN";
  } else {
    input.removeAttribute("maxlength");
    input.removeAttribute("pattern");
    input.placeholder = "Enter master password";
  }
  input.autocomplete = isPin ? "one-time-code" : "current-password";
  $("fallbackEyeBtn").textContent = "Show";
  $("fallbackEyeBtn").setAttribute("aria-pressed", "false");
  $("fallbackSubmitBtn").textContent = isPin ? "Unlock with PIN" : "Unlock with Password";
  $("fallbackError").hidden = true;
}

async function safeSendMessage(message) {
  try {
    return await chrome.runtime.sendMessage(message);
  } catch {
    return { ok: false, error: "Extension service worker unavailable" };
  }
}

async function refresh() {
  const res = await safeSendMessage({ type: "popup:init" });
  if (!res?.ok) return;

  currentContext = {
    tabId: res.tabId,
    tabTitle: res.tabTitle || "",
    origin: res.origin,
    documentId: res.documentId || null,
    items: res.items || [],
    allItems: res.allItems || [],
    pendingOffer: res.pendingOffer,
    state: res.state || null,
  };
  lastServerSearchQuery = "";
  renderBanner(res.pendingOffer);

  const isOpen = Boolean(res.state?.connected && res.state?.phase === "open");
  $("lockBtn").hidden = !isOpen;
  $("viewTabs").hidden = !isOpen;
  $("statusView").hidden = isOpen;

  if (!isOpen) {
    wipeSensitiveUI();
    $("itemsView").hidden = true;
    $("generatorView").hidden = true;
    $("statusTitle").textContent = res.state?.connected
      ? mv3T("vaultLocked", undefined, "Vault Locked")
      : "Claviger Desktop Offline";
    $("statusSub").textContent = res.state?.connected
      ? mv3T("unlockDesktopHint", undefined, "Unlock with Touch ID in Claviger Desktop")
      : (res.state?.error || "Open Claviger.app to connect.");
    $("unlockBtn").hidden = !res.state?.connected;
    $("fallbackToggleBtn").hidden = !res.state?.connected;
    $("modePinBtn").hidden = !res.state?.pinEnrolled;
    if (!res.state?.pinEnrolled && fallbackMethod === "pin") {
      setFallbackMode("password");
    }
  } else {
    $("fallbackUnlockForm").hidden = true;
    $("fallbackError").hidden = true;
    $("originLabel").textContent = res.origin
      ? new URL(res.origin).host
      : "No HTTPS tab active · Searching vault";
    setActiveTab(activeTabName);
    renderItems($("filterInput").value);
  }
}

if (
  typeof document !== "undefined" &&
  typeof chrome !== "undefined" &&
  chrome.runtime &&
  new URLSearchParams(globalThis.location?.search || "").get("offscreen") === "1"
) {
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type !== "offscreen:clearClipboard") return false;
    void (async () => {
      const expectedDigest = typeof msg.expectedDigest === "string" ? msg.expectedDigest : "";
      const priorDigest = typeof msg.priorDigest === "string" ? msg.priorDigest : "";
      const expectedDigests = [expectedDigest, priorDigest].filter(Boolean);
      if (expectedDigests.length === 0) {
        sendResponse({ ok: false, reason: "missing_expected_digest" });
        return;
      }
      const textarea = document.createElement("textarea");
      textarea.setAttribute("aria-hidden", "true");
      textarea.style.position = "fixed";
      textarea.style.top = "-9999px";
      textarea.style.left = "-9999px";
      textarea.style.opacity = "0";
      textarea.style.pointerEvents = "none";
      document.body.appendChild(textarea);
      try {
        textarea.value = "";
        textarea.focus();
        textarea.select();
        const pastedOk = document.execCommand("paste");
        if (!pastedOk) {
          sendResponse({ ok: false, reason: "clipboard_paste_failed" });
          return;
        }
        const current = textarea.value;
        textarea.value = "";
        // P1-10: Empty paste is not evidence that the clipboard no longer holds the secret
        if (!current) {
          sendResponse({ ok: false, reason: "clipboard_empty_unverified" });
          return;
        }
        const currentDigest = await sha256Hex(current);
        if (!expectedDigests.includes(currentDigest)) {
          sendResponse({ ok: true, skipped: true });
          return;
        }
        // P1-9: Re-read clipboard synchronously right before overwrite so an await sha256Hex gap
        // cannot clobber a newer copy
        textarea.value = "";
        textarea.focus();
        textarea.select();
        const recheckOk = document.execCommand("paste");
        if (!recheckOk) {
          sendResponse({ ok: false, reason: "clipboard_recheck_paste_failed" });
          return;
        }
        const latest = textarea.value;
        textarea.value = "";
        if (!latest) {
          sendResponse({ ok: false, reason: "clipboard_empty_unverified" });
          return;
        }
        if (latest !== current) {
          sendResponse({ ok: true, skipped: true });
          return;
        }
        // Write a single space (empty textarea makes execCommand("copy") a no-op on Chrome)
        // and verify via paste that the secret is actually gone before returning ok: true.
        textarea.value = " ";
        textarea.focus();
        textarea.select();
        const clearedOk = document.execCommand("copy");
        if (!clearedOk) {
          sendResponse({ ok: false, reason: "clipboard_copy_failed" });
          return;
        }
        textarea.value = "";
        textarea.focus();
        textarea.select();
        const verifyPasteOk = document.execCommand("paste");
        if (!verifyPasteOk) {
          sendResponse({ ok: false, reason: "clipboard_verify_paste_failed" });
          return;
        }
        const afterText = textarea.value;
        textarea.value = "";
        sendResponse({ ok: afterText === " " });
      } catch {
        sendResponse({ ok: false, reason: "ownership_unverified" });
      } finally {
        textarea.value = "";
        textarea.remove();
      }
    })();
    return true;
  });
} else if (typeof document !== "undefined" && typeof chrome !== "undefined" && chrome.runtime) {
  $("unlockBtn").addEventListener("click", async () => {
    const res = await safeSendMessage({ type: "popup:unlockTouchID" });
    if (res?.ok) await refresh();
  });

  $("fallbackToggleBtn").addEventListener("click", () => {
    const form = $("fallbackUnlockForm");
    form.hidden = !form.hidden;
    if (!form.hidden) {
      setFallbackMode(currentContext.state?.pinEnrolled ? "pin" : "password");
      $("fallbackSecretInput").focus();
    }
  });

  $("fallbackBackBtn").addEventListener("click", () => {
    $("fallbackUnlockForm").hidden = true;
    $("fallbackSecretInput").value = "";
    $("fallbackError").hidden = true;
  });

  $("modePinBtn").addEventListener("click", () => {
    setFallbackMode("pin");
    $("fallbackSecretInput").focus();
  });

  $("modePwdBtn").addEventListener("click", () => {
    setFallbackMode("password");
    $("fallbackSecretInput").focus();
  });

  $("fallbackEyeBtn").addEventListener("click", () => {
    const input = $("fallbackSecretInput");
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    $("fallbackEyeBtn").textContent = showing ? "Show" : "Hide";
    $("fallbackEyeBtn").setAttribute("aria-pressed", String(!showing));
  });

  $("fallbackUnlockForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("fallbackSecretInput");
    const secret = input.value;
    const errEl = $("fallbackError");
    if (fallbackMethod === "pin") {
      const check = validatePinInput(secret, currentContext.state?.pinLength);
      if (!check.ok) {
        errEl.textContent = check.error;
        errEl.hidden = false;
        return;
      }
    } else if (!secret) {
      return;
    }

    $("fallbackSubmitBtn").disabled = true;
    errEl.hidden = true;
    try {
      const res = await safeSendMessage({
        type: "popup:unlockFallback",
        method: fallbackMethod,
        secret,
      });
      input.value = "";
      if (res?.ok && res.state?.phase === "open") {
        await refresh();
      } else {
        errEl.textContent = res?.error || "Unlock failed. Try Touch ID or unlock in Claviger Desktop.";
        errEl.hidden = false;
      }
    } finally {
      $("fallbackSubmitBtn").disabled = false;
    }
  });

  $("lockBtn").addEventListener("click", async () => {
    wipeSensitiveUI();
    await safeSendMessage({ type: "popup:lock" });
    await refresh();
  });

  $("tabVault").addEventListener("click", () => setActiveTab("vault"));
  $("tabGenerate").addEventListener("click", () => setActiveTab("generate"));

  $("filterInput").addEventListener("input", (e) => {
    const val = e.target.value;
    const trimmed = val.trim();
    activeRowIndex = 0;
    lastServerSearchQuery = null;
    renderItems(val);
    if (searchTimer !== null) clearTimeout(searchTimer);
    const reqSeq = ++searchRequestSeq;
    searchTimer = setTimeout(async () => {
      const res = await safeSendMessage({
        type: "popup:searchVault",
        query: trimmed,
        origin: currentContext.origin,
        tabTitle: currentContext.tabTitle,
        limit: 50,
      });
      if (reqSeq !== searchRequestSeq) return;
      if (res?.ok && Array.isArray(res.allItems)) {
        currentContext.allItems = res.allItems;
        lastServerSearchQuery = trimmed;
        activeRowIndex = 0;
        renderItems($("filterInput").value);
      }
    }, 60);
  });

  // Full keyboard navigation (↑ / ↓ / ↩ / ⌘C / Esc) across MV3 popup search results
  document.addEventListener("keydown", (e) => {
    const detailOpen = $("detailView") && !$("detailView").hidden;
    if (e.key === "Escape") {
      if (detailOpen) {
        e.preventDefault();
        closeDetailView();
        $("filterInput")?.focus();
        return;
      }
      const input = $("filterInput");
      if (input && input.value.trim()) {
        e.preventDefault();
        input.value = "";
        activeRowIndex = 0;
        renderItems("");
        return;
      }
      window.close();
      return;
    }
    if (detailOpen) return;

    const rows = Array.from(document.querySelectorAll("#listContainer li.item"));
    if (rows.length === 0) return;

    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const nextIdx = e.key === "ArrowDown"
        ? Math.min(activeRowIndex + 1, rows.length - 1)
        : Math.max(activeRowIndex - 1, 0);
      setActiveRow(nextIdx, { scroll: true });
      return;
    }

    if (e.key === "Enter") {
      const row = rows[Math.min(activeRowIndex, rows.length - 1)];
      if (!row) return;
      e.preventDefault();
      const fillBtn = row.querySelector(".btn.primary");
      if (fillBtn) {
        fillBtn.click();
      } else {
        row.querySelector(".item-select")?.click();
      }
      return;
    }

    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "c") {
      const sel = window.getSelection()?.toString() || "";
      if (!sel) {
        const row = rows[Math.min(activeRowIndex, rows.length - 1)];
        const copyBtn = row?.querySelector(".acts .btn.ghost");
        if (copyBtn) {
          e.preventDefault();
          copyBtn.click();
        }
      }
    }
  });

  // Inline Quick Action Bar (User / Pass / live OTP / Open) for selected search row
  $("qaUserBtn")?.addEventListener("click", async () => {
    const item = renderedItems[activeRowIndex];
    if (!item) return;
    const val = (await resolveItemSecret(item, "copyUsername")) || item.username || "";
    if (val) {
      await navigator.clipboard.writeText(val);
      showFooterToast("Username copied");
    }
  });

  $("qaPassBtn")?.addEventListener("click", async () => {
    const item = renderedItems[activeRowIndex];
    if (!item) return;
    const val = await resolveItemSecret(item, "copyPassword");
    if (val) {
      const copied = await copySecretWithAutoClear(val);
      if (copied) showFooterToast("Password copied (clears in 30s)");
    }
  });

  $("qaOtpBtn")?.addEventListener("click", async () => {
    const item = renderedItems[activeRowIndex];
    if (!item || !item.hasTOTP) return;
    const code = (!item.reprompt && qaTotpItemId === item.id && qaTotpCode)
      ? qaTotpCode
      : (await resolveItemSecret(item, "copyTOTP"));
    if (code) {
      const copied = await copySecretWithAutoClear(code);
      if (copied) showFooterToast("TOTP copied (clears in 30s)");
    }
  });

  $("qaOpenBtn")?.addEventListener("click", () => {
    const item = renderedItems[activeRowIndex];
    if (item) openDetailView(item);
  });

  // Detail View actions
  $("detailBackBtn").addEventListener("click", () => closeDetailView());

  $("detailFillBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    const res = await safeSendMessage({
      type: "popup:fillInTab",
      tabId: currentContext.tabId,
      origin: currentContext.origin,
      documentId: currentContext.documentId,
      itemId: selectedItem.id,
    });
    if (res?.ok) {
      showFooterToast(res.totpCopied ? "Filled · 1-time code copied" : "Filled");
      setTimeout(() => window.close(), 450);
    } else if (res?.error) {
      showFooterToast(res.error);
    }
  });

  $("detailCopyUserBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    const val = (await resolveItemSecret(selectedItem, "copyUsername")) || selectedItem.username || "";
    if (val) {
      await navigator.clipboard.writeText(val);
      showFooterToast("Username copied");
    }
  });

  $("detailRevealPwdBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    const btn = $("detailRevealPwdBtn");
    const isRevealed = btn.getAttribute("aria-pressed") === "true";
    if (isRevealed) {
      revealedPassword = "";
      $("detailPassword").textContent = "••••••••••••";
      btn.textContent = "Reveal";
      btn.setAttribute("aria-pressed", "false");
      return;
    }
    const val = await resolveItemSecret(selectedItem, "copyPassword");
    if (val) {
      revealedPassword = val;
      renderColorizedTokens($("detailPassword"), val);
      btn.textContent = "Hide";
      btn.setAttribute("aria-pressed", "true");
    }
  });

  $("detailCopyPwdBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    const val = revealedPassword || (await resolveItemSecret(selectedItem, "copyPassword"));
    if (val) {
      const copied = await copySecretWithAutoClear(val);
      if (copied) showFooterToast("Password copied (clears in 30s)");
    }
  });

  $("detailLargeTypeBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    const val = revealedPassword || (await resolveItemSecret(selectedItem, "copyPassword"));
    if (val) openLargeTypeDialog(val);
  });

  $("detailRevealTotpBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    detailTotpStep = computeTotpProgress().step;
    await fetchDetailTotp(selectedItem);
  });

  $("detailCopyTotpBtn").addEventListener("click", async () => {
    if (!selectedItem) return;
    const code = detailTotpCode || (await resolveItemSecret(selectedItem, "copyTOTP"));
    if (code) {
      const copied = await copySecretWithAutoClear(code);
      if (copied) showFooterToast("TOTP copied (clears in 30s)");
    }
  });

  // Large Type Dialog
  $("ltCopyBtn").addEventListener("click", async () => {
    const secret = $("largeTypeDialog").dataset.secret || "";
    if (secret) {
      const copied = await copySecretWithAutoClear(secret);
      if (copied) showFooterToast("Password copied (clears in 30s)");
    }
  });

  $("ltCloseBtn").addEventListener("click", () => {
    const dialog = $("largeTypeDialog");
    dialog.dataset.secret = "";
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
  });

  // Generator Tab actions
  $("genModeRandom").addEventListener("click", () => {
    genMode = "password";
    $("genModeRandom").setAttribute("aria-pressed", "true");
    $("genModeMemorable").setAttribute("aria-pressed", "false");
    $("genRandomOpts").hidden = false;
    $("genMemorableOpts").hidden = true;
    void regeneratePassword(true);
  });

  $("genModeMemorable").addEventListener("click", () => {
    genMode = "passphrase";
    $("genModeRandom").setAttribute("aria-pressed", "false");
    $("genModeMemorable").setAttribute("aria-pressed", "true");
    $("genRandomOpts").hidden = true;
    $("genMemorableOpts").hidden = false;
    void regeneratePassword(true);
  });

  $("genLengthRange").addEventListener("input", (e) => {
    $("genLengthVal").textContent = e.target.value;
    void regeneratePassword(false);
  });

  $("genWordsRange").addEventListener("input", (e) => {
    $("genWordsVal").textContent = e.target.value;
    void regeneratePassword(false);
  });

  for (const id of ["genUpper", "genNumbers", "genSymbols", "genNoAmbiguous", "genSeparator", "genCapitalize"]) {
    $(id).addEventListener("change", () => void regeneratePassword(false));
  }

  $("genRefreshBtn").addEventListener("click", () => void regeneratePassword(true));

  $("genCopyBtn").addEventListener("click", async () => {
    if (!currentGenerated) return;
    const copied = await copySecretWithAutoClear(currentGenerated);
    if (copied) showFooterToast("Password copied (clears in 30s)");
  });

  $("genFillBtn").addEventListener("click", async () => {
    if (!currentGenerated || currentContext.tabId === null || !currentContext.origin) return;
    const res = await safeSendMessage({
      type: "popup:fillGeneratedPassword",
      tabId: currentContext.tabId,
      origin: currentContext.origin,
      documentId: currentContext.documentId,
      password: currentGenerated,
    });
    if (res?.ok) {
      showFooterToast("Generated password filled");
      setTimeout(() => window.close(), 450);
    } else if (res?.error) {
      showFooterToast(res.error);
    }
  });

  $("saveAcceptBtn").addEventListener("click", async () => {
    const rawOfferId = $("saveBanner").dataset.offerId;
    const offerId = rawOfferId ? Number(rawOfferId) : null;
    const res = await safeSendMessage({
      type: "popup:commitSaveOffer",
      tabId: currentContext.tabId,
      offerId,
    });
    if (res?.ok && res.saved && res.saved.ok !== false && res.saved.saved !== false) {
      showFooterToast("Saved to Claviger");
    } else {
      showFooterToast(res?.error || res?.saved?.error || "Could not save to Claviger");
    }
    await refresh();
  });

  $("saveDismissBtn").addEventListener("click", async () => {
    await safeSendMessage({ type: "popup:dismissSaveOffer", tabId: currentContext.tabId });
    await refresh();
  });

  const versionText = getExtensionVersion();
  const extVersionEl = $("extVersion");
  const copyVersionBtn = $("copyVersionBtn");
  if (extVersionEl) {
    extVersionEl.textContent = versionText ? `Claviger · ${versionText}` : "Claviger";
  }
  if (copyVersionBtn && versionText) {
    copyVersionBtn.hidden = false;
    copyVersionBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(`Claviger ${versionText}`);
        showFooterToast("Version copied");
      } catch {
        showFooterToast("Could not copy version");
      }
    });
  }

  window.addEventListener("pagehide", () => {
    stopTotpTimer();
    stopQuickActionTotpTimer();
  });
  void i18nReady.then(() => refresh());
}
