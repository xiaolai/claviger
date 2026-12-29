import initCrypto, {
  OpenVault,
  create_local_vault_keys,
  derive_local_vault_keys,
  make_passphrase,
  make_password,
  server_password_hash,
} from "./claviger_web_crypto.js";
import { attachmentDigest, clearAttachmentRecovery, readAttachmentRecovery, retainAttachmentRecovery } from "./attachment-recovery.js";
import { renderBrandBadge } from "./brand-icons.js";
import { initI18n, populateLanguageSelect, setLocale, t } from "./i18n.js";
import {
  MAX_LOCAL_VAULT_BYTES,
  createLocalVaultBundle,
  generateKeyfileBytes,
  normalizeVaultFileName,
  openLocalVaultBundle,
  sealLocalVaultEnvelope,
} from "./local-vault.js";

const login = document.querySelector("#login");
const loginTitle = document.querySelector("#login-title");
const originBadge = document.querySelector("#origin-badge");
const lockedBanner = document.querySelector("#locked-banner");
const lockedAccountText = document.querySelector("#locked-account-text");
const switchAccountButton = document.querySelector("#switch-account");
const toggleLoginPassword = document.querySelector("#toggle-login-password");
const twoFactorSection = document.querySelector("#two-factor-section");
const extensionBanner = document.querySelector("#extension-banner");
const dismissExtensionBanner = document.querySelector("#dismiss-extension-banner");
const status = document.querySelector("#status");
const vault = document.querySelector("#vault");
const securitySettingsButton = document.querySelector("#settings-button");
const securityDialog = document.querySelector("#security-dialog");
const syncConflictDialog = document.querySelector("#sync-conflict-dialog");
const syncConflictItem = document.querySelector("#sync-conflict-item");
const syncConflictLocalMeta = document.querySelector("#sync-conflict-local-meta");
const syncConflictLocalValue = document.querySelector("#sync-conflict-local-value");
const syncConflictRemoteMeta = document.querySelector("#sync-conflict-remote-meta");
const syncConflictRemoteValue = document.querySelector("#sync-conflict-remote-value");
const conflictUseRemoteButton = document.querySelector("#conflict-use-remote-button");
const conflictKeepLocalButton = document.querySelector("#conflict-keep-local-button");
const autofillDialog = document.querySelector("#autofill-dialog");
const autofillContent = document.querySelector("#autofill-content");
const autofillClose = document.querySelector("#autofill-close");
const autoLockSelect = document.querySelector("#auto-lock-timeout");
const revealOnHoverCheckbox = document.querySelector("#reveal-on-hover");
const headerLanguageSelect = document.querySelector("#header-language-select");
const securityLanguageSelect = document.querySelector("#security-language-select");
const appVersionLabel = document.querySelector("#app-version");
const APP_VERSION = "1.0.9";
const APP_METADATA = Object.freeze({
  version: APP_VERSION,
  author: "@xiaolai",
  authorUrl: "https://lixiaolai.com",
  repoUrl: "https://github.com/xiaolai/claviger",
  license: "ISC",
});
const lockButton = document.querySelector("#lock");
const syncButton = document.querySelector("#sync");
const saveLocalVaultButton = document.querySelector("#save-local-vault");
const modeServerTab = document.querySelector("#mode-server");
const modeLocalTab = document.querySelector("#mode-local");
const serverAuthPanel = document.querySelector("#server-auth-panel");
const localAuthPanel = document.querySelector("#local-auth-panel");
const localTabCreate = document.querySelector("#local-tab-create");
const localTabOpen = document.querySelector("#local-tab-open");
const localCreateFields = document.querySelector("#local-create-fields");
const localOpenFields = document.querySelector("#local-open-fields");
const localCreateName = document.querySelector("#local-create-name");
const localCreatePassword = document.querySelector("#local-create-password");
const localCreateConfirm = document.querySelector("#local-create-confirm");
const toggleLocalCreatePassword = document.querySelector("#toggle-local-create-password");
const localCreateStrength = document.querySelector("#local-create-strength");
const localCreateKeyfileInput = document.querySelector("#local-create-keyfile");
const localGenerateKeyfileButton = document.querySelector("#local-generate-keyfile");
const localClearKeyfileButton = document.querySelector("#local-clear-keyfile");
const localCreateKeyfileBadge = document.querySelector("#local-create-keyfile-badge");
const localCreateSubmit = document.querySelector("#local-create-submit");
const localOpenFileInput = document.querySelector("#local-open-file");
const localOpenKeyfileInput = document.querySelector("#local-open-keyfile");
const localOpenPassword = document.querySelector("#local-open-password");
const toggleLocalOpenPassword = document.querySelector("#toggle-local-open-password");
const localOpenSubmit = document.querySelector("#local-open-submit");
const syncStatus = document.querySelector("#sync-status");
const search = document.querySelector("#search");
// A page opened during rollout can still have the previous HTML.
const folderFilter = document.querySelector("#vault-folder") ?? document.createElement("select");
const folderList = document.querySelector("#vault-folder-list");
const kindFilter = document.querySelector("#vault-kind") ?? document.createElement("select");
const favoritesFilter = document.querySelector("#vault-favorites") ?? document.createElement("input");
const bulkActionBar = document.querySelector("#bulk-action-bar");
const bulkSelectedCount = document.querySelector("#bulk-selected-count");
const bulkSelectAllButton = document.querySelector("#bulk-select-all");
const bulkClearSelectionButton = document.querySelector("#bulk-clear-selection");
const bulkMoveFolderButton = document.querySelector("#bulk-move-folder");
const bulkRemoveFolderButton = document.querySelector("#bulk-remove-folder");
const rows = document.querySelector("#items");
const detail = document.querySelector("#detail");
const health = document.querySelector("#health");
const healthReport = document.querySelector("#health-report");
const generator = document.querySelector("#generator");
const generatorForm = document.querySelector("#generator-form");
const generatorMode = document.querySelector("#generator-mode");
const generatedValue = document.querySelector("#generated-value");
const generatedPreview = document.querySelector("#generated-preview");
const generatorStrength = document.querySelector("#generator-strength");
const refreshGenerated = document.querySelector("#refresh-generated");
const generatorStatus = document.querySelector("#generator-status");
const copyGenerated = document.querySelector("#copy-generated");
const useGenerated = document.querySelector("#use-generated");
const generatorHistoryList = document.querySelector("#generator-history");
const generatorHistoryCount = document.querySelector("#generator-history-count");
const largeTypeDialog = document.querySelector("#large-type");
const largeTypeTitle = document.querySelector("#large-type-title");
const largeTypeGrid = document.querySelector("#large-type-grid");
const largeTypeCopy = document.querySelector("#large-type-copy");
const largeTypeClose = document.querySelector("#large-type-close");
const confirmDialog = document.querySelector("#confirm-dialog");
const confirmTitle = document.querySelector("#confirm-title");
const confirmMessage = document.querySelector("#confirm-message");
const confirmAccept = document.querySelector("#confirm-accept");
const manageLifecycle = document.querySelector("#manage-lifecycle");
const verification = document.querySelector("#verification");
const proof = document.querySelector("#proof");
const verificationReason = document.querySelector("#verification-reason");
const recoveryPanel = document.querySelector("#attachment-recovery");
const recoveryStatus = document.querySelector("#attachment-recovery-status");
const recoveryRetry = document.querySelector("#attachment-retry");
const recoveryDiscard = document.querySelector("#attachment-discard");
const editor = document.querySelector("#editor");
const editForm = document.querySelector("#edit-form");
const editField = document.querySelector("#edit-field");
const editName = document.querySelector("#edit-name");
const editText = document.querySelector("#edit-text");
const editTextLabel = document.querySelector("#edit-text-label");
const editTextTitle = document.querySelector("#edit-text-title");
const editNotes = document.querySelector("#edit-notes");
const editPassword = document.querySelector("#edit-password");
const editPasswordToggle = document.querySelector("#edit-password-toggle");
const editPasswordGenerate = document.querySelector("#edit-password-generate");
const editFavorite = document.querySelector("#edit-favorite");
const editFolder = document.querySelector("#edit-folder");
const editSave = document.querySelector("#edit-save");
const editClose = document.querySelector("#edit-close");
const editStatus = document.querySelector("#edit-status");
const newItem = document.querySelector("#new-item");
const importVaultButton = document.querySelector("#import-vault");
const importDialog = document.querySelector("#import-dialog");
const importForm = document.querySelector("#import-form");
const importFormatSelect = document.querySelector("#import-format");
const importFileInput = document.querySelector("#import-file");
const importFileName = document.querySelector("#import-file-name");
const importPreviewPanel = document.querySelector("#import-preview");
const importDetectedFormat = document.querySelector("#import-detected-format");
const importStatTotal = document.querySelector("#import-stat-total");
const importStatFolders = document.querySelector("#import-stat-folders");
const importStatDuplicates = document.querySelector("#import-stat-duplicates");
const importStatSkipped = document.querySelector("#import-stat-skipped");
const importTypeBreakdown = document.querySelector("#import-type-breakdown");
const importDuplicateStrategy = document.querySelector("#import-duplicate-strategy");
const importSampleList = document.querySelector("#import-sample-list");
const importWarningsPanel = document.querySelector("#import-warnings-panel");
const importWarningsSummary = document.querySelector("#import-warnings-summary");
const importWarningsList = document.querySelector("#import-warnings-list");
const importStatus = document.querySelector("#import-status");
const importClose = document.querySelector("#import-close");
const importConfirm = document.querySelector("#import-confirm");
const MAX_IMPORT_BYTES = 64 * 1024 * 1024;
const creator = document.querySelector("#creator");
const createForm = document.querySelector("#create-form");
const createKind = document.querySelector("#create-kind");
const createInputs = document.querySelector("#create-inputs");
const createFields = document.querySelector("#create-fields");
const createSave = document.querySelector("#create-save");
const createClose = document.querySelector("#create-close");
const createStatus = document.querySelector("#create-status");
const copyToast = document.querySelector("#copy-toast");
const CLIPBOARD_CLEAR_MS = 30_000;
const COPY_TOAST_MS = 2400;
const GENERATOR_HISTORY_LIMIT = 10;
const TOTP_RING_RADIUS = 15;
const TOTP_RING_CIRCUMFERENCE = 2 * Math.PI * TOTP_RING_RADIUS;
const cryptoReady = initCrypto().then(() => true, () => false);
let openVault;
let vaultSession;
let localVaultState;
let generatedCreateKeyfile;
let editSession;
let lifecycleSession;
let attachmentSession;
let attachmentWriter;
let attachmentRecovery;
let editDraft;
let createSession;
let createPending;
let pendingImportBytes = null;
let pendingImportPreview = null;
let importBusy = false;
let summaries = [];
let selected;
let selectedCipherIds = new Set();
let selectionAnchorId = null;
let multiSelectActive = false;
let visibleItemIds = [];
let bulkMoveBusy = false;
let localWriteQueue = Promise.resolve();
let localSavePendingCount = 0;
let localSaveInFlight = false;

function enqueueLocalVaultWrite(fn) {
  localSavePendingCount += 1;
  localSaveInFlight = true;
  if (saveLocalVaultButton) saveLocalVaultButton.disabled = true;
  const next = localWriteQueue.then(fn, fn);
  localWriteQueue = next.catch(() => {});
  return next.finally(() => {
    localSavePendingCount -= 1;
    localSaveInFlight = localSavePendingCount > 0;
    if (saveLocalVaultButton) {
      saveLocalVaultButton.disabled = localSaveInFlight || bulkMoveBusy;
    }
  });
}
let dragSessionToken = Math.random().toString(36).slice(2) + Date.now().toString(36);
let request;
let idle;
let autoLockMs = 5 * 60 * 1000;
let idleDeadlineAt = 0;
let hiddenAt = 0;
let lastAccountEmail = "";
let clipboardClearTimer;
let copyToastTimer;
let lockGeneration = 0;
let generatorHistory = [];
let generatorTargetInput;
let largeTypeValue = "";
let fixtureVaultActive = false;
let fixtureFolders = [];
let fixtureDetailsById = new Map();
let fixtureRoutePreset = null;
let fixturePopstateBound = false;

const SVG_NS = "http://www.w3.org/2000/svg";
const ICON_PATHS = {
  copy: [
    ["rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" }],
    ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
  ],
  check: [["path", { d: "M20 6 9 17l-5-5" }]],
  eye: [
    ["path", { d: "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" }],
    ["circle", { cx: "12", cy: "12", r: "3" }],
  ],
  "eye-off": [
    ["path", { d: "M9.88 9.88a3 3 0 1 0 4.24 4.24" }],
    ["path", { d: "M10.73 5.08A10.43 10.43 0 0 1 12 5c6.5 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" }],
    ["path", { d: "M6.61 6.61A13.53 13.53 0 0 0 2 12s3.5 7 10 7a9.74 9.74 0 0 0 5.39-1.61" }],
    ["path", { d: "M2 2 22 22" }],
  ],
  "large-type": [
    ["path", { d: "M4 7V4h16v3" }],
    ["path", { d: "M9 20h6" }],
    ["path", { d: "M12 4v16" }],
  ],
  more: [
    ["circle", { cx: "12", cy: "12", r: "1.5" }],
    ["circle", { cx: "19", cy: "12", r: "1.5" }],
    ["circle", { cx: "5", cy: "12", r: "1.5" }],
  ],
  sparkle: [
    ["path", { d: "M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6 2.1 2.1m0-12.8-2.1 2.1m-8.6 8.6-2.1 2.1" }],
  ],
  refresh: [
    ["path", { d: "M21 12a9 9 0 1 1-2.64-6.36L21 8" }],
    ["path", { d: "M21 3v5h-5" }],
  ],
  "external-link": [
    ["path", { d: "M15 3h6v6" }],
    ["path", { d: "M10 14 21 3" }],
    ["path", { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" }],
  ],
  folder: [
    ["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z" }],
  ],
};

function createIcon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of ICON_PATHS[name] ?? []) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    svg.append(node);
  }
  return svg;
}

function setButtonIcon(control, name) {
  control.replaceChildren(createIcon(name));
}

function iconButton(parent, iconName, label, run, tooltip = label) {
  const control = document.createElement("button");
  control.type = "button";
  control.className = "icon-btn";
  control.setAttribute("aria-label", label);
  control.title = tooltip;
  control.append(createIcon(iconName));
  control.addEventListener("click", run);
  parent.append(control);
  return control;
}

function classifyChar(ch) {
  if (/[0-9]/.test(ch)) return "char-digit";
  if (/[^A-Za-z0-9]/.test(ch)) return "char-symbol";
  return "char-letter";
}

function renderColoredText(container, value) {
  container.replaceChildren();
  for (const ch of [...value]) {
    const span = document.createElement("span");
    span.className = classifyChar(ch);
    span.textContent = ch;
    container.append(span);
  }
}

function evaluateStrength(value) {
  if (!value) return { level: "weak", label: t("strength.weak") };
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/[0-9]/.test(value)) pool += 10;
  if (/[^A-Za-z0-9]/.test(value)) pool += 32;
  const entropy = value.length * Math.log2(Math.max(pool, 1));
  if (entropy >= 80 && value.length >= 14) return { level: "strong", label: t("strength.strong") };
  if (entropy >= 60 && value.length >= 10) return { level: "good", label: t("strength.good") };
  if (entropy >= 40 && value.length >= 8) return { level: "fair", label: t("strength.fair") };
  return { level: "weak", label: t("strength.weak") };
}

function updateStrengthMeter(meter, value) {
  if (!meter) return;
  if (!value) {
    meter.hidden = true;
    return;
  }
  const { level, label } = evaluateStrength(value);
  meter.hidden = false;
  meter.dataset.level = level;
  const labelEl = meter.querySelector(".strength-label");
  if (labelEl) labelEl.textContent = label;
}

function isHttpUrl(value) {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function formatTotpCode(code) {
  return typeof code === "string" && code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

function wirePasswordToggle(input, toggleButton, showLabel, hideLabel) {
  if (!input || !toggleButton) return;
  toggleButton.addEventListener("click", () => {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    toggleButton.setAttribute("aria-pressed", String(!showing));
    const label = showing ? showLabel : hideLabel;
    toggleButton.setAttribute("aria-label", label);
    toggleButton.title = label;
    setButtonIcon(toggleButton, showing ? "eye" : "eye-off");
  });
}

function resetPasswordToggle(input, toggleButton, showLabel) {
  if (!input || !toggleButton) return;
  input.type = "password";
  toggleButton.setAttribute("aria-pressed", "false");
  toggleButton.setAttribute("aria-label", showLabel);
  toggleButton.title = showLabel;
  setButtonIcon(toggleButton, "eye");
}

function closeLargeType() {
  largeTypeValue = "";
  if (largeTypeGrid) largeTypeGrid.replaceChildren();
  if (largeTypeDialog?.open) largeTypeDialog.close();
}

function openLargeType(label, value) {
  if (!largeTypeDialog || !largeTypeGrid || !value) return;
  largeTypeValue = value;
  largeTypeTitle.textContent = t("largeType.titleFor", { label });
  largeTypeGrid.replaceChildren();
  const chars = [...value];
  chars.forEach((ch, index) => {
    const tile = document.createElement("div");
    const row = Math.floor(index / 5);
    const col = index % 5;
    tile.className = (row + col) % 2 === 1 ? "large-type-tile tile-alt" : "large-type-tile";
    const num = document.createElement("span");
    num.className = "large-type-index";
    num.textContent = String(index + 1);
    const glyph = document.createElement("span");
    glyph.className = `large-type-char ${classifyChar(ch)}`;
    glyph.textContent = ch === " " ? "␣" : ch;
    if (ch === " ") glyph.setAttribute("aria-label", "Space");
    tile.append(num, glyph);
    largeTypeGrid.append(tile);
  });
  largeTypeDialog.showModal();
}

largeTypeClose?.addEventListener("click", closeLargeType);
largeTypeDialog?.addEventListener("close", () => {
  largeTypeValue = "";
  if (largeTypeGrid) largeTypeGrid.replaceChildren();
});
largeTypeCopy?.addEventListener("click", async () => {
  if (!largeTypeValue) return;
  const value = largeTypeValue;
  try {
    await navigator.clipboard.writeText(value);
    scheduleClipboardClear(value);
    showCopyToast();
  } catch {
    showCopyToast(t("common.copyFailed"));
  }
});

function confirmAction({ title, message, confirmLabel, danger = false }) {
  if (!confirmDialog || confirmDialog.open) return Promise.resolve(false);
  confirmTitle.textContent = title;
  confirmMessage.textContent = message;
  confirmAccept.textContent = confirmLabel;
  confirmAccept.classList.toggle("danger-btn", danger);
  confirmAccept.classList.toggle("primary-btn", !danger);
  confirmDialog.returnValue = "cancel";
  return new Promise((resolve) => {
    confirmDialog.addEventListener("close", () => {
      resolve(confirmDialog.returnValue === "confirm");
    }, { once: true });
    confirmDialog.showModal();
  });
}

if (originBadge && location.host) {
  originBadge.textContent = location.host;
  originBadge.hidden = false;
}

wirePasswordToggle(login.querySelector("#password"), toggleLoginPassword, "Show master password", "Hide master password");
wirePasswordToggle(editPassword, editPasswordToggle, "Show new password", "Hide new password");

switchAccountButton?.addEventListener("click", () => {
  lastAccountEmail = "";
  login.querySelector("#email").value = "";
  lockedBanner.hidden = true;
  if (loginTitle) loginTitle.textContent = t("login.title");
  login.querySelector("#email").focus();
});

async function handleLocaleChange(nextValue) {
  await setLocale(nextValue);
  populateLanguageSelect(headerLanguageSelect);
  populateLanguageSelect(securityLanguageSelect);
  if (appVersionLabel) appVersionLabel.textContent = t("security.versionLabel", { version: APP_VERSION });
}

headerLanguageSelect?.addEventListener("change", () => {
  void handleLocaleChange(headerLanguageSelect.value);
});
securityLanguageSelect?.addEventListener("change", () => {
  void handleLocaleChange(securityLanguageSelect.value);
});

void initI18n().then(() => {
  populateLanguageSelect(headerLanguageSelect);
  populateLanguageSelect(securityLanguageSelect);
  if (appVersionLabel) appVersionLabel.textContent = t("security.versionLabel", { version: APP_VERSION });
});

dismissExtensionBanner?.addEventListener("click", () => {
  if (extensionBanner) extensionBanner.hidden = true;
  try { sessionStorage.setItem("claviger-ext-banner-dismissed", "1"); } catch {}
});

let revealOnHover = true;
const activeHoverResetters = new Set();
let activeContextMenu = null;
let activeSubmenu = null;

function closeRowContextMenu() {
  if (activeSubmenu) {
    activeSubmenu.remove();
    activeSubmenu = null;
  }
  if (!activeContextMenu) return;
  activeContextMenu.remove();
  activeContextMenu = null;
}

function clampMenuPosition(el, x, y) {
  const rect = el.getBoundingClientRect();
  const maxX = Math.max(8, window.innerWidth - rect.width - 8);
  const maxY = Math.max(8, window.innerHeight - rect.height - 8);
  el.style.left = `${Math.min(Math.max(8, x), maxX)}px`;
  el.style.top = `${Math.min(Math.max(8, y), maxY)}px`;
}

function showRowContextMenu(clientX, clientY, items) {
  closeRowContextMenu();
  if (!items.length) return;
  const menu = document.createElement("div");
  menu.className = "claviger-context-menu";
  menu.setAttribute("role", "menu");

  const closeSubmenu = () => {
    if (activeSubmenu) {
      activeSubmenu.remove();
      activeSubmenu = null;
    }
    menu.querySelectorAll('[aria-expanded="true"]').forEach((el) => el.setAttribute("aria-expanded", "false"));
  };

  const openSubmenuFor = (anchorBtn, subItems) => {
    closeSubmenu();
    if (!Array.isArray(subItems) || !subItems.length) return;
    anchorBtn.setAttribute("aria-expanded", "true");
    const sub = document.createElement("div");
    sub.className = "claviger-context-submenu";
    sub.setAttribute("role", "menu");
    for (const subItem of subItems) {
      if (subItem.type === "separator") {
        const sep = document.createElement("div");
        sep.className = "claviger-context-menu-sep";
        sep.setAttribute("role", "separator");
        sub.append(sep);
        continue;
      }
      const sBtn = document.createElement("button");
      sBtn.type = "button";
      sBtn.setAttribute("role", "menuitem");
      sBtn.textContent = subItem.label;
      if (subItem.disabled) sBtn.disabled = true;
      sBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        if (subItem.disabled) return;
        closeRowContextMenu();
        subItem.action?.();
      });
      sub.append(sBtn);
    }
    document.body.append(sub);
    const parentRect = anchorBtn.getBoundingClientRect();
    const subRect = sub.getBoundingClientRect();
    const isRtl = document.documentElement.dir === "rtl";
    let subX = isRtl ? parentRect.left - subRect.width - 4 : parentRect.right + 4;
    if (subX + subRect.width > window.innerWidth - 8) {
      subX = parentRect.left - subRect.width - 4;
    }
    if (subX < 8) subX = 8;
    clampMenuPosition(sub, subX, parentRect.top);
    activeSubmenu = sub;
  };

  for (const item of items) {
    if (item.type === "separator") {
      const sep = document.createElement("div");
      sep.className = "claviger-context-menu-sep";
      sep.setAttribute("role", "separator");
      menu.append(sep);
      continue;
    }
    const btn = document.createElement("button");
    btn.type = "button";
    btn.setAttribute("role", "menuitem");
    if (item.disabled) btn.disabled = true;
    const labelSpan = document.createElement("span");
    labelSpan.textContent = item.label;
    btn.append(labelSpan);
    if (Array.isArray(item.submenu)) {
      btn.setAttribute("aria-haspopup", "menu");
      btn.setAttribute("aria-expanded", "false");
      const arrow = document.createElement("span");
      arrow.textContent = "▸";
      arrow.setAttribute("aria-hidden", "true");
      btn.append(arrow);
      btn.addEventListener("pointerenter", () => openSubmenuFor(btn, item.submenu));
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        if (btn.getAttribute("aria-expanded") === "true") closeSubmenu();
        else openSubmenuFor(btn, item.submenu);
      });
    } else {
      btn.addEventListener("pointerenter", closeSubmenu);
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        if (item.disabled) return;
        closeRowContextMenu();
        item.action?.();
      });
    }
    menu.append(btn);
  }
  document.body.append(menu);
  clampMenuPosition(menu, clientX, clientY);
  activeContextMenu = menu;
}

function resetAllHoverReveals() {
  closeRowContextMenu();
  for (const reset of [...activeHoverResetters]) {
    try { reset(); } catch {}
  }
}

window.addEventListener("blur", resetAllHoverReveals);
document.addEventListener("click", (e) => {
  if (activeSubmenu && activeSubmenu.contains(e.target)) return;
  if (activeContextMenu && !activeContextMenu.contains(e.target)) closeRowContextMenu();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (activeContextMenu) {
      closeRowContextMenu();
      return;
    }
    if (multiSelectActive) {
      clearMultiSelect();
    }
    return;
  }
  if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "a") {
    if (vault.hidden || document.querySelector("dialog[open]")) return;
    const tag = document.activeElement?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || document.activeElement?.isContentEditable) return;
    if (!visibleItemIds.length) return;
    e.preventDefault();
    selectAllVisibleItems();
  }
});

try {
  revealOnHover = readRevealOnHoverPref(window.localStorage);
} catch {
  revealOnHover = true;
}
if (revealOnHoverCheckbox) revealOnHoverCheckbox.checked = revealOnHover;

securitySettingsButton?.addEventListener("click", () => {
  if ((!openVault && !fixtureVaultActive) || request || securityDialog?.open) return;
  if (autoLockSelect) autoLockSelect.value = String(autoLockMs);
  if (revealOnHoverCheckbox) revealOnHoverCheckbox.checked = revealOnHover;
  populateLanguageSelect(securityLanguageSelect);
  if (appVersionLabel) appVersionLabel.textContent = t("security.versionLabel", { version: APP_VERSION });
  if (fixtureVaultActive && isWebFixtureMode()) {
    navigateToWebRoute("settings", null);
  }
  securityDialog?.showModal();
});

revealOnHoverCheckbox?.addEventListener("change", () => {
  revealOnHover = Boolean(revealOnHoverCheckbox.checked);
  try {
    writeRevealOnHoverPref(window.localStorage, revealOnHover);
  } catch {}
  if (!revealOnHover) resetAllHoverReveals();
});

autoLockSelect?.addEventListener("change", () => {
  const next = Number(autoLockSelect.value);
  if (Number.isFinite(next) && next >= 0) {
    autoLockMs = next;
    extendIdle();
  }
});

function hideCopyToast() {
  clearTimeout(copyToastTimer);
  copyToastTimer = undefined;
  if (!copyToast) return;
  copyToast.hidden = true;
  copyToast.textContent = "";
}

function showCopyToast(message = t("common.copiedToast")) {
  if (!copyToast) return;
  clearTimeout(copyToastTimer);
  copyToast.textContent = message;
  copyToast.hidden = false;
  copyToastTimer = setTimeout(hideCopyToast, COPY_TOAST_MS);
}

function scheduleClipboardClear(copiedValue) {
  clearTimeout(clipboardClearTimer);
  clipboardClearTimer = setTimeout(async () => {
    clipboardClearTimer = undefined;
    try {
      if (typeof navigator.clipboard?.readText === "function") {
        const current = await navigator.clipboard.readText();
        if (current === copiedValue) await navigator.clipboard.writeText("");
      }
    } catch {
      // Clipboard read/write may be restricted when the document is unfocused.
    }
  }, CLIPBOARD_CLEAR_MS);
}

function add(parent, tag, text) {
  const child = document.createElement(tag);
  child.textContent = text;
  parent.append(child);
  return child;
}

function button(parent, label, run) {
  const control = add(parent, "button", label);
  control.type = "button";
  control.addEventListener("click", run);
  return control;
}

function lock() {
  ++lockGeneration;
  request?.abort();
  request = undefined;
  clearTimeout(idle);
  idleDeadlineAt = 0;
  hiddenAt = 0;
  hideCopyToast();
  if (verification.open) verification.close("cancel");
  proof.value = "";
  if (confirmDialog?.open) confirmDialog.close("cancel");
  if (securityDialog?.open) securityDialog.close();
  if (syncConflictDialog?.open) syncConflictDialog.close();
  if (autofillDialog?.open) autofillDialog.close();
  fixtureVaultActive = false;
  fixtureFolders = [];
  fixtureDetailsById = new Map();
  fixtureRoutePreset = null;
  login?.removeAttribute("novalidate");
  closeLargeType();
  closeEditor();
  if (health.open) health.close();
  healthReport.replaceChildren();
  if (generator?.open) generator.close();
  generatorTargetInput = undefined;
  generatorHistory = [];
  renderGeneratorHistory();
  clearGeneratedValue();
  if (creator.open) creator.close();
  resetCreator();
  closeImportDialog(true);
  if (importVaultButton) importVaultButton.hidden = true;
  createSession = undefined;
  newItem.hidden = true;
  editSession = undefined;
  lifecycleSession = undefined;
  attachmentSession = undefined;
  attachmentWriter = attachmentRecovery = undefined;
  renderAttachmentRecovery();
  manageLifecycle.hidden = true;
  openVault?.free();
  openVault = undefined;
  vaultSession = undefined;
  if (localVaultState?.envelopeKeyBytes) localVaultState.envelopeKeyBytes.fill(0);
  localVaultState = undefined;
  if (generatedCreateKeyfile?.bytes) generatedCreateKeyfile.bytes.fill(0);
  generatedCreateKeyfile = undefined;
  if (localCreatePassword) localCreatePassword.value = "";
  if (localCreateConfirm) localCreateConfirm.value = "";
  if (localOpenPassword) localOpenPassword.value = "";
  if (localCreateKeyfileBadge) {
    localCreateKeyfileBadge.textContent = "";
    localCreateKeyfileBadge.hidden = true;
  }
  if (localClearKeyfileButton) localClearKeyfileButton.hidden = true;
  if (saveLocalVaultButton) saveLocalVaultButton.hidden = true;
  summaries = [];
  selectedCipherIds.clear();
  selectionAnchorId = null;
  multiSelectActive = false;
  visibleItemIds = [];
  bulkMoveBusy = false;
  dragSessionToken = Math.random().toString(36).slice(2) + Date.now().toString(36);
  closeRowContextMenu();
  if (bulkActionBar) bulkActionBar.hidden = true;
  if (folderList) {
    folderList.replaceChildren();
    folderList.hidden = true;
  }
  rows.replaceChildren();
  clearItemSelection();
  resetFilters();
  folderFilter.replaceChildren();
  vault.hidden = true;
  if (extensionBanner) extensionBanner.hidden = true;
  if (securitySettingsButton) securitySettingsButton.hidden = true;
  lockButton.hidden = true;
  syncButton.hidden = true;
  syncButton.disabled = false;
  syncStatus.textContent = "";
  login.hidden = false;
  login.querySelector('button[type="submit"]').disabled = false;
  const loginPasswordInput = login.querySelector("#password");
  loginPasswordInput.value = "";
  resetPasswordToggle(loginPasswordInput, toggleLoginPassword, "Show master password");
  login.querySelector("#authenticator").value = "";
  if (lastAccountEmail && lockedBanner && lockedAccountText) {
    login.querySelector("#email").value = lastAccountEmail;
    lockedAccountText.textContent = `Vault locked · ${lastAccountEmail}`;
    lockedBanner.hidden = false;
    if (loginTitle) loginTitle.textContent = "Unlock your vault";
  } else if (lockedBanner) {
    lockedBanner.hidden = true;
    if (loginTitle) loginTitle.textContent = "Sign in to your vault";
  }
  status.textContent = "";
}

function extendIdle(nowMs) {
  if (!openVault) return;
  const now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
  if (autoLockMs > 0 && idleDeadlineAt > 0 && now >= idleDeadlineAt) {
    lock();
    return;
  }
  clearTimeout(idle);
  if (autoLockMs > 0) {
    idleDeadlineAt = now + autoLockMs;
    idle = setTimeout(lock, autoLockMs);
  } else {
    idleDeadlineAt = 0;
  }
}

function handleVisibilityChange(isHidden, nowMs = Date.now()) {
  if (!openVault) {
    hiddenAt = 0;
    idleDeadlineAt = 0;
    return;
  }
  if (isHidden) {
    if (autoLockMs <= 0) {
      hiddenAt = 0;
      return;
    }
    hiddenAt = nowMs;
  } else {
    const prevHiddenAt = hiddenAt;
    hiddenAt = 0;
    const idleExpired = autoLockMs > 0 && idleDeadlineAt > 0 && nowMs >= idleDeadlineAt;
    const hiddenExpired = prevHiddenAt > 0 && autoLockMs > 0 && (nowMs - prevHiddenAt) >= autoLockMs;
    if (idleExpired || hiddenExpired) {
      lock();
    } else if (prevHiddenAt > 0) {
      extendIdle(nowMs);
    }
  }
}

lockButton.addEventListener("click", lock);
window.addEventListener("pagehide", lock);
document.addEventListener("visibilitychange", () => handleVisibilityChange(document.hidden));
document.addEventListener("pointerdown", () => extendIdle());
document.addEventListener("keydown", () => extendIdle());

// === CLAVIGER_WEB_PURE_HELPERS_START ===
const TWO_FA_ELIGIBLE_DOMAINS = new Set([
  "github.com", "google.com", "apple.com", "amazon.com", "aws.amazon.com",
  "cloudflare.com", "stripe.com", "microsoft.com", "live.com", "gitlab.com",
  "bitbucket.org", "discord.com", "slack.com", "dropbox.com", "notion.so",
  "linear.app", "figma.com", "vercel.com", "netlify.com", "digitalocean.com",
  "paypal.com", "coinbase.com", "binance.com", "kraken.com", "x.com",
  "twitter.com", "reddit.com", "linkedin.com", "npmjs.com", "pypi.org",
  "docker.com", "fastmail.com", "proton.me", "1password.com", "tailscale.com",
]);

const STANDARD_READ_ONLY_CIPHER_KEYS = [
  "object", "attachments", "revisionDate", "creationDate", "deletedDate",
  "archivedDate", "edit", "viewPassword", "organizationUseTotp", "data",
  "permissions", "Object", "Attachments", "RevisionDate", "CreationDate",
  "DeletedDate", "ArchivedDate", "Edit", "ViewPassword", "OrganizationUseTotp",
  "Data", "Permissions",
];

function normalizeTag(raw) {
  if (typeof raw !== "string") return "";
  const cleaned = raw.trim().replace(/^#+/, "").toLowerCase().replace(/[^a-z0-9_\-\u4e00-\u9fff]/g, "");
  return cleaned.slice(0, 48);
}

function extractItemTags(item, fields = []) {
  const seen = new Set();
  const addTag = (raw) => {
    const t = normalizeTag(raw);
    if (t) seen.add(t);
  };
  if (Array.isArray(item?.tags)) {
    for (const t of item.tags) addTag(t);
  }
  const allFields = Array.isArray(fields) ? fields : [];
  for (const field of allFields) {
    if (!field || field.hidden || typeof field.value !== "string") continue;
    const label = String(field.label || field.name || "").trim().toLowerCase();
    if (label === "tags" || label === "claviger_tags") {
      for (const part of field.value.split(/[\s,;]+/)) addTag(part);
    } else if (field.id === "notes" || label === "notes") {
      const matches = field.value.match(/(?:^|\s)#([a-zA-Z0-9_\-\u4e00-\u9fff]{1,48})/g) || [];
      for (const m of matches) addTag(m.trim());
    }
  }
  return Array.from(seen);
}

function upsertTagsInNotes(notes, tags) {
  const normalized = Array.from(new Set((tags || []).map(normalizeTag).filter(Boolean)));
  const lines = String(notes || "").split(/\r?\n/);
  const filtered = lines.filter((line) => !/^\s*tags:\s*(?:#[a-z0-9_\-\u4e00-\u9fff]+\s*)*$/i.test(line));
  while (filtered.length > 0 && filtered[filtered.length - 1].trim() === "") filtered.pop();
  if (normalized.length > 0) {
    const tagLine = "Tags: " + normalized.map((t) => "#" + t).join(" ");
    if (filtered.length > 0) filtered.push("");
    filtered.push(tagLine);
  }
  return filtered.join("\n");
}

function isSafeMarkdownHref(rawHref) {
  if (typeof rawHref !== "string") return false;
  const trimmed = rawHref.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:" || parsed.protocol === "mailto:";
  } catch {
    return false;
  }
}

function parseSafeMarkdownInline(text) {
  const tokens = [];
  const src = String(text || "");
  const regex = /(\[([^\]]{1,200})\]\(([^)\s]{1,1024})\)|`([^`]{1,256})`|\*\*([^*]{1,256})\*\*|\*([^*]{1,256})\*)/g;
  let lastIndex = 0;
  let match;
  while ((match = regex.exec(src)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ type: "text", value: src.slice(lastIndex, match.index) });
    }
    if (match[2] !== undefined && match[3] !== undefined) {
      if (isSafeMarkdownHref(match[3])) {
        tokens.push({ type: "link", label: match[2], href: match[3].trim() });
      } else {
        tokens.push({ type: "text", value: match[2] });
      }
    } else if (match[4] !== undefined) {
      tokens.push({ type: "code", value: match[4] });
    } else if (match[5] !== undefined) {
      tokens.push({ type: "strong", value: match[5] });
    } else if (match[6] !== undefined) {
      tokens.push({ type: "em", value: match[6] });
    }
    lastIndex = regex.lastIndex;
  }
  if (lastIndex < src.length) {
    tokens.push({ type: "text", value: src.slice(lastIndex) });
  }
  return tokens;
}

function parseSafeMarkdownBlocks(markdown) {
  const lines = String(markdown || "").replace(/\r\n/g, "\n").split("\n");
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "") {
      i += 1;
      continue;
    }
    if (line.trim().startsWith("```")) {
      const codeLines = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ type: "codeblock", value: codeLines.join("\n") });
      continue;
    }
    const headingMatch = line.match(/^(#{1,3})\s+(.+)$/);
    if (headingMatch) {
      blocks.push({ type: "heading", level: headingMatch[1].length, tokens: parseSafeMarkdownInline(headingMatch[2].trim()) });
      i += 1;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(parseSafeMarkdownInline(lines[i].replace(/^\s*[-*]\s+/, "").trim()));
        i += 1;
      }
      blocks.push({ type: "ul", items });
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(parseSafeMarkdownInline(lines[i].replace(/^\s*\d+\.\s+/, "").trim()));
        i += 1;
      }
      blocks.push({ type: "ol", items });
      continue;
    }
    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trim().startsWith("```") &&
      !/^(#{1,3})\s+/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push({ type: "paragraph", tokens: parseSafeMarkdownInline(paraLines.join(" ")) });
  }
  return blocks;
}

function renderSafeMarkdownNodes(container, markdown, doc = document) {
  container.replaceChildren();
  const appendInline = (parent, tokens) => {
    for (const token of tokens) {
      if (token.type === "text") {
        parent.append(doc.createTextNode(token.value));
      } else if (token.type === "code") {
        const el = doc.createElement("code");
        el.textContent = token.value;
        parent.append(el);
      } else if (token.type === "strong") {
        const el = doc.createElement("strong");
        el.textContent = token.value;
        parent.append(el);
      } else if (token.type === "em") {
        const el = doc.createElement("em");
        el.textContent = token.value;
        parent.append(el);
      } else if (token.type === "link" && isSafeMarkdownHref(token.href)) {
        const a = doc.createElement("a");
        a.className = "field-link";
        a.href = token.href;
        a.textContent = token.label;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        parent.append(a);
      }
    }
  };
  for (const block of parseSafeMarkdownBlocks(markdown)) {
    if (block.type === "heading") {
      const tag = block.level === 1 ? "h3" : block.level === 2 ? "h4" : "h5";
      const el = doc.createElement(tag);
      appendInline(el, block.tokens);
      container.append(el);
    } else if (block.type === "codeblock") {
      const pre = doc.createElement("pre");
      const code = doc.createElement("code");
      code.textContent = block.value;
      pre.append(code);
      container.append(pre);
    } else if (block.type === "ul" || block.type === "ol") {
      const list = doc.createElement(block.type);
      for (const itemTokens of block.items) {
        const li = doc.createElement("li");
        appendInline(li, itemTokens);
        list.append(li);
      }
      container.append(list);
    } else if (block.type === "paragraph") {
      const p = doc.createElement("p");
      appendInline(p, block.tokens);
      container.append(p);
    }
  }
}

function normalizeHostFor2fa(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return "";
  try {
    const candidate = rawUrl.includes("://") ? rawUrl.trim() : "https://" + rawUrl.trim();
    const host = new URL(candidate).hostname.toLowerCase().replace(/^www\./, "");
    if (TWO_FA_ELIGIBLE_DOMAINS.has(host)) return host;
    const parts = host.split(".");
    if (parts.length >= 2) {
      const base = parts.slice(-2).join(".");
      if (TWO_FA_ELIGIBLE_DOMAINS.has(base)) return base;
    }
    return "";
  } catch {
    return "";
  }
}

function isCardExpiringOrExpired(expMonth, expYear, now = new Date()) {
  const month = Number.parseInt(String(expMonth || "").trim(), 10);
  let year = Number.parseInt(String(expYear || "").trim(), 10);
  if (!Number.isFinite(month) || month < 1 || month > 12 || !Number.isFinite(year)) return null;
  if (year < 100) year += 2000;
  // End of expiration month in UTC
  const expiry = new Date(Date.UTC(year, month, 0, 23, 59, 59));
  const diffDays = Math.ceil((expiry.getTime() - now.getTime()) / 86_400_000);
  if (diffDays < 0) return { status: "expired", days: diffDays };
  if (diffDays <= 60) return { status: "expiring", days: diffDays };
  return null;
}

function analyzeWatchtowerLite(items, baseHealth = {}, now = new Date()) {
  const reused = Array.isArray(baseHealth.reused) ? baseHealth.reused : [];
  const short = Array.isArray(baseHealth.short) ? baseHealth.short : [];
  const insecureHttp = [];
  const expiringCards = [];
  const missing2fa = [];

  for (const item of Array.isArray(items) ? items : []) {
    if (!item || item.protected || item.reprompt || item.organizationId) continue;
    const kind = String(item.kind || "").toLowerCase();
    const uris = Array.isArray(item.uris) ? item.uris : (item.host ? [item.host] : []);

    if (kind === "login") {
      const hasInsecure = uris.some((u) => {
        if (typeof u !== "string" || !u.trim().toLowerCase().startsWith("http://")) return false;
        try {
          const h = new URL(u.trim()).hostname.toLowerCase();
          return h !== "localhost" && h !== "127.0.0.1";
        } catch {
          return false;
        }
      });
      if (hasInsecure) insecureHttp.push({ id: item.id, name: item.name });

      if (!item.hasTotp && !item.totp) {
        const matchedDomain = uris.map(normalizeHostFor2fa).find(Boolean);
        if (matchedDomain) {
          missing2fa.push({ id: item.id, name: `${item.name} (${matchedDomain})` });
        }
      }
    } else if (kind === "card") {
      const status = isCardExpiringOrExpired(item.expMonth, item.expYear, now);
      if (status) {
        const suffix = status.status === "expired" ? "Expired" : `Expires in ${status.days}d`;
        expiringCards.push({ id: item.id, name: `${item.name} · ${suffix}` });
      }
    }
  }

  return {
    passwordsChecked: Number(baseHealth.passwordsChecked || 0),
    shortPasswordThreshold: Number(baseHealth.shortPasswordThreshold || 15),
    reused,
    short,
    insecureHttp,
    expiringCards,
    missing2fa,
  };
}

function toStandardCipherCreatePayload(preparedBody) {
  if (!preparedBody || typeof preparedBody !== "object") {
    throw Error("Create payload is required.");
  }
  const cipher = {
    organizationId: null,
    folderId: preparedBody.folderId ?? null,
    name: preparedBody.name,
    notes: null,
    favorite: preparedBody.favorite === true,
    reprompt: 0,
  };
  if (!preparedBody.item) {
    const uris = [];
    if (preparedBody.website && preparedBody.website.uri) {
      uris.push({
        uri: preparedBody.website.uri,
        uriChecksum: preparedBody.website.uriChecksum ?? null,
        match: null,
      });
    }
    cipher.type = 1;
    cipher.login = {
      username: preparedBody.username || null,
      password: preparedBody.password,
      totp: preparedBody.totp || null,
      uris,
    };
    return cipher;
  }
  const kind = preparedBody.item.type;
  const fields = preparedBody.item.fields || {};
  if (kind === "secureNote") {
    cipher.type = 2;
    cipher.notes = fields.notes || null;
    cipher.secureNote = { type: 0 };
    return cipher;
  }
  if (kind === "card") {
    cipher.type = 3;
    cipher.card = { ...fields };
    return cipher;
  }
  if (kind === "identity") {
    cipher.type = 4;
    cipher.identity = { ...fields };
    return cipher;
  }
  throw Error("Unsupported item type: " + kind);
}

function applyStandardCipherEdit(baseCipher, encryptedChange, nowIso = new Date().toISOString()) {
  const updated = JSON.parse(JSON.stringify(baseCipher || {}));
  const field = encryptedChange?.field;
  const value = encryptedChange?.value;
  if (field === "name") {
    updated.name = value;
  } else if (field === "notes") {
    updated.notes = value;
  } else if (field === "clearNotes") {
    updated.notes = null;
  } else if (field === "favorite") {
    updated.favorite = value === true;
  } else if (field === "moveFolder") {
    updated.folderId = value;
  } else if (field === "removeFolder") {
    updated.folderId = null;
  } else if (field === "changePassword" || field === "password") {
    updated.login = updated.login || {};
    const prev = updated.login.password;
    if (typeof prev === "string" && prev.startsWith("2.")) {
      const history = Array.isArray(updated.passwordHistory) ? updated.passwordHistory.slice(0, 4) : [];
      history.unshift({ password: prev, lastUsedDate: nowIso });
      updated.passwordHistory = history;
    }
    updated.login.password = value;
  } else if (field === "username") {
    updated.login = updated.login || {};
    updated.login.username = value;
  } else if (field === "totp") {
    updated.login = updated.login || {};
    updated.login.totp = value;
  } else if (field === "clearTotp") {
    updated.login = updated.login || {};
    updated.login.totp = null;
  } else if (field === "website") {
    updated.login = updated.login || {};
    const uris = Array.isArray(updated.login.uris) ? updated.login.uris.slice() : [];
    const entry = { uri: value, match: null };
    if (uris.length === 0) uris.push(entry);
    else uris[0] = entry;
    updated.login.uris = uris;
  } else if (field === "clearWebsite") {
    updated.login = updated.login || {};
    updated.login.uris = [];
  } else if (typeof field === "string" && field.startsWith("card.")) {
    updated.card = updated.card || {};
    updated.card[field.slice(5)] = value;
  } else if (typeof field === "string" && field.startsWith("identity.")) {
    updated.identity = updated.identity || {};
    updated.identity[field.slice(9)] = value;
  } else {
    throw Error("Unsupported standard edit field: " + field);
  }
  const rev = updated.revisionDate || updated.RevisionDate;
  if (typeof rev === "string" && rev.length > 0) {
    updated.lastKnownRevisionDate = rev;
  }
  for (const key of STANDARD_READ_ONLY_CIPHER_KEYS) {
    delete updated[key];
  }
  return updated;
}

const REVEAL_ON_HOVER_STORAGE_KEY = "claviger.revealOnHover";
const HOVER_REVEAL_DELAY_MS = 120;
const COPIED_CUE_MS = 1200;

function readRevealOnHoverPref(storage) {
  try {
    const raw = storage?.getItem?.(REVEAL_ON_HOVER_STORAGE_KEY);
    if (raw === "false" || raw === "0") return false;
    return true;
  } catch {
    return true;
  }
}

function writeRevealOnHoverPref(storage, enabled) {
  try {
    storage?.setItem?.(REVEAL_ON_HOVER_STORAGE_KEY, enabled ? "true" : "false");
  } catch {}
}

function isLongOrMultilineSecret(field, revealedValue = "") {
  if (!field) return false;
  if (field.id === "privateKey") return true;
  const candidate = typeof revealedValue === "string" && revealedValue.length > 0
    ? revealedValue
    : (typeof field.value === "string" ? field.value : "");
  return candidate.includes("\n") || candidate.length > 120;
}

function shouldRevealSecretOnHover({ hidden, protectedItem, revealOnHover: allowHover, isLongSecret, pinnedRevealed }) {
  return Boolean(hidden && !protectedItem && allowHover && !isLongSecret && !pinnedRevealed);
}

const WEB_ROUTE_IDS = new Set([
  "locked",
  "vault",
  "item-detail",
  "generator",
  "settings",
  "sync-conflict",
  "autofill",
  "health",
  "item-edit",
  "item-create",
  "import",
  "large-type",
  "verification",
  "confirm",
  "security",
]);

function isWebFixtureMode(win = globalThis) {
  return Boolean(win && win.__CLAVIGER_FIXTURE_MODE__ === true);
}

function parseWebRoute(pathname, search = "") {
  const rawPath = typeof pathname === "string" ? pathname : "";
  const match = rawPath.match(/^\/route(?:\/([a-z-]+)(?:\/([^/]+))?)?\/?$/i);
  if (!match) return null;
  const route = (match[1] || "locked").toLowerCase();
  if (!WEB_ROUTE_IDS.has(route)) return null;
  const itemId = route === "item-detail" && match[2] ? decodeURIComponent(match[2]) : null;
  let fixture = null;
  if (typeof search === "string" && search.length > 0) {
    try {
      const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
      const rawFixture = params.get("fixture");
      if (rawFixture) fixture = rawFixture.trim().toLowerCase();
    } catch {}
  }
  return { route, itemId, fixture };
}

function buildWebRoutePath(route, itemId = null) {
  if (route === "item-detail" && itemId) {
    return `/route/item-detail/${encodeURIComponent(itemId)}`;
  }
  return `/route/${route}`;
}

const CLAVIGER_DRAG_CIPHER_MIME = "application/x-claviger-cipher-ids";

function resolveMultiSelectClick({
  orderedIds = [],
  selectedIds = new Set(),
  anchorId = null,
  clickedId,
  toggleModifier = false,
  rangeModifier = false,
}) {
  const ordered = Array.isArray(orderedIds) ? orderedIds.filter((id) => typeof id === "string" && id.length > 0) : [];
  if (typeof clickedId !== "string" || !clickedId) {
    return { selectedIds: new Set(), anchorId: null, multiSelectActive: false, primaryId: null };
  }
  if (rangeModifier) {
    const anchor = anchorId && ordered.includes(anchorId) ? anchorId : clickedId;
    const startIdx = ordered.indexOf(anchor);
    const endIdx = ordered.indexOf(clickedId);
    if (startIdx !== -1 && endIdx !== -1) {
      const lo = Math.min(startIdx, endIdx);
      const hi = Math.max(startIdx, endIdx);
      const next = new Set(ordered.slice(lo, hi + 1));
      return {
        selectedIds: next,
        anchorId: anchor,
        multiSelectActive: next.size > 1,
        primaryId: clickedId,
      };
    }
    const next = new Set([clickedId]);
    return { selectedIds: next, anchorId: clickedId, multiSelectActive: false, primaryId: clickedId };
  }
  if (toggleModifier) {
    const next = new Set(selectedIds instanceof Set ? selectedIds : Array.from(selectedIds || []));
    if (next.has(clickedId)) next.delete(clickedId);
    else next.add(clickedId);
    const nextArr = [...next];
    const nextAnchor = next.has(clickedId) ? clickedId : (nextArr.length ? nextArr[nextArr.length - 1] : null);
    const primaryId = next.has(clickedId) ? clickedId : (nextArr.length ? nextArr[0] : null);
    return {
      selectedIds: next,
      anchorId: nextAnchor,
      multiSelectActive: next.size > 0,
      primaryId,
    };
  }
  return {
    selectedIds: new Set([clickedId]),
    anchorId: clickedId,
    multiSelectActive: false,
    primaryId: clickedId,
  };
}

function resolveSelectAllIds(orderedIds = []) {
  const ordered = Array.isArray(orderedIds) ? orderedIds.filter((id) => typeof id === "string" && id.length > 0) : [];
  return {
    selectedIds: new Set(ordered),
    anchorId: ordered[0] ?? null,
    multiSelectActive: ordered.length > 0,
  };
}

function parseDragCipherIds(rawPayload, expectedSession = null) {
  if (typeof rawPayload !== "string" || !rawPayload.trim()) return [];
  try {
    const parsed = JSON.parse(rawPayload);
    // Reject bare arrays and cross-session / cross-tab drag payloads fail-closed.
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
    if (expectedSession !== null && parsed.session !== expectedSession) return [];
    const list = parsed.ids;
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const out = [];
    for (const entry of list) {
      if (typeof entry !== "string") continue;
      const trimmed = entry.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      out.push(trimmed);
    }
    return out;
  } catch {
    return [];
  }
}

function applyLocalBulkMoveFolder({
  payload,
  ids = [],
  folderId = null,
  allowReprompt = false,
  nowIso = new Date().toISOString(),
}) {
  let targetFolder = null;
  if (folderId !== null && folderId !== undefined) {
    const trimmed = String(folderId).trim();
    if (!trimmed) throw Error("Invalid destination folder.");
    const folders = Array.isArray(payload?.folders) ? payload.folders : [];
    if (!folders.some((f) => f && f.id === trimmed)) {
      throw Error("Invalid destination folder.");
    }
    targetFolder = trimmed;
  }
  const sourceCiphers = Array.isArray(payload?.ciphers) ? payload.ciphers : [];
  const clonedCiphers = JSON.parse(JSON.stringify(sourceCiphers));
  const idToPos = new Map();
  clonedCiphers.forEach((c, idx) => {
    if (c && typeof c.id === "string" && !idToPos.has(c.id)) {
      idToPos.set(c.id, idx);
    }
  });

  const seen = new Set();
  const moved_ids = [];
  const skipped_ids = [];
  const failed = [];

  for (const rawId of Array.isArray(ids) ? ids : []) {
    const id = typeof rawId === "string" ? rawId.trim() : "";
    if (seen.has(id)) continue;
    seen.add(id);
    if (!id) {
      skipped_ids.push(String(rawId ?? ""));
      continue;
    }
    if (!idToPos.has(id)) {
      skipped_ids.push(id);
      continue;
    }
    const cipher = clonedCiphers[idToPos.get(id)];
    if (!cipher || typeof cipher !== "object") {
      failed.push({ id, code: "invalid_item" });
      continue;
    }
    if (cipher.deletedDate || cipher.archivedDate) {
      skipped_ids.push(id);
      continue;
    }
    const hasOrg = typeof cipher.organizationId === "string" ? cipher.organizationId.length > 0 : Boolean(cipher.organizationId);
    const hasCols = Array.isArray(cipher.collectionIds) && cipher.collectionIds.length > 0;
    if (hasOrg || hasCols) {
      skipped_ids.push(id);
      continue;
    }
    if (cipher.edit === false) {
      failed.push({ id, code: "edit_unavailable" });
      continue;
    }
    const currentFolder = typeof cipher.folderId === "string" && cipher.folderId.length > 0 ? cipher.folderId : null;
    if (currentFolder === targetFolder) {
      skipped_ids.push(id);
      continue;
    }
    const needsReprompt = cipher.reprompt === true || (typeof cipher.reprompt === "number" && cipher.reprompt !== 0);
    if (needsReprompt && !allowReprompt) {
      failed.push({ id, code: "reprompt_required" });
      continue;
    }
    cipher.folderId = targetFolder;
    cipher.revisionDate = nowIso;
    moved_ids.push(id);
  }

  const nextPayload = moved_ids.length > 0
    ? { ...payload, ciphers: clonedCiphers }
    : payload;

  return {
    payload: nextPayload,
    result: {
      ok: failed.length === 0,
      moved_count: moved_ids.length,
      skipped_count: skipped_ids.length,
      failed_count: failed.length,
      moved_ids,
      skipped_ids,
      failed,
    },
  };
}

function formatBulkMoveSummary(result, translate) {
  const moved = Number(result?.moved_count || 0);
  const skipped = Number(result?.skipped_count || 0);
  const failed = Number(result?.failed_count || 0);
  if (skipped === 0 && failed === 0) {
    return translate("bulk.movedResult", { moved });
  }
  return translate("bulk.movedPartial", { moved, skipped, failed });
}
// === CLAVIGER_WEB_PURE_HELPERS_END ===

const routes = new Map([
  ["prelogin", ["POST", "/identity/accounts/prelogin"]],
  ["password-token", ["POST", "/identity/connect/token"]],
  ["refresh-token", ["POST", "/identity/connect/token"]],
  ["sync", ["GET", "/api/sync"]],
  ["capabilities", ["GET", "/claviger-capabilities.json"]],
  ["server-capabilities", ["GET", "/api/config"]],
  ["create", ["POST", "/api/ciphers/claviger-create-v1"]],
  ["standard-create", ["POST", "/api/ciphers"]],
  ["folder-create", ["POST", "/api/folders"]],
]);

const validToken = (value) => typeof value === "string" && /^[!-~]+$/.test(value);

async function call(operation, signal, { body, authorization = vaultSession?.authorization, authEmail, item, attachment } = {}) {
  const editing = operation === "get-edit" || operation === "save-edit";
  const standardItem = operation === "standard-get" || operation === "standard-put";
  const lifecycle = operation === "get-lifecycle" || operation === "save-lifecycle";
  const downloading = operation === "attachment-metadata";
  const creating = operation === "create" || operation === "standard-create" || operation === "folder-create";
  const attachmentWrite = ["attachment-revision", "attachment-upload", "attachment-remove"].includes(operation);
  const removing = operation === "attachment-remove";
  const itemRoute = editing || standardItem || lifecycle || downloading || attachmentWrite;
  if (itemRoute && (typeof item !== "string" || !uuid.test(item))) throw Error("This item is unavailable.");
  if ((downloading || removing) && (typeof attachment !== "string" || !attachmentID.test(attachment))) throw Error("This attachment is unavailable.");
  const saving = operation === "save-edit" || operation === "save-lifecycle" || operation === "standard-put";
  const [method, path] = attachmentWrite
    ? [removing ? "DELETE" : operation === "attachment-upload" ? "POST" : "GET",
      "/api/ciphers/" + item.toLowerCase() + "/claviger-attachments-v1" + (removing ? "/" + attachment : "")]
    : standardItem
    ? [operation === "standard-put" ? "PUT" : "GET", "/api/ciphers/" + item.toLowerCase()]
    : itemRoute
    ? [saving ? "PATCH" : "GET", "/api/ciphers/" + item.toLowerCase() +
        (downloading ? "/attachment/" + attachment : editing ? "/claviger-edit-v1" : "/claviger-lifecycle-v1")]
    : routes.get(operation);
  if (location.protocol !== "https:") throw Error("Open Claviger over HTTPS.");
  const headers = new Headers({
    Accept: "application/json",
    "Bitwarden-Client-Name": "web",
    "Bitwarden-Client-Version": "2026.11.1",
    "Device-Type": "9",
  });
  if (operation === "password-token") {
    if (!(body instanceof URLSearchParams) || body.getAll("grant_type").length !== 1 ||
        body.get("grant_type") !== "password") throw Error("Unsupported sign-in operation.");
    headers.set("Auth-Email", authEmail);
  }
  if (operation === "prelogin" || saving || creating || removing) headers.set("Content-Type", "application/json");
  if (operation === "sync" || itemRoute || creating) {
    if (!validToken(authorization)) throw Error("Invalid session.");
    headers.set("Authorization", "Bearer " + authorization);
  }
  const response = await fetch(new URL(path, location.origin), {
    method, body, headers, credentials: "omit", cache: "no-store", redirect: "error", signal,
  });
  if (response.status !== 200) {
    if (operation === "sync" || operation === "refresh-token") {
      throw Object.assign(Error("Vaultwarden did not return a successful response."), { status: response.status });
    }
    if (itemRoute || creating) {
      throw Object.assign(Error("The item request could not be completed."), { status: response.status });
    }
    if (response.status === 400 || response.status === 401) {
      throw Error("Sign-in was rejected. Check your password and authenticator code.");
    }
    throw Error("Vaultwarden did not return a successful response.");
  }
  const limit = downloading ? 8192 : attachmentWrite ? 8 * 1024 * 1024 : 64 * 1024 * 1024;
  if (Number(response.headers.get("content-length")) > limit || !response.body) throw Error("The vault response is too large.");
  const reader = response.body.getReader();
  const decode = new TextDecoder("utf-8", { fatal: true });
  let length = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > limit) {
        await reader.cancel();
        throw Error("The vault response is too large.");
      }
      text += decode.decode(value, { stream: true });
    }
    text += decode.decode();
    return JSON.parse(text);
  } catch {
    throw Error("The vault response could not be read.");
  } finally {
    reader.releaseLock();
  }
}

function wire(object, key) {
  if (!object || typeof object !== "object") throw Error("The vault response is invalid.");
  const capitalized = key[0].toUpperCase() + key.slice(1);
  if (Object.hasOwn(object, key) && Object.hasOwn(object, capitalized)) throw Error("The vault response is ambiguous.");
  return object[key] ?? object[capitalized] ?? null;
}

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const attachmentID = /^[a-f0-9]{20}$/;
const attachmentLimit = 16 * 1024 * 1024;

function normalizeSync(data, email, tokenKey) {
  const profile = wire(data, "profile");
  const wrapped = wire(profile, "key");
  if (typeof wrapped !== "string" || !wrapped || wire(profile, "email")?.toLowerCase() !== email ||
      typeof wire(profile, "securityStamp") !== "string" || !uuid.test(wire(profile, "id")) ||
      (tokenKey !== null && tokenKey !== wrapped)) throw Error("The vault account did not match sign-in.");
  for (const label of ["policies", "policiesNew"]) {
    const policies = wire(data, label);
    if (policies !== null && (!Array.isArray(policies) || policies.some((policy) => wire(policy, "enabled") !== false))) {
      throw Error("This vault uses an unsupported policy.");
    }
  }
  const ciphers = wire(data, "ciphers");
  const folders = wire(data, "folders") ?? [];
  if (!Array.isArray(ciphers) || !Array.isArray(folders)) throw Error("The vault response is invalid.");
  const ids = ciphers.map((cipher) => wire(cipher, "id"));
  if (ids.some((id) => typeof id !== "string" || !uuid.test(id)) ||
      new Set(ids.map((id) => id.toLowerCase())).size !== ids.length) throw Error("The vault response is invalid.");
  const decryption = wire(data, "userDecryption");
  const keyID = decryption ? wire(decryption, "userKeyId") : null;
  if (keyID !== null && (typeof keyID !== "string" || !keyID)) throw Error("The vault response is invalid.");
  return { wrapped, ciphers, folders, keyID, account: wire(profile, "id"), stamp: wire(profile, "securityStamp") };
}

login.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (fixtureVaultActive && isWebFixtureMode()) {
    navigateToWebRoute("vault", null);
    applyFixtureWebRoute({ route: "vault", itemId: null, fixture: "populated" });
    return;
  }
  if (request) return;
  const email = login.querySelector("#email").value.trim().toLowerCase();
  const field = login.querySelector("#password");
  const password = field.value;
  field.value = "";
  const otpField = login.querySelector("#authenticator");
  const otp = otpField.value;
  otpField.value = "";
  const generation = lockGeneration;
  const pending = new AbortController();
  request = pending;
  const submitButton = login.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  status.textContent = "Opening vault…";
  try {
    if (!(await cryptoReady)) throw Error("The vault engine could not start.");
    const prelogin = await call("prelogin", pending.signal, { body: JSON.stringify({ email }) });
    const kdf = JSON.stringify({
      type: wire(prelogin, "kdf"), iterations: wire(prelogin, "kdfIterations"),
      memory: wire(prelogin, "kdfMemory"), parallelism: wire(prelogin, "kdfParallelism"),
    });
    const hash = server_password_hash(email, password, kdf);
    const form = new URLSearchParams({
      grant_type: "password", username: email, password: hash, scope: "api offline_access",
      client_id: "web", deviceType: "9", deviceIdentifier: crypto.randomUUID(), deviceName: "Claviger Web Vault",
    });
    if (otp) {
      for (const [key, value] of Object.entries({ twoFactorProvider: "0", twoFactorToken: otp, twoFactorRemember: "0" })) {
        form.set(key, value);
      }
    }
    const emailBytes = new TextEncoder().encode(email);
    const authEmail = btoa(String.fromCharCode(...emailBytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    const token = await call("password-token", pending.signal, { body: form, authEmail });
    const data = await call("sync", pending.signal, { authorization: token.access_token });
    const capabilities = await call("capabilities", pending.signal).catch(() => null);
    const serverCapabilities = (capabilities?.attachmentWrites === true || capabilities?.conditionalEdits === true)
      ? await call("server-capabilities", pending.signal).catch(() => null)
      : null;
    if (generation !== lockGeneration) return;
    const envelope = normalizeSync(data, email, wire(token, "key"));
    openVault = new OpenVault(email, password, kdf, envelope.wrapped, JSON.stringify(envelope));
    updateVaultProjection();
    const identity = { email, wrapped: envelope.wrapped, keyID: envelope.keyID, account: envelope.account, stamp: envelope.stamp };
    vaultSession = { ...identity, authorization: token.access_token,
      refreshToken: validToken(token.refresh_token) ? token.refresh_token : undefined };
    editSession = {
      keyID: envelope.keyID,
      conditional: capabilities?.conditionalEdits === true,
      passwordChange: capabilities?.conditionalEdits !== true ||
        serverCapabilities?.featureStates?.["claviger-password-change"] === true,
    };
    lifecycleSession = capabilities?.lifecycle === true
      ? identity
      : undefined;
    manageLifecycle.hidden = !lifecycleSession;
    createSession = {
      ...identity,
      standardOnly: capabilities?.personalCreates !== true,
    };
    newItem.hidden = !createSession;
    if (importVaultButton) {
      importVaultButton.hidden = !(createSession && typeof openVault?.import_preview === "function");
    }
    attachmentSession = {
      sourceOrigin: typeof capabilities?.attachmentOrigin === "string" ? capabilities.attachmentOrigin : location.origin,
    };
    if (serverCapabilities?.featureStates?.["claviger-attachment-write"] === true) {
      const scope = await attachmentDigest(new TextEncoder().encode("claviger-attachments-v1:" + envelope.account));
      if (generation !== lockGeneration) return;
      try {
        const recovery = await readAttachmentRecovery(scope);
        if (generation !== lockGeneration) return;
        attachmentRecovery = recovery;
        attachmentWriter = { scope, ...identity };
        renderAttachmentRecovery();
      } catch {
        if (generation !== lockGeneration) return;
        renderAttachmentRecovery("Attachment changes need access to this browser’s recovery storage.");
      }
    }
    lastAccountEmail = email;
    if (lockedBanner) lockedBanner.hidden = true;
    login.hidden = true;
    vault.hidden = false;
    if (securitySettingsButton) securitySettingsButton.hidden = false;
    lockButton.hidden = false;
    syncButton.hidden = false;
    if (extensionBanner) {
      let dismissed = false;
      try { dismissed = sessionStorage.getItem("claviger-ext-banner-dismissed") === "1"; } catch {}
      extensionBanner.hidden = dismissed;
    }
    if (request === pending) request = undefined;
    renderRows();
    extendIdle();
    search.focus();
  } catch (error) {
    if (generation === lockGeneration) {
      status.textContent = error instanceof Error ? error.message : "Claviger could not open this vault.";
      if (twoFactorSection && error instanceof Error && /authenticator/i.test(error.message)) {
        twoFactorSection.open = true;
      }
    }
  } finally {
    if (request === pending) {
      request = undefined;
      submitButton.disabled = false;
    }
  }
});

function setAuthMode(mode) {
  const isLocal = mode === "local";
  if (modeServerTab) {
    modeServerTab.classList.toggle("is-active", !isLocal);
    modeServerTab.setAttribute("aria-selected", String(!isLocal));
  }
  if (modeLocalTab) {
    modeLocalTab.classList.toggle("is-active", isLocal);
    modeLocalTab.setAttribute("aria-selected", String(isLocal));
  }
  if (serverAuthPanel) serverAuthPanel.hidden = isLocal;
  if (localAuthPanel) localAuthPanel.hidden = !isLocal;
  const emailInput = login.querySelector("#email");
  const passwordInput = login.querySelector("#password");
  if (emailInput) emailInput.required = !isLocal;
  if (passwordInput) passwordInput.required = !isLocal;
  if (loginTitle) {
    loginTitle.textContent = isLocal ? t("local.title") : t("login.title");
  }
  status.textContent = "";
}

function setLocalActionMode(action) {
  const isCreate = action === "create";
  if (localTabCreate) {
    localTabCreate.classList.toggle("is-active", isCreate);
    localTabCreate.setAttribute("aria-selected", String(isCreate));
  }
  if (localTabOpen) {
    localTabOpen.classList.toggle("is-active", !isCreate);
    localTabOpen.setAttribute("aria-selected", String(!isCreate));
  }
  if (localCreateFields) localCreateFields.hidden = !isCreate;
  if (localOpenFields) localOpenFields.hidden = isCreate;
  status.textContent = "";
}

function triggerBytesDownload(bytes, fileName) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.rel = "noopener";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function persistLocalVaultBytes(bytes, fileName, existingHandle = null) {
  if (existingHandle && typeof existingHandle.createWritable === "function") {
    const writable = await existingHandle.createWritable();
    await writable.write(bytes);
    await writable.close();
    return existingHandle;
  }
  if (typeof window.showSaveFilePicker === "function") {
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName: fileName,
        types: [{
          description: "Claviger Vault",
          accept: { "application/octet-stream": [".claviger"] },
        }],
      });
      const writable = await handle.createWritable();
      await writable.write(bytes);
      await writable.close();
      return handle;
    } catch (error) {
      if (error?.name === "AbortError") {
        triggerBytesDownload(bytes, fileName);
        return null;
      }
    }
  }
  triggerBytesDownload(bytes, fileName);
  return null;
}

function activateLocalVaultSession(bundle, password, fileHandle = null) {
  openVault = new OpenVault(
    bundle.effectiveSaltHex,
    password,
    JSON.stringify(bundle.kdf),
    bundle.wrappedKey,
    JSON.stringify({
      ciphers: bundle.payload.ciphers ?? [],
      folders: bundle.payload.folders ?? [],
    }),
  );
  updateVaultProjection();
  localVaultState = {
    fileName: bundle.fileName,
    email: bundle.email,
    accountId: bundle.accountId,
    securityStamp: bundle.securityStamp,
    wrappedKey: bundle.wrappedKey,
    kdf: bundle.kdf,
    rawSaltB64: bundle.rawSaltB64,
    hasKeyfile: bundle.hasKeyfile,
    envelopeKeyBytes: bundle.envelopeKeyBytes,
    payload: bundle.payload,
    fileHandle,
  };
  vaultSession = undefined;
  editSession = undefined;
  lifecycleSession = undefined;
  attachmentSession = undefined;
  manageLifecycle.hidden = true;
  createSession = {
    email: bundle.email,
    wrapped: bundle.wrappedKey,
    keyID: null,
    account: bundle.accountId,
    stamp: bundle.securityStamp,
    local: true,
  };
  dragSessionToken = Math.random().toString(36).slice(2) + Date.now().toString(36);
  newItem.hidden = false;
  if (importVaultButton) {
    importVaultButton.hidden = !(typeof openVault?.import_preview === "function");
  }
  if (lockedBanner) lockedBanner.hidden = true;
  login.hidden = true;
  vault.hidden = false;
  if (securitySettingsButton) securitySettingsButton.hidden = false;
  lockButton.hidden = false;
  syncButton.hidden = true;
  if (saveLocalVaultButton) saveLocalVaultButton.hidden = false;
  renderRows();
  extendIdle();
  search.focus();
}

modeServerTab?.addEventListener("click", () => setAuthMode("server"));
modeLocalTab?.addEventListener("click", () => setAuthMode("local"));
localTabCreate?.addEventListener("click", () => setLocalActionMode("create"));
localTabOpen?.addEventListener("click", () => setLocalActionMode("open"));

localCreatePassword?.addEventListener("input", () => {
  if (localCreateStrength) updateStrengthMeter(localCreateStrength, localCreatePassword.value);
});

toggleLocalCreatePassword?.addEventListener("click", () => {
  if (!localCreatePassword) return;
  const showing = localCreatePassword.type === "text";
  localCreatePassword.type = showing ? "password" : "text";
  if (localCreateConfirm) localCreateConfirm.type = showing ? "password" : "text";
  toggleLocalCreatePassword.setAttribute("aria-pressed", String(!showing));
});

toggleLocalOpenPassword?.addEventListener("click", () => {
  if (!localOpenPassword) return;
  const showing = localOpenPassword.type === "text";
  localOpenPassword.type = showing ? "password" : "text";
  toggleLocalOpenPassword.setAttribute("aria-pressed", String(!showing));
});

localGenerateKeyfileButton?.addEventListener("click", () => {
  const bytes = generateKeyfileBytes();
  const base = normalizeVaultFileName(localCreateName?.value || "Personal").replace(/\.claviger$/i, "");
  const kfName = `${base}.clavigerkey`;
  if (generatedCreateKeyfile?.bytes) generatedCreateKeyfile.bytes.fill(0);
  generatedCreateKeyfile = { name: kfName, bytes };
  if (localCreateKeyfileInput) localCreateKeyfileInput.value = "";
  triggerBytesDownload(bytes, kfName);
  if (localCreateKeyfileBadge) {
    localCreateKeyfileBadge.textContent = kfName;
    localCreateKeyfileBadge.hidden = false;
  }
  if (localClearKeyfileButton) localClearKeyfileButton.hidden = false;
});

localCreateKeyfileInput?.addEventListener("change", () => {
  const file = localCreateKeyfileInput.files?.[0];
  if (generatedCreateKeyfile?.bytes) generatedCreateKeyfile.bytes.fill(0);
  generatedCreateKeyfile = undefined;
  if (file) {
    if (localCreateKeyfileBadge) {
      localCreateKeyfileBadge.textContent = file.name;
      localCreateKeyfileBadge.hidden = false;
    }
    if (localClearKeyfileButton) localClearKeyfileButton.hidden = false;
  } else {
    if (localCreateKeyfileBadge) localCreateKeyfileBadge.hidden = true;
    if (localClearKeyfileButton) localClearKeyfileButton.hidden = true;
  }
});

localClearKeyfileButton?.addEventListener("click", () => {
  if (generatedCreateKeyfile?.bytes) generatedCreateKeyfile.bytes.fill(0);
  generatedCreateKeyfile = undefined;
  if (localCreateKeyfileInput) localCreateKeyfileInput.value = "";
  if (localCreateKeyfileBadge) {
    localCreateKeyfileBadge.textContent = "";
    localCreateKeyfileBadge.hidden = true;
  }
  localClearKeyfileButton.hidden = true;
});

localCreateSubmit?.addEventListener("click", async () => {
  if (request) return;
  const password = localCreatePassword?.value ?? "";
  const confirm = localCreateConfirm?.value ?? "";
  if (!password) {
    status.textContent = t("login.masterPassword");
    return;
  }
  if (password !== confirm) {
    status.textContent = t("local.passwordMismatch");
    return;
  }
  const generation = lockGeneration;
  localCreateSubmit.disabled = true;
  status.textContent = t("local.creating");
  try {
    if (!(await cryptoReady)) throw Error("The vault engine could not start.");
    let keyfileBytes = null;
    if (generatedCreateKeyfile?.bytes) {
      keyfileBytes = generatedCreateKeyfile.bytes.slice();
    } else if (localCreateKeyfileInput?.files?.[0]) {
      keyfileBytes = new Uint8Array(await localCreateKeyfileInput.files[0].arrayBuffer());
    }
    const bundle = await createLocalVaultBundle({
      vaultName: localCreateName?.value || "Personal.claviger",
      password,
      keyfileBytes,
      createKeysFn: create_local_vault_keys,
    });
    if (keyfileBytes) keyfileBytes.fill(0);
    if (generation !== lockGeneration) {
      bundle.envelopeKeyBytes.fill(0);
      return;
    }
    if (localCreatePassword) localCreatePassword.value = "";
    if (localCreateConfirm) localCreateConfirm.value = "";
    const savedHandle = await persistLocalVaultBytes(bundle.envelopeBytes, bundle.fileName, null);
    activateLocalVaultSession(bundle, password, savedHandle);
    syncStatus.textContent = t("local.savedStatus", { name: bundle.fileName });
  } catch (error) {
    if (generation === lockGeneration) {
      status.textContent = error instanceof Error ? error.message : "Claviger could not create this local vault.";
    }
  } finally {
    localCreateSubmit.disabled = false;
  }
});

localOpenSubmit?.addEventListener("click", async () => {
  if (request) return;
  const file = localOpenFileInput?.files?.[0];
  const password = localOpenPassword?.value ?? "";
  if (!file) {
    status.textContent = t("local.vaultFile");
    return;
  }
  if (!password) {
    status.textContent = t("login.masterPassword");
    return;
  }
  const generation = lockGeneration;
  localOpenSubmit.disabled = true;
  status.textContent = "Opening vault…";
  try {
    if (!(await cryptoReady)) throw Error("The vault engine could not start.");
    const rawBytes = new Uint8Array(await file.arrayBuffer());
    const keyfileFile = localOpenKeyfileInput?.files?.[0];
    const keyfileBytes = keyfileFile ? new Uint8Array(await keyfileFile.arrayBuffer()) : null;
    const bundle = await openLocalVaultBundle({
      rawBytes,
      fileName: file.name,
      password,
      keyfileBytes,
      deriveKeysFn: derive_local_vault_keys,
    });
    if (keyfileBytes) keyfileBytes.fill(0);
    if (generation !== lockGeneration) {
      bundle.envelopeKeyBytes.fill(0);
      return;
    }
    if (localOpenPassword) localOpenPassword.value = "";
    activateLocalVaultSession(bundle, password, null);
    syncStatus.textContent = bundle.fileName;
  } catch (error) {
    if (generation === lockGeneration) {
      status.textContent = error instanceof Error ? error.message : "Claviger could not open this local vault.";
    }
  } finally {
    localOpenSubmit.disabled = false;
  }
});

saveLocalVaultButton?.addEventListener("click", async () => {
  if (!localVaultState || !openVault || bulkMoveBusy) return;
  const localStateRef = localVaultState;
  const generation = lockGeneration;
  await enqueueLocalVaultWrite(async () => {
    if (generation !== lockGeneration || localVaultState !== localStateRef || !openVault) return;
    try {
      const sealed = await sealLocalVaultEnvelope({
        payload: localStateRef.payload,
        envelopeKeyBytes: localStateRef.envelopeKeyBytes,
        kdf: localStateRef.kdf,
        rawSaltB64: localStateRef.rawSaltB64,
        hasKeyfile: localStateRef.hasKeyfile,
      });
      if (generation !== lockGeneration || localVaultState !== localStateRef) return;
      localStateRef.fileHandle = await persistLocalVaultBytes(
        sealed,
        localStateRef.fileName,
        localStateRef.fileHandle,
      );
      localStateRef.dirty = false;
      syncStatus.textContent = t("local.savedStatus", { name: localStateRef.fileName });
    } catch (error) {
      if (generation === lockGeneration) {
        syncStatus.textContent = error instanceof Error ? error.message : "Could not save local vault.";
      }
    }
  });
});

async function syncWithRenewal(session, signal) {
  try {
    return { data: await call("sync", signal) };
  } catch (error) {
    if (error.status !== 401 || !session.refreshToken) throw error;
  }
  const body = new URLSearchParams({
    grant_type: "refresh_token", client_id: "web", refresh_token: session.refreshToken,
  });
  let token;
  try {
    token = await call("refresh-token", signal, { body });
  } catch (error) {
    if (error.status === 400 || error.status === 403) error.status = 401;
    throw error;
  }
  if (!validToken(token?.access_token) || (token.refresh_token !== undefined && !validToken(token.refresh_token))) {
    throw Object.assign(Error("The renewed session was invalid."), { status: 401 });
  }
  signal.throwIfAborted();
  session.refreshToken = token.refresh_token ?? session.refreshToken;
  const authorization = token.access_token;
  return { data: await call("sync", signal, { authorization }), authorization };
}

syncButton.addEventListener("click", async () => {
  if (!openVault || !vaultSession || request || verification.open || editor.open || creator.open || health.open) return;
  const session = vaultSession;
  const pending = new AbortController();
  request = pending;
  syncButton.disabled = true;
  syncStatus.textContent = "Syncing vault…";
  try {
    const { data, authorization } = await syncWithRenewal(session, pending.signal);
    if (request !== pending) return;
    let snapshot;
    try {
      snapshot = normalizeSync(data, session.email, session.wrapped);
      if (snapshot.keyID !== session.keyID || snapshot.account !== session.account || snapshot.stamp !== session.stamp) {
        throw Error("Vault identity changed.");
      }
    } catch {
      lock();
      status.textContent = "The vault or its security settings changed. Sign in again.";
      return;
    }
    openVault.refresh(JSON.stringify(snapshot));
    if (authorization !== undefined) session.authorization = authorization;
    updateVaultProjection();
    const item = renderRows();
    if (item) renderDetail(item);
    else clearItemSelection();
    syncStatus.textContent = "Vault synced.";
  } catch (error) {
    if (request !== pending) return;
    if (error.status === 401) {
      lock();
      status.textContent = "Your session expired. Sign in again.";
    } else syncStatus.textContent = "Couldn’t sync. Try again.";
  } finally {
    if (request === pending) {
      request = undefined;
      syncButton.disabled = false;
    }
  }
});

const personalFields = {
  login: [["username", "Username"], ["password", "Password", "secret"], ["website", "HTTPS website"]],
  secureNote: [["notes", "Notes", "multiline"]],
  card: [["cardholderName", "Cardholder name"], ["brand", "Brand"], ["number", "Card number", "secret"],
    ["expMonth", "Expiration month"], ["expYear", "Expiration year"], ["code", "Security code", "secret"]],
  identity: [["title", "Title"], ["firstName", "First name"], ["middleName", "Middle name"],
    ["lastName", "Last name"], ["username", "Username"], ["company", "Company"], ["email", "Email"],
    ["phone", "Phone"], ["address1", "Address"], ["address2", "Address, line 2"],
    ["address3", "Address, line 3"], ["city", "City"], ["state", "State"],
    ["postalCode", "Postal code"], ["country", "Country"], ["ssn", "Social security number", "secret"],
    ["passportNumber", "Passport number", "secret"], ["licenseNumber", "License number", "secret"]],
};

function showCreateFields() {
  createFields.replaceChildren();
  for (const [name, title, style] of personalFields[createKind.value]) {
    const label = add(createFields, "label", title);
    const container = style === "secret" ? add(label, "span", "") : label;
    if (style === "secret") container.className = "input-with-action";
    const input = add(container, style === "multiline" ? "textarea" : "input", "");
    if (style === "multiline") input.rows = 6;
    if (style === "secret") input.type = "password";
    input.name = name;
    input.maxLength = ({ username: 256, password: 1024, website: 1024, notes: 4000 })[name] ?? 512;
    input.required = name === "password";
    input.autocomplete = style === "secret" ? "new-password" : "off";
    if (style === "secret") {
      const toggle = iconButton(container, "eye", `Show ${title}`, () => {}, `Show ${title}`);
      toggle.setAttribute("aria-pressed", "false");
      wirePasswordToggle(input, toggle, `Show ${title}`, `Hide ${title}`);
      if (name === "password") {
        iconButton(container, "sparkle", "Generate password", () => openGeneratorForTarget(input), "Generate password");
      }
    }
  }
}

function resetCreator() {
  createPending = undefined;
  createForm.reset();
  createFields.replaceChildren();
  createInputs.disabled = false;
  createSave.textContent = "Save item";
  createSave.disabled = false;
  createClose.disabled = false;
  createStatus.textContent = "";
}

newItem.addEventListener("click", () => {
  if (!createSession || request || creator.open) return;
  resetCreator();
  showCreateFields();
  creator.showModal();
});
createKind.addEventListener("change", showCreateFields);
createClose.addEventListener("click", () => { if (!request) creator.close(); });
creator.addEventListener("cancel", (event) => { if (request) event.preventDefault(); });
creator.addEventListener("close", () => { if (!creator.open) resetCreator(); });

async function encryptCreate(session) {
  const kind = createKind.value;
  const name = createForm.querySelector("#create-name").value.trim();
  if (!name) throw Error("Enter an item name.");
  const fields = Object.fromEntries([...createFields.querySelectorAll("input, textarea")]
    .map((field) => [field.name, field.value]).filter(([, value]) => value !== ""));
  const operation = crypto.randomUUID();
  const draft = { name, operation, notes: fields.notes ?? "" };
  if (kind === "login") {
    let website;
    let checksum;
    if (fields.website) {
      const url = URL.canParse(fields.website) ? new URL(fields.website) : null;
      if (!url || url.protocol !== "https:" || /[\s\\#]/u.test(fields.website) || url.username || url.password) {
        throw Error("Enter an HTTPS website address.");
      }
      website = url.href;
      const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(website));
      checksum = btoa(String.fromCharCode(...new Uint8Array(hash)));
    }
    draft.login = { username: fields.username ?? "", password: fields.password, website, checksum };
  } else if (kind !== "secureNote") {
    if (!Object.keys(fields).length) throw Error("Enter at least one item field.");
    draft.personal = { kind, fields };
  }
  if (createSession !== session || !openVault) return;
  const encrypted = JSON.parse(openVault.encrypt_create(JSON.stringify(draft)));
  const body = { operation, encryptedFor: session.account, encryptedByKeyId: session.keyID, name: encrypted.name };
  if (kind === "login") {
    Object.assign(body, { username: encrypted.login.username, password: encrypted.login.password });
    if (encrypted.login.website) body.website = { uri: encrypted.login.website, uriChecksum: encrypted.login.checksum };
  } else {
    body.item = { type: kind, fields: kind === "secureNote" ? { notes: encrypted.notes } : encrypted.personal.fields };
  }
  return body;
}

createForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (request || !createSession || !creator.open) return;
  const session = createSession;
  const pending = new AbortController();
  request = pending;
  createInputs.disabled = createSave.disabled = createClose.disabled = true;
  createStatus.textContent = "Saving item…";
  const read = async () => {
    const snapshot = normalizeSync(await call("sync", pending.signal), session.email, session.wrapped);
    if (snapshot.keyID !== session.keyID || snapshot.account !== session.account || snapshot.stamp !== session.stamp) {
      if (createSession === session) {
        lock();
        status.textContent = "Vault security settings changed. Sign in again.";
      }
      throw Error("Vault security settings changed.");
    }
    return snapshot;
  };
  try {
    const retry = !!createPending;
    const body = createPending ?? await encryptCreate(session);
    if (createSession !== session) return;
    if (session.local && localVaultState) {
      const standardPayload = toStandardCipherCreatePayload(body);
      const nowIso = new Date().toISOString();
      const newId = crypto.randomUUID().toLowerCase();
      const storedCipher = {
        ...standardPayload,
        id: newId,
        organizationId: null,
        edit: true,
        viewPassword: true,
        archivedDate: null,
        deletedDate: null,
        creationDate: nowIso,
        revisionDate: nowIso,
        permissions: { delete: true, restore: true },
      };
      const localStateRef = localVaultState;
      const openVaultRef = openVault;
      const candidateCiphers = [...(localStateRef.payload.ciphers ?? []), storedCipher];
      const candidatePayload = {
        ...localStateRef.payload,
        ciphers: candidateCiphers,
      };
      if (localStateRef.fileHandle) {
        const sealed = await sealLocalVaultEnvelope({
          payload: candidatePayload,
          envelopeKeyBytes: localStateRef.envelopeKeyBytes,
          kdf: localStateRef.kdf,
          rawSaltB64: localStateRef.rawSaltB64,
          hasKeyfile: localStateRef.hasKeyfile,
        });
        await persistLocalVaultBytes(sealed, localStateRef.fileName, localStateRef.fileHandle);
        if (localVaultState !== localStateRef || openVault !== openVaultRef) {
          return;
        }
        syncStatus.textContent = t("local.savedStatus", { name: localStateRef.fileName });
      }
      if (localVaultState !== localStateRef || openVault !== openVaultRef) {
        return;
      }
      localStateRef.payload.ciphers = candidateCiphers;
      createForm.reset();
      createFields.replaceChildren();
      openVault.refresh(JSON.stringify({
        ciphers: localVaultState.payload.ciphers,
        folders: localVaultState.payload.folders ?? [],
      }));
      updateVaultProjection();
      selected = newId;
      resetFilters();
      const item = renderRows();
      if (item) renderDetail(item);
      if (!item) detail.replaceChildren();
      add(detail, "p", "Item saved.").setAttribute("role", "status");
      creator.close();
      return;
    }
    createPending = body;
    createForm.reset();
    createFields.replaceChildren();
    const find = (snapshot) => snapshot.ciphers.filter((cipher) =>
      !wire(cipher, "organizationId") && wire(cipher, "name") === body.name);
    let snapshot = await read();
    let matches = find(snapshot);
    let receipt;
    if (!retry || matches.length === 0) {
      const sendStandardCreate = async () => {
        const standardPayload = toStandardCipherCreatePayload(body);
        const response = await call("standard-create", pending.signal, {
          ...session,
          body: JSON.stringify(standardPayload),
        });
        const id = wire(response, "id");
        if (typeof id === "string" && uuid.test(id)) receipt = id;
      };
      try {
        if (session.standardOnly) {
          await sendStandardCreate();
        } else {
          try {
            const response = await call("create", pending.signal, { ...session, body: JSON.stringify(body) });
            const id = wire(response, "id");
            if (typeof id === "string" && uuid.test(id)) receipt = id;
          } catch (patchedError) {
            if ([404, 405, 501].includes(patchedError.status)) {
              await sendStandardCreate();
            } else {
              throw patchedError;
            }
          }
        }
      } catch (error) {
        if ([400, 401, 403, 404, 405, 409, 413, 415, 422, 429, 501].includes(error.status)) {
          createPending = undefined;
          showCreateFields();
          throw Error("Vaultwarden rejected the new item.");
        }
      }
      snapshot = await read();
      matches = find(snapshot);
    }
    if (createSession !== session) return;
    if (matches.length !== 1 || (receipt && wire(matches[0], "id") !== receipt)) {
      throw Error("Save could not be confirmed. Retry save to check the same item.");
    }
    openVault.refresh(JSON.stringify(snapshot));
    updateVaultProjection();
    selected = wire(matches[0], "id");
    resetFilters();
    const item = renderRows();
    if (item) renderDetail(item);
    if (!item) detail.replaceChildren();
    add(detail, "p", "Item saved.").setAttribute("role", "status");
    creator.close();
  } catch (error) {
    if (createSession === session) createStatus.textContent = createPending
      ? "Save could not be confirmed. Retry save to check the same item."
      : error.message;
  } finally {
    if (request === pending) {
      request = undefined;
      createInputs.disabled = !!createPending;
      createSave.textContent = createPending ? "Retry save" : "Save item";
      createSave.disabled = createClose.disabled = false;
    }
  }
});

function canBulkMove() {
  return Boolean(!bulkMoveBusy && !request && (localVaultState || editSession || (fixtureVaultActive && isWebFixtureMode())));
}

function getAvailableFolders() {
  if (fixtureVaultActive) {
    return Array.isArray(fixtureFolders) ? fixtureFolders.filter((f) => f && typeof f.id === "string" && typeof f.name === "string") : [];
  }
  if (!openVault) return [];
  try {
    return JSON.parse(openVault.folders()).filter((f) => f && typeof f.id === "string" && typeof f.name === "string");
  } catch {
    return [];
  }
}

function renderSidebarFolders() {
  if (!folderList) return;
  folderList.replaceChildren();
  const folders = getAvailableFolders();
  if (!folders.length || (!openVault && !fixtureVaultActive)) {
    folderList.hidden = true;
    return;
  }
  folderList.hidden = false;
  const activeFolder = folderFilter.value;
  for (const folder of folders) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "vault-folder-chip" + (activeFolder === folder.id ? " is-active" : "");
    chip.dataset.folderId = folder.id;
    chip.setAttribute("aria-pressed", String(activeFolder === folder.id));
    chip.append(createIcon("folder"));
    const label = document.createElement("span");
    label.className = "vault-folder-chip-label";
    label.textContent = folder.name;
    chip.append(label);
    chip.addEventListener("click", () => {
      folderFilter.value = folderFilter.value === folder.id ? "" : folder.id;
      renderSidebarFolders();
      renderRows();
    });
    chip.addEventListener("dragover", (e) => {
      if (!canBulkMove()) return;
      if (!e.dataTransfer?.types?.includes(CLAVIGER_DRAG_CIPHER_MIME)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "move";
      chip.classList.add("is-drop-target");
    });
    chip.addEventListener("dragleave", () => {
      chip.classList.remove("is-drop-target");
    });
    chip.addEventListener("drop", (e) => {
      chip.classList.remove("is-drop-target");
      if (!canBulkMove()) return;
      const raw = e.dataTransfer?.getData(CLAVIGER_DRAG_CIPHER_MIME) ?? "";
      const ids = parseDragCipherIds(raw, dragSessionToken);
      if (!ids.length) return;
      e.preventDefault();
      void bulkMoveFolder(ids, folder.id);
    });
    folderList.append(chip);
  }
}

function renderBulkSummaryInDetail() {
  if (!detail) return;
  detail.replaceChildren();
  const card = add(detail, "section", "");
  card.className = "bulk-summary-pane";
  card.setAttribute("role", "region");
  card.setAttribute("aria-label", t("bulk.selectedCount", { count: selectedCipherIds.size }));
  const countHeading = add(card, "h2", t("bulk.selectedCount", { count: selectedCipherIds.size }));
  countHeading.className = "bulk-summary-count";
  const byId = new Map(summaries.map((item) => [item.id, item]));
  const names = [...selectedCipherIds]
    .slice(0, 4)
    .map((id) => byId.get(id)?.name)
    .filter(Boolean);
  const remaining = selectedCipherIds.size - names.length;
  if (names.length > 0) {
    const preview = add(card, "p", remaining > 0 ? `${names.join(", ")} +${remaining}` : names.join(", "));
    preview.className = "muted";
  }
  const actions = add(card, "div", "");
  actions.className = "bulk-summary-actions";
  const writable = canBulkMove();
  const moveBtn = button(actions, t("bulk.moveToFolder"), (e) => {
    e.stopPropagation();
    if (!writable) return;
    const rect = moveBtn.getBoundingClientRect();
    showRowContextMenu(rect.left, rect.bottom + 4, buildBulkMoveFolderSubmenu([...selectedCipherIds]));
  });
  moveBtn.disabled = !writable;
  const rmBtn = button(actions, t("bulk.removeFromFolder"), () => {
    if (!writable) return;
    void bulkMoveFolder([...selectedCipherIds], null);
  });
  rmBtn.disabled = !writable || ![...selectedCipherIds].some((id) => Boolean(byId.get(id)?.folderId));
  button(actions, t("bulk.selectAll"), selectAllVisibleItems);
  button(actions, t("bulk.clearSelection"), clearMultiSelect);
}

function renderBulkActionBar() {
  if (!bulkActionBar) return;
  const showBar = (multiSelectActive && selectedCipherIds.size > 0) || selectedCipherIds.size > 1;
  bulkActionBar.hidden = !showBar;
  if (selectedCipherIds.size > 1 && !vault?.hidden) {
    renderBulkSummaryInDetail();
  }
  if (!showBar) return;
  if (bulkSelectedCount) {
    bulkSelectedCount.textContent = t("bulk.selectedCount", { count: selectedCipherIds.size });
  }
  const writable = canBulkMove();
  const byId = new Map(summaries.map((item) => [item.id, item]));
  const hasAnyFolder = [...selectedCipherIds].some((id) => Boolean(byId.get(id)?.folderId));
  if (bulkSelectAllButton) bulkSelectAllButton.disabled = bulkMoveBusy || visibleItemIds.length === 0;
  if (bulkClearSelectionButton) bulkClearSelectionButton.disabled = bulkMoveBusy;
  if (bulkMoveFolderButton) bulkMoveFolderButton.disabled = !writable;
  if (bulkRemoveFolderButton) bulkRemoveFolderButton.disabled = !writable || !hasAnyFolder;
}

function selectAllVisibleItems() {
  const next = resolveSelectAllIds(visibleItemIds);
  selectedCipherIds = next.selectedIds;
  selectionAnchorId = next.anchorId;
  multiSelectActive = next.multiSelectActive;
  const current = renderRows();
  renderBulkActionBar();
  if (current) renderDetail(current);
  else if (detail) detail.replaceChildren();
}

function clearMultiSelect() {
  multiSelectActive = false;
  if (selected && summaries.some((item) => item.id === selected)) {
    selectedCipherIds = new Set([selected]);
    selectionAnchorId = selected;
  } else {
    selectedCipherIds.clear();
    selectionAnchorId = null;
  }
  const current = renderRows();
  renderBulkActionBar();
  if (current) renderDetail(current);
  else if (detail) detail.replaceChildren();
}

function buildBulkMoveFolderSubmenu(targetIds) {
  const folders = getAvailableFolders();
  if (!folders.length) {
    return [{ label: t("bulk.noFolders"), disabled: true }];
  }
  return folders.map((folder) => ({
    label: folder.name,
    action: () => { void bulkMoveFolder(targetIds, folder.id); },
  }));
}

function buildItemContextMenu(targetIds) {
  const writable = canBulkMove();
  const byId = new Map(summaries.map((item) => [item.id, item]));
  const hasAnyFolder = targetIds.some((id) => Boolean(byId.get(id)?.folderId));
  const menu = [
    {
      label: t("bulk.moveToFolder"),
      disabled: !writable,
      submenu: buildBulkMoveFolderSubmenu(targetIds),
    },
    {
      label: t("bulk.removeFromFolder"),
      disabled: !writable || !hasAnyFolder,
      action: () => { void bulkMoveFolder(targetIds, null); },
    },
  ];
  if (visibleItemIds.length > 0) {
    menu.push({ type: "separator" });
    menu.push({
      label: t("bulk.selectAll"),
      action: selectAllVisibleItems,
    });
    if (multiSelectActive || selectedCipherIds.size > 1) {
      menu.push({
        label: t("bulk.clearSelection"),
        action: clearMultiSelect,
      });
    }
  }
  return menu;
}

async function bulkMoveFolder(rawIds, targetFolderId = null) {
  if (!canBulkMove()) return null;
  const ids = [...new Set((Array.isArray(rawIds) ? rawIds : []).map((id) => String(id || "").trim()).filter(Boolean))];
  if (!ids.length) {
    return { ok: true, moved_count: 0, skipped_count: 0, failed_count: 0, moved_ids: [], skipped_ids: [], failed: [] };
  }
  const folders = getAvailableFolders();
  const normalizedTarget = targetFolderId == null ? null : String(targetFolderId).trim();
  if (normalizedTarget !== null && (!normalizedTarget || !folders.some((f) => f.id === normalizedTarget))) {
    syncStatus.textContent = "Invalid destination folder.";
    return null;
  }

  // Fixture mode (in-memory demo/test mode)
  if (fixtureVaultActive && isWebFixtureMode()) {
    const moved_ids = [];
    const skipped_ids = [];
    const byId = new Map(summaries.map((item) => [item.id, item]));
    for (const id of ids) {
      const entry = byId.get(id);
      if (!entry) {
        skipped_ids.push(id);
        continue;
      }
      const cur = entry.folderId || null;
      if (cur === normalizedTarget) {
        skipped_ids.push(id);
        continue;
      }
      entry.folderId = normalizedTarget;
      moved_ids.push(id);
    }
    const result = {
      ok: true,
      moved_count: moved_ids.length,
      skipped_count: skipped_ids.length,
      failed_count: 0,
      moved_ids,
      skipped_ids,
      failed: [],
    };
    renderSidebarFolders();
    const current = renderRows();
    if (current) renderDetail(current);
    renderBulkActionBar();
    syncStatus.textContent = formatBulkMoveSummary(result, t);
    return result;
  }

  const generation = lockGeneration;
  bulkMoveBusy = true;
  renderBulkActionBar();

  try {
    if (localVaultState && openVault) {
      const ciphers = Array.isArray(localVaultState.payload?.ciphers) ? localVaultState.payload.ciphers : [];
      const cipherById = new Map(ciphers.map((c) => [c?.id, c]));
      const repromptCandidate = ids
        .map((id) => cipherById.get(id))
        .find((c) => {
          if (!c || c.deletedDate || c.archivedDate) return false;
          const hasOrg = Boolean(c.organizationId) || (Array.isArray(c.collectionIds) && c.collectionIds.length > 0);
          if (hasOrg || c.edit === false) return false;
          const cur = typeof c.folderId === "string" && c.folderId.length > 0 ? c.folderId : null;
          if (cur === normalizedTarget) return false;
          return c.reprompt === true || (typeof c.reprompt === "number" && c.reprompt !== 0);
        });

      let allowReprompt = false;
      if (repromptCandidate) {
        const password = await promptForPassword(t("verify.title"));
        if (password === undefined || generation !== lockGeneration || !localVaultState || !openVault) {
          return null;
        }
        let checkPrepared;
        try {
          checkPrepared = openVault.prepare_edit(repromptCandidate.id, JSON.stringify(repromptCandidate), password);
          allowReprompt = true;
        } catch (err) {
          syncStatus.textContent = err instanceof Error ? err.message : "The master password did not match.";
          return null;
        } finally {
          checkPrepared?.free();
        }
      }

      const localStateRef = localVaultState;
      const openVaultRef = openVault;
      const { payload: nextPayload, result } = applyLocalBulkMoveFolder({
        payload: localStateRef.payload,
        ids,
        folderId: normalizedTarget,
        allowReprompt,
      });

      if (result.moved_count > 0) {
        const writeOutcome = await enqueueLocalVaultWrite(async () => {
          if (generation !== lockGeneration || localVaultState !== localStateRef || openVault !== openVaultRef) {
            return { aborted: true, persistedToHandle: false };
          }
          const sealed = await sealLocalVaultEnvelope({
            payload: nextPayload,
            envelopeKeyBytes: localStateRef.envelopeKeyBytes,
            kdf: localStateRef.kdf,
            rawSaltB64: localStateRef.rawSaltB64,
            hasKeyfile: localStateRef.hasKeyfile,
          });
          if (generation !== lockGeneration || localVaultState !== localStateRef || openVault !== openVaultRef) {
            return { aborted: true, persistedToHandle: false };
          }
          let persistedToHandle = false;
          if (localStateRef.fileHandle) {
            const savedHandle = await persistLocalVaultBytes(sealed, localStateRef.fileName, localStateRef.fileHandle);
            if (generation !== lockGeneration || localVaultState !== localStateRef || openVault !== openVaultRef) {
              return { aborted: true, persistedToHandle: false };
            }
            if (savedHandle) {
              localStateRef.fileHandle = savedHandle;
              persistedToHandle = true;
            }
          }
          return { aborted: false, persistedToHandle };
        }).catch((err) => {
          if (generation === lockGeneration) {
            syncStatus.textContent = err instanceof Error ? err.message : "Could not persist local vault changes.";
          }
          return { aborted: true, persistedToHandle: false };
        });
        if (writeOutcome.aborted) {
          return null;
        }
        const { persistedToHandle } = writeOutcome;
        localStateRef.payload = nextPayload;
        localStateRef.dirty = !persistedToHandle;
        openVault.refresh(JSON.stringify({
          ciphers: localStateRef.payload.ciphers,
          folders: localStateRef.payload.folders ?? [],
        }));
        updateVaultProjection();
        const current = renderRows();
        if (current) renderDetail(current);
        renderBulkActionBar();
        const baseSummary = formatBulkMoveSummary(result, t);
        syncStatus.textContent = persistedToHandle
          ? baseSummary
          : `${baseSummary} · Unsaved — click Save .claviger to persist.`;
        return result;
      }

      const current = renderRows();
      if (current) renderDetail(current);
      renderBulkActionBar();
      const baseSummary = formatBulkMoveSummary(result, t);
      syncStatus.textContent = localStateRef.dirty
        ? `${baseSummary} · Unsaved — click Save .claviger to persist.`
        : baseSummary;
      return result;
    }

    if (!editSession || !vaultSession || !openVault) {
      return null;
    }

    const password = await promptForPassword(t("verify.title"));
    if (password === undefined || generation !== lockGeneration || !openVault || !editSession) {
      return null;
    }

    const session = editSession;
    const byId = new Map(summaries.map((item) => [item.id, item]));
    const moved_ids = [];
    const skipped_ids = [];
    const failed = [];
    const pendingIds = [];

    for (const id of ids) {
      const summary = byId.get(id);
      if (!summary) {
        skipped_ids.push(id);
        continue;
      }
      const cur = typeof summary.folderId === "string" && summary.folderId.length > 0 ? summary.folderId : null;
      if (cur === normalizedTarget) {
        skipped_ids.push(id);
        continue;
      }
      pendingIds.push(id);
    }

    const controller = new AbortController();
    request = controller;
    try {
      for (let idx = 0; idx < pendingIds.length; idx += 1) {
        if (generation !== lockGeneration || editSession !== session || !openVault) return null;
        const id = pendingIds[idx];
        syncStatus.textContent = `${t("bulk.moveToFolder")} (${idx + 1}/${pendingIds.length})`;
        let prepared;
        try {
          let base;
          let standardMode = !session.conditional;
          if (!standardMode) {
            try {
              base = validateEdit(await call("get-edit", controller.signal, { ...session, item: id }), id);
            } catch (patchedErr) {
              if ([400, 403, 404, 405, 422, 501].includes(patchedErr.status)) {
                standardMode = true;
              } else {
                throw patchedErr;
              }
            }
          }
          if (standardMode) {
            const stockCipher = await call("standard-get", controller.signal, { ...session, item: id });
            if (!stockCipher || wire(stockCipher, "id") !== id) {
              failed.push({ id, code: "invalid_item" });
              continue;
            }
            base = {
              cipher: stockCipher,
              revision: wire(stockCipher, "revisionDate") || "",
              metadataEdit: true,
            };
          }
          if (generation !== lockGeneration || editSession !== session || !openVault) return null;

          const cipherObj = base.cipher;
          const hasOrg = Boolean(wire(cipherObj, "organizationId")) ||
            (Array.isArray(wire(cipherObj, "collectionIds")) && wire(cipherObj, "collectionIds").length > 0);
          if (hasOrg || wire(cipherObj, "deletedDate") || wire(cipherObj, "archivedDate")) {
            skipped_ids.push(id);
            continue;
          }
          if (wire(cipherObj, "edit") === false) {
            failed.push({ id, code: "edit_unavailable" });
            continue;
          }
          if (!standardMode && wire(base, "metadataEdit") !== true) {
            failed.push({ id, code: "metadata_unsupported" });
            continue;
          }

          prepared = openVault.prepare_edit(id, JSON.stringify(cipherObj), password);
          const change = normalizedTarget ? { field: "moveFolder", value: normalizedTarget } : { field: "removeFolder" };
          const encrypted = JSON.parse(prepared.encrypt(JSON.stringify(change)));
          let savedCipher;
          if (standardMode) {
            const putPayload = applyStandardCipherEdit(cipherObj, encrypted);
            savedCipher = await call("standard-put", controller.signal, { ...session, item: id, body: JSON.stringify(putPayload) });
            const rawFolderVal = wire(savedCipher, "folderId");
            let savedFolder = null;
            let folderValValid = true;
            if (rawFolderVal === null || rawFolderVal === undefined || rawFolderVal === "") {
              savedFolder = null;
            } else if (typeof rawFolderVal === "string") {
              savedFolder = rawFolderVal;
            } else {
              folderValValid = false;
            }
            if (!savedCipher || !folderValValid || wire(savedCipher, "id") !== id || savedFolder !== normalizedTarget) {
              failed.push({ id, code: "unconfirmed_save" });
              continue;
            }
          } else {
            const confirms = (data) => {
              const saved = validateEdit(data, id);
              return saved.revision !== base.revision && wire(saved.cipher, "folderId") === (encrypted.value ?? null);
            };
            const body = { revision: base.revision, encryptedByKeyId: session.keyID, change: encrypted };
            let saved = await call("save-edit", controller.signal, { ...session, item: id, body: JSON.stringify(body) });
            let confirmed = false;
            try { confirmed = confirms(saved); } catch {}
            if (!confirmed) {
              try {
                saved = await call("get-edit", controller.signal, { ...session, item: id });
                confirmed = confirms(saved);
              } catch {}
            }
            if (!confirmed) {
              failed.push({ id, code: "unconfirmed_save" });
              continue;
            }
            savedCipher = saved.cipher;
          }
          openVault.apply_edit(prepared, JSON.stringify(savedCipher));
          moved_ids.push(id);
        } catch (err) {
          if (err?.status === 401) {
            for (const remainingId of pendingIds.slice(idx)) {
              failed.push({ id: remainingId, code: "unauthorized" });
            }
            break;
          }
          const code = err?.status === 409 || err?.status === 412 || err?.status === 428
            ? "revision_conflict"
            : err?.status === 422
              ? "unprocessable"
              : "save_failed";
          failed.push({ id, code });
        } finally {
          prepared?.free();
        }
      }
    } finally {
      if (request === controller) request = undefined;
    }

    if (generation !== lockGeneration || !openVault) return null;
    updateVaultProjection();
    const current = renderRows();
    if (current) renderDetail(current);
    renderBulkActionBar();
    const result = {
      ok: failed.length === 0,
      moved_count: moved_ids.length,
      skipped_count: skipped_ids.length,
      failed_count: failed.length,
      moved_ids,
      skipped_ids,
      failed,
    };
    syncStatus.textContent = formatBulkMoveSummary(result, t);
    return result;
  } finally {
    bulkMoveBusy = false;
    if (saveLocalVaultButton) saveLocalVaultButton.disabled = localSaveInFlight;
    if (!vault.hidden) renderRows();
    renderBulkActionBar();
  }
}

bulkSelectAllButton?.addEventListener("click", selectAllVisibleItems);
bulkClearSelectionButton?.addEventListener("click", clearMultiSelect);
bulkMoveFolderButton?.addEventListener("click", (e) => {
  e.stopPropagation();
  if (!canBulkMove() || !selectedCipherIds.size) return;
  const rect = bulkMoveFolderButton.getBoundingClientRect();
  showRowContextMenu(
    rect.left,
    rect.bottom + 4,
    buildBulkMoveFolderSubmenu([...selectedCipherIds]),
  );
});
bulkRemoveFolderButton?.addEventListener("click", () => {
  if (!canBulkMove() || !selectedCipherIds.size) return;
  void bulkMoveFolder([...selectedCipherIds], null);
});

function updateVaultProjection() {
  summaries = JSON.parse(openVault.summaries());
  const validIds = new Set(summaries.map((item) => item.id));
  for (const id of [...selectedCipherIds]) {
    if (!validIds.has(id)) selectedCipherIds.delete(id);
  }
  if (selectionAnchorId && !validIds.has(selectionAnchorId)) selectionAnchorId = null;
  if (selectedCipherIds.size === 0) multiSelectActive = false;
  const folder = folderFilter.value;
  const options = JSON.parse(openVault.folders()).map(({ id, name }) => new Option(name, id));
  folderFilter.replaceChildren(new Option("All folders", ""), new Option("No folder", "none"), ...options);
  folderFilter.value = options.some((option) => option.value === folder) || folder === "none" ? folder : "";
  renderSidebarFolders();
  renderBulkActionBar();
}

function resetFilters() {
  search.value = folderFilter.value = kindFilter.value = "";
  favoritesFilter.checked = false;
  renderSidebarFolders();
}

function clearItemSelection() {
  selected = undefined;
  detail.replaceChildren();
  add(detail, "p", "Select a vault item.");
}

const kindLabels = { login: "Login", note: "Secure note", card: "Card", identity: "Identity" };

function appendWebHighlighted(parent, text, ranges) {
  const str = String(text || "");
  if (!str || !Array.isArray(ranges) || !ranges.length) {
    parent.append(document.createTextNode(str));
    return;
  }
  const sorted = ranges
    .map((r) => ({
      start: Math.max(0, Math.min(str.length, Number(r.utf16_start ?? 0))),
      end: Math.max(0, Math.min(str.length, Number(r.utf16_end ?? 0))),
    }))
    .filter((r) => r.end > r.start)
    .sort((a, b) => a.start - b.start);
  let cursor = 0;
  for (const r of sorted) {
    if (r.start > cursor) parent.append(document.createTextNode(str.slice(cursor, r.start)));
    const segStart = Math.max(cursor, r.start);
    if (r.end > segStart) {
      const mark = document.createElement("mark");
      mark.className = "vault-match-hl";
      mark.textContent = str.slice(segStart, r.end);
      parent.append(mark);
      cursor = r.end;
    }
  }
  if (cursor < str.length) parent.append(document.createTextNode(str.slice(cursor)));
}

function webMonogramFor(item) {
  const src = String(item?.name || item?.subtitle || item?.username || item?.host || "C").trim();
  const match = src.match(/[A-Za-z0-9]/);
  return (match ? match[0] : "C").toUpperCase();
}

function partitionDetailFields(fields = []) {
  const usernameFields = [];
  const passwordFields = [];
  const secondaryFields = [];
  for (const field of fields) {
    const id = String(field?.id || "").toLowerCase();
    const label = String(field?.label || "").trim().toLowerCase();
    if (usernameFields.length === 0 && (id === "username" || label === "username")) {
      usernameFields.push(field);
    } else if (passwordFields.length === 0 && (id === "password" || label === "password")) {
      passwordFields.push(field);
    } else {
      secondaryFields.push(field);
    }
  }
  return {
    primaryFields: [...usernameFields, ...passwordFields],
    secondaryFields,
  };
}

function renderRows() {
  rows.replaceChildren();
  const rawQuery = search.value.trim();
  const folder = folderFilter.value;
  const kind = kindFilter.value;
  const byID = new Map(summaries.map((item) => [item.id, item]));
  const hitMeta = new Map();
  let visible = [];
  let didYouMean = null;

  if (openVault && typeof openVault.search === "function") {
    try {
      const kindMap = { login: "login", note: "secure_note", card: "card", identity: "identity" };
      const req = {
        query: rawQuery,
        scope: {
          kind: kind ? (kindMap[kind] || null) : null,
          favorites_only: Boolean(favoritesFilter.checked),
        },
        limit: Math.max(summaries.length, 200),
        now_epoch_secs: Math.floor(Date.now() / 1000),
      };
      const resp = JSON.parse(openVault.search(JSON.stringify(req)));
      didYouMean = resp.did_you_mean || null;
      for (const hit of resp.hits || []) {
        const item = byID.get(hit.id);
        if (!item) continue;
        if (folder && (folder === "none" ? Boolean(item.folderId) : item.folderId !== folder)) continue;
        hitMeta.set(item.id, hit);
        visible.push(item);
      }
    } catch {
      visible = [];
    }
  }

  if (!visible.length && !hitMeta.size && (!openVault || typeof openVault.search !== "function")) {
    const query = rawQuery.toLowerCase();
    const tokens = query ? query.split(/\s+/).filter(Boolean) : [];
    visible = summaries.filter((item) => {
      const hay = item.reprompt
        ? item.name.toLowerCase()
        : `${item.name} ${item.subtitle || ""} ${item.host || ""}`.toLowerCase();
      return tokens.every((tok) => hay.includes(tok))
        && (!kind || item.kind === kind)
        && (!favoritesFilter.checked || item.favorite === true)
        && (!folder || (folder === "none" ? !item.folderId : item.folderId === folder));
    });
  }

  const current = visible.find(({ id }) => id === selected);
  if (selected && !current && !rawQuery) clearItemSelection();
  visibleItemIds = visible.map(({ id }) => id);
  const draggableAllowed = canBulkMove();
  visible.forEach((item, index) => {
    const hit = hitMeta.get(item.id);
    const row = add(rows, "li", "");
    const control = button(row, "", (event) => handleVaultItemClick(item, event));
    control.dataset.cipherId = item.id;
    if (index === 0) {
      control.id = "vault-first-item";
      control.setAttribute("data-testid", "vault-first-item");
      control.setAttribute("aria-label", "vault-first-item");
    }
    if (draggableAllowed) {
      control.draggable = true;
      control.addEventListener("dragstart", (e) => {
        if (!canBulkMove() || !e.dataTransfer) {
          e.preventDefault();
          return;
        }
        const dragIds = selectedCipherIds.has(item.id) && selectedCipherIds.size > 1
          ? [...selectedCipherIds]
          : [item.id];
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData(
          CLAVIGER_DRAG_CIPHER_MIME,
          JSON.stringify({ session: dragSessionToken, ids: dragIds }),
        );
        const badgeEl = document.createElement("div");
        badgeEl.className = "bulk-drag-badge";
        badgeEl.textContent = dragIds.length > 1
          ? t("bulk.selectedCount", { count: dragIds.length })
          : item.name;
        document.body.append(badgeEl);
        e.dataTransfer.setDragImage(badgeEl, 16, 16);
        control.classList.add("is-dragging");
        control._dragBadge = badgeEl;
      });
      control.addEventListener("dragend", () => {
        control.classList.remove("is-dragging");
        if (control._dragBadge) {
          control._dragBadge.remove();
          control._dragBadge = undefined;
        }
        folderList?.querySelectorAll(".is-drop-target").forEach((el) => el.classList.remove("is-drop-target"));
      });
    }
    control.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      if (!selectedCipherIds.has(item.id)) {
        selected = item.id;
        selectedCipherIds = new Set([item.id]);
        selectionAnchorId = item.id;
        multiSelectActive = false;
        renderRows();
        renderDetail(item);
      }
      const targetIds = selectedCipherIds.size ? [...selectedCipherIds] : [item.id];
      showRowContextMenu(e.clientX, e.clientY, buildItemContextMenu(targetIds));
    });
    const itemRow = add(control, "span", "");
    itemRow.className = "vault-item-row";
    const badge = add(itemRow, "span", "");
    badge.className = "vault-item-badge";
    badge.setAttribute("aria-hidden", "true");
    renderBrandBadge(
      badge,
      {
        name: item.name || "",
        host: item.reprompt ? "" : (item.host || ""),
        uris: item.reprompt ? [] : (Array.isArray(item.uris) ? item.uris : []),
      },
      webMonogramFor(item),
    );
    const textWrap = add(itemRow, "span", "");
    textWrap.className = "vault-item-text";
    const title = add(textWrap, "span", "");
    title.className = "vault-item-title";
    if (item.favorite) {
      const star = add(title, "span", "★");
      star.className = "vault-item-star";
      star.setAttribute("aria-hidden", "true");
    }
    const titleText = add(title, "span", "");
    appendWebHighlighted(titleText, item.name, hit?.title_ranges);
    const subtitleText = item.reprompt ? (kindLabels[item.kind] || "") : (item.subtitle || item.username || item.host || kindLabels[item.kind] || "");
    if (subtitleText) {
      const subtitle = add(textWrap, "span", "");
      subtitle.className = "vault-item-subtitle";
      appendWebHighlighted(subtitle, subtitleText, item.reprompt ? [] : hit?.subtitle_ranges);
    }
    if (!item.reprompt && hit?.match_reason && hit.match_reason.field !== "title" && hit.match_reason.snippet) {
      const reason = add(textWrap, "span", hit.match_reason.snippet);
      reason.className = hit.match_reason.redacted ? "vault-item-reason redacted" : "vault-item-reason";
    }
    if (selected === item.id) control.setAttribute("aria-current", "true");
    const isMulti = selectedCipherIds.has(item.id) && (multiSelectActive || selectedCipherIds.size > 1);
    if (isMulti) {
      control.classList.add("is-multi-selected");
      control.setAttribute("aria-selected", "true");
    }
  });
  renderBulkActionBar();
  if (!rows.children.length) {
    const isTrulyEmpty = summaries.length === 0
      && !rawQuery
      && !folder
      && !kind
      && !favoritesFilter.checked;
    if (isTrulyEmpty && openVault) {
      const empty = add(rows, "li", "");
      empty.className = "empty-vault-cta";
      add(empty, "h3", t("vault.emptyNoItems"));
      add(empty, "p", t("import.subtitleSupported"));
      const ctaActions = add(empty, "div", "");
      ctaActions.className = "empty-vault-cta-actions";
      if (importVaultButton && !importVaultButton.hidden) {
        const importBtn = button(ctaActions, t("import.title"), openImportDialog);
        importBtn.className = "primary-btn";
        importBtn.id = "empty-vault-import";
      }
      if (createSession) {
        const newBtn = button(ctaActions, t("vault.newItem"), () => newItem.click());
        newBtn.id = "empty-vault-new-item";
      }
    } else {
      const empty = add(rows, "li", didYouMean ? `No matching items. Did you mean "${didYouMean}"?` : "No matching items.");
      if (didYouMean) {
        button(empty, `Search ${didYouMean}`, () => {
          search.value = didYouMean;
          renderRows();
        });
      }
    }
  }
  return current;
}

function handleVaultItemClick(item, event) {
  if ((!openVault && !fixtureVaultActive) || request) return;
  const toggleModifier = Boolean(event?.ctrlKey || event?.metaKey);
  const rangeModifier = Boolean(event?.shiftKey);
  if (!toggleModifier && !rangeModifier) {
    selectedCipherIds = new Set([item.id]);
    selectionAnchorId = item.id;
    multiSelectActive = false;
    selectItem(item);
    return;
  }
  const next = resolveMultiSelectClick({
    orderedIds: visibleItemIds,
    selectedIds: selectedCipherIds,
    anchorId: selectionAnchorId ?? selected ?? null,
    clickedId: item.id,
    toggleModifier,
    rangeModifier,
  });
  selectedCipherIds = next.selectedIds;
  selectionAnchorId = next.anchorId;
  multiSelectActive = next.multiSelectActive;
  if (next.primaryId) {
    const primaryItem = summaries.find((entry) => entry.id === next.primaryId);
    if (primaryItem) {
      selected = primaryItem.id;
      renderRows();
      renderDetail(primaryItem);
      return;
    }
  }
  clearItemSelection();
  renderRows();
}

function selectItem(item) {
  if ((!openVault && !fixtureVaultActive) || request) return;
  selected = item.id;
  if (!selectedCipherIds.has(item.id)) {
    selectedCipherIds = new Set([item.id]);
    selectionAnchorId = item.id;
    multiSelectActive = false;
  }
  if (fixtureVaultActive && isWebFixtureMode()) {
    navigateToWebRoute("item-detail", item.id);
  }
  if (openVault && typeof openVault.record_search_use === "function") {
    try {
      openVault.record_search_use(item.id, search.value.trim(), Math.floor(Date.now() / 1000));
    } catch {}
  }
  renderRows();
  renderDetail(item);
}

function showHealth() {
  if (!openVault || request || health.open) return;
  healthReport.replaceChildren();
  const baseHealth = JSON.parse(openVault.health());
  const enrichedSummaries = summaries.map((item) => {
    if (item.protected) return item;
    let info = null;
    try { info = JSON.parse(openVault.fields(item.id)); } catch {}
    const fields = info?.fields || [];
    const uris = [
      ...(Array.isArray(item.uris) ? item.uris : []),
      ...fields.filter((f) => !f.hidden && typeof f.value === "string" && /^https?:\/\//i.test(f.value.trim())).map((f) => f.value.trim()),
    ];
    const expMonth = fields.find((f) => f.id === "expMonth" || /exp.*month/i.test(f.label))?.value;
    const expYear = fields.find((f) => f.id === "expYear" || /exp.*year/i.test(f.label))?.value;
    return {
      ...item,
      uris,
      hasTotp: Boolean(item.hasTotp || info?.totp),
      expMonth,
      expYear,
    };
  });
  const report = analyzeWatchtowerLite(enrichedSummaries, baseHealth, new Date());
  add(healthReport, "p", `Passwords checked: ${report.passwordsChecked}`);

  const statGrid = add(healthReport, "div", "");
  statGrid.className = "watchtower-summary-grid";
  const stats = [
    ["Reused", report.reused.length],
    ["Short", report.short.length],
    ["HTTP URLs", report.insecureHttp.length],
    ["Expiring Cards", report.expiringCards.length],
    ["2FA Eligible", report.missing2fa.length],
  ];
  for (const [label, count] of stats) {
    const card = add(statGrid, "div", "");
    card.className = "watchtower-stat-card" + (count > 0 ? " has-issues" : "");
    const num = add(card, "span", String(count));
    num.className = "watchtower-stat-count";
    const lbl = add(card, "span", label);
    lbl.className = "watchtower-stat-label";
  }

  const sections = [
    ["Reused passwords", report.reused],
    [`Fewer than ${report.shortPasswordThreshold} characters`, report.short],
    ["Insecure http:// logins", report.insecureHttp],
    ["Expiring or expired cards", report.expiringCards],
    ["2FA-eligible sites without TOTP", report.missing2fa],
  ];
  for (const [title, findings] of sections) {
    const section = add(healthReport, "section", "");
    section.setAttribute("aria-label", title);
    add(section, "h3", title);
    if (!findings.length) {
      add(section, "p", "None found");
      continue;
    }
    const list = add(section, "ul", "");
    for (const { id, name } of findings) {
      button(add(list, "li", ""), name, () => {
        const item = summaries.find((entry) => entry.id === id);
        if (!item || !openVault || request) return;
        health.close();
        resetFilters();
        selectItem(item);
        const heading = detail.querySelector("h2");
        if (heading) {
          heading.tabIndex = -1;
          heading.focus();
        }
      });
    }
  }
  health.showModal();
}

document.querySelector("#vault-health").addEventListener("click", showHealth);
health.addEventListener("close", () => {
  if (!health.open) healthReport.replaceChildren();
});

function renderGeneratorHistory() {
  if (!generatorHistoryList || !generatorHistoryCount) return;
  generatorHistoryCount.textContent = String(generatorHistory.length);
  generatorHistoryList.replaceChildren();
  if (!generatorHistory.length) {
    const empty = add(generatorHistoryList, "li", "No previous passwords in this session.");
    empty.className = "vault-item-subtitle";
    return;
  }
  for (const entry of generatorHistory) {
    const row = add(generatorHistoryList, "li", "");
    row.className = "generator-history-item is-copyable";
    row.tabIndex = 0;
    row.setAttribute("role", "button");
    row.setAttribute("aria-label", `${t("common.copy")} ${t("generator.history")}`);
    const valueEl = add(row, "span", "");
    valueEl.className = "generator-history-value";
    renderColoredText(valueEl, entry);
    const actions = add(row, "span", "");
    actions.className = "detail-row-actions";
    const cue = add(actions, "span", t("item.cueClickToCopy"));
    cue.className = "detail-row-cue";
    let copiedTimer;
    const doCopy = async () => {
      try {
        await navigator.clipboard.writeText(entry);
        scheduleClipboardClear(entry);
        showCopyToast();
        row.classList.add("is-copied");
        cue.textContent = `✓ ${t("item.cueCopied")}`;
        clearTimeout(copiedTimer);
        copiedTimer = setTimeout(() => {
          row.classList.remove("is-copied");
          cue.textContent = t("item.cueClickToCopy");
        }, COPIED_CUE_MS);
        if (generatorStatus) generatorStatus.textContent = "Copied from history.";
      } catch {
        if (generatorStatus) generatorStatus.textContent = "Couldn’t copy from history.";
      }
    };
    row.addEventListener("click", doCopy);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        void doCopy();
      }
    });
  }
}

function recordGeneratorHistory(value) {
  if (!value) return;
  generatorHistory = [value, ...generatorHistory.filter((item) => item !== value)].slice(0, GENERATOR_HISTORY_LIMIT);
  renderGeneratorHistory();
}

function clearGeneratedValue() {
  if (!generatedValue) return;
  generatedValue.value = "";
  if (generatedPreview) generatedPreview.replaceChildren();
  if (generatorStrength) generatorStrength.hidden = true;
  if (generatorStatus) generatorStatus.textContent = "";
  if (copyGenerated) copyGenerated.disabled = true;
  if (useGenerated) useGenerated.disabled = true;
}

let openGeneratorForTarget = () => {};

if (generator) {
  const length = document.querySelector("#generator-length");
  const lengthRange = document.querySelector("#generator-length-range");
  const words = document.querySelector("#generator-words");
  const wordsRange = document.querySelector("#generator-words-range");
  const separator = document.querySelector("#generator-separator");
  const capitalize = document.querySelector("#generator-capitalize");
  const avoidAmbiguous = document.querySelector("#generator-ambiguous");
  const characterTypes = ["uppercase", "lowercase", "digits", "symbols"].map((type) =>
    document.querySelector("#generator-" + type));
  const passwordOptions = document.querySelector("#password-options");
  const passphraseOptions = document.querySelector("#passphrase-options");

  function generateCandidate() {
    if (fixtureVaultActive && !openVault) {
      if (generatorMode.value === "passphrase") {
        const count = Number.isFinite(words.valueAsNumber) ? Math.min(12, Math.max(4, Math.round(words.valueAsNumber))) : 6;
        const sampleWords = ["amber", "beacon", "cedar", "delta", "ember", "frost", "grove", "harbor", "ivory", "juniper", "kite", "lantern"];
        let parts = sampleWords.slice(0, count);
        if (capitalize?.checked) {
          parts = parts.map((part) => part[0].toUpperCase() + part.slice(1));
        }
        return parts.join(separator?.value ?? "-");
      }
      const targetLength = Number.isFinite(length.valueAsNumber)
        ? Math.min(128, Math.max(8, Math.round(length.valueAsNumber)))
        : 20;
      const sample = "V8k!mP2#qR7$zL4@wX9%cT6&nB3*hF5";
      return sample.repeat(Math.ceil(targetLength / sample.length)).slice(0, targetLength);
    }
    if (generatorMode.value === "passphrase") {
      const count = Number.isFinite(words.valueAsNumber) ? Math.min(12, Math.max(4, Math.round(words.valueAsNumber))) : 6;
      let parts = make_passphrase(count).split("-");
      if (capitalize?.checked) {
        parts = parts.map((part) => part ? part[0].toUpperCase() + part.slice(1) : part);
      }
      return parts.join(separator?.value ?? "-");
    }
    const targetLength = Number.isFinite(length.valueAsNumber)
      ? Math.min(128, Math.max(8, Math.round(length.valueAsNumber)))
      : 20;
    const flags = characterTypes.map(({ checked }) => checked);
    let value = make_password(targetLength, ...flags);
    if (avoidAmbiguous?.checked) {
      const ambiguous = /[O0Il1]/g;
      let filtered = value.replace(ambiguous, "");
      for (let attempt = 0; attempt < 12 && filtered.length < targetLength; attempt += 1) {
        filtered += make_password(targetLength, ...flags).replace(ambiguous, "");
      }
      if (filtered.length >= targetLength) value = filtered.slice(0, targetLength);
    }
    return value;
  }

  function runGenerator({ recordPrevious = true } = {}) {
    if ((!openVault && !fixtureVaultActive) || !generator.open) return;
    const previous = generatedValue.value;
    try {
      const next = generateCandidate();
      if (recordPrevious && previous && previous !== next) recordGeneratorHistory(previous);
      generatedValue.value = next;
      if (generatedPreview) renderColoredText(generatedPreview, next);
      updateStrengthMeter(generatorStrength, next);
      copyGenerated.disabled = false;
      if (useGenerated) useGenerated.disabled = false;
      generatorStatus.textContent = "Generated.";
    } catch (error) {
      generatorStatus.textContent = error.message;
    }
  }

  function updateGeneratorMode({ regenerate = true } = {}) {
    const passphrase = generatorMode.value === "passphrase";
    passwordOptions.hidden = length.disabled = passphrase;
    if (lengthRange) lengthRange.disabled = passphrase;
    passphraseOptions.hidden = words.disabled = !passphrase;
    if (wordsRange) wordsRange.disabled = !passphrase;
    if (separator) separator.disabled = !passphrase;
    if (capitalize) capitalize.disabled = !passphrase;
    if (regenerate && generator.open) runGenerator({ recordPrevious: true });
  }

  function openGeneratorModal(targetInput) {
    if ((!openVault && !fixtureVaultActive) || request || generator.open) return;
    generatorTargetInput = targetInput;
    if (useGenerated) useGenerated.hidden = !targetInput;
    updateGeneratorMode({ regenerate: false });
    renderGeneratorHistory();
    generator.showModal();
    runGenerator({ recordPrevious: false });
  }

  openGeneratorForTarget = (targetInput) => openGeneratorModal(targetInput);

  document.querySelector("#generator-button").addEventListener("click", () => {
    if (fixtureVaultActive && isWebFixtureMode()) navigateToWebRoute("generator", null);
    openGeneratorModal(undefined);
  });
  editPasswordGenerate?.addEventListener("click", () => openGeneratorModal(editPassword));
  document.querySelector("#close-generator").addEventListener("click", () => generator.close());
  generator.addEventListener("close", () => {
    generatorTargetInput = undefined;
    if (useGenerated) useGenerated.hidden = true;
    clearGeneratedValue();
  });
  generatorMode.addEventListener("change", () => updateGeneratorMode({ regenerate: true }));
  lengthRange?.addEventListener("input", () => {
    length.value = lengthRange.value;
    runGenerator({ recordPrevious: true });
  });
  length?.addEventListener("input", () => {
    if (lengthRange && length.value) lengthRange.value = length.value;
    runGenerator({ recordPrevious: true });
  });
  wordsRange?.addEventListener("input", () => {
    words.value = wordsRange.value;
    runGenerator({ recordPrevious: true });
  });
  words?.addEventListener("input", () => {
    if (wordsRange && words.value) wordsRange.value = words.value;
    runGenerator({ recordPrevious: true });
  });
  for (const control of [...characterTypes, avoidAmbiguous, separator, capitalize]) {
    control?.addEventListener("change", () => runGenerator({ recordPrevious: true }));
  }
  refreshGenerated?.addEventListener("click", () => runGenerator({ recordPrevious: true }));
  generatorForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runGenerator({ recordPrevious: true });
  });

  useGenerated?.addEventListener("click", () => {
    if (!openVault || !generator.open || !generatedValue.value || !generatorTargetInput) return;
    const target = generatorTargetInput;
    target.value = generatedValue.value;
    target.dispatchEvent(new Event("input", { bubbles: true }));
    generator.close();
    target.focus();
  });

  copyGenerated.addEventListener("click", async () => {
    if (!openVault || !generator.open || !generatedValue.value) return;
    const generation = lockGeneration;
    const value = generatedValue.value;
    let message = "Copied.";
    try {
      await navigator.clipboard.writeText(value);
      scheduleClipboardClear(value);
      showCopyToast();
    } catch { message = "Couldn’t copy. Select the generated value to copy it."; }
    if (generation === lockGeneration && generator.open && generatedValue.value === value) {
      generatorStatus.textContent = message;
    }
  });
}

function createStrengthMeter() {
  const meter = document.createElement("div");
  meter.className = "strength-meter";
  meter.dataset.level = "weak";
  meter.hidden = true;
  const track = add(meter, "div", "");
  track.className = "strength-track";
  const fill = add(track, "div", "");
  fill.className = "strength-fill";
  const label = add(meter, "span", "");
  label.className = "strength-label";
  return meter;
}

async function confirmAndChangeLifecycle(item, expected, action) {
  const isTrash = action === "trash";
  const confirmed = await confirmAction({
    title: isTrash ? "Move to Trash?" : "Archive item?",
    message: isTrash
      ? `Move “${item.name}” to Trash? You can restore it later from Archive & Trash.`
      : `Archive “${item.name}”? It will move out of your active vault list into Archive & Trash.`,
    confirmLabel: isTrash ? "Move to Trash" : "Archive",
    danger: isTrash,
  });
  if (!confirmed) return;
  await changeLifecycle(item, expected, action);
}

function createRowCopyButton(ariaLabel, tooltipText, onCopy) {
  const copyLabel = () => {
    const val = t("common.copy");
    return val && val !== "common.copy" ? val : "Copy";
  };
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "detail-row-copy-btn";
  btn.setAttribute("aria-label", ariaLabel);
  btn.title = tooltipText;
  const iconWrap = document.createElement("span");
  iconWrap.setAttribute("aria-hidden", "true");
  iconWrap.append(createIcon("copy"));
  const labelSpan = document.createElement("span");
  labelSpan.className = "detail-row-copy-label";
  labelSpan.textContent = copyLabel();
  btn.append(iconWrap, labelSpan);
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    onCopy();
  });
  return {
    btn,
    setCopied(copied) {
      btn.classList.toggle("is-copied", copied);
      iconWrap.replaceChildren(createIcon(copied ? "check" : "copy"));
      labelSpan.textContent = copied ? t("item.cueCopied") : copyLabel();
    },
  };
}

function renderDetail(item) {
  if (!openVault && !fixtureVaultActive) return;
  detail.replaceChildren();
  const rawInfo = fixtureVaultActive
    ? (fixtureDetailsById.get(item.id) ?? { protected: false, fields: [], hasTOTP: false, attachments: [] })
    : JSON.parse(openVault.fields(item.id));
  const information = {
    ...rawInfo,
    fields: Array.isArray(rawInfo?.fields) ? rawInfo.fields : [],
    attachments: Array.isArray(rawInfo?.attachments) ? rawInfo.attachments : [],
  };
  const detailGeneration = lockGeneration;
  const revealFieldValue = (fieldId, password) => {
    if (fixtureVaultActive) {
      return information.fields.find((f) => f.id === fieldId)?.value ?? "";
    }
    return openVault.reveal(item.id, fieldId, password);
  };
  const readTotpCode = (now, password) => {
    if (fixtureVaultActive) {
      return { code: "482910", period: 30 };
    }
    return JSON.parse(openVault.code(item.id, BigInt(now), password));
  };

  const header = add(detail, "div", "");
  header.className = "detail-header";
  const headerLead = add(header, "div", "");
  headerLead.className = "detail-header-lead";
  const detailBadge = add(headerLead, "span", "");
  detailBadge.className = "vault-item-badge lg";
  detailBadge.setAttribute("aria-hidden", "true");
  const fieldUris = information.protected
    ? []
    : (information.fields || [])
        .filter((f) => !f.hidden && isHttpUrl(f.value))
        .map((f) => f.value.trim());
  renderBrandBadge(
    detailBadge,
    {
      name: item.name || "",
      host: information.protected ? "" : (item.host || ""),
      uris: [...(information.protected ? [] : (Array.isArray(item.uris) ? item.uris : [])), ...fieldUris],
    },
    webMonogramFor(item),
  );
  add(headerLead, "h2", item.name);

  if (editSession || lifecycleSession) {
    const headerActions = add(header, "div", "");
    headerActions.className = "detail-header-actions";
    if (editSession) {
      const editBtn = button(headerActions, "Edit item", () => beginEdit(item.id));
      editBtn.className = "primary-btn";
    }
    if (lifecycleSession) {
      const overflow = add(headerActions, "details", "");
      overflow.className = "detail-overflow";
      const summary = add(overflow, "summary", "");
      summary.setAttribute("aria-label", "More item actions");
      summary.title = "More item actions";
      summary.append(createIcon("more"));
      const menu = add(overflow, "div", "");
      menu.className = "detail-overflow-menu";
      menu.setAttribute("role", "menu");
      const archiveBtn = button(menu, "Archive", () => {
        overflow.open = false;
        void confirmAndChangeLifecycle(item, "active", "archive");
      });
      archiveBtn.setAttribute("role", "menuitem");
      const trashBtn = button(menu, "Move to Trash", () => {
        overflow.open = false;
        void confirmAndChangeLifecycle(item, "active", "trash");
      });
      trashBtn.className = "menu-danger";
      trashBtn.setAttribute("role", "menuitem");
    }
  }

  const meta = add(detail, "div", "");
  meta.className = "detail-meta";
  const folder = item.folderId && (fixtureVaultActive
    ? fixtureFolders.find(({ id }) => id === item.folderId)
    : (openVault ? JSON.parse(openVault.folders()) : []).find(({ id }) => id === item.folderId));
  const folderPill = add(meta, "span", folder?.name ?? (item.folderId ? "Unavailable folder" : "No folder"));
  folderPill.className = "meta-pill";
  if (item.favorite) {
    const favPill = add(meta, "span", "★ Favorite");
    favPill.className = "meta-pill meta-pill-favorite";
  }
  const itemTags = information.protected ? [] : extractItemTags(item, information.fields);
  for (const tag of itemTags) {
    const tagBtn = button(meta, "#" + tag, () => {
      search.value = "#" + tag;
      renderRows();
    });
    tagBtn.className = "tag-pill";
    tagBtn.title = "Filter by #" + tag;
  }

  resetAllHoverReveals();
  activeHoverResetters.clear();

  const appendDetailFieldRow = (card, field) => {
    const row = add(card, "div", "");
    row.className = "detail-row";
    row.dataset.fieldId = field.id || "";
    const body = add(row, "div", "");
    body.className = "detail-row-body";
    const labelEl = add(body, "span", field.label);
    labelEl.className = "detail-row-label";

    const isPasswordField = /password/i.test(field.label) || field.id === "password";
    const isNotesField = !field.hidden && (field.id === "notes" || /^notes$/i.test(field.label));
    const isUrlField = !field.hidden && isHttpUrl(field.value);
    let text;
    let strengthMeter;
    let rawToggleBtn;
    if (isNotesField) {
      const mdBox = add(body, "div", "");
      mdBox.className = "md-preview";
      renderSafeMarkdownNodes(mdBox, field.value || "");
      const rawBox = add(body, "span", field.value || "");
      rawBox.className = "detail-row-value mono";
      rawBox.hidden = true;
      text = mdBox;
      let showingRaw = false;
      rawToggleBtn = {
        attach(actionsEl) {
          const group = document.createElement("div");
          group.className = "notes-mode-toggle";
          group.setAttribute("role", "group");
          group.setAttribute("aria-label", "Notes view mode");
          const previewBtn = button(group, "Preview", (e) => {
            e.stopPropagation();
            if (!showingRaw) return;
            showingRaw = false;
            mdBox.hidden = false;
            rawBox.hidden = true;
            previewBtn.classList.add("is-active");
            previewBtn.setAttribute("aria-pressed", "true");
            rawBtn.classList.remove("is-active");
            rawBtn.setAttribute("aria-pressed", "false");
          });
          previewBtn.className = "notes-mode-btn is-active";
          previewBtn.setAttribute("aria-pressed", "true");
          const rawBtn = button(group, "Raw", (e) => {
            e.stopPropagation();
            if (showingRaw) return;
            showingRaw = true;
            mdBox.hidden = true;
            rawBox.hidden = false;
            rawBtn.classList.add("is-active");
            rawBtn.setAttribute("aria-pressed", "true");
            previewBtn.classList.remove("is-active");
            previewBtn.setAttribute("aria-pressed", "false");
          });
          rawBtn.className = "notes-mode-btn";
          rawBtn.setAttribute("aria-pressed", "false");
          actionsEl.append(group);
        },
      };
    } else if (isUrlField) {
      text = add(body, "span", field.value);
      text.className = "detail-row-value field-link";
    } else {
      text = add(body, "span", field.hidden ? "••••••••••••" : field.value);
      text.className = field.hidden
        ? "detail-row-value mono masked"
        : (isPasswordField ? "detail-row-value mono" : "detail-row-value");
    }
    if (field.hidden && isPasswordField) {
      strengthMeter = createStrengthMeter();
      body.append(strengthMeter);
    }

    const actions = add(row, "div", "");
    actions.className = "detail-row-actions";
    if (rawToggleBtn) rawToggleBtn.attach(actions);

    let hoverTimer;
    let hideTimer;
    let copiedTimer;
    let hoverRevealed = false;
    let pinnedRevealed = false;
    let knownLongSecret = isLongOrMultilineSecret(field);

    const renderRevealedSecret = (secret) => {
      text.classList.remove("masked");
      if (isPasswordField) {
        renderColoredText(text, secret);
        updateStrengthMeter(strengthMeter, secret);
      } else {
        text.textContent = secret;
      }
    };

    const maskSecret = () => {
      clearTimeout(hoverTimer);
      hoverTimer = undefined;
      clearTimeout(hideTimer);
      hideTimer = undefined;
      hoverRevealed = false;
      pinnedRevealed = false;
      if (field.hidden) {
        text.textContent = "••••••••••••";
        text.classList.add("masked");
        if (strengthMeter) strengthMeter.hidden = true;
      }
    };

    const resetHoverOnly = () => {
      clearTimeout(hoverTimer);
      hoverTimer = undefined;
      if (hoverRevealed && !pinnedRevealed && field.hidden) {
        hoverRevealed = false;
        text.textContent = "••••••••••••";
        text.classList.add("masked");
        if (strengthMeter) strengthMeter.hidden = true;
      }
    };

    if (field.hidden) {
      activeHoverResetters.add(maskSecret);
    }

    const togglePinnedReveal = async () => {
      if (!field.hidden) return;
      clearTimeout(hoverTimer);
      hoverTimer = undefined;
      if (pinnedRevealed) {
        maskSecret();
        return;
      }
      await disclose(item.id, information.protected, (password) => {
        const secret = revealFieldValue(field.id, password);
        pinnedRevealed = true;
        hoverRevealed = false;
        renderRevealedSecret(secret);
        clearTimeout(hideTimer);
        hideTimer = setTimeout(() => {
          if (text.isConnected) maskSecret();
        }, 15_000);
      });
    };

    const defaultCueText = (field.hidden && information.protected)
      ? `🔒 ${t("item.cueVerifyToCopy")}`
      : t("item.cueClickToCopy");

    let copyControl = null;
    if (isUrlField) {
      const openBtn = iconButton(actions, "external-link", t("item.contextOpenUrl"), (e) => {
        e.stopPropagation();
        window.open(field.value.trim(), "_blank", "noopener,noreferrer");
      }, t("item.contextOpenUrl"));
      openBtn.classList.add("detail-row-link-btn");
    }

    const showCopiedCue = () => {
      if (!copyControl) return;
      row.classList.add("is-copied");
      copyControl.setCopied(true);
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => {
        row.classList.remove("is-copied");
        copyControl.setCopied(false);
      }, COPIED_CUE_MS);
    };

    const triggerCopy = () => {
      copyItemValue(
        item.id,
        information.protected,
        row,
        (password) => revealFieldValue(field.id, password),
        () => { if (!information.protected) showCopiedCue(); },
      );
    };

    if (!isNotesField) {
      row.classList.add("is-copyable");
      copyControl = createRowCopyButton(`${t("common.copy")} ${field.label}`, defaultCueText, triggerCopy);
      actions.append(copyControl.btn);
    }

    if (!isNotesField) {
      row.addEventListener("pointerenter", () => {
        if (!field.hidden) return;
        clearTimeout(hoverTimer);
        if (!shouldRevealSecretOnHover({
          hidden: field.hidden,
          protectedItem: information.protected,
          revealOnHover,
          isLongSecret: knownLongSecret,
          pinnedRevealed,
        })) return;
        hoverTimer = setTimeout(() => {
          if ((!openVault && !fixtureVaultActive) || !row.isConnected || detailGeneration !== lockGeneration) return;
          if (!shouldRevealSecretOnHover({
            hidden: field.hidden,
            protectedItem: information.protected,
            revealOnHover,
            isLongSecret: knownLongSecret,
            pinnedRevealed,
          })) return;
          try {
            const secret = revealFieldValue(field.id, "");
            if (isLongOrMultilineSecret(field, secret)) {
              knownLongSecret = true;
              return;
            }
            hoverRevealed = true;
            renderRevealedSecret(secret);
          } catch {}
        }, HOVER_REVEAL_DELAY_MS);
      });

      row.addEventListener("pointerleave", () => {
        resetHoverOnly();
      });

      row.addEventListener("click", (e) => {
        if (e.target.closest("button, a")) return;
        triggerCopy();
      });

      if (field.hidden) {
        row.tabIndex = 0;
        row.addEventListener("keydown", (e) => {
          if (e.key === "Enter" && e.shiftKey) {
            e.preventDefault();
            e.stopPropagation();
            void togglePinnedReveal();
          }
        });
      }
    }

    row.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      const menuItems = [
        { label: `${t("common.copy")} ${field.label}`, action: triggerCopy },
      ];
      if (field.hidden) {
        menuItems.push({
          label: pinnedRevealed ? t("item.contextHide") : t("item.contextReveal"),
          action: () => { void togglePinnedReveal(); },
        });
      }
      if (!isNotesField) {
        menuItems.push({
          label: t("item.contextLargeType"),
          action: async () => {
            if (!field.hidden) {
              openLargeType(field.label, field.value);
              return;
            }
            await disclose(item.id, information.protected, (password) => {
              const secret = revealFieldValue(field.id, password);
              openLargeType(field.label, secret);
            });
          },
        });
      }
      if (isUrlField) {
        menuItems.push({
          label: t("item.contextOpenUrl"),
          action: () => window.open(field.value.trim(), "_blank", "noopener,noreferrer"),
        });
      }
      showRowContextMenu(e.clientX, e.clientY, menuItems);
    });
  };

  const { primaryFields, secondaryFields } = partitionDetailFields(information.fields);

  // Pin Top-3 Credentials Card: 1. Username -> 2. Password -> 3. One-Time Code (live OTP)
  if (primaryFields.length || information.hasTOTP) {
    const primaryCard = add(detail, "div", "");
    primaryCard.className = "detail-card detail-card-primary";
    for (const field of primaryFields) {
      appendDetailFieldRow(primaryCard, field);
    }

    if (information.hasTOTP) {
      const totpRow = add(primaryCard, "div", "");
      totpRow.className = "totp-row";
      const totpMain = add(totpRow, "div", "");
      totpMain.className = "totp-main";

      const ringWrap = add(totpMain, "div", "");
      ringWrap.className = "totp-ring-wrap";
      const ringSvg = document.createElementNS(SVG_NS, "svg");
      ringSvg.setAttribute("class", "totp-ring");
      ringSvg.setAttribute("viewBox", "0 0 36 36");
      ringSvg.setAttribute("aria-hidden", "true");
      const track = document.createElementNS(SVG_NS, "circle");
      track.setAttribute("class", "totp-ring-track");
      track.setAttribute("cx", "18");
      track.setAttribute("cy", "18");
      track.setAttribute("r", String(TOTP_RING_RADIUS));
      const progress = document.createElementNS(SVG_NS, "circle");
      progress.setAttribute("class", "totp-ring-progress");
      progress.setAttribute("cx", "18");
      progress.setAttribute("cy", "18");
      progress.setAttribute("r", String(TOTP_RING_RADIUS));
      progress.setAttribute("stroke-dasharray", TOTP_RING_CIRCUMFERENCE.toFixed(2));
      progress.setAttribute("stroke-dashoffset", TOTP_RING_CIRCUMFERENCE.toFixed(2));
      ringSvg.append(track, progress);
      ringWrap.append(ringSvg);

      const countdown = add(ringWrap, "span", "");
      countdown.className = "totp-countdown";

      const codeGroup = add(totpMain, "div", "");
      codeGroup.className = "totp-code-group";
      const totpLabel = add(codeGroup, "span", "One-Time Code");
      totpLabel.className = "detail-row-label";
      const code = add(codeGroup, "output", information.protected ? "••• •••" : "");
      code.className = "verification-code";

      const totpActions = add(totpRow, "div", "");
      totpActions.className = "detail-row-actions";

      totpRow.className = "totp-row is-copyable";

      let totpUnlocked = !information.protected;
      const totpTooltip = information.protected ? `🔒 ${t("item.cueVerifyToCopy")}` : t("item.cueClickToCopy");
      let totpCopiedTimer;

      let totpTimer;
      const startTotpLoop = (password) => {
        totpUnlocked = true;
        totpCopyControl.btn.title = t("item.cueClickToCopy");
        clearInterval(totpTimer);
        let currentWindow = -1;
        let period = 30;
        const tick = () => {
          if ((!openVault && !fixtureVaultActive) || !code.isConnected || detailGeneration !== lockGeneration) {
            clearInterval(totpTimer);
            return;
          }
          const now = Math.floor(Date.now() / 1000);
          const nextWindow = Math.floor(now / period);
          if (nextWindow !== currentWindow) {
            try {
              const result = readTotpCode(now, password);
              period = Number(result.period) > 0 ? Number(result.period) : 30;
              currentWindow = Math.floor(now / period);
              code.textContent = formatTotpCode(result.code);
            } catch {
              clearInterval(totpTimer);
              return;
            }
          }
          const remaining = period - (now % period);
          const offset = TOTP_RING_CIRCUMFERENCE * (1 - remaining / period);
          progress.setAttribute("stroke-dashoffset", offset.toFixed(2));
          countdown.textContent = `${remaining}s`;
          totpRow.classList.toggle("totp-urgent", remaining <= 5);
        };
        tick();
        totpTimer = setInterval(tick, 1000);
      };

      const triggerTotpCopy = () => {
        copyItemValue(
          item.id,
          information.protected,
          code,
          (password) => {
            if (information.protected && !totpUnlocked) startTotpLoop(password);
            return readTotpCode(Math.floor(Date.now() / 1000), password).code;
          },
          () => {
            if (!information.protected) {
              totpRow.classList.add("is-copied");
              totpCopyControl.setCopied(true);
              clearTimeout(totpCopiedTimer);
              totpCopiedTimer = setTimeout(() => {
                totpRow.classList.remove("is-copied");
                totpCopyControl.setCopied(false);
              }, COPIED_CUE_MS);
            }
          },
        );
      };

      const totpCopyControl = createRowCopyButton(`${t("common.copy")} One-Time Code`, totpTooltip, triggerTotpCopy);
      totpActions.append(totpCopyControl.btn);

      if (!information.protected) {
        startTotpLoop("");
      }

      totpRow.addEventListener("click", (e) => {
        if (e.target.closest("button, a")) return;
        triggerTotpCopy();
      });
      totpRow.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        const menuItems = [
          { label: `${t("common.copy")} One-Time Code`, action: triggerTotpCopy },
        ];
        if (information.protected && !totpUnlocked) {
          menuItems.push({
            label: t("item.contextReveal"),
            action: async () => {
              await disclose(item.id, information.protected, (password) => {
                startTotpLoop(password);
              });
            },
          });
        }
        menuItems.push({
          label: t("item.contextLargeType"),
          action: async () => {
            await disclose(item.id, information.protected, (password) => {
              const result = JSON.parse(openVault.code(item.id, BigInt(Math.floor(Date.now() / 1000)), password));
              openLargeType("One-Time Code", result.code);
            });
          },
        });
        showRowContextMenu(e.clientX, e.clientY, menuItems);
      });
    }
  }

  // Secondary details (Website, Notes, Custom fields, Card/Identity fields) below Top-3
  if (secondaryFields.length) {
    const secondaryCard = add(detail, "div", "");
    secondaryCard.className = "detail-card";
    for (const field of secondaryFields) {
      appendDetailFieldRow(secondaryCard, field);
    }
  }

  const passkeys = Array.isArray(information.passkeys)
    ? information.passkeys
    : (Array.isArray(information.fido2Credentials)
      ? information.fido2Credentials
      : (Array.isArray(item.passkeys)
        ? item.passkeys
        : (Array.isArray(item.fido2Credentials) ? item.fido2Credentials : [])));
  if (passkeys.length) {
    const passkeySection = add(detail, "section", "");
    passkeySection.className = "detail-passkeys";
    passkeySection.setAttribute("aria-label", "Passkeys");
    add(passkeySection, "h3", "Passkeys");
    const passkeyCard = add(passkeySection, "div", "");
    passkeyCard.className = "detail-card";
    for (const [index, passkey] of passkeys.entries()) {
      const row = add(passkeyCard, "div", "");
      row.className = "detail-row";
      const body = add(row, "div", "");
      body.className = "detail-row-body";
      if (information.protected) {
        const labelEl = add(body, "span", "Protected passkey" + (passkeys.length > 1 ? " " + (index + 1) : ""));
        labelEl.className = "detail-row-label";
        const valueEl = add(body, "span", "••••••••••••");
        valueEl.className = "detail-row-value mono masked";
      } else {
        const rpId = String(passkey?.rpId ?? passkey?.RpId ?? passkey?.rpName ?? passkey?.RpName ?? "").trim();
        const rpName = String(passkey?.rpName ?? passkey?.RpName ?? "").trim();
        const userName = String(passkey?.userName ?? passkey?.UserName ?? "").trim();
        const userDisplayName = String(passkey?.userDisplayName ?? passkey?.UserDisplayName ?? "").trim();
        const creationRaw = String(passkey?.creationDate ?? passkey?.CreationDate ?? "").trim();
        const accountText = userDisplayName && userName && userDisplayName !== userName
          ? `${userDisplayName} (${userName})`
          : (userDisplayName || userName || "Passkey credential");
        const heading = rpId && rpName && rpName.toLowerCase() !== rpId.toLowerCase()
          ? `${rpId} · ${rpName}`
          : (rpId || rpName || "Passkey");
        const labelEl = add(body, "span", heading);
        labelEl.className = "detail-row-label";
        const valueEl = add(body, "span", accountText);
        valueEl.className = "detail-row-value";
        if (creationRaw) {
          const parsedDate = Date.parse(creationRaw);
          const dateLabel = Number.isFinite(parsedDate)
            ? new Date(parsedDate).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })
            : creationRaw;
          const dateEl = add(body, "span", `Created ${dateLabel}`);
          dateEl.className = "detail-row-meta";
        }
      }
      const actions = add(row, "div", "");
      actions.className = "detail-row-actions";
      if (!information.protected) {
        const discoverableRaw = passkey?.discoverable ?? passkey?.Discoverable;
        if (discoverableRaw === true || String(discoverableRaw).toLowerCase() === "true") {
          const discBadge = add(actions, "span", "Discoverable");
          discBadge.className = "meta-pill";
        }
      }
      const badge = add(actions, "span", "Read-only");
      badge.className = "meta-pill";
    }
  }

  const attachments = information.attachments;
  const canWriteAttachments = Boolean(
    attachmentWriter && openVault && typeof openVault.attachment_writable === "function" && openVault.attachment_writable(item.id),
  );
  if (attachments.length || canWriteAttachments) {
    const panel = add(detail, "section", "");
    panel.className = "attachments";
    panel.setAttribute("aria-label", "Attachments");
    add(panel, "h3", "Attachments");
    for (const [index, attachment] of attachments.entries()) {
      const group = add(panel, "div", "");
      group.className = "attachment-row";
      group.dataset.attachmentId = attachment.id;
      const label = information.protected
        ? "protected attachment" + (attachments.length > 1 ? " " + (index + 1) : "")
        : attachmentFilename(attachment.name);
      button(group, "Download " + label, () => downloadAttachment(item.id, attachment, information.protected));
      if (canWriteAttachments) {
        button(group, "Remove " + label, () => changeAttachment({ item: item.id, remove: attachment.id }));
      }
    }
    if (canWriteAttachments) {
      const picker = add(panel, "input", "");
      picker.type = "file";
      picker.hidden = true;
      picker.setAttribute("aria-label", "Attachment file");
      button(panel, "Add attachment", () => { if (!request && !attachmentRecovery) picker.click(); else showAttachmentRecovery(); });
      picker.addEventListener("change", () => {
        const file = picker.files?.[0];
        picker.value = "";
        if (file) void changeAttachment({ item: item.id, file });
      });
    }
  }
  const error = add(detail, "p", "");
  error.setAttribute("role", "status");
}

function renderAttachmentRecovery(message = "", busy = false) {
  recoveryPanel.hidden = !attachmentRecovery && !message;
  recoveryRetry.hidden = recoveryDiscard.hidden = !attachmentRecovery;
  recoveryRetry.disabled = recoveryDiscard.disabled = busy;
  recoveryDiscard.textContent = "Discard recovery";
  recoveryStatus.textContent = message || (attachmentRecovery ? "An attachment change is ready to retry." : "");
}

function showAttachmentRecovery() {
  if (!attachmentRecovery || request) return;
  renderAttachmentRecovery("Retry or discard the pending attachment change first.");
  recoveryRetry.focus();
}

function checkedAttachmentRevision(value, id, session) {
  const cipher = wire(value, "cipher");
  const revision = wire(value, "revision");
  if (wire(cipher, "id") !== id || wire(value, "userKeyId") !== session.keyID ||
      typeof revision !== "string" || !/^[a-f0-9]{64}$/.test(revision)) {
    throw Error("The item's attachment revision could not be verified.");
  }
  const attachments = wire(cipher, "attachments");
  if (!Array.isArray(attachments)) throw Error("The attachment list could not be verified.");
  const ids = attachments.map((entry) => wire(entry, "id"));
  if (ids.some((key) => typeof key !== "string" || !attachmentID.test(key)) || new Set(ids).size !== ids.length) {
    throw Error("The attachment list could not be verified.");
  }
  return { revision, cipher, attachments };
}

async function prepareAttachmentChange(draft, session, confirmation, pending, alive) {
  const { item, file, remove } = draft;
  const base = checkedAttachmentRevision(await call("attachment-revision", pending.signal, { ...session, item }), item, session);
  if (!alive()) return;
  const cipher = JSON.stringify(base.cipher);
  openVault.check_attachment_revision(item, cipher, remove);
  const operation = crypto.randomUUID();
  const request = { revision: base.revision, encryptedByKeyId: session.keyID, operation };
  const plan = { format: 1, origin: location.origin, account: session.account, item, request };
  let data = null;
  if (file) {
    const plaintext = new Uint8Array(await file.arrayBuffer());
    let sealed;
    try {
      if (!alive()) return;
      if (plaintext.length !== file.size) throw Error("The selected file size changed.");
      sealed = confirmation.seal_file(cipher, file.name, plaintext);
    } finally {
      plaintext.fill(0);
    }
    try {
      const encrypted = sealed.bytes();
      data = new Blob([encrypted], { type: "application/octet-stream" });
      plan.upload = { ...JSON.parse(sealed.metadata()), sha256: await attachmentDigest(encrypted) };
    } finally {
      sealed.free();
    }
  } else {
    plan.remove = remove;
  }
  if (!alive()) return;
  const record = { id: operation, sealed: confirmation.seal_plan(JSON.stringify(plan)), data };
  await retainAttachmentRecovery(session.scope, record);
  return record;
}

async function submitAttachmentChange(record, session, confirmation, pending, alive) {
  const plan = JSON.parse(confirmation.open_plan(record.sealed));
  if (plan.format !== 1 || plan.origin !== location.origin || plan.account !== session.account ||
      typeof plan.item !== "string" || !uuid.test(plan.item) || plan.request?.operation !== record.id ||
      typeof record.id !== "string" || !uuid.test(record.id) || plan.request.encryptedByKeyId !== session.keyID ||
      typeof plan.request.revision !== "string" || !/^[a-f0-9]{64}$/.test(plan.request.revision) ||
      Boolean(plan.upload) === Boolean(plan.remove)) {
    throw Error("This recovery record belongs to a different vault or account key.");
  }
  const options = { ...session, item: plan.item };
  let response;
  if (plan.upload) {
    if (!(record.data instanceof Blob) || record.data.size < 65 || record.data.size > attachmentLimit ||
        await attachmentDigest(await record.data.arrayBuffer()) !== plan.upload.sha256) {
      throw Error("The encrypted recovery file could not be verified.");
    }
    if (!alive()) return;
    const body = new FormData();
    body.append("metadata", JSON.stringify({
      request: plan.request, fileName: plan.upload.fileName, key: plan.upload.key, sha256: plan.upload.sha256,
    }));
    body.append("data", record.data, "sealed.bin");
    response = await call("attachment-upload", pending.signal, { ...options, body });
  } else {
    if (record.data !== null || typeof plan.remove !== "string" || !attachmentID.test(plan.remove)) {
      throw Error("The recovery record could not be verified.");
    }
    response = await call("attachment-remove", pending.signal, {
      ...options, attachment: plan.remove, body: JSON.stringify(plan.request),
    });
  }
  if (!alive()) return;
  const result = checkedAttachmentRevision(response, plan.item, session);
  const changedID = wire(response, "attachmentId");
  const changed = result.attachments.find((entry) => wire(entry, "id") === changedID);
  if (result.revision === plan.request.revision || typeof changedID !== "string" || !attachmentID.test(changedID) ||
      (plan.upload ? !changed || wire(changed, "fileName") !== plan.upload.fileName ||
        wire(changed, "key") !== plan.upload.key || wire(changed, "size") !== String(record.data.size)
        : changedID !== plan.remove || changed)) throw Error("The server’s attachment receipt could not be verified.");
  const snapshot = normalizeSync(await call("sync", pending.signal), session.email, session.wrapped);
  if (!alive()) return;
  if (snapshot.keyID !== session.keyID || snapshot.account !== session.account || snapshot.stamp !== session.stamp) {
    lock();
    status.textContent = "Vault security settings changed. Sign in again.";
    return;
  }
  openVault.refresh(JSON.stringify(snapshot));
  updateVaultProjection();
  await clearAttachmentRecovery(session.scope, record.id);
  if (!alive()) return;
  const remaining = await readAttachmentRecovery(session.scope);
  if (!alive()) return;
  attachmentRecovery = remaining;
  renderAttachmentRecovery();
  selected = plan.item;
  const updated = renderRows();
  if (updated) renderDetail(updated);
  else {
    detail.replaceChildren();
    add(detail, "p", "Select a vault item.");
  }
  add(detail, "p", plan.upload ? "Attachment uploaded." : "Attachment removed.").setAttribute("role", "status");
}

async function changeAttachment(draft) {
  const session = attachmentWriter;
  if (!session || !openVault || request) return;
  if (draft && attachmentRecovery) { showAttachmentRecovery(); return; }
  if (!draft && !attachmentRecovery) return;
  if (draft?.file && draft.file.size > attachmentLimit - 64) {
    renderAttachmentRecovery("Choose a file that fits the 16 MiB encrypted attachment limit.");
    return;
  }
  const password = await promptForPassword(draft?.file ? "Upload the selected file to this item." :
    draft ? "Remove this attachment from the item." : "Confirm the pending attachment change.");
  if (password === undefined || attachmentWriter !== session || request || (draft && selected !== draft.item)) return;
  const pending = new AbortController();
  request = pending;
  const alive = () => request === pending && attachmentWriter === session && openVault;
  let confirmation;
  let submitted = false;
  try {
    confirmation = openVault.confirm_attachment_write(password);
    renderAttachmentRecovery("Saving attachment change…", true);
    const record = draft ? await prepareAttachmentChange(draft, session, confirmation, pending, alive) : attachmentRecovery;
    if (!alive() || !record) return;
    attachmentRecovery = record;
    submitted = true;
    await submitAttachmentChange(record, session, confirmation, pending, alive);
  } catch (error) {
    if (!alive()) return;
    if (draft && !submitted) {
      // Another tab may have retained a plan while this one was preparing its file.
      try {
        const recovery = await readAttachmentRecovery(session.scope);
        if (!alive()) return;
        attachmentRecovery = recovery;
      } catch {}
    }
    if (!alive()) return;
    const message = submitted
      ? error.status === 409
        ? "The attachment state changed. Sign in again to check the vault before discarding recovery."
        : "The attachment change could not be confirmed. Retry the encrypted operation."
      : attachmentRecovery && draft ? "Retry or discard the pending attachment change first."
      : error instanceof Error && (error.name !== "ConstraintError") ? error.message : "The attachment change could not be prepared.";
    renderAttachmentRecovery(message);
  } finally {
    confirmation?.free();
    if (request === pending) {
      request = undefined;
      recoveryRetry.disabled = recoveryDiscard.disabled = false;
    }
  }
}

recoveryRetry.addEventListener("click", () => void changeAttachment());
recoveryDiscard.addEventListener("click", async () => {
  if (request || !attachmentWriter || !attachmentRecovery) return;
  if (recoveryDiscard.textContent !== "Confirm discard") {
    recoveryStatus.textContent = "Discard this browser’s recovery data? A change already saved to the vault will remain.";
    recoveryDiscard.textContent = "Confirm discard";
    return;
  }
  const session = attachmentWriter;
  const pending = new AbortController();
  request = pending;
  try {
    await clearAttachmentRecovery(session.scope, attachmentRecovery.id);
    const remaining = await readAttachmentRecovery(session.scope);
    if (attachmentWriter !== session) return;
    attachmentRecovery = remaining;
    renderAttachmentRecovery();
  } catch {
    if (attachmentWriter === session) renderAttachmentRecovery("The recovery record could not be discarded.");
  } finally {
    if (request === pending) request = undefined;
  }
});

const lifecycleStates = new Set(["active", "archived", "trash"]);

function attachmentFilename(name) {
  return typeof name === "string" && name.trim() && !name.startsWith(".") &&
    new TextEncoder().encode(name).length <= 255 && !/[\/\\:\p{Cc}\p{Cf}]/u.test(name) ? name : "Attachment";
}

async function encryptedAttachment(raw, id, attachment, sourceOrigin, signal) {
  const path = "/attachments/" + id.toLowerCase() + "/" + attachment.id + "?token=";
  const prefix = sourceOrigin + path;
  if (typeof raw !== "string" || raw.length > 4096 || !raw.startsWith(prefix) ||
      !/^[A-Za-z0-9._-]+$/.test(raw.slice(prefix.length))) throw Error("The attachment download address could not be verified.");
  const size = attachment.encryptedSize;
  const response = await fetch(location.origin + path + raw.slice(prefix.length),
    { credentials: "omit", cache: "no-store", redirect: "error", signal });
  if (response.status !== 200 || !response.body || Number(response.headers.get("content-length")) > size) {
    throw Error("The attachment could not be read.");
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(size);
  let offset = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.length > size - offset) {
        await reader.cancel();
        throw Error("The attachment size changed.");
      }
      bytes.set(value, offset);
      offset += value.length;
    }
    if (offset !== size) throw Error("The attachment size changed.");
    return bytes;
  } finally {
    reader.releaseLock();
  }
}

async function downloadAttachment(id, attachment, protectedItem) {
  if (request || !openVault || !attachmentSession) return;
  const generation = lockGeneration;
  const password = protectedItem ? await promptForPassword() : "";
  if (password === undefined || generation !== lockGeneration || selected !== id ||
      !openVault || !attachmentSession || request) return;
  const feedback = detail.querySelector('[role="status"]');
  const pending = new AbortController();
  request = pending;
  const stillOpen = () => generation === lockGeneration && selected === id && openVault && request === pending;
  let prepared;
  let plaintext;
  try {
    const size = attachment.encryptedSize;
    if (!Number.isInteger(size) || size < 1 || size > attachmentLimit) throw Error("This attachment is unavailable.");
    prepared = openVault.prepare_attachment(id, attachment.id, password);
    const record = JSON.parse(prepared.expected_record());
    feedback.textContent = "Downloading attachment…";
    const fresh = await call("attachment-metadata", pending.signal, {
      item: id, attachment: attachment.id,
    });
    if (!stillOpen()) return;
    if (["id", "key", "size", "fileName"].some((field) => wire(record, field) !== wire(fresh, field))) {
      throw Error("The attachment changed. Sign in again to refresh the vault.");
    }
    const encrypted = await encryptedAttachment(wire(fresh, "url"), id, attachment, attachmentSession.sourceOrigin,
      pending.signal);
    if (!stillOpen()) return;
    plaintext = prepared.open(encrypted);
    const url = URL.createObjectURL(new Blob([plaintext], { type: "application/octet-stream" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = attachmentFilename(prepared.filename());
    try { link.click(); } finally { setTimeout(() => URL.revokeObjectURL(url), 0); }
    feedback.textContent = "Attachment downloaded.";
  } catch (error) {
    if (stillOpen()) feedback.textContent = error.message === "The master password did not match." ? error.message :
      "The attachment could not be downloaded.";
  } finally {
    plaintext?.fill(0);
    prepared?.free();
    if (request === pending) request = undefined;
  }
}

function renderLifecycle() {
  if (!openVault || !lifecycleSession) return;
  selected = undefined;
  renderRows();
  detail.replaceChildren();
  add(detail, "h2", "Archive & Trash");
  const items = JSON.parse(openVault.inactive_summaries());
  for (const [state, title] of [["archived", "Archive"], ["trash", "Trash"]]) {
    add(detail, "h3", title);
    const group = add(detail, "ul", "");
    group.className = "lifecycle-list";
    for (const item of items.filter((entry) => entry.state === state)) {
      const row = add(group, "li", "");
      row.className = "lifecycle-row";
      add(row, "span", item.name);
      const actions = add(row, "span", "");
      actions.className = "detail-row-actions";
      if (state === "archived") {
        button(actions, "Unarchive", () => changeLifecycle(item, state, "unarchive"));
        button(actions, "Move to Trash", () => void confirmAndChangeLifecycle(item, state, "trash"));
      } else {
        button(actions, "Restore", () => changeLifecycle(item, state, "restore"));
      }
    }
    if (!group.children.length) add(group, "li", "Empty");
  }
  add(detail, "p", "").setAttribute("role", "status");
}

manageLifecycle.addEventListener("click", () => { if (!request) renderLifecycle(); });

function validateLifecycle(data, id, keyID) {
  if (wire(data, "id") !== id || wire(data, "userKeyId") !== keyID ||
      typeof data.revision !== "string" || !/^[a-f0-9]{64}$/.test(data.revision) ||
      !lifecycleStates.has(data.state)) throw Error("The server returned an invalid item revision.");
  return data;
}

async function changeLifecycle(item, expected, action) {
  if (request || !lifecycleSession || editor.open || verification.open) return;
  const generation = lockGeneration;
  const session = lifecycleSession;
  const target = selected;
  const password = await promptForPassword();
  if (password === undefined || generation !== lockGeneration || target !== selected || request) return;
  const pending = new AbortController();
  const stillOpen = () => generation === lockGeneration;
  const options = { item: item.id };
  const feedback = detail.querySelector('[role="status"]');
  request = pending;
  feedback.textContent = "Updating item…";
  let prepared;
  let committed = false;
  try {
    const read = async () => validateLifecycle(await call("get-lifecycle", pending.signal, options), item.id, session.keyID);
    const baseline = await read();
    if (!stillOpen()) return;
    if (baseline.state !== expected) throw Error("The item changed. Sign in again to update it.");
    prepared = openVault.prepare_lifecycle(item.id, expected, password);
    const accepts = (row) => row && row.revision !== baseline.revision &&
      (action === "restore" ? row.state !== "trash" : row.state === ({archive: "archived", unarchive: "active", trash: "trash"})[action]);
    let result;
    try {
      result = validateLifecycle(await call("save-lifecycle", pending.signal, {
        ...options, body: JSON.stringify({revision: baseline.revision, userKeyId: session.keyID, action}),
      }), item.id, session.keyID);
    } catch (error) {
      if (error.status === 409 || error.status === 401 || [404, 405, 501].includes(error.status)) throw error;
    }
    if (!stillOpen()) return;
    if (!accepts(result)) {
      try { result = await read(); } catch { /* The original mutation is never replayed. */ }
      if (!stillOpen()) return;
      if (!accepts(result)) throw Error("The change could not be confirmed. Sign in again to check the item.");
    }
    committed = true;
    const data = normalizeSync(await call("sync", pending.signal), session.email, session.wrapped);
    if (!stillOpen()) return;
    if (data.keyID !== session.keyID || data.account !== session.account || data.stamp !== session.stamp) {
      throw Error("Vault security settings changed.");
    }
    openVault.apply_lifecycle(prepared, JSON.stringify(data));
    updateVaultProjection();
    renderLifecycle();
    detail.querySelector('[role="status"]').textContent = "Item updated.";
  } catch (error) {
    if (!stillOpen()) return;
    if (committed || error.status === 401) {
      lock();
      status.textContent = committed ? "The item was updated. Sign in again to refresh the vault." : "Sign in again to change this item.";
    } else {
      feedback.textContent = error.status === 409 ? "The item changed. Sign in again to update it."
        : [404, 405, 501].includes(error.status) ? "This server does not offer Archive and Trash for the item." : error.message;
    }
  } finally {
    prepared?.free();
    if (request === pending) request = undefined;
  }
}

function validateEdit(data, id) {
  if (!data || typeof data.revision !== "string" || !/^[a-f0-9]{64}$/.test(data.revision) ||
      wire(data, "userKeyId") !== editSession?.keyID || wire(data.cipher, "id") !== id) {
    throw Error("The server returned an invalid item revision.");
  }
  return data;
}

const EXTENDED_EDIT_FIELDS = {
  login: [
    ["username", "Username"],
    ["website", "Website URL"],
    ["totp", "Authenticator Key (TOTP)"],
  ],
  card: [
    ["card.cardholderName", "Cardholder Name"],
    ["card.brand", "Brand"],
    ["card.number", "Card Number"],
    ["card.expMonth", "Expiration Month"],
    ["card.expYear", "Expiration Year"],
    ["card.code", "Security Code"],
  ],
  identity: [
    ["identity.firstName", "First Name"],
    ["identity.lastName", "Last Name"],
    ["identity.email", "Email"],
    ["identity.phone", "Phone"],
    ["identity.company", "Company"],
  ],
};

async function beginEdit(id) {
  if (request || !editSession || editor.open || verification.open) return;
  const generation = lockGeneration;
  const password = await promptForPassword();
  if (password === undefined || !openVault || !editSession || generation !== lockGeneration || selected !== id || request) return;
  const proofTime = performance.now();
  const pending = new AbortController();
  request = pending;
  const error = detail.querySelector('[role="status"]');
  error.textContent = "Opening editor…";
  try {
    let base;
    let standardMode = !editSession.conditional;
    if (!standardMode) {
      try {
        base = validateEdit(await call("get-edit", pending.signal, { ...editSession, item: id }), id);
      } catch (patchedErr) {
        if ([400, 403, 404, 405, 422, 501].includes(patchedErr.status)) {
          standardMode = true;
        } else {
          throw patchedErr;
        }
      }
    }
    if (standardMode) {
      const stockCipher = await call("standard-get", pending.signal, { ...editSession, item: id });
      if (!stockCipher || wire(stockCipher, "id") !== id) {
        throw Error("The server returned an invalid item.");
      }
      base = {
        cipher: stockCipher,
        revision: wire(stockCipher, "revisionDate") || "",
        metadataEdit: true,
        editReceipt: false,
      };
    }
    if (generation !== lockGeneration || selected !== id) return;
    const metadata = standardMode || wire(base, "metadataEdit") === true;
    const cipherType = wire(base.cipher, "type");
    const login = wire(base.cipher, "login");
    const encryptedPassword = login ? wire(login, "password") : null;
    const passwordChange = standardMode
      ? cipherType === 1
      : (editSession.passwordChange && wire(base, "editReceipt") === true &&
        cipherType === 1 && typeof encryptedPassword === "string" && encryptedPassword.startsWith("2."));
    const prepared = openVault.prepare_edit(id, JSON.stringify(base.cipher), password);
    const original = JSON.parse(prepared.draft());
    const originalTags = extractItemTags(original, [{ id: "notes", value: original.notes ?? "" }]);
    editDraft = {
      prepared,
      id,
      revision: base.revision,
      baseCipher: base.cipher,
      standardMode,
      cipherType,
      original,
      originalTags,
      metadata,
      passwordChange,
      proofTime,
      consumed: false,
    };
    editField.add(new Option("Tags (#tag)", "tags"));
    if (passwordChange) editField.add(new Option("Password", "password"));
    if (standardMode) {
      const extra = cipherType === 1 ? EXTENDED_EDIT_FIELDS.login
        : cipherType === 3 ? EXTENDED_EDIT_FIELDS.card
        : cipherType === 4 ? EXTENDED_EDIT_FIELDS.identity
        : [];
      for (const [key, label] of extra) {
        editField.add(new Option(label, key));
      }
    }
    if (metadata) {
      editField.add(new Option("Favorite", "favorite"));
      editField.add(new Option("Folder", "folderId"));
      editFolder.add(new Option("No folder", ""));
      for (const folder of JSON.parse(openVault.folders())) {
        if (typeof folder.name === "string" && typeof folder.id === "string" && uuid.test(folder.id)) {
          editFolder.add(new Option(folder.name, folder.id));
        }
      }
      editFavorite.value = String(original.favorite === true);
      if (original.folderId && !Array.from(editFolder.options).some(({ value }) => value === original.folderId)) {
        const unavailable = new Option("Unavailable folder", original.folderId);
        unavailable.disabled = true;
        editFolder.add(unavailable);
      }
      editFolder.value = original.folderId ?? "";
    }
    editField.value = "name";
    editName.value = original.name;
    editNotes.value = original.notes ?? "";
    editText.value = "";
    editStatus.textContent = "";
    editor.showModal();
    error.textContent = "";
  } catch (failure) {
    if (generation !== lockGeneration || selected !== id) return;
    error.textContent = failure.status === 404 || failure.status === 405 || failure.status === 501
      ? "This server does not support editing this item."
      : failure.status === 401 ? "Sign in again to edit this item." : failure.message;
  } finally {
    if (request === pending) request = undefined;
    updateEditorControls();
  }
}

function closeEditor() {
  const draft = editDraft;
  editDraft = undefined;
  draft?.prepared.free();
  editForm.reset();
  resetPasswordToggle(editPassword, editPasswordToggle, "Show new password");
  for (const opt of Array.from(editField.options)) {
    if (opt.value !== "name" && opt.value !== "notes") opt.remove();
  }
  editFolder.replaceChildren();
  editStatus.textContent = "";
  if (editor.open) editor.close();
}

function isExtendedTextField(field) {
  return field === "tags" || field === "username" || field === "website" || field === "totp" ||
    field.startsWith("card.") || field.startsWith("identity.");
}

function editedValue(draft) {
  const field = editField.value;
  if (field === "password" && draft.passwordChange) {
    const value = editPassword.value;
    return value && new TextEncoder().encode(value).length <= 4096 ? { field: "changePassword", value } : undefined;
  }
  if (field === "favorite" && draft.metadata) {
    const value = editFavorite.value === "true";
    return value !== draft.original.favorite ? { field, value } : undefined;
  }
  if (field === "folderId" && draft.metadata) {
    const target = editFolder.selectedOptions[0];
    if (!target || target.disabled || target.value === (draft.original.folderId ?? "")) return undefined;
    return target.value ? { field: "moveFolder", value: target.value } : { field: "removeFolder" };
  }
  if (field === "tags") {
    const nextTags = editText.value.split(/[\s,;]+/).map(normalizeTag).filter(Boolean);
    const updatedNotes = upsertTagsInNotes(draft.original.notes ?? "", nextTags);
    if (updatedNotes === (draft.original.notes ?? "")) return undefined;
    return updatedNotes ? { field: "notes", value: updatedNotes } : { field: "clearNotes" };
  }
  if (draft.standardMode && isExtendedTextField(field)) {
    const value = editText.value.trim();
    if (field === "website" && !value) return { field: "clearWebsite" };
    if (field === "totp" && !value) return { field: "clearTotp" };
    if (!value) return undefined;
    return { field, value };
  }
  if (field !== "name" && field !== "notes") return undefined;
  const value = field === "name" ? editName.value.trim() : editNotes.value;
  const length = new TextEncoder().encode(value).length;
  if (value === (draft.original[field] ?? "") || length > (field === "name" ? 256 : 8192) ||
      (field === "name" && !value)) return undefined;
  return field === "notes" && !value ? { field: "clearNotes" } : { field, value };
}

function updateEditorControls() {
  const field = editField.value;
  const extendedText = isExtendedTextField(field);
  document.querySelector("#edit-name-label").hidden = field !== "name";
  document.querySelector("#edit-notes-label").hidden = field !== "notes";
  document.querySelector("#edit-password-label").hidden = field !== "password";
  document.querySelector("#edit-favorite-label").hidden = field !== "favorite";
  document.querySelector("#edit-folder-label").hidden = field !== "folderId";
  if (editTextLabel) {
    editTextLabel.hidden = !extendedText;
    if (extendedText && editTextTitle) {
      const selectedOption = editField.selectedOptions[0];
      editTextTitle.textContent = field === "tags"
        ? "Tags (space or comma separated, e.g. #work #finance)"
        : (selectedOption?.textContent || field);
    }
  }
  editSave.disabled = request !== undefined || !editDraft || editDraft.consumed || !editedValue(editDraft);
  editClose.disabled = request !== undefined;
}

editField.addEventListener("change", () => {
  if (!editDraft) return;
  if (editField.value === "tags") {
    editText.value = (editDraft.originalTags || []).map((t) => "#" + t).join(" ");
  } else if (isExtendedTextField(editField.value)) {
    editText.value = "";
  }
  updateEditorControls();
});

editClose.addEventListener("click", closeEditor);
editor.addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!request) closeEditor();
});
editForm.addEventListener("input", () => {
  if (editField.value !== "password") editPassword.value = "";
  updateEditorControls();
});
editForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const draft = editDraft;
  if (!draft || draft.consumed || !editSession || request) return;
  const change = editedValue(draft);
  if (!change) return;
  const passwordChange = change.field === "changePassword";
  if (passwordChange) {
    editPassword.value = "";
    if (!draft.standardMode && performance.now() - draft.proofTime >= 120_000) {
      editStatus.textContent = "Reopen the editor and verify your master password again.";
      updateEditorControls();
      return;
    }
  }
  const generation = lockGeneration;
  const pending = new AbortController();
  const session = editSession;
  request = pending;
  draft.consumed = true;
  updateEditorControls();
  editStatus.textContent = "Saving…";
  const options = { ...session, item: draft.id };
  const stillOpen = () => generation === lockGeneration && editDraft === draft;
  try {
    let encrypted;
    try {
      encrypted = JSON.parse(draft.prepared.encrypt(JSON.stringify(change)));
    } finally {
      if (passwordChange) change.value = "";
    }
    let savedCipher;
    if (draft.standardMode) {
      const putPayload = applyStandardCipherEdit(draft.baseCipher, encrypted);
      try {
        savedCipher = await call("standard-put", pending.signal, { ...options, body: JSON.stringify(putPayload) });
      } catch (error) {
        if (error.status === 409 || error.status === 428) throw Error("The item changed. Close this editor and reopen the item before saving.");
        if (error.status === 401) throw Error("Sign in again to edit this item.");
        throw Error("Vaultwarden could not save the edited item.");
      }
      if (!stillOpen()) return;
      if (!savedCipher || wire(savedCipher, "id") !== draft.id) {
        throw Error("The save could not be confirmed. Check the item before trying again.");
      }
    } else {
      const confirms = (data) => {
        const saved = validateEdit(data, draft.id);
        if (passwordChange) {
          return saved.revision !== draft.revision && wire(wire(saved.cipher, "login"), "password") === encrypted.value;
        }
        const field = { clearNotes: "notes", moveFolder: "folderId", removeFolder: "folderId" }[encrypted.field] ?? encrypted.field;
        return saved.revision !== draft.revision && wire(saved.cipher, field) === (encrypted.value ?? null);
      };
      const body = { revision: draft.revision, encryptedByKeyId: session.keyID, change: encrypted };
      if (passwordChange) body.operation = crypto.randomUUID();
      const serialized = JSON.stringify(body);
      const save = () => call("save-edit", pending.signal, { ...options, body: serialized });
      let saved;
      try {
        try {
          saved = await save();
        } catch (error) {
          if (!passwordChange || !stillOpen() || pending.signal.aborted ||
              !(error instanceof TypeError || [502, 503, 504].includes(error.status))) throw error;
          saved = await save();
        }
      } catch (error) {
        if (error.status === 409) throw Error("The item changed. Close this editor and reopen the item before saving.");
        if (error.status === 401) throw Error("Sign in again to edit this item.");
        if ([404, 405, 501].includes(error.status)) throw Error("This server does not offer conditional editing for the item.");
      }
      if (!stillOpen()) return;
      let confirmed = false;
      try { confirmed = confirms(saved); } catch { /* Read once to reconcile an uncertain response. */ }
      if (!confirmed) {
        try {
          saved = await call("get-edit", pending.signal, options);
          if (stillOpen()) confirmed = confirms(saved);
        } catch { /* Leave the original draft visible for inspection. */ }
      }
      if (!stillOpen()) return;
      if (!confirmed) throw Error("The save could not be confirmed. Check the item before trying again.");
      savedCipher = saved.cipher;
    }
    try {
      openVault.apply_edit(draft.prepared, JSON.stringify(savedCipher));
    } catch {
      throw Error("The edit was saved. Sign in again to display the item.");
    }
    updateVaultProjection();
    closeEditor();
    const updated = renderRows();
    if (updated) renderDetail(updated);
  } catch (error) {
    if (stillOpen()) editStatus.textContent = error.message;
  } finally {
    if (request === pending) request = undefined;
    updateEditorControls();
  }
});

async function disclose(id, protectedItem, run) {
  const generation = lockGeneration;
  const password = protectedItem ? await promptForPassword() : "";
  if (password === undefined || (!openVault && !fixtureVaultActive) || generation !== lockGeneration || selected !== id) return;
  try {
    run(password);
  } catch {
    detail.querySelector('[role="status"]').textContent = "The value could not be disclosed.";
  }
}

function copyItemValue(id, protectedItem, scope, readValue, onCopied) {
  if ((!openVault && !fixtureVaultActive) || request || selected !== id || !scope.isConnected) return;
  const generation = lockGeneration;
  const isCurrent = () => (openVault || fixtureVaultActive) && !request && generation === lockGeneration && selected === id && scope.isConnected;
  const copy = async (password) => {
    if (!isCurrent()) return;
    const feedback = detail.querySelector('[role="status"]');
    let value;
    try {
      value = readValue(password);
    } catch {
      feedback.textContent = "The value could not be disclosed.";
      return;
    }
    let copiedOk = false;
    let message = "Copied.";
    try {
      await navigator.clipboard.writeText(value);
      copiedOk = true;
      scheduleClipboardClear(value);
      showCopyToast();
    } catch { message = "Couldn’t copy. Try again or use Show to select the value."; }
    if (isCurrent()) {
      feedback.textContent = message;
      if (copiedOk && typeof onCopied === "function") onCopied();
    }
  };
  if (protectedItem) void promptForPassword("Copy this value to the clipboard.", copy);
  else void copy("");
}

function promptForPassword(reason = "", onConfirm) {
  if (verification.open) return Promise.resolve(undefined);
  proof.value = "";
  verification.returnValue = "cancel";
  verificationReason.textContent = reason;
  verificationReason.hidden = !reason;
  const form = proof.form;
  const submit = (event) => {
    if (verification.open && event.submitter?.value === "verify" && proof.value) onConfirm(proof.value);
  };
  const hidLogin = !login.hidden;
  if (hidLogin) login.hidden = true;
  return new Promise((resolve) => {
    // Clipboard access stays in the confirmation gesture, including in WebKit.
    if (onConfirm) form.addEventListener("submit", submit);
    verification.addEventListener("close", () => {
      if (onConfirm) form.removeEventListener("submit", submit);
      const password = !onConfirm && verification.returnValue === "verify" ? proof.value : undefined;
      proof.value = "";
      verificationReason.hidden = true;
      verificationReason.textContent = "";
      if (hidLogin && !openVault) login.hidden = false;
      resolve(password);
    }, { once: true });
    verification.showModal();
  });
}

search.addEventListener("input", renderRows);
folderFilter.addEventListener("change", () => {
  renderSidebarFolders();
  renderRows();
});
for (const filter of [kindFilter, favoritesFilter]) filter.addEventListener("change", renderRows);

function mapImportErrorCode(code) {
  switch (String(code || "").trim()) {
    case "empty_input": return t("import.errorEmpty");
    case "encrypted_export_unsupported": return t("import.errorEncryptedUnsupported");
    case "unsupported_format": return t("import.errorUnsupported");
    default: return t("import.failed", { message: String(code || "unknown error") });
  }
}

let importSelectionGen = 0;

function clearPendingImport() {
  importSelectionGen += 1;
  if (pendingImportBytes instanceof Uint8Array) {
    pendingImportBytes.fill(0);
  }
  pendingImportBytes = null;
  pendingImportPreview = null;
  if (importForm) importForm.reset();
  if (importFileName) {
    importFileName.textContent = "";
    importFileName.hidden = true;
  }
  if (importPreviewPanel) importPreviewPanel.hidden = true;
  if (importSampleList) importSampleList.replaceChildren();
  if (importTypeBreakdown) importTypeBreakdown.replaceChildren();
  if (importWarningsList) importWarningsList.replaceChildren();
  if (importWarningsPanel) {
    importWarningsPanel.open = false;
    importWarningsPanel.hidden = true;
  }
  if (importStatus) importStatus.textContent = "";
  if (importConfirm) {
    importConfirm.disabled = true;
    importConfirm.textContent = t("import.title");
  }
}

function closeImportDialog(force = false) {
  if (importBusy && !force) return;
  if (force) importBusy = false;
  clearPendingImport();
  if (importDialog?.open) importDialog.close();
}

function openImportDialog() {
  if (!openVault || !importDialog || importDialog.open) return;
  if (!localVaultState && !createSession) return;
  if (typeof openVault.import_preview !== "function") return;
  clearPendingImport();
  importDialog.showModal();
  importFormatSelect?.focus();
}

function updateImportConfirmLabel() {
  if (!importConfirm || !pendingImportPreview) return;
  const skip = importDuplicateStrategy?.value !== "keep";
  const total = Number(pendingImportPreview.counts?.total || 0);
  const dups = Number(pendingImportPreview.duplicateCount || 0);
  const toImport = skip ? Math.max(0, total - dups) : total;
  importConfirm.textContent = t("import.buttonCount", { count: toImport });
  importConfirm.disabled = importBusy || toImport === 0;
}

function renderImportPreview(preview) {
  pendingImportPreview = preview;
  if (!importPreviewPanel) return;
  importPreviewPanel.hidden = false;
  if (importDetectedFormat) importDetectedFormat.textContent = preview.format || "";
  if (importStatTotal) importStatTotal.textContent = String(preview.counts?.total ?? 0);
  if (importStatFolders) importStatFolders.textContent = String(preview.folderCount ?? 0);
  if (importStatDuplicates) importStatDuplicates.textContent = String(preview.duplicateCount ?? 0);
  if (importStatSkipped) importStatSkipped.textContent = String(preview.skippedCount ?? 0);

  if (importTypeBreakdown) {
    importTypeBreakdown.replaceChildren();
    const counts = preview.counts || {};
    const pairs = [
      [t("vault.typeLogin"), counts.login || 0],
      [t("vault.typeNote"), counts.note || 0],
      [t("vault.typeCard"), counts.card || 0],
      [t("vault.typeIdentity"), counts.identity || 0],
      ["SSH", counts.sshKey || 0],
    ];
    for (const [label, count] of pairs) {
      if (count > 0) {
        const chip = add(importTypeBreakdown, "span", `${label}: ${count}`);
        chip.className = "import-type-chip";
      }
    }
  }

  if (importSampleList) {
    importSampleList.replaceChildren();
    const samples = Array.isArray(preview.sampleItems) ? preview.sampleItems : [];
    for (const row of samples.slice(0, 50)) {
      const li = add(importSampleList, "li", "");
      li.className = "import-sample-row";
      const meta = add(li, "div", "");
      meta.className = "import-sample-meta";
      const nameSpan = add(meta, "span", row.name || "Untitled");
      nameSpan.className = "import-sample-name";
      if (row.subtitle) {
        const subSpan = add(meta, "span", row.subtitle);
        subSpan.className = "import-sample-sub";
      }
      if (row.isDuplicate) {
        const dup = add(li, "span", t("import.statDuplicates"));
        dup.className = "import-dup-tag";
      }
    }
    importSampleList.hidden = samples.length === 0;
  }

  const warnings = Array.isArray(preview.warnings) ? preview.warnings : [];
  if (importWarningsPanel && importWarningsSummary && importWarningsList) {
    importWarningsList.replaceChildren();
    if (warnings.length > 0) {
      importWarningsPanel.hidden = false;
      importWarningsSummary.textContent = t("import.warningsCount", { count: warnings.length });
      for (const w of warnings.slice(0, 100)) {
        const prefix = w.line ? `#${w.line} · ` : "";
        add(importWarningsList, "li", `${prefix}${w.message || w.code}`);
      }
    } else {
      importWarningsPanel.hidden = true;
    }
  }

  if ((preview.counts?.total ?? 0) === 0) {
    if (importStatus) importStatus.textContent = t("import.errorNoItems");
  } else if (importStatus) {
    importStatus.textContent = "";
  }
  updateImportConfirmLabel();
}

function runImportPreviewOnBuffer() {
  if (!openVault || !(pendingImportBytes instanceof Uint8Array) || pendingImportBytes.length === 0) {
    return;
  }
  const format = importFormatSelect?.value || "auto";
  try {
    const rawPreview = openVault.import_preview(pendingImportBytes, format);
    const preview = JSON.parse(rawPreview);
    renderImportPreview(preview);
  } catch (err) {
    pendingImportPreview = null;
    if (importPreviewPanel) importPreviewPanel.hidden = true;
    if (importConfirm) importConfirm.disabled = true;
    if (importStatus) importStatus.textContent = mapImportErrorCode(err?.message || err);
  }
}

async function handleImportFileSelected(file) {
  const generation = lockGeneration;
  if (!file || !openVault) return;
  if (pendingImportBytes instanceof Uint8Array) {
    pendingImportBytes.fill(0);
    pendingImportBytes = null;
  }
  pendingImportPreview = null;
  if (importPreviewPanel) importPreviewPanel.hidden = true;
  if (importConfirm) importConfirm.disabled = true;

  if (file.size === 0) {
    if (importStatus) importStatus.textContent = t("import.errorEmpty");
    return;
  }
  if (file.size > MAX_IMPORT_BYTES) {
    if (importStatus) importStatus.textContent = t("import.failed", { message: "64 MB limit exceeded" });
    return;
  }
  if (importFileName) {
    importFileName.textContent = file.name;
    importFileName.hidden = false;
  }
  const readGen = ++importSelectionGen;
  if (importStatus) importStatus.textContent = "";
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    if (generation !== lockGeneration || readGen !== importSelectionGen || !openVault || !importDialog?.open) {
      buf.fill(0);
      return;
    }
    pendingImportBytes = buf;
    runImportPreviewOnBuffer();
  } catch (err) {
    if (generation === lockGeneration && readGen === importSelectionGen && importStatus) {
      importStatus.textContent = t("import.failed", { message: err?.message || "read error" });
    }
  }
}

function toCanonicalServerCipherPostBody(wireCipher, folderIdMap) {
  const mappedFolderId =
    typeof wireCipher.folderId === "string" && folderIdMap.has(wireCipher.folderId)
      ? folderIdMap.get(wireCipher.folderId)
      : (wireCipher.folderId ?? null);
  const body = {
    type: wireCipher.type,
    name: wireCipher.name,
    notes: wireCipher.notes ?? null,
    folderId: mappedFolderId,
    favorite: Boolean(wireCipher.favorite),
    reprompt: Number(wireCipher.reprompt || 0),
    organizationId: null,
    collectionIds: [],
    fields: Array.isArray(wireCipher.fields) ? wireCipher.fields : [],
  };
  if (wireCipher.type === 1 && wireCipher.login) body.login = wireCipher.login;
  else if (wireCipher.type === 2) body.secureNote = wireCipher.secureNote ?? { type: 0 };
  else if (wireCipher.type === 3 && wireCipher.card) body.card = wireCipher.card;
  else if (wireCipher.type === 4 && wireCipher.identity) body.identity = wireCipher.identity;
  else if (wireCipher.type === 5 && wireCipher.sshKey) body.sshKey = wireCipher.sshKey;
  return body;
}

async function reconcileServerVaultAfterImport(generation) {
  if (generation !== lockGeneration || !openVault || !vaultSession) return false;
  const session = vaultSession;
  const controller = new AbortController();
  request = controller;
  try {
    const { data, authorization } = await syncWithRenewal(session, controller.signal);
    if (generation !== lockGeneration || !openVault || vaultSession !== session) return false;
    const snapshot = normalizeSync(data, session.email, session.wrapped);
    if (snapshot.keyID !== session.keyID || snapshot.account !== session.account || snapshot.stamp !== session.stamp) {
      lock();
      return false;
    }
    if (authorization) session.authorization = authorization;
    openVault.refresh(JSON.stringify(snapshot));
    updateVaultProjection();
    resetFilters();
    renderRows();
    return true;
  } finally {
    if (request === controller) request = undefined;
  }
}

async function commitWebImport(event) {
  event.preventDefault();
  if (importBusy || !openVault || !(pendingImportBytes instanceof Uint8Array)) return;
  const generation = lockGeneration;
  const format = importFormatSelect?.value || "auto";
  const skipDuplicates = importDuplicateStrategy?.value !== "keep";
  importBusy = true;
  if (importConfirm) importConfirm.disabled = true;
  if (importClose) importClose.disabled = true;
  if (importStatus) importStatus.textContent = t("import.importing");

  let serverImported = 0;
  let serverFoldersCreated = 0;
  try {
    const batch = JSON.parse(openVault.prepare_import(pendingImportBytes, format, skipDuplicates));
    if (generation !== lockGeneration || !openVault) return;

    const foldersToCreate = Array.isArray(batch.foldersToCreate) ? batch.foldersToCreate : [];
    const ciphersToCreate = Array.isArray(batch.ciphersToCreate) ? batch.ciphersToCreate : [];
    const duplicatesSkipped = Number(batch.duplicatesSkipped || 0);

    if (localVaultState) {
      const localStateRef = localVaultState;
      const openVaultRef = openVault;
      const importWritten = await enqueueLocalVaultWrite(async () => {
        if (generation !== lockGeneration || !openVault || openVault !== openVaultRef || localVaultState !== localStateRef) {
          return null;
        }
        const nowIso = new Date().toISOString();
        const folderIdMap = new Map();
        const createdFolders = [];
        for (const f of foldersToCreate) {
          const realId = crypto.randomUUID().toLowerCase();
          folderIdMap.set(f.tempId, realId);
          createdFolders.push({ id: realId, name: f.name });
        }
        const createdCiphers = ciphersToCreate.map((c) => ({
          ...c,
          id: crypto.randomUUID().toLowerCase(),
          folderId: c.folderId && folderIdMap.has(c.folderId) ? folderIdMap.get(c.folderId) : (c.folderId ?? null),
          organizationId: null,
          edit: true,
          viewPassword: true,
          archivedDate: null,
          deletedDate: null,
          creationDate: nowIso,
          revisionDate: nowIso,
          permissions: { delete: true, restore: true },
        }));

        const nextPayload = {
          ...localStateRef.payload,
          folders: [...(localStateRef.payload.folders ?? []), ...createdFolders],
          ciphers: [...(localStateRef.payload.ciphers ?? []), ...createdCiphers],
        };

        // Seal first and enforce the 32 MB limit against the FINAL sealed envelope bytes BEFORE persisting or publishing.
        const sealed = await sealLocalVaultEnvelope({
          payload: nextPayload,
          envelopeKeyBytes: localStateRef.envelopeKeyBytes,
          kdf: localStateRef.kdf,
          rawSaltB64: localStateRef.rawSaltB64,
          hasKeyfile: localStateRef.hasKeyfile,
        });
        if (generation !== lockGeneration || !openVault || openVault !== openVaultRef || localVaultState !== localStateRef) {
          return null;
        }
        if (sealed.byteLength > MAX_LOCAL_VAULT_BYTES) {
          throw Error("Vault size exceeds 32 MB local vault limit.");
        }

        const savedHandle = await persistLocalVaultBytes(sealed, localStateRef.fileName, localStateRef.fileHandle);
        if (generation !== lockGeneration || !openVault || openVault !== openVaultRef || localVaultState !== localStateRef) {
          return null;
        }
        if (savedHandle) localStateRef.fileHandle = savedHandle;

        // Publish staged payload only after envelope size validation & persistence succeed.
        localStateRef.payload = nextPayload;
        localStateRef.dirty = !savedHandle;
        return { imported: createdCiphers.length, folders: createdFolders.length };
      });
      if (!importWritten) return;
      openVault.refresh(JSON.stringify({
        ciphers: localStateRef.payload.ciphers,
        folders: localStateRef.payload.folders,
      }));
      updateVaultProjection();
      resetFilters();
      renderRows();

      syncStatus.textContent = t("import.doneSummary", {
        imported: importWritten.imported,
        folders: importWritten.folders,
        skipped: duplicatesSkipped,
      });
      importBusy = false;
      closeImportDialog(true);
      return;
    }

    if (!createSession || createSession.local || !vaultSession) {
      throw Error("Server vault is read-only.");
    }
    const session = createSession;
    const folderIdMap = new Map();
    for (let i = 0; i < foldersToCreate.length; i += 1) {
      if (generation !== lockGeneration || createSession !== session || !openVault) return;
      const folder = foldersToCreate[i];
      const controller = new AbortController();
      request = controller;
      try {
        const created = await call("folder-create", controller.signal, {
          ...session,
          body: JSON.stringify({ name: folder.name }),
        });
        if (!created || typeof created.id !== "string" || !created.id) {
          throw Error("Server did not return a valid folder ID.");
        }
        folderIdMap.set(folder.tempId, created.id);
        serverFoldersCreated += 1;
      } finally {
        if (request === controller) request = undefined;
      }
    }

    for (let i = 0; i < ciphersToCreate.length; i += 1) {
      if (generation !== lockGeneration || createSession !== session || !openVault) return;
      if (importStatus) {
        importStatus.textContent = `${t("import.importing")} (${i + 1}/${ciphersToCreate.length})`;
      }
      const wirePayload = toCanonicalServerCipherPostBody(ciphersToCreate[i], folderIdMap);
      const controller = new AbortController();
      request = controller;
      try {
        await call("standard-create", controller.signal, {
          ...session,
          body: JSON.stringify(wirePayload),
        });
      } finally {
        if (request === controller) request = undefined;
      }
      serverImported += 1;
    }
    if (generation !== lockGeneration || !openVault) return;
    await reconcileServerVaultAfterImport(generation);
    if (generation !== lockGeneration || !openVault) return;
    syncStatus.textContent = t("import.doneSummary", {
      imported: serverImported,
      folders: serverFoldersCreated,
      skipped: duplicatesSkipped,
    });
    importBusy = false;
    closeImportDialog(true);
  } catch (err) {
    if ((serverImported > 0 || serverFoldersCreated > 0) && generation === lockGeneration && openVault) {
      try {
        await reconcileServerVaultAfterImport(generation);
      } catch {
        // Keep original import error visible.
      }
    }
    if (generation === lockGeneration && importStatus) {
      importStatus.textContent = mapImportErrorCode(err?.message || err);
    }
  } finally {
    importBusy = false;
    if (importClose) importClose.disabled = false;
    if (pendingImportBytes instanceof Uint8Array && (!importDialog?.open || generation !== lockGeneration)) {
      pendingImportBytes.fill(0);
      pendingImportBytes = null;
    }
    updateImportConfirmLabel();
  }
}

importVaultButton?.addEventListener("click", openImportDialog);
importClose?.addEventListener("click", closeImportDialog);
importDialog?.addEventListener("cancel", (ev) => {
  if (importBusy) {
    ev.preventDefault();
    return;
  }
  clearPendingImport();
});
importFileInput?.addEventListener("change", () => {
  const file = importFileInput.files?.[0];
  if (file) void handleImportFileSelected(file);
});
importFormatSelect?.addEventListener("change", () => runImportPreviewOnBuffer());
importDuplicateStrategy?.addEventListener("change", () => updateImportConfirmLabel());
importForm?.addEventListener("submit", (event) => void commitWebImport(event));

function createFixtureVaultData(preset) {
  const workFolder = { id: "11111111-1111-4111-8111-000000000001", name: "Work" };
  const personalFolder = { id: "11111111-1111-4111-8111-000000000002", name: "Personal" };
  const isEmpty = preset === "empty";
  const items = isEmpty ? [] : [
    {
      id: "11111111-1111-4111-8111-111111111001",
      name: "GitHub",
      kind: "login",
      favorite: true,
      folderId: workFolder.id,
      reprompt: false,
      subtitle: "dev@claviger.invalid",
      host: "github.com",
      uris: ["https://github.com/login"],
      hasTotp: true,
      tags: ["dev", "sso"],
    },
    {
      id: "11111111-1111-4111-8111-111111111002",
      name: "Fastmail",
      kind: "login",
      favorite: true,
      folderId: personalFolder.id,
      reprompt: false,
      subtitle: "alex@claviger.invalid",
      host: "fastmail.com",
      uris: ["https://app.fastmail.com"],
      hasTotp: false,
      tags: ["mail"],
    },
    {
      id: "11111111-1111-4111-8111-111111111003",
      name: "Emergency Recovery Kit",
      kind: "note",
      favorite: false,
      folderId: personalFolder.id,
      reprompt: false,
      subtitle: "Secure note",
      tags: ["backup"],
    },
    {
      id: "11111111-1111-4111-8111-111111111004",
      name: "Studio Expense Card",
      kind: "card",
      favorite: false,
      folderId: workFolder.id,
      reprompt: false,
      subtitle: "Visa •••• 4242",
      tags: ["finance"],
    },
  ];
  const details = new Map();
  if (!isEmpty) {
    details.set(items[0].id, {
      protected: false,
      hasTOTP: true,
      fields: [
        { id: "username", label: "Username", value: "dev@claviger.invalid", hidden: false },
        { id: "password", label: "Password", value: "synthetic-demo-value-only", hidden: true },
        { id: "website", label: "Website", value: "https://github.com/login", hidden: false },
        { id: "notes", label: "Notes", value: "Synthetic login item for route and layout verification.", hidden: false },
      ],
    });
    details.set(items[1].id, {
      protected: false,
      hasTOTP: false,
      fields: [
        { id: "username", label: "Username", value: "alex@claviger.invalid", hidden: false },
        { id: "password", label: "Password", value: "synthetic-mail-demo-only", hidden: true },
        { id: "website", label: "Website", value: "https://app.fastmail.com", hidden: false },
      ],
    });
    details.set(items[2].id, {
      protected: false,
      hasTOTP: false,
      fields: [
        { id: "notes", label: "Notes", value: "Synthetic recovery kit note for visual inspection.\nZero real vault data is loaded.", hidden: false },
      ],
    });
    details.set(items[3].id, {
      protected: false,
      hasTOTP: false,
      fields: [
        { id: "cardholderName", label: "Cardholder name", value: "Alex Rivera", hidden: false },
        { id: "brand", label: "Brand", value: "Visa", hidden: false },
        { id: "number", label: "Card number", value: "4242424242424242", hidden: true },
        { id: "expMonth", label: "Expiration month", value: "12", hidden: false },
        { id: "expYear", label: "Expiration year", value: "2030", hidden: false },
        { id: "code", label: "Security code", value: "424", hidden: true },
      ],
    });
  }
  return {
    folders: isEmpty ? [] : [workFolder, personalFolder],
    items,
    details,
    conflict: {
      item: "GitHub · Password & Notes",
      localMeta: "Rev 42 · Local · Today 09:14",
      localValue: "Updated security key note on this device.",
      remoteMeta: "Rev 43 · Remote · Today 09:17",
      remoteValue: "Rotated recovery note on another device.",
    },
    autofill: [
      { title: "GitHub", username: "dev@claviger.invalid", domain: "github.com", badge: "Passkey · OTP" },
      { title: "Fastmail", username: "alex@claviger.invalid", domain: "fastmail.com", badge: "Login" },
    ],
  };
}

function navigateToWebRoute(route, itemId = null, { replace = false } = {}) {
  if (typeof history === "undefined" || typeof location === "undefined") return;
  const targetPath = buildWebRoutePath(route, itemId);
  if (location.pathname === targetPath) return;
  const targetUrl = `${targetPath}${location.search || ""}`;
  if (replace) history.replaceState({ route, itemId }, "", targetUrl);
  else history.pushState({ route, itemId }, "", targetUrl);
}

function applyFixtureThemeAndViewport(preset) {
  const root = document.documentElement;
  if (preset === "light") root.dataset.theme = "light";
  else if (preset === "dark") root.dataset.theme = "dark";
  else delete root.dataset.theme;
  if (preset === "narrow") root.dataset.fixtureNarrow = "true";
  else delete root.dataset.fixtureNarrow;
}

function renderFixtureSyncConflict(conflict) {
  if (!syncConflictDialog) return;
  if (syncConflictItem) syncConflictItem.textContent = conflict.item;
  if (syncConflictLocalMeta) syncConflictLocalMeta.textContent = conflict.localMeta;
  if (syncConflictLocalValue) syncConflictLocalValue.textContent = conflict.localValue;
  if (syncConflictRemoteMeta) syncConflictRemoteMeta.textContent = conflict.remoteMeta;
  if (syncConflictRemoteValue) syncConflictRemoteValue.textContent = conflict.remoteValue;
  if (!syncConflictDialog.open) syncConflictDialog.showModal();
}

function renderFixtureAutofill(data, preset) {
  if (!autofillDialog || !autofillContent) return;
  autofillContent.replaceChildren();
  if (preset === "locked") {
    add(autofillContent, "p", "Vault locked. Unlock Claviger to browse matching AutoFill credentials and passkeys.");
  } else if (preset === "empty" || !data.autofill.length) {
    add(autofillContent, "p", "No saved logins or passkeys match this site.");
  } else {
    const list = add(autofillContent, "ul", "");
    list.className = "autofill-list";
    for (const candidate of data.autofill) {
      const li = add(list, "li", "");
      li.className = "autofill-row";
      const meta = add(li, "div", "");
      meta.className = "autofill-row-meta";
      add(meta, "strong", candidate.title);
      const sub = add(meta, "span", `${candidate.username} · ${candidate.domain}`);
      sub.className = "autofill-row-sub";
      const badge = add(li, "span", candidate.badge);
      badge.className = "autofill-badge";
    }
  }
  if (!autofillDialog.open) autofillDialog.showModal();
}

function applyFixtureWebRoute(parsed) {
  if (!isWebFixtureMode() || !parsed) return;
  const data = createFixtureVaultData(parsed.fixture);
  fixtureRoutePreset = parsed.fixture;
  fixtureVaultActive = true;
  fixtureFolders = data.folders;
  fixtureDetailsById = data.details;
  summaries = data.items;
  applyFixtureThemeAndViewport(parsed.fixture);

  if (generator?.open) generator.close();
  if (securityDialog?.open) securityDialog.close();
  if (syncConflictDialog?.open) syncConflictDialog.close();
  if (autofillDialog?.open) autofillDialog.close();
  if (health?.open) health.close();
  if (creator?.open) creator.close();
  if (editor?.open) editor.close();
  if (importDialog?.open) importDialog.close();
  if (largeTypeDialog?.open) largeTypeDialog.close();
  if (verification?.open) verification.close();
  if (confirmDialog?.open) confirmDialog.close();

  const populateFolderSelect = () => {
    const options = data.folders.map(({ id, name }) => new Option(name, id));
    folderFilter.replaceChildren(new Option("All folders", ""), new Option("No folder", "none"), ...options);
    renderSidebarFolders();
  };

  if (parsed.route === "locked" || (parsed.route === "autofill" && parsed.fixture === "locked")) {
    vault.hidden = true;
    login.hidden = false;
    login.setAttribute("novalidate", "");
    if (securitySettingsButton) securitySettingsButton.hidden = true;
    lockButton.hidden = true;
    syncButton.hidden = true;
    lastAccountEmail = "fixture@claviger.invalid";
    if (lockedBanner && lockedAccountText) {
      lockedAccountText.textContent = "Vault locked · fixture@claviger.invalid";
      lockedBanner.hidden = false;
    }
    if (loginTitle) loginTitle.textContent = "Unlock your vault";
    if (parsed.route === "autofill") renderFixtureAutofill(data, "locked");
    return;
  }

  login.hidden = true;
  login.removeAttribute("novalidate");
  vault.hidden = false;
  if (securitySettingsButton) securitySettingsButton.hidden = false;
  lockButton.hidden = false;
  syncButton.hidden = true;
  populateFolderSelect();
  resetFilters();

  if (parsed.route === "item-detail" && data.items.length > 0) {
    const target = data.items.find((entry) => entry.id === parsed.itemId)
      ?? data.items.find((entry) => parsed.itemId && entry.name.toLowerCase().includes(parsed.itemId.toLowerCase()))
      ?? data.items[0];
    selected = target.id;
    renderRows();
    renderDetail(target);
  } else {
    selected = undefined;
    renderRows();
    clearItemSelection();
  }

  if (parsed.route === "generator") {
    document.querySelector("#generator-button")?.click();
    if (parsed.fixture === "empty") {
      if (generatedValue) generatedValue.value = "";
      if (generatedPreview) generatedPreview.replaceChildren();
      generatorHistory.length = 0;
      renderGeneratorHistory();
    }
  } else if (parsed.route === "settings" || parsed.route === "security") {
    if (autoLockSelect) autoLockSelect.value = String(autoLockMs);
    if (revealOnHoverCheckbox) revealOnHoverCheckbox.checked = revealOnHover;
    populateLanguageSelect(securityLanguageSelect);
    if (appVersionLabel) appVersionLabel.textContent = t("security.versionLabel", { version: APP_VERSION });
    securityDialog?.showModal();
  } else if (parsed.route === "sync-conflict") {
    if (parsed.fixture === "empty") {
      if (syncConflictItem) syncConflictItem.textContent = "No active sync conflicts";
      if (syncConflictLocalMeta) syncConflictLocalMeta.textContent = "Local · In sync";
      if (syncConflictLocalValue) syncConflictLocalValue.textContent = "No pending local changes.";
      if (syncConflictRemoteMeta) syncConflictRemoteMeta.textContent = "Remote · In sync";
      if (syncConflictRemoteValue) syncConflictRemoteValue.textContent = "No pending remote changes.";
      if (!syncConflictDialog.open) syncConflictDialog.showModal();
    } else {
      renderFixtureSyncConflict(data.conflict);
    }
  } else if (parsed.route === "autofill") {
    renderFixtureAutofill(data, parsed.fixture);
  } else if (parsed.route === "health") {
    if (healthReport) {
      healthReport.replaceChildren();
      const emptyNote = document.createElement("p");
      emptyNote.textContent = parsed.fixture === "empty"
        ? "No vault items to analyze."
        : "0 critical risks across synthetic fixture items.";
      healthReport.append(emptyNote);
    }
    health?.showModal();
  } else if (parsed.route === "item-create") {
    resetCreator();
    showCreateFields();
    creator?.showModal();
  } else if (parsed.route === "item-edit") {
    if (editName) editName.value = parsed.fixture === "empty" ? "" : (data.items[0]?.name || "GitHub");
    if (editNotes) editNotes.value = "";
    editor?.showModal();
  } else if (parsed.route === "import") {
    clearPendingImport();
    importDialog?.showModal();
  } else if (parsed.route === "large-type") {
    if (parsed.fixture === "empty") {
      largeTypeValue = "";
      largeTypeGrid?.replaceChildren();
      largeTypeDialog?.showModal();
    } else {
      openLargeType("Password", "gH9!kLm2#pQ7$zX4");
    }
  } else if (parsed.route === "verification") {
    if (verificationReason) {
      verificationReason.textContent = parsed.fixture === "empty" ? "" : "Verify master password to reveal protected credential.";
      verificationReason.hidden = parsed.fixture === "empty";
    }
    verification?.showModal();
  } else if (parsed.route === "confirm") {
    if (confirmTitle) confirmTitle.textContent = parsed.fixture === "empty" ? "No Action Selected" : "Archive Item";
    if (confirmMessage) confirmMessage.textContent = parsed.fixture === "empty" ? "Nothing pending confirmation." : "Move GitHub to Archive?";
    if (confirmAccept) confirmAccept.textContent = "Confirm";
    confirmDialog?.showModal();
  }
}

conflictKeepLocalButton?.addEventListener("click", () => {
  if (syncConflictDialog?.open) syncConflictDialog.close();
  if (fixtureVaultActive && isWebFixtureMode()) {
    syncStatus.textContent = "Resolved conflict by keeping local revision.";
    navigateToWebRoute("vault", null);
  }
});

conflictUseRemoteButton?.addEventListener("click", () => {
  if (syncConflictDialog?.open) syncConflictDialog.close();
  if (fixtureVaultActive && isWebFixtureMode()) {
    navigateToWebRoute("vault", null);
  }
});

autofillClose?.addEventListener("click", () => {
  if (autofillDialog?.open) autofillDialog.close();
  if (fixtureVaultActive && isWebFixtureMode() && fixtureRoutePreset !== "locked") {
    navigateToWebRoute("vault", null);
  }
});

securityDialog?.addEventListener("close", () => {
  if (fixtureVaultActive && isWebFixtureMode() && parseWebRoute(location.pathname, location.search)?.route === "settings") {
    navigateToWebRoute("vault", null);
  }
});

generator?.addEventListener("close", () => {
  if (fixtureVaultActive && isWebFixtureMode() && parseWebRoute(location.pathname, location.search)?.route === "generator") {
    navigateToWebRoute("vault", null);
  }
});

function bootWebRouter() {
  if (typeof location === "undefined" || typeof window === "undefined") return;
  const applyCurrent = () => {
    const parsed = parseWebRoute(location.pathname, location.search);
    if (!parsed) return;
    if (isWebFixtureMode()) {
      applyFixtureWebRoute(parsed);
    }
    // Fail-closed: when __CLAVIGER_FIXTURE_MODE__ !== true, ?fixture= is ignored and
    // unauthenticated /route/* requests remain on the real locked/sign-in form.
  };
  applyCurrent();
  if (!fixturePopstateBound) {
    fixturePopstateBound = true;
    window.addEventListener("popstate", applyCurrent);
  }
}

bootWebRouter();
