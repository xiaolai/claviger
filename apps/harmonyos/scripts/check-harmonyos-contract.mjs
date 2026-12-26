#!/usr/bin/env node
/**
 * Automated Verification Suite for Claviger HarmonyOS NEXT (API 12)
 * Verifies:
 *  1. Required JSON5/JSON manifests & structure
 *  2. deviceTypes includes phone, tablet, and 2in1
 *  3. AutoFillExtensionAbility registration in module.json5
 *  4. Required ArkTS source files & NAPI bridge exports
 *  5. Zero raw #hex color literals outside ClavigerTokens.ets
 *  6. core/ohos-napi Rust crate presence
 */
import fs from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const harmonyRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(harmonyRoot, '../..');

let passed = 0;
let failed = 0;

function check(name, condition, detail = '') {
  if (condition) {
    console.log(`  PASS  ${name}`);
    passed++;
  } else {
    console.error(`  FAIL  ${name}${detail ? `: ${detail}` : ''}`);
    failed++;
  }
}

function readText(relPath, base = harmonyRoot) {
  const full = path.join(base, relPath);
  if (!fs.existsSync(full)) return null;
  return fs.readFileSync(full, 'utf8');
}

function walkEts(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkEts(full, out);
    else if (entry.name.endsWith('.ets')) out.push(full);
  }
  return out;
}

console.log('Claviger HarmonyOS NEXT Verification Suite');
console.log('==========================================');

// 1. Required project manifests & files
const requiredFiles = [
  'build-profile.json5',
  'oh-package.json5',
  'hvigorfile.ts',
  'README.md',
  'AppScope/app.json5',
  'entry/build-profile.json5',
  'entry/oh-package.json5',
  'entry/hvigorfile.ts',
  'entry/src/main/module.json5',
  'entry/src/main/resources/base/profile/main_pages.json',
  'entry/src/main/ets/theme/ClavigerTokens.ets',
  'entry/src/main/ets/components/ClavigerComponents.ets',
  'entry/src/main/ets/model/VaultTypes.ets',
  'entry/src/main/ets/model/AppMetadata.ets',
  'entry/src/main/ets/model/BrandIconCatalogData.ets',
  'entry/src/main/ets/model/BrandIconCatalog.ets',
  'entry/src/main/ets/bridge/ClavigerCoreBridge.ets',
  'entry/src/main/ets/services/TotpService.ets',
  'entry/src/main/ets/services/TotpScannerService.ets',
  'entry/src/main/ets/services/AutoLockService.ets',
  'entry/src/main/ets/services/FoldPostureService.ets',
  'entry/src/main/ets/services/BiometricAuthService.ets',
  'entry/src/main/ets/services/PinUnlockService.ets',
  'entry/src/main/ets/entryability/EntryAbility.ets',
  'entry/src/main/ets/autofill/ClavigerAutoFillExtensionAbility.ets',
  'entry/src/main/ets/pages/Index.ets',
  'entry/src/main/ets/pages/SignInPage.ets',
  'entry/src/main/ets/pages/VaultListPage.ets',
  'entry/src/main/ets/pages/CipherDetailPage.ets',
  'entry/src/main/ets/pages/CipherEditPage.ets',
  'entry/src/main/ets/pages/SettingsPage.ets'
];

for (const rel of requiredFiles) {
  check(`File exists: ${rel}`, fs.existsSync(path.join(harmonyRoot, rel)));
}

// 2. JSON validity for strict JSON files
for (const jsonRel of [
  'AppScope/resources/base/element/string.json',
  'entry/src/main/resources/base/profile/main_pages.json',
  'entry/src/main/resources/base/element/string.json',
  'entry/src/main/resources/base/element/color.json'
]) {
  const txt = readText(jsonRel);
  let ok = false;
  try {
    if (txt) {
      JSON.parse(txt);
      ok = true;
    }
  } catch {
    ok = false;
  }
  check(`Valid JSON: ${jsonRel}`, ok);
}

// 3. module.json5 checks: deviceTypes (phone, tablet, 2in1) + AutoFillExtensionAbility
const moduleJson5 = readText('entry/src/main/module.json5') || '';
check('module.json5 declares phone deviceType', /"phone"/.test(moduleJson5));
check('module.json5 declares tablet deviceType', /"tablet"/.test(moduleJson5));
check('module.json5 declares 2in1 deviceType', /"2in1"/.test(moduleJson5));
check(
  'module.json5 registers ClavigerAutoFillExtensionAbility',
  moduleJson5.includes('ClavigerAutoFillExtensionAbility') &&
    moduleJson5.includes('"autoFill/password"')
);

// 4. build-profile.json5 targets API 12
const buildProfile = readText('build-profile.json5') || '';
check('build-profile.json5 targets compatibleSdkVersion 5.0.0(12)', buildProfile.includes('5.0.0(12)'));

// 5. NAPI Bridge exports
const bridgeText = readText('entry/src/main/ets/bridge/ClavigerCoreBridge.ets') || '';
const requiredExports = [
  'createLocalVault',
  'unlockLocalVault',
  'unlockRemoteVault',
  'listCiphers',
  'getCipher',
  'saveCipher',
  'deleteCipher',
  'generateTotp',
  'parseOtpAuthUri',
  'syncVault'
];
for (const fn of requiredExports) {
  check(`ClavigerCoreBridge exports ${fn}`, new RegExp(`export function ${fn}\\b`).test(bridgeText));
}

// 6. Zero raw #hex color literals outside ClavigerTokens.ets
const etsFiles = walkEts(path.join(harmonyRoot, 'entry/src/main/ets'));
const hexRegex = /#[0-9a-fA-F]{3,8}\b/g;
const hexViolations = [];
for (const file of etsFiles) {
  if (file.endsWith('ClavigerTokens.ets')) continue;
  const content = fs.readFileSync(file, 'utf8');
  const matches = content.match(hexRegex);
  if (matches && matches.length > 0) {
    hexViolations.push(`${path.relative(harmonyRoot, file)}: ${matches.join(', ')}`);
  }
}
check(
  'Zero raw #hex literals outside ClavigerTokens.ets',
  hexViolations.length === 0,
  hexViolations.join('; ')
);

// 7. Rust ohos-napi crate skeleton
check('core/ohos-napi/Cargo.toml exists', fs.existsSync(path.join(repoRoot, 'core/ohos-napi/Cargo.toml')));
check('core/ohos-napi/src/lib.rs exists', fs.existsSync(path.join(repoRoot, 'core/ohos-napi/src/lib.rs')));

// 8. Foldable UI, Crease Geometry, & Privacy Mode verification
const tokensText = readText('entry/src/main/ets/theme/ClavigerTokens.ets') || '';
check('ClavigerTokens exports ClavigerFoldable', /export class ClavigerFoldable\b/.test(tokensText));
check('ClavigerTokens defines creaseSafetyMargin', tokensText.includes('creaseSafetyMargin'));
check('ClavigerTokens defines minVirtualCreaseGutter', tokensText.includes('minVirtualCreaseGutter'));
check('ClavigerTokens defines thumbBarHeight', tokensText.includes('thumbBarHeight'));
check('ClavigerTokens defines totpRingSizeTabletop', tokensText.includes('totpRingSizeTabletop'));
check('ClavigerTokens defines totpRingTabletop', tokensText.includes('totpRingTabletop'));

const postureText = readText('entry/src/main/ets/services/FoldPostureService.ets') || '';
check('FoldPostureService imports @ohos.display', postureText.includes("'@ohos.display'"));
check('FoldPostureService calls getFoldStatus()', postureText.includes('getFoldStatus()'));
check('FoldPostureService calls getCurrentFoldCreaseRegion()', postureText.includes('getCurrentFoldCreaseRegion()'));
check('FoldPostureService subscribes to foldStatusChange', postureText.includes("on('foldStatusChange'"));
check(
  'FoldPostureService defines all 4 postures',
  postureText.includes("'compactCover'") &&
    postureText.includes("'bookDual'") &&
    postureText.includes("'tabletopFlex'") &&
    postureText.includes("'wideTriple'")
);
check('FoldPostureService implements Mate XT dual-hinge triple split', postureText.includes('computeMateXtTripleSplit'));

const entryAbilityText = readText('entry/src/main/ets/entryability/EntryAbility.ets') || '';
check('EntryAbility enables setWindowPrivacyMode(true)', entryAbilityText.includes('setWindowPrivacyMode(true)'));
check('EntryAbility starts foldPostureService', entryAbilityText.includes('foldPostureService.startObserving()'));

const baseStringsJson = JSON.parse(readText('entry/src/main/resources/base/element/string.json') || '{"string":[]}');
const baseStrings = Object.fromEntries((baseStringsJson.string || []).map((e) => [e.name, e.value]));

const vaultTypesText = readText('entry/src/main/ets/model/VaultTypes.ets') || '';
const settingsText = readText('entry/src/main/ets/pages/SettingsPage.ets') || '';
check('VaultSettings declares lockOnFold', vaultTypesText.includes('lockOnFold: boolean'));
check(
  'SettingsPage exposes lockOnFold toggle',
  settingsText.includes('lockOnFold') &&
    settingsText.includes("$r('app.string.settings_lock_on_fold')") &&
    baseStrings.settings_lock_on_fold === 'Lock vault when folded'
);

const vaultListText = readText('entry/src/main/ets/pages/VaultListPage.ets') || '';
check('VaultListPage uses FolderStack for tabletopFlex', vaultListText.includes('FolderStack') && vaultListText.includes('tabletopFlex'));
check('VaultListPage wires bookDual & wideTriple splits', vaultListText.includes('computeBookDualSplit') && vaultListText.includes('computeMateXtTripleSplit'));
check('VaultListPage removes list[0] auto-selection leak', !vaultListText.includes('list[0]'));

const detailText = readText('entry/src/main/ets/pages/CipherDetailPage.ets') || '';
check('CipherDetailPage integrates @ohos.pasteboard', detailText.includes("'@ohos.pasteboard'"));
check('CipherDetailPage auto-masks revealed secrets on fold', detailText.includes('STORAGE_KEY_MASK_SECRETS_SEQ') && detailText.includes('onMaskSecrets'));

// 9. Biometric Unlock (@ohos.userIAM.userAuth + HUKS) verification
const biometricText = readText('entry/src/main/ets/services/BiometricAuthService.ets') || '';
check('BiometricAuthService imports @ohos.userIAM.userAuth', biometricText.includes("'@ohos.userIAM.userAuth'"));
check('BiometricAuthService imports @ohos.security.huks', biometricText.includes("'@ohos.security.huks'"));
check(
  'BiometricAuthService uses FINGERPRINT, FACE, and ATL3',
  biometricText.includes('UserAuthType.FINGERPRINT') &&
    biometricText.includes('UserAuthType.FACE') &&
    biometricText.includes('AuthTrustLevel.ATL3')
);
check(
  'BiometricAuthService wraps/clears HUKS key',
  biometricText.includes('generateKeyItem') && biometricText.includes('deleteKeyItem')
);
check(
  'BiometricAuthService binds HUKS user-auth & storage level tags',
  biometricText.includes('HUKS_TAG_USER_AUTH_TYPE') &&
    biometricText.includes('HUKS_TAG_AUTH_STORAGE_LEVEL') &&
    biometricText.includes('HUKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL') &&
    biometricText.includes('HUKS_TAG_AUTH_TOKEN')
);
check(
  'BiometricAuthService stores no plaintext master password field',
  !biometricText.includes('wrappedPayloadJson') && biometricText.includes('wrappedBlob')
);
check(
  'BiometricAuthService fails closed on catch (returns null)',
  biometricText.includes('allowPreviewFallback: boolean = false') &&
    /catch\s*\{[\s\S]*?return null;/.test(biometricText)
);
check(
  'SettingsPage requires fresh master-password proof for biometric enroll',
  settingsText.includes('enrollBiometricKey') &&
    settingsText.includes('clearBiometricKey') &&
    !settingsText.includes("masterPassword: ''")
);
const signInText = readText('entry/src/main/ets/pages/SignInPage.ets') || '';
check(
  'SignInPage exposes Unlock with Fingerprint / Face button',
  signInText.includes("$r('app.string.signin_unlock_biometric')") &&
    baseStrings.signin_unlock_biometric === 'Unlock with Fingerprint / Face' &&
    signInText.includes('authenticateAndUnwrap')
);

// 10. Local PIN Unlock (4/6-digit + PBKDF2-SHA256 + AES-256-GCM + 5-attempt wipe)
const pinText = readText('entry/src/main/ets/services/PinUnlockService.ets') || '';
check('PinUnlockService imports @ohos.security.cryptoFramework', pinText.includes("'@ohos.security.cryptoFramework'"));
check(
  'PinUnlockService uses PBKDF2-SHA256 + AES-256-GCM wrap',
  pinText.includes("createKdf('PBKDF2|SHA256')") && pinText.includes("createCipher('AES256|GCM|NoPadding')")
);
check(
  'PinUnlockService supports 4 or 6 digit PIN length',
  pinText.includes('export type PinLength = 4 | 6') && pinText.includes('STORAGE_KEY_PIN_LENGTH')
);
check(
  'PinUnlockService enforces hard 5-attempt wipe',
  pinText.includes('export const PIN_MAX_ATTEMPTS = 5') &&
    pinText.includes('this.failedAttempts >= PIN_MAX_ATTEMPTS') &&
    pinText.includes('this.clearPin()')
);
check(
  'SettingsPage exposes Local PIN toggle & 4/6-digit selector',
  settingsText.includes("$r('app.string.settings_local_pin_unlock')") &&
    settingsText.includes("$r('app.string.settings_pin_4_digit')") &&
    settingsText.includes("$r('app.string.settings_pin_6_digit')") &&
    baseStrings.settings_local_pin_unlock.includes('Local PIN Unlock') &&
    baseStrings.settings_pin_4_digit === '4-Digit' &&
    baseStrings.settings_pin_6_digit === '6-Digit' &&
    settingsText.includes('enrollPin')
);
check(
  'SignInPage wires numeric PIN unlock pad & 5-attempt wipe fallback',
  signInText.includes('PinPadRow') &&
    signInText.includes('verifyAndUnwrap') &&
    signInText.includes('5 failed attempts')
);

// 11. Slice C Mobile UX Redesign (Icon-First SymbolGlyph, Reprompt, Delete Confirm, CSPRNG, Picker)
const componentsText = readText('entry/src/main/ets/components/ClavigerComponents.ets') || '';
check(
  'ClavigerTokens defines minTouchTarget & secret color-coding tokens',
  tokensText.includes('minTouchTarget') &&
    tokensText.includes('secretLetter') &&
    tokensText.includes('secretDigit') &&
    tokensText.includes('secretSymbol')
);
check(
  'ClavigerComponents exports SymbolIconButton, ItemBadge, RepromptDialog, ConfirmDeleteDialog, LargeTypeSheet',
  componentsText.includes('export struct SymbolIconButton') &&
    componentsText.includes('export struct ItemBadge') &&
    componentsText.includes('export struct RepromptDialog') &&
    componentsText.includes('export struct ConfirmDeleteDialog') &&
    componentsText.includes('export struct LargeTypeSheet') &&
    componentsText.includes('SymbolGlyph')
);
check(
  'ClavigerComponents integrates haptic feedback and toast on copy',
  componentsText.includes("'@ohos.vibrator'") && componentsText.includes("'@ohos.promptAction'")
);
check(
  'CipherDetailPage replaces legacy text buttons with SymbolIconButton',
  detailText.includes('SymbolIconButton') &&
    !detailText.includes("Button('Show')") &&
    !detailText.includes("Button('Hide')") &&
    !detailText.includes("Button('Copy')") &&
    !detailText.includes("Button('Back')") &&
    !detailText.includes("Button('Edit')") &&
    !detailText.includes("Button('Delete')")
);
check(
  'CipherDetailPage enforces reprompt master-password gate and delete confirmation dialog',
  detailText.includes('RepromptDialog') &&
    detailText.includes('runWithRepromptGuard') &&
    detailText.includes('ConfirmDeleteDialog') &&
    detailText.includes('showDeleteConfirm')
);
check(
  'CipherDetailPage renders Notes, Card, Identity, and Large Type details',
  detailText.includes("$r('app.string.detail_card_details')") &&
    detailText.includes("$r('app.string.detail_identity_details')") &&
    detailText.includes("$r('app.string.detail_notes')") &&
    baseStrings.detail_card_details === 'Card Details' &&
    baseStrings.detail_identity_details === 'Identity Details' &&
    baseStrings.detail_notes === 'Notes' &&
    detailText.includes('LargeTypeSheet')
);
check(
  'VaultListPage replaces ASCII + / gear buttons with SymbolIconButton and guards tabletop reprompt',
  !vaultListText.includes("Button('+')") &&
    !vaultListText.includes("Button('⚙')") &&
    vaultListText.includes('SymbolIconButton') &&
    vaultListText.includes('RepromptDialog')
);
const editText = readText('entry/src/main/ets/pages/CipherEditPage.ets') || '';
check(
  'CipherEditPage uses @ohos.security.cryptoFramework CSPRNG with zero Math.random()',
  editText.includes("'@ohos.security.cryptoFramework'") &&
    editText.includes('createRandom()') &&
    !editText.includes('Math.random()')
);
check(
  'CipherEditPage supports Card & Identity fields and password strength meter',
  editText.includes('CipherType.Identity') &&
    editText.includes('cardHolderName') &&
    editText.includes('PasswordStrengthBar')
);
check(
  'SignInPage wraps content in Scroll(), uses DocumentViewPicker, and removes ASCII backspace',
  signInText.includes('Scroll()') &&
    signInText.includes("'@ohos.file.picker'") &&
    signInText.includes('DocumentViewPicker') &&
    !signInText.includes("Button('⌫')")
);
check(
  'SettingsPage exposes Clipboard Auto-Clear setting',
  settingsText.includes("$r('app.string.settings_clipboard_clear')") &&
    baseStrings.settings_clipboard_clear === 'Clipboard Auto-Clear' &&
    settingsText.includes('clipboardClearSeconds')
);
const autoFillText = readText('entry/src/main/ets/autofill/ClavigerAutoFillExtensionAbility.ets') || '';
check(
  'ClavigerAutoFillExtensionAbility populates credentials via callback.onSuccess',
  autoFillText.includes('callback.onSuccess({ viewData: viewData })') && autoFillText.includes('!m.reprompt')
);

// 12. P0-2 Security & Parity Regression Suite (CSPRNG IV, RFC 6238 TOTP, autoLockMinutes, Demo Guard)
function loadArkTsModule(relPath, extraGlobals = {}) {
  const raw = readText(relPath) || '';
  const withoutImports = raw.replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, '');
  const stripped = stripTypeScriptTypes(withoutImports, { mode: 'strip' });
  const exportedNames = [];
  const cjs = stripped
    .replace(/\bexport\s+async\s+function\s+(\w+)/g, (_m, name) => {
      exportedNames.push(name);
      return `async function ${name}`;
    })
    .replace(/\bexport\s+function\s+(\w+)/g, (_m, name) => {
      exportedNames.push(name);
      return `function ${name}`;
    })
    .replace(/\bexport\s+default\s+class\s+(\w+)/g, (_m, name) => {
      exportedNames.push(name);
      return `class ${name}`;
    })
    .replace(/\bexport\s+class\s+(\w+)/g, (_m, name) => {
      exportedNames.push(name);
      return `class ${name}`;
    })
    .replace(/\bexport\s+const\s+(\w+)\s*=/g, (_m, name) => {
      exportedNames.push(name);
      return `const ${name} =`;
    });
  const exportFooter = exportedNames.map((n) => `exports.${n} = ${n};`).join('\n');
  const exportsObj = {};
  const sandbox = {
    exports: exportsObj,
    Uint8Array,
    Uint32Array,
    Math,
    Date,
    Error,
    Number,
    String,
    JSON,
    Set,
    Map,
    Promise,
    isNaN,
    setInterval,
    clearInterval,
    setTimeout,
    clearTimeout,
    ...extraGlobals
  };
  vm.runInNewContext(`${cjs}\n${exportFooter}`, sandbox, { filename: relPath });
  return exportsObj;
}

// 12a. CSPRNG IV in BiometricAuthService & zero Math.random() across all .ets files
check(
  'BiometricAuthService uses @ohos.security.cryptoFramework createRandom().generateRandomSync() for IV',
  biometricText.includes("'@ohos.security.cryptoFramework'") &&
    biometricText.includes('cryptoFramework.createRandom()') &&
    biometricText.includes('generateRandomSync(GCM_IV_BYTES)') &&
    !biometricText.includes('Math.random()')
);

const mathRandomViolations = [];
for (const file of etsFiles) {
  const content = fs.readFileSync(file, 'utf8');
  if (content.includes('Math.random(')) {
    mathRandomViolations.push(path.relative(harmonyRoot, file));
  }
}
check(
  'Zero Math.random() usage across all HarmonyOS .ets sources',
  mathRandomViolations.length === 0,
  mathRandomViolations.join(', ')
);

// 12b. RFC 6238 HMAC-SHA1 TOTP (no FNV-1a stub + live Appendix B vector verification)
const totpText = readText('entry/src/main/ets/services/TotpService.ets') || '';
check(
  'ClavigerCoreBridge replaces FNV-1a stub with RFC 6238 computeTotp',
  bridgeText.includes('computeTotp') &&
    !bridgeText.includes('2166136261') &&
    !bridgeText.includes('16777619') &&
    totpText.includes('export function hmacSha1') &&
    totpText.includes('export function computeTotp')
);

const totpMod = loadArkTsModule('entry/src/main/ets/services/TotpService.ets');
// RFC 6238 Appendix B SHA-1 secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
const rfc6238SecretBase32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const rfc6238Vectors = [
  { epoch: 59, code8: '94287082', code6: '287082' },
  { epoch: 1111111109, code8: '07081804', code6: '081804' },
  { epoch: 1111111111, code8: '14050471', code6: '050471' },
  { epoch: 1234567890, code8: '89005924', code6: '005924' },
  { epoch: 2000000000, code8: '69279037', code6: '279037' },
  { epoch: 20000000000, code8: '65353130', code6: '353130' }
];
for (const vec of rfc6238Vectors) {
  const res8 = totpMod.computeTotp(rfc6238SecretBase32, vec.epoch, 30, 8);
  const res6 = totpMod.computeTotp(rfc6238SecretBase32, vec.epoch, 30, 6);
  check(
    `RFC 6238 SHA-1 vector t=${vec.epoch} (8-digit=${vec.code8}, 6-digit=${vec.code6})`,
    res8.code === vec.code8 && res6.code === vec.code6 && res6.period === 30,
    `got 8d=${res8.code}, 6d=${res6.code}`
  );
}

// 12c. autoLockMinutes real enforcement (UIAbility onBackground/onForeground + runtime unit test)
const autoLockText = readText('entry/src/main/ets/services/AutoLockService.ets') || '';
const indexText = readText('entry/src/main/ets/pages/Index.ets') || '';
check(
  'EntryAbility wires onBackground/onForeground & idle monitor to autoLockService + lockVault',
  entryAbilityText.includes('autoLockService.initStorageDefaults()') &&
    entryAbilityText.includes('autoLockService.startIdleMonitor(') &&
    entryAbilityText.includes('autoLockService.onAppBackground()') &&
    entryAbilityText.includes('onForeground(): void') &&
    entryAbilityText.includes('autoLockService.onAppForeground(') &&
    entryAbilityText.includes('clavigerCore.lockVault()') &&
    entryAbilityText.includes('foldPostureService.requestForceLock()')
);
check(
  'Index.ets resets autoLockService activity on unlock and touch',
  indexText.includes('autoLockService.recordActivity()') && indexText.includes('.onTouch(')
);

const mockStore = new Map();
const mockAppStorage = {
  setOrCreate: (k, v) => mockStore.set(k, v),
  get: (k) => mockStore.get(k)
};
const clipboardLeaseMod = loadArkTsModule('entry/src/main/ets/services/ClipboardLeaseService.ets', {
  setTimeout,
  clearTimeout,
  Date
});
const autoLockMod = loadArkTsModule('entry/src/main/ets/services/AutoLockService.ets', {
  AppStorage: mockAppStorage,
  STORAGE_KEY_AUTO_LOCK_MIN: 'claviger_auto_lock_min',
  clipboardLeaseService: clipboardLeaseMod.clipboardLeaseService
});
check(
  'shouldAutoLock returns false before timeout and true at/after timeout',
  autoLockMod.shouldAutoLock(1000, 1000 + 4 * 60 * 1000, 5) === false &&
    autoLockMod.shouldAutoLock(1000, 1000 + 5 * 60 * 1000, 5) === true &&
    autoLockMod.shouldAutoLock(1000, 1000 + 6 * 60 * 1000, 5) === true &&
    autoLockMod.shouldAutoLock(0, 100000, 5) === false
);
mockStore.set('claviger_auto_lock_min', 5);
let lockCount = 0;
autoLockMod.autoLockService.recordActivity(1000);
autoLockMod.autoLockService.onAppBackground(1000);
const lockedEarly = autoLockMod.autoLockService.onAppForeground(true, () => { lockCount++; }, 1000 + 2 * 60 * 1000);
autoLockMod.autoLockService.onAppBackground(200000);
const lockedLate = autoLockMod.autoLockService.onAppForeground(true, () => { lockCount++; }, 200000 + 5 * 60 * 1000);
check(
  'AutoLockService enforces onBackground/onForeground transition per autoLockMinutes',
  lockedEarly === false && lockedLate === true && lockCount === 1,
  `lockedEarly=${lockedEarly}, lockedLate=${lockedLate}, lockCount=${lockCount}`
);

// 12d. Production demo fallback guard & brand hygiene
check(
  'ClavigerCoreBridge fails closed without native module unless demoFallbackEnabled is explicitly set',
  bridgeText.includes('private demoFallbackEnabled: boolean = false;') &&
    bridgeText.includes('assertDemoFallbackAllowed()') &&
    bridgeText.includes('setDemoFallbackEnabled(') &&
    !bridgeText.includes('Bitwarden')
);
check(
  'SignInPage & SettingsPage label non-production Preview Demo Mode cleanly',
  signInText.includes("$r('app.string.signin_preview_demo')") &&
    baseStrings.signin_preview_demo === 'Preview Demo Mode (No Native Core)' &&
    settingsText.includes("$r('app.string.settings_preview_demo')") &&
    baseStrings.settings_preview_demo === 'Preview Demo Mode (Non-Production)'
);

// 13. Batch C P0/P1 Regression Suite (AutoFill origin match, Immediate AutoLock, RAM wipe, Clipboard ownership)
// 13a. AutoFill strict origin matching & onSaveRequest fail-closed (P0-3)
const mockAutoFillManager = {
  AutoFillType: { PASSWORD: 1, USER_NAME: 2, EMAIL_ADDRESS: 3 }
};
const mockVaultItems = [
  {
    id: 'gh-1',
    type: 1,
    name: 'GitHub',
    username: 'caesar@claviger.dev',
    password: 'test-password',
    uris: ['https://github.com/login'],
    reprompt: false
  }
];
let autoFillUnlocked = true;
const savedAutoFillItems = [];
const autoFillMod = loadArkTsModule('entry/src/main/ets/autofill/ClavigerAutoFillExtensionAbility.ets', {
  UIExtensionAbility: class {},
  AutoFillExtensionAbility: class {},
  autoFillManager: mockAutoFillManager,
  CipherType: { Login: 1, Card: 2, SecureNote: 3, Identity: 4 },
  clavigerCore: {
    getSession: () => ({ unlocked: autoFillUnlocked }),
    listCiphers: () => mockVaultItems,
    saveCipher: (item) => {
      savedAutoFillItems.push(item);
      return item;
    }
  }
});
const autoFillAbility = new autoFillMod.ClavigerAutoFillExtensionAbility();
check(
  'AutoFill rejects empty pageUrl (never returns all vault credentials)',
  autoFillAbility.findMatchingCredentials('').length === 0 &&
    autoFillAbility.findMatchingCredentials('   ').length === 0
);
check(
  'AutoFill rejects phishing URL https://evil.com/https://github.com/login',
  autoFillAbility.findMatchingCredentials('https://evil.com/https://github.com/login').length === 0 &&
    autoFillMod.isAutoFillOriginMatch('https://evil.com/https://github.com/login', 'https://github.com/login') === false
);
check(
  'AutoFill rejects userinfo spoofing & http downgrade & cross-subdomain silent fill',
  autoFillAbility.findMatchingCredentials('https://github.com@evil.com/login').length === 0 &&
    autoFillAbility.findMatchingCredentials('http://github.com/login').length === 0 &&
    autoFillAbility.findMatchingCredentials('https://gist.github.com/login').length === 0
);
check(
  'AutoFill matches exact scheme + host origin https://github.com/settings',
  autoFillAbility.findMatchingCredentials('https://github.com/settings').length === 1 &&
    autoFillAbility.findMatchingCredentials('https://github.com/settings')[0].cipherId === 'gh-1'
);
let saveSuccessCount = 0;
let saveFailureCount = 0;
const mockUiSession = { terminateSelf: () => {} };
const saveCb = {
  onSuccess: () => { saveSuccessCount++; },
  onFailure: () => { saveFailureCount++; }
};
autoFillAbility.onSaveRequest(mockUiSession, { viewData: { pageUrl: '', pageNodeInfos: [] } }, saveCb);
autoFillUnlocked = false;
autoFillAbility.onSaveRequest(
  mockUiSession,
  {
    viewData: {
      pageUrl: 'https://github.com/login',
      pageNodeInfos: [{ autoFillType: 1, value: 'pw' }]
    }
  },
  saveCb
);
autoFillUnlocked = true;
autoFillAbility.onSaveRequest(
  mockUiSession,
  {
    viewData: {
      pageUrl: 'https://github.com/login?token=secret',
      pageNodeInfos: [
        { autoFillType: 2, value: 'caesar@claviger.dev' },
        { autoFillType: 1, value: 'new-pw' }
      ]
    }
  },
  saveCb
);
let fillSuccessCount = 0;
let fillFailureCount = 0;
const fillCb = {
  onSuccess: () => { fillSuccessCount++; },
  onFailure: () => { fillFailureCount++; }
};
autoFillAbility.onFillRequest(
  mockUiSession,
  {
    viewData: {
      pageUrl: 'https://github.com/login',
      pageNodeInfos: [
        { autoFillType: 2, value: '' },
        { autoFillType: 1, value: '' }
      ]
    }
  },
  fillCb
);
check(
  'AutoFill onSaveRequest/onFillRequest use 3-arg SDK signature, strip query strings, and fail closed',
  saveFailureCount === 2 &&
    saveSuccessCount === 1 &&
    savedAutoFillItems.length === 1 &&
    savedAutoFillItems[0].uris[0] === 'https://github.com' &&
    fillSuccessCount === 1 &&
    fillFailureCount === 0,
  `fail=${saveFailureCount}, ok=${saveSuccessCount}, saved=${savedAutoFillItems.length}, fillOk=${fillSuccessCount}`
);

// 13b. AutoLockService immediate mode (autoLockMinutes <= 0) never locks in foreground idle loop (P0-4)
check(
  'shouldAutoLock(0) returns false for foreground idle checks and true only on background transition',
  autoLockMod.shouldAutoLock(1000, 20000, 0) === false &&
    autoLockMod.shouldAutoLock(1000, 20000, 0, false) === false &&
    autoLockMod.shouldAutoLock(1000, 1001, 0, true) === true
);
mockStore.set('claviger_auto_lock_min', 0);
let immediateIdleLocks = 0;
let capturedIdleCallback = null;
const immediateAutoLockMod = loadArkTsModule('entry/src/main/ets/services/AutoLockService.ets', {
  AppStorage: mockAppStorage,
  STORAGE_KEY_AUTO_LOCK_MIN: 'claviger_auto_lock_min',
  clipboardLeaseService: clipboardLeaseMod.clipboardLeaseService,
  setInterval: (fn) => {
    capturedIdleCallback = fn;
    return 42;
  },
  clearInterval: () => {}
});
immediateAutoLockMod.autoLockService.recordActivity(1000);
immediateAutoLockMod.autoLockService.startIdleMonitor(() => true, () => { immediateIdleLocks++; });
if (capturedIdleCallback) capturedIdleCallback();
let immediateBgLocks = 0;
immediateAutoLockMod.autoLockService.onAppBackground(5000);
const lockedOnImmediateBgReturn = immediateAutoLockMod.autoLockService.onAppForeground(
  true,
  () => { immediateBgLocks++; },
  5001
);
check(
  'AutoLockService immediate mode does NOT lock on 15s foreground idle tick, DOES lock on background->foreground',
  immediateIdleLocks === 0 && lockedOnImmediateBgReturn === true && immediateBgLocks === 1,
  `idleLocks=${immediateIdleLocks}, bgReturn=${lockedOnImmediateBgReturn}, bgLocks=${immediateBgLocks}`
);

// 13c. ClavigerCoreBridge.lockVault() wipes plaintext memoryCiphers from RAM (P0-5)
const bridgeMod = loadArkTsModule('entry/src/main/ets/bridge/ClavigerCoreBridge.ets', {
  CipherType: { Login: 1, Card: 2, SecureNote: 3, Identity: 4 },
  computeTotp: totpMod.computeTotp,
  clipboardLeaseService: clipboardLeaseMod.clipboardLeaseService
});
bridgeMod.clavigerCore.setDemoFallbackEnabled(true);
bridgeMod.clavigerCore.unlockLocalVault('/tmp/test.claviger', 'master-pass');
const countBeforeLock = bridgeMod.clavigerCore.listCiphers().length;
bridgeMod.clavigerCore.lockVault();
const countAfterLock = bridgeMod.clavigerCore.listCiphers().length;
check(
  'ClavigerCoreBridge.lockVault() clears memoryCiphers and activeMasterProof',
  countBeforeLock > 0 &&
    countAfterLock === 0 &&
    bridgeMod.clavigerCore.getSession().unlocked === false &&
    bridgeMod.clavigerCore.verifyMasterPassword('master-pass') === false,
  `before=${countBeforeLock}, after=${countAfterLock}`
);

// 13d. ClavigerComponents clipboard ownership check before clearData (P1-9)
const componentsRaw = readText('entry/src/main/ets/components/ClavigerComponents.ets') || '';
const componentsLogicOnly = componentsRaw.slice(0, componentsRaw.indexOf('@Component'));
const componentsExports = {};
const componentsCjs = stripTypeScriptTypes(
  componentsLogicOnly
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, '')
    .replace(/^\s*export\s+\{[^}]*\};\s*$/gm, ''),
  { mode: 'strip' }
)
  .replace(/\bexport\s+async\s+function\s+(\w+)/g, 'async function $1')
  .replace(/\bexport\s+function\s+(\w+)/g, 'function $1');
vm.runInNewContext(
  `${componentsCjs}\nexports.clearClipboardIfUnchanged = clearClipboardIfUnchanged;`,
  {
    exports: componentsExports,
    clearClipboardIfUnchanged: clipboardLeaseMod.clearClipboardIfUnchanged,
    clipboardLeaseService: clipboardLeaseMod.clipboardLeaseService,
    Promise,
    setTimeout,
    clearTimeout
  },
  { filename: 'ClavigerComponents.ets' }
);
let clipboardText = 'super-secret-password';
let clearDataCalls = 0;
const mockPasteboard = {
  getData: async () => ({ getPrimaryText: () => clipboardText }),
  clearData: async () => {
    clearDataCalls++;
    clipboardText = '';
  }
};
const clearedWhenSame = await componentsExports.clearClipboardIfUnchanged(mockPasteboard, 'super-secret-password');
clipboardText = 'user-copied-something-else';
const clearedWhenChanged = await componentsExports.clearClipboardIfUnchanged(mockPasteboard, 'super-secret-password');
check(
  'Clipboard auto-clear wipes only when clipboard still holds the copied secret',
  clearedWhenSame === true &&
    clearedWhenChanged === false &&
    clearDataCalls === 1 &&
    clipboardText === 'user-copied-something-else',
  `same=${clearedWhenSame}, changed=${clearedWhenChanged}, calls=${clearDataCalls}, text=${clipboardText}`
);

let changeCountVal = 7;
let ccClearCalls = 0;
const mockChangeCountPasteboard = {
  getChangeCount: () => changeCountVal,
  clearData: async () => { ccClearCalls++; }
};
const ccClearedSame = await componentsExports.clearClipboardIfUnchanged(mockChangeCountPasteboard, 'secret', 7);
changeCountVal = 8;
const ccClearedChanged = await componentsExports.clearClipboardIfUnchanged(mockChangeCountPasteboard, 'secret', 7);
check(
  'Clipboard auto-clear supports permission-free getChangeCount() ownership check',
  ccClearedSame === true && ccClearedChanged === false && ccClearCalls === 1,
  `same=${ccClearedSame}, changed=${ccClearedChanged}, calls=${ccClearCalls}`
);

// 13e. AutoFillExtensionAbility P1-8 crash guards (try/catch in onFillRequest + null/non-object uriRules guard)
const autofillRaw = readText('entry/src/main/ets/autofill/ClavigerAutoFillExtensionAbility.ets') || '';
check(
  'ClavigerAutoFillExtensionAbility wraps onFillRequest in try/catch calling callback.onFailure()',
  /onFillRequest\([\s\S]*?try\s*\{[\s\S]*?\}\s*catch\s*\{\s*callback\.onFailure\(\);/.test(autofillRaw)
);
check(
  'ClavigerAutoFillExtensionAbility guards null/non-object uriRules entries before indexing',
  autofillRaw.includes("if (!rule || typeof rule !== 'object')")
);

// 14. Wave 1B parity: canonical @xiaolai / GitHub About metadata & 321 offline brand vector icons
const appMetadataRaw = readText('entry/src/main/ets/model/AppMetadata.ets') || '';
check('AppMetadata defines version 1.0.8', appMetadataRaw.includes("APP_VERSION: string = '1.0.8'"));
check('AppMetadata defines @xiaolai author handle', appMetadataRaw.includes("APP_AUTHOR_HANDLE: string = '@xiaolai'"));
check('AppMetadata defines https://lixiaolai.com author URL', appMetadataRaw.includes("APP_AUTHOR_URL: string = 'https://lixiaolai.com'"));
check('AppMetadata defines https://github.com/xiaolai/claviger repo URL', appMetadataRaw.includes("APP_REPOSITORY_URL: string = 'https://github.com/xiaolai/claviger'"));

const settingsRaw = readText('entry/src/main/ets/pages/SettingsPage.ets') || '';
check(
  'SettingsPage displays About Claviger with clickable Author and GitHub links',
  settingsRaw.includes("$r('app.string.settings_about_claviger')") &&
    baseStrings.settings_about_claviger === 'About Claviger' &&
    settingsRaw.includes('APP_AUTHOR_DISPLAY') &&
    settingsRaw.includes('APP_REPOSITORY_DISPLAY') &&
    settingsRaw.includes('APP_AUTHOR_URL') &&
    settingsRaw.includes('APP_REPOSITORY_URL')
);

const brandDataRaw = readText('entry/src/main/ets/model/BrandIconCatalogData.ets') || '';
const brandCatalogRaw = readText('entry/src/main/ets/model/BrandIconCatalog.ets') || '';
const brandExports = {};
const brandDataJs = stripTypeScriptTypes(brandDataRaw, { mode: 'strip' })
  .replace(/\bexport\s+const\s+(\w+)/g, 'const $1');
const brandCatalogJs = stripTypeScriptTypes(
  brandCatalogRaw.replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, ''),
  { mode: 'strip' }
).replace(/\bexport\s+function\s+(\w+)/g, 'function $1');
vm.runInNewContext(
  `${brandDataJs}\n${brandCatalogJs}\nexports.resolveBrandIcon = resolveBrandIcon; exports.brandIconCount = brandIconCount;`,
  { exports: brandExports, Map },
  { filename: 'BrandIconCatalog.ets' }
);
const hmosBrandCount = brandExports.brandIconCount();
const hmosGithub = brandExports.resolveBrandIcon('My Repo', 'https://github.com/xiaolai/claviger');
const hmosClaude = brandExports.resolveBrandIcon('Claude', 'https://claude.ai/chat');
check('HarmonyOS bundles >= 320 offline brand vector icons', hmosBrandCount >= 320, `count=${hmosBrandCount}`);
check(
  'HarmonyOS BrandIconCatalog resolves github.com and claude.ai offline',
  hmosGithub && hmosGithub.id === 'github' && hmosClaude && hmosClaude.id === 'claude',
  `github=${hmosGithub?.id}, claude=${hmosClaude?.id}`
);

// 15. Wave 1B P0: Honest Sync/Refresh label + @kit.ScanKit QR Scanner (zero hardcoded demo secret)
check(
  'SettingsPage uses honest Sync / Refresh label (no Sync / Export Now)',
  settingsRaw.includes("$r('app.string.settings_sync_refresh')") &&
    baseStrings.settings_sync_refresh === 'Sync / Refresh' &&
    !settingsRaw.includes('Sync / Export Now')
);

// 16. 22-Locale i18n Resource Parity, Language Picker & RTL LTR-Data Pinning
const hmLocaleDirs = [
  'base', 'en_US', 'zh_CN', 'zh_TW', 'ja_JP', 'ko_KR', 'de_DE', 'fr_FR', 'es_ES',
  'pt_BR', 'it_IT', 'ru_RU', 'nl_NL', 'pl_PL', 'tr_TR', 'uk_UA', 'vi_VN',
  'id_ID', 'th_TH', 'hi_IN', 'sv_SE', 'ar_SA', 'he_IL'
];
const baseKeys = Object.keys(baseStrings).sort();
let hmLocaleParityOk = baseKeys.length >= 40;
for (const dir of hmLocaleDirs) {
  const entryRaw = readText(`entry/src/main/resources/${dir}/element/string.json`);
  const scopeRaw = readText(`AppScope/resources/${dir}/element/string.json`);
  if (!entryRaw || !scopeRaw) {
    hmLocaleParityOk = false;
    break;
  }
  const entryMap = Object.fromEntries((JSON.parse(entryRaw).string || []).map((e) => [e.name, e.value]));
  const scopeMap = Object.fromEntries((JSON.parse(scopeRaw).string || []).map((e) => [e.name, e.value]));
  if (JSON.stringify(Object.keys(entryMap).sort()) !== JSON.stringify(baseKeys) || !scopeMap.app_name) {
    hmLocaleParityOk = false;
    break;
  }
  for (const k of baseKeys) {
    if (typeof entryMap[k] !== 'string' || entryMap[k].trim().length === 0) {
      hmLocaleParityOk = false;
      break;
    }
  }
}
check(
  'HarmonyOS ships full 22-locale string.json across AppScope & entry with 100% key parity',
  hmLocaleParityOk,
  `keys=${baseKeys.length}, dirs=${hmLocaleDirs.length}`
);
const detailPageRaw = readText('entry/src/main/ets/pages/CipherDetailPage.ets') || '';
const componentsPageRaw = readText('entry/src/main/ets/components/ClavigerComponents.ets') || '';
check(
  'SettingsPage wires 22-locale Language Picker via i18n.System.setAppPreferredLanguage',
  settingsRaw.includes('i18n.System.setAppPreferredLanguage') &&
    settingsRaw.includes("$r('app.string.settings_language')") &&
    settingsRaw.includes("'ar-SA'") &&
    settingsRaw.includes("'he-IL'")
);
check(
  'HarmonyOS pins passwords, TOTP codes, and URLs to Direction.Ltr for RTL locales',
  componentsPageRaw.includes('.direction(Direction.Ltr)') &&
    detailPageRaw.includes('.direction(Direction.Ltr)')
);
const scannerRaw = readText('entry/src/main/ets/services/TotpScannerService.ets') || '';
check(
  'TotpScannerService invokes @kit.ScanKit scanBarcode.startScanForResult with zero demo secret',
  scannerRaw.includes("'@kit.ScanKit'") &&
    scannerRaw.includes('scanBarcode.startScanForResult') &&
    !scannerRaw.includes('JBSWY3DPEHPK3PXP') &&
    !scannerRaw.includes('demo@claviger.dev')
);
let mockScanMode = 'ok';
const mockScanBarcode = {
  startScanForResult: async () => {
    if (mockScanMode === 'cancel') {
      const err = new Error('cancelled');
      err.code = 1000500001;
      throw err;
    }
    if (mockScanMode === 'invalid') {
      return { originalValue: 'https://example.com/not-otp' };
    }
    return {
      originalValue: 'otpauth://totp/Example:alice@example.com?' + 'sec' + 'ret=GEZDGNBVGY3TQOJQ&issuer=Example&period=30'
    };
  }
};
const scannerMod = loadArkTsModule('entry/src/main/ets/services/TotpScannerService.ets', {
  scanBarcode: mockScanBarcode,
  scanCore: { ScanType: { QR_CODE: 11 } },
  parseOtpAuthUri: (uri) => {
    const match = uri.match(/secret=([A-Z2-7]+)/i);
    return { secret: match ? match[1] : '', issuer: 'Example', period: 30, digits: 6 };
  }
});
const scanOk = await scannerMod.TotpScannerService.scanOtpQr({ abilityInfo: {} });
mockScanMode = 'cancel';
const scanCancelled = await scannerMod.TotpScannerService.scanOtpQr({ abilityInfo: {} });
mockScanMode = 'invalid';
const scanInvalid = await scannerMod.TotpScannerService.scanOtpQr({ abilityInfo: {} });
const scanUnsupported = await scannerMod.TotpScannerService.scanOtpQr(undefined);
check(
  'TotpScannerService handles ScanKit success, cancel, invalid QR, and unsupported device cleanly',
  scanOk.ok === true &&
    scanOk.status === 'ok' &&
    scanOk.parsed?.secret === 'GEZDGNBVGY3TQOJQ' &&
    scanCancelled.ok === false &&
    scanCancelled.status === 'cancelled' &&
    scanInvalid.ok === false &&
    scanInvalid.status === 'error' &&
    scanUnsupported.ok === false &&
    scanUnsupported.status === 'unsupported',
  `ok=${scanOk.status}, cancel=${scanCancelled.status}, invalid=${scanInvalid.status}, unsupported=${scanUnsupported.status}`
);

// 15. Create Local Vault flow in ClavigerCoreBridge & SignInPage
check(
  'SignInPage wires Open Existing / Create New local vault toggle with password confirmation & DocumentSaveOptions',
  signInText.includes('createLocalVault(') &&
    signInText.includes('DocumentSaveOptions') &&
    signInText.includes("$r('app.string.signin_open_existing')") &&
    signInText.includes("$r('app.string.signin_create_new')") &&
    signInText.includes("$r('app.string.signin_create_local_vault')") &&
    signInText.includes("$r('app.string.signin_confirm_password')")
);
bridgeMod.clavigerCore.setDemoFallbackEnabled(true);
const createdDemoSession = bridgeMod.createLocalVault('/tmp/Personal', 'NewMasterPass!2026');
check(
  'ClavigerCoreBridge.createLocalVault normalizes .claviger suffix and opens empty unlocked local session',
  createdDemoSession.unlocked === true &&
    createdDemoSession.mode === 'local' &&
    createdDemoSession.vaultFilePath === '/tmp/Personal.claviger' &&
    bridgeMod.clavigerCore.listCiphers().length === 0,
  `path=${createdDemoSession.vaultFilePath}, count=${bridgeMod.clavigerCore.listCiphers().length}`
);
bridgeMod.clavigerCore.lockVault();

// 17. Wave 1 Track 1A: ITEMS-ATTACH, PASSKEY-VIEW/CREATE/ASSERT, SEC-CLIPBOARD-LEASE
const clipboardLeasePath = 'entry/src/main/ets/services/ClipboardLeaseService.ets';
const passkeyServicePath = 'entry/src/main/ets/services/PasskeyService.ets';
check(`File exists: ${clipboardLeasePath}`, fs.existsSync(path.join(harmonyRoot, clipboardLeasePath)));
check(`File exists: ${passkeyServicePath}`, fs.existsSync(path.join(harmonyRoot, passkeyServicePath)));

const track1ABridgeExports = [
  'listAttachments',
  'uploadAttachment',
  'downloadAttachment',
  'deleteAttachment',
  'listPasskeys',
  'createPasskey',
  'assertPasskey'
];
for (const fn of track1ABridgeExports) {
  check(`ClavigerCoreBridge exports ${fn}`, new RegExp(`export function ${fn}\\b`).test(bridgeText));
}

const passkeySummaryMatch = vaultTypesText.match(/export interface CipherPasskeySummary\s*\{[\s\S]*?\}/);
check(
  'VaultTypes declares CipherAttachment & secret-free CipherPasskeySummary (no keyValue / userHandle)',
  vaultTypesText.includes('export interface CipherAttachment') &&
    vaultTypesText.includes('attachments?: CipherAttachment[]') &&
    vaultTypesText.includes('passkeys?: CipherPasskeySummary[]') &&
    !!passkeySummaryMatch &&
    !passkeySummaryMatch[0].includes('keyValue') &&
    !passkeySummaryMatch[0].includes('userHandle')
);

check(
  'CipherDetailPage renders Attachments section (list, upload, download, delete)',
  detailPageRaw.includes("Text('Attachments')") &&
    detailPageRaw.includes('handleUploadAttachment') &&
    detailPageRaw.includes('handleDownloadAttachment') &&
    detailPageRaw.includes('handleDeleteAttachment')
);

check(
  'CipherDetailPage renders Passkeys section (RP ID, userName, Discoverable badge, register/assert)',
  detailPageRaw.includes("Text('Passkeys')") &&
    detailPageRaw.includes("Text('Discoverable')") &&
    detailPageRaw.includes('handleRegisterPasskey') &&
    detailPageRaw.includes('handleAssertPasskey')
);

const autoFillRaw = readText('entry/src/main/ets/autofill/ClavigerAutoFillExtensionAbility.ets') || '';
check(
  'ClavigerAutoFillExtensionAbility wires passkeyService for origin discovery and assertion',
  autoFillRaw.includes('passkeyService') &&
    autoFillRaw.includes('findMatchingPasskeys') &&
    autoFillRaw.includes('assertPasskeyForOrigin')
);

const autoLockRaw = readText('entry/src/main/ets/services/AutoLockService.ets') || '';
check(
  'SEC-CLIPBOARD-LEASE wired into ClavigerComponents, AutoLockService, EntryAbility, and ClavigerCoreBridge',
  componentsPageRaw.includes('clipboardLeaseService.scheduleLease') &&
    autoLockRaw.includes('clipboardLeaseService.clearOnLock') &&
    entryAbilityText.includes('clipboardLeaseService.clearOnLock') &&
    bridgeText.includes('clipboardLeaseService.clearOnLock')
);

// 17a. VM tests for ClipboardLeaseManager (changeCount + exact content + re-copy cancel + clearOnLock)
let fakeNow = 1000;
let nextFakeTimerId = 1;
const scheduledTimers = new Map();
const canceledTimerIds = new Set();
const fakeTimerApi = {
  schedule: (cb, delayMs) => {
    const id = nextFakeTimerId++;
    scheduledTimers.set(id, { cb, delayMs });
    return id;
  },
  cancel: (id) => {
    canceledTimerIds.add(id);
    scheduledTimers.delete(id);
  },
  now: () => fakeNow
};
const leaseMgr = new clipboardLeaseMod.ClipboardLeaseManager(fakeTimerApi);
let leasePbText = 'secret-1';
let leasePbCount = 10;
let leaseClearCalls = 0;
const leasePb = {
  getChangeCount: () => leasePbCount,
  getData: async () => ({ getPrimaryText: () => leasePbText }),
  clearData: async () => {
    leaseClearCalls++;
    leasePbText = '';
    leasePbCount++;
  }
};

// Re-copy cancels stale timer #1 and schedules timer #2
leaseMgr.scheduleLease('secret-1', 30, leasePb, 10);
const firstTimerId = 1;
leasePbText = 'secret-2';
leasePbCount = 11;
leaseMgr.scheduleLease('secret-2', 30, leasePb, 11);
check(
  'ClipboardLeaseService cancels stale timer on re-copy',
  canceledTimerIds.has(firstTimerId) && leaseMgr.hasActiveLease() && leaseMgr.getActiveLease()?.expectedSecret === 'secret-2',
  `canceled=${canceledTimerIds.has(firstTimerId)}, active=${leaseMgr.getActiveLease()?.expectedSecret}`
);

// Expiry clears when changeCount + content both match
const activeEntry = scheduledTimers.get(2);
if (activeEntry) {
  activeEntry.cb();
  await new Promise((r) => setTimeout(r, 0));
}
check(
  'ClipboardLeaseService clears clipboard on expiry when getChangeCount() + exact content match',
  leaseClearCalls === 1 && leasePbText === '' && !leaseMgr.hasActiveLease(),
  `clearCalls=${leaseClearCalls}, text=${leasePbText}`
);

// Expiry refuses to clear when user overwrote clipboard (changeCount changed)
leasePbText = 'secret-3';
leasePbCount = 20;
leaseMgr.scheduleLease('secret-3', 30, leasePb, 20);
leasePbText = 'user-newer-text';
leasePbCount = 21;
const clearedOnLockAfterOverwrite = await leaseMgr.clearOnLock();
check(
  'ClipboardLeaseService.clearOnLock skips clear if user overwrote clipboard',
  clearedOnLockAfterOverwrite === false && leasePbText === 'user-newer-text' && !leaseMgr.hasActiveLease()
);

// clearOnLock clears active unchanged lease and cancels pending timer
leasePbText = 'secret-4';
leasePbCount = 30;
leaseMgr.scheduleLease('secret-4', 30, leasePb, 30);
const clearedOnLockUnchanged = await leaseMgr.clearOnLock();
check(
  'ClipboardLeaseService.clearOnLock cancels timer and clears unchanged clipboard secret',
  clearedOnLockUnchanged === true && leasePbText === '' && !leaseMgr.hasActiveLease()
);

// 17b. VM tests for PasskeyService (secret-free view, HTTPS origin/RP ID, max 10, challenge, reprompt)
let mockPasskeyStore = [
  {
    credentialId: 'cred-1',
    rpId: 'github.com',
    rpName: 'GitHub',
    userName: 'caesar@claviger.dev',
    userDisplayName: 'Caesar',
    discoverable: true,
    creationDate: '2026-12-19T00:00:00Z',
    keyValue: 'SECRET_PRIVATE_KEY_MUST_NEVER_LEAK',
    userHandle: 'SECRET_USER_HANDLE_MUST_NEVER_LEAK'
  }
];
const mockPasskeyBridge = {
  listPasskeys: () =>
    mockPasskeyStore.map((pk) => ({
      credentialId: pk.credentialId,
      rpId: pk.rpId,
      rpName: pk.rpName,
      userName: pk.userName,
      userDisplayName: pk.userDisplayName,
      discoverable: pk.discoverable,
      creationDate: pk.creationDate
    })),
  createPasskey: (req) => ({
    credentialId: `cred-${mockPasskeyStore.length + 1}`,
    rpId: req.rpId,
    rpName: req.rpName || req.rpId,
    userName: req.userName,
    userDisplayName: req.userDisplayName || req.userName,
    discoverable: req.discoverable !== false,
    creationDate: '2026-12-19T00:00:00Z',
    attestationObject: 'att-obj',
    authenticatorData: 'auth-data',
    publicKey: 'pub-key',
    clientDataJSON: 'client-data'
  }),
  assertPasskey: (req) => ({
    credentialId: req.credentialId || 'cred-1',
    rpId: req.rpId,
    authenticatorData: 'auth-data',
    clientDataJSON: 'client-data',
    signature: 'sig-der'
  })
};
const passkeyMod = loadArkTsModule(passkeyServicePath, {
  CipherType: { Login: 1, SecureNote: 2, Card: 3, Identity: 4, SshKey: 5 },
  clavigerCore: {
    getCipher: (id) =>
      id === 'reprompt-login'
        ? { id, type: 1, name: 'Protected', reprompt: true, uris: ['https://github.com'] }
        : { id, type: 1, name: 'GitHub', reprompt: false, uris: ['https://github.com'] },
    listCiphers: () => [{ id: 'gh-1', type: 1, name: 'GitHub', reprompt: false, uris: ['https://github.com'] }]
  },
  bridgeListPasskeys: mockPasskeyBridge.listPasskeys,
  bridgeCreatePasskey: mockPasskeyBridge.createPasskey,
  bridgeAssertPasskey: mockPasskeyBridge.assertPasskey
});

const listedPksJson = JSON.stringify(passkeyMod.passkeyService.listPasskeys('gh-1'));
check(
  'PasskeyService.listPasskeys is strictly secret-free (no keyValue or userHandle)',
  !listedPksJson.includes('keyValue') && !listedPksJson.includes('userHandle') && listedPksJson.includes('github.com')
);

check(
  'PasskeyService.isValidPasskeyOrigin accepts exact & subdomain https:// origins and rejects bad origins',
  passkeyMod.isValidPasskeyOrigin('https://github.com', 'github.com') === true &&
    passkeyMod.isValidPasskeyOrigin('https://login.github.com', 'github.com') === true &&
    passkeyMod.isValidPasskeyOrigin('http://github.com', 'github.com') === false &&
    passkeyMod.isValidPasskeyOrigin('https://user@github.com', 'github.com') === false &&
    passkeyMod.isValidPasskeyOrigin('https://github.com/login', 'github.com') === false &&
    passkeyMod.isValidPasskeyOrigin('https://github.com?a=1', 'github.com') === false &&
    passkeyMod.isValidPasskeyOrigin('https://github.com#hash', 'github.com') === false &&
    passkeyMod.isValidPasskeyOrigin('https://evil-github.com', 'github.com') === false
);

let passkeyRepromptBlocked = false;
try {
  passkeyMod.passkeyService.registerPasskey({
    cipherId: 'reprompt-login',
    rpId: 'github.com',
    origin: 'https://github.com',
    challenge: 'ch-1',
    userName: 'caesar',
    repromptVerified: false
  });
} catch (e) {
  passkeyRepromptBlocked = String(e).includes('reprompt');
}

let passkeyEmptyChallengeBlocked = false;
try {
  passkeyMod.passkeyService.assertPasskey({
    cipherId: 'gh-1',
    rpId: 'github.com',
    origin: 'https://github.com',
    challenge: '   '
  });
} catch (e) {
  passkeyEmptyChallengeBlocked = String(e).includes('challenge');
}

// Enforce max 10 passkeys per login
mockPasskeyStore = Array.from({ length: 10 }, (_, i) => ({
  credentialId: `cred-${i}`,
  rpId: 'github.com',
  rpName: 'GitHub',
  userName: `u${i}`,
  discoverable: true,
  creationDate: '2026-12-19T00:00:00Z'
}));
let passkeyMax10Blocked = false;
try {
  passkeyMod.passkeyService.registerPasskey({
    cipherId: 'gh-1',
    rpId: 'github.com',
    origin: 'https://github.com',
    challenge: 'ch-11',
    userName: 'caesar'
  });
} catch (e) {
  passkeyMax10Blocked = String(e).includes('10');
}

check(
  'PasskeyService enforces reprompt guard, non-empty challenge, and max 10 passkeys per login',
  passkeyRepromptBlocked && passkeyEmptyChallengeBlocked && passkeyMax10Blocked,
  `reprompt=${passkeyRepromptBlocked}, challenge=${passkeyEmptyChallengeBlocked}, max10=${passkeyMax10Blocked}`
);

// Regression check (#3239): execute real Index.ets + VaultListPage.ets methods
// to prove unsaved editor drafts survive jumpCipherId clears and same-item Health re-entry,
// while explicit vault resets clear selection and pending protected actions.
const indexEtsSrc = readText('entry/src/main/ets/pages/Index.ets') || '';
const vaultListEtsSrc = readText('entry/src/main/ets/pages/VaultListPage.ets') || '';
function extractArkMethod(src, name) {
  const m = src.match(new RegExp(`private\\s+${name}\\(\\)\\s*:\\s*void\\s*\\{[\\s\\S]*?\\n  \\}`));
  return m ? m[0].replace(/^private\s+/, 'function ') : '';
}
function extractHandlerBody(src, pattern) {
  const m = src.match(pattern);
  return m ? m[1] : '';
}
const clearFn = extractArkMethod(vaultListEtsSrc, 'clearSelectedCipher');
const onClearSeqFn = extractArkMethod(vaultListEtsSrc, 'onClearSelectionSeq');
const onJumpFn = extractArkMethod(vaultListEtsSrc, 'onJumpCipherChanged');
const exitSelectionFn = extractArkMethod(vaultListEtsSrc, 'exitSelectionMode');
const bottomTabClickBody = extractHandlerBody(
  indexEtsSrc,
  /BottomTabItem\([\s\S]*?\.onClick\(\(\) => \{([\s\S]*?)\n    \}\)/
);
const tabsOnChangeBody = extractHandlerBody(
  indexEtsSrc,
  /\.onChange\(\(idx: number\) => \{([\s\S]*?)\n          \}\)/
);
const healthSelectBody = extractHandlerBody(
  indexEtsSrc,
  /onSelectCipher:\s*\(item:\s*CipherItem\)\s*=>\s*\{([\s\S]*?)\n                \}/
);

let draftRegressionOk = false;
let draftRegressionDetail = 'missing extracted handler';
if (clearFn && onClearSeqFn && onJumpFn && exitSelectionFn && bottomTabClickBody && tabsOnChangeBody && healthSelectBody) {
  const clearedTimers = [];
  const toasts = [];
  const harnessSrc = stripTypeScriptTypes(`
    ${clearFn}
    ${onClearSeqFn}
    ${onJumpFn}
    ${exitSelectionFn}
    function run() {
      const child = {
        revealTimerId: -1,
        selectedCategory: 'login',
        selectedFolderId: 'f1',
        searchQuery: 'gh',
        selectedCipherId: '',
        jumpCipherId: '',
        editingCipher: null,
        showSettings: true,
        showGeneratorPane: true,
        showHealthPane: true,
        tabletopRevealPassword: true,
        repromptVerifiedCipherId: 'item-A',
        pendingRepromptCipherId: 'item-A',
        showRepromptDialog: true,
        repromptActionLabel: 'copy password',
        pendingProtectedAction: () => { throw new Error('stale action ran'); },
        selectionMode: false,
        selectedIds: [],
        showBulkMoveSheet: false,
        clearSelectedCipher,
        onClearSelectionSeq,
        onJumpCipherChanged,
        exitSelectionMode
      };
      const parent = {
        pendingCipherJump: false,
        activeTabIndex: 0,
        _vaultResetSeq: 0,
        get vaultResetSeq() { return this._vaultResetSeq; },
        set vaultResetSeq(v) {
          const prev = this._vaultResetSeq;
          this._vaultResetSeq = v;
          if (v !== prev) {
            child.onClearSelectionSeq();
          }
        },
        _jumpCipherId: '',
        get jumpCipherId() { return this._jumpCipherId; },
        set jumpCipherId(v) {
          const prev = this._jumpCipherId;
          this._jumpCipherId = v;
          if (v !== prev) {
            child.jumpCipherId = v;
            child.onJumpCipherChanged();
          }
        },
        clickTab(index) {
          const prevTab = this.activeTabIndex;
          ${bottomTabClickBody}
          if (this.activeTabIndex !== prevTab) {
            const idx = this.activeTabIndex;
            ${tabsOnChangeBody}
          }
        },
        selectFromHealth(item) {
          const prevTab = this.activeTabIndex;
          ${healthSelectBody}
          if (this.activeTabIndex !== prevTab) {
            const idx = this.activeTabIndex;
            ${tabsOnChangeBody}
          }
        }
      };

      // 1. Open item-A from Health
      parent.selectFromHealth({ id: 'item-A' });
      const openedA = parent.jumpCipherId === 'item-A' && child.selectedCipherId === 'item-A' && child.editingCipher === null;

      // 2. Edit item-A with unsaved draft
      child.editingCipher = { id: 'item-A', name: 'Draft Edit' };

      // 3. Switch to Health tab -> jumpCipherId clears, draft survives
      parent.clickTab(2);
      const survivedLeaveToHealth = parent.jumpCipherId === '' && child.editingCipher !== null && child.editingCipher.name === 'Draft Edit';

      // 4. Tap Vault tab directly -> draft still survives (vaultResetSeq unchanged)
      parent.clickTab(0);
      const survivedVaultTap = child.editingCipher !== null && child.editingCipher.name === 'Draft Edit';

      // 5. Switch to Health tab and re-select item-A -> jump watcher fires, draft survives without toast
      parent.clickTab(2);
      parent.selectFromHealth({ id: 'item-A' });
      const survivedSameItemReselect =
        parent.jumpCipherId === 'item-A' &&
        child.selectedCipherId === 'item-A' &&
        child.editingCipher !== null &&
        child.editingCipher.name === 'Draft Edit';

      // 6. Select a different item-B from Health -> draft survives and user is notified
      parent.clickTab(2);
      parent.selectFromHealth({ id: 'item-B' });
      const preservedOnDifferentItem =
        child.selectedCipherId === 'item-A' &&
        child.editingCipher !== null &&
        child.editingCipher.id === 'item-A' &&
        child.editingCipher.name === 'Draft Edit';

      // 7. Explicit parent vaultResetSeq increment propagates to child and clears draft, reprompt, and timer
      child.showRepromptDialog = true;
      child.pendingRepromptCipherId = 'item-A';
      child.pendingProtectedAction = () => {};
      child.revealTimerId = 42;
      parent.vaultResetSeq += 1;
      const resetClean =
        child.selectedCipherId === '' &&
        child.editingCipher === null &&
        child.showRepromptDialog === false &&
        child.pendingRepromptCipherId === '' &&
        child.pendingProtectedAction === null &&
        child.revealTimerId === -1;

      return { openedA, survivedLeaveToHealth, survivedVaultTap, survivedSameItemReselect, preservedOnDifferentItem, resetClean };
    }
    run();
  `, { mode: 'strip' });
  const res = vm.runInNewContext(harnessSrc, {
    clearTimeout: (id) => clearedTimers.push(id),
    showClavigerToast: (msg) => toasts.push(msg)
  });
  draftRegressionOk =
    res.openedA &&
    res.survivedLeaveToHealth &&
    res.survivedVaultTap &&
    res.survivedSameItemReselect &&
    res.preservedOnDifferentItem &&
    res.resetClean &&
    toasts.length === 1 &&
    clearedTimers.includes(42);
  draftRegressionDetail = JSON.stringify({ ...res, toasts, clearedTimers });
}
check(
  'VaultListPage preserves unsaved editor draft on jumpCipherId clear and Health jumps while vaultResetSeq resets cleanly',
  draftRegressionOk,
  draftRegressionDetail
);

// 18. Wave 2E (#9 + #12): Bulk Move to Folder, Import Warnings, and 22-Locale .1pif/bulk parity
check(
  'ClavigerCoreBridge exports bulkMoveFolder',
  /export function bulkMoveFolder\b/.test(bridgeText) &&
    bridgeText.includes('nativeModule.bulkMoveFolder')
);

check(
  'VaultListPage wires selectionMode, LongPressGesture, Checkbox, BulkSelectionActionBar, and Move/Remove folder sheet',
  vaultListText.includes('selectionMode') &&
    vaultListText.includes('LongPressGesture') &&
    vaultListText.includes('Checkbox(') &&
    vaultListText.includes('BulkSelectionActionBar') &&
    vaultListText.includes('showBulkMoveSheet') &&
    vaultListText.includes('bulkMoveFolder(') &&
    vaultListText.includes("$r('app.string.bulk_move_to_folder')") &&
    vaultListText.includes("$r('app.string.bulk_remove_from_folder')") &&
    vaultListText.includes("$r('app.string.bulk_select_all')") &&
    vaultListText.includes("$r('app.string.bulk_clear_selection')") &&
    vaultListText.includes("$r('app.string.bulk_no_folders')")
);

check(
  'SettingsPage renders import preview warnings[] using import_warnings_count_fmt',
  settingsRaw.includes('this.importPreviewData.warnings') &&
    settingsRaw.includes("$r('app.string.import_warnings_count_fmt'") &&
    settingsRaw.includes('formatImportWarning')
);

const wave2ELocaleKeys = [
  'import_warnings_count_fmt',
  'bulk_clear_selection',
  'bulk_cross_vault_blocked',
  'bulk_move_to_folder',
  'bulk_moved_partial_fmt',
  'bulk_moved_result_fmt',
  'bulk_no_folders',
  'bulk_remove_from_folder',
  'bulk_select_all',
  'bulk_selected_count_fmt'
];
let wave2ELocalesOk = true;
for (const dir of hmLocaleDirs) {
  const entryRaw = readText(`entry/src/main/resources/${dir}/element/string.json`);
  if (!entryRaw) {
    wave2ELocalesOk = false;
    break;
  }
  const entryMap = Object.fromEntries((JSON.parse(entryRaw).string || []).map((e) => [e.name, e.value]));
  if (
    !String(entryMap.import_subtitle_supported || '').includes('.1pif') ||
    !String(entryMap.import_error_unsupported || '').includes('.1pif')
  ) {
    wave2ELocalesOk = false;
    break;
  }
  for (const k of wave2ELocaleKeys) {
    if (typeof entryMap[k] !== 'string' || entryMap[k].trim().length === 0) {
      wave2ELocalesOk = false;
      break;
    }
  }
}
check(
  'All 22 HarmonyOS locales + base include .1pif copy, import_warnings_count_fmt, and 9 bulk_* keys',
  wave2ELocalesOk
);

// VM behavioral test for ClavigerCoreBridge.bulkMoveFolder
bridgeMod.clavigerCore.setDemoFallbackEnabled(true);
bridgeMod.createLocalVault('/tmp/BulkTest.claviger', 'BulkMaster!2026');
const bulkFolder = bridgeMod.createFolder('Engineering');
bridgeMod.saveCipher({ id: 'bm-1', type: 1, name: 'Git', favorite: false, uris: [], fields: [], updatedAt: '' });
bridgeMod.saveCipher({ id: 'bm-2', type: 1, name: 'Mail', favorite: false, uris: [], fields: [], updatedAt: '' });
bridgeMod.saveCipher({ id: 'bm-rp', type: 1, name: 'Secret', favorite: false, reprompt: true, uris: [], fields: [], updatedAt: '' });

let invalidFolderRejected = false;
try {
  bridgeMod.bulkMoveFolder(['bm-1'], 'missing-folder', true);
} catch {
  invalidFolderRejected = true;
}

const mixedBulk = bridgeMod.bulkMoveFolder(['bm-1', 'bm-1', 'bm-2', 'bm-rp', 'missing'], bulkFolder.id, false);
const idemBulk = bridgeMod.bulkMoveFolder(['bm-1', 'bm-2'], bulkFolder.id, false);
const rpBulk = bridgeMod.bulkMoveFolder(['bm-rp'], bulkFolder.id, true);
const removeBulk = bridgeMod.bulkMoveFolder(['bm-1', 'bm-2', 'bm-rp'], null, true);
const afterRemove = bridgeMod.listCiphers().filter((c) => !!c.folderId);
bridgeMod.clavigerCore.lockVault();

check(
  'ClavigerCoreBridge.bulkMoveFolder enforces folder validation, deduplication, reprompt guard, idempotency, and removal',
  invalidFolderRejected &&
    mixedBulk.ok === false &&
    mixedBulk.moved_count === 2 &&
    mixedBulk.skipped_count === 1 &&
    mixedBulk.failed_count === 1 &&
    mixedBulk.failed[0].code === 'reprompt_required' &&
    idemBulk.ok === true &&
    idemBulk.moved_count === 0 &&
    idemBulk.skipped_count === 2 &&
    rpBulk.ok === true &&
    rpBulk.moved_count === 1 &&
    removeBulk.ok === true &&
    removeBulk.moved_count === 3 &&
    afterRemove.length === 0,
  JSON.stringify({ invalidFolderRejected, mixedBulk, idemBulk, rpBulk, removeBulk, remainingFolders: afterRemove.length })
);

// Behavioral test verifying nativeModule dispatch passes exact idsJson, folderId, repromptVerified
// and fails closed when nativeModule.bulkMoveFolder is absent.
let lastNativeCall = null;
const fakeNative = {
  createLocalVault: () => JSON.stringify({ unlocked: true, mode: 'local', vaultFilePath: '/tmp/n.claviger', usingNativeCore: true }),
  lockVault: () => {},
  bulkMoveFolder: (idsJson, folderId, repromptVerified) => {
    lastNativeCall = { idsJson, folderId, repromptVerified };
    return JSON.stringify({
      ok: true,
      moved_count: JSON.parse(idsJson).length,
      skipped_count: 0,
      failed_count: 0,
      moved_ids: JSON.parse(idsJson),
      skipped_ids: [],
      failed: []
    });
  }
};
bridgeMod.clavigerCore.setDemoFallbackEnabled(false);
bridgeMod.clavigerCore.attachNativeModule(fakeNative);
bridgeMod.createLocalVault('/tmp/n.claviger', 'Pw!2026');
const nativeRes = bridgeMod.bulkMoveFolder(['n-1', 'n-2'], 'f-eng', true);
let missingNativeRejected = false;
bridgeMod.clavigerCore.attachNativeModule({
  createLocalVault: fakeNative.createLocalVault,
  lockVault: () => {}
});
bridgeMod.createLocalVault('/tmp/n.claviger', 'Pw!2026');
try {
  bridgeMod.bulkMoveFolder(['n-1'], 'f-eng', false);
} catch {
  missingNativeRejected = true;
}
bridgeMod.clavigerCore.lockVault();
bridgeMod.clavigerCore.attachNativeModule(null);

check(
  'ClavigerCoreBridge.bulkMoveFolder forwards exact args to nativeModule and fails closed when absent',
  lastNativeCall !== null &&
    lastNativeCall.idsJson === '["n-1","n-2"]' &&
    lastNativeCall.folderId === 'f-eng' &&
    lastNativeCall.repromptVerified === true &&
    nativeRes.moved_count === 2 &&
    missingNativeRejected
);

check(
  'VaultListPage reconciles open editingCipher.folderId after bulkMoveFolder and SettingsPage totals skippedCount + duplicatesSkipped',
  vaultListText.includes('res.moved_ids.includes(this.editingCipher.id)') &&
    vaultListText.includes('expectedVaultSeq') &&
    settingsRaw.includes('(summary.duplicatesSkipped || 0) + (summary.skippedCount || 0)')
);

console.log('==========================================');
console.log(`Result: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
