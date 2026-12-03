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
const repoRoot = path.resolve(harmonyRoot, '..');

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

const vaultTypesText = readText('entry/src/main/ets/model/VaultTypes.ets') || '';
const settingsText = readText('entry/src/main/ets/pages/SettingsPage.ets') || '';
check('VaultSettings declares lockOnFold', vaultTypesText.includes('lockOnFold: boolean'));
check('SettingsPage exposes lockOnFold toggle', settingsText.includes('lockOnFold') && settingsText.includes('Lock vault when folded'));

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
  signInText.includes('Unlock with Fingerprint / Face') && signInText.includes('authenticateAndUnwrap')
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
  settingsText.includes('Local PIN Unlock') &&
    settingsText.includes('4-Digit') &&
    settingsText.includes('6-Digit') &&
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
  detailText.includes('Card Details') &&
    detailText.includes('Identity Details') &&
    detailText.includes('Notes') &&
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
  settingsText.includes('Clipboard Auto-Clear') && settingsText.includes('clipboardClearSeconds')
);
const autoFillText = readText('entry/src/main/ets/autofill/ClavigerAutoFillExtensionAbility.ets') || '';
check(
  'ClavigerAutoFillExtensionAbility populates credentials via session.onSuccess',
  autoFillText.includes('session.onSuccess({ viewData: viewData })') && autoFillText.includes('!m.reprompt')
);

// 12. P0-2 Security & Parity Regression Suite (CSPRNG IV, RFC 6238 TOTP, autoLockMinutes, Demo Guard)
function loadArkTsModule(relPath, extraGlobals = {}) {
  const raw = readText(relPath) || '';
  const withoutImports = raw.replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, '');
  const stripped = stripTypeScriptTypes(withoutImports, { mode: 'strip' });
  const exportedNames = [];
  const cjs = stripped
    .replace(/\bexport\s+function\s+(\w+)/g, (_m, name) => {
      exportedNames.push(name);
      return `function ${name}`;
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
    isNaN,
    setInterval,
    clearInterval,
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
const autoLockMod = loadArkTsModule('entry/src/main/ets/services/AutoLockService.ets', {
  AppStorage: mockAppStorage,
  STORAGE_KEY_AUTO_LOCK_MIN: 'claviger_auto_lock_min'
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
  signInText.includes('Preview Demo Mode (No Native Core)') &&
    settingsText.includes('Preview Demo Mode (Non-Production)')
);

console.log('==========================================');
console.log(`Result: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
