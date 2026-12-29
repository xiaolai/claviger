import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appJs = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
const indexHtml = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');

function loadWebPureHelpers() {
  const startMarker = '// === CLAVIGER_WEB_PURE_HELPERS_START ===';
  const endMarker = '// === CLAVIGER_WEB_PURE_HELPERS_END ===';
  const start = appJs.indexOf(startMarker);
  const end = appJs.indexOf(endMarker);
  assert.ok(start !== -1 && end > start, 'Pure helper markers must exist in apps/web/app.js');
  const snippet = appJs.slice(start + startMarker.length, end);
  const exportsObj = {};
  const sandbox = {
    exports: exportsObj,
    URL,
    URLSearchParams,
    Date,
    Set,
    Array,
    Object,
    Number,
    String,
    JSON,
    Math,
    Error,
  };
  vm.runInNewContext(
    `${snippet}
exports.normalizeTag = normalizeTag;
exports.extractItemTags = extractItemTags;
exports.upsertTagsInNotes = upsertTagsInNotes;
exports.isSafeMarkdownHref = isSafeMarkdownHref;
exports.parseSafeMarkdownBlocks = parseSafeMarkdownBlocks;
exports.renderSafeMarkdownNodes = renderSafeMarkdownNodes;
exports.isCardExpiringOrExpired = isCardExpiringOrExpired;
exports.analyzeWatchtowerLite = analyzeWatchtowerLite;
exports.toStandardCipherCreatePayload = toStandardCipherCreatePayload;
exports.applyStandardCipherEdit = applyStandardCipherEdit;
exports.readRevealOnHoverPref = readRevealOnHoverPref;
exports.writeRevealOnHoverPref = writeRevealOnHoverPref;
exports.isLongOrMultilineSecret = isLongOrMultilineSecret;
exports.shouldRevealSecretOnHover = shouldRevealSecretOnHover;
exports.WEB_ROUTE_IDS = WEB_ROUTE_IDS;
exports.isWebFixtureMode = isWebFixtureMode;
exports.parseWebRoute = parseWebRoute;
exports.buildWebRoutePath = buildWebRoutePath;
exports.CLAVIGER_DRAG_CIPHER_MIME = CLAVIGER_DRAG_CIPHER_MIME;
exports.resolveMultiSelectClick = resolveMultiSelectClick;
exports.resolveSelectAllIds = resolveSelectAllIds;
exports.parseDragCipherIds = parseDragCipherIds;
exports.applyLocalBulkMoveFolder = applyLocalBulkMoveFolder;
exports.formatBulkMoveSummary = formatBulkMoveSummary;`,
    sandbox,
    { filename: 'apps/web/app.js#pure-helpers' },
  );
  return exportsObj;
}

const helpers = loadWebPureHelpers();

function makeMockDocument() {
  function makeNode(tag) {
    return {
      tagName: tag,
      className: '',
      href: '',
      target: '',
      rel: '',
      textContent: '',
      children: [],
      append(...nodes) {
        this.children.push(...nodes);
      },
      replaceChildren(...nodes) {
        this.children = [...nodes];
      },
    };
  }
  return {
    createElement: (tag) => makeNode(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
  };
}

test('Tags UI helpers extract, normalize, and upsert #tags cleanly without clobbering notes', () => {
  const tags = helpers.extractItemTags(
    { tags: ['#Work', 'finance'] },
    [
      { label: 'tags', value: 'ops, #infra', hidden: false },
      { id: 'notes', label: 'Notes', value: 'Server config #production #财务', hidden: false },
    ],
  );
  assert.deepEqual(tags, ['work', 'finance', 'ops', 'infra', 'production', '财务']);

  const withTags = helpers.upsertTagsInNotes('Primary backup codes\nLine 2', ['#Work', '2fa', 'work']);
  assert.equal(withTags, 'Primary backup codes\nLine 2\n\nTags: #work #2fa');

  const updatedTags = helpers.upsertTagsInNotes(withTags, ['personal']);
  assert.equal(updatedTags, 'Primary backup codes\nLine 2\n\nTags: #personal');

  const clearedTags = helpers.upsertTagsInNotes(updatedTags, []);
  assert.equal(clearedTags, 'Primary backup codes\nLine 2');
});

test('Safe Markdown renderer handles headings, lists, code, links and blocks all XSS payloads', () => {
  const md = [
    '# Recovery Guide',
    '',
    '- Step **one** with `otpauth`',
    '- [Docs](https://claviger.dev/docs)',
    '- [Evil](javascript:alert(1))',
    '- [Data](data:text/html,<script>alert(1)</script>)',
    '',
    '<script>alert("xss")</script><img src=x onerror=alert(1)>',
    '',
    '```',
    'ssh-ed25519 AAAA...',
    '```',
  ].join('\n');

  const doc = makeMockDocument();
  const root = doc.createElement('div');
  helpers.renderSafeMarkdownNodes(root, md, doc);

  assert.equal(root.children[0].tagName, 'h3');
  assert.equal(root.children[1].tagName, 'ul');
  assert.equal(root.children[1].children.length, 4);
  assert.equal(root.children[3].tagName, 'pre');

  // Collect all rendered tags and hrefs recursively
  const tagsSeen = [];
  const hrefsSeen = [];
  function walk(node) {
    if (node.tagName) tagsSeen.push(node.tagName);
    if (node.href) hrefsSeen.push(node.href);
    for (const child of node.children || []) walk(child);
  }
  walk(root);

  assert.ok(!tagsSeen.includes('script'), 'Must never emit <script>');
  assert.ok(!tagsSeen.includes('img'), 'Must never emit <img>');
  assert.deepEqual(hrefsSeen, ['https://claviger.dev/docs']);
  assert.equal(helpers.isSafeMarkdownHref('javascript:alert(1)'), false);
  assert.equal(helpers.isSafeMarkdownHref('data:text/html,hi'), false);
  assert.equal(helpers.isSafeMarkdownHref('https://example.com'), true);
});

test('Watchtower Lite flags insecure HTTP, expiring cards, and 2FA-eligible logins while respecting protected items', () => {
  const now = new Date('2026-12-09T00:00:00Z');
  const items = [
    { id: '1', name: 'GitHub', kind: 'login', uris: ['https://github.com/login'], hasTotp: false, protected: false },
    { id: '2', name: 'GitHub Protected', kind: 'login', uris: ['https://github.com'], hasTotp: false, protected: true },
    { id: '3', name: 'Legacy Router', kind: 'login', uris: ['http://router.example.com'], hasTotp: true, protected: false },
    { id: '4', name: 'Local Dev', kind: 'login', uris: ['http://localhost:3000'], hasTotp: true, protected: false },
    { id: '5', name: 'Expired Visa', kind: 'card', expMonth: '10', expYear: '2026', protected: false },
    { id: '6', name: 'Expiring Amex', kind: 'card', expMonth: '01', expYear: '2027', protected: false },
    { id: '7', name: 'Fresh Card', kind: 'card', expMonth: '12', expYear: '2029', protected: false },
  ];
  const report = helpers.analyzeWatchtowerLite(
    items,
    { passwordsChecked: 4, shortPasswordThreshold: 15, reused: [{ id: '1', name: 'GitHub' }], short: [] },
    now,
  );
  assert.equal(report.passwordsChecked, 4);
  assert.equal(report.reused.length, 1);
  assert.equal(report.insecureHttp.length, 1);
  assert.equal(report.insecureHttp[0].id, '3');
  assert.equal(report.missing2fa.length, 1);
  assert.equal(report.missing2fa[0].id, '1');
  assert.equal(report.expiringCards.length, 2);
  assert.ok(report.expiringCards[0].name.includes('Expired'));
  assert.ok(report.expiringCards[1].name.includes('Expires in'));
});

test('Stock Vaultwarden create and full-field edit payloads work across Login, Card, Identity, and Folder', () => {
  const loginPayload = helpers.toStandardCipherCreatePayload({
    name: '2.GitHub',
    username: '2.alice',
    password: '2.pw',
    totp: '2.totp',
    website: { uri: '2.https://github.com', uriChecksum: '2.sum' },
  });
  assert.equal(loginPayload.type, 1);
  assert.equal(loginPayload.login.username, '2.alice');
  assert.equal(loginPayload.login.totp, '2.totp');
  assert.equal(loginPayload.login.uris.length, 1);

  const notePayload = helpers.toStandardCipherCreatePayload({
    name: '2.Note',
    item: { type: 'secureNote', fields: { notes: '2.body' } },
  });
  assert.equal(notePayload.type, 2);
  assert.equal(notePayload.notes, '2.body');

  let cipher = {
    id: '33333333-3333-4333-8333-333333333333',
    type: 1,
    name: '2.Old',
    revisionDate: '2026-12-09T01:00:00Z',
    object: 'cipher',
    login: { username: '2.old-u', password: '2.old-p', uris: [] },
  };
  cipher = helpers.applyStandardCipherEdit(cipher, { field: 'username', value: '2.new-u' });
  cipher = helpers.applyStandardCipherEdit(cipher, { field: 'changePassword', value: '2.new-p' }, '2026-12-09T02:00:00Z');
  cipher = helpers.applyStandardCipherEdit(cipher, { field: 'website', value: '2.https://example.com' });
  cipher = helpers.applyStandardCipherEdit(cipher, { field: 'totp', value: '2.enc-totp' });
  cipher = helpers.applyStandardCipherEdit(cipher, { field: 'moveFolder', value: '44444444-4444-4444-8444-444444444444' });

  assert.equal(cipher.lastKnownRevisionDate, '2026-12-09T01:00:00Z');
  assert.equal(cipher.revisionDate, undefined);
  assert.equal(cipher.object, undefined);
  assert.equal(cipher.login.username, '2.new-u');
  assert.equal(cipher.login.password, '2.new-p');
  assert.equal(cipher.passwordHistory[0].password, '2.old-p');
  assert.equal(cipher.login.uris[0].uri, '2.https://example.com');
  assert.equal(cipher.login.totp, '2.enc-totp');
  assert.equal(cipher.folderId, '44444444-4444-4444-8444-444444444444');

  const cardCipher = helpers.applyStandardCipherEdit(
    { id: 'c1', type: 3, card: {} },
    { field: 'card.cardholderName', value: '2.Alice' },
  );
  assert.equal(cardCipher.card.cardholderName, '2.Alice');

  const idCipher = helpers.applyStandardCipherEdit(
    { id: 'i1', type: 4, identity: {} },
    { field: 'identity.email', value: '2.alice@example.com' },
  );
  assert.equal(idCipher.identity.email, '2.alice@example.com');
});

test('Web Vault index.html preserves strict CSP and exposes new editor/health hooks', () => {
  assert.ok(indexHtml.includes("default-src 'none'"));
  assert.ok(indexHtml.includes('id="edit-text"'));
  assert.ok(indexHtml.includes('Watchtower Lite'));
  assert.ok(indexHtml.includes('id="header-language-select"'));
  assert.ok(indexHtml.includes('id="security-language-select"'));
  assert.ok(!/on(?:click|load|error)=/i.test(indexHtml), 'Zero inline event handlers');
});

test('Web Vault i18n bundles all 22 locales with 100% key, placeholder, and RTL parity', async () => {
  const locales = [
    'en', 'zh-Hans', 'zh-Hant', 'ja', 'ko', 'de', 'fr', 'es',
    'pt-BR', 'it', 'ru', 'nl', 'pl', 'tr', 'uk', 'vi',
    'id', 'th', 'hi', 'sv', 'ar', 'he',
  ];
  const enData = JSON.parse(fs.readFileSync(path.join(__dirname, 'locales', 'en.json'), 'utf8'));
  const enKeys = Object.keys(enData).sort();
  assert.ok(enKeys.length >= 100, 'Expected full Web Vault key catalog');
  const phRx = /\{[a-zA-Z0-9_]+\}/g;
  for (const loc of locales) {
    const data = JSON.parse(fs.readFileSync(path.join(__dirname, 'locales', `${loc}.json`), 'utf8'));
    assert.deepEqual(Object.keys(data).sort(), enKeys, `${loc}.json key parity mismatch`);
    for (const key of enKeys) {
      assert.ok(typeof data[key] === 'string' && data[key].trim().length > 0, `${loc}.${key} empty`);
      const expectedPh = (enData[key].match(phRx) || []).sort();
      const actualPh = (data[key].match(phRx) || []).sort();
      assert.deepEqual(actualPh, expectedPh, `${loc}.${key} placeholder mismatch`);
    }
  }
  const mod = await import('./i18n.js');
  assert.equal(mod.SUPPORTED_LOCALES.length, 22);
  assert.equal(mod.normalizeLocale('zh-CN'), 'zh-Hans');
  assert.equal(mod.normalizeLocale('zh-TW'), 'zh-Hant');
  assert.equal(mod.normalizeLocale('ja-JP'), 'ja');
  assert.equal(mod.normalizeLocale('fr-CA'), 'fr');
  assert.equal(mod.normalizeLocale('pt-BR'), 'pt-BR');
  assert.equal(mod.normalizeLocale('pt_PT'), 'pt-BR');
  assert.equal(mod.normalizeLocale('in-ID'), 'id');
  assert.equal(mod.normalizeLocale('iw-IL'), 'he');
  assert.equal(mod.isRtlLocale('ar'), true);
  assert.equal(mod.isRtlLocale('he'), true);
  assert.equal(mod.isRtlLocale('iw'), true);
  assert.equal(mod.isRtlLocale('en'), false);
  assert.ok(indexHtml.includes('id="password" type="password" dir="ltr"'));
  assert.ok(indexHtml.includes('id="authenticator" dir="ltr"'));
});

test('Web Vault Create & Open Local Vault produces canonical CLAVIGER_VAULT v1 AES-256-GCM envelope with keyfile support', async () => {
  assert.ok(indexHtml.includes('id="mode-local"'));
  assert.ok(indexHtml.includes('id="local-tab-create"'));
  assert.ok(indexHtml.includes('id="local-create-submit"'));
  assert.ok(indexHtml.includes('id="local-create-confirm"'));
  assert.ok(indexHtml.includes('id="save-local-vault"'));

  const lv = await import('./local-vault.js');
  assert.equal(lv.normalizeVaultFileName(''), 'Personal.claviger');
  assert.equal(lv.normalizeVaultFileName('Work'), 'Work.claviger');
  assert.equal(lv.normalizeVaultFileName('Family.claviger'), 'Family.claviger');
  assert.equal(lv.generateKeyfileBytes().length, 64);

  const keyfile = new TextEncoder().encode('web-test-keyfile-entropy-0123456789');
  const fakeEnvKey = new Uint8Array(32).fill(0x42);
  const fakeEnvKeyB64 = lv.bytesToBase64(fakeEnvKey);
  let capturedEffSalt = '';

  const created = await lv.createLocalVaultBundle({
    vaultName: 'Personal',
    password: 'WebCreateMaster!2026',
    keyfileBytes: keyfile,
    createKeysFn: (pw, effSalt, kdfJson) => {
      assert.equal(pw, 'WebCreateMaster!2026');
      capturedEffSalt = effSalt;
      const kdf = JSON.parse(kdfJson);
      assert.equal(kdf.type, 1);
      assert.equal(kdf.iterations, 3);
      assert.equal(kdf.memory, 64);
      assert.equal(kdf.parallelism, 4);
      return JSON.stringify({
        salt: effSalt,
        kdf,
        envelopeKey: fakeEnvKeyB64,
        masterKey: 'bWFzdGVyS2V5',
        wrappedKey: '2.iv|ct|mac',
      });
    },
  });

  assert.equal(created.fileName, 'Personal.claviger');
  assert.equal(created.hasKeyfile, true);
  const parsedDisk = lv.parseLocalVaultEnvelopeBytes(created.envelopeBytes);
  assert.equal(parsedDisk.magic, 'CLAVIGER_VAULT');
  assert.equal(parsedDisk.version, 1);
  assert.equal(parsedDisk.hasKeyfile, true);
  assert.equal(parsedDisk.salt, created.rawSaltB64);

  // Missing keyfile must fail closed
  await assert.rejects(
    () => lv.openLocalVaultBundle({
      rawBytes: created.envelopeBytes,
      fileName: created.fileName,
      password: 'WebCreateMaster!2026',
      keyfileBytes: null,
      deriveKeysFn: () => JSON.stringify({ envelopeKey: fakeEnvKeyB64, masterKey: 'bWFzdGVyS2V5' }),
    }),
    /clavigerkey|keyfile/i,
  );

  // Opening with keyfile decrypts canonical emptySyncPayload
  const opened = await lv.openLocalVaultBundle({
    rawBytes: created.envelopeBytes,
    fileName: created.fileName,
    password: 'WebCreateMaster!2026',
    keyfileBytes: keyfile,
    deriveKeysFn: (pw, effSalt) => {
      assert.equal(pw, 'WebCreateMaster!2026');
      assert.equal(effSalt, capturedEffSalt);
      return JSON.stringify({ envelopeKey: fakeEnvKeyB64, masterKey: 'bWFzdGVyS2V5' });
    },
  });
  assert.equal(opened.email, 'personal.claviger');
  assert.equal(opened.wrappedKey, '2.iv|ct|mac');
  assert.deepEqual(opened.payload.ciphers, []);

  // Tampering header salt or AAD fails AES-GCM verification
  const tamperedObj = JSON.parse(new TextDecoder().decode(created.envelopeBytes));
  tamperedObj.kdf.iterations = 4;
  await assert.rejects(
    () => lv.openLocalVaultBundle({
      rawBytes: new TextEncoder().encode(JSON.stringify(tamperedObj)),
      fileName: created.fileName,
      password: 'WebCreateMaster!2026',
      keyfileBytes: keyfile,
      deriveKeysFn: () => JSON.stringify({ envelopeKey: fakeEnvKeyB64, masterKey: 'bWFzdGVyS2V5' }),
    }),
    /wrong master password|corrupted/i,
  );
});

test('Hover-to-reveal policy enforces reprompt guard, privacy toggle, and long-secret invariants', () => {
  // 1. Default preference is ON, persists OFF/ON cleanly
  const store = new Map();
  const mockStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
  };
  assert.equal(helpers.readRevealOnHoverPref(mockStorage), true);
  helpers.writeRevealOnHoverPref(mockStorage, false);
  assert.equal(helpers.readRevealOnHoverPref(mockStorage), false);
  helpers.writeRevealOnHoverPref(mockStorage, true);
  assert.equal(helpers.readRevealOnHoverPref(mockStorage), true);

  // 2. Non-reprompt standard secret reveals on hover when toggle is ON
  assert.equal(helpers.shouldRevealSecretOnHover({
    hidden: true,
    protectedItem: false,
    revealOnHover: true,
    isLongSecret: false,
    pinnedRevealed: false,
  }), true);

  // 3. Reprompt-protected item NEVER reveals on hover
  assert.equal(helpers.shouldRevealSecretOnHover({
    hidden: true,
    protectedItem: true,
    revealOnHover: true,
    isLongSecret: false,
    pinnedRevealed: false,
  }), false);

  // 4. Privacy toggle OFF blocks hover reveal
  assert.equal(helpers.shouldRevealSecretOnHover({
    hidden: true,
    protectedItem: false,
    revealOnHover: false,
    isLongSecret: false,
    pinnedRevealed: false,
  }), false);

  // 5. Long / multiline secrets & SSH private keys NEVER expand on hover
  assert.equal(helpers.isLongOrMultilineSecret({ id: 'privateKey', value: 'short' }), true);
  assert.equal(helpers.isLongOrMultilineSecret({ id: 'custom-1', value: 'line1\nline2' }), true);
  assert.equal(helpers.isLongOrMultilineSecret({ id: 'custom-2', value: 'x'.repeat(121) }), true);
  assert.equal(helpers.isLongOrMultilineSecret({ id: 'password', value: 'CorrectHorseBatteryStaple!99' }), false);
  assert.equal(helpers.shouldRevealSecretOnHover({
    hidden: true,
    protectedItem: false,
    revealOnHover: true,
    isLongSecret: true,
    pinnedRevealed: false,
  }), false);

  // 6. Pinned manual reveal does not re-trigger hover reveal
  assert.equal(helpers.shouldRevealSecretOnHover({
    hidden: true,
    protectedItem: false,
    revealOnHover: true,
    isLongSecret: false,
    pinnedRevealed: true,
  }), false);
});

test('Web Vault UI exposes Settings, non-wrapping header/chips, inline Copy buttons, Notes Preview|Raw, and hover-reveal setting', () => {
  const appCss = fs.readFileSync(path.join(__dirname, 'app.css'), 'utf8');
  assert.match(indexHtml, /id="reveal-on-hover"[^>]*type="checkbox"[^>]*checked/);
  assert.match(indexHtml, /data-i18n="security\.revealOnHover"/);
  assert.match(indexHtml, /id="settings-button"[\s\S]*data-i18n="header\.settings"/);
  assert.match(appCss, /\.top \.actions button\s*\{[\s\S]*white-space:\s*nowrap/);
  assert.match(appCss, /\.vault-folder-chip\s*\{[\s\S]*min-width:\s*max-content/);
  assert.match(appJs, /HOVER_REVEAL_DELAY_MS\s*=\s*120/);
  assert.match(appJs, /COPIED_CUE_MS\s*=\s*1200/);
  assert.match(appJs, /addEventListener\("pointerenter"/);
  assert.match(appJs, /addEventListener\("contextmenu"/);
  // Ensure old trailing eye/large-type buttons stay removed while inline copy & Preview|Raw exist
  const fnStart = appJs.indexOf('const appendDetailFieldRow = (card, field) => {');
  const fnEnd = appJs.indexOf('const { primaryFields, secondaryFields } = partitionDetailFields');
  assert.ok(fnStart !== -1 && fnEnd > fnStart);
  const fnBody = appJs.slice(fnStart, fnEnd);
  assert.doesNotMatch(fnBody, /iconButton\(actions,\s*"eye"/);
  assert.doesNotMatch(fnBody, /iconButton\(actions,\s*"large-type"/);
  assert.match(fnBody, /createRowCopyButton/);
  assert.match(fnBody, /notes-mode-toggle/);
});

test('Web Vault SPA /route/* parser, fail-closed fixture gate, nginx fallback, and all 5 Faber contract IDs', () => {
  const nginxConf = fs.readFileSync(path.join(__dirname, 'nginx.conf.in'), 'utf8');
  const i18nJs = fs.readFileSync(path.join(__dirname, 'i18n.js'), 'utf8');

  // Fail-closed fixture gating
  assert.equal(helpers.isWebFixtureMode({}), false);
  assert.equal(helpers.isWebFixtureMode({ __CLAVIGER_FIXTURE_MODE__: 'true' }), false);
  assert.equal(helpers.isWebFixtureMode({ __CLAVIGER_FIXTURE_MODE__: 1 }), false);
  assert.equal(helpers.isWebFixtureMode({ __CLAVIGER_FIXTURE_MODE__: false }), false);
  assert.equal(helpers.isWebFixtureMode({ __CLAVIGER_FIXTURE_MODE__: true }), true);
  assert.ok(!indexHtml.includes('fixture-mode.js'), 'Production index.html must not load fixture-mode.js');
  assert.ok(!indexHtml.includes('__CLAVIGER_FIXTURE_MODE__'), 'Production index.html must not inject fixture flag');

  // All core + modal routes parse cleanly
  for (const route of [
    'locked', 'vault', 'item-detail', 'generator', 'settings', 'sync-conflict', 'autofill',
    'health', 'item-edit', 'item-create', 'import', 'large-type', 'verification', 'confirm', 'security',
  ]) {
    const parsed = helpers.parseWebRoute(`/route/${route}`, '?fixture=Populated');
    assert.deepEqual({ ...parsed }, { route, itemId: null, fixture: 'populated' });
  }
  assert.deepEqual(
    { ...helpers.parseWebRoute('/route/item-detail/11111111-1111-4111-8111-111111111001', '?fixture=Dark') },
    { route: 'item-detail', itemId: '11111111-1111-4111-8111-111111111001', fixture: 'dark' },
  );
  assert.equal(helpers.parseWebRoute('/route/unknown', ''), null);
  assert.equal(helpers.parseWebRoute('/api/sync', ''), null);
  assert.equal(helpers.buildWebRoutePath('vault'), '/route/vault');
  assert.equal(helpers.buildWebRoutePath('item-detail', 'abc-123'), '/route/item-detail/abc-123');

  // Root-relative assets for /route/* SPA depth + nginx fallback
  assert.ok(indexHtml.includes('href="/generated/spina-tokens.generated.css"'));
  assert.ok(indexHtml.includes('href="/app.css"'));
  assert.ok(indexHtml.includes('src="/app.js"'));
  assert.ok(i18nJs.includes('fetch(`/locales/${code}.json`'));
  assert.match(nginxConf, /location\s+\/route\/\s*\{\s*try_files\s+\$uri\s+\/index\.html;\s*\}/);

  // All 5 Faber flow contract IDs (id, data-testid, aria-label)
  for (const contractId of [
    'unlock-submit-button',
    'generator-button',
    'settings-button',
    'conflict-keep-local-button',
  ]) {
    assert.ok(indexHtml.includes(`id="${contractId}"`), `index.html missing id=${contractId}`);
    assert.ok(indexHtml.includes(`data-testid="${contractId}"`), `index.html missing data-testid=${contractId}`);
    if (contractId === 'settings-button') {
      assert.ok(indexHtml.includes('data-i18n-aria-label="header.settings"'), 'settings-button must localize aria-label');
    } else {
      assert.ok(indexHtml.includes(`aria-label="${contractId}"`), `index.html missing aria-label=${contractId}`);
    }
  }
  assert.ok(appJs.includes('control.id = "vault-first-item"'));
  assert.ok(appJs.includes('control.setAttribute("data-testid", "vault-first-item")'));
  assert.ok(appJs.includes('control.setAttribute("aria-label", "vault-first-item")'));
});

test('Multi-select click, range select, Select All, drag payload parsing, and atomic local bulk_move_folder', () => {
  const ordered = ['c1', 'c2', 'c3', 'c4'];

  // Plain click selects singly and exits multi-select
  const plain = helpers.resolveMultiSelectClick({
    orderedIds: ordered,
    selectedIds: new Set(['c1', 'c2']),
    anchorId: 'c1',
    clickedId: 'c3',
  });
  assert.deepEqual([...plain.selectedIds], ['c3']);
  assert.equal(plain.anchorId, 'c3');
  assert.equal(plain.multiSelectActive, false);

  // Ctrl/Cmd + Click toggles items on and off
  const addC1 = helpers.resolveMultiSelectClick({
    orderedIds: ordered,
    selectedIds: plain.selectedIds,
    anchorId: plain.anchorId,
    clickedId: 'c1',
    toggleModifier: true,
  });
  assert.deepEqual([...addC1.selectedIds].sort(), ['c1', 'c3']);
  assert.equal(addC1.multiSelectActive, true);

  const removeC3 = helpers.resolveMultiSelectClick({
    orderedIds: ordered,
    selectedIds: addC1.selectedIds,
    anchorId: addC1.anchorId,
    clickedId: 'c3',
    toggleModifier: true,
  });
  assert.deepEqual([...removeC3.selectedIds], ['c1']);
  assert.equal(removeC3.multiSelectActive, true);

  // Shift + Click selects contiguous anchored range (both forward and backward)
  const forward = helpers.resolveMultiSelectClick({
    orderedIds: ordered,
    selectedIds: new Set(['c2']),
    anchorId: 'c2',
    clickedId: 'c4',
    rangeModifier: true,
  });
  assert.deepEqual([...forward.selectedIds], ['c2', 'c3', 'c4']);
  assert.equal(forward.anchorId, 'c2');
  assert.equal(forward.multiSelectActive, true);

  const backward = helpers.resolveMultiSelectClick({
    orderedIds: ordered,
    selectedIds: forward.selectedIds,
    anchorId: 'c3',
    clickedId: 'c1',
    rangeModifier: true,
  });
  assert.deepEqual([...backward.selectedIds], ['c1', 'c2', 'c3']);
  assert.equal(backward.anchorId, 'c3');

  // Select All + Drag payload parser
  const all = helpers.resolveSelectAllIds(ordered);
  assert.deepEqual([...all.selectedIds], ordered);
  assert.equal(all.multiSelectActive, true);
  assert.deepEqual([...helpers.parseDragCipherIds(JSON.stringify({ session: 's1', ids: ['c1', 'c2', 'c1', ' '] }), 's1')], ['c1', 'c2']);
  assert.deepEqual([...helpers.parseDragCipherIds(JSON.stringify({ session: 'other', ids: ['c1'] }), 's1')], []);
  assert.deepEqual([...helpers.parseDragCipherIds('["c1","c2"]', 's1')], []);
  assert.deepEqual([...helpers.parseDragCipherIds('not-json', 's1')], []);

  // Atomic local bulk_move_folder matches Wave 1 contract invariants
  const basePayload = {
    folders: [
      { id: 'f-work', name: 'Work' },
      { id: 'f-personal', name: 'Personal' },
    ],
    ciphers: [
      { id: 'c-login', name: 'GitHub', folderId: null, organizationId: null, collectionIds: [], reprompt: 0, edit: true },
      { id: 'c-already', name: 'Slack', folderId: 'f-work', organizationId: null, collectionIds: [], reprompt: 0, edit: true },
      { id: 'c-reprompt', name: 'Bank', folderId: null, organizationId: null, collectionIds: [], reprompt: 1, edit: true },
      { id: 'c-org', name: 'Shared DB', folderId: null, organizationId: 'org-1', collectionIds: ['col-1'], reprompt: 0, edit: true },
      { id: 'c-trashed', name: 'Old Key', folderId: null, organizationId: null, collectionIds: [], deletedDate: '2026-12-01T00:00:00Z', edit: true },
    ],
  };

  assert.throws(
    () => helpers.applyLocalBulkMoveFolder({ payload: basePayload, ids: ['c-login'], folderId: 'non-existent' }),
    /Invalid destination folder/,
  );

  const blockedReprompt = helpers.applyLocalBulkMoveFolder({
    payload: basePayload,
    ids: ['c-login', 'c-already', 'c-reprompt', 'c-org', 'c-trashed', 'c-missing'],
    folderId: 'f-work',
    allowReprompt: false,
    nowIso: '2026-12-26T04:00:00Z',
  });
  assert.equal(blockedReprompt.result.ok, false);
  assert.equal(blockedReprompt.result.moved_count, 1);
  assert.equal(blockedReprompt.result.skipped_count, 4);
  assert.equal(blockedReprompt.result.failed_count, 1);
  assert.deepEqual([...blockedReprompt.result.moved_ids], ['c-login']);
  assert.deepEqual([...blockedReprompt.result.skipped_ids], ['c-already', 'c-org', 'c-trashed', 'c-missing']);
  assert.equal(blockedReprompt.result.failed[0].id, 'c-reprompt');
  assert.equal(blockedReprompt.result.failed[0].code, 'reprompt_required');
  assert.equal(blockedReprompt.payload.ciphers[0].folderId, 'f-work');
  assert.equal(blockedReprompt.payload.ciphers[2].folderId, null);

  // Remove from Folder when folderId === null with allowReprompt=true
  const removed = helpers.applyLocalBulkMoveFolder({
    payload: blockedReprompt.payload,
    ids: ['c-login', 'c-already', 'c-reprompt'],
    folderId: null,
    allowReprompt: true,
    nowIso: '2026-12-26T04:05:00Z',
  });
  assert.equal(removed.result.ok, true);
  assert.equal(removed.result.moved_count, 2);
  assert.equal(removed.result.skipped_count, 1);
  assert.equal(removed.payload.ciphers[0].folderId, null);
  assert.equal(removed.payload.ciphers[1].folderId, null);

  // Localized bulk summary formatting
  const enLocale = JSON.parse(fs.readFileSync(path.join(__dirname, 'locales', 'en.json'), 'utf8'));
  const tEn = (k, p = {}) => Object.entries(p).reduce((s, [pk, pv]) => s.replaceAll(`{${pk}}`, String(pv)), enLocale[k]);
  assert.equal(helpers.formatBulkMoveSummary({ moved_count: 3, skipped_count: 0, failed_count: 0 }, tEn), 'Moved 3 items');
  assert.equal(
    helpers.formatBulkMoveSummary({ moved_count: 2, skipped_count: 1, failed_count: 1 }, tEn),
    'Moved 2 items (1 skipped, 1 failed)',
  );
});

function createWebAppBehavioralHarness({ fixtureMode = false } = {}) {
  const enLocale = JSON.parse(fs.readFileSync(path.join(__dirname, 'locales', 'en.json'), 'utf8'));
  const translate = (key, params = null) => {
    let text = typeof enLocale[key] === 'string' ? enLocale[key] : key;
    if (params && typeof params === 'object') {
      for (const [k, v] of Object.entries(params)) {
        text = text.replaceAll(`{${k}}`, String(v));
      }
    }
    return text;
  };

  class MockClassList {
    constructor(el) {
      this.el = el;
      this.set = new Set();
    }
    add(...names) { names.forEach((n) => this.set.add(n)); }
    remove(...names) { names.forEach((n) => this.set.delete(n)); }
    toggle(name, force) {
      if (force === undefined) {
        if (this.set.has(name)) { this.set.delete(name); return false; }
        this.set.add(name); return true;
      }
      if (force) { this.set.add(name); return true; }
      this.set.delete(name); return false;
    }
    contains(name) { return this.set.has(name); }
  }

  class MockElement {
    constructor(tagName = 'div', id = '') {
      this.tagName = tagName.toUpperCase();
      this.id = id;
      this.children = [];
      this.parentNode = null;
      this.attributes = new Map();
      this.listeners = new Map();
      this.style = {};
      this.classList = new MockClassList(this);
      this.hidden = false;
      this.disabled = false;
      this.open = false;
      this.checked = false;
      this.value = '';
      this.type = '';
      this.returnValue = '';
      this.draggable = false;
      this._textContent = '';
      this.dataset = new Proxy({}, {
        get: (_, prop) => this.attributes.get(`data-${String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`),
        set: (_, prop, val) => {
          this.attributes.set(`data-${String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`, String(val));
          return true;
        },
      });
      if (id) this.attributes.set('id', id);
    }
    get isConnected() {
      let cur = this;
      while (cur) {
        if (cur === doc.body || cur === doc.documentElement) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    set className(val) {
      this.classList.set = new Set(String(val || '').split(/\s+/).filter(Boolean));
    }
    get className() {
      return [...this.classList.set].join(' ');
    }
    set textContent(val) {
      this._textContent = String(val ?? '');
      this.children = [];
    }
    get textContent() {
      if (this.children.length === 0) return this._textContent;
      return this._textContent + this.children.map((c) => c.textContent ?? '').join('');
    }
    get options() {
      return this.children;
    }
    get selectedOptions() {
      return this.children.filter((o) => o.value === this.value);
    }
    add(opt) {
      this.append(opt);
    }
    append(...nodes) {
      for (const n of nodes) {
        if (!n) continue;
        if (typeof n === 'object') {
          n.parentNode = this;
          this.children.push(n);
        }
      }
    }
    replaceChildren(...nodes) {
      for (const c of this.children) c.parentNode = null;
      this.children = [];
      this._textContent = '';
      this.append(...nodes);
    }
    remove() {
      if (!this.parentNode) return;
      this.parentNode.children = this.parentNode.children.filter((c) => c !== this);
      this.parentNode = null;
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
      if (k === 'id') this.id = String(v);
    }
    getAttribute(k) {
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    removeAttribute(k) {
      this.attributes.delete(k);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      if (!this.listeners.has(type)) return;
      this.listeners.set(type, this.listeners.get(type).filter((f) => f !== fn));
    }
    dispatchEvent(event) {
      event.target = event.target ?? this;
      event.currentTarget = this;
      event.preventDefault = event.preventDefault ?? (() => { event.defaultPrevented = true; });
      event.stopPropagation = event.stopPropagation ?? (() => { event.propagationStopped = true; });
      for (const fn of [...(this.listeners.get(event.type) ?? [])]) {
        fn(event);
      }
      return !event.defaultPrevented;
    }
    click() {
      this.dispatchEvent({ type: 'click', ctrlKey: false, metaKey: false, shiftKey: false });
    }
    focus() {}
    reset() {}
    showModal() { this.open = true; }
    close(val = '') {
      this.returnValue = val;
      this.open = false;
      this.dispatchEvent({ type: 'close' });
    }
    getBoundingClientRect() {
      return { left: 20, top: 20, right: 220, bottom: 52, width: 200, height: 32 };
    }
    contains(target) {
      if (target === this) return true;
      return this.children.some((c) => typeof c.contains === 'function' && c.contains(target));
    }
    closest(sel) {
      if (sel === 'button, a' && (this.tagName === 'BUTTON' || this.tagName === 'A')) return this;
      return null;
    }
    querySelectorAll(sel) {
      const out = [];
      const walk = (node) => {
        for (const c of node.children || []) {
          if (matchesSelector(c, sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] ?? null;
    }
  }

  function matchesSelector(el, sel) {
    if (!el || !el.tagName) return false;
    const parts = sel.split(',').map((s) => s.trim()).filter(Boolean);
    return parts.some((part) => {
      if (part.startsWith('#')) return el.id === part.slice(1);
      if (part.startsWith('.')) return el.classList.contains(part.slice(1));
      if (part === '[role="status"]') return el.getAttribute('role') === 'status';
      if (part === '[aria-expanded="true"]') return el.getAttribute('aria-expanded') === 'true';
      if (part === 'dialog[open]') return el.tagName === 'DIALOG' && el.open === true;
      if (part === 'button[type="submit"]') return el.tagName === 'BUTTON' && el.type === 'submit';
      return el.tagName.toLowerCase() === part.toLowerCase();
    });
  }

  const byId = new Map();
  const docListeners = new Map();
  const body = new MockElement('body');
  const docEl = new MockElement('html');
  docEl.append(body);

  function ensureId(id, tag = 'div') {
    if (!byId.has(id)) {
      const el = new MockElement(tag, id);
      body.append(el);
      byId.set(id, el);
    }
    return byId.get(id);
  }

  // Seed key structural IDs from apps/web/index.html
  for (const [id, tag] of [
    ['login', 'form'], ['email', 'input'], ['password', 'input'], ['authenticator', 'input'],
    ['vault', 'section'], ['search', 'input'], ['vault-folder', 'select'], ['vault-folder-list', 'div'],
    ['vault-kind', 'select'], ['vault-favorites', 'input'], ['sync-status', 'p'],
    ['bulk-action-bar', 'div'], ['bulk-selected-count', 'span'], ['bulk-select-all', 'button'],
    ['bulk-clear-selection', 'button'], ['bulk-move-folder', 'button'], ['bulk-remove-folder', 'button'],
    ['items', 'ul'], ['detail', 'article'], ['health', 'dialog'], ['health-report', 'div'],
    ['generator', 'dialog'], ['generator-form', 'form'], ['verification', 'dialog'], ['proof', 'input'],
    ['verification-reason', 'p'], ['editor', 'dialog'], ['edit-form', 'form'], ['creator', 'dialog'],
    ['create-form', 'form'], ['import-vault', 'button'], ['import-dialog', 'dialog'], ['import-form', 'form'],
    ['import-format', 'select'], ['import-file', 'input'], ['import-file-name', 'p'],
    ['import-preview', 'section'], ['import-detected-format', 'span'], ['import-stat-total', 'strong'],
    ['import-stat-folders', 'strong'], ['import-stat-duplicates', 'strong'], ['import-stat-skipped', 'strong'],
    ['import-type-breakdown', 'div'], ['import-duplicate-strategy', 'select'], ['import-sample-list', 'ul'],
    ['import-warnings-panel', 'details'], ['import-warnings-summary', 'summary'], ['import-warnings-list', 'ul'],
    ['import-status', 'p'], ['import-close', 'button'], ['import-confirm', 'button'],
    ['confirm-dialog', 'dialog'], ['security-dialog', 'dialog'], ['sync-conflict-dialog', 'dialog'],
    ['autofill-dialog', 'dialog'], ['copy-toast', 'div'], ['vault-health', 'button'],
    ['lock', 'button'], ['sync', 'button'], ['save-local-vault', 'button'], ['new-item', 'button'],
    ['manage-lifecycle', 'button'], ['reveal-on-hover', 'input'], ['local-create-submit', 'button'],
    ['local-open-submit', 'button'], ['create-kind', 'select'], ['create-fields', 'div'],
    ['create-inputs', 'fieldset'], ['create-save', 'button'], ['create-close', 'button'], ['create-status', 'p'],
    ['edit-field', 'select'], ['edit-name', 'input'], ['edit-text', 'input'], ['edit-notes', 'textarea'],
    ['edit-password', 'input'], ['edit-favorite', 'select'], ['edit-folder', 'select'],
    ['edit-save', 'button'], ['edit-close', 'button'], ['edit-status', 'p'],
    ['edit-name-label', 'label'], ['edit-notes-label', 'label'], ['edit-password-label', 'label'],
    ['edit-favorite-label', 'label'], ['edit-folder-label', 'label'],
  ]) {
    ensureId(id, tag);
  }
  byId.get('import-format').value = 'auto';
  byId.get('import-duplicate-strategy').value = 'skip';
  byId.get('reveal-on-hover').checked = true;
  const submitBtn = new MockElement('button');
  submitBtn.type = 'submit';
  byId.get('login').append(submitBtn);

  const doc = {
    documentElement: docEl,
    body,
    activeElement: body,
    createElement: (tag) => new MockElement(tag),
    createElementNS: (_, tag) => new MockElement(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
    querySelector: (sel) => {
      if (sel.startsWith('#')) return ensureId(sel.slice(1));
      return body.querySelector(sel);
    },
    querySelectorAll: (sel) => body.querySelectorAll(sel),
    addEventListener: (type, fn) => {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatchEvent: (event) => {
      event.preventDefault = event.preventDefault ?? (() => { event.defaultPrevented = true; });
      event.stopPropagation = event.stopPropagation ?? (() => { event.propagationStopped = true; });
      for (const fn of [...(docListeners.get(event.type) ?? [])]) fn(event);
    },
  };

  // Minimal deterministic 1PIF parser + vault adapter mirroring core/claviger-import & web-crypto contracts
  function parseTest1Pif(bytes) {
    const text = new TextDecoder().decode(bytes);
    const lines = text.split(/\r?\n/);
    const folders = new Map();
    const records = [];
    const parseWarnings = [];
    const trashedWarnings = [];
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx].trim();
      if (!line || /^\*{3}.*\*{3}$/.test(line)) continue;
      let rec;
      try {
        rec = JSON.parse(line);
      } catch {
        parseWarnings.push({ line: idx + 1, code: 'malformed_1pif_line', message: `Malformed 1PIF record on line ${idx + 1}` });
        continue;
      }
      if (rec.trashed) {
        trashedWarnings.push({ line: idx + 1, code: 'skipped_trashed_item', message: `Skipped trashed item: ${rec.title || rec.uuid}` });
        continue;
      }
      if (rec.typeName === 'system.folder.Regular') {
        folders.set(rec.uuid, { tempId: rec.uuid, name: rec.title || 'Folder' });
      } else {
        records.push(rec);
      }
    }
    return { folders: [...folders.values()], records, warnings: [...parseWarnings, ...trashedWarnings] };
  }

  class MockOpenVault {
    constructor(_email, _password, _kdf, _wrappedKey, dataJson) {
      this.refresh(dataJson);
    }
    refresh(dataStr) {
      const data = JSON.parse(dataStr);
      this._folders = data.folders ?? [];
      this._ciphers = data.ciphers ?? [];
    }
    folders() {
      return JSON.stringify(this._folders);
    }
    summaries() {
      return JSON.stringify(this._ciphers.map((c) => ({
        id: c.id,
        name: c.name,
        kind: c.type === 3 ? 'card' : c.type === 2 ? 'note' : 'login',
        favorite: Boolean(c.favorite),
        folderId: c.folderId ?? null,
        reprompt: Boolean(c.reprompt),
        subtitle: c.login?.username || (c.type === 3 ? c.card?.brand : '') || '',
        host: c.login?.uris?.[0]?.uri || '',
      })));
    }
    fields(id) {
      const c = this._ciphers.find((x) => x.id === id);
      return JSON.stringify({
        protected: Boolean(c?.reprompt),
        hasTOTP: false,
        fields: c?.login ? [
          { id: 'username', label: 'Username', value: c.login.username || '', hidden: false },
          { id: 'password', label: 'Password', value: c.login.password || '', hidden: true },
        ] : [],
        attachments: [],
        passkeys: [],
      });
    }
    import_preview(bytes, format) {
      if (format !== 'auto' && format !== '1pif') throw new Error('unsupported_format');
      const parsed = parseTest1Pif(bytes);
      const dedupKey = (kind, name, username, uri) => `${kind}|${(name || '').trim().toLowerCase()}|${(username || '').trim().toLowerCase()}|${(uri || '').trim().toLowerCase()}`;
      const existingKeys = new Set(this._ciphers.map((c) => dedupKey(
        c.type ?? 1,
        c.name,
        c.login?.username || '',
        c.login?.uris?.[0]?.uri || '',
      )));
      let dupCount = 0;
      const sampleItems = parsed.records.map((r) => {
        const isCard = r.typeName === 'wallet.financial.CreditCard';
        const kind = isCard ? 3 : 1;
        const isDuplicate = existingKeys.has(dedupKey(
          kind,
          r.title,
          r.secureContents?.username || '',
          r.location || '',
        ));
        if (isDuplicate) dupCount += 1;
        return { name: r.title, subtitle: r.location || '', isDuplicate };
      });
      const counts = {
        total: parsed.records.length,
        login: parsed.records.filter((r) => r.typeName === 'webforms.WebForm').length,
        card: parsed.records.filter((r) => r.typeName === 'wallet.financial.CreditCard').length,
        note: 0,
        identity: 0,
        sshKey: 0,
      };
      return JSON.stringify({
        format: '1pif',
        counts,
        folderCount: parsed.folders.length,
        duplicateCount: dupCount,
        skippedCount: parsed.warnings.filter((w) =>
          w.code === 'skipped_trashed_item' || w.code === 'malformed_1pif_line'
        ).length,
        sampleItems,
        warnings: parsed.warnings,
      });
    }
    prepare_import(bytes, format, skipDuplicates) {
      if (format !== 'auto' && format !== '1pif') throw new Error('unsupported_format');
      const parsed = parseTest1Pif(bytes);
      const dedupKey = (kind, name, username, uri) => `${kind}|${(name || '').trim().toLowerCase()}|${(username || '').trim().toLowerCase()}|${(uri || '').trim().toLowerCase()}`;
      const existingKeys = new Set(this._ciphers.map((c) => dedupKey(
        c.type ?? 1,
        c.name,
        c.login?.username || '',
        c.login?.uris?.[0]?.uri || '',
      )));
      let duplicatesSkipped = 0;
      const ciphersToCreate = [];
      for (const r of parsed.records) {
        const isCard = r.typeName === 'wallet.financial.CreditCard';
        const kind = isCard ? 3 : 1;
        if (skipDuplicates && existingKeys.has(dedupKey(
          kind,
          r.title,
          r.secureContents?.username || '',
          r.location || '',
        ))) {
          duplicatesSkipped += 1;
          continue;
        }
        ciphersToCreate.push(isCard ? {
          type: 3,
          name: r.title,
          folderId: r.folderUuid ?? null,
          favorite: false,
          reprompt: 0,
          card: { cardholderName: r.secureContents?.cardholder || '', brand: r.secureContents?.type || 'Visa', number: r.secureContents?.ccnum ? `2.iv|enc-${r.secureContents.ccnum.slice(-4)}|mac` : '' },
        } : {
          type: 1,
          name: r.title,
          folderId: r.folderUuid ?? null,
          favorite: false,
          reprompt: 0,
          login: { username: r.secureContents?.username || '', password: r.secureContents?.password ? '2.iv|enc-pw|mac' : '', uris: r.location ? [{ uri: r.location, match: null }] : [] },
        });
      }
      return JSON.stringify({
        foldersToCreate: parsed.folders,
        ciphersToCreate,
        duplicatesSkipped,
      });
    }
    free() {}
  }

  const clipboardWrites = [];
  // Strip static ES module imports from app.js so we can inject real i18n/local-vault + MockOpenVault
  const strippedAppJs = appJs.replace(/import\s+[\s\S]*?from\s+["'][^"']+["'];\s*/g, '');
  const sandbox = {
    document: doc,
    window: {
      innerWidth: 1280,
      innerHeight: 800,
      localStorage: { getItem: () => null, setItem: () => {} },
      addEventListener: () => {},
      __CLAVIGER_FIXTURE_MODE__: fixtureMode,
    },
    __CLAVIGER_FIXTURE_MODE__: fixtureMode,
    location: { protocol: 'https:', origin: 'https://vault.test', pathname: '/', search: '' },
    history: { pushState: () => {}, replaceState: () => {} },
    navigator: { clipboard: { writeText: async (val) => { clipboardWrites.push(String(val)); } } },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    URL,
    URLSearchParams,
    Headers: globalThis.Headers,
    Set,
    Map,
    Array,
    Object,
    Number,
    String,
    Boolean,
    JSON,
    Math,
    Date,
    Error,
    Promise,
    BigInt,
    setTimeout: (fn, ms, ...args) => {
      const id = setTimeout(fn, ms, ...args);
      id?.unref?.();
      return id;
    },
    clearTimeout,
    setInterval: (fn, ms, ...args) => {
      const id = setInterval(fn, ms, ...args);
      id?.unref?.();
      return id;
    },
    clearInterval,
    performance,
    Option: function Option(text, value = text) {
      const opt = new MockElement('option');
      opt.textContent = text;
      opt.value = value;
      return opt;
    },
    initCrypto: async () => {},
    OpenVault: MockOpenVault,
    create_local_vault_keys: () => '{}',
    derive_local_vault_keys: () => '{}',
    make_passphrase: () => 'alpha-beta-gamma-delta',
    make_password: () => 'SynthPass!2026',
    server_password_hash: () => 'hash',
    attachmentDigest: async () => 'digest',
    clearAttachmentRecovery: async () => {},
    readAttachmentRecovery: async () => null,
    retainAttachmentRecovery: async () => {},
    renderBrandBadge: () => {},
    initI18n: async () => 'en',
    populateLanguageSelect: () => {},
    setLocale: async () => 'en',
    t: translate,
  };

  return import('./local-vault.js').then((lv) => {
    Object.assign(sandbox, {
      MAX_LOCAL_VAULT_BYTES: lv.MAX_LOCAL_VAULT_BYTES,
      createLocalVaultBundle: lv.createLocalVaultBundle,
      generateKeyfileBytes: lv.generateKeyfileBytes,
      normalizeVaultFileName: lv.normalizeVaultFileName,
      openLocalVaultBundle: lv.openLocalVaultBundle,
      sealLocalVaultEnvelope: lv.sealLocalVaultEnvelope,
    });
    vm.runInNewContext(
      `${strippedAppJs}
globalThis.__harness = {
  activateLocalVault(bundle, password, fileHandle) {
    activateLocalVaultSession(bundle, password, fileHandle);
  },
  getState: () => ({
    summaries,
    selected,
    selectedCipherIds: [...selectedCipherIds],
    multiSelectActive,
    localPayload: localVaultState?.payload,
    openVault,
  }),
  applyFixtureWebRoute,
  renderDetail,
  handleImportFileSelected,
  commitWebImport,
};`,
      sandbox,
      { filename: 'apps/web/app.js#behavioral-harness' },
    );
    return { ...sandbox.__harness, doc, byId, lv, translate, clipboardWrites };
  });
}

test('Web Vault DOM behavioral flow: multi-select, bulk bar, context menu Move/Remove, and drag-and-drop to sidebar folders', async () => {
  const h = await createWebAppBehavioralHarness();
  const envKey = new Uint8Array(32).fill(0x21);
  const rawSaltB64 = h.lv.bytesToBase64(new Uint8Array(32).fill(0x11));
  let sealedDiskBytes = null;
  const fakeFileHandle = {
    createWritable: async () => ({
      write: async (bytes) => { sealedDiskBytes = bytes; },
      close: async () => {},
    }),
  };

  const fWork = '11111111-1111-4111-8111-000000000001';
  const fPersonal = '11111111-1111-4111-8111-000000000002';
  const c1 = '22222222-2222-4222-8222-000000000001';
  const c2 = '22222222-2222-4222-8222-000000000002';
  const c3 = '22222222-2222-4222-8222-000000000003';

  const payload = {
    profile: { id: 'acct-1', email: 'local.claviger', key: '2.iv|ct|mac', securityStamp: 'st-1', organizations: [] },
    folders: [
      { id: fWork, name: 'Work' },
      { id: fPersonal, name: 'Personal' },
    ],
    collections: [],
    ciphers: [
      { id: c1, type: 1, name: 'Alpha', folderId: null, organizationId: null, collectionIds: [], reprompt: 0, edit: true, login: { username: 'a', password: 'p1', uris: [] } },
      { id: c2, type: 1, name: 'Beta', folderId: null, organizationId: null, collectionIds: [], reprompt: 0, edit: true, login: { username: 'b', password: 'p2', uris: [] } },
      { id: c3, type: 1, name: 'Gamma', folderId: null, organizationId: null, collectionIds: [], reprompt: 0, edit: true, login: { username: 'g', password: 'p3', uris: [] } },
    ],
    policies: [],
  };

  h.activateLocalVault({
    fileName: 'Test.claviger',
    email: 'local.claviger',
    accountId: 'acct-1',
    securityStamp: 'st-1',
    wrappedKey: '2.iv|ct|mac',
    kdf: h.lv.DEFAULT_ARGON2ID_KDF,
    rawSaltB64,
    effectiveSaltHex: '00'.repeat(32),
    hasKeyfile: false,
    envelopeKeyBytes: envKey,
    payload,
  }, 'MasterPw!2026', fakeFileHandle);

  const itemsList = h.byId.get('items');
  const bulkBar = h.byId.get('bulk-action-bar');
  const bulkCount = h.byId.get('bulk-selected-count');
  const rowButtons = () => itemsList.children.map((li) => li.children[0]);

  assert.equal(rowButtons().length, 3);
  assert.equal(bulkBar.hidden, true);

  // 1. Plain click selects Alpha, then Shift+Click on Gamma selects range [Alpha, Beta, Gamma]
  rowButtons()[0].dispatchEvent({ type: 'click', ctrlKey: false, metaKey: false, shiftKey: false });
  assert.equal(bulkBar.hidden, true);
  rowButtons()[2].dispatchEvent({ type: 'click', ctrlKey: false, metaKey: false, shiftKey: true });
  assert.equal(bulkBar.hidden, false);
  assert.equal(bulkCount.textContent, '3 selected');
  assert.deepEqual([...h.getState().selectedCipherIds], [c1, c2, c3]);

  // 2. Ctrl+Click toggles Beta off -> 2 selected
  rowButtons()[1].dispatchEvent({ type: 'click', ctrlKey: true, metaKey: false, shiftKey: false });
  assert.deepEqual([...h.getState().selectedCipherIds].sort(), [c1, c3]);
  assert.equal(bulkCount.textContent, '2 selected');

  // 3. Escape clears multi-select; Ctrl+A selects all 3
  h.doc.dispatchEvent({ type: 'keydown', key: 'Escape' });
  assert.equal(bulkBar.hidden, true);
  h.doc.dispatchEvent({ type: 'keydown', key: 'a', ctrlKey: true, metaKey: false, altKey: false });
  assert.equal(bulkBar.hidden, false);
  assert.equal(bulkCount.textContent, '3 selected');

  // 4. Drag-and-drop multi-selected items onto sidebar folder "Work"
  const dragMap = new Map();
  const dt = {
    types: ['application/x-claviger-cipher-ids'],
    effectAllowed: '',
    dropEffect: '',
    setData: (k, v) => dragMap.set(k, v),
    getData: (k) => dragMap.get(k) ?? '',
    setDragImage: () => {},
  };
  rowButtons()[0].dispatchEvent({ type: 'dragstart', dataTransfer: dt });
  const parsedDrag = JSON.parse(dragMap.get('application/x-claviger-cipher-ids'));
  assert.equal(typeof parsedDrag.session, 'string');
  assert.ok(parsedDrag.session.length > 0);
  assert.deepEqual(parsedDrag.ids, [c1, c2, c3]);

  const folderChips = h.byId.get('vault-folder-list').children;
  const workChip = folderChips.find((c) => c.dataset.folderId === fWork);
  assert.ok(workChip, 'Sidebar Work folder chip must exist');
  workChip.dispatchEvent({ type: 'dragover', dataTransfer: dt });
  assert.equal(workChip.classList.contains('is-drop-target'), true);
  workChip.dispatchEvent({ type: 'drop', dataTransfer: dt });

  const waitUntil = async (pred, msg) => {
    const deadline = Date.now() + 1000;
    while (Date.now() < deadline) {
      if (pred()) return;
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.ok(pred(), msg);
  };

  // Wait for async seal + persist and reopen envelope to verify every folder assignment persisted.
  await waitUntil(
    () => sealedDiskBytes instanceof Uint8Array && h.getState().localPayload.ciphers.every((c) => c.folderId === fWork),
    'Bulk move must seal & persist local .claviger bytes',
  );
  const reopenedBulk = await h.lv.openLocalVaultBundle({
    rawBytes: sealedDiskBytes,
    fileName: 'BulkTest.claviger',
    password: 'BulkMaster!2026',
    deriveKeysFn: () => JSON.stringify({ envelopeKey: h.lv.bytesToBase64(envKey) }),
  });
  assert.deepEqual(
    Object.fromEntries(reopenedBulk.payload.ciphers.map((c) => [c.id, c.folderId])),
    { [c1]: fWork, [c2]: fWork, [c3]: fWork },
    'Reopened sealed .claviger vault must contain exact expected ID->folder map',
  );
  // Rows must remain draggable after bulk move completes!
  assert.equal(rowButtons()[0].draggable, true, 'Rows must stay draggable after bulk move completes');
  assert.equal(h.byId.get('sync-status').textContent, 'Moved 3 items');

  // 5. Context menu "Move to Folder" -> "Personal" and "Remove from Folder"
  rowButtons()[0].dispatchEvent({ type: 'contextmenu', clientX: 50, clientY: 50 });
  const menu = h.doc.body.children.find((el) => el.classList.contains('claviger-context-menu'));
  assert.ok(menu, 'Context menu must open on right-click');
  const moveBtn = menu.children.find((b) => b.textContent.includes('Move to Folder'));
  assert.ok(moveBtn, 'Context menu must include Move to Folder');
  moveBtn.click();
  const submenu = h.doc.body.children.find((el) => el.classList.contains('claviger-context-submenu'));
  assert.ok(submenu, 'Move to Folder must open folder submenu');
  const personalSubBtn = submenu.children.find((b) => b.textContent === 'Personal');
  personalSubBtn.click();

  await waitUntil(
    () => h.getState().localPayload.ciphers.every((c) => c.folderId === fPersonal),
    'Context menu Move to Folder must move all selected items to Personal',
  );

  rowButtons()[0].dispatchEvent({ type: 'contextmenu', clientX: 50, clientY: 50 });
  const menu2 = h.doc.body.children.find((el) => el.classList.contains('claviger-context-menu'));
  const removeBtn = menu2.children.find((b) => b.textContent.includes('Remove from Folder'));
  assert.ok(removeBtn && !removeBtn.disabled);
  removeBtn.click();

  await waitUntil(
    () => h.getState().localPayload.ciphers.every((c) => c.folderId === null),
    `Expected all folderIds null, got ${JSON.stringify(h.getState().localPayload.ciphers.map((c) => c.folderId))}`,
  );
});

test('IMPORT-1PIF behavioral flow: preview, warnings, duplicate handling, and commit into sealed .claviger vault', async () => {
  const h = await createWebAppBehavioralHarness();
  const envKey = new Uint8Array(32).fill(0x33);
  const envKeyB64 = h.lv.bytesToBase64(envKey);
  const rawSaltB64 = h.lv.bytesToBase64(new Uint8Array(32).fill(0x44));
  let sealedDiskBytes = null;
  const fakeFileHandle = {
    createWritable: async () => ({
      write: async (bytes) => { sealedDiskBytes = bytes; },
      close: async () => {},
    }),
  };

  const payload = h.lv.buildEmptySyncPayload({
    accountId: 'acct-1pif',
    email: 'import-test.claviger',
    wrappedKey: '2.iv|ct|mac',
    securityStamp: 'st-1pif',
  });
  payload.ciphers.push({
    id: 'existing-dup-id',
    type: 1,
    name: 'Existing Site',
    folderId: null,
    organizationId: null,
    login: { username: 'u1', password: 'p1', uris: [{ uri: 'https://existing.example' }] },
  });

  h.activateLocalVault({
    fileName: 'Import1PIF.claviger',
    email: 'import-test.claviger',
    accountId: 'acct-1pif',
    securityStamp: 'st-1pif',
    wrappedKey: '2.iv|ct|mac',
    kdf: h.lv.DEFAULT_ARGON2ID_KDF,
    rawSaltB64,
    effectiveSaltHex: '00'.repeat(32),
    hasKeyfile: false,
    envelopeKeyBytes: envKey,
    payload,
  }, 'ImportMaster!2026', fakeFileHandle);

  const importDialog = h.byId.get('import-dialog');
  importDialog.open = true;

  const onePifContent = [
    JSON.stringify({ uuid: 'folder-1p-1', typeName: 'system.folder.Regular', title: '1P Imported' }),
    '***5642bee8-a5ff-11dc-8314-0800200c9a66***',
    JSON.stringify({
      uuid: 'item-1p-login',
      typeName: 'webforms.WebForm',
      title: 'GitHub 1PIF',
      folderUuid: 'folder-1p-1',
      location: 'https://github.com/login',
      secureContents: { username: 'octocat', password: '1p-synth-password' },
    }),
    '***5642bee8-a5ff-11dc-8314-0800200c9a66***',
    JSON.stringify({
      uuid: 'item-1p-dup',
      typeName: 'webforms.WebForm',
      title: 'Existing Site',
      location: 'https://existing.example',
      secureContents: { username: 'u1', password: 'p1' },
    }),
    '***5642bee8-a5ff-11dc-8314-0800200c9a66***',
    JSON.stringify({
      uuid: 'item-1p-card',
      typeName: 'wallet.financial.CreditCard',
      title: 'Travel Visa',
      secureContents: { cardholder: 'Alex', type: 'Visa', ccnum: '4242424242424242' },
    }),
    '***5642bee8-a5ff-11dc-8314-0800200c9a66***',
    JSON.stringify({
      uuid: 'item-1p-trashed',
      typeName: 'webforms.WebForm',
      title: 'Deleted Account',
      trashed: true,
    }),
    '***5642bee8-a5ff-11dc-8314-0800200c9a66***',
    '{broken-json-record',
  ].join('\n');

  const bytes = new TextEncoder().encode(onePifContent);
  await h.handleImportFileSelected({
    name: 'export.1pif',
    size: bytes.byteLength,
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  });

  // 1. Preview assertions (UI contract matches Rust ImportFormat::OnePif serialization '1pif' and skippedCount)
  assert.equal(h.byId.get('import-preview').hidden, false);
  assert.equal(h.byId.get('import-detected-format').textContent, '1pif');
  assert.equal(h.byId.get('import-stat-total').textContent, '3');
  assert.equal(h.byId.get('import-stat-folders').textContent, '1');
  assert.equal(h.byId.get('import-stat-duplicates').textContent, '1');
  assert.equal(h.byId.get('import-stat-skipped').textContent, '2');
  assert.equal(h.byId.get('import-confirm').textContent, 'Import (2)');
  assert.equal(h.byId.get('import-confirm').disabled, false);

  // 2. Warnings assertions (matches real Rust parse_1pif order: malformed line 11 first, trashed record line 9 second)
  assert.equal(h.byId.get('import-warnings-panel').hidden, false);
  assert.equal(h.byId.get('import-warnings-summary').textContent, 'Warnings (2)');
  const warningTexts = h.byId.get('import-warnings-list').children.map((li) => li.textContent);
  assert.equal(warningTexts.length, 2);
  assert.match(warningTexts[0], /^#11 · /);
  assert.match(warningTexts[1], /^#9 · /);

  // 3. Commit assertions + real AES-256-GCM .claviger round-trip
  await h.commitWebImport({ preventDefault: () => {} });
  assert.equal(importDialog.open, false);
  assert.equal(h.byId.get('sync-status').textContent, 'Imported 2 items, 1 folders (1 skipped).');
  assert.ok(sealedDiskBytes instanceof Uint8Array);

  const reopened = await h.lv.openLocalVaultBundle({
    rawBytes: sealedDiskBytes,
    fileName: 'Import1PIF.claviger',
    password: 'ImportMaster!2026',
    deriveKeysFn: () => JSON.stringify({ envelopeKey: envKeyB64 }),
  });
  assert.equal(reopened.payload.folders.length, 1);
  assert.equal(reopened.payload.folders[0].name, '1P Imported');
  assert.equal(reopened.payload.ciphers.length, 3);
  const importedLogin = reopened.payload.ciphers.find((c) => c.name === 'GitHub 1PIF');
  assert.ok(importedLogin);
  assert.equal(importedLogin.folderId, reopened.payload.folders[0].id);
  assert.equal(typeof importedLogin.login?.password, 'string');
  assert.ok(importedLogin.login.password.startsWith('2.'), 'Imported password must remain encrypted in sealed envelope');
  const importedCard = reopened.payload.ciphers.find((c) => c.name === 'Travel Visa');
  assert.ok(importedCard);
  assert.equal(typeof importedCard.card?.number, 'string');
  assert.ok(importedCard.card.number.startsWith('2.'), 'Imported card number must remain encrypted in sealed envelope');
  assert.equal(importedCard.folderId, null);
});

test('Fixture item-detail handles missing attachments without TypeError, renders inline Copy buttons, and toggles Notes Preview | Raw', async () => {
  const h = await createWebAppBehavioralHarness({ fixtureMode: true });
  h.applyFixtureWebRoute({ route: 'item-detail', itemId: '11111111-1111-4111-8111-111111111001', fixture: 'light' });

  const detail = h.byId.get('detail');
  assert.ok(detail.querySelectorAll('.detail-row').length >= 4);

  // All 4 fixture items render cleanly without attachments TypeError
  for (const item of h.getState().summaries) {
    h.renderDetail(item);
  }

  // Re-open GitHub item (Login with Username, Password, TOTP, Website, Notes)
  h.applyFixtureWebRoute({ route: 'item-detail', itemId: '11111111-1111-4111-8111-111111111001', fixture: 'light' });
  const copyButtons = detail.querySelectorAll('.detail-row-copy-btn');
  assert.equal(copyButtons.length, 4, 'Expected inline Copy buttons on Username, Password, One-Time Code, and Website rows');

  for (const btn of copyButtons) {
    btn.click();
  }
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual([...h.clipboardWrites], [
    'dev@claviger.invalid',
    'synthetic-demo-value-only',
    '482910',
    'https://github.com/login',
  ]);

  // Notes segmented Preview | Raw toggle
  const modeToggle = detail.querySelector('.notes-mode-toggle');
  assert.ok(modeToggle, 'Notes row must render paired Preview | Raw toggle');
  const [previewBtn, rawBtn] = modeToggle.children;
  assert.equal(previewBtn.textContent, 'Preview');
  assert.equal(rawBtn.textContent, 'Raw');
  assert.equal(previewBtn.classList.contains('is-active'), true);
  assert.equal(rawBtn.classList.contains('is-active'), false);

  const mdPreview = detail.querySelector('.md-preview');
  const rawMono = detail.querySelectorAll('.mono').find((el) => el.textContent.includes('Synthetic login item'));
  assert.ok(mdPreview && rawMono);
  assert.equal(mdPreview.hidden, false);
  assert.equal(rawMono.hidden, true);

  rawBtn.click();
  assert.equal(mdPreview.hidden, true);
  assert.equal(rawMono.hidden, false);
  assert.equal(rawBtn.classList.contains('is-active'), true);
  assert.equal(previewBtn.classList.contains('is-active'), false);

  previewBtn.click();
  assert.equal(mdPreview.hidden, false);
  assert.equal(rawMono.hidden, true);
  assert.equal(previewBtn.classList.contains('is-active'), true);
});

test('Fixture generator Empty and large-type Populated routes render without ReferenceError or missing grid', async () => {
  const h = await createWebAppBehavioralHarness({ fixtureMode: true });

  h.applyFixtureWebRoute({ route: 'generator', itemId: null, fixture: 'empty' });
  const generatedValue = h.byId.get('generated-value');
  const generatorDialog = h.byId.get('generator');
  const generatorStrength = h.byId.get('generator-strength');
  const generatorStatus = h.byId.get('generator-status');
  const copyGeneratedBtn = h.byId.get('copy-generated');
  assert.equal(generatorDialog.open, true);
  assert.equal(generatedValue.value, '');
  assert.equal(generatorStrength.hidden, true);
  assert.equal(generatorStatus.textContent, '');
  assert.equal(copyGeneratedBtn.disabled, true);

  h.applyFixtureWebRoute({ route: 'large-type', itemId: null, fixture: 'populated' });
  const largeTypeDialog = h.byId.get('large-type');
  const largeTypeGrid = h.byId.get('large-type-grid');
  assert.equal(largeTypeDialog.open, true);
  assert.equal(largeTypeGrid.children.length, 16);
});
