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
exports.buildWebRoutePath = buildWebRoutePath;`,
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

test('Web Vault UI strips redundant trailing detail-row icon buttons and wires hover-reveal setting', () => {
  assert.match(indexHtml, /id="reveal-on-hover"[^>]*type="checkbox"[^>]*checked/);
  assert.match(indexHtml, /data-i18n="security\.revealOnHover"/);
  assert.match(appJs, /HOVER_REVEAL_DELAY_MS\s*=\s*120/);
  assert.match(appJs, /COPIED_CUE_MS\s*=\s*1200/);
  assert.match(appJs, /addEventListener\("pointerenter"/);
  assert.match(appJs, /addEventListener\("contextmenu"/);
  // Ensure old trailing eye/copy/large-type buttons are removed from appendDetailFieldRow
  const fnStart = appJs.indexOf('const appendDetailFieldRow = (card, field) => {');
  const fnEnd = appJs.indexOf('const { primaryFields, secondaryFields } = partitionDetailFields');
  assert.ok(fnStart !== -1 && fnEnd > fnStart);
  const fnBody = appJs.slice(fnStart, fnEnd);
  assert.doesNotMatch(fnBody, /iconButton\(actions,\s*"eye"/);
  assert.doesNotMatch(fnBody, /iconButton\(actions,\s*"copy"/);
  assert.doesNotMatch(fnBody, /iconButton\(actions,\s*"large-type"/);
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

  // All 7 routes parse cleanly
  for (const route of ['locked', 'vault', 'item-detail', 'generator', 'settings', 'sync-conflict', 'autofill']) {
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
    assert.ok(indexHtml.includes(`aria-label="${contractId}"`), `index.html missing aria-label=${contractId}`);
  }
  assert.ok(appJs.includes('control.id = "vault-first-item"'));
  assert.ok(appJs.includes('control.setAttribute("data-testid", "vault-first-item")'));
  assert.ok(appJs.includes('control.setAttribute("aria-label", "vault-first-item")'));
});
