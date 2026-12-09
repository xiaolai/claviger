import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..', '..');
const webAppJsPath = path.join(repoRoot, 'apps', 'web', 'app.js');

function loadVisibilityHarness() {
  const source = fs.readFileSync(webAppJsPath, 'utf8');
  const extendMatch = source.match(/function extendIdle\([\s\S]*?\n\}\n/);
  assert.ok(extendMatch, 'web/app.js must define extendIdle');
  const fnMatch = source.match(/function handleVisibilityChange\([\s\S]*?\n\}\n/);
  assert.ok(fnMatch, 'web/app.js must define handleVisibilityChange');
  assert.ok(
    source.includes('document.addEventListener("visibilitychange", () => handleVisibilityChange(document.hidden));'),
    'web/app.js must wire visibilitychange to handleVisibilityChange(document.hidden)'
  );
  assert.ok(
    source.includes('document.addEventListener("pointerdown", () => extendIdle());') &&
      source.includes('document.addEventListener("keydown", () => extendIdle());'),
    'web/app.js must wrap pointerdown/keydown listeners so DOM Event is never passed as nowMs'
  );
  assert.ok(
    !source.includes('document.addEventListener("visibilitychange", () => { if (document.hidden) lock(); });'),
    'web/app.js must not unconditionally lock() on document.hidden'
  );

  const state = {
    openVault: { unlocked: true },
    autoLockMs: 5 * 60 * 1000,
    idleDeadlineAt: 0,
    hiddenAt: 0,
    lockCalls: 0,
    extendIdleCalls: 0
  };

  const sandbox = {
    Date,
    idle: null,
    setTimeout: () => 1,
    clearTimeout: () => {},
    get openVault() { return state.openVault; },
    get autoLockMs() { return state.autoLockMs; },
    get idleDeadlineAt() { return state.idleDeadlineAt; },
    set idleDeadlineAt(v) { state.idleDeadlineAt = v; },
    get hiddenAt() { return state.hiddenAt; },
    set hiddenAt(v) { state.hiddenAt = v; },
    lock() {
      state.lockCalls++;
      state.hiddenAt = 0;
      state.idleDeadlineAt = 0;
      state.openVault = undefined;
    }
  };

  vm.runInNewContext(
    `${extendMatch[0]}\nconst _origExtendIdle = extendIdle;\nfunction wrappedExtendIdle(nowMs) { stateExtendHook(); return _origExtendIdle(nowMs); }\nthis.extendIdle = wrappedExtendIdle;\n${fnMatch[0].replace(/extendIdle\(/g, 'wrappedExtendIdle(')}\nthis.handleVisibilityChange = handleVisibilityChange;`,
    Object.assign(sandbox, { stateExtendHook: () => { state.extendIdleCalls++; } })
  );
  return { state, handleVisibilityChange: sandbox.handleVisibilityChange, extendIdle: sandbox.extendIdle };
}

test('switching tabs briefly (< autoLockMs) does NOT lock vault and extends idle on return', () => {
  const { state, handleVisibilityChange } = loadVisibilityHarness();
  state.autoLockMs = 5 * 60 * 1000;

  handleVisibilityChange(true, 10_000);
  assert.equal(state.lockCalls, 0);
  assert.equal(state.hiddenAt, 10_000);

  // Return 15 seconds later after pasting password
  handleVisibilityChange(false, 25_000);
  assert.equal(state.lockCalls, 0);
  assert.equal(state.hiddenAt, 0);
  assert.equal(state.extendIdleCalls, 1);
});

test('returning after >= autoLockMs locks the vault', () => {
  const { state, handleVisibilityChange } = loadVisibilityHarness();
  state.autoLockMs = 5 * 60 * 1000;

  handleVisibilityChange(true, 10_000);
  assert.equal(state.lockCalls, 0);

  handleVisibilityChange(false, 10_000 + 5 * 60 * 1000);
  assert.equal(state.lockCalls, 1);
  assert.equal(state.hiddenAt, 0);
});

test('autoLockMs === 0 ("Never") does NOT lock when tab becomes hidden or returns', () => {
  const { state, handleVisibilityChange } = loadVisibilityHarness();
  state.autoLockMs = 0;

  handleVisibilityChange(true, 10_000);
  assert.equal(state.lockCalls, 0);
  assert.equal(state.hiddenAt, 0);

  handleVisibilityChange(false, 10_000 + 60 * 60 * 1000);
  assert.equal(state.lockCalls, 0);
  assert.equal(state.hiddenAt, 0);
});

test('resuming tab after idleDeadlineAt expired locks instead of renewing session', () => {
  const { state, handleVisibilityChange } = loadVisibilityHarness();
  state.autoLockMs = 5 * 60 * 1000;
  // User was idle for 4m50s (deadline at t=300_000), then hid tab at t=290_000 and resumed at t=310_000 (20s hidden, but idle expired!)
  state.idleDeadlineAt = 300_000;

  handleVisibilityChange(true, 290_000);
  assert.equal(state.lockCalls, 0);

  handleVisibilityChange(false, 310_000);
  assert.equal(state.lockCalls, 1);
  assert.equal(state.extendIdleCalls, 0);
});

test('extendIdle ignores non-numeric Event arguments and keeps numeric idleDeadlineAt', () => {
  const { state, extendIdle } = loadVisibilityHarness();
  state.autoLockMs = 5 * 60 * 1000;
  extendIdle({ type: 'pointerdown' });
  assert.equal(typeof state.idleDeadlineAt, 'number');
  assert.ok(Number.isFinite(state.idleDeadlineAt) && state.idleDeadlineAt > 0);
});

test('visibilitychange is a no-op when vault is already locked', () => {
  const { state, handleVisibilityChange } = loadVisibilityHarness();
  state.openVault = undefined;
  state.autoLockMs = 0;

  handleVisibilityChange(true, 10_000);
  handleVisibilityChange(false, 20_000);
  assert.equal(state.lockCalls, 0);
  assert.equal(state.extendIdleCalls, 0);
});
