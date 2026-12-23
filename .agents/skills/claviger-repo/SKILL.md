---
name: claviger-repo
description: >-
  Engineering, Rust zero-knowledge core, multi-platform packaging, parity
  ledger, and release workflow for the Claviger repository. Load before editing
  core/ Rust crates, contracts/, build/release scripts, or cross-platform
  behavior in claviger/main (pair with claviger-faber for 7-OS pure-native UI).
---

# Claviger Repository Engineering

Claviger is a zero-knowledge password manager built on a shared Rust `core/` and 7 strictly **100% pure-native UIs** (zero Electron, Flutter, React Native, or Tauri/WebView wrappers). Use this skill for non-UI architecture, Rust FFI/WASM/N-API crates, import/export, capability parity, packaging, and releases; pair with `claviger-faber` for UI and HIG work.

## 1. Repo Layout & Worktree Rule

- **Worktree hub:** Top directory is NOT a git repo; `main/` and `dev-docs/` are independent repos. Always create linked worktrees via `./scripts/new-worktree.sh` from the hub root (never nest worktrees).
- **Primary tree (`main/`):**
  - `core/` — Shared Rust workspace (`claviger-policy`, `claviger-search`, `claviger-import`, `claviger-ssh-agent`, `native-sdk`, `web-crypto`, `ohos-napi`, `portable-cli`, desktop FFI).
  - `contracts/` — Single sources of truth (`app-metadata.json`, `capability-ledger.json`, `surfaces.json`, `parity-golden.json`, `i18n-locales.json`, `faber.routes.json`, `rattle-traces.json`, `proofs/*.lock.json`).
  - `apps/` & `extensions/` — Pure-native surfaces (`apple/`, `android/`, `desktop/{windows,linux}`, `harmonyos/`, `web/`, `site/`, `extensions/mv3/`).
  - `scripts/` — Build, test, signing, parity, i18n, and release hygiene scripts.
  - `.legion/verification.yaml` — Fail-closed verification policy (`parity`, plus `differential_replay`, `mutation_assurance`, `ux_atlas` via sibling `claviger-verification`).

## 2. Real Build, Parity & Verification Commands

```bash
# 1. Cross-platform parity & 22-locale i18n gates (always required)
node scripts/verify-parity.mjs --wave all
node scripts/verify-parity.mjs --check
node scripts/verify-i18n.mjs --surface all

# 2. Native Rust SDK + Swift Release test suite (uses isolated .native-build/)
bash scripts/test-native.sh

# 3. Surface builds & brand icons
bash scripts/build-native-sdk.sh
bash scripts/build-native-app.sh          # macOS
bash scripts/build-mobile-app.sh          # iOS
bash scripts/build-android-app.sh         # Android (github / play flavors)
bash scripts/build-windows-app.sh --fixture dist/Claviger.exe
bash scripts/build-linux-app.sh --fixture .native-build/rust/release/libclaviger_desktop_core.a dist/claviger-linux
bash scripts/build-web-vault.sh dist/web-vault
node scripts/generate-brand-icons.mjs

# 4. Independent Rattle verification lab (from ../claviger/verification)
./verify --repo ../main
./assure --repo ../main
python3 ux_atlas.py --check

# 5. Release prep & notarized macOS DMG
bash scripts/prepare-release-branch.sh --dry-run
bash scripts/build-release-dmg.sh
```

## 3. Hard-Won Scars & Domain Invariants

- **Rust `core/` owns security semantics:** Keep crypto, key wrapping, `.1pif`/`.1pux`/Bitwarden/CSV bounded imports (including `.1pif` bundle directories containing `data.1pif`), search, clipboard lease, and policy inside `core/`; never duplicate crypto or parsing logic in UI layers.
- **Zero cross-platform UI frameworks:** Keep Windows pure Win32 C17 (`apps/desktop/windows`), Linux pure GTK4 + libsecret C17 (`apps/desktop/linux`), HarmonyOS pure ArkTS (`apps/harmonyos`), Apple SwiftUI/AppKit (`apps/apple`), Android Compose (`apps/android`), and Web Vault Vanilla JS + Rust WASM (`apps/web`).
- **Android `github` vs `play` flavor isolation:** Keep `REQUEST_INSTALL_PACKAGES` and the in-app **Check for Updates** updater (`SHA256SUMS.txt` verification + compressed `.apk.zip` release artifact) strictly inside the `github` flavor — never leak them into `play`.
- **macOS Developer ID & entitlements (`scripts/macos-entitlements.py`):** Merge profile-bound `application-identifier`, `team-identifier`, `application-groups`, and `keychain-access-groups` dynamically for both `Claviger.app` and `ClavigerPasswordProvider.appex`, and handle iCloud Drive security-scoped bookmarks cleanly on local vault re-unlock.
- **RTL & 22-locale parity:** Pin secrets, TOTP codes, URLs, emails, and SSH keys to LTR inside `ar`/`he` RTL layouts; validate all 22 locales with `scripts/verify-i18n.mjs --surface all`.
- **Trace & cache discipline:** Keep `contracts/rattle-traces.json` and `.legion/verification.yaml` in sync; isolate per-run `CARGO_TARGET_DIR` when running `claviger-verification` replay or mutant suites so caches are never poisoned.

## 4. Boundaries & Public-OSS Hygiene

- **Public OSS repo:** Never read `.env` or commit private SSH host aliases, internal IPs, Team IDs, UDIDs, provisioning secrets, or personal local paths (`scripts/prepare-release-branch.sh --dry-run` scans for leaks).
- **No GUI/E2E on active workstation:** Offload live UI verification to `ssh:apple_gui` or dedicated remote test hosts via `scripts/run-remote-e2e.sh`.
- **GitHub release retention:** Keep only the 2 most recent published GitHub Releases (never prune a release pinned in `xiaolai/homebrew-tap`).
- **Never `git push` without explicit owner approval.**

## 5. References

- `README.md`, `SECURITY.md`, `CHANGELOG.md`
- `.agents/skills/claviger-faber/SKILL.md` — 7-OS pure-native UI, `faber` CLI, and visual state-matrix gate.
