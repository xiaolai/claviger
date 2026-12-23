---
name: claviger-faber
description: Pure-native multi-platform UI craft, HIG compliance, and visual verification workflow for Claviger using Faber (faber). Covers all 7 native Claviger UIs (macOS SwiftUI/AppKit, iOS SwiftUI, Android Jetpack Compose, Windows Win32 C17, Linux GTK4 C17, HarmonyOS NEXT ArkTS, and Vanilla Web Vault + MV3) with zero cross-platform UI frameworks.
---

# Claviger Pure-Native Faber Skill

Claviger is a zero-knowledge password manager built on a strict **100% pure-native UI per OS** architecture:
- **Zero cross-platform UI frameworks**: no Electron, no Flutter, no React Native, no Tauri/WebView wrapper.
- **Shared Rust core only**: `core/` (`claviger-policy`, `claviger-search`, `claviger-import`, `claviger-ssh-agent`, `native-sdk`, `web-crypto`, `ohos-napi`, `portable-cli`) supplies cryptography, policy, search, and sync semantics; every OS owns its own native UI toolkit, window chrome, accessibility tree, and autofill integration.

Faber (`faber`) is configured at the repo root via `faber.yaml`, `faber.lock.json`, and `contracts/faber.routes.json` to audit HIG compliance, token hygiene, route parity, and visual state matrices across all 7 pure-native UIs without collapsing their native idioms into lowest-common-denominator chrome.

## 1. Pure-Native Platform Inventory

| Platform | Target ID | Native UI Stack | Source Paths | Build Entry |
|---|---|---|---|---|
| **macOS** | `macos` | SwiftUI + AppKit (`ClavigerCore`, `CredentialProvider`) | `apps/apple/Claviger`, `apps/apple/ClavigerCore`, `apps/apple/CredentialProvider` | `bash scripts/build-native-app.sh` |
| **iOS / iPadOS** | `ios` | SwiftUI + AuthenticationServices AutoFill | `apps/apple/Mobile`, `apps/apple/ClavigerCore` | `bash scripts/build-mobile-app.sh` |
| **Android** | `android` | Kotlin Jetpack Compose + Material 3 Adaptive + Credential Manager | `apps/android` | `bash scripts/build-android-app.sh` |
| **Windows** | `windows` | Pure Win32 C17 + Rust desktop FFI (no WinUI/WebView2) | `apps/desktop/windows`, `apps/desktop/include`, `apps/desktop/locales` | `bash scripts/build-windows-app.sh --fixture dist/Claviger.exe` |
| **Linux** | `linux` | Pure GTK4 + libsecret C17 + Rust desktop FFI | `apps/desktop/linux`, `apps/desktop/include`, `apps/desktop/locales` | `bash scripts/build-linux-app.sh --fixture <core.a> dist/claviger-linux` |
| **HarmonyOS NEXT** | `harmony` | ArkTS / ArkUI + Rust N-API (`core/ohos-napi`) | `apps/harmonyos` | `hvigorw` in `apps/harmonyos` |
| **Web Vault** | `web` | Vanilla JS + HTML5/CSS + Rust WASM (`core/web-crypto`) + MV3 | `apps/web`, `extensions/mv3` | `bash scripts/build-web-vault.sh dist/web-vault` |

## 2. Canonical `faber` Commands for Claviger

Always pass `--json` for deterministic agent output and run from the Claviger repository root (or worktree root):

```bash
# 1. Verify manifest schema & guideline lock
faber spec status --project . --json
faber routes validate --repo . --json

# Re-lock after updating faber.yaml or upgrading faber
faber spec lock --project . --json

# 2. Pull JIT HIG rules BEFORE editing any native surface
faber hig brief --platform <macos|ios|android|windows|linux|harmony|web> --surface <id> --json
faber hig crosswalk <pattern> --json

# 3. Static HIG & design-token audit per pure-native platform
faber audit --static --platform macos --json
faber audit --static --platform ios --json
faber audit --static --platform android --json
faber audit --static --platform windows --json
faber audit --static --platform linux --json
faber audit --static --platform harmony --json
faber audit --static --platform web --json

# 4. Asset & icon-bundle audit
faber audit --assets --path apps/apple/Support --platform macos --json
faber audit --assets --path apps/web/icons --platform web --json

# 5. Live state-matrix capture, inspection & visual diffing (run on idle test runner)
faber matrix --manifest faber.yaml --targets <target> --json
faber inspect --target <id> --som --logs --json
faber diff <before.png> <after.png> --out <diff-sheet.png> --json

# 6. Promote recurring Claviger UI scars into permanent rules
faber hig learn --id <scar-id> --inbox .faber-scars --platform <os> --tier static --note "<note>" --detect "<pattern>" --json
```

## 3. Declarative Route & Fixture Matrix

Every pure-native Claviger client implements the same 7 security-critical user surfaces (declared in `faber.yaml` and `contracts/faber.routes.json`), while expressing them in each OS's authentic navigation and layout patterns:

### Routes (`claviger://route/<id>` native, `/route/<id>` web)
1. **`locked`** — Locked vault sign-in, master password, PIN, and biometric unlock (`Touch ID`, `Face ID`, `BiometricPrompt`, Windows Hello / local PIN, libsecret unlock, HUKS/biometric).
2. **`vault`** — Primary vault list, omni-search, categories, tags, and multi-vault switcher.
3. **`item-detail`** — Focused credential detail (username, masked/revealed password, TOTP countdown ring, passkeys, SSH keys, custom fields, attachments).
4. **`generator`** — Password, passphrase, and username generator with live entropy/strength meter.
5. **`settings`** — Security lock timeout, AutoFill / Credential Provider status, sync endpoint, SSH agent, localization (22 locales), and diagnostics.
6. **`autofill`** — Native OS AutoFill / Credential Provider extension, Quick Access panel, and passkey picker.
7. **`sync-conflict`** — Local vs remote vault revision diff and safe conflict resolution (`keep-local`, `keep-remote`, `duplicate`).

### Fixtures (State Matrix)
- **`Light`** & **`Dark`**: Full semantic palette parity (zero hardcoded light-only backgrounds or unreadable dark-mode text).
- **`Locked`**: Sensitive vault contents completely hidden; biometric/PIN/master-password affordances immediately focusable.
- **`Populated`**: Realistic multi-type items (Login, Passkey, TOTP, Card, SSH Key, Secure Note) with long titles/URLs to catch truncation and overflow.
- **`Empty`**: Clean empty-state guidance with primary create/import CTA (no blank dead panes).
- **`Conflict`**: Explicit side-by-side / stacked conflict diff with clear destructive-action hierarchy.
- **`Narrow`**: Compact width / split-view / foldable cover screen verification (no horizontal clipping or overlapping toolbar buttons).

## 4. Platform-by-Platform HIG & Native-Idiom Checklists

Never port one OS's layout chrome onto another. Verify each platform against its own HIG:

- **macOS (`apps/apple/Claviger`)**:
  - Native `NavigationSplitView` / 3-pane layout, macOS Toolbar (`ToolbarItem`), Liquid Glass / vibrancy materials on macOS 26+, native menu bar & Quick Access panel, and incoming `otpauth://` / `apple-otpauth://` TOTP URL scheme handling.
  - No iOS-style `.formStyle(.grouped)` chrome leaks; explicit minimum/ideal sizes on scrolling sheets and popovers; full keyboard navigation (`Cmd+K` omni-search, `Cmd+L` lock).
  - Verify `ClavigerPasswordProvider` extension renders cleanly in both Light and Dark modes.
- **iOS / iPadOS (`apps/apple/Mobile`)**:
  - Native `NavigationStack` on iPhone, adaptive split view on iPad, bottom/leading native tab & search placement, Dynamic Type scaling without clipping, 44pt+ touch targets, and `otpauth://` / `apple-otpauth://` incoming TOTP links.
  - Verify `PasswordProvider` AutoFill extension in `Locked`, `Empty`, and `Populated` fixtures.
- **Android (`apps/android`)**:
  - Material 3 Expressive + `material3-adaptive` (`ListDetailPaneScaffold` / `NavigationSuiteScaffold`) using `WindowSizeClass` and `FoldingFeature` (phone, foldable cover/unfolded, tablet), with 108dp adaptive launcher icon geometry.
  - `ClavigerTokens.*` semantic tokens, edge-to-edge insets, `BiometricPrompt`, inline IME Autofill presentation, and Settings → About → **Check for Updates** visible only in the `github` flavor (isolated from `play`).
- **Windows (`apps/desktop/windows`)**:
  - Pure Win32 C17 (`main.c`, `Claviger.manifest`, DPI-aware per-monitor v2), crisp native system controls, dark/light system theme parity, keyboard accelerators, zero WebView/Electron overhead.
- **Linux (`apps/desktop/linux`)**:
  - Pure GTK4 C17 (`main.c`) + `libsecret-1`, semantic GTK4/Adwaita CSS variables (`--window-bg-color`, `--window-fg-color`), clean Wayland & X11 window scaling, no hardcoded hex colors overriding desktop theme.
- **HarmonyOS NEXT (`apps/harmonyos`)**:
  - ArkUI (`@Entry`, `Navigation`, `NavDestination`, responsive breakpoints), `$r('app.float.*')` and semantic resource tokens, zero raw magic layout numbers, Rust N-API bridge (`core/ohos-napi`).
- **Web Vault (`apps/web`, `extensions/mv3`)**:
  - Vanilla HTML5/CSS/JS + Rust WASM (`core/web-crypto`), `color-scheme: light dark`, CSS custom properties (`--claviger-*`, `--surface`, `--text`, etc.), WCAG 2.2 AA contrast, responsive `<dialog>` modals, zero build-framework bloat.

## 5. Preventing Cross-Platform Drift Without Losing Native Craft

1. **Behavior parity comes from Rust `core/` and `contracts/`**: Run `node scripts/verify-parity.mjs --wave all` alongside `faber` checks so policy, crypto, search, and capability contracts stay aligned across all platforms.
2. **Visual parity means semantic consistency, not pixel clones**: All 7 platforms must expose the same 7 routes, same security states (`Locked`, `Conflict`), same 22-locale i18n coverage, and consistent brand accent (`#175DDC` light / `#3B82F6` dark), while respecting native window chrome, typography, and interaction physics.
3. **Real-App Visual Sign-Off**: Before shipping UI changes, capture real-app screenshots on an idle remote test runner (never disrupt an active workstation) covering:
   - Multi-view navigation across top-level routes (`locked` -> `vault` -> `item-detail` -> `generator` -> `settings`),
   - Populated + scrolled state and an active interactive overlay (popover, modal, sheet, or `sync-conflict` dialog),
   - Both `Light` and `Dark` appearances plus `Narrow` / compact posture.
4. **Public-OSS Hygiene**: Never commit private SSH host aliases, internal IPs, `.env` values, or personal device identifiers into `faber.yaml`, `contracts/faber.routes.json`, or this skill.
