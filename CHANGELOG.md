# Changelog

All notable changes to Claviger are documented in this file.

## [1.0.10] - 2026-12-29

### Highlights
- **MV3 Browser Extension Autofill Reliability & Hardening (`#11`, `#3593`):**
  - Integrated PR `#11` (thanks to `@huanghao-rex`!) alongside follow-up hardening (`d48d4a10`): resolves active tab origin, URL, and `documentId` via `chrome.webNavigation.getFrame` without broad `tabs` permission, handles OAuth popup and DevTools two-window targeting with focus-change relays, pins auto-injected `content.js` to `frameIds: [0]` / `documentIds` with `verifyAfter` `expectedUrl`, preserves `host.unavailable` errors across immediate disconnect, gates Quick Access and popup **Fill** on valid `documentId` with closed-tab badge cleanup, and pins Firefox MV3 `strict_min_version` to `153.0`.
- **Faber UI/HIG Craft, Accessibility & Surface Coverage (`#3548`, `#3479`):**
  - Achieved `45/45` Faber `surfaceCoverage` across macOS, iOS, and Web Vault with zero suppressions, resolved Round 1/Round 2 Apple token/HIG and cross-platform route audit findings, and aligned `--fixture` bundle IDs across targets.
- **Spina 0.5.0 & ABI v2 Verification (`#3382`, `#3385`, `#3406`):**
  - Upgraded Claviger to `spina 0.5.0` (lock schema v2 + `generated/manifest.json`) and provisioned `spina-kernel` ABI v2 manifest verification across macOS and Linux.

## [1.0.9] - 2026-12-27

### Highlights
- **Multi-Select Bulk Folder Move, `.1pif` Folder Picking & 22-Locale Parity (`#3250`):**
  - Added `bulk_move_folder` and `import_commit` shared Spina contracts across `core` and platforms with multi-select bulk folder move and 22-locale `.1pif`/bulk strings across Apple (macOS/iOS), Android, Web, Windows WinUI 3, Linux GTK4, and HarmonyOS NEXT (where native async N-API bulk move stays fail-closed pending dedicated worker-pool implementation).
  - Added `.1pif` folder picking on iOS, import preview warnings across Desktop and HarmonyOS, `BulkAndImport` modularization in WinUI 3, header mirrors (`ClavigerI18n.h`), and refreshed parity proof lockfiles.
- **Cross-Platform A+ Visual/UX Craft & HarmonyOS Polish (`#3282`):**
  - Resolved P0/P1 audit findings and Octavian visual polish items across Apple (write-build fixes, macOS/iOS UX), Android (light status bar, detail back navigation, BookDual 2-pane layout, chip wrap/fade, deterministic sort, Settings & Preview/Raw), Web (fixture attachment guard, unclipped folder chips, nowrap header, inline Copy & Preview/Raw), Windows WinUI 3 / Linux GTK4, and HarmonyOS NEXT (ArkTS compile fixes in `VaultListPage`, `ItemBadge` SVG scaling, dark status bar, password visibility toggle, and 22-locale labels).
- **Spina 0.4.1 Upgrade & Full Verification Gate (`#3346`):**
  - Upgraded Claviger to `spina 0.4.1`, regenerated all cross-platform contract bindings and 22-locale resources, updated `spina.lock` and `spina.toml`, and restored full `spina_check` enforcement in `.legion/verification.yaml`.

## [1.0.8] - 2026-12-26

### Highlights
- **Spina Cross-Platform Alignment (`spina-align`):**
  - Onboarded Claviger onto `spina` contracts, 22-locale i18n, and adaptive layout specs (`wide` 3-pane at `>= 1200`, `expanded` 2-pane at `840–1199`, vertical-hinge avoidance) across Apple (`SpinaGenerated`), Android (`SpinaAdaptive`/`SpinaTokens`/`SpinaDefaults`), Linux GTK4, and Web, plus updated parity proof lockfiles.
- **Windows WinUI 3 Preview (`WindowsAppSDK 2.7.2`) & Win32 Accessibility:**
  - Added the pure-native WinUI 3 Fluent 2 preview shell backed by `core/spina-kernel` (`cabi-bytes` v1), upgraded `Microsoft.WindowsAppSDK` from `1.8.*` to `2.7.2`, restored nav selection after Settings Back, refreshed QuickAccess locale live, and fitted the `800×600` window across 22 locales.
  - Fixed Win32 Edit control labels and UIA accessibility identifiers across frozen Win32 desktop views.
- **HarmonyOS NEXT ArkTS Fixes & Draft Preservation:**
  - Resolved 52 ArkTS compiler/type errors, added contract button `.id`s, reset vault re-entry/reprompt state cleanly, and preserved active editor drafts when clearing stale `jumpCipherId` or jumping across items from Health (with regression test coverage).
- **macOS, Linux & Web Reliability:**
  - Added interactive accessibility IDs on macOS, unique button accessibility labels on Linux GTK4, and Web SPA route/asset alignment (including static locale options and Spina token/adaptive CSS).
  - Note: all `claviger://` route and fixture hooks added for multi-platform verification are strictly debug/fixture-gated and stripped from Release and App Store builds.

## [1.0.7] - 2026-12-23

### Highlights
- **Unified Cross-Platform Icons & Crisp macOS Menu Bar Tray:**
  - Added single-source deterministic icon generator (`scripts/generate-app-icons.py`) anchored to `claviger-mark.svg` and `keyhole.svg` so all 7 platforms share exact geometry, `#143057 → #08172E` navy background, and `#FAF7F0 → #E3DED1` cream keyhole disc.
  - **macOS:** Replaced legacy `14 pt` Bitwarden Safari tray PNGs with vector template `MenuBarIcon.pdf` + `18×18`/`36×36` PNGs at **`16 pt` (`88.9%` fill, +30.6% area)** and added non-clipping `MenuBarIconLocked.pdf` / fixed `icon18_safari_locked*.png`.
  - **Android:** Restored `#143057 → #08172E` full-bleed navy adaptive background with **`56 dp`** cream disc+keyhole foreground (`51.9%` of `108 dp`, `84.8%` of `66 dp` safe zone), `56 dp` white monochrome silhouette, and updated legacy launcher icons.
  - **Windows & Linux:** Regenerated all 10 Windows `.ico` frames (`16..256`) uniformly (`100%` rounded-square plate, `73.8%` cream disc, subtle top highlight — eliminating the DPI split jump), raised Linux hicolor inner disc (`47.9% → 64.6%` = `73.8%` of GNOME `87.5%` plate) with subtle bevel/highlight, and added `org.claviger.Claviger-symbolic.svg`.
  - **HarmonyOS NEXT:** Added missing P0 media assets (`app_icon.png`, `background.png`, `foreground.png` at `62.5%`, `layered_image.json`, `startIcon.png`).
  - **Web, Site & MV3 Extension:** Synced `favicon.*`, `icon-192/512.png` (`100%` plate, `73.8%` disc), full-bleed `maskable`/`apple-touch-icon` (`58%` disc), and replaced MV3's procedural skeleton key with supersampled `claviger.svg` across `16/32/48/128` (fixing the `47×47` off-by-one bug at `48 px`).

## [1.0.6] - 2026-12-20

### Highlights
- **100% Multi-Platform Feature Parity (235/235 Capabilities):**
  - Added the multi-platform feature parity ledger, 10 sharded proof lockfiles, and automated CI parity verification (`verify-parity.mjs`), closing all 18 remaining capability gaps across Windows Win32, Linux GTK4, HarmonyOS NEXT, Desktop FFI, and CLI (PIN/biometric unlock, passkey view/create/assert, auto-lock, offline brand icons, attachments, and clipboard lease).
- **1Password 7 (`.1pif`) Vault Import (`#9`):**
  - Added zero-network `.1pif` import support (including `.1pif` export bundle directories containing `data.1pif`) across Rust `claviger-import`, CLI, Apple, and UI clients.
- **Android In-App Check for Updates & Compressed `.apk.zip` Release (`#10`):**
  - Added Settings → About → **Check for Updates** on the GitHub Android build with `SHA256SUMS.txt` verification, `github`/`play` build flavor isolation (keeping `REQUEST_INSTALL_PACKAGES` out of Google Play builds), and compressed `.apk.zip` release artifacts alongside the signed APK.
- **Apple & Android Reliability & Polish:**
  - Registered `otpauth://` and `apple-otpauth://` URL schemes for incoming TOTP setup on Apple, hardened multi-vault lifecycle/recovery/attachment/mobile draft safety, and aligned the Android adaptive launcher icon to the 108dp canvas.

## [1.0.5] - 2026-12-16

### Highlights
- **Apple iCloud Drive Local Vault Re-Unlock & Offline Recovery (`#8`):**
  - Fixed standalone local vaults stored in iCloud Drive silently falling back to read-only offline mode after lock/re-unlock by refreshing stale security-scoped bookmarks and re-establishing coordinated read-write access.
  - Replaced the misleading `"Unlock the vault before completing this action."` error on offline local vaults with an explicit `localVaultOffline` error, and added one-click local file reconnection from the Offline status bar, Sync (`⌘R`), and Import wizard. Thanks to `@meikuaikuai` for the detailed diagnosis!
- **Cross-Platform Security Hardening:**
  - Hardened vault, crypto, autofill, export, regex, session-swap, and CI boundaries across Apple, Android, Web Vault, HarmonyOS NEXT, Desktop, and Rust core.

## [1.0.4] - 2026-12-14

### Highlights
- **macOS Touch ID Lock-Screen Polish & 22-Locale i18n:**
  - Refined the macOS Touch ID lock-screen UX with an opt-in **Auto-prompt Touch ID** toggle in Security settings and full 22-locale localization across all lock-screen states.
- **Apple-Passwords UX Phase 1 (macOS & Web Vault):**
  - Added hover-to-reveal password inspection and one-click click-to-copy interactions on macOS and Web Vault item details.
- **Cross-Platform Parity Waves 1–3 (Desktop, CLI, Android, iOS, HarmonyOS NEXT):**
  - **Wave 1 (Desktop & CLI):** Added local CRUD, server import, password/passphrase generator, encrypted export, folders, SSH key management, cached search, Windows Win32 dark mode, i18n/RTL, and keyboard shortcuts.
  - **Wave 2 (Android & iOS):** Closed Android P1 parity items and added iOS Trash and Folder CRUD support.
  - **Wave 3 (HarmonyOS NEXT & `ohos-napi`):** Added wrapped-key writes, remote Vaultwarden 2FA/sync, Trash/Archive/Folders/Export, 4-tab phone scaffold, generator, Watchtower, and 22-locale i18n.

## [1.0.3] - 2026-12-13

### Highlights
- **Cross-Platform Vault Import Parity (All 6 Platforms, 22 Locales + RTL):**
  - Promoted shared `claviger-import` encryption batching (`encrypt_imported_*` + `import-encrypt-batch`, zero new crates) across **Android**, **Web Vault (WASM)**, **Windows Win32**, **Linux GTK4**, **HarmonyOS NEXT**, and **Apple macOS/iOS Empty Vault CTAs**.
  - Supports 1Password (`.1pux`), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, and Apple Passwords CSV with zero-knowledge local parsing, 64 MiB bounded reads, secret-free preview before commit, `Skip Duplicates` / `Keep Both`, full passkey (`fido2Credentials`) field encryption, RAM zeroization, and atomic `0600` local vault persistence.
- **Android Empty Trash (`#7`):**
  - Added **Empty Trash** on the Android Trash screen with a count-aware confirmation dialog warning that deletion cannot be undone, atomic offline local `.claviger` persistence, fail-closed live server verification, and full 22-locale i18n. Thanks to `@linhui0813-byte` for reporting `#7`!
- **`claviger.pro` 100% 22-Locale i18n Coverage:**
  - Completed 100% localized translations across all 5 `claviger.pro` pages and all 22 locales (including Arabic & Hebrew RTL).

## [1.0.2] - 2026-12-13

### Highlights
- **macOS Developer ID DMG Launch Fix (`#6`):**
  - Fixed AMFI POSIX 163 launch failure on Developer ID `.dmg` builds by dynamically merging profile-bound `com.apple.application-identifier`, `com.apple.developer.team-identifier`, `com.apple.security.application-groups`, and `keychain-access-groups` from embedded Mac Direct provisioning profiles (`scripts/macos-entitlements.py`) and enforcing a build-time entitlement/certificate doctor across both `Claviger.app` and `ClavigerPasswordProvider.appex`. Thanks to `@learnor` for the crisp diagnosis!
- **Android Local Vault Creation, Offline Writes & Keyfile Protection (`#1`, `#2`, `#3`, `#4`, `#5`):**
  - Added password-confirmed Create Local Vault flow via Android Storage Access Framework (`#1`, `#2`) and fixed offline item edits, favorites, lifecycle writes, passkeys, and keyfile read-only protection on standalone local `.claviger` vaults (`#3`, `#4`, `#5`). Thanks to `@linhui0813-byte` for both PRs and thorough testing!
  - Hardened local vault creation, truncating SAF writes, atomic `VaultStore` serialization, encrypted `.claviger` backup export (with 32 MiB cap, email-salted key wrapping, and Apple-compatible JSON), fail-closed lock-screen sign-out, and full 22-locale Android i18n coverage.
- **Create Local Vault Parity Across HarmonyOS NEXT, Desktop (Linux/Windows), and Web Vault:**
  - Added Create Local Vault onboarding and `.claviger` envelope creation parity across HarmonyOS NEXT, Linux GTK4 / Windows Win32 Desktop, and Web Vault.
- **Signed All-Platform Release Pipeline:**
  - Shipped release-signed Android APK & Play AAB, Authenticode-signed Windows Win32 binary, Developer ID notarized macOS DMG, and dual Minisign (Ed25519) + Sigstore Cosign attestation on `SHA256SUMS.txt`.

## [1.0.1] - 2026-12-13

### Highlights
- **Full 22-Language & RTL Internationalization Across Every Surface:**
  - Localized macOS, iOS, both Apple AutoFill credential providers, Android, HarmonyOS NEXT, Web Vault, Browser MV3 extension, Desktop C17, and `claviger.pro` into 22 languages: `en`, `zh-Hans`, `zh-Hant`, `ja`, `ko`, `de`, `fr`, `es`, `pt-BR`, `it`, `ru`, `nl`, `pl`, `tr`, `uk`, `vi`, `id`, `th`, `hi`, `sv`, plus right-to-left `ar` (Arabic) and `he` (Hebrew).
  - Enforced strict LTR pinning (`layoutDirection = .leftToRight` / `dir="ltr"`) on passwords, passphrases, generated secrets, 6-digit TOTP codes, URLs, usernames/emails, SSH keys, and recovery keys inside RTL layouts.
  - Added canonical locale contract (`contracts/i18n-locales.json`) and machine-checked CI/parity gate (`scripts/verify-i18n.mjs --surface all` + `apps/site/verify-site-i18n.test.mjs`) verifying 100% key parity, plural forms, placeholder parity, and untranslated-string leak prevention across all 6 client surfaces and the website.
- **Apple App Store & Platform Parity:**
  - Aligned all platforms (`macOS` build 351, `iOS` build 6, `Android` `versionCode` 5, `HarmonyOS NEXT`, `Web Vault`, `Browser MV3`, `Desktop C17`, `CLI`, Homebrew cask, and `claviger.pro`) to unified version `1.0.1`.
  - Added in-app Language Picker (System Default + 22 languages) across macOS, iOS, Android, HarmonyOS, Web Vault, and Browser MV3.
- **Self-Hosted Vaultwarden + Tailscale / Headscale Guide:**
  - Published the localized `/vaultwarden` deployment guide on `claviger.pro` covering zero-public-port Vaultwarden setups over Tailscale and sovereign Headscale control planes.
- **Unified All-Platform Release Pipeline:**
  - Added `.github/workflows/release.yml` automating tagged releases for macOS DMG, Windows Win32, Linux GTK4, cross-platform CLI, Android APK & AAB, Chrome & Firefox MV3 extension packages, Web Vault WASM bundle, HarmonyOS source bundle, and consolidated `SHA256SUMS.txt`.

## [0.4.2] - 2026-12-11

### Highlights
- **Native OTP/TOTP AutoFill (Android & Apple):**
  - **Android (`ClavigerAutofillService` & `AutofillPromptActivity`):** Added single-box and 4–8 box segmented OTP field detection (`one-time-code`, `2faAppOTP`, `otp`/`totp` hints, and 1-char numeric field groups), live TOTP code computation and direct fill, plus sensitive-flagged (`EXTRA_IS_SENSITIVE=true`) TOTP clipboard copy on login fill.
  - **Apple (iOS & macOS `ClavigerPasswordProvider`):** Enabled `ASOneTimeCodeCredential` (`SupportsOneTimeCode = true`) so system AutoFill natively fills Claviger TOTP codes.
- **Localized Item Creation & Modification Timestamps:**
  - Surfaced item `creationDate` and `revisionDate` across macOS, iOS, and Android Item Detail views as a localized Created / Modified metadata section.
- **Quick Access & Android Passkey UX:**
  - Armed macOS Quick Access Touch ID automatically on present and upgraded MV3 3-step AutoFill.
  - Improved Android passkey unlock prompt to reuse an active unlocked vault session or auto-trigger BiometricPrompt immediately on launch.
- **Personal Deploy Fix:**
  - Fixed `scripts/deploy-personal.sh` to invoke Gradle inside `apps/android` rather than the pre-reorganization `android` directory.

## [0.4.1] - 2026-12-09

### Highlights
- **Passkeys Everywhere (Stock Vaultwarden + Local `.claviger` Vaults):**
  - **Rust Core & Web Vault:** Added standard Vaultwarden cipher payload support (`POST/PUT /api/ciphers` with encrypted `login.fido2Credentials[]` and `lastKnownRevisionDate`) so passkey creation works out of the box on stock Vaultwarden and local `.claviger` vaults with zero server patches; lifted per-login passkey limit from 1 to 10; accepted `android:apk-key-hash:` origins; added secret-free `list-passkey-identities` FFI and reprompt-masked Web Vault passkey metadata rendering.
  - **Apple (macOS & iOS):** Embedded `ClavigerPasswordProvider.appex` (`ProvidesPasskeys=true`) in `Claviger.app` with AMFI-safe signing, wired `ASPasskeyCredentialIdentity` QuickType indexing on macOS and iOS, enabled stock Vaultwarden and `0600` local `.claviger` passkey creation, and added Native Messaging `passkey_query` / `passkey_assert` / `passkey_create` JSON-RPC handlers (zero private-key exposure).
  - **Browser MV3 & Legacy:** Added MAIN-world `navigator.credentials` WebAuthn interception (`webauthn-inject.js`, packaged and validated in `scripts/build-browser-ext.sh`) with clean native fallback and strict top-frame RP ID/origin validation; enabled FIDO2 passkeys by default in `browser/build.sh`.
  - **Android (14+):** Expanded Android Credential Manager passkey support to 26 privileged browsers plus native Android app origins (`android:apk-key-hash:`), with stock Vaultwarden and local `.claviger` passkey creation.
- **macOS Quick Access over Secure Event Input:**
  - Switched Quick Access global shortcut (`Cmd+/`) registration to Carbon `RegisterEventHotKey` + `InstallApplicationEventHandler`, allowing Quick Access to trigger reliably even when focus is inside macOS password fields (`IsSecureEventInputEnabled() == true`).
- **Cross-Platform CI & Build Reliability:**
  - Refactored `VaultWindow.swift` `vaultPane` modifiers into typed helpers to eliminate Swift type-checker timeouts in debug and release builds.
  - Migrated Android `zxing-core` (`3.5.3`) to Maven Central (`android/gradle/libs.versions.toml`) so fresh CI checkouts build without gitignored local JARs.
  - Automatically installed cross-compilation targets on the SDK's pinned `rust-toolchain.toml` toolchain inside `scripts/build-native-sdk.sh`, fixing Windows Win32 `x86_64-pc-windows-gnu` cross-compilation.
- **Cross-Platform Settings Version & Build Display:**
  - Added version, build number, and commit SHA display with one-click copy across macOS Settings (persistent sidebar footer + About pane), iOS Settings, Android Material 3 Settings (`BuildConfig`), Chrome MV3 extension popup footer, and Web Vault security settings dialog.
- **OmniSearch v2 & Offline Brand Icons:**
  - Integrated the RAM-only zeroizing `claviger-search` engine across FFI, JNI, WASM, CLI, Apple, Android, MV3, and Web with recency-first ranking and multi-token bilingual matching.
  - Bundled 321 offline official brand vector icons across Apple, Android, and MV3.
- **macOS Stability & Quick Access Hardening:**
  - Prevented Quick Access password focus leaks via forced activation, native AppKit fields, and a fail-closed guard.
  - Fixed macOS 27.2.1 `DisplayCycle` crashes on `QuickAccessHUD` by clearing `hosting.sizingOptions`.

## [0.4.0] - 2026-12-05

### Highlights
- **macOS Performance & Stability:**
  - Served in-memory UI reads synchronously off the `VaultSession` actor, eliminating per-click 2.5 MB JSON decodes and `/api/config` request spam, with built-in actor telemetry.
  - Replaced the inspector grouped `Form` with native `ScrollView` cards and AppKit `NSButton`-backed icon actions (`ClavigerIconButton`), eliminating detail flash and `NSTableView` delegate reentrancy on large vaults.
  - Cached the `VaultStorage` Keychain key in memory to eliminate per-save `securityd` latency.
- **Cross-Platform Crash & Security Hardening:**
  - Eliminated 11 P0/P1/P2 crash vectors across Apple, Rust FFI, Android, HarmonyOS, and Chrome MV3.
  - Completed Batch A/B/C cross-platform parity across macOS, iOS, Android, and Browser MV3, including strict origin-bound autofill, PSL/dual-use tenant isolation, and fail-closed Quick Access verification.
- **Android Compose (`pro.claviger.android`):**
  - Unified Jetpack Compose (Material 3 Adaptive) app packaging under `pro.claviger.android` with 16 KB page-aligned `libclaviger.so` (arm64-v8a).
  - Added env-driven release keystore signing in `android/app/build.gradle.kts` (`CLAVIGER_ANDROID_KEYSTORE*`) and aligned `scripts/sign-android-release.py` to `pro.claviger.android`.
- **Release & Verification Pipeline:**
  - Added Developer ID Application + Apple `notarytool` macOS `.dmg` release pipeline (`scripts/build-release-dmg.sh`) and Homebrew Cask template (`packaging/homebrew/claviger.rb`).
  - Extended `scripts/build-browser-ext.sh` to output versioned MV3 release archives (`dist/claviger-mv3-0.4.0.zip` + `.sha256`).
  - Added permanent hostile remote macOS E2E & soak gate (`scripts/e2e-soak-macmini.sh`) and clean squashed release branch helper (`scripts/prepare-release-branch.sh`).

## [0.3.0] - 2026-11-29

### Highlights
- Initial public release of Claviger: native macOS, iOS/iPadOS, Android, Web Vault, Browser extensions, and Rust CLI/core for self-hosted Vaultwarden and encrypted local vaults.
