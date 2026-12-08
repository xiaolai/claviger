# Changelog

All notable changes to Claviger are documented in this file.

## [0.4.1] - 2026-12-06

### Highlights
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
