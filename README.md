# Claviger

Claviger is a native, cross-platform Bitwarden-compatible password manager for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) servers and standalone encrypted local vaults.

**Author:** [@xiaolai](https://lixiaolai.com) · **GitHub:** [github.com/xiaolai/claviger](https://github.com/xiaolai/claviger)

## Supported Platforms

| Platform | Path | Stack |
| --- | --- | --- |
| **macOS** | [`apps/apple/Claviger`](apps/apple/Claviger) | Native SwiftUI / AppKit + Swift vault core + embedded `ClavigerPasswordProvider.appex` |
| **iOS & iPadOS** | [`apps/apple/Mobile`](apps/apple/Mobile) | Native SwiftUI + `AuthenticationServices` AutoFill & QuickType Passkeys |
| **Android** | [`apps/android/`](apps/android) | Jetpack Compose (Material 3 Adaptive) + Credential Manager + Rust JNI core |
| **Browser (MV3 & Legacy)** | [`extensions/mv3/`](extensions/mv3), [`extensions/legacy-bitwarden/`](extensions/legacy-bitwarden) | Chrome / Brave / Edge / Arc MV3 Native Messaging extension (WebAuthn passkeys) & legacy multi-browser builds |
| **Web Vault** | [`apps/web/`](apps/web) | Self-hosted zero-knowledge Web Vault (Rust WASM crypto + HTTPS gateway) |
| **Windows (Win32)** | [`apps/desktop/windows/`](apps/desktop/windows) | Native Win32 C17 client + shared Rust core |
| **Linux (GTK4)** | [`apps/desktop/linux/`](apps/desktop/linux) | Native GTK4 / libsecret client + shared Rust core |
| **HarmonyOS NEXT** | [`apps/harmonyos/`](apps/harmonyos), [`core/ohos-napi/`](core/ohos-napi) | ArkTS / ArkUI native client + Rust N-API core |
| **CLI & Core** | [`core/`](core), [`apps/cli/`](apps/cli) | Shared Rust crypto, OmniSearch v2, policy engine, Native Messaging host, and portable CLI |

## Passkeys Everywhere

Claviger supports creating, storing, syncing, and signing in with FIDO2/WebAuthn passkeys across **stock Vaultwarden** (via the standard `/api/ciphers` API with `login.fido2Credentials[]` — **no server patches required**) and **standalone encrypted local `.claviger` vaults** (`0600` atomic writes, up to 10 passkeys per login):

- **macOS & iOS:** Embedded `ClavigerPasswordProvider.appex` (`ProvidesPasskeys=true`), `ASPasskeyCredentialIdentity` QuickType indexing via secret-free FFI, and native creation/assertion for both stock Vaultwarden and local `.claviger` vaults.
- **Browser MV3 (`extensions/mv3/`):** MAIN-world `navigator.credentials` WebAuthn interception (`webauthn-inject.js`) with clean fallback to the browser's built-in authenticator, strict top-frame RP ID/origin checks, and zero private-key exposure over Native Messaging JSON-RPC (`passkey_query`, `passkey_assert`, `passkey_create`).
- **Android (14+):** Android Credential Manager supporting 26 privileged browsers plus native Android app origins (`android:apk-key-hash:`), alongside stock Vaultwarden and local `.claviger` passkey creation.
- **Web Vault (`apps/web/`):** Secret-free passkey metadata display (RP ID, account, creation date, discoverable badge) honoring master-password reprompt masking.

## Quickstart

### Install (macOS, iOS & iPadOS)

- **Apple App Store (macOS, iOS & iPadOS):** Download [Claviger on the App Store](https://apps.apple.com/app/id6845828909) (macOS 14+, iOS & iPadOS 17+).
- **macOS DMG (Direct Download):** Download the notarized `Claviger-<version>.dmg` from [GitHub Releases](https://github.com/xiaolai/claviger/releases) and drag `Claviger.app` to `/Applications`.
- **macOS Homebrew Cask:** Run `brew install --cask xiaolai/tap/claviger` (Cask template maintained at [`packaging/homebrew/claviger.rb`](packaging/homebrew/claviger.rb)).
- **Android, Windows, Linux, Browser MV3 & CLI:** Download signed release bundles and checksums from [GitHub Releases](https://github.com/xiaolai/claviger/releases).

### Run Tests

```sh
# macOS / shared Swift core (run from repository root)
CLAVIGER_FIXTURE_BUILD=1 CLAVIGER_WRITE_BUILD=1 swift test --configuration release

# iOS / iPadOS Swift package
swift test --package-path apps/apple/Mobile

# Rust core workspace & Native Messaging host
cargo test --manifest-path core/Cargo.toml --workspace
cargo test --manifest-path core/native-messaging/Cargo.toml

# Browser native messaging extension (MV3 + WebAuthn)
npm --prefix extensions/mv3 test

# Cross-platform parity gate (37/37 checks across all platforms)
node scripts/verify-parity.mjs --wave all

# Android unit tests (requires JDK 21)
JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
  bash -c 'cd apps/android && ./gradlew testDebugUnitTest'
```

### Build & Release Clients

- **macOS (local app):** `scripts/build-native-app.sh` (outputs `.native-build/Claviger.app`; pass `--fixture` for fixture builds).
- **macOS (signed & notarized DMG):** `scripts/build-release-dmg.sh` (auto-detects Developer ID Application identity and `notarytool` Keychain profile, or pass `--no-notarize` for a local DMG; outputs `dist/Claviger-<version>.dmg` + `.sha256`).
- **iOS / iPadOS:** `scripts/build-mobile-app.sh` (simulator by default; `--device` or `--provider-device` for device + AutoFill extension). See [`apps/apple/Mobile/README.md`](apps/apple/Mobile/README.md).
- **Android (Jetpack Compose, `pro.claviger.android`, JDK 21 required):**
  - Debug APK: `JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home bash -c 'cd apps/android && ./gradlew assembleDebug'`
  - Release APK (env-driven keystore signing for GitHub Releases): set `CLAVIGER_ANDROID_KEYSTORE`, `CLAVIGER_ANDROID_KEYSTORE_PASSWORD`, `CLAVIGER_ANDROID_KEY_ALIAS`, and `CLAVIGER_ANDROID_KEY_PASSWORD`, then run `./gradlew assembleRelease` inside `apps/android/`. See [`apps/android/README.md`](apps/android/README.md).
- **Browser MV3 extension & zip:** `scripts/build-browser-ext.sh` (validates the MV3 bundle, builds the native messaging host, and outputs `dist/claviger-mv3-<version>.zip` + `.sha256`). For legacy multi-browser packaging, see [`extensions/legacy-bitwarden/README.md`](extensions/legacy-bitwarden/README.md).
- **Web Vault:** See [`apps/web/README.md`](apps/web/README.md).
- **CLI:** `scripts/build-cli.sh`. See [`apps/cli/README.md`](apps/cli/README.md).
- **Clean release branch check:** `scripts/prepare-release-branch.sh --dry-run` verifies zero personal paths, UDIDs, Team IDs, or private host aliases before preparing a squashed `release/v<version>` branch.
- **Windows / Linux & release packaging:** See `scripts/build-windows-app.sh`, `scripts/build-linux-app.sh`, `scripts/package-desktop.py`, and `scripts/release-checksums.py`.

## Security Model

- **Zero-trust server & local-first decryption:** Key derivation, vault decryption, and item encryption run exclusively on the client. Master passwords and plaintext secrets never leave the device.
- **Extension-agnostic local vault I/O:** Local vault open, import, and export verify file contents and cryptographic headers rather than trusting filename extensions.
- **Fail-closed writes & encrypted offline cache:** Online writes require explicit build-time opt-in (`CLAVIGER_WRITE_BUILD` / `CLAVIGER_DESKTOP_WRITES=1`) and atomic revision checks. Offline snapshots are stored encrypted without sign-in tokens, with unlock keys in the OS credential store (Keychain / Keystore / Secret Service).
- **Origin-bound browser & AutoFill:** Extensions pin to an explicit HTTPS Vaultwarden origin, and AutoFill / native messaging enforce caller and origin boundaries.
- **Signed releases & verifiable checksums:** Every release ships with `SHA256SUMS.txt` signed by Claviger's Ed25519 Minisign release key (`keys/claviger-release.pub`), release-signed Android APK/AAB (`keys/claviger-android-release.cer`), Authenticode-signed Windows `Claviger.exe` (`keys/claviger-windows-codesign.cer`), and Apple-notarized macOS DMGs. See [SECURITY.md — Release Artifact Verification](SECURITY.md#release-artifact-verification) for fingerprints and 1-line verification commands.

Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

## Contributing & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **License:** [ISC License](LICENSE). Upstream Bitwarden/Vaultwarden notices are preserved in [`docs/third-party-notices/`](docs/third-party-notices).
