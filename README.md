# Claviger

Claviger is a native, cross-platform Bitwarden-compatible password manager for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) servers and standalone encrypted local vaults.

**Author:** [@xiaolai](https://lixiaolai.com) · **GitHub:** [github.com/xiaolai/claviger](https://github.com/xiaolai/claviger)

## Supported Platforms

| Platform | Path | Stack |
| --- | --- | --- |
| **macOS** | [`apple/Claviger`](apple/Claviger) | Native SwiftUI / AppKit + Swift vault core |
| **iOS & iPadOS** | [`apple/Mobile`](apple/Mobile) | Native SwiftUI + AuthenticationServices AutoFill & Passkeys |
| **Android** | [`android/`](android) | Jetpack Compose (Material 3 Adaptive) + Rust JNI core |
| **Web Vault** | [`web/`](web) | Self-hosted zero-knowledge Web Vault (Rust WASM crypto + HTTPS gateway) |
| **Browser** | [`browser/`](browser), [`browser-native/`](browser-native) | Chrome / Edge / Firefox / Safari extensions & Native Messaging host |
| **CLI & Core** | [`core/`](core), [`cli/`](cli) | Shared Rust crypto core, Vaultwarden protocol client, and portable CLI |

## Quickstart

### Install (macOS)

- **DMG (Direct Download):** Download the notarized `Claviger-<version>.dmg` from [GitHub Releases](https://github.com/xiaolai/claviger/releases) and drag `Claviger.app` to `/Applications`.
- **Homebrew Cask:** A Cask template is maintained at [`packaging/homebrew/claviger.rb`](packaging/homebrew/claviger.rb).

### Run Tests

```sh
# macOS / shared Swift core
CLAVIGER_FIXTURE_BUILD=1 CLAVIGER_WRITE_BUILD=1 swift test --package-path apple

# iOS / iPadOS Swift package
swift test --package-path apple/Mobile

# Browser native messaging extension
npm --prefix browser-native test

# Android unit tests (requires JDK 21)
JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
  bash -c 'cd android && ./gradlew testDebugUnitTest'
```

### Build & Release Clients

- **macOS (local app):** `scripts/build-native-app.sh` (outputs `.native-build/Claviger.app`; pass `--fixture` for fixture builds).
- **macOS (signed & notarized DMG):** `scripts/build-release-dmg.sh` (auto-detects Developer ID Application identity and `notarytool` Keychain profile, or pass `--no-notarize` for a local DMG; outputs `dist/Claviger-<version>.dmg` + `.sha256`).
- **iOS / iPadOS:** `scripts/build-mobile-app.sh` (simulator by default; `--device` or `--provider-device` for device + AutoFill extension). See [`apple/Mobile/README.md`](apple/Mobile/README.md).
- **Android (Jetpack Compose, `pro.claviger.android`, JDK 21 required):**
  - Debug APK: `JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home bash -c 'cd android && ./gradlew assembleDebug'`
  - Release APK (env-driven keystore signing for GitHub Releases): set `CLAVIGER_ANDROID_KEYSTORE`, `CLAVIGER_ANDROID_KEYSTORE_PASSWORD`, `CLAVIGER_ANDROID_KEY_ALIAS`, and `CLAVIGER_ANDROID_KEY_PASSWORD`, then run `./gradlew assembleRelease` inside `android/`. See [`android/README.md`](android/README.md).
- **Browser MV3 extension & zip:** `scripts/build-browser-ext.sh` (validates the MV3 bundle, builds the native messaging host, and outputs `dist/claviger-mv3-<version>.zip` + `.sha256`). For legacy multi-browser packaging, see [`browser/README.md`](browser/README.md).
- **Web Vault:** See [`web/README.md`](web/README.md).
- **CLI:** `scripts/build-cli.sh`. See [`cli/README.md`](cli/README.md).
- **Clean release branch check:** `scripts/prepare-release-branch.sh --dry-run` verifies zero personal paths, UDIDs, Team IDs, or private host aliases before preparing a squashed `release/v<version>` branch.
- **Windows / Linux & release packaging:** See `scripts/build-windows-app.sh`, `scripts/build-linux-app.sh`, `scripts/package-desktop.py`, and `scripts/release-checksums.py`.

## Security Model

- **Zero-trust server & local-first decryption:** Key derivation, vault decryption, and item encryption run exclusively on the client. Master passwords and plaintext secrets never leave the device.
- **Extension-agnostic local vault I/O:** Local vault open, import, and export verify file contents and cryptographic headers rather than trusting filename extensions.
- **Fail-closed writes & encrypted offline cache:** Online writes require explicit build-time opt-in (`CLAVIGER_WRITE_BUILD` / `CLAVIGER_DESKTOP_WRITES=1`) and atomic revision checks. Offline snapshots are stored encrypted without sign-in tokens, with unlock keys in the OS credential store (Keychain / Keystore / Secret Service).
- **Origin-bound browser & AutoFill:** Extensions pin to an explicit HTTPS Vaultwarden origin, and AutoFill / native messaging enforce caller and origin boundaries.

Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

## Contributing & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **License:** [ISC License](LICENSE). Upstream Bitwarden/Vaultwarden notices are preserved in [`third-party-notices/`](third-party-notices).
