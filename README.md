# Claviger

Claviger is a native, cross-platform Bitwarden-compatible password manager for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) servers and standalone encrypted local vaults.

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

### Run Tests

```sh
# macOS / shared Swift core
swift test --package-path . -Xswiftc -DCLAVIGER_WRITE_BUILD

# iOS / iPadOS Swift package
swift test --package-path apple/Mobile

# Browser native messaging extension
(cd browser-native && npm test)

# Android unit tests
(cd android && ./gradlew testDebugUnitTest)
```

### Build Clients

- **macOS:** `scripts/build-native-app.sh` (outputs `.native-build/Claviger.app`; pass `--fixture` for fixture builds).
- **iOS / iPadOS:** `scripts/build-mobile-app.sh` (simulator by default; `--device` or `--provider-device` for device + AutoFill extension). See [`apple/Mobile/README.md`](apple/Mobile/README.md).
- **Android:** `scripts/build-android-app.sh /tmp/claviger-android.apk`. See [`android/README.md`](android/README.md).
- **Browser extensions:** `browser/build.sh <chrome|edge|firefox|safari> https://vault.example /path/to/bitwarden-clients /tmp/out`. See [`browser/README.md`](browser/README.md).
- **Web Vault:** See [`web/README.md`](web/README.md).
- **CLI:** `scripts/build-cli.sh`. See [`cli/README.md`](cli/README.md).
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
