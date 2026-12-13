# Security Policy

## Reporting a vulnerability

Please report security problems **privately**, not in a public issue:

**[Report a vulnerability](https://github.com/xiaolai/claviger/security/advisories/new)** (GitHub private vulnerability reporting)

The link opens GitHub's private vulnerability-reporting form; the report you submit is visible only to you and to the people with access to this repository's security advisories. A useful report says:

- the Claviger version / commit SHA, platform (macOS, iOS, Android, Windows, Linux, Web Vault, browser extension, or CLI), and operating system,
- what an attacker can do, and what they need in order to do it (a crafted vault file, a malicious web page, a compromised server response, local access),
- the affected feature and any relevant settings, with the expected and the actual behaviour,
- steps to reproduce, or a proof of concept,
- relevant logs or screenshots, with passwords, tokens, master keys, and vault contents removed,
- whether the issue is already public or has a planned disclosure date.

If you are not sure whether something is a security problem, report it privately anyway.

## Supported versions

Only the **latest release** is supported. Fixes ship in a new release; they are not backported to older versions.

## What is in scope

Anything in this repository that lets someone cross a security boundary Claviger is supposed to hold:

| Area | What it does | Examples of a vulnerability |
|---|---|---|
| Cryptography & local vault I/O | Encrypts/decrypts vault items, KDF derivation, offline encrypted cache, and extension-agnostic local vault import/export | Key or plaintext leakage, weak KDF/cipher handling, bypassing authentication tags, or reading/writing files outside the user-selected path |
| Vaultwarden sync & write path | Authenticates with Vaultwarden, syncs items, and performs conditional/atomic writes | Credential/token leakage, TLS certificate validation bypass, silent data overwrite on revision conflict |
| Platform Keychain & AutoFill | Stores unlock material in OS credential stores and serves credentials to system AutoFill / browser native messaging | Storing secrets in plaintext outside OS Keychain/Keystore, serving credentials to an unauthorized origin or caller |
| Browser extension & Web Vault | Autofills credentials in browsers and renders the self-hosted Web Vault | Cross-origin credential leakage, XSS, CSRF, or bypassing host-origin pinning |

## What is out of scope

- Problems that require an attacker who already has full control over your user account or operating system.
- Vulnerabilities in third-party dependencies with no reachable path through Claviger.
- Upstream Vaultwarden or Bitwarden server vulnerabilities that do not originate in Claviger.

## What to expect

Claviger is maintained on a **best-effort** basis. No response or fix timeline, bug bounty, CVE assignment, or coordinated-disclosure process is promised. If practical, please allow time for a possible fix before publishing details.

## Release Artifact Verification

All Claviger release artifacts published on [GitHub Releases](https://github.com/xiaolai/claviger/releases) are cryptographically signed. Public verification keys and certificates are committed in [`keys/`](keys/):

| Artifact / Platform | Signing Mechanism | Public Key / Certificate | Fingerprint / Public Key |
|---|---|---|---|
| **All release artifacts (`SHA256SUMS.txt`)** | Minisign (Ed25519) + Sigstore Cosign keyless OIDC (CI releases) | [`keys/claviger-release.pub`](keys/claviger-release.pub) | `RWS0UtcfxCHlZOyT7u7f5Ad32+Ws+rFWgxbbZ22t3THTBoU9ZoS8BaKo` |
| **macOS (`.dmg`)** | Apple Developer ID Application + Apple notarization & stapling | Apple Root CA chain | Verify via `spctl` |
| **Android (`.apk` / `.aab`)** | Release PKCS12 RSA-4096 (APK v1/v2/v3 + AAB JAR signature) | [`keys/claviger-android-release.cer`](keys/claviger-android-release.cer) | `30:27:45:7B:9E:71:A7:A8:73:12:AA:34:5A:73:A4:18:96:3D:F6:C7:75:D3:71:C9:75:88:81:D4:08:E0:C3:C7` |
| **Windows (`Claviger.exe`)** | Self-signed Authenticode RSA-4096 + DigiCert RFC 3161 timestamp | [`keys/claviger-windows-codesign.cer`](keys/claviger-windows-codesign.cer) | `EE:B8:E8:BE:2D:F6:7E:E0:93:F1:01:95:A4:16:F3:63:5D:08:CC:F7:BF:DA:D3:BE:52:98:76:26:98:DD:B0:83` |

### 1. Verify `SHA256SUMS.txt` and any downloaded artifact (Linux, macOS, Windows)

```sh
# Verify the release checksum manifest signature using the pinned Ed25519 public key
minisign -Vm SHA256SUMS.txt -P RWS0UtcfxCHlZOyT7u7f5Ad32+Ws+rFWgxbbZ22t3THTBoU9ZoS8BaKo

# Verify downloaded files against SHA256SUMS.txt (Linux / macOS)
sha256sum -c --ignore-missing SHA256SUMS.txt
# (on macOS without GNU coreutils: shasum -a 256 -c --ignore-missing SHA256SUMS.txt)
```

For CI-built releases carrying `SHA256SUMS.txt.sigstore.json`, you can also verify the Sigstore Rekor transparency-log attestation:

```sh
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/xiaolai/claviger/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS.txt
```

### 2. Verify Android APK & AAB

```sh
apksigner verify --verbose --print-certs Claviger-<version>-android.apk
# Expected Signer #1 SHA-256 digest:
# 3027457b9e71a7a87312aa345a73a418963df6c775d371c9758881d408e0c3c7

jarsigner -verify -verbose -certs Claviger-<version>-android.aab
```

### 3. Verify Windows Authenticode Signature

`Claviger.exe` is signed with a self-signed Authenticode certificate (`keys/claviger-windows-codesign.cer`) and countersigned with a DigiCert RFC 3161 timestamp. Windows SmartScreen will show an unknown publisher warning unless you explicitly trust `keys/claviger-windows-codesign.cer`, but you can cryptographically verify integrity and publisher continuity against the pinned certificate:

```sh
osslsigncode verify -CAfile keys/claviger-windows-codesign.cer Claviger.exe
```

On Windows PowerShell:

```powershell
(Get-AuthenticodeSignature .\Claviger.exe).SignerCertificate.Thumbprint
```

### 4. Verify macOS DMG

```sh
spctl -a -t open --context context:primary-signature -v Claviger-<version>.dmg
```
