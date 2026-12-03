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
