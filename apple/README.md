# Claviger for macOS

The read-only pilot supports personal logins, secure notes, cards and identities. Sign in to a root HTTPS Vaultwarden address with a master password and, if required, an authenticator code. Sync, search, copy, TOTP, and password generation are available in the vault. A protected item requires verification for each requested action.

Offline unlock requires opting in while signing in. Claviger saves an authenticated encrypted snapshot and protects its sealing key with the local Keychain. The last snapshot remains available during a network failure and is marked offline. Sign Out removes the local unlock material. Claviger excludes the snapshot from backups. The developer build uses the local login Keychain. A device-only Keychain entitlement still needs qualification.

## Developer build

Run these commands from the repository root on macOS with Xcode and Rust installed.

```sh
scripts/build-nsh-app.sh
scripts/test-native.sh
```

The NSH builder prints the staged macOS app path. Rust uses the pinned Bitwarden SDK source archive and workspace lockfile. The adapter calls the SDK for password derivation, authenticated encryption formats, and TOTP. Swift owns URLSession and the three allowed route shapes. Review upstream licensing before distribution. [Bitwarden SDK license notice](https://github.com/bitwarden/sdk-internal/blob/c5e53d3e82ab80fdc9fd79ebd74058399a6444b6/LICENSE)

## Attachment downloads

From an online personal item, open **Attachments**, select a file and choose its destination. Protected items require fresh master-password proof. The macOS client supports authenticated files up to 16 MiB served from the configured Vaultwarden HTTPS origin. It authenticates the encrypted bytes in memory before saving to the selected destination.

The packaged fixture command `attachment-download` checks a protected login from the conditional-edit preservation fixture. It compares the decrypted file with the expected bytes and checks missing proof, wrong proof, lock and offline access. The relay trace records whether each attachment request carried a bearer token, without recording the token or the signed file URL.

## System Password AutoFill

The password providers use the operating system's most specific service hint. An HTTPS URL retains its host, port, path and query for exact-match vault items. A domain hint can match an explicitly host-matched HTTPS item at port 443. The selector requires sign-in and an explicit choice, with fresh master-password proof for protected items.

Build the macOS provider host and nested extension with the following command. Use the two local development provisioning profile names for the host and its extension.

```sh
scripts/build-macos-credential-provider.sh /tmp/ClavigerCredentialHost.app \
  --signing "$APPLE_TEAM" "$AUTOFILL_HOST_PROFILE" "$AUTOFILL_EXTENSION_PROFILE"
```

The profiles must authorize AutoFill Credential Provider for both `org.claviger.credentialhost` and `org.claviger.credentialhost.passwords`. The build verifies the nested signatures. Use a separate test account, enable the provider in Password AutoFill settings and check password fill through the system selector. [Apple entitlement reference](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider)

## Disposable fixture

```sh
scripts/build-native-app.sh --fixture
```

The distinct `Claviger Fixture.app` bundle accepts a private fixture JSON file and a state directory through `--fixture-config` and `--fixture-state`. Check the fixture provisioning instructions for how to create that file. The fixture build can trust the supplied CA only for its selected localhost port, with standard hostname and certificate validation. The regular app uses system trust.

Invoke the installed fixture binary with a `--fixture-run` mode for CLI acceptance. Use the same installed binary and state directory across `online`, `offline`, `renew`, `stale`, `isolation`, `performance` and `logout`. The `mfa`, `argon`, `untrusted-tls`, `wrong-ca`, and `redirect` fixture runs use separate empty state directories. `changed` and `changed-offline` verify an official-client note edit and card deletion in an enrolled primary fixture.

For keyboard, native disclosure, and clipboard acceptance, open the installed fixture app in an unlocked macOS desktop session and build the Accessibility test driver:

```sh
xcrun swiftc apple/ClavigerUITests/InstalledVaultFlow.swift -o /tmp/claviger-ui-tests
/tmp/claviger-ui-tests APP_PID sign-in PRIVATE_FIXTURE_JSON
/tmp/claviger-ui-tests APP_PID vault PRIVATE_FIXTURE_JSON
/tmp/claviger-ui-tests APP_PID generator
/tmp/claviger-ui-tests APP_PID lock
```

Use `unlock` in place of `sign-in` to test a fresh process against that fixture’s saved offline state.

Open **Vault → Vault Health** while the vault is unlocked. The report checks saved passwords in personal logins for exact reuse and a length below 15 Unicode code points. Select a finding to open its vault item. The scan uses the current decrypted snapshot, excludes items that require master-password re-prompt, and closes on lock.

Use the Claviger key in the macOS menu bar to open or lock the vault. While Claviger is running, **Control–Option–Command–V** opens the vault window from another app. An unlocked window focuses search. A locked window opens to the usual unlock screen.

To test Live Sync through the installed NSH menu, build the NSH fixture and use a fresh disposable Vaultwarden database with WebSocket notifications enabled. Run from an Accessibility-authorized terminal. The probe sends actions to the fixture process and reads the resulting vault row and lock control.

```sh
xcrun swiftc tests/compat/live-sync-menu.swift -o "$fixture_dir/live-sync-menu"
python3 tests/compat/live-sync.py "$nsh_fixture_app" "$fixture_config" \
  --backend-port "$fixture_backend_port" --menu-probe "$fixture_dir/live-sync-menu"
```

### macOS attachment writes

The opt-in macOS writer shows **Add Attachment** and **Remove** in the attachment menu for active personal items once Vaultwarden advertises the cas9 attachment capability. Choose a regular file with the native picker. Each write and retry requires fresh master-password confirmation.

Claviger saves the encrypted operation before sending it. After an unconfirmed result, sign in and choose **Retry Attachment Change** in the attachment menu. An upload can be retried after its source file has been removed. **Discard Recovery** clears the local recovery record. A change already committed to the vault remains in place.

Use `tests/platform-matrix/macos-attachment-writes.py` with the executable from `scripts/build-nsh-app.sh --write-fixture`, a separate state directory, and a disposable cas9 proxy with write faults enabled. The fixture launches the packaged app in separate background processes for upload, removal and recovery. Provide `--official-cli` for independent readback and use `--stock` on a disposable stock server to verify the capability gate.

On Vaultwarden cas10, **Edit Item** offers a blank, masked **New password** field for eligible personal logins with an existing password. Password replacement requires fresh master-password proof. Proof from opening a protected item remains valid for up to two minutes. The writer can retry a dropped response once using the same encrypted request and operation ID.
