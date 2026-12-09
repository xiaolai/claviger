# iOS and iPadOS

Install XcodeGen, an iOS simulator runtime and the Rust `aarch64-apple-ios-sim` target. Run `scripts/build-mobile-app.sh` from the repository root. It prints the simulator app path. That build uses a simulator-specific Keychain group and supports read-only sign-in, search, sync, TOTP and optional offline unlock.

Use `scripts/build-mobile-app.sh --fixture` to build the separate `org.claviger.ios.fixture` bundle. Install it on a disposable simulator, place the disposable server's `fixture-config.json` and `fixture.crt` in its Documents directory, and launch it with `--fixture-run`. Read `fixture-result.txt` from that same directory. The fixture exercises TOTP and passphrase vectors, sign-in, six-item parity, an item OTP, lock and reopening the encrypted snapshot through a new vault session. Device signing and system AutoFill have separate acceptance gates.

## Vault filters

Choose a folder or shared collection, then use the vault filter menu to select an item type or show Favorites. Search narrows that selection. **No folder** shows unfiled personal items. Personal filters also work offline. Lock clears the selected filters and search.

## Vault Health

Open **Vault Health** from the vault list to check for password reuse and passwords shorter than 15 characters. The report excludes protected and shared logins. Tap a finding to go to the item. When unlocked offline, the report uses the last synced vault. Lock closes the report.

## Attachment export

From an online personal item, select an attachment, choose a Files folder, and confirm the file name. Protected items require fresh master-password proof. The download uses the configured Vaultwarden HTTPS origin and accepts files with an encrypted size of up to 16 MiB. The export preserves any file already using that name.

Run the packaged fixture with `--fixture-run --fixture-attachment` against the protected login from the attachment preservation fixture. It checks the bytes saved by the mobile model, invalid file names, collisions, and refusal after lock.

Run `ClavigerMobileEditorUITests/MobileEditorUITests/testProtectedAttachmentThroughFilesPicker` with the same disposable account and its CA trusted by the test simulator. The UI test cancels the native picker, selects a folder, renames the proposed file, and submits fresh password proof. It saves `claviger-files-picker-proof.bin`. Compare its bytes with the attachment fixture and check that the file lives outside the Claviger app container.

## Creating personal items

In the online writer, choose **New Item** and select Secure note, Login, Card, or Identity. A login can include an exact HTTPS address. The read-only build and the offline snapshot hide the creation action.

If a save is unconfirmed, the app holds the next create until you check the result or close the check. **Check Now** syncs the vault without submitting the draft again. After an app restart, sign in online to reconcile the original save. Closing an unconfirmed check keeps duplicate protection for that draft.

## Conditional editing

Pass `--writes` after the optional build mode to enable editing. Standard stock Vaultwarden writes and local `.claviger` vaults work out of the box; transactional conditional-edit routes are also used automatically when connected to an optional [patched Vaultwarden SQLite](../../../extras/vaultwarden-patches/README.md) server. From a synced personal item, choose **Edit** and change its name or notes. Protected items require fresh master-password proof. **Clear Notes** empties the draft, and **Save** commits the removal. A stale or unconfirmed save keeps the draft and prevents resubmission from that editor. Offline unlock keeps the editor unavailable.

The `ClavigerMobile` scheme includes `ClavigerMobileEditorUITests`. Build the writer with `CLAVIGER_FIXTURE_BUILD` and `CLAVIGER_WRITE_BUILD`, and `CLAVIGER_MOBILE_BUNDLE_ID=org.claviger.ios.fixture`. Set the runner's `CLAVIGER_EDITOR_TEST_SERVER`, `CLAVIGER_EDITOR_TEST_EMAIL` and `CLAVIGER_EDITOR_TEST_PASSWORD` using the disposable loopback fixture. Install its CA in the isolated simulator's trust store. The protected rename test can run with the fixture's lost-edit-response fault armed.

Use `testProtectedPasswordChange` with a disposable cas10 vault to exercise fresh proof and the masked replacement field. Verify the replacement and password history through the official Bitwarden CLI after the run.

Install the Rust `aarch64-apple-ios` target and run `scripts/build-mobile-app.sh --device` for an unsigned device compile. It uses the iOS SDK and leaves device entitlements to a provisioning profile.

Use an existing iOS development provisioning profile that covers `org.claviger.ios` and the test device to sign the compiled app. The signer embeds the profile, selects a matching local keychain identity, and verifies the result in a new output bundle.

```sh
device_app=$(scripts/build-mobile-app.sh --device)
python3 scripts/sign-mobile-development.py "$device_app" /path/to/profile.mobileprovision /tmp/Claviger.app
```

The signed development bundle can be installed using `xcrun devicectl device install app` on a provisioned device. Test vault workflows and system AutoFill separately on the target device.

## System Password & Passkey AutoFill

The embedded credential provider extension (`ProvidesPasskeys=true`) indexes both password identities and `ASPasskeyCredentialIdentity` passkey records into `ASCredentialIdentityStore` for system QuickType AutoFill. Passkey creation and assertion work on both **stock Vaultwarden** (via the standard cipher API — no server patches required) and **local `.claviger` vaults** (up to 10 passkeys per login).

The containing app and the embedded extension need separate iOS development profiles with AutoFill Credential Provider enabled. Use profiles that cover `org.claviger.ios` and `org.claviger.ios.passwords` and include the test device.

```sh
scripts/build-mobile-app.sh --provider-device \
  --signing "$APPLE_TEAM" "$AUTOFILL_HOST_PROFILE" "$AUTOFILL_EXTENSION_PROFILE"
```

Xcode signs both targets, and the script checks the resulting signatures. Install the app on the provisioned device and enable Claviger in Password AutoFill settings before testing system fill. [Apple entitlement reference](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider)

## Physical vault fixture

`scripts/build-mobile-app.sh --device-fixture` compiles the separate `org.claviger.ios.fixture` bundle for iPhoneOS. Sign it with a development profile covering that bundle and the test device. After installation, copy the disposable account config and its CA to `Documents/fixture-config.json` and `Documents/fixture.crt` in the fixture’s data container. The device fixture accepts a canonical HTTPS IPv4 address in a private network or the shared address range used by Tailscale, with an explicit port. Serve a certificate for that IP from the fixture CA. The simulator fixture continues to use localhost.

Launch the fixture with `--fixture-run` and read `Documents/fixture-result.txt`. Supply `--fixture-shared` when the fixture has the two synthetic shared records. That case checks grant filtering, both outcomes of master-password proof and shared-record omission when the personal vault reopens in a new vault session. The fixture and product have distinct bundle IDs. The product excludes the fixture runner, custom CA path and local-network usage description.

Build with `--device-fixture --writes` and add `--fixture-writer` to exercise a protected rename and all four lifecycle actions through the device vault session. Use a fresh disposable database with the protected login fixture and both Vaultwarden routes enabled. Expect five successful PATCH requests. With lifecycle receipts enabled, a dropped Archive response adds one retry with the same operation ID and revision. The older lifecycle server returns HTTP 422 before any mutation. The client then submits the original revision without an ID and reads back the item if the response is lost. Add `--fixture-legacy-snapshot` to verify that the session can reopen a snapshot authenticated with the earlier iOS path binding.

### Attachment uploads and removals

For the physical attachment command fixture, `--fixture-system-trust` uses the platform TLS trust store with the disposable HTTPS vault configured in `fixture-config.json`. This option is available only in the signed device writer fixture. The fixture account must use the `@claviger.invalid` test domain.

The opt-in writer adds **Add Attachment** and **Remove** to active personal items on a server that advertises the cas9 attachment capability. Choose a file in Files. Each write and retry requires fresh master-password confirmation. Protected attachment names stay hidden in the vault list.

If the server result is unconfirmed, sign in and reopen the item's attachment section, then select **Retry Attachment Change**. The encrypted operation survives app termination. **Discard Recovery** clears the local recovery record. A server change that already committed will remain in the vault.

The `MobileEditorUITests.testAttachmentUploadRecoversAcrossRelaunch` and `testAttachmentRemovalRecoversAcrossRelaunch` fixtures use the system Files picker and an isolated cas9 vault. Seed `claviger-mobile-upload-proof.bin` in Files, and enable write faults on the fixture proxy. Run the upload case, verify the file through the official Bitwarden CLI, then run removal against the same vault.

For physical-device testing, sign the fixture app and UI test runner for the target device. Enable `UIFileSharingEnabled` and `LSSupportsOpeningDocumentsInPlace` on the fixture app to expose its Documents folder to Files. Install it first, then copy the synthetic file to that folder using `devicectl`. Supply the private HTTPS fixture address and `CLAVIGER_EDITOR_TEST_CA` as base64-encoded DER. Before each phase, arm the disposable proxy from the Mac and set `CLAVIGER_EDITOR_TEST_ATTACHMENT_FAULT_ARMED=1` in the test runner environment. Check that the proxy dropped exactly one committed response per action and that the server retained two receipts.
