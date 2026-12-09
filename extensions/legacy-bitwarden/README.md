# Claviger browser pilot

This directory builds a read-only Manifest V3 extension from the pinned Bitwarden Clients open-source browser target. The build selects one HTTPS Vaultwarden origin and uses it for sign-in and sync. The normalized server origin selects a stable unpacked extension ID. Builds aimed at different origins receive separate extension storage even within the same profile.

## Build

Use Node and npm from [pin.env](pin.env). Run these commands from the repository checkout.

```sh
browser/build.sh chrome https://vault.example /path/to/bitwarden-clients /tmp/claviger-chrome
browser/build.sh edge https://vault.example /path/to/bitwarden-clients /tmp/claviger-edge
browser/build.sh firefox https://vault.example /path/to/bitwarden-clients /tmp/claviger-firefox
```

The build exports a pristine pinned Git tree, applies [pilot.patch](pilot.patch) and [shared-collections.patch](shared-collections.patch), installs from the upstream npm lockfile, and runs the upstream open-source production build. The output includes the unpacked extension, a Chromium ZIP or Firefox XPI, the pinned source revision, the applied patches and their checksums. The extension includes the upstream license files. For Chromium, open the browser's extensions page in a disposable profile and select the output's `extension/` directory with **Load unpacked**. Firefox applies [firefox.patch](firefox.patch) and produces an unsigned XPI for temporary loading in a disposable profile.

Run `browser/build.sh --check-patches chrome https://localhost:19443 /path/to/bitwarden-clients` to apply the selected patch stack in a disposable tree. The same browser targets and feature flags apply. The check ends before npm installation and packaging.

Use `python3 browser/package-source.py --upstream /path/to/bitwarden-clients /new/path/Claviger-Browser-Source.tar.gz` to package the pinned source tree, Claviger overlays, and all public npm tarballs named by the lockfile. Set `--cached-only` to refuse downloads while assembling the archive. Verify the archive with `python3 browser/package-source.py --verify ARCHIVE` before extracting it. The included build instructions use the archived npm cache and pin the upstream TAR checksum. Build with `CLAVIGER_COMPILER_INVENTORY=1` and run `python3 browser/package-notices.py SOURCE_DIR EXTENSION_ARCHIVE dependency-inventory.json NOTICE_ZIP` to collect the npm license and notice files for that exact extension.

The popup retains upstream vault rendering, encrypted storage and field classification. Claviger allows top-level HTTPS password fill from the action popup, applies the upstream item's URI match setting, and requires a fresh master-password proof for protected fills. Write controls, inline fill, automatic fill and passkey registration are outside the pilot. Extension-owned requests pass an HTTPS destination, method and path allowlist. Password and refresh are the only token grants used by the fetch transport. Extension CSP and declarative rules provide independent network restrictions. Firefox installs session rules for its extension origin before requests and stores vault state in extension-origin IndexedDB. The primary vault contains personal items. Protected personal logins support separately authorized password and TOTP disclosure. Protected personal cards, identities, notes, and supplementary fields are unavailable in the primary vault. Account policies remain outside the supported sync scope.

The read-only Chrome, Edge and Firefox builds also appear in the browser’s sidebar picker. Browse and copy from the vault in the sidebar. Open the toolbar popup to fill a website. Both views use the same sign-in and lock state.

The popup, SDK cipher reads, and fill controller read the same committed encrypted generation. Sync validates the incoming personal vault, verifies the security baseline, and replaces the encrypted item map and server revision in one storage write. The previous generation remains available after an ordinary fetch or write failure. A trust or key change requires reauthentication. Only successful server password sign-in can authorize first enrollment. Offline unlock and session renewal cannot recreate trust if both persisted records are missing.

The popup’s **Shared collections** section displays eligible organization items read-only after a successful sync. It verifies membership, collection grants and the server’s view-password flag. Protected shared items require master-password proof before revealing details. Shared collections use an in-memory generation and are cleared when a sync starts or the vault locks. Offline unlock opens the personal cache. Shared items are unavailable to autofill and the editor.

The token endpoint accepts URL-encoded password and refresh forms with unique supported fields. The transport rejects ambiguous field names, malformed encoding and other media types before sending the request.

The default idle lock is five minutes. Startup removes legacy automatic, PIN, biometric, and shared unlock material or settings. Sync runs while the vault is unlocked so it can validate incoming encrypted records with the account keys. Server-side changes and revocations therefore take effect at the next successful authenticated sync. A locally enrolled snapshot can still open offline, and the popup labels that generation as cached.

For license attribution, run `python3 browser/source-map-inventory.py <extension directory> <pinned package-lock.json>` against the packaged extension. The report connects mapped npm modules to their lockfile versions and license declarations. It also lists each packaged JavaScript asset without a source map and any package paths absent from the lockfile.

Set `CLAVIGER_COMPILER_INVENTORY=1` on `browser/build.sh` to include compiler-attributed assets and byte matches for packaged SDK binaries. The build writes `dependency-inventory.json` beside the archive.

## Conditional editing fixture

```sh
CLAVIGER_BROWSER_WRITES=1 browser/build.sh chrome https://localhost:18478 \
  /path/to/bitwarden-clients /tmp/claviger-chrome-write
```

The optional [conditional-write.patch](conditional-write.patch) is available for Chrome, Edge, and Firefox. It gives the write build a separate extension ID and requires a Vaultwarden fixture with the conditional-edit endpoint. The toolbar editor asks for the master password, then allows a single personal item's name or notes to be edited. It keeps a draft after a conflict. If a save response is lost, it reads back the record to resolve the result before allowing another save.

The Chrome, Edge, Firefox, and Safari writers offer a masked **New password** field after fresh master-password proof. It appears for personal logins with an existing password when the server advertises `claviger-password-change` and edit receipts. The writer encrypts the replacement with the item key or legacy account key. A retry after a dropped reply uses the same operation ID and ciphertext. Safari's native bridge requires that operation ID and authenticated ciphertext on password edits.

Set `CLAVIGER_EDIT_LOGIN_PASSWORD=1` for the Chromium conditional edit fixture, the Firefox fixture with `CLAVIGER_FIREFOX_EDIT=1`, or the Safari WebKit probe with `--fixture-edit`. Firefox and the Safari probe can use `tests/browser/password-edit-oracle.mjs` before and after the edit for independent CLI verification. Set `CLAVIGER_EDIT_NO_LOGIN_PASSWORD=1` in the Chromium fixture against an earlier conditional server to check that it hides the field.

The same writer build includes [lifecycle.patch](lifecycle.patch). With the patched SQLite Vaultwarden, the item view offers Archive and Move to Trash. **Settings → Vault options → Archive & Trash** lists inactive personal items and offers Restore or Unarchive. Every action requires fresh master password proof. Run `tests/browser/pilot-lifecycle.cjs` with the writer package and the disposable proxy’s write fault enabled to verify that a dropped Archive response does not cause another write.

For Firefox, build the XPI with `CLAVIGER_BROWSER_WRITES=1` and target `firefox`. [The Firefox writer port](firefox-writer.patch) installs session request rules for the revision endpoints. Use the `cas6` Vaultwarden build for lifecycle operations. Its receipts let Firefox recover a committed action if the browser repeats the same HTTP request. To test the exact XPI, run `tests/browser/firefox-vault.mjs` with `CLAVIGER_FIREFOX_LIFECYCLE=1`, the disposable proxy trace in `CLAVIGER_LIFECYCLE_TRACE`, and the fixture CA in `NODE_EXTRA_CA_CERTS`.

To qualify Firefox conditional edits against `cas7`, run `tests/browser/firefox-vault.mjs` with `CLAVIGER_FIREFOX_EDIT=1`, `CLAVIGER_EDIT_TRACE` pointing to the disposable proxy trace, and the fixture CA in `NODE_EXTRA_CA_CERTS`. Firefox sends an operation ID when the server advertises edit receipts. An exact replay returns the original edit result. Older servers still accept the original request format.

Start the fixture proxy with `--allow-test-write-fault` for this test. It returns HTTP 502 after a committed rename and closes the connection after a committed folder move. The test requires an acknowledged replay in both cases and checks the resulting item with the official CLI.

For the Safari writer fixture, build target `safari` with `CLAVIGER_BROWSER_WRITES=1` and a loopback HTTPS origin, then run `browser/package-safari-fixture.sh`. [The Safari writer port](safari-writer.patch) checks the action popup identity before writes and uses the native bridge for revision routes. It requires the `cas6` lifecycle server. Use `tests/browser/safari-webkit-probe.swift` with `--fixture-lifecycle` to exercise the signed package resources in the WebKit fixture host.

Use the WebKit probe’s `--fixture-edit <config>` case with a `cas7` server and a disposable proxy that enables dropped-write responses. It checks six protected edits in one popup, recovery using the same operation ID and refusal of invalid edit payloads at the native bridge. The writer returns to the refreshed vault list without waiting for the detail route to animate out. Use `tests/browser/safari-edit-readback.mjs` to compare decrypted item fields before and after the popup test.

Safari writer builds include explicit toolbar Fill. The package records the applied Fill patch in its source hashes. Use the background WebKit probe’s `--fixture-fill` case to verify protected fill after correct proof and refusal of a stale request after restoring the original URL. The diagnostic `--fixture-fill-api` case takes the `fillCipherId` UUID of the same exact-match item in the disposable fixture config and drives the normal background messages from a genuine action popup. Set `CLAVIGER_SAFARI_EXPERIMENTAL_FILL=0` to reproduce a writer build with the earlier Fill path.

Run `tests/browser/pilot-conditional-edit.cjs` with the Chromium fixture variables below. Use a freshly seeded synthetic account. For the response-loss case, start the fixture proxy with `--allow-test-write-fault` and set `CLAVIGER_EXPECTED_EDIT_RESPONSE_LOSS=1` and `CLAVIGER_EDIT_TRACE` to its request log. The test uses the real toolbar popup and the official CLI to confirm the saved title and preserved note.

After the rename scenario, run the same driver with `CLAVIGER_EDIT_NOTES_AFTER_RENAME=1` and response loss disabled. This verifies saving and clearing a multiline note on the renamed fixture.

With the server metadata patch applied, the editor also offers Folder and Favorite. Folder names and items share one committed encrypted snapshot. Set `CLAVIGER_EDIT_METADATA=1` and `CLAVIGER_EDIT_TRACE` to verify a folder move with a lost response, favorite changes and removal from a folder.

## Personal item creation fixture

```sh
CLAVIGER_BROWSER_WRITES=1 CLAVIGER_BROWSER_CREATES=1 browser/build.sh chrome \
  https://localhost:18478 /path/to/bitwarden-clients /tmp/claviger-chrome-create
```

The optional writer adds **New personal item** to the Chrome, Edge, and Firefox toolbars. Choose Login, Secure note, Card, or Identity. It syncs before sending an encrypted create request and verifies the saved record in a subsequent sync. An optional HTTPS login address uses exact matching. Login creation uses the existing idempotent server patch. Secure notes, cards and identities use the additional typed-create patch. The writer has a separate extension ID. Desktop popup tabs and generic extension requests cannot use the creation command. [Vaultwarden fixture build](../server/README.md)

If a response is lost, the profile retains the encrypted request, its operation UUID and a ciphertext digest. **Check previous save** first looks for the saved record through a fresh sync. If the record is absent, the toolbar submits the same encrypted operation and uses the server's durable receipt to resolve the result. Earlier profiles with a digest-only journal can still verify a committed record through sync.

Run `tests/browser/pilot-create.cjs` with the fixture proxy's `--allow-test-write-fault` flag, set `CLAVIGER_CREATE_TRACE` to the trace path, and use the Chromium fixture variables below. Set `CLAVIGER_CREATE_KIND` to `secureNote`, `card`, or `identity` to exercise a typed draft in the real toolbar. The default case drops the successful response and fails the next sync. Set `CLAVIGER_CREATE_NOT_DELIVERED=1` to drop the request before forwarding it, or `CLAVIGER_CREATE_DELIVERED=1` to test explicit resubmission after a definite rejection.

For Firefox, use the same build flags with the `firefox` target. Run `tests/browser/firefox-vault.mjs` with the unpacked artifact, fixture configuration, and exact XPI. Set `CLAVIGER_FIREFOX_CREATE=1`, `CLAVIGER_CREATE_TRACE` and `NODE_EXTRA_CA_CERTS`. Set `CLAVIGER_FIREFOX_CREATE_RECOVERY=1` to test a committed save after its response is lost. Set `CLAVIGER_FIREFOX_CREATE_SITE` to the second disposable HTTPS origin to test the two-step website save. Add `CLAVIGER_FIREFOX_SITE_DOCUMENTS=1` to exercise separate sign-in and password documents. For the substituted-account case, also set `CLAVIGER_FIREFOX_SITE_REJECTION=1`.

For the Safari fixture, use the same build flags with the `safari` target and a loopback HTTPS origin. Package the result with `browser/package-safari-fixture.sh`. The native bridge accepts the exact authenticated create route and validates the ciphertext fields. The WebKit probe exercises manual creation with `--fixture-create <config>` and a disposable UUID in `CLAVIGER_SAFARI_CREATE_ID`.

For a cross-process recovery test, arm the fixture proxy's `/fixture/fault/lost-create-and-next-sync` fault. Run `--fixture-create <config>` with `CLAVIGER_SAFARI_CREATE_PHASE=retain`, then run it in a new process with `CLAVIGER_SAFARI_CREATE_PHASE=confirm`. Use the same disposable account, origin and `CLAVIGER_SAFARI_CREATE_ID` in both runs. Confirm that the fixture recorded one create request and one receipt.

### Save a login from a website

On an HTTPS sign-in page in Chrome, Edge, or Firefox, open the toolbar and select **Offer to save this site's login**. Submit the form, then reopen the toolbar and select **Review submitted login**. Review the details and select **Save login** to send the encrypted create request. The original page path provides the saved exact-match URL. The toolbar drops query and fragment values.

The opt-in Safari writer fixture offers the same flow in the WebKit action popup. Run the probe with `--fixture-site-save <config>`, a disposable UUID in `CLAVIGER_SAFARI_CREATE_ID`, and a second loopback HTTPS origin in `CLAVIGER_SAFARI_SITE_ORIGIN`. Use `CLAVIGER_SAFARI_SITE_REJECTION=1` to check scripted-submit refusal and same-document route revocation in a fresh host. Use `CLAVIGER_SAFARI_SITE_DOCUMENTS=1` for the separate password page. Set both options together to test refusal of a substituted account on that page. Stock Safari installation and toolbar acceptance have separate gates.

The offer applies to one top-level document for up to 90 seconds. It accepts a user-submitted same-origin POST form with one visible password field and one identifiable username field. It also works when the same page first submits a username form and then shows a password form. The two forms need the `username` and `current-password` autocomplete hints. A read-only username on the second form must match the first. The username stays in the page's isolated extension script until a complete submission. Only then does the extension worker hold a draft for review. The review opens in the original tab's toolbar. Cross-origin navigation, tab closure, expiry, lock and account changes clear the draft.

Run `tests/browser/pilot-site-save.cjs` with the regular disposable vault fixture and a second HTTPS fixture origin on a separate loopback port. Set `CLAVIGER_SITE_SAVE_ORIGIN` to the sign-in fixture and `CLAVIGER_SITE_SAVE_TRACE` to the vault proxy's request log. Use `CLAVIGER_SITE_SAVE_STEPS=1` for the two-step form and `CLAVIGER_SITE_SAVE_STEP_GUARDS=1` to exercise refusal and route-change cases.

On Vaultwarden cas10, **Offer to update a password on this site** arms the active HTTPS tab for 90 seconds. Use a form with one `current-password` field and one or two `new-password` fields. Enter the replacement and submit the form, then reopen the toolbar on that site. Fresh master-password proof unlocks a review of the matching vault item's name. The submitted current password and configured HTTPS URI must identify a single active personal login. When the form includes a username, it must match as well. Confirm **Update password** after the site accepts the change. The two site passwords stay out of the popup and storage. The same fixture variables drive `tests/browser/pilot-site-password-update.cjs` on Chromium.

For Firefox and the Safari WebKit probe, set `CLAVIGER_SITE_PASSWORD_UPDATE_ORIGIN` to a separate HTTPS loopback fixture. Run `tests/browser/password-edit-oracle.mjs` with the fixture configuration path, a new snapshot path, and `before` to seed the matching login. Run `tests/browser/firefox-vault.mjs` or the Safari probe's `--fixture-site-save` case. For Safari, set `CLAVIGER_SAFARI_SITE_ORIGIN` to the same origin and use a fresh UUID for `CLAVIGER_SAFARI_CREATE_ID`. Run the oracle with `after` to verify the replacement and history.

Select **Offer to save this site's login** on the password page when a separate sign-in page has already selected an account. The password form must visibly show its read-only username when the offer is armed, and the same field and value must remain present at submission. The toolbar asks for review before saving. Set `CLAVIGER_SITE_SAVE_DOCUMENTS=1` to test a separate password page and refusal when the website changes which account it displays in Chrome and Edge.

With the separate-document tests enabled, set `CLAVIGER_FIREFOX_SITE_REARM=1` or `CLAVIGER_SAFARI_SITE_REARM=1` to test refusing a substituted account and arming a fresh offer in the same tab. The harness waits for the browser to register one action popup before sending the offer request.

## Safari fixture build

Build the Safari package for the disposable loopback server. The wrapper checks the pinned source hashes, verifies the embedded extension resources, and signs the local fixture app ad hoc.

```sh
browser/build.sh safari https://localhost:18456 /path/to/bitwarden-clients /tmp/claviger-safari
browser/package-safari-fixture.sh /tmp/claviger-safari /tmp/ClavigerSafariFixture.app
```

Read-only and opt-in writer Safari builds can pin a valid HTTPS vault origin. The native bridge uses system TLS trust for non-loopback vaults. The disposable WebKit fixture can supply its own CA only on loopback. Append `--developer-id '<Developer ID Application identity>'` to the packaging command to produce a hardened Release wrapper for either build. The packaging command verifies the host and embedded extension signatures and checks for the debugger entitlement.

Use `--release '<Developer ID Application identity>'` for a product wrapper. The read-only and opt-in writer apps have separate bundle identities, `org.claviger.ClavigerSafari` and `org.claviger.ClavigerSafariWriter`. Both copy the browser extension version to the app and embedded extension. Developer ID packaging is followed by notarization and stock Safari qualification.

Use `--ios-simulator` for an iPhone or iPad simulator build and `--ios-device` for an arm64 device build. These wrappers use a nonpersistent background page. The device bundle needs development profiles for its host app and embedded extension before it can be installed.

```sh
browser/package-safari-fixture.sh /tmp/claviger-safari /tmp/ClavigerSafari-iOS.app --ios-device
python3 scripts/sign-mobile-development.py /tmp/ClavigerSafari-iOS.app \
  /path/to/host.mobileprovision /tmp/ClavigerSafari-iOS-Signed.app \
  --extension-profile /path/to/extension.mobileprovision
```

Safari extension pages use the bundled app extension for HTTPS requests. The browser rejects direct vault connections. Every forwarded request carries its compiled vault origin, which the native handler must match against the packaged origin before accepting the route, method, and token grant.

The background WebKit probe observes the popup document and waits for the sign-in field without opening a Safari window.

```sh
xcrun swiftc -parse-as-library tests/browser/safari-webkit-probe.swift \
  browser/safari-native/SafariVaultTransport.swift -o /tmp/claviger-safari-probe
/tmp/claviger-safari-probe /tmp/claviger-safari/extension https://localhost:18456
```

Append `--action` to exercise WebKit's action-popup request and inspect the WebView provided by the extension.

Append `--fixture /tmp/disposable-fixture/fixture-config.json` to exercise the vault and request-policy checks using the same native transport source in the background host. The probe accepts a matching loopback origin and a synthetic account.

Use `--fixture-lock` with the same config to check manual lock after returning from an item detail. Pass `--fixture-restart` to enroll and lock a fresh profile, reopen it in a second WebKit process with vault requests disabled, and remove the disposable WebKit store afterward.

Use `--fixture-system-trust <config>` for a read-only package pinned to a non-loopback HTTPS fixture with an explicit port. Include the six record names returned by the official Bitwarden CLI in the config’s `expectedNames` array. The background action popup checks those names, item OTP, and manual lock using system TLS trust.

For the shared-collections restart case, set `CLAVIGER_SHARED_FIXTURE_DB` to the seeded disposable fixture database and `CLAVIGER_SHARED_GRANT_HELPER` to the absolute path of `tests/fixtures/shared-grant.cjs`. The background WebKit host exercises the packaged popup and uses the fixture native transport.

Use `--fixture-timed-lock` with the same config to set a one-minute timeout through Account Security and check whether an idle WebKit vault locks automatically. The probe records alarm and focus diagnostics.

Run `python3 tests/browser/safari-fill-capabilities/run.py` for a standalone WebKit probe of popup sender identity and exact document targeting. It launches a disposable HTTPS site and emits JSON observations, including same-document navigation and rejection of expired document IDs. It does not launch Safari or use a vault account.

## Firefox fixture tests

The GeckoDriver harness runs stock Firefox headless with a disposable profile and a loopback Vaultwarden fixture. Set `CLAVIGER_GECKODRIVER` to a local GeckoDriver executable if it is outside PATH. The optional third argument installs the exact packaged XPI.

```sh
CLAVIGER_FIREFOX_TOOLBAR=1 CLAVIGER_FIREFOX_RESTART=1 \
  node tests/browser/firefox-vault.mjs /tmp/claviger-firefox/extension \
  /tmp/disposable-fixture/fixture-config.json /tmp/claviger-firefox/claviger-firefox.xpi
```

For distribution acceptance, set `CLAVIGER_FIREFOX_SIGNED_INSTALL=1` and pass the exact Mozilla-signed XPI as the third argument. The harness requires an active, signed installation in stock Firefox. The standard vault checks restart the same profile without reinstalling the XPI and verify that the encrypted vault stays locked until offline unlock. [Mozilla signing and distribution](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/)

## Website passkey use & registration

> **Recommended (MV3 Native Messaging Extension):** For Chrome, Brave, Edge, and Arc, see [`extensions/mv3/`](../mv3) (`scripts/build-browser-ext.sh`), which intercepts `navigator.credentials.get`/`create` in the MAIN world (`webauthn-inject.js`) with clean fallback to native WebAuthn and relays passkey operations to Claviger desktop over Native Messaging JSON-RPC (`passkey_query`, `passkey_assert`, `passkey_create`) — working out of the box on both **stock Vaultwarden** and **local `.claviger` vaults** with zero server patches required.

For the legacy upstream-patched browser targets built via `extensions/legacy-bitwarden/build.sh`, FIDO2 passkey support is enabled by default (`CLAVIGER_BROWSER_PASSKEY_USE=1`). Explicit WebAuthn requests from active top-level HTTPS documents are offered when the vault is unlocked (supporting up to 10 passkeys per personal login), with fresh master-password proof for protected items or user verification and automatic fallback to the browser's built-in WebAuthn handler for conditional requests.

Run `node tests/browser/pilot-passkey-use.cjs` with the disposable fixture environment below, plus `CLAVIGER_PASSKEY_TLS_KEY` and `CLAVIGER_PASSKEY_TRACE` from the fixture server. The driver seeds a synthetic passkey via the official CLI. It serves a separate loopback HTTPS origin on port 19421 by default, verifies the challenge and signature with the registered public key, and checks the vault request trace. Run it against a disposable database.

### Legacy writer registration preview

Set `CLAVIGER_BROWSER_WRITES=1`, `CLAVIGER_BROWSER_CREATES=1`, and `CLAVIGER_BROWSER_PASSKEY_WRITES=1` to build the legacy upstream-patched Chrome, Edge, Firefox, or Safari registration build. Passkey writes work on **stock Vaultwarden** (via standard `/api/ciphers` writes) and **local `.claviger` vaults**, and automatically use the optional transactional `claviger-passkey-write` route when connected to a legacy patched SQLite server ([Server notes](../../extras/vaultwarden-patches/README.md#conditional-website-passkey-saves)). It asks for fresh master-password proof when adding a passkey to a matching personal login or creating a passkey-only login. A lost response gets one retry with the same encrypted payload and operation ID. The browser returns the registration to the website after the save is acknowledged.

Run `node tests/browser/pilot-passkey-register.cjs` with the same disposable environment and enable the proxy's write-fault controls. The fixture exercises both save paths from the browser picker, checks the official CLI readback, and verifies a website sign-in using the returned public key.

For Firefox, run `tests/browser/firefox-vault.mjs` with the exact XPI and `CLAVIGER_FIREFOX_PASSKEY=1`. Set `CLAVIGER_PASSKEY_TLS_KEY`, `CLAVIGER_PASSKEY_TRACE`, and `NODE_EXTRA_CA_CERTS` for the disposable loopback proxy. Use `CLAVIGER_FIREFOX_PASSKEY=read` with the read-only XPI against the same fixture to verify use of the saved passkey and the mutation trace.

The same passkey build flags select Safari's opt-in modes. Registration uses the HTTPS vault origin fixed at build time (supporting stock Vaultwarden as well as optional `claviger-passkey-write` servers). If macOS prompts for local-network access, allow it for the writer to connect to a vault on that network. Run `python3 tests/browser/safari-fill-capabilities/run.py --passkey` to check page-world injection, document identity, and popup support in the background WebKit host. The WebKit fixture `tests/browser/safari-passkey.mjs` uses the signed writer and read-only wrapper resources, a disposable cas8 Vaultwarden, and the proxy's write-fault controls. It verifies both registration paths, acknowledges dropped replies, checks official CLI readback, and tests a read-only website assertion and foreign relying-party refusal.

## Chromium fixture tests

Use the shared disposable fixture configuration from `tests/fixtures`. Pass the built extension directory and the Playwright installation from the pinned upstream checkout.

```sh
export CLAVIGER_FIXTURE_CONFIG=/tmp/disposable-fixture/fixture-config.json
export CLAVIGER_PLAYWRIGHT=/path/to/bitwarden-clients/node_modules/playwright
export CLAVIGER_EXTENSION=/tmp/claviger-chrome/extension
CLAVIGER_FIXTURE_HEADED=1 node tests/browser/upstream-explicit-fill.cjs
CLAVIGER_FIXTURE_HEADED=1 node tests/browser/pilot-fill.cjs
node tests/browser/pilot-vault.cjs
```

Set `CLAVIGER_BROWSER_EXECUTABLE` to the Chrome or Edge executable to use the installed browser. Otherwise the tests use Playwright Chromium. The browser driver runs headless by default. For the real toolbar in headless Chromium, run one case per disposable profile with `CLAVIGER_FIXTURE_PROTECTED_MODE` set to `ordinary`, `cancel`, `wrong-password`, `stale`, `generation`, or `allow`. The full toolbar script uses headed mode to keep reopening the action popup in one profile. In stock Chrome headless, pass its normal Chrome user agent as `CLAVIGER_FIXTURE_BROWSER_USER_AGENT`. Upstream browser detection otherwise interprets the headless user-agent token as Safari. The driver uses a temporary profile and a certificate public-key pin derived from the fixture PEM. It targets only a loopback HTTPS fixture and removes its temporary browser profile when the test ends. Set `CLAVIGER_FIXTURE_MFA=1` to sign in as the synthetic MFA account when the fixture contains that account. Use a fresh TOTP window for each sign-in after enrollment or a previous use of the code.

Set `CLAVIGER_FIXTURE_REDIRECTS=1` when the TLS fixture provides controlled redirects. Set `CLAVIGER_FIXTURE_REFRESH=1` to simulate token expiry and verify live refresh through the allowed route. Set `CLAVIGER_FIXTURE_INTERACTIVE_READS=1` to exercise item details, TOTP, generation, and protected login actions in `pilot-vault.cjs`. That test captures clipboard writes inside the fixture popup. Its capture leaves the host clipboard untouched. Set `CLAVIGER_FIXTURE_WEBSITE_ACTIONS=1` to exercise form submission and an in-memory virtual browser authenticator in `pilot-fill.cjs`.

Set `CLAVIGER_FIXTURE_QUICK_COPY=1` to exercise keyboard navigation and copy directly from login rows, cancel a protected copy, and verify that an explicit combined-copy preference hides the direct controls. To run upstream copy tests against the pilot, first apply `pilot.patch` in a disposable pinned checkout and then apply `reference-tests.patch`. The companion patch updates the upstream copy-service assertions for the pilot’s protected non-login policy and is used only in the test checkout.

Run `pilot-snapshot.cjs` against a freshly seeded disposable primary account after the other tests finish. It takes `CLAVIGER_FIXTURE_MUTATION_SCRIPT` pointing to `tests/fixtures/change-primary-items.mjs`. It asks the official CLI to edit the synthetic note and soft-delete the card, injects a rejection at the committed storage write, checks the old generation after an offline restart, then verifies the successful retry. Set `CLAVIGER_FIXTURE_TRUST_FAULT=both` to test refusal to re-enroll after loss of both persisted records following a browser restart.

Run `shared-collections.cjs` against a disposable fixture seeded with `tests/fixtures/seed-shared.py`. Set `CLAVIGER_SHARED_FIXTURE_DB` to that fixture’s SQLite database. The test checks granted and restricted collections, both outcomes of master-password proof, permission withdrawal on sync, and offline restart.

For the Firefox shared-collections case, pass the Firefox XPI, extension directory and fixture config to `tests/browser/firefox-vault.mjs` with the same `CLAVIGER_SHARED_FIXTURE_DB`. The headless test uses a temporary Firefox installation of the XPI and reopens the vault after a full disconnected browser restart.
## Attachment changes

Build with `CLAVIGER_BROWSER_WRITES=1 CLAVIGER_BROWSER_ATTACHMENT_WRITES=1` to enable attachment changes. The popup shows the controls on eligible personal items after the configured Vaultwarden origin advertises the conditional attachment API. Upload, removal, and retry require the master password. Before sending a write, the extension saves the encrypted operation and ciphertext locally. Reopen the item after a restart to retry or discard a saved operation.

`tests/browser/pilot-attachment-writes.cjs` drives the Chromium toolbar popup against a disposable Vaultwarden fixture. Enable the fixture proxy’s write faults and set `CLAVIGER_PLAYWRIGHT`, `CLAVIGER_EXTENSION`, and `CLAVIGER_FIXTURE_CONFIG`. The test uses the official Bitwarden CLI for independent readback. The Safari native request contract can also be checked by compiling `tests/browser/safari-attachment-broker.swift` with `extensions/legacy-bitwarden/safari-native/SafariVaultTransport.swift`.

For the Safari WebKit fixture, compile `tests/browser/safari-webkit-probe.swift` with the same Swift transport. Pass the embedded extension’s Resources folder, the disposable HTTPS origin, `--fixture-attachment`, the fixture configuration, a disposable profile UUID, and one of `upload`, `upload-retry`, `remove`, or `remove-retry`. Use a new probe process for each phase and retain the same profile UUID. Withhold the proxy response during the first attempt and release it before retrying. Verify the file and removal with the official CLI.
