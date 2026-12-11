# Claviger for Android

The Android app uses native Android widgets and the pinned Rust vault engine. The read-only client supports HTTPS Vaultwarden sign-in, authenticator codes, vault sync, item search, protected field reveal, and item TOTP. Offline access is optional. The snapshot is encrypted with an Android Keystore key before it is written, and the app locks when it goes into the background.

## Build

Set `ANDROID_SDK_ROOT` to an SDK with Android 36, build-tools 36.1.0, and NDK 27.2.12479018. Install the Rust `aarch64-linux-android` target for the pinned SDK toolchain. The APK targets arm64-v8a and requires Android 9 or later.

```sh
scripts/build-android-app.sh /tmp/claviger-android.apk
```

The build produces an unsigned APK. Use the separate `--fixture` mode to build an instrumentation APK with its own application ID and debug sandbox. Sign that APK with a disposable development key.

The package defaults to version name `0.1.0` and version code `1`. Set `CLAVIGER_ANDROID_VERSION_NAME` and `CLAVIGER_ANDROID_VERSION_CODE` when building a subsequent release.

Sign a release candidate with the project keystore. Supply `CLAVIGER_ANDROID_STORE_PASSWORD` and `CLAVIGER_ANDROID_KEY_PASSWORD` through the process environment. Obtain the certificate fingerprint from the release key record independently of the APK.

```sh
python3 scripts/sign-android-release.py sign unsigned.apk Claviger.apk \
  --keystore /path/to/release.p12 --alias claviger --certificate-sha256 "$CERTIFICATE_SHA256"
python3 scripts/sign-android-release.py verify Claviger.apk \
  --certificate-sha256 "$CERTIFICATE_SHA256"
```

The signer checks the release package ID, rejects debug and instrumentation builds, verifies 16 KiB ZIP alignment, and stages the output after signature verification. Add the resulting APK to the project’s release checksum manifest.

## Create a local vault

On the Android setup screen, choose **Local Vault → Create New Vault**. Set and confirm a master password, then use Android's file picker to save the encrypted `.claviger` file. Enter the master password to unlock it. Neither a server nor another device is required. To use an existing vault, choose **Open Local Vault File** instead.

Android keeps subsequent edits on the device; it does not update the file selected at setup. In Settings, tap **Export** under **Encrypted Backup (.claviger)** to save a fresh backup before signing out, reinstalling, or moving to another device.

## Passwords and passkeys (Android 14+ Credential Manager)

On Android 14 or later, open **Password and passkey settings** and select Claviger as the preferred credential provider. Claviger supports passkey creation and sign-in across **26 privileged browsers** (including Chrome, Brave, Edge, Firefox, Vivaldi, DuckDuckGo, Samsung Internet, Opera, and Chromium variants) as well as **native Android apps** (`android:apk-key-hash:` origins).

Passkey creation and storage work out of the box with both **stock Vaultwarden** (via the standard cipher API, up to 10 passkeys per login — no server patches required) and **standalone local `.claviger` vaults**. For Chrome's built-in Autofill, choose **Autofill using another service** and restart Chrome if prompted. For password retrieval, the login must use **Host** matching and match the requested HTTPS port. Claviger asks for fresh proof before returning a protected password.

Keyfile-protected `.claviger` vaults are read-only on Android: you can unlock and inspect them, but cannot edit them, save passkeys to them, or export them. Keep the original archive and its keyfile. Appending a passkey to an existing standalone login also requires a current item revision; if the login changed while the passkey was being saved, start a new registration attempt.

## Standalone write regression test

To exercise overlapping standalone writes and reopen the resulting encrypted vault through the real Rust reader from a host JVM, build the host SDK and link the Android JNI bridge against it. For example, on macOS, from the repository root with `JAVA_HOME` and `ANDROID_SDK_ROOT` set:

```sh
lib=$(scripts/build-native-sdk.sh)
host_jni=$(mktemp -d)
clang -dynamiclib -O2 -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" \
  -Iapps/apple/Support/include apps/android/native/bridge.c "$lib" \
  -lc++ -framework Security -framework SystemConfiguration -framework CoreFoundation \
  -o "$host_jni/libclaviger.dylib"
CLAVIGER_TEST_NATIVE_LIB_DIR="$host_jni" apps/android/gradlew -p apps/android \
  :app:testDebugUnitTest --tests dev.claviger.android.LocalVaultTransactionTest
```

The ordinary JVM suite exercises the transaction without JNI. Run the class above by itself when loading JNI; other host tests use fallback behavior. This host test does not replace device testing of Android Keystore or Credential Manager.

## Disposable fixture

```sh
CLAVIGER_ADB_SERIAL=<test-device> tests/platform-matrix/android-read-only.sh \
  /tmp/claviger-fixture-signed.apk /tmp/disposable-fixture/fixture-config.json
```

The test briefly uses USB port forwarding for the loopback fixture and removes the test package and its port forwarding on exit. It verifies six decrypted fixture items, an independent OTP, encrypted cache storage, refusal of a wrong password, and offline unlock after stopping the app process.

Set `CLAVIGER_ANDROID_RENEWAL=1` to run only the session renewal case. It verifies renewal before expiry and one refresh after a rejected bearer token, without putting the tokens in the encrypted snapshot.

Set `CLAVIGER_ANDROID_CREDENTIAL_SELECTOR_UI=1` to run the Android system credential picker on a disposable Android 16 emulator. Set `CLAVIGER_ADB_SERIAL` to the emulator and use a signed fixture APK. In the disposable vault, set the protected login's URI to `https://selector.claviger.invalid:8443/sign-in` with Host matching. The runner temporarily enrolls Claviger as the credential provider and restores the previous settings on exit. Each picker request runs in a separate instrumentation session. The cases check protected proof, exact port matching, refusal after snapshot replacement, and refusal without a browser origin.

For an installed upgrade rehearsal, pass the earlier signed fixture as the first argument and the newer signed fixture in `CLAVIGER_ANDROID_UPGRADE_APK`. Both need the fixture application ID and the same signing key. The runner removes its loopback forward after initial sign-in, updates the installed APK, checks offline unlock, and rehearses a debug rollback with the same encrypted snapshot.

## Vault filters

Choose a personal folder or collection, then narrow the results by item type, Favorites, and search. **No folder** shows only unfiled personal items. Personal folder, type, Favorites, and search filters work after offline unlock. Lock resets the active filters.

## Vault Health

Open **Vault Health** to find reused passwords and passwords shorter than 15 characters in eligible personal logins. Tap a finding to open its item. The report excludes protected and shared logins, works after offline unlock, and closes when the vault locks.

Use `CLAVIGER_ANDROID_FILTERS_UI=1` with the fixture runner and a disposable vault containing the folder and favorite fixtures.

## Attachment downloads

On Android 10 or later, open an online personal item, select its attachment, and confirm the file name to save it in Downloads. Protected items require fresh master-password proof. The app supports same-origin Vaultwarden attachments up to 16 MiB of encrypted data and keeps both files when the selected name already exists.

Set `CLAVIGER_ANDROID_ATTACHMENT_UI=1` to exercise the native save flow against the protected login from the attachment preservation fixture. The test reopens the exported file, checks the original bytes and a pre-existing file, then verifies that offline unlock hides the download action.

## Password and passphrase generator

Open **Generator** from an unlocked vault. Choose an 8–128 character password with the required character groups or a 4–12 word passphrase. Both modes work offline. The generated value closes after 15 seconds unless you dismiss it sooner.

Copy marks the generated value as sensitive. Claviger clears its own clipboard entry after 30 seconds when it has clipboard access. If another app has focus at that point, an active Claviger process checks again when it regains focus. [Android clipboard access](https://developer.android.com/about/versions/10/privacy/changes#clipboard-data)

Use `CLAVIGER_ANDROID_GENERATOR_UI=1` with the Android fixture runner to exercise password options, passphrase generation, sensitive clipboard handling, expiry, and offline unlock.

## Creating personal items

In the online writer, choose **New item** to create a Login, Secure note, Card, or Identity. Login websites use an exact HTTPS match. Standard stock Vaultwarden cipher writes and local `.claviger` vaults work out of the box; transactional receipt-based typed creation is also supported when connected to an optional [patched Vaultwarden SQLite](../../extras/vaultwarden-patches/README.md) server.

The app encrypts and stores a pending request on the device before submitting it. If the outcome is uncertain, open **Pending save** and retry. A retry reuses the original encrypted request and operation, including after an app restart. The offline vault does not offer creation or retry.

Use `CLAVIGER_ANDROID_CREATE_UI=1` with the signed writer fixture and the write-fault proxy to test all four item types and recovery across a process restart.

## Conditional editing

Pass `--writes` before the output path to build the optional editor. Standard stock Vaultwarden updates work out of the box, and the editor automatically uses the transactional conditional-edit route when connected to an optional [patched Vaultwarden SQLite](../../extras/vaultwarden-patches/README.md) server. The Android client opens a revision for the selected personal item and lets the user change one name or note. Protected items require fresh master-password proof. An empty notes field clears the note. A revision conflict leaves the draft in the editor and disables submission until the user reopens the item. A dropped save response triggers one readback of the affected record.

For a disposable writer, build with `--fixture --writes` and sign it with a test key. Use `CLAVIGER_ANDROID_EDIT=1` with the fixture runner and start the proxy with `--allow-test-write-fault`. This checks the protected proof, a competing edit, and recovery after a lost response without a second PATCH. Use `CLAVIGER_ANDROID_EDIT_UI=1` on a headless emulator to exercise the native multiline editor and reopen its saved note.

Run `CLAVIGER_ANDROID_LIFECYCLE_UI=1` with the signed writer fixture and a disposable Vaultwarden with the lifecycle endpoint enabled. The instrumentation checks wrong-proof refusal, Archive, Trash, Restore, Unarchive, and offline reopen. Inspect the fixture trace for four successful PATCH requests.

Use `CLAVIGER_ANDROID_LIFECYCLE_REPLAY_UI=1` and the write-fault proxy to drop the Archive response after commit. With the receipt server, Android retries with the same operation ID and revision. Expect five PATCH requests and four stored receipts. The older lifecycle server rejects the operation field with HTTP 422. Android then submits the same revision without the ID and uses a readback if that response is lost. Expect four rejected requests and four committed actions on that server.

When Vaultwarden advertises metadata edits, the protected editor offers **Move to folder** and an action to add or remove the favorite. Each action consumes one conditional revision. Run `CLAVIGER_ANDROID_METADATA_UI=1` with the fixture runner and write-fault proxy to exercise a folder move with a dropped response, a favorite change, and removal from the folder. Seed the fixture with a personal folder and an unfavorited protected login.

### Attachment uploads and removals

The opt-in Android writer adds attachment changes to active personal items on a cas9 server that advertises attachment writes. **Add attachment** opens the system Files picker. Claviger locks while Files is open. Enter the master password on return to resume the online session and upload the selected file. Claviger syncs current vault permissions before presenting the vault again. Canceling the picker leaves the vault locked until you confirm the master password again.

Removal and retry also require fresh master-password confirmation. If the operation is unconfirmed, sign in again and choose **Retry attachment change**. The app keeps an authenticated, encrypted recovery record in private storage. Upload recovery includes the encrypted file bytes, so it can continue without reading the source again. **Discard attachment recovery** removes the local record. A change already saved to the vault remains in place.

The `attachment-write-upload`, `attachment-write-upload-retry`, `attachment-write-remove`, and `attachment-write-remove-retry` fixture stages exercise the picker, proof, and recovery using a disposable Android emulator and cas9 instance. Enable write faults on the fixture proxy, drop the original upload and removal replies, and start the retry stages in fresh app processes. The platform fixture `attachment-official-readback.py` checks the original test bytes between the upload and removal stages.
