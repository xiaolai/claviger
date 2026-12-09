# Vaultwarden compatibility & optional conditional-edit patches

> **Stock Vaultwarden works out of the box:** Claviger sync, writes, and **Passkeys Everywhere** (up to 10 passkeys per login) work directly against **unmodified stock Vaultwarden** via the standard Bitwarden-compatible `/api/ciphers` API (`POST /api/ciphers` and `PUT /api/ciphers/{id}` with `login.fido2Credentials[]` and `lastKnownRevisionDate`), as well as standalone encrypted local `.claviger` vaults.
>
> The SQLite patches documented below are **optional / historical** server extensions for specialized transactional-receipt and fault-injection replay testing. You do **not** need to patch Vaultwarden to use Claviger or passkeys.

The optional Claviger test server patch applies to Vaultwarden 1.37.5 at commit `6ed6921cc2b0e03b4d74189574d2a5e71c512e97`. Build that revision with the SQLite feature enabled. The patch adds a versioned route and leaves the database schema intact.

Apply and build from the pinned Vaultwarden checkout.

```sh
git apply --check /path/to/claviger/extras/vaultwarden-patches/vaultwarden-1.37.5-conditional-edit.patch
git apply /path/to/claviger/extras/vaultwarden-patches/vaultwarden-1.37.5-conditional-edit.patch
cargo build --locked --features sqlite
```

An authenticated `GET /api/ciphers/{id}/claviger-edit-v1` returns the encrypted cipher, an opaque revision, and the account key ID. Keep the revision associated with the form's original record. `PATCH` accepts `revision`, `encryptedByKeyId`, and one `change`. The change contains `field` set to `name` or `notes` and the encrypted `value`. A change with `field` set to `clearNotes` removes notes. An ownership or item eligibility failure returns 404. A stale revision or account key mismatch returns 409.

SQLite locks the row lookup and write under one immediate transaction. The server changes only the selected field and revision, then publishes an update after commit. The route applies to active personal Logins, Secure Notes, Cards, and Identities. Clients must use the same item encryption key, require protected-item proof where applicable, and reconcile ambiguous responses by fetching the record. Stock Vaultwarden returns 404 for the versioned route. On SQLite, the patch also requires a current revision for ordinary official-client saves of personal items through the standard PUT and POST routes. It checks the revision and applies the stock edit, including its attachment and folder changes, inside one transaction. A missing or invalid revision returns 428 and a stale revision returns 409. Other categories of mutations have their own qualification gates.

Bitwarden CLI 2026.11.1 sends whole-second revisions. Each save advances the item's revision by at least one second so rapid saves remain distinguishable. An item's revision can briefly lead wall time when saves happen faster than once per second. Account sync timestamps use wall time.

Use a disposable instance seeded by `tests/fixtures/seed.mjs` with `CLAVIGER_FIXTURE_FOLDER=1`. Back up its SQLite database, restore it into the patched server, and put the fixture HTTPS proxy in front of it. Run the test from the Claviger checkout.

```sh
node tests/compat/write-roundtrip/conditional-edit.mjs /path/to/fixture-config.json
```

The fixture uses the official CLI to seed a synthetic passkey and hidden custom field on the login with an attachment. It compares the decrypted values after the edit races and downloads the original attachment for byte comparison. Use an isolated fixture backup that includes the encrypted attachment files alongside SQLite.

To carry the preservation check across a rollback, append `--preservation /path/to/new-receipt.json` to the initial run. Reopen a backup of the edited fixture and its attachment files under stock 1.37.5, then append `--rollback-readback /path/to/new-receipt.json` to the same fixture command. The receipt contains the synthetic attachment ID and a digest of the preserved fields.

## Idempotent personal login creation

Apply [vaultwarden-1.37.5-idempotent-create.patch](vaultwarden-1.37.5-idempotent-create.patch) after the conditional-edit patch. Pass `CLAVIGER_SERVER_CREATES=1` to the image builder to package both patches as `1.37.5+claviger.cas2`.

Authenticated clients submit encrypted name, username, password, optional item key and optional HTTPS URI plus checksum through `POST /api/ciphers/claviger-create-v1`. Supply the current account ID, account key ID and a version 4 UUID generated for that operation. The server stores the login and its receipt in one SQLite transaction. The receipt is scoped to the account and operation, records a digest of the encrypted request, and returns the original item ID on an exact replay. Changed data for the same operation returns 409. A receipt survives deletion of its item so replay cannot recreate it.

Run `tests/compat/write-roundtrip/idempotent-create.mjs` with the disposable fixture config and `NODE_EXTRA_CA_CERTS` pointed at its CA certificate. It verifies concurrent replay, changed-request rejection, account revision stability and replay after item deletion. Preserve the receipt table when rehearsing a stock rollback if the patched server will be restored later.

## Linux ARM64 package

Use Rust 1.99.1 with the `aarch64-unknown-linux-musl` target, cargo-zigbuild, Zig, and an available Docker context. Run the package builder against the pinned checkout after applying the patch.

```sh
extras/vaultwarden-patches/build-conditional-image.sh /path/to/vaultwarden colima-claviger-test /path/to/empty-output
```

The package replaces the Vaultwarden executable in the pinned ARM64 image. The output contains a Docker image archive, the pinned upstream source, the applied patch, and a build receipt with their SHA-256 digests. Compare the archived ARM64 configuration digest and filesystem layer digests to verify a load into a different Docker image store. The image retains the stock startup scripts and bundled Web Vault.

Qualify the archive with a disposable SQLite backup and a separate loopback endpoint. Run the conditional-edit fixture against the loaded package, then reopen the edited database and attachment files under the original pinned image and run the rollback readback. Keep live deployment and rollback acceptance in the release matrix.

## Idempotent creation for additional item types

Apply [vaultwarden-1.37.5-typed-create.patch](vaultwarden-1.37.5-typed-create.patch) after the idempotent login patch. Set `CLAVIGER_SERVER_TYPED_CREATES=1` to package the three patches as `1.37.5+claviger.cas3`. The same route accepts an `item` object with a `type` of `secureNote`, `card`, or `identity` and its encrypted `fields`. Existing login request bodies and their stored receipts keep the same format.

Run the idempotent-create fixture with `--typed` for concurrent replay, input rejection, official CLI readback and deletion checks for those types. Run `--record` on the previous build and `--replay` on the new build against the same disposable SQLite data to verify existing login receipt compatibility.

Pass a receipt output path after `--typed` to record the three deleted operations. Then use `--stock` and `--replay` with the same receipt and disposable database to verify the stock rollback and typed writer reinstall.

## Conditional folder and favorite changes

Apply [vaultwarden-1.37.5-metadata-edit.patch](vaultwarden-1.37.5-metadata-edit.patch) after the typed-create patch. Set `CLAVIGER_SERVER_METADATA_EDITS=1` to package the four patches as `1.37.5+claviger.cas4`. The conditional edit route advertises `metadataEdit: true` when it supports folder assignment, removal from a folder, and favorite changes.

The server checks the item, its personal folder membership, its favorite status and the account key inside the SQLite transaction. Folder assignment requires a folder owned by the current account. The server returns the folder and favorite captured with the edit revision. The previous version’s revision tokens expire on upgrade. Reload the item before submitting a new edit.

Run `tests/compat/write-roundtrip/conditional-edit.mjs` with `--metadata` against a disposable fixture containing a personal login in a personal folder. The test checks stock-client conflicts, missing destinations, concurrent writes and official CLI readback.

Pass a receipt output path to `--metadata` to retain a changed item for rollback verification. Use `--metadata-rollback` and `--metadata-reinstall` with that receipt and the same disposable SQLite volume to check stock readback and the conditional revision after reinstall.

## Conditional archive and trash

Apply [vaultwarden-1.37.5-lifecycle.patch](vaultwarden-1.37.5-lifecycle.patch) after the metadata-edit patch. Set `CLAVIGER_SERVER_LIFECYCLE=1` to package the five patches as `1.37.5+claviger.cas5`.

Apply the [lifecycle receipt patch](vaultwarden-1.37.5-lifecycle-receipts.patch) after the lifecycle patch and set `CLAVIGER_SERVER_LIFECYCLE_RECEIPTS=1` to package `1.37.5+claviger.cas6`. An optional operation UUID binds a lifecycle request to a receipt in the same SQLite transaction as the mutation. An exact retry returns the recorded result while the resulting item revision is current. A changed request or superseded result returns a conflict. Clients that omit the operation UUID retain the original revision check.

`GET /api/ciphers/<id>/claviger-lifecycle-v1` returns the personal item ID, account key ID, revision and lifecycle state. `PATCH` accepts that revision and key ID with one action: `archive`, `unarchive`, `trash`, or `restore`. Moving an archived item to Trash preserves its archive flag. Restoring that item returns it to Archive. Content editing is available while the item is active. The lifecycle route exposes no item fields and has no permanent deletion operation.

Run `conditional-edit.mjs --lifecycle` after the disposable fixture config. Pass an optional receipt path to leave the item in Trash for verification under stock Vaultwarden. Use `--lifecycle-rollback` and `--lifecycle-reinstall` with the same receipt and disposable database.

Apply [the edit receipt patch](vaultwarden-1.37.5-edit-receipts.patch) after the lifecycle receipt patch. Set `CLAVIGER_SERVER_EDIT_RECEIPTS=1` to package the seven patches as `1.37.5+claviger.cas7`.

The edit endpoint advertises `editReceipt: true` in its revision response. A client can send a version 4 operation UUID with an edit. SQLite commits the edit and receipt together. An exact retry returns the result while that revision and account key are current. A changed request or superseded result returns a conflict. Requests without an operation ID use the original revision check.

Run `tests/compat/write-roundtrip/conditional-edit.mjs FIXTURE_CONFIG --edit-receipts` against a disposable server to exercise concurrent duplicates, changed and superseded requests, and a legacy edit.

## Conditional login password changes

Apply [the password change patch](vaultwarden-1.37.5-password-change.patch) after the attachment patch. Set `CLAVIGER_SERVER_PASSWORD_CHANGES=1` to package `1.37.5+claviger.cas10`. SQLite servers advertise `featureStates["claviger-password-change"]` at `GET /api/config`.

For an active personal Login with an existing password, send `PATCH /api/ciphers/<id>/claviger-edit-v1` with its revision, account key ID, version 4 operation ID, and a `change` object with `field: "changePassword"` and the replacement ciphertext as `value`. Encrypt with the item key, or the account key for a legacy item. The same transaction replaces the password, sets its revision date, adds the previous encrypted password to the front of the last five history entries, and records the edit receipt.

Run `conditional-edit.mjs FIXTURE_CONFIG --password-change RECEIPT_PATH` against a disposable copy. Reopen that SQLite database under stock 1.37.5 and run the same driver with `--password-change-rollback RECEIPT_PATH` to verify official-client readback. Reinstall cas10 on the same disposable database and run `--password-change-reinstall RECEIPT_PATH` to verify that replay returns the original revision and preserves history. The private fixture receipt includes the encrypted request for exact replay.

## Conditional website passkey saves (optional / legacy)

> **Note:** Stock Vaultwarden already supports Claviger passkey creation and updates out of the box via the standard `/api/ciphers` API (`POST /api/ciphers` and `PUT /api/ciphers/{id}` with `login.fido2Credentials[]`). This `cas8` SQLite patch (`claviger-passkey-write`) is optional and retained only for backward compatibility with transactional operation-receipt replay fixtures.

Apply the passkey-write patch after the edit receipt patch. Set `CLAVIGER_SERVER_PASSKEY_WRITES=1` to package all eight patches as `1.37.5+claviger.cas8`. The SQLite build advertises `featureStates["claviger-passkey-write"]` at `GET /api/config`. [Passkey-write patch](vaultwarden-1.37.5-passkey-write.patch)

- To add a passkey to an active personal Login, use the current key ID and revision with `PATCH /api/ciphers/<id>/claviger-edit-v1`. Send a version 4 operation UUID and a change with `field: "addPasskey"` and the encrypted passkey as `value`. The operation preserves the remaining login and item data. A populated, malformed, or ambiguous passkey field returns a conflict.
- To create a passwordless Login, use `POST /api/ciphers/claviger-create-v1` with `item.type: "passkeyLogin"`. Its fields are the encrypted `username` when present, the encrypted `website` with its encrypted URI checksum, and one encrypted `passkey`.
- The client encrypts the credential fields with the item key, or the account key for a legacy item. The clear creation timestamp uses RFC 3339. The edit and create operations reuse their existing receipt tables.

Run the prepare script against a disposable fixture with at least three official-client encrypted passkey logins. Run the write fixture with its cloned config, encrypted inputs, and a fresh receipt path. Enable the fixture proxy's post-commit reply faults for the first run. Use `--replay` after restart, `--previous` on cas7, and `--stock` on pinned stock Vaultwarden against the same disposable database. [Fixture preparation](../tests/compat/write-roundtrip/prepare-passkey-write-fixture.py) [Write fixture](../tests/compat/write-roundtrip/passkey-write.mjs)

## Attachment encryption compatibility

The native SDK seals a personal attachment with a fresh file key. It wraps the key and encrypts the filename with the item's key, or the account key for a legacy item. The wire payload uses Bitwarden's authenticated type-2 binary format and fits the client's 16 MiB encrypted download limit.

Run the following against a disposable stock Vaultwarden 1.37.5 SQLite copy on an HTTPS localhost endpoint. Seed a PBKDF2 fixture account with a personal item that has its own encryption key. The test uploads a synthetic attachment through the stock v2 metadata and multipart routes. It then uses a separate official Bitwarden CLI profile to compare the decrypted filename and contents.

```sh
NODE_EXTRA_CA_CERTS=/path/to/fixture-ca.crt \
  node tests/compat/write-roundtrip/attachment-seal.mjs /path/to/fixture-config.json
```

## Conditional attachment uploads and removals

Apply the attachment-write patch after the passkey-write patch. Set `CLAVIGER_SERVER_ATTACHMENT_WRITES=1` to package all nine patches as `1.37.5+claviger.cas9`. The server advertises `featureStates["claviger-attachment-write"]` when it runs with SQLite and local Unix filesystem attachment storage. [Attachment-write patch](vaultwarden-1.37.5-attachment-write.patch)

`GET /api/ciphers/{id}/claviger-attachments-v1` returns the active personal item's encryption metadata, attachments, account key ID and opaque revision. The revision includes the current attachment metadata, including changes made through the stock routes.

- Upload to the same path with multipart fields `metadata` and `data`. The first is a JSON string holding the encrypted `fileName`, wrapped `key`, lowercase hexadecimal `sha256` of the encrypted file and a `request` object. The `data` field is the type-2 binary payload up to 16 MiB.
- Remove with `DELETE /api/ciphers/{id}/claviger-attachments-v1/{attachmentId}` and the request object as the JSON body.
- The request object has `revision`, `encryptedByKeyId` and a version 4 UUID `operation`. Clients must complete any required master-password reprompt before preparing the file. A successful mutation returns the new snapshot and the affected attachment ID. Retry the original request and encrypted payload after a lost reply. An exact retry returns the original attachment ID while the resulting revision is current. A stale revision, changed account key or reused operation ID with changed input returns 409.

An upload reservation is committed before the encrypted file can touch disk. The next transaction publishes its attachment row and receipt after the file and its directory entries have been synced. A removal transaction revokes the attachment row and queues file cleanup. The signed download route checks the row, so removed bytes are unavailable even during deferred cleanup. Cleanup runs immediately after a removal, at server startup, and once a minute when the Vaultwarden job scheduler is enabled. Uncommitted file reservations become eligible for cleanup after one hour. Run maintenance before stock rollback and verify that no due cleanup entries remain before opening the stock server. Preserve the two new tables for later reinstall.

Run the same attachment fixture with `--conditional` through the disposable proxy with write faults enabled. Add `--check-storage` when the server and test access the database from the same operating system and the disposable SQLite database and attachments are in a `db` directory beside the fixture config. This injects a database failure after a file is written and stages an abandoned upload for the next server startup to collect.
