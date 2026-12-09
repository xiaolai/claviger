# Claviger CLI for macOS

> **Deprecation Notice:** The legacy 4-command Swift CLI stub in `apps/cli/Sources/` is deprecated. `scripts/build-cli.sh` now builds and stages the unified Rust `claviger-cli` from `core/portable-cli/` (supporting `list`, `search`, `get`, `read claviger://...`, `run --env-file`, `totp`, `health`, `import`, and local `.claviger` vaults via `--vault` / `CLAVIGER_VAULT`). The Swift target remains in `Package.swift` for backwards compatibility.

Build the local executable with `scripts/build-cli.sh`. It prints the executable path. The CLI uses the same HTTPS transport and vault decryption as the Claviger app.

```sh
claviger-cli list --server https://vault.example.com --email account@example.com
claviger-cli totp ITEM_ID --server https://vault.example.com --email account@example.com
claviger-cli attachments ITEM_ID --server https://vault.example.com --email account@example.com
claviger-cli download ITEM_ID ATTACHMENT_ID --output FILE --server https://vault.example.com --email account@example.com
```

`list` emits a JSON array with each available item's ID, name and type. `totp` emits the current code. All commands sign in online and release the vault session before exiting. The CLI retains an installation identifier for subsequent sign-ins.

`attachments` emits the personal item's attachment IDs, names and encrypted sizes. A protected item's names appear as `null`. `download` authenticates and decrypts a same-origin Vaultwarden attachment of up to 16 MiB, then saves it to the explicit output path. The destination filesystem must support hard links for atomic creation. An existing output is preserved.

Interactive commands read secrets without echo. For automation, add `--credentials-stdin` and pipe one JSON object with a required `password` property and optional `authenticatorCode` and `verificationPassword` properties. The credential input limit is 16 KiB. Send the separate `verificationPassword` for protected TOTP and attachment downloads. A missing or incorrect proof exits with status 77 and leaves stdout empty.

Successful commands write their result to stdout. Errors go to stderr and use exit status 64 for usage, 65 for credential input, 69 for network errors, 73 for output path failures, 77 for rejected credentials, or 1 for other failures.

Build the disposable test variant with `scripts/build-cli.sh --fixture`. Run `tests/platform-matrix/cli-read-only.py` with the fixture executable, product executable, and disposable fixture configuration.

Build the portable CLI with `scripts/build-native-sdk.sh portable`. The `portable-fixture` variant accepts the disposable fixture CA. Run `tests/platform-matrix/cli-attachments.py` with a fixture executable and the configuration for an isolated copy of the protected attachment vault.

Run `claviger-cli health --server HTTPS --email EMAIL` with the portable build to check for reused and short passwords. It emits JSON with the number of eligible personal passwords checked, the short-password threshold, and the item IDs and names in each finding. Protected logins are excluded. The command accepts the usual `--credentials-stdin` input.

Build an opt-in portable writer with `CLAVIGER_CLI_WRITES=1 scripts/build-native-sdk.sh portable`. It adds `archive`, `unarchive`, `trash`, and `restore` commands with the same item ID, server and account arguments as `totp`. The commands require the Claviger lifecycle endpoint on Vaultwarden and apply to editable personal items. Each mutation requires a separate master-password confirmation. With `--credentials-stdin`, supply it as `verificationPassword`.

Successful lifecycle commands emit JSON containing the item ID and resulting state. Restoring a trashed archived item returns it to Archive. An unavailable endpoint exits with status 69. A conflicting revision or an unconfirmed result exits with status 75 and asks the caller to check the vault. Run `tests/platform-matrix/cli-lifecycle.py` with an opt-in `portable-fixture` executable and a disposable lifecycle vault. Enable the proxy's `--allow-test-write-fault` flag for the dropped-response case.

The portable writer also supports conditional updates to editable, active personal items. Run `edit-info ITEM_ID` with the usual server and account arguments and separate master-password proof. It returns the item ID, current revision and whether the server supports metadata edits. Pass that revision to `edit ITEM_ID --revision REVISION --credentials-stdin` with the same server and account arguments.

The JSON input to `edit` includes `password`, `verificationPassword`, and a `change` object such as `{"field":"notes","value":"my note"}`. The other fields are `name`, `clearNotes`, `favorite`, `moveFolder`, `removeFolder`, and `changePassword`. Clearing notes or removing a folder takes no value. A favorite takes a Boolean, and a folder move takes an existing personal folder UUID. Metadata edits require the corresponding server capability. The edit returns the item ID and resulting revision.

Use `changePassword` with a nonempty replacement of at most 4096 UTF-8 bytes. `edit-info` reports `passwordChange: true` for eligible personal logins on Vaultwarden cas10. A password replacement requires separate master-password confirmation. If the response is lost or the gateway returns a retryable error, the CLI can send the same ciphertext and operation ID once more. Other edits send one PATCH and check the item if the response is lost.

Run `tests/platform-matrix/cli-edit.py --password-change` with the fixture executable and a disposable cas10 configuration whose proxy allows write faults. Use `--legacy-password-server` with an earlier conditional server to check that it refuses a password replacement.

### Create a personal item

The portable writer can create a Login, Secure Note, Card or Identity on a Vaultwarden server with the Claviger receipt-based create route. The first command writes an encrypted plan to a new file. The second submits that plan to the same server and account.

```text
claviger-cli create-plan --output item.plan --server HTTPS --email EMAIL --credentials-stdin
claviger-cli create-submit item.plan --server HTTPS --email EMAIL
```

Supply the plan command with a JSON object on standard input. Include `password`, `verificationPassword`, and a `draft` with the following shape. Include `authenticatorCode` if your account requires it.

```json
{
  "name": "Example note",
  "item": {
    "type": "secureNote",
    "fields": { "notes": "Example content" }
  }
}
```

| Type | Fields |
| --- | --- |
| `login` | `username`, `password`, and optional `website`. The website must use HTTPS. The saved URI uses exact matching. |
| `secureNote` | `notes` |
| `card` | At least one of `cardholderName`, `brand`, `number`, `expMonth`, `expYear`, `code` |
| `identity` | At least one of `title`, `firstName`, `middleName`, `lastName`, `address1`, `address2`, `address3`, `city`, `state`, `postalCode`, `country`, `company`, `email`, `phone`, `ssn`, `username`, `passportNumber`, `licenseNumber` |

`create-submit` accepts the usual interactive password prompts or `--credentials-stdin` with `password` and `verificationPassword`. It returns the item ID. If it cannot confirm creation, rerun `create-submit` with the same file. The server associates that encrypted request with one operation ID and returns the original item ID on exact replay. Creating a new plan generates a new operation ID. The plan file is retained until you remove it.

### Upload and remove attachments

The opt-in portable writer supports attachment changes on Vaultwarden `1.37.5+claviger.cas9` with SQLite and local filesystem storage. It works with active personal Login, Secure Note, Card, and Identity items.

```sh
claviger-cli attachment-upload-plan ITEM_ID ./photo.jpg --output upload.plan --server HTTPS --email EMAIL
claviger-cli attachment-submit upload.plan --server HTTPS --email EMAIL
claviger-cli attachment-remove-plan ITEM_ID ATTACHMENT_ID --output remove.plan --server HTTPS --email EMAIL
claviger-cli attachment-submit remove.plan --server HTTPS --email EMAIL
```

Both steps require separate master-password confirmation. For `--credentials-stdin`, use the same JSON fields as other writer commands, including `verificationPassword`. An upload uses the source file's basename and permits up to 16 MiB after encryption. The encrypted plan contains the upload data, so submission can run after the source file is moved or deleted. Existing files at the plan path are preserved.

A successful submission returns JSON with `attachmentId`. If the result is unconfirmed, submit the same plan again to recover the operation receipt. The plan is scoped to its original server, account, key, and item revision. A stale revision exits with status 75 and tells you to inspect the current item. The command keeps the plan file after submitting it.

Run `tests/platform-matrix/cli-attachment-writes.py` using an opt-in `portable-fixture` binary, a disposable Vaultwarden configuration and `--official-cli` pointing at `bw`. Enable write faults on the disposable HTTPS proxy to test lost replies. Use `--stock` to check that stock Vaultwarden refuses the plan without making an attachment change.

To rehearse rollback on a disposable volume, run the fixture with `--recovery-plan PLAN --recovery-stage prepare` on cas9. Run it again with `--recovery-stage stock` after opening the same volume under stock Vaultwarden. After returning to cas9, run it with `--recovery-stage reinstall`. Keep the same HTTPS origin, fixture credentials, and plan path for all three stages.
