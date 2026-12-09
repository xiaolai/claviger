# Claviger Web Vault

The Web Vault opens a read-only Vaultwarden session by default. It requires a dedicated HTTPS origin and proxies prelogin, sign-in, sync and attachment downloads to Vaultwarden over a private network.

The build requires `wasm-bindgen` 0.2.114 and the pinned Rust toolchain's `wasm32-unknown-unknown` target.

Use `python3 scripts/package-native-source.py --offline --web /absolute/path/Claviger-Web-Source.tar.gz` to create a source archive. Run the packager with `--verify` before extracting it. Build from the extracted directory with `CARGO_NET_OFFLINE=true`. Set `CLAVIGER_DEPENDENCY_NOTICES` to a new absolute ZIP path to collect the Web Vault's Rust dependency notices.

```sh
mkdir -p /tmp/claviger-web
scripts/build-web-vault.sh /tmp/claviger-web/package
cd /tmp/claviger-web/package
shasum -a 256 -c manifest.sha256
python3 render-nginx.py --origin https://vault.example --upstream http://vaultwarden:80 > /tmp/claviger-nginx.conf
```

Use the canonical browser origin, including the port when it differs from 443. Restrict the Vaultwarden HTTP listener to the gateway. Set Vaultwarden's `DOMAIN` to the canonical HTTPS origin and keep `IP_HEADER=X-Real-IP` so Vaultwarden uses the client address supplied by Nginx. Place the gateway where it receives client connections directly.

To serve Claviger alongside an existing HTTPS Vaultwarden, render the configuration with the private listener and Vaultwarden's configured public origin. Nginx uses the hostname from the public origin for TLS verification and its authority for the upstream Host header. The Nginx container must trust the issuer through `/etc/ssl/certs/ca-certificates.crt`.

```sh
python3 render-nginx.py --origin https://claviger.example \
  --upstream https://vaultwarden:8443 --upstream-origin https://vault.example > /tmp/claviger-nginx.conf
```

The gateway advertises the upstream attachment origin when it differs from the browser origin. The Web Vault validates the signed attachment path against that origin and downloads it through its own HTTPS gateway.

| Input | Nginx path |
| --- | --- |
| Rendered configuration | `/etc/nginx/nginx.conf` |
| Staged package directory | `/srv/claviger` |
| Certificate chain | `/run/claviger/tls/fullchain.pem` |
| Private key | `/run/claviger/tls/privkey.pem` |

Mount these paths read-only. The builder creates public asset files with mode `0644` and the package directory with mode `0755` so the Nginx worker can read the mount. Preserve those modes when copying the package. Publish port 8443 on the HTTPS port in the configured origin. Run `nginx -t` before starting the service.

The gateway compresses public JavaScript, CSS and WebAssembly assets for clients that accept gzip. Vault API responses are served without gateway compression.

## Sync

Use **Sync now** to fetch changes in the unlocked vault. If Vaultwarden rejects the access token, Claviger tries one renewal and retries the read once. The access and refresh tokens live in memory until lock. Run `tests/browser/web-vault-sync.mjs` with a disposable HTTPS gateway configuration to test renewal, a temporary outage and lock during sync.

## Vault filters

Choose a folder or **No folder**, then narrow the list by item type, Favorites and name search. If a filter hides the selected item, Claviger clears its detail view. Lock clears the filters and removes the vault’s folder names from the page. Add `--filters` to the sync test when the disposable vault includes the named folder and favorite login seeded by `CLAVIGER_FIXTURE_FOLDER=1`.

## Copy vault fields and codes

Use the **Copy** control next to a field or verification code. Claviger asks for fresh master-password proof for each protected copy. Copy a verification code to get the current code without displaying it first.

## Password and passphrase generator

Open **Generator** in the unlocked vault. Choose a password length and character types, or choose a passphrase word count. The generator runs locally. **Copy** sends the value to the browser clipboard. Changing the options, closing the generator or locking the vault removes the displayed value.

## Vault Health

Open **Vault Health** in the unlocked vault to check for reused passwords and passwords shorter than 15 characters. The report scans personal logins that can be viewed without a master-password re-prompt. Select a finding to open the item. The scan uses the current in-memory vault and clears its findings on close or lock.

## Attachment downloads

Open a personal item to download an attachment from the configured Vaultwarden origin. A protected item asks for fresh master-password proof before the first attachment request. The Web Vault authenticates and decrypts up to 16 MiB of encrypted attachment data in memory and hands the file to the browser's download manager. Locking the vault cancels an active transfer.

The gateway permits only exact GET requests for attachment metadata and signed file URLs. The metadata request carries the bearer token. The file request uses its signed URL and a binary response. Test with `tests/browser/web-attachment.mjs` and a disposable fixture. Set `NODE_EXTRA_CA_CERTS` to the fixture CA for the test harness.


## Conditional editing

For a patched SQLite Vaultwarden fixture, add `--conditional-edits` when rendering the gateway configuration. The gateway then advertises the editor and proxies the exact authenticated item revision route. The editor asks for the master password and saves one change against the loaded revision. Name and notes are available through the conditional edit route. Folder and favorite controls appear when the server advertises metadata editing. The editor checks an uncertain response by reading back the saved item.

Use `tests/browser/web-conditional-edit.mjs` against the opted-in HTTPS gateway and a disposable vault. Its default mode tests proof, conflicts and recovery after a lost response. The `--webkit-fields` mode covers a successful rename and clearing notes. The `--metadata` and `--webkit-metadata` modes exercise folder and favorite edits in Chromium and Playwright WebKit respectively. The existing gateway check uses `tests/browser/web-vault.mjs` with its `--gateway` option.

Add `--lifecycle` when the SQLite Vaultwarden server is running the Claviger lifecycle patch. The gateway then enables Archive, Trash, Restore and Unarchive for personal items. Each action requires the master password and the current item revision. Use `tests/browser/web-lifecycle.mjs` with a disposable vault to verify the four actions and recovery after a lost response.

## Personal item creation

Use `--personal-creates` with the SQLite build that includes typed creation, starting at `cas3`. The **New item** dialog creates personal logins, secure notes, cards and identities. Login website addresses use exact matching.

Claviger encrypts the draft locally and checks the next vault sync for the saved item. If a save cannot be confirmed, **Retry save** reuses the same operation ID and encrypted request. Locking or closing the page clears that pending request. Run `tests/browser/web-personal-create.mjs` against a disposable gateway and provide a separate direct Vaultwarden fixture URL as `oracle` in the test configuration for official CLI readback.

### Attachment uploads and removals

Render the gateway with `--attachment-writes` and point it at Vaultwarden `1.37.5+claviger.cas9` with SQLite and local filesystem attachment storage. Both the gateway option and server capability must be available to show the controls. The gateway restricts attachment writes to the conditional routes and limits multipart requests to 17 MiB, including framing. The application accepts at most 16 MiB of encrypted attachment data.

Use **Add attachment** or **Remove** inside an active personal item. Both actions require fresh master-password confirmation. The Web Vault seals the operation metadata under the vault key and retains the encrypted upload bytes in this browser before submitting. If the result is unconfirmed, sign in again in the same browser and choose **Retry attachment change**. The retry uses the original revision and operation ID. Acknowledgment and a successful vault refresh clear the recovery record. Discarding that record leaves any server-side change already saved in place.

Run `tests/browser/web-attachment-writes.mjs` against a disposable HTTPS gateway. The browser sends uploads and removals through the exact gateway routes. The test withholds the acknowledgments after successful server responses and reopens the same browser profile to verify replay. The `--read-only` and `--stock` modes exercise the two capability gates.
