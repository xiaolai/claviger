# Claviger fixture vault

The runner uses a dedicated Docker context, loopback ports and disposable container storage. Each run creates a fresh private configuration directory. The fixture TLS certificate and credentials are for this local instance.

## Start and seed

```sh
runtime_dir=$(mktemp -d)
python3 tests/fixtures/serve.py --directory "$runtime_dir" --context colima-claviger-test
```

Leave the runner open. In another terminal, use the printed configuration path:

```sh
npm ci --ignore-scripts --prefix tests/fixtures
npx --prefix tests/fixtures playwright install chromium
node tests/fixtures/seed.mjs "$runtime_dir/fixture-config.json"
node tests/fixtures/enable-mfa.mjs "$runtime_dir/fixture-config.json"
node tests/fixtures/enable-argon2.mjs "$runtime_dir/fixture-config.json"
```

The seed script registers two accounts through the bundled Web Vault and prepares the semantic item set with the official Bitwarden CLI. The optional MFA enrollment uses the Web Vault settings for the secondary account and stores the generated test seed in the private fixture configuration. Wait for the next 30-second code before the first MFA login. Pass the CA path to clients that support test-only trust anchors. Chromium fixture launch pins the leaf certificate's public key in the test profile. The Argon2 fixture verifies the server-reported KDF and seeds a known OTP item.

For an independent run, pass fresh directory and unused `--port` and `--backend-port` values. Stop the runner after verification to tear down the container and its transient vault data.

Set `CLAVIGER_FIXTURE_FOLDER=1` when seeding a new fixture to add one synthetic folder containing the exact-fill login. To exercise recovery, start a fresh fixture with `--allow-test-write-fault` and seed it before running the write probes.

```sh
node tests/compat/write-roundtrip/lost-create-response.mjs "$runtime_dir/fixture-config.json"
python3 tests/compat/write-roundtrip/rehearse-backup.py "$runtime_dir/fixture-config.json"
```

The recovery rehearsal uses the dedicated fixture Docker context. It adds a synthetic attachment, takes an online SQLite backup with Vaultwarden's CLI, and restores the database and attachment files into a second loopback container. The official CLI verifies the restored items and attachment bytes.

## Assert the read-only trace

After setup, run each artifact's acceptance scenario in isolation. Record the first trace line immediately before opening the artifact, and start the candidate in a fresh profile or account session. Test with CLI or Web Vault separately from candidate capture.

```sh
first_line=$(( $(wc -l < "$runtime_dir/requests.ndjson") + 1 ))
# Run the candidate login, sync and denied-mutation acceptance scenarios here.
python3 tests/compat/check_read_only_trace.py "$runtime_dir/requests.ndjson" \
  --start-line "$first_line" --allowed-routes "$candidate_routes" --require prelogin --require refresh
```

The proxy records method, route category, permitted route shape, response status, and whether the response was delivered. A rejected write that reaches the fixture server still fails trace verification. Validate authorization, redirect and destination coverage in the candidate's own policy tests as well.
