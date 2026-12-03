# Claviger macOS NSH shell

The app embeds Longbridge NSH’s Rust `AppView` in an AppKit window. The window, account flow, Keychain, transport, encrypted offline storage and disclosure rules use the shared Swift app and vault actor. The NSH root owns the signed-out and locked screens, vault toolbar, search, virtualized results and item action controls. AppKit secure fields and Swift display surfaces handle master passwords, authenticator codes, revealed values, rotating codes and generated passwords.

The Rust bundle links the pinned NSH revision in `Cargo.lock`, with default features disabled. It grants only the named local action channel. Swift validates actions against the current phase, selection and fields. The bridge sends item names, kinds, opaque IDs, field labels and disclosure availability flags. Lock replaces the mounted NSH runtime and clears the native disclosure views.

## Build

Requires macOS, the Xcode Command Line Tools, and Rust 1.99.0. From the combined checkout:

```sh
scripts/build-nsh-app.sh
scripts/build-nsh-app.sh --fixture
```

The script prints the ad hoc-signed bundle path. Both pilot variants enable the hardened runtime and record the linked archives' SHA-256 hashes beside their Swift build output. The normal bundle targets macOS 14 or later. If testing in the separate NSH worktree, the script stages the Swift sources from `../pilot-native`. Override the location with `CLAVIGER_NATIVE_SOURCE` when needed.

## Installed fixture check

Use a disposable fixture and a fresh state directory. Keep the fixture configuration private. Run the following from an Accessibility-authorized terminal on an unlocked desktop. Pass the process ID of the opened app to the driver.

```sh
xcrun swiftc nsh-shell/tests/InstalledNSHFlow.swift -o .nsh-build/installed-nsh-flow
open -na '.nsh-build/Claviger NSH Fixture.app' --args \
  --fixture-config "$fixture_config" --fixture-state "$fixture_state"
.nsh-build/installed-nsh-flow "$fixture_pid" "$fixture_config" online
.nsh-build/installed-nsh-flow "$fixture_pid" "$fixture_config" vault
.nsh-build/installed-nsh-flow "$fixture_pid" "$fixture_config" generator
.nsh-build/installed-nsh-flow "$fixture_pid" "$fixture_config" lock
.nsh-build/installed-nsh-flow "$fixture_pid" "$fixture_config" offline
```

The driver uses NSH accessibility identifiers and keyboard events for search, selection and lock. It reads the clipboard during the copy checks, which write only disposable test values.

With a `--write-fixture` build and a fresh synthetic vault, use the `create-card` and `create-identity` driver cases to enter, save, and reopen both records. The Card case also checks that correcting an invalid expiration month enables Save.
