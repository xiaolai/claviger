# Contributing to Claviger

Thank you for your interest in contributing to Claviger.

## Ground Rules

- **Security first:** Never commit `.env` files, personal Apple Team IDs, signing identities, private hostnames, device names, or vault fixtures containing real credentials.
- **Keep changes focused:** Submit one logical change per pull request with clear commit messages.
- **Verify before opening a PR:** Run the relevant test suites for the platforms you touch.

## Local Development & Verification

### macOS / Core Swift
```sh
swift test --package-path . -Xswiftc -DCLAVIGER_WRITE_BUILD
```

### iOS / iPadOS (Swift Package)
```sh
swift test --package-path apps/apple/Mobile
```

### Browser Native Messaging
```sh
(cd extensions/mv3 && npm test)
```

### Android Unit Tests
```sh
(cd apps/android && ./gradlew testDebugUnitTest)
```

### Personal Deployment Script
If you deploy to your own Apple devices, copy the template script and customize it locally (`scripts/deploy-personal.sh` is git-ignored):
```sh
cp scripts/deploy-personal.example.sh scripts/deploy-personal.sh
```

## License

By contributing to Claviger, you agree that your contributions will be licensed under the [ISC License](LICENSE). Third-party notices for upstream Bitwarden/Vaultwarden patches are preserved under `docs/third-party-notices/`.
