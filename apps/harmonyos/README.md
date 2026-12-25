# Claviger for HarmonyOS NEXT (API 12, ArkTS Stage Model)

Native HarmonyOS NEXT client for **Claviger**, supporting **Phone**, **MatePad Tablet**, and **HarmonyOS PC / 2-in-1** (`deviceTypes: ["phone", "tablet", "2in1"]`).

## Features
- **Local Vault & Server Sign-In:** Unlock offline `.claviger` vaults (with optional `.clavigerkey` keyfile) or connect to a Bitwarden-compatible Claviger server.
- **Adaptive Multi-Device Layout:** Single-column on Phone, 2-column master/detail on Tablet (`>= 600vp`), and 3-column sidebar/list/detail on HarmonyOS 2-in-1 PC (`>= 1024vp`).
- **TOTP & QR Scanner:** Live 30s countdown ring + HarmonyOS Scan Kit (`TotpScannerService.ets`) `otpauth://` import.
- **System Password AutoFill:** Registered `ClavigerAutoFillExtensionAbility` (`type: "autoFill/password"`) in `entry/src/main/module.json5`.
- **100% Tokenized Theme:** Light & dark palettes in `ClavigerTokens.ets` mirroring Apple `ClavigerMetrics`.

## Building in DevEco Studio
1. Open `apps/harmonyos/` in **DevEco Studio 5.0+** (HarmonyOS NEXT API 12 SDK).
2. Configure signing in `build-profile.json5` (or use DevEco Studio automatic signing for debug).
3. Run on a HarmonyOS NEXT Phone, Tablet, or 2-in-1 emulator/device.
   - Without the compiled Rust `.so`, `ClavigerCoreBridge.ets` automatically uses its safe in-memory preview fallback.

## Building the Rust NAPI Core (`core/ohos-napi/`)
1. Install [`ohos-rs`](https://ohos.rs/) (`ohrs`) and the HarmonyOS Native NDK (`OHOS_NDK_HOME`).
2. Cross-compile `core/ohos-napi/` for `arm64-v8a` and `x86_64`:
   ```bash
   cd core/ohos-napi
   ohrs build --arch arm64 --arch x64
   ```
3. Copy the resulting `libclaviger_ohos_napi.so` into `apps/harmonyos/entry/libs/arm64-v8a/` and `apps/harmonyos/entry/libs/x86_64/`.

## Automated Verification
```bash
node apps/harmonyos/scripts/check-harmonyos-contract.mjs
cargo test --manifest-path core/ohos-napi/Cargo.toml
```
