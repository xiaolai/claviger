//! # `claviger-policy` — Shared Cross-Platform Policy Engine
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero disk I/O, zero network I/O.
//! Single source of truth consumed across Apple, Android, HarmonyOS, Web WASM,
//! Browser MV3, and Desktop:
//! - [`detail_layout`]: canonical top-3 detail ordering (`Username -> Password -> TOTP`)
//!   ahead of `URIs`, `Notes`, and `Custom` fields with fail-closed reprompt masking.
//! - [`quick_actions`]: canonical quick-action visibility & reprompt gating
//!   (`fill`, `copyUser`, `copyPass`, `copyOtp`, `openInApp`).
//! - [`origin`]: curated multi-tenant PSL anti-phishing origin matching
//!   (`normalize_allowed_origin`, `get_base_domain`, `is_origin_match`, `origin_match`).
//! - [`cipher_put`]: standard Vaultwarden `PUT /api/ciphers/{id}` payload builder
//!   preserving `encryptedFor` and `encryptedByKeyId` and stripping read-only fields.

#![forbid(unsafe_code)]

pub mod cipher_put;
pub mod detail_layout;
pub mod origin;
pub mod quick_actions;

pub use cipher_put::{
    build_standard_cipher_put_payload, classify_standard_cipher_put_status, StandardCipherPutError,
    StandardCipherPutOptions, StandardCipherPutStatusKind, READ_ONLY_PUT_KEYS,
};
pub use detail_layout::{
    detail_layout, format_totp_code, CustomFieldInput, DetailItemInput, DetailLayout, DetailRow,
    DetailRowKind, DetailSection, MASKED_TOTP_DISPLAY,
};
pub use origin::{
    get_base_domain, is_loopback_host, is_origin_match, normalize_allowed_origin, origin_match,
    strip_url_query_and_fragment, verify_frame_context, FrameContextInput, FrameContextVerdict,
    OriginMatchResult,
};
pub use quick_actions::{
    quick_actions, QuickActionContext, QuickActionDescriptor, QuickActionId, QuickActionItemInput,
    QuickActionsPlan,
};
