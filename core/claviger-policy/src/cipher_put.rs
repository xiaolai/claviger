//! Standard Vaultwarden / Bitwarden `PUT /api/ciphers/{id}` payload builder.
//!
//! Ensures every platform (Apple, Android, Web, HarmonyOS, Desktop) preserves
//! `encryptedFor` (required by Vaultwarden 1.37+ / web-v2025.6.0+ to avoid HTTP 422)
//! and optional `encryptedByKeyId`, sets `lastKnownRevisionDate` from `revisionDate`,
//! strips read-only server keys, and classifies HTTP status codes uniformly.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const READ_ONLY_PUT_KEYS: &[&str] = &[
    "object",
    "attachments",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "archivedDate",
    "edit",
    "viewPassword",
    "organizationUseTotp",
    "data",
    "permissions",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StandardCipherPutOptions {
    #[serde(default)]
    pub encrypted_for: Option<String>,
    #[serde(default)]
    pub encrypted_by_key_id: Option<String>,
    #[serde(default)]
    pub expected_cipher_id: Option<String>,
    #[serde(default = "default_require_encrypted_for")]
    pub require_encrypted_for: bool,
}

fn default_require_encrypted_for() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardCipherPutError {
    InvalidPayload,
    IdMismatch,
    MissingEncryptedFor,
}

impl StandardCipherPutError {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::InvalidPayload => "invalid_payload",
            Self::IdMismatch => "id_mismatch",
            Self::MissingEncryptedFor => "missing_encrypted_for",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardCipherPutStatusKind {
    Ok,
    Reauthenticate,
    EditConflict,
    CreateRejected,
    Network,
}

impl StandardCipherPutStatusKind {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Reauthenticate => "reauthenticate",
            Self::EditConflict => "edit_conflict",
            Self::CreateRejected => "create_rejected",
            Self::Network => "network",
        }
    }
}

/// Classifies HTTP status codes returned by `PUT /api/ciphers/{id}` identically
/// across platforms (`400`/`422` -> `create_rejected`, `409`/`428` -> `edit_conflict`).
pub fn classify_standard_cipher_put_status(status: u16) -> StandardCipherPutStatusKind {
    match status {
        200 => StandardCipherPutStatusKind::Ok,
        401 => StandardCipherPutStatusKind::Reauthenticate,
        409 | 428 => StandardCipherPutStatusKind::EditConflict,
        400 | 422 => StandardCipherPutStatusKind::CreateRejected,
        _ => StandardCipherPutStatusKind::Network,
    }
}

/// Builds a canonical Vaultwarden/Bitwarden `PUT /api/ciphers/{id}` JSON payload.
///
/// - Applies optional top-level `updates` onto a clone of `base_cipher`.
/// - Validates `id` against `options.expected_cipher_id` (when provided).
/// - Copies non-empty `revisionDate` into `lastKnownRevisionDate`.
/// - Injects lowercased `encryptedFor` (or preserves existing non-empty `encryptedFor`).
/// - Fails closed with `MissingEncryptedFor` if `options.require_encrypted_for` is true and absent.
/// - Injects `encryptedByKeyId` when non-empty (or preserves existing non-empty value); removes if empty.
/// - Strips all read-only server keys (`READ_ONLY_PUT_KEYS`).
pub fn build_standard_cipher_put_payload(
    base_cipher: &Value,
    updates: Option<&Value>,
    options: &StandardCipherPutOptions,
) -> Result<Value, StandardCipherPutError> {
    let mut record = base_cipher
        .as_object()
        .ok_or(StandardCipherPutError::InvalidPayload)?
        .clone();

    if let Some(upd) = updates {
        let upd_obj = upd
            .as_object()
            .ok_or(StandardCipherPutError::InvalidPayload)?;
        for (k, v) in upd_obj {
            record.insert(k.clone(), v.clone());
        }
    }

    let cipher_id = record
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(StandardCipherPutError::InvalidPayload)?
        .to_string();

    if let Some(expected_id) = options
        .expected_cipher_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !cipher_id.eq_ignore_ascii_case(expected_id) {
            return Err(StandardCipherPutError::IdMismatch);
        }
    }

    if let Some(rev) = record
        .get("revisionDate")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    {
        record.insert("lastKnownRevisionDate".to_string(), Value::String(rev));
    }

    let resolved_encrypted_for = options
        .encrypted_for
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| {
            record
                .get("encryptedFor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
        });

    match resolved_encrypted_for {
        Some(owner_id) => {
            record.insert("encryptedFor".to_string(), Value::String(owner_id));
        }
        None => {
            record.remove("encryptedFor");
            if options.require_encrypted_for {
                return Err(StandardCipherPutError::MissingEncryptedFor);
            }
        }
    }

    let resolved_key_id = match options.encrypted_by_key_id.as_deref() {
        Some(k) => {
            let trimmed = k.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => record
            .get("encryptedByKeyId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    };

    match resolved_key_id {
        Some(kid) => {
            record.insert("encryptedByKeyId".to_string(), Value::String(kid));
        }
        None => {
            record.remove("encryptedByKeyId");
        }
    }

    for &key in READ_ONLY_PUT_KEYS {
        record.remove(key);
    }

    Ok(Value::Object(record))
}
