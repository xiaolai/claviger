//! C FFI bindings for [`claviger_policy`] consumed across Apple, Android, Windows, and Linux.
//!
//! All returned byte buffers are heap-allocated UTF-8 JSON owned by the caller
//! and MUST be freed with `claviger_sdk_release(ptr, out_len)`.

use std::{panic::catch_unwind, slice};

use claviger_policy::{
    build_standard_cipher_put_payload, detail_layout, origin_match, quick_actions, DetailItemInput,
    QuickActionContext, QuickActionItemInput, StandardCipherPutOptions,
};
use serde::Deserialize;
use serde_json::{json, Value};

fn export_bytes(bytes: Vec<u8>, out_len: *mut usize) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    let mut boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    // Safety: caller passed a valid writable pointer (null-checked above).
    unsafe {
        *out_len = len;
    }
    ptr
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuickActionsRequest {
    #[serde(default)]
    item: Option<QuickActionItemInput>,
    #[serde(default)]
    context: QuickActionContext,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OriginMatchRequest {
    #[serde(default)]
    saved_uris: Vec<String>,
    target_url: String,
    #[serde(default)]
    match_mode: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherPutRequest {
    base_cipher: Value,
    #[serde(default)]
    updates: Option<Value>,
    #[serde(default)]
    options: StandardCipherPutOptions,
}

/// Computes canonical [`claviger_policy::DetailLayout`] JSON from a UTF-8 JSON [`DetailItemInput`].
///
/// # Safety
/// `json` (`len` bytes) and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_policy_detail_layout(
    json: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if json.is_null() || out_len.is_null() || len == 0 || len > 1024 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(input) = serde_json::from_slice::<DetailItemInput>(bytes) else {
            return std::ptr::null_mut();
        };
        let layout = detail_layout(&input);
        let Ok(encoded) = serde_json::to_vec(&layout) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Computes canonical [`claviger_policy::QuickActionsPlan`] JSON.
/// Input JSON: `{"item": {...} | null, "context": {...}}`.
///
/// # Safety
/// `json` (`len` bytes) and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_policy_quick_actions(
    json: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if json.is_null() || out_len.is_null() || len == 0 || len > 1024 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(req) = serde_json::from_slice::<QuickActionsRequest>(bytes) else {
            return std::ptr::null_mut();
        };
        let plan = quick_actions(req.item.as_ref(), &req.context);
        let Ok(encoded) = serde_json::to_vec(&plan) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Evaluates anti-phishing curated-PSL origin matching against `savedUris`.
/// Input JSON: `{"savedUris": [...], "targetUrl": "...", "matchMode": 0}`.
///
/// # Safety
/// `json` (`len` bytes) and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_policy_origin_match(
    json: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if json.is_null() || out_len.is_null() || len == 0 || len > 1024 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(req) = serde_json::from_slice::<OriginMatchRequest>(bytes) else {
            return std::ptr::null_mut();
        };
        let result = origin_match(&req.saved_uris, &req.target_url, req.match_mode);
        let Ok(encoded) = serde_json::to_vec(&result) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Builds a canonical Vaultwarden `PUT /api/ciphers/{id}` payload preserving
/// `encryptedFor` and `encryptedByKeyId`.
/// Input JSON: `{"baseCipher": {...}, "updates": {...} | null, "options": {...}}`.
/// Returns `{"result": {...}}` on success or `{"error": "<code>"}` on failure.
///
/// # Safety
/// `json` (`len` bytes) and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_policy_build_cipher_put(
    json: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if json.is_null() || out_len.is_null() || len == 0 || len > 4 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let response = match serde_json::from_slice::<CipherPutRequest>(bytes) {
            Ok(req) => match build_standard_cipher_put_payload(
                &req.base_cipher,
                req.updates.as_ref(),
                &req.options,
            ) {
                Ok(payload) => json!({ "result": payload }),
                Err(err) => json!({ "error": err.as_code() }),
            },
            Err(_) => json!({ "error": "invalid_payload" }),
        };
        let Ok(encoded) = serde_json::to_vec(&response) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}
