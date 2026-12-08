//! C FFI bindings for the RAM-only, zeroizing [`claviger_search::SearchIndex`].
//!
//! All returned byte buffers are heap-allocated length-delimited UTF-8 JSON owned by the caller
//! and MUST be freed with `claviger_sdk_release(ptr, len)`.
//! Every `ClavigerSearchIndex` handle MUST be freed with `claviger_search_free_and_zeroize(ptr)`
//! on vault lock / logout so RAM buffers are explicitly scrubbed.

use std::{collections::HashMap, panic::catch_unwind, slice, sync::Mutex};

use claviger_search::{
    DocKind, FrecencyStore, LifecycleState, RawCustomField, RawVaultItem, SearchIndex,
    SearchRequest,
};
use serde::Deserialize;
use serde_json::Value;

/// Projects a decrypted `claviger-native-sdk` item JSON object into a [`RawVaultItem`]
/// for strictly redacted indexing inside [`SearchIndex`].
/// Shared by `claviger-web-crypto` (WASM) and `claviger-portable-cli`.
pub fn raw_vault_item_from_decrypted_json(
    item: &Value,
    folder_names: &HashMap<&str, &str>,
    lifecycle_state: LifecycleState,
) -> RawVaultItem {
    let kind = match item["kind"].as_str().unwrap_or("login") {
        "note" => DocKind::SecureNote,
        "card" => DocKind::Card,
        "identity" => DocKind::Identity,
        "ssh" | "sshKey" => DocKind::SshKey,
        "passkey" => DocKind::Passkey,
        _ => DocKind::Login,
    };
    let folder_name = item["folderId"]
        .as_str()
        .and_then(|fid| folder_names.get(fid).copied())
        .map(str::to_owned);
    let reprompt = item["reprompt"].as_bool().unwrap_or(false);
    let favorite = item["favorite"].as_bool().unwrap_or(false);
    let id = item["id"].as_str().unwrap_or_default().to_owned();
    let name = item["name"].as_str().unwrap_or_default().to_owned();

    let mut raw = RawVaultItem {
        id,
        name,
        kind,
        folder_name,
        favorite,
        reprompt,
        lifecycle_state,
        has_totp: item["totp"].as_str().is_some_and(|s| !s.trim().is_empty()),
        ..Default::default()
    };

    if reprompt {
        return raw;
    }

    if let Some(uris) = item["credentialURIs"].as_array() {
        for u in uris {
            if let Some(s) = u["uri"].as_str() {
                raw.uris.push(s.to_owned());
            }
        }
    }

    if let Some(attachments) = item["attachments"].as_array() {
        for att in attachments {
            if let Some(n) = att["name"].as_str() {
                raw.attachment_names.push(n.to_owned());
            }
        }
    }

    if let Some(fields) = item["fields"].as_array() {
        for f in fields {
            let fid = f["id"].as_str().unwrap_or_default();
            let label = f["label"].as_str().unwrap_or_default();
            let value = f["value"].as_str().unwrap_or_default();
            let is_secret = f["secret"].as_bool().unwrap_or(false);
            if fid.starts_with("field-") {
                let ftype = f["fieldType"]
                    .as_u64()
                    .map(|n| n as u8)
                    .unwrap_or(if is_secret { 1 } else { 0 });
                raw.custom_fields.push(RawCustomField {
                    label: label.to_owned(),
                    value: if ftype == 1 {
                        String::new()
                    } else {
                        value.to_owned()
                    },
                    field_type: ftype,
                });
                continue;
            }
            match fid {
                "username" => raw.username = Some(value.to_owned()),
                "notes" => raw.notes = Some(value.to_owned()),
                "brand" => raw.card_brand = Some(value.to_owned()),
                "cardholderName" => raw.card_holder = Some(value.to_owned()),
                "number" => raw.card_number = Some(value.to_owned()),
                "firstName" => raw.identity_first_name = Some(value.to_owned()),
                "lastName" => raw.identity_last_name = Some(value.to_owned()),
                "email" => raw.identity_email = Some(value.to_owned()),
                "company" => raw.identity_company = Some(value.to_owned()),
                "phone" => raw.identity_phone = Some(value.to_owned()),
                "city" => raw.identity_city = Some(value.to_owned()),
                _ if fid.starts_with("uri-") => {
                    if !raw.uris.iter().any(|u| u == value) {
                        raw.uris.push(value.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    raw
}

/// Opaque C FFI handle wrapping a thread-safe RAM-only [`SearchIndex`].
pub struct ClavigerSearchIndex {
    inner: Mutex<SearchIndex>,
}

impl Drop for ClavigerSearchIndex {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear_and_zeroize();
        }
    }
}

#[derive(Deserialize)]
struct RecordUsePayload {
    item_id: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    now_epoch_secs: u64,
}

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

/// Allocates a new empty RAM-only search index handle.
#[unsafe(no_mangle)]
pub extern "C" fn claviger_search_create() -> *mut ClavigerSearchIndex {
    Box::into_raw(Box::new(ClavigerSearchIndex {
        inner: Mutex::new(SearchIndex::new()),
    }))
}

/// Rebuilds the index from a JSON array of [`RawVaultItem`] objects (strictly redacted & zeroized).
///
/// # Safety
/// `index` must be a valid pointer from `claviger_search_create`.
/// `json` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_rebuild(
    index: *mut ClavigerSearchIndex,
    json: *const u8,
    len: usize,
) -> bool {
    if index.is_null() || (len > 0 && json.is_null()) || len > 64 * 1024 * 1024 {
        return false;
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let bytes = if len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(json, len) }
        };
        let Ok(items) = serde_json::from_slice::<Vec<RawVaultItem>>(bytes) else {
            return false;
        };
        let Ok(mut guard) = handle.inner.lock() else {
            return false;
        };
        guard.rebuild_raw(&items);
        true
    })
    .unwrap_or(false)
}

/// Upserts a single JSON [`RawVaultItem`] into the index (strictly redacted).
///
/// # Safety
/// `index` must be valid; `json` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_upsert(
    index: *mut ClavigerSearchIndex,
    json: *const u8,
    len: usize,
) -> bool {
    if index.is_null() || json.is_null() || len == 0 || len > 8 * 1024 * 1024 {
        return false;
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(item) = serde_json::from_slice::<RawVaultItem>(bytes) else {
            return false;
        };
        let Ok(mut guard) = handle.inner.lock() else {
            return false;
        };
        guard.upsert_raw(&item);
        true
    })
    .unwrap_or(false)
}

/// Removes an item by UTF-8 ID and zeroizes its RAM slot immediately.
///
/// # Safety
/// `index` must be valid; `id` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_remove(
    index: *mut ClavigerSearchIndex,
    id: *const u8,
    len: usize,
) -> bool {
    if index.is_null() || id.is_null() || len == 0 || len > 4096 {
        return false;
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let bytes = unsafe { slice::from_raw_parts(id, len) };
        let Ok(id_str) = std::str::from_utf8(bytes) else {
            return false;
        };
        let Ok(mut guard) = handle.inner.lock() else {
            return false;
        };
        guard.remove_doc(id_str)
    })
    .unwrap_or(false)
}

/// Executes a JSON [`SearchRequest`] and returns UTF-8 JSON [`claviger_search::SearchResponse`].
/// Free the returned buffer with `claviger_sdk_release(ptr, out_len)`.
///
/// # Safety
/// `index`, `json` (`len` bytes), and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_query(
    index: *mut ClavigerSearchIndex,
    json: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if index.is_null() || json.is_null() || out_len.is_null() || len == 0 || len > 1024 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(req) = serde_json::from_slice::<SearchRequest>(bytes) else {
            return std::ptr::null_mut();
        };
        let Ok(mut guard) = handle.inner.lock() else {
            return std::ptr::null_mut();
        };
        let response = guard.search(&req);
        let Ok(encoded) = serde_json::to_vec(&response) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Records an item selection for personal frecency & query-prefix affinity.
/// Input JSON: `{"item_id": "...", "query": "...", "now_epoch_secs": 1700000000}`.
///
/// # Safety
/// `index` and `json` (`len` bytes) must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_record_use(
    index: *mut ClavigerSearchIndex,
    json: *const u8,
    len: usize,
) -> bool {
    if index.is_null() || json.is_null() || len == 0 || len > 64 * 1024 {
        return false;
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(payload) = serde_json::from_slice::<RecordUsePayload>(bytes) else {
            return false;
        };
        let Ok(mut guard) = handle.inner.lock() else {
            return false;
        };
        guard.record_selection(&payload.item_id, &payload.query, payload.now_epoch_secs);
        true
    })
    .unwrap_or(false)
}

/// Exports the [`FrecencyStore`] as compact JSON bytes suitable for sealing inside encrypted `VaultStorage`.
/// Free the returned buffer with `claviger_sdk_release(ptr, out_len)`.
///
/// # Safety
/// `index` and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_export_frecency(
    index: *const ClavigerSearchIndex,
    out_len: *mut usize,
) -> *mut u8 {
    if index.is_null() || out_len.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let Ok(guard) = handle.inner.lock() else {
            return std::ptr::null_mut();
        };
        let Ok(encoded) = guard.frecency().to_json_bytes() else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Imports a previously exported [`FrecencyStore`] JSON buffer (after decrypting from `VaultStorage`).
///
/// # Safety
/// `index` and `json` (`len` bytes) must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_import_frecency(
    index: *mut ClavigerSearchIndex,
    json: *const u8,
    len: usize,
) -> bool {
    if index.is_null() || json.is_null() || len == 0 || len > 512 * 1024 {
        return false;
    }
    catch_unwind(|| {
        let handle = unsafe { &*index };
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let Ok(store) = FrecencyStore::from_json_bytes(bytes) else {
            return false;
        };
        let Ok(mut guard) = handle.inner.lock() else {
            return false;
        };
        guard.set_frecency(store);
        true
    })
    .unwrap_or(false)
}

/// Explicitly zeroizes all RAM search slabs and frees the index handle.
/// Safe to pass null (no-op).
///
/// # Safety
/// `index` must be null or a live handle from `claviger_search_create` (not freed twice).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_search_free_and_zeroize(index: *mut ClavigerSearchIndex) {
    if index.is_null() {
        return;
    }
    let _ = catch_unwind(|| {
        let boxed = unsafe { Box::from_raw(index) };
        if let Ok(mut guard) = boxed.inner.lock() {
            guard.clear_and_zeroize();
        }
        drop(boxed);
    });
}
