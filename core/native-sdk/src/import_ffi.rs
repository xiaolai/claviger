//! C FFI bindings for [`claviger_import`] consumed across Apple, Android, Desktop, and CLI.
//!
//! All returned byte buffers are heap-allocated UTF-8 JSON owned by the caller
//! and MUST be freed with `claviger_sdk_release(ptr, out_len)`.

use std::{panic::catch_unwind, slice};

use claviger_import::{
    parse_import, preview_import, DuplicateKey, ImportFormat, ImportOptions, MAX_INPUT_BYTES,
};
use serde::Deserialize;
use serde_json::json;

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

fn parse_format_arg(format: *const u8, format_len: usize) -> Result<ImportFormat, &'static str> {
    if format.is_null() || format_len == 0 {
        return Ok(ImportFormat::Auto);
    }
    if format_len > 64 {
        return Err("unsupported_format");
    }
    let bytes = unsafe { slice::from_raw_parts(format, format_len) };
    let text = std::str::from_utf8(bytes).map_err(|_| "unsupported_format")?;
    ImportFormat::parse_str(text).ok_or("unsupported_format")
}

/// Runs a dry-run import preview on raw file bytes (`data`, `len`) with optional UTF-8 `format`
/// hint (`"auto"`, `"1pux"`, `"bitwarden-json"`, `"bitwarden-csv"`, `"chrome-csv"`, `"apple-csv"`).
///
/// Returns `{"result": <ImportPreview>}` or `{"error": "<code>", "message": "..."}`.
///
/// # Safety
/// `data` (`len` bytes), optional `format` (`format_len` bytes), and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_import_preview_json(
    data: *const u8,
    len: usize,
    format: *const u8,
    format_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if data.is_null() || out_len.is_null() || len == 0 || len > MAX_INPUT_BYTES {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let response = match parse_format_arg(format, format_len) {
            Ok(fmt) => {
                let bytes = unsafe { slice::from_raw_parts(data, len) };
                let options = ImportOptions {
                    format: fmt,
                    existing_keys: Vec::new(),
                };
                match preview_import(bytes, &options) {
                    Ok(preview) => json!({ "result": preview }),
                    Err(err) => json!({ "error": err.code(), "message": err.to_string() }),
                }
            }
            Err(code) => json!({ "error": code, "message": "unsupported import format" }),
        };
        let Ok(encoded) = serde_json::to_vec(&response) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Parses raw file bytes (`data`, `len`) into Claviger's deterministic normalized folder/cipher
/// JSON model.
///
/// Returns `{"result": <ImportResult>}` or `{"error": "<code>", "message": "..."}`.
///
/// # Safety
/// `data` (`len` bytes), optional `format` (`format_len` bytes), and `out_len` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_import_parse_json(
    data: *const u8,
    len: usize,
    format: *const u8,
    format_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if data.is_null() || out_len.is_null() || len == 0 || len > MAX_INPUT_BYTES {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let response = match parse_format_arg(format, format_len) {
            Ok(fmt) => {
                let bytes = unsafe { slice::from_raw_parts(data, len) };
                let options = ImportOptions {
                    format: fmt,
                    existing_keys: Vec::new(),
                };
                match parse_import(bytes, &options) {
                    Ok(result) => json!({ "result": result }),
                    Err(err) => json!({ "error": err.code(), "message": err.to_string() }),
                }
            }
            Err(code) => json!({ "error": code, "message": "unsupported import format" }),
        };
        let Ok(encoded) = serde_json::to_vec(&response) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportJsonRequest {
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    dry_run: bool,
    data_base64: String,
    #[serde(default)]
    existing_keys: Vec<DuplicateKey>,
}

/// JSON-envelope import entrypoint supporting `existingKeys` duplicate detection and `dryRun`.
/// Input JSON: `{"format": "auto", "dryRun": true, "dataBase64": "...", "existingKeys": [...]}`.
///
/// # Safety
/// `json` (`len` bytes) and `out_len` must be valid pointers.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_import_request_json(
    json: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    use base64::Engine as _;

    if json.is_null() || out_len.is_null() || len == 0 || len > 90 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(json, len) };
        let response = match serde_json::from_slice::<ImportJsonRequest>(bytes) {
            Ok(req) => {
                let fmt = match req.format.as_deref() {
                    Some(f) => match ImportFormat::parse_str(f) {
                        Some(parsed) => Ok(parsed),
                        None => Err(("unsupported_format", "unsupported import format".to_owned())),
                    },
                    None => Ok(ImportFormat::Auto),
                };
                match fmt {
                    Ok(format) => match base64::engine::general_purpose::STANDARD
                        .decode(req.data_base64.trim())
                    {
                        Ok(raw) => {
                            let options = ImportOptions {
                                format,
                                existing_keys: req.existing_keys,
                            };
                            if req.dry_run {
                                match preview_import(&raw, &options) {
                                    Ok(preview) => json!({ "result": preview }),
                                    Err(err) => {
                                        json!({ "error": err.code(), "message": err.to_string() })
                                    }
                                }
                            } else {
                                match parse_import(&raw, &options) {
                                    Ok(parsed) => json!({ "result": parsed }),
                                    Err(err) => {
                                        json!({ "error": err.code(), "message": err.to_string() })
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            json!({ "error": "invalid_base64", "message": "dataBase64 is not valid base64" })
                        }
                    },
                    Err((code, msg)) => json!({ "error": code, "message": msg }),
                }
            }
            Err(_) => {
                json!({ "error": "invalid_payload", "message": "invalid import request JSON" })
            }
        };
        let Ok(encoded) = serde_json::to_vec(&response) else {
            return std::ptr::null_mut();
        };
        export_bytes(encoded, out_len)
    })
    .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claviger_sdk_release;
    use serde_json::Value;

    #[test]
    fn ffi_preview_and_parse_roundtrip_chrome_csv() {
        let csv = b"name,url,username,password,note\nGitHub,https://github.com,dev@example.invalid,synth-pass-1,work\n";
        let mut out_len = 0usize;
        let ptr = unsafe {
            claviger_import_preview_json(
                csv.as_ptr(),
                csv.len(),
                std::ptr::null(),
                0,
                &mut out_len,
            )
        };
        assert!(!ptr.is_null());
        let parsed: Value = {
            let slice = unsafe { slice::from_raw_parts(ptr, out_len) };
            serde_json::from_slice(slice).unwrap()
        };
        unsafe { claviger_sdk_release(ptr, out_len) };
        assert_eq!(parsed["result"]["format"], "chrome-csv");
        assert_eq!(parsed["result"]["counts"]["login"], 1);

        let mut parse_len = 0usize;
        let fmt = b"chrome-csv";
        let parse_ptr = unsafe {
            claviger_import_parse_json(
                csv.as_ptr(),
                csv.len(),
                fmt.as_ptr(),
                fmt.len(),
                &mut parse_len,
            )
        };
        assert!(!parse_ptr.is_null());
        let full: Value = {
            let slice = unsafe { slice::from_raw_parts(parse_ptr, parse_len) };
            serde_json::from_slice(slice).unwrap()
        };
        unsafe { claviger_sdk_release(parse_ptr, parse_len) };
        assert_eq!(full["result"]["ciphers"][0]["name"], "GitHub");
    }
}
