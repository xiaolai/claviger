//! C FFI bindings for [`claviger_import`] consumed across Apple, Android, Desktop, and CLI.
//!
//! All returned byte buffers are heap-allocated UTF-8 JSON owned by the caller
//! and MUST be freed with `claviger_sdk_release(ptr, out_len)`.

use std::{collections::HashMap, panic::catch_unwind, slice};

use bitwarden_crypto::{EncString, KeyEncryptable, SymmetricCryptoKey};
use claviger_import::{
    parse_import, preview_import, DuplicateKey, ImportFormat, ImportOptions, ImportedCipher,
    ImportedFolder, MAX_INPUT_BYTES,
};
use rand::Rng;
#[cfg(not(target_arch = "wasm32"))]
use serde::Deserialize;
use serde_json::{json, Value};
#[cfg(not(target_arch = "wasm32"))]
use zeroize::{Zeroize, Zeroizing};

use crate::VaultKey;

fn random_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn encrypt_string_sym(plain: &str, key: &SymmetricCryptoKey) -> Result<String, &'static str> {
    let sealed: EncString = plain.encrypt_with_key(key).map_err(|_| "ciphertext")?;
    Ok(sealed.to_string())
}

fn enc_opt_sym(val: Option<&str>, key: Option<&SymmetricCryptoKey>) -> Result<Value, &'static str> {
    match val {
        Some(s) if !s.is_empty() => match key {
            Some(k) => Ok(Value::String(encrypt_string_sym(s, k)?)),
            None => Ok(Value::String(s.to_owned())),
        },
        _ => Ok(Value::Null),
    }
}

/// Encrypts (or passes through when `key` is `None`) an [`ImportedFolder`] into canonical Bitwarden-wire JSON.
pub(crate) fn encrypt_imported_folder_sym(
    folder: &ImportedFolder,
    key: Option<&SymmetricCryptoKey>,
) -> Result<Value, &'static str> {
    let name = match key {
        Some(k) => encrypt_string_sym(&folder.name, k)?,
        None => folder.name.clone(),
    };
    Ok(json!({ "id": folder.id, "name": name }))
}

/// Encrypts (or passes through when `key` is `None`) an [`ImportedCipher`] into canonical Bitwarden-wire JSON.
pub(crate) fn encrypt_imported_cipher_sym(
    cipher: &ImportedCipher,
    id_override: Option<&str>,
    folder_id: Option<&str>,
    key: Option<&SymmetricCryptoKey>,
) -> Result<Value, &'static str> {
    let name = match key {
        Some(k) => encrypt_string_sym(&cipher.name, k)?,
        None => cipher.name.clone(),
    };
    let notes = enc_opt_sym(cipher.notes.as_deref(), key)?;
    let mut fields = Vec::with_capacity(cipher.fields.len());
    for f in &cipher.fields {
        fields.push(json!({
            "name": enc_opt_sym(Some(&f.name), key)?,
            "value": enc_opt_sym(Some(&f.value), key)?,
            "type": f.field_type,
            "linkedId": f.linked_id,
        }));
    }

    let login = match &cipher.login {
        Some(l) => {
            let mut uris = Vec::with_capacity(l.uris.len());
            for u in &l.uris {
                uris.push(json!({
                    "uri": enc_opt_sym(Some(&u.uri), key)?,
                    "match": u.match_rule,
                }));
            }
            let mut fido2_out = Vec::with_capacity(l.fido2_credentials.len());
            for pk in &l.fido2_credentials {
                let Some(pk_obj) = pk.as_object() else {
                    continue;
                };
                let mut enc_pk = serde_json::Map::new();
                for field_name in [
                    "credentialId",
                    "keyType",
                    "keyAlgorithm",
                    "keyCurve",
                    "keyValue",
                    "rpId",
                    "rpName",
                    "userHandle",
                    "userName",
                    "userDisplayName",
                    "counter",
                    "discoverable",
                ] {
                    if let Some(val) = pk_obj.get(field_name) {
                        if let Some(s) = val.as_str() {
                            if !s.is_empty() {
                                let already_enc = s.starts_with("2.") || s.starts_with("3.");
                                let stored = match key {
                                    Some(k) if !already_enc => encrypt_string_sym(s, k)?,
                                    _ => s.to_owned(),
                                };
                                enc_pk.insert(field_name.to_owned(), Value::String(stored));
                            }
                        } else if !val.is_null() {
                            // Bitwarden wire expects stringified counter/discoverable encrypted with user key.
                            let as_str = val.to_string();
                            let stored = match key {
                                Some(k) => encrypt_string_sym(&as_str, k)?,
                                None => as_str,
                            };
                            enc_pk.insert(field_name.to_owned(), Value::String(stored));
                        }
                    }
                }
                if let Some(cd) = pk_obj.get("creationDate").and_then(Value::as_str) {
                    if !cd.is_empty() {
                        enc_pk.insert("creationDate".to_owned(), Value::String(cd.to_owned()));
                    }
                }
                if !enc_pk.is_empty() {
                    fido2_out.push(Value::Object(enc_pk));
                }
            }
            json!({
                "username": enc_opt_sym(l.username.as_deref(), key)?,
                "password": enc_opt_sym(l.password.as_deref(), key)?,
                "totp": enc_opt_sym(l.totp.as_deref(), key)?,
                "uris": uris,
                "fido2Credentials": fido2_out,
            })
        }
        None => Value::Null,
    };

    let secure_note = cipher
        .secure_note
        .as_ref()
        .map(|sn| json!({ "type": sn.note_type }))
        .unwrap_or(Value::Null);

    let card = match &cipher.card {
        Some(c) => json!({
            "cardholderName": enc_opt_sym(c.cardholder_name.as_deref(), key)?,
            "brand": enc_opt_sym(c.brand.as_deref(), key)?,
            "number": enc_opt_sym(c.number.as_deref(), key)?,
            "expMonth": enc_opt_sym(c.exp_month.as_deref(), key)?,
            "expYear": enc_opt_sym(c.exp_year.as_deref(), key)?,
            "code": enc_opt_sym(c.code.as_deref(), key)?,
        }),
        None => Value::Null,
    };

    let identity = match &cipher.identity {
        Some(i) => json!({
            "title": enc_opt_sym(i.title.as_deref(), key)?,
            "firstName": enc_opt_sym(i.first_name.as_deref(), key)?,
            "middleName": enc_opt_sym(i.middle_name.as_deref(), key)?,
            "lastName": enc_opt_sym(i.last_name.as_deref(), key)?,
            "address1": enc_opt_sym(i.address1.as_deref(), key)?,
            "address2": enc_opt_sym(i.address2.as_deref(), key)?,
            "address3": enc_opt_sym(i.address3.as_deref(), key)?,
            "city": enc_opt_sym(i.city.as_deref(), key)?,
            "state": enc_opt_sym(i.state.as_deref(), key)?,
            "postalCode": enc_opt_sym(i.postal_code.as_deref(), key)?,
            "country": enc_opt_sym(i.country.as_deref(), key)?,
            "company": enc_opt_sym(i.company.as_deref(), key)?,
            "email": enc_opt_sym(i.email.as_deref(), key)?,
            "phone": enc_opt_sym(i.phone.as_deref(), key)?,
            "ssn": enc_opt_sym(i.ssn.as_deref(), key)?,
            "username": enc_opt_sym(i.username.as_deref(), key)?,
            "passportNumber": enc_opt_sym(i.passport_number.as_deref(), key)?,
            "licenseNumber": enc_opt_sym(i.license_number.as_deref(), key)?,
        }),
        None => Value::Null,
    };

    let ssh_key = match &cipher.ssh_key {
        Some(s) => json!({
            "privateKey": enc_opt_sym(s.private_key.as_deref(), key)?,
            "publicKey": enc_opt_sym(s.public_key.as_deref(), key)?,
            "keyFingerprint": enc_opt_sym(s.key_fingerprint.as_deref(), key)?,
        }),
        None => Value::Null,
    };

    Ok(json!({
        "id": id_override.unwrap_or(&cipher.id),
        "type": cipher.item_type,
        "name": name,
        "folderId": folder_id,
        "favorite": cipher.favorite,
        "notes": notes,
        "reprompt": cipher.reprompt,
        "edit": true,
        "viewPassword": true,
        "organizationId": Value::Null,
        "collectionIds": [],
        "permissions": { "delete": true, "restore": true },
        "login": login,
        "secureNote": secure_note,
        "card": card,
        "identity": identity,
        "sshKey": ssh_key,
        "fields": fields,
        "attachments": [],
        "passwordHistory": [],
    }))
}

/// Encrypts an [`ImportedFolder`] into canonical Bitwarden-wire JSON using an optional [`VaultKey`].
pub fn encrypt_imported_folder(
    folder: &ImportedFolder,
    key: Option<&VaultKey>,
) -> Result<Value, &'static str> {
    encrypt_imported_folder_sym(folder, key.map(|vk| &vk.0))
}

/// Encrypts an [`ImportedCipher`] into canonical Bitwarden-wire JSON using an optional [`VaultKey`].
pub fn encrypt_imported_cipher(
    cipher: &ImportedCipher,
    folder_id: Option<&str>,
    key: Option<&VaultKey>,
) -> Result<Value, &'static str> {
    encrypt_imported_cipher_sym(cipher, None, folder_id, key.map(|vk| &vk.0))
}

/// Encrypts an [`ImportedCipher`] with an optional `id_override` (used for Keep Both duplicate imports).
pub fn encrypt_imported_cipher_with_id(
    cipher: &ImportedCipher,
    id_override: Option<&str>,
    folder_id: Option<&str>,
    key: Option<&VaultKey>,
) -> Result<Value, &'static str> {
    encrypt_imported_cipher_sym(cipher, id_override, folder_id, key.map(|vk| &vk.0))
}

/// Extracts canonical [`DuplicateKey`] entries from decrypted Claviger projection items.
pub fn extract_duplicate_keys_from_decrypted_items(items: &[Value]) -> Vec<DuplicateKey> {
    let mut keys = Vec::with_capacity(items.len());
    for item in items {
        let item_type: u8 = match item["kind"].as_str() {
            Some("login") => 1,
            Some("note") => 2,
            Some("card") => 3,
            Some("identity") => 4,
            Some("sshKey") => 5,
            _ => continue,
        };
        let name = item["name"].as_str().unwrap_or("");
        let username = item["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| f["id"] == "username")
            .and_then(|f| f["value"].as_str())
            .unwrap_or("");
        let uri = item["credentialURIs"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|u| u["uri"].as_str())
            .unwrap_or("");
        keys.push(DuplicateKey::normalized(item_type, name, username, uri));
    }
    keys
}

/// Atomic Parse + Dedup + Folder-Map + Encrypt batch engine shared by FFI and WASM clients.
///
/// Plaintext secrets never leave Rust memory and are zeroized on drop.
pub(crate) fn prepare_import_batch_sym(
    raw: &[u8],
    format: ImportFormat,
    skip_duplicates: bool,
    existing_keys: Vec<DuplicateKey>,
    existing_folders: &[(String, String)],
    key: &SymmetricCryptoKey,
) -> Result<Value, &'static str> {
    if raw.is_empty() {
        return Err("empty_input");
    }
    if raw.len() > MAX_INPUT_BYTES {
        return Err("input_too_large");
    }
    let parsed = parse_import(
        raw,
        &ImportOptions {
            format,
            existing_keys,
        },
    )
    .map_err(|err| err.code())?;

    let mut folder_name_to_id: HashMap<String, String> = HashMap::new();
    for (id, name) in existing_folders {
        let norm = name.trim().to_lowercase();
        if !norm.is_empty() {
            folder_name_to_id.entry(norm).or_insert_with(|| id.clone());
        }
    }

    let mut import_folder_id_map: HashMap<String, String> = HashMap::new();
    let mut folders_to_create: Vec<Value> = Vec::new();
    for folder in &parsed.folders {
        let norm = folder.name.trim().to_lowercase();
        if let Some(existing_id) = folder_name_to_id.get(&norm) {
            import_folder_id_map.insert(folder.id.clone(), existing_id.clone());
        } else {
            let fresh_folder_id = random_uuid_v4();
            let encrypted_name = encrypt_string_sym(&folder.name, key)?;
            folders_to_create.push(json!({
                "tempId": fresh_folder_id,
                "name": encrypted_name,
            }));
            folder_name_to_id.insert(norm, fresh_folder_id.clone());
            import_folder_id_map.insert(folder.id.clone(), fresh_folder_id);
        }
    }

    let mut ciphers_to_create: Vec<Value> = Vec::new();
    let mut duplicates_skipped = 0usize;
    for cipher in &parsed.ciphers {
        if cipher.is_duplicate && skip_duplicates {
            duplicates_skipped += 1;
            continue;
        }
        let mapped_folder = cipher
            .folder_id
            .as_deref()
            .and_then(|fid| import_folder_id_map.get(fid).map(String::as_str));
        let fresh_id = random_uuid_v4();
        let encrypted_cipher = encrypt_imported_cipher_sym(
            cipher,
            Some(&fresh_id),
            mapped_folder,
            Some(key),
        )?;
        ciphers_to_create.push(encrypted_cipher);
    }

    let imported_count = ciphers_to_create.len();
    let preview = parsed.preview.clone();
    drop(parsed);

    Ok(json!({
        "preview": preview,
        "foldersToCreate": folders_to_create,
        "ciphersToCreate": ciphers_to_create,
        "importedCount": imported_count,
        "duplicatesSkipped": duplicates_skipped,
    }))
}

/// Public [`VaultKey`] wrapper for [`prepare_import_batch_sym`] (consumed by `web-crypto` WASM).
pub fn prepare_import_batch(
    raw: &[u8],
    format: ImportFormat,
    skip_duplicates: bool,
    existing_keys: Vec<DuplicateKey>,
    existing_folders: &[(String, String)],
    key: &VaultKey,
) -> Result<Value, &'static str> {
    prepare_import_batch_sym(
        raw,
        format,
        skip_duplicates,
        existing_keys,
        existing_folders,
        &key.0,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn invoke_import_encrypt_batch(
    request: &Value,
    key: &SymmetricCryptoKey,
) -> Result<Value, &'static str> {
    use base64::Engine as _;

    let format = match request.get("format").and_then(Value::as_str) {
        Some(f) => ImportFormat::parse_str(f).ok_or("unsupported_format")?,
        None => ImportFormat::Auto,
    };
    let skip_duplicates = request
        .get("skipDuplicates")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let data_b64 = Zeroizing::new(
        request
            .get("dataBase64")
            .and_then(Value::as_str)
            .ok_or("invalid_payload")?
            .trim()
            .to_owned(),
    );
    let raw = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(data_b64.as_bytes())
            .map_err(|_| "invalid_base64")?,
    );
    let existing_keys: Vec<DuplicateKey> = match request.get("existingKeys") {
        Some(val) if !val.is_null() => {
            serde_json::from_value(val.clone()).map_err(|_| "invalid_payload")?
        }
        _ => Vec::new(),
    };
    let mut existing_folders: Vec<(String, String)> = Vec::new();
    if let Some(arr) = request.get("existingFolders").and_then(Value::as_array) {
        for f in arr {
            if let (Some(id), Some(name)) = (
                f.get("id").and_then(Value::as_str),
                f.get("name").and_then(Value::as_str),
            ) {
                existing_folders.push((id.to_owned(), name.to_owned()));
            }
        }
    }
    prepare_import_batch_sym(
        &raw,
        format,
        skip_duplicates,
        existing_keys,
        &existing_folders,
        key,
    )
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

#[cfg(not(target_arch = "wasm32"))]
impl Drop for ImportJsonRequest {
    fn drop(&mut self) {
        self.data_base64.zeroize();
    }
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
                        .map(Zeroizing::new)
                    {
                        Ok(raw) => {
                            let options = ImportOptions {
                                format,
                                existing_keys: req.existing_keys.clone(),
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

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn import_encrypt_batch_roundtrips_folders_dedup_and_all_types() {
        use base64::Engine as _;
        use bitwarden_crypto::SymmetricKeyAlgorithm;
        use crate::claviger_sdk_invoke;

        let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let bw_json = json!({
            "encrypted": false,
            "folders": [
                {"id": "f-work", "name": "Work"},
                {"id": "f-new", "name": "Infra"}
            ],
            "items": [
                {
                    "id": "bw-1",
                    "type": 1,
                    "folderId": "f-work",
                    "name": "Existing Portal",
                    "favorite": true,
                    "notes": "secret note",
                    "fields": [{"name": "Tenant", "value": "acme", "type": 0}],
                    "login": {
                        "username": "alice@example.invalid",
                        "password": "synth-password-1",
                        "totp": "JBSWY3DPEHPK3PXP",
                        "uris": [{"uri": "https://portal.example.invalid", "match": 0}]
                    }
                },
                {
                    "id": "bw-2",
                    "type": 5,
                    "folderId": "f-new",
                    "name": "Build Key",
                    "sshKey": {
                        "privateKey": "SYNTHETIC_PRIV",
                        "publicKey": "ssh-ed25519 AAAAC3SYNTHETIC",
                        "keyFingerprint": "SHA256:bwfingerprint"
                    }
                }
            ]
        });
        let b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&bw_json).unwrap());

        let req = json!({
            "op": "import-encrypt-batch",
            "format": "auto",
            "skipDuplicates": true,
            "dataBase64": b64,
            "existingKeys": [
                {"itemType": 1, "name": "Existing Portal", "username": "alice@example.invalid", "uri": "https://portal.example.invalid/"}
            ],
            "existingFolders": [
                {"id": "existing-work-id", "name": "work"}
            ]
        });
        let req_bytes = serde_json::to_vec(&req).unwrap();
        let mut out_len = 0usize;
        let ptr = unsafe {
            claviger_sdk_invoke(
                req_bytes.as_ptr(),
                req_bytes.len(),
                &mut out_len,
                &key as *const SymmetricCryptoKey,
            )
        };
        assert!(!ptr.is_null());
        let resp: Value = {
            let slice = unsafe { slice::from_raw_parts(ptr, out_len) };
            serde_json::from_slice(slice).unwrap()
        };
        unsafe { claviger_sdk_release(ptr, out_len) };
        let res = &resp["result"];
        assert_eq!(res["importedCount"], 1);
        assert_eq!(res["duplicatesSkipped"], 1);
        // "Work" matched existing folder case-insensitively, so only "Infra" is created
        assert_eq!(res["foldersToCreate"].as_array().unwrap().len(), 1);
        assert!(res["foldersToCreate"][0]["name"].as_str().unwrap().starts_with("2."));
        // Cipher fields are encrypted with user key (never plaintext)
        let cipher = &res["ciphersToCreate"][0];
        assert_eq!(cipher["type"], 5);
        assert!(cipher["name"].as_str().unwrap().starts_with("2."));
        assert!(cipher["sshKey"]["privateKey"].as_str().unwrap().starts_with("2."));
        // Preview sample_items are secret-free
        assert_eq!(res["preview"]["sampleItems"].as_array().unwrap().len(), 2);
        assert_eq!(res["preview"]["sampleItems"][0]["isDuplicate"], true);
        assert_eq!(res["preview"]["sampleItems"][1]["subtitle"], "SHA256:bwfingerprint");

        // Keep-both mode imports both items and remaps existing "Work" folder ID
        let mut keep_req = req.clone();
        keep_req["skipDuplicates"] = json!(false);
        let keep_bytes = serde_json::to_vec(&keep_req).unwrap();
        let mut keep_len = 0usize;
        let keep_ptr = unsafe {
            claviger_sdk_invoke(
                keep_bytes.as_ptr(),
                keep_bytes.len(),
                &mut keep_len,
                &key as *const SymmetricCryptoKey,
            )
        };
        assert!(!keep_ptr.is_null());
        let keep_resp: Value = {
            let slice = unsafe { slice::from_raw_parts(keep_ptr, keep_len) };
            serde_json::from_slice(slice).unwrap()
        };
        unsafe { claviger_sdk_release(keep_ptr, keep_len) };
        assert_eq!(keep_resp["result"]["importedCount"], 2);
        assert_eq!(keep_resp["result"]["duplicatesSkipped"], 0);
        assert_eq!(keep_resp["result"]["ciphersToCreate"][0]["folderId"], "existing-work-id");
        assert_ne!(keep_resp["result"]["ciphersToCreate"][0]["id"], "bw-1");

        // Decrypt roundtrip verifies bitwarden-crypto compatibility
        let vk = VaultKey(key);
        let decrypted = vk
            .decrypt(
                keep_resp["result"]["ciphersToCreate"].clone(),
                json!([{"id": keep_resp["result"]["foldersToCreate"][0]["tempId"], "name": keep_resp["result"]["foldersToCreate"][0]["name"]}]),
            )
            .expect("decrypt encrypted import batch");
        assert_eq!(decrypted["items"].as_array().unwrap().len(), 2);
        assert_eq!(decrypted["folders"][0]["name"], "Infra");
    }

    #[test]
    fn import_encrypts_fido2_passkeys_with_zero_plaintext_and_decrypts_cleanly() {
        use bitwarden_crypto::SymmetricKeyAlgorithm;
        let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let synthetic_priv = "SYNTH_TEST_PASSKEY_PRIVATE_MATERIAL_NEVER_PLAINTEXT";
        let bw_json = json!({
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "bw-pk-1",
                    "type": 1,
                    "name": "Passkey Login",
                    "login": {
                        "username": "pk@example.invalid",
                        "uris": [{"uri": "https://user:secret@passkey.example/login?token=abc#frag", "match": 5}],
                        "fido2Credentials": [
                            {
                                "credentialId": "cred-id-123",
                                "keyType": "public-key",
                                "keyAlgorithm": "ECDSA",
                                "keyCurve": "P-256",
                                "keyValue": synthetic_priv,
                                "rpId": "passkey.example",
                                "rpName": "Passkey Example",
                                "userHandle": "uh-123",
                                "userName": "pk@example.invalid",
                                "counter": "7",
                                "discoverable": "true",
                                "creationDate": "2026-12-13T00:00:00Z"
                            }
                        ]
                    }
                }
            ]
        });
        let raw = serde_json::to_vec(&bw_json).unwrap();
        let batch = prepare_import_batch_sym(&raw, ImportFormat::Auto, true, vec![], &[], &key)
            .expect("prepare passkey batch");
        let serialized_cipher = serde_json::to_string(&batch["ciphersToCreate"]).unwrap();
        assert!(
            !serialized_cipher.contains(synthetic_priv),
            "plaintext passkey keyValue MUST NOT appear in encrypted cipher payload"
        );
        assert!(
            batch["ciphersToCreate"][0]["login"]["fido2Credentials"][0]["keyValue"]
                .as_str()
                .unwrap()
                .starts_with("2.")
        );
        let vk = VaultKey(key);
        let decrypted = vk
            .decrypt(batch["ciphersToCreate"].clone(), json!([]))
            .expect("decrypt passkey batch without error");
        let pk_out = &decrypted["items"][0]["fido2Credentials"][0];
        assert_eq!(pk_out["keyValue"], synthetic_priv);
        assert_eq!(pk_out["rpId"], "passkey.example");
        assert_eq!(pk_out["creationDate"], "2026-12-13T00:00:00Z");
    }
}
