//! Local cryptographic operations used by the Claviger macOS pilot.
//! No SDK client, network, or vault-write API is constructed here.
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    panic::catch_unwind,
    slice,
    str::FromStr,
};

use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, EncString, HashPurpose, Kdf, KeyDecryptable, KeyEncryptable,
    MasterKey, OctetStreamBytes, Pkcs8PrivateKeyBytes, PrivateKey, SymmetricCryptoKey,
    SymmetricKeyAlgorithm, UnsignedSharedKey,
};
use chrono::{DateTime, Utc};
use rand::seq::{IndexedRandom, SliceRandom};
use serde_json::{Value, json};
use zeroize::Zeroize;

#[cfg(not(target_arch = "wasm32"))]
mod passkeys;

pub mod policy_ffi;
pub mod search_ffi;
pub use claviger_policy;
pub use claviger_search;

type Outcome<T> = Result<T, &'static str>;
const CREATE_MARKER_LABEL: &str = "Claviger internal create marker";

/// Dispatches a fixed set of crypto operations. Both buffers are length-delimited.
///
/// # Safety
/// `input` must be readable for `input_length` bytes and `output_length` writable.
/// `unlocked` must be null or a live key from `claviger_sdk_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_invoke(
    input: *const u8,
    input_length: usize,
    output_length: *mut usize,
    unlocked: *const SymmetricCryptoKey,
) -> *mut u8 {
    if input.is_null() || output_length.is_null() || input_length > 64 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    let make_response = || {
        let input = unsafe { slice::from_raw_parts(input, input_length) };
        let unlocked = unsafe { unlocked.as_ref() };
        match serde_json::from_slice::<Value>(input)
            .map_err(|_| "invalid")
            .and_then(|value| match value["op"].as_str() {
                Some("decrypt") => decrypt_items(&value, unlocked.ok_or("password")?),
                Some("encrypt-item") => encrypt_item(&value, unlocked.ok_or("password")?),
                Some("encrypt-item-edit") => {
                    encrypt_item_edit(&value["item"], &value["change"], unlocked.ok_or("password")?)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("website-passkey-candidates") => {
                    passkeys::candidates(&value, unlocked.ok_or("password")?)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("website-passkey-assertion") => {
                    passkeys::assertion(&value, unlocked.ok_or("password")?)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("website-passkey-registration") => {
                    passkeys::registration(&value, unlocked.ok_or("password")?)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("website-passkey-registration-authenticator-data") => {
                    passkeys::registration_authenticator_data(&value)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("website-passkey-registration-targets") => {
                    passkeys::registration_targets(&value, unlocked.ok_or("password")?)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("list-passkey-identities") => {
                    passkeys::list_identities(&value, unlocked.ok_or("password")?)
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("seal-passkey-registration" | "seal-attachment-recovery" | "seal-frecency") => {
                    let body = text(&value["body"])?;
                    if body.len() > 256 * 1024 { return Err("invalid"); }
                    let sealed: EncString = body.encrypt_with_key(unlocked.ok_or("password")?)
                        .map_err(|_| "ciphertext")?;
                    Ok(json!(sealed.to_string()))
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("open-passkey-registration" | "open-attachment-recovery" | "open-frecency") => {
                    let body = text(&value["body"])?;
                    if body.len() > 512 * 1024 { return Err("invalid"); }
                    let plain: String = encrypted(&value["body"])?
                        .decrypt_with_key(unlocked.ok_or("password")?).map_err(|_| "ciphertext")?;
                    Ok(json!(plain))
                }
                #[cfg(not(target_arch = "wasm32"))]
                Some("create-local-vault") => create_local_vault(&value),
                #[cfg(not(target_arch = "wasm32"))]
                Some("derive-local-keys") => derive_local_keys(&value),
                _ => invoke(value),
            }) {
            Ok(result) => json!({"result": result}),
            Err(code) => json!({"error": code}),
        }
    };
    let response = catch_unwind(make_response).unwrap_or_else(|_| json!({"error": "internal"}));
    let mut bytes = serde_json::to_vec(&response)
        .unwrap_or_default()
        .into_boxed_slice();
    unsafe { *output_length = bytes.len() };
    let pointer = bytes.as_mut_ptr();
    std::mem::forget(bytes);
    pointer
}

#[derive(Clone)]
pub struct VaultKey(SymmetricCryptoKey);

pub struct SealedAttachment {
    pub encrypted_name: String,
    pub wrapped_key: String,
    pub ciphertext: Vec<u8>,
}

impl VaultKey {
    pub fn open(parameters: &Value) -> Result<Self, &'static str> {
        open_key(parameters).map(Self)
    }

    pub fn decrypt(&self, ciphers: Value, folders: Value) -> Result<Value, &'static str> {
        decrypt_items(&json!({"ciphers": ciphers, "folders": folders}), &self.0)
    }

    pub fn encrypt_edit(&self, item: &Value, change: &Value) -> Outcome<Value> {
        encrypt_item_edit(item, change, &self.0)
    }

    pub fn encrypt_create(&self, draft: &Value) -> Outcome<Value> {
        encrypt_item(draft, &self.0)
    }

    pub fn seal_operation_plan(&self, plan: &str) -> Outcome<String> {
        let sealed: EncString = plan.encrypt_with_key(&self.0).map_err(|_| "ciphertext")?;
        Ok(sealed.to_string())
    }

    pub fn open_operation_plan(&self, sealed: &str) -> Outcome<String> {
        let encrypted = encrypted(&Value::String(sealed.to_owned()))?;
        encrypted.decrypt_with_key(&self.0).map_err(|_| "ciphertext")
    }

    pub fn open_attachment(&self, record: &Value, contents: &[u8]) -> Outcome<Vec<u8>> {
        decrypt_attachment(record, contents, &self.0)
    }

    /// Seals an attachment for an active personal item. Callers must complete any
    /// required master-password reprompt before reading the plaintext file.
    pub fn seal_attachment(
        &self,
        item: &Value,
        file_name: &str,
        contents: &[u8],
    ) -> Outcome<SealedAttachment> {
        if !unambiguous(item)
            || !matches!(member(item, "type").as_u64(), Some(1..=5))
            || member(item, "edit").as_bool() != Some(true)
            || member(item, "viewPassword").as_bool() != Some(true)
            || ["organizationId", "archivedDate", "deletedDate", "partialData", "data"]
                .iter()
                .any(|name| !member(item, name).is_null())
        {
            return Err("invalid");
        }
        if file_name.is_empty()
            || file_name.len() > 1024
            || matches!(file_name, "." | "..")
            || file_name.chars().any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
        {
            return Err("invalid");
        }
        // The binary type byte, IV and MAC take 49 bytes. PKCS#7 always adds padding.
        const MAX_PADDED_BYTES: usize = (MAX_ATTACHMENT_BYTES - 49) / 16 * 16;
        if contents.len() >= MAX_PADDED_BYTES {
            return Err("invalid");
        }

        let item_key = unwrap_item_key(item, &self.0)?;
        let item_key = item_key.as_ref().unwrap_or(&self.0);
        if !matches!(item_key, SymmetricCryptoKey::Aes256CbcHmacKey(_)) {
            return Err("unsupported-key");
        }
        let attachment_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let encrypted_name: EncString = file_name.encrypt_with_key(item_key).map_err(|_| "ciphertext")?;
        let wrapped_key: EncString = attachment_key.to_encoded().encrypt_with_key(item_key)
            .map_err(|_| "ciphertext")?;
        let encrypted_contents: EncString = OctetStreamBytes::from(contents)
            .encrypt_with_key(&attachment_key)
            .map_err(|_| "ciphertext")?;
        let ciphertext = encrypted_contents.to_buffer().map_err(|_| "ciphertext")?;
        Ok(SealedAttachment {
            encrypted_name: encrypted_name.to_string(),
            wrapped_key: wrapped_key.to_string(),
            ciphertext,
        })
    }
}

pub fn hash_for_server(mut parameters: Value) -> Result<String, &'static str> {
    let result = (|| {
        let password = text(&parameters["password"])?;
        let master_key = derive_master_key(&parameters)?;
        Ok(master_key
            .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization)
            .to_string())
    })();
    if let Some(Value::String(mut password)) = parameters
        .as_object_mut()
        .and_then(|object| object.remove("password"))
    {
        password.zeroize();
    }
    result
}

/// Reports password findings for a decrypted vault projection without returning passwords.
pub fn password_health(items: &[Value]) -> Value {
    const SHORT_PASSWORD_THRESHOLD: usize = 15;
    let mut scanned = Vec::new();
    let mut counts = HashMap::new();
    for item in items {
        if item["kind"] != "login"
            || item["reprompt"] != false
            || !item["organizationId"].is_null()
            || !(item["collectionIds"].is_null()
                || item["collectionIds"].as_array().is_some_and(Vec::is_empty))
        {
            continue;
        }
        let (Some(id), Some(name)) = (item["id"].as_str(), item["name"].as_str()) else {
            continue;
        };
        let password = item["fields"].as_array().into_iter().flatten()
            .find(|field| field["id"] == "password")
            .and_then(|field| field["value"].as_str())
            .filter(|password| !password.is_empty());
        let Some(password) = password else { continue };
        // Borrow from the existing projection. The map and references stay local to the scan.
        *counts.entry(password).or_insert(0usize) += 1;
        scanned.push((name, id, password));
    }
    scanned.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let mut reused = Vec::new();
    let mut short = Vec::new();
    for &(name, id, password) in &scanned {
        if counts[password] > 1 {
            reused.push(json!({"id":id,"name":name}));
        }
        if password.chars().take(SHORT_PASSWORD_THRESHOLD).count() < SHORT_PASSWORD_THRESHOLD {
            short.push(json!({"id":id,"name":name}));
        }
    }
    json!({"passwordsChecked":scanned.len(),"shortPasswordThreshold":SHORT_PASSWORD_THRESHOLD,
        "reused":reused,"short":short})
}

pub fn totp_at(seed: &str, timestamp: i64) -> Result<Value, &'static str> {
    let time = DateTime::<Utc>::from_timestamp(timestamp, 0).ok_or("invalid")?;
    let result = bitwarden_vault::generate_totp(seed.to_owned(), Some(time)).map_err(|_| "totp")?;
    Ok(json!({"code": result.code, "period": result.period}))
}

fn encrypt_item(input: &Value, key: &SymmetricCryptoKey) -> Outcome<Value> {
    let encrypt = |plain: &str| -> Outcome<String> {
        let encrypted: EncString = plain.encrypt_with_key(key).map_err(|_| "ciphertext")?;
        Ok(encrypted.to_string())
    };
    let name = text(&input["name"])?;
    let notes = input["notes"].as_str().ok_or("invalid")?;
    let operation = text(&input["operation"])?;
    if name.len() > 2048 || notes.len() > 131_072 || operation.len() != 36 {
        return Err("invalid");
    }
    let login = &input["login"];
    let encrypted_login = if login.is_null() {
        Value::Null
    } else {
        let username = login["username"].as_str().ok_or("invalid")?;
        let password = login["password"].as_str().ok_or("invalid")?;
        if username.len() > 2048 || password.len() > 16_384 {
            return Err("invalid");
        }
        let (website, checksum) = match (login["website"].as_str(), login["checksum"].as_str()) {
            (Some(website), Some(checksum)) if website.len() <= 8192 && checksum.len() == 44 => {
                (Some(encrypt(website)?), Some(encrypt(checksum)?))
            }
            (None, None) if login["website"].is_null() && login["checksum"].is_null() => {
                (None, None)
            }
            _ => return Err("invalid"),
        };
        json!({"username":encrypt(username)?,"password":encrypt(password)?,"website":website,"checksum":checksum})
    };
    let personal = &input["personal"];
    let encrypted_personal = if personal.is_null() {
        Value::Null
    } else {
        if !login.is_null() {
            return Err("invalid");
        }
        let kind = text(&personal["kind"])?;
        let allowed = match kind {
            "card" => CARD,
            "identity" => IDENTITY,
            _ => return Err("invalid"),
        };
        let fields = personal["fields"]
            .as_object()
            .filter(|fields| !fields.is_empty())
            .ok_or("invalid")?;
        let mut encrypted = serde_json::Map::new();
        for (name, value) in fields {
            if !allowed.iter().any(|(wire, _, _)| *wire == name) {
                return Err("invalid");
            }
            let content = text(value)?;
            if content.len() > 8192 {
                return Err("invalid");
            }
            encrypted.insert(name.clone(), Value::String(encrypt(content)?));
        }
        json!({"kind":kind,"fields":encrypted})
    };
    Ok(json!({
        "name": encrypt(name)?,
        "notes": encrypt(notes)?,
        "markerName": encrypt(CREATE_MARKER_LABEL)?,
        "markerValue": encrypt(operation)?,
        "login": encrypted_login,
        "personal": encrypted_personal,
    }))
}

/// # Safety
/// `output` and `output_length` must be the pair returned by `claviger_sdk_invoke`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_release(output: *mut u8, output_length: usize) {
    if !output.is_null() {
        let pointer = std::ptr::slice_from_raw_parts_mut(output, output_length);
        let mut bytes = unsafe { Box::from_raw(pointer) };
        bytes.zeroize();
    }
}

const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;

/// # Safety
/// The buffers must be readable for their declared lengths. `output_length` must be writable.
/// `unlocked` must point to a live key from `claviger_sdk_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_decrypt_attachment(
    metadata: *const u8,
    metadata_length: usize,
    contents: *const u8,
    contents_length: usize,
    output_length: *mut usize,
    unlocked: *const SymmetricCryptoKey,
) -> *mut u8 {
    if metadata.is_null() || metadata_length > 8192 || contents.is_null()
        || contents_length > MAX_ATTACHMENT_BYTES || output_length.is_null() || unlocked.is_null()
    {
        return std::ptr::null_mut();
    }
    let opened = catch_unwind(|| {
        let metadata = unsafe { slice::from_raw_parts(metadata, metadata_length) };
        let contents = unsafe { slice::from_raw_parts(contents, contents_length) };
        let record: Value = serde_json::from_slice(metadata).map_err(|_| "invalid")?;
        decrypt_attachment(&record, contents, unsafe { &*unlocked })
    });
    let Ok(Ok(plain)) = opened else { return std::ptr::null_mut() };
    let mut bytes = plain.into_boxed_slice();
    unsafe { *output_length = bytes.len() };
    let output = bytes.as_mut_ptr();
    std::mem::forget(bytes);
    output
}

/// Returns a big-endian metadata length, JSON metadata and authenticated ciphertext.
/// # Safety
/// The input buffers must be readable for their lengths and the output length writable.
/// `unlocked` must point to a live key from `claviger_sdk_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_seal_attachment(
    metadata: *const u8,
    metadata_length: usize,
    contents: *const u8,
    contents_length: usize,
    output_length: *mut usize,
    unlocked: *const SymmetricCryptoKey,
) -> *mut u8 {
    if metadata.is_null() || metadata_length > 8192
        || contents_length > MAX_ATTACHMENT_BYTES || (contents.is_null() && contents_length != 0)
        || output_length.is_null() || unlocked.is_null()
    {
        return std::ptr::null_mut();
    }
    let result = catch_unwind(|| -> Outcome<Vec<u8>> {
        let input = unsafe { slice::from_raw_parts(metadata, metadata_length) };
        let input: Value = serde_json::from_slice(input).map_err(|_| "invalid")?;
        let contents = if contents_length == 0 { &[] } else {
            unsafe { slice::from_raw_parts(contents, contents_length) }
        };
        let key = VaultKey(unsafe { &*unlocked }.clone());
        let sealed = key.seal_attachment(&input["cipher"], text(&input["name"])?, contents)?;
        let header = serde_json::to_vec(&json!({
            "fileName": sealed.encrypted_name, "key": sealed.wrapped_key,
        })).map_err(|_| "internal")?;
        let mut bytes = Vec::with_capacity(4 + header.len() + sealed.ciphertext.len());
        bytes.extend_from_slice(&(header.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&sealed.ciphertext);
        Ok(bytes)
    });
    let Ok(Ok(bytes)) = result else { return std::ptr::null_mut() };
    let mut bytes = bytes.into_boxed_slice();
    unsafe { *output_length = bytes.len() };
    let output = bytes.as_mut_ptr();
    std::mem::forget(bytes);
    output
}

fn decrypt_attachment(record: &Value, contents: &[u8], user_key: &SymmetricCryptoKey) -> Outcome<Vec<u8>> {
    if contents.len() > MAX_ATTACHMENT_BYTES {
        return Err("invalid");
    }
    let item_key = unwrap_item_key(record, user_key)?;
    let wrapped = member(record, "attachmentKey");
    let attachment_key = if wrapped.is_null() {
        None
    } else {
        let encrypted = encrypted(wrapped)?;
        if !matches!(encrypted, EncString::Aes256Cbc_HmacSha256_B64 { .. }) {
            return Err("unsupported-key");
        }
        let bytes: Vec<u8> = encrypted.decrypt_with_key(item_key.as_ref().unwrap_or(user_key))
            .map_err(|_| "ciphertext")?;
        Some(SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(bytes))
            .map_err(|_| "ciphertext")?)
    };
    let encrypted = EncString::from_buffer(contents).map_err(|_| "ciphertext")?;
    if !matches!(encrypted, EncString::Aes256Cbc_HmacSha256_B64 { .. } | EncString::Cose_Encrypt0_B64 { .. }) {
        return Err("ciphertext");
    }
    encrypted.decrypt_with_key(attachment_key.as_ref().unwrap_or(user_key)).map_err(|_| "ciphertext")
}

pub fn generate_passphrase(count: u64) -> Outcome<String> {
    if !(4..=12).contains(&count) {
        return Err("invalid");
    }
    let dictionary: Vec<_> = bitwarden_crypto::EFF_LONG_WORD_LIST
        .iter()
        .copied()
        .filter(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
        .collect();
    let mut rng = bitwarden_random::rng();
    let words = (0..count)
        .map(|_| dictionary.choose(&mut rng).copied().ok_or("internal"))
        .collect::<Outcome<Vec<_>>>()?;
    Ok(words.join("-"))
}

pub fn generate_password(length: usize, uppercase: bool, lowercase: bool, digits: bool, symbols: bool) -> Outcome<String> {
    let groups: Vec<_> = [
        (uppercase, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".as_slice()),
        (lowercase, b"abcdefghijklmnopqrstuvwxyz".as_slice()),
        (digits, b"0123456789".as_slice()),
        (symbols, b"!@#$%^&*()-_=+?".as_slice()),
    ].into_iter().filter_map(|(enabled, group)| enabled.then_some(group)).collect();
    if !(8..=128).contains(&length) || groups.is_empty() {
        return Err("invalid");
    }
    let alphabet: Vec<u8> = groups.iter().flat_map(|group| group.iter().copied()).collect();
    let mut rng = bitwarden_random::rng();
    let mut result = Vec::with_capacity(length);
    for group in groups {
        result.push(*group.choose(&mut rng).ok_or("internal")?);
    }
    while result.len() < length {
        result.push(*alphabet.choose(&mut rng).ok_or("internal")?);
    }
    result.shuffle(&mut rng);
    String::from_utf8(result).map_err(|_| "internal")
}

fn invoke(input: Value) -> Outcome<Value> {
    match input["op"].as_str() {
        Some("passphrase") => generate_passphrase(input["words"].as_u64().ok_or("invalid")?).map(|value| json!(value)),
        Some("totp") => {
            let timestamp = input["time"].as_i64().ok_or("invalid")?;
            totp_at(text(&input["seed"])?, timestamp)
        }
        Some("hash") => hash_for_server(input).map(|hash| json!(hash)),
        Some("verify") => {
            open_key(&input)?;
            Ok(json!(true))
        }
        _ => Err("invalid"),
    }
}

/// Open a verified account key and keep the key bytes owned by the SDK.
///
/// # Safety
/// `input` must be readable for `input_length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_open(
    input: *const u8,
    input_length: usize,
) -> *mut SymmetricCryptoKey {
    if input.is_null() || input_length > 32 * 1024 {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(input, input_length) };
        let request: Value = serde_json::from_slice(bytes).ok()?;
        open_key(&request)
            .ok()
            .map(|key| Box::into_raw(Box::new(key)))
    })
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `key` must be null or the owned pointer returned by `claviger_sdk_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_close(key: *mut SymmetricCryptoKey) {
    if !key.is_null() {
        drop(unsafe { Box::from_raw(key) });
    }
}

/// Serialize an unlocked user key into a caller-owned buffer for protected local storage.
///
/// # Safety
/// `key` must refer to a live SDK key and `output` must be writable for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_export_user_key(
    key: *const SymmetricCryptoKey,
    output: *mut u8,
    capacity: usize,
) -> usize {
    if key.is_null() || output.is_null() {
        return 0;
    }
    catch_unwind(|| {
        let encoded = unsafe { &*key }.to_encoded();
        let bytes: &[u8] = encoded.as_ref();
        if bytes.len() > capacity {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
        bytes.len()
    })
    .unwrap_or(0)
}

/// Restore a user key previously exported to protected local storage.
///
/// # Safety
/// `input` must be readable for `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_sdk_import_user_key(
    input: *const u8,
    length: usize,
) -> *mut SymmetricCryptoKey {
    if input.is_null() || !(32..=4096).contains(&length) {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        let encoded =
            BitwardenLegacyKeyBytes::from(unsafe { slice::from_raw_parts(input, length) }.to_vec());
        SymmetricCryptoKey::try_from(&encoded)
            .ok()
            .map(|key| Box::into_raw(Box::new(key)))
    })
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

fn derive_master_key(input: &Value) -> Outcome<MasterKey> {
    let password = text(&input["password"])?;
    let salt = text(&input["salt"])?;
    MasterKey::derive(password, salt, &kdf(&input["kdf"])?).map_err(|_| "kdf")
}

fn open_key(input: &Value) -> Outcome<SymmetricCryptoKey> {
    let master_key = {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(raw_b64) = input["masterKey"].as_str() {
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw_b64)
                .map_err(|_| "kdf")?;
            MasterKey::try_from(decoded).map_err(|_| "kdf")?
        } else {
            derive_master_key(input)?
        }
        #[cfg(target_arch = "wasm32")]
        {
            derive_master_key(input)?
        }
    };
    let wrapped_key = encrypted(&input["wrappedKey"])?;
    master_key
        .decrypt_user_key(wrapped_key)
        .map_err(|_| "password")
}

#[cfg(not(target_arch = "wasm32"))]
fn local_envelope_key(master_key: &MasterKey) -> Outcome<[u8; 32]> {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    let encoded = zeroize::Zeroizing::new(master_key.to_base64().to_string());
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| "kdf")?;
    let mut hasher = Sha256::new();
    hasher.update(b"claviger-local-envelope-v1\0");
    hasher.update(&raw);
    raw.zeroize();
    Ok(hasher.finalize().into())
}

#[cfg(not(target_arch = "wasm32"))]
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn create_local_vault(input: &Value) -> Outcome<Value> {
    use base64::Engine as _;
    use rand::Rng as _;
    let password = text(&input["password"])?;
    if password.is_empty() {
        return Err("password");
    }
    let kdf_val = if input["kdf"].is_object() {
        input["kdf"].clone()
    } else {
        json!({"type": 1, "iterations": 3, "memory": 64, "parallelism": 4})
    };
    let kdf_cfg = kdf(&kdf_val)?;
    let mut salt = [0u8; 32];
    if let Some(provided) = input["salt"].as_str() {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(provided)
            .map_err(|_| "invalid")?;
        if decoded.len() != 32 {
            return Err("invalid");
        }
        salt.copy_from_slice(&decoded);
    } else {
        rand::rng().fill_bytes(&mut salt);
    }
    let salt_hex = hex_lower(&salt);
    let master_key = MasterKey::derive(password, &salt_hex, &kdf_cfg).map_err(|_| "kdf")?;
    let mut envelope_key = local_envelope_key(&master_key)?;
    let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let wrapped_key = master_key.encrypt_user_key(&user_key).map_err(|_| "ciphertext")?;
    let result = json!({
        "salt": base64::engine::general_purpose::STANDARD.encode(salt),
        "kdf": kdf_val,
        "envelopeKey": base64::engine::general_purpose::STANDARD.encode(envelope_key),
        "masterKey": master_key.to_base64().to_string(),
        "wrappedKey": wrapped_key.to_string(),
    });
    envelope_key.zeroize();
    Ok(result)
}

#[cfg(not(target_arch = "wasm32"))]
fn derive_local_keys(input: &Value) -> Outcome<Value> {
    use base64::Engine as _;
    let password = text(&input["password"])?;
    if password.is_empty() {
        return Err("password");
    }
    let salt_b64 = text(&input["salt"])?;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(salt_b64)
        .map_err(|_| "invalid")?;
    if salt.len() != 32 {
        return Err("invalid");
    }
    let kdf_cfg = kdf(&input["kdf"])?;
    let salt_hex = hex_lower(&salt);
    let master_key = MasterKey::derive(password, &salt_hex, &kdf_cfg).map_err(|_| "kdf")?;
    let mut envelope_key = local_envelope_key(&master_key)?;
    let result = json!({
        "envelopeKey": base64::engine::general_purpose::STANDARD.encode(envelope_key),
        "masterKey": master_key.to_base64().to_string(),
    });
    envelope_key.zeroize();
    Ok(result)
}

fn decrypt_items(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let ciphers = input["ciphers"].as_array().ok_or("invalid")?;
    let mut items = Vec::new();
    let mut inactive = Vec::new();
    let mut unavailable = 0;
    let include_inactive_payloads = input["includeInactivePayloads"] == true;
    let (organizations, collections) = shared_vault_keys(input, user_key);
    for item in ciphers {
        if !member(item, "deletedDate").is_null() || !member(item, "archivedDate").is_null() {
            if let Some(summary) = inactive_summary(item, user_key, include_inactive_payloads) {
                inactive.push(summary);
            }
            continue;
        }
        let projected = if !unambiguous(item) {
            None
        } else if member(item, "organizationId").is_null() {
            decrypt_item(item, user_key)?
        } else {
            decrypt_shared_item(item, &organizations, &collections)
        };
        match projected {
            Some(view) => items.push(view),
            None => unavailable += 1,
        }
    }
    let folders: Vec<_> = input["folders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|folder| {
            let id = member(folder, "id").as_str()?;
            let name = decrypt_optional(member(folder, "name"), user_key).ok()??;
            Some(json!({"id":id,"name":name}))
        })
        .collect();
    let collections: Vec<_> = collections
        .into_iter()
        .map(|(id, (_, name))| json!({"id":id,"name":name}))
        .collect();
    let health = (input["includePasswordHealth"] == true).then(|| password_health(&items));
    let mut projection = json!({
        "items":items, "folders":folders, "collections":collections, "inactive":inactive, "unavailable":unavailable
    });
    if let Some(health) = health {
        projection["passwordHealth"] = health;
    }
    Ok(projection)
}

fn inactive_summary(
    item: &Value,
    user_key: &SymmetricCryptoKey,
    include_payload: bool,
) -> Option<Value> {
    if !unambiguous(item)
        || ["organizationId", "partialData", "data"].iter().any(|key| !member(item, key).is_null())
        || !matches!(member(item, "viewPassword"), Value::Bool(true))
        || !matches!(member(item, "edit"), Value::Bool(true))
    {
        return None;
    }
    let permissions = member(item, "permissions");
    let state = if !member(item, "deletedDate").is_null() {
        if !matches!(member(permissions, "restore"), Value::Bool(true)) {
            return None;
        }
        "trash"
    } else {
        "archived"
    };
    let reprompt = match member(item, "reprompt").as_u64()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let kind = match member(item, "type").as_u64()? {
        1 => "login",
        2 => "note",
        3 => "card",
        4 => "identity",
        5 => "sshKey",
        _ => return None,
    };
    let item_key = unwrap_item_key(item, user_key).ok()?;
    let name = decrypt_optional(member(item, "name"), item_key.as_ref().unwrap_or(user_key)).ok()??;
    let id = member(item, "id").as_str()?;
    if !include_payload {
        return Some(json!({"id":id, "name":name, "kind":kind, "reprompt":reprompt, "state":state}));
    }
    let mut full = decrypt_item_fields_inner(item, user_key, true)
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({"id":id, "name":name, "kind":kind, "reprompt":reprompt}));
    if let Some(obj) = full.as_object_mut() {
        obj.insert("state".to_owned(), json!(state));
        obj.insert("archivedDate".to_owned(), member(item, "archivedDate").clone());
        obj.insert("deletedDate".to_owned(), member(item, "deletedDate").clone());
    }
    Some(full)
}

fn unambiguous(value: &Value) -> bool {
    match value {
        Value::Object(fields) => {
            let mut seen = HashSet::new();
            fields
                .iter()
                .all(|(key, value)| seen.insert(key.to_ascii_lowercase()) && unambiguous(value))
        }
        Value::Array(values) => values.iter().all(unambiguous),
        _ => true,
    }
}

type OrganizationKeys<'a> = HashMap<&'a str, SymmetricCryptoKey>;
type SharedCollections<'a> = HashMap<&'a str, (&'a str, String)>;

fn shared_vault_keys<'a>(
    input: &'a Value,
    user_key: &SymmetricCryptoKey,
) -> (OrganizationKeys<'a>, SharedCollections<'a>) {
    let result = (|| {
        let profile = &input["sharedProfile"];
        let collections = input["sharedCollections"].as_array()?;
        let memberships = member(profile, "organizations").as_array()?;
        if memberships.is_empty()
            || !unambiguous(profile)
            || !unambiguous(&input["sharedCollections"])
            || !matches!(member(profile, "usesKeyConnector"), Value::Bool(false))
        {
            return None;
        }
        let user_id = text(member(profile, "id")).ok()?;
        let wrapped = encrypted(member(profile, "privateKey")).ok()?;
        if !matches!(wrapped, EncString::Aes256Cbc_HmacSha256_B64 { .. }) {
            return None;
        }
        let der: Vec<u8> = wrapped.decrypt_with_key(user_key).ok()?;
        let private_key = PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(der)).ok()?;
        let mut keys = HashMap::new();
        let mut seen = HashSet::new();
        for membership in memberships {
            let Some(id) = member(membership, "id").as_str() else {
                continue;
            };
            if !seen.insert(id) {
                return None;
            }
            if member(membership, "userId").as_str() != Some(user_id)
                || member(membership, "status").as_u64() != Some(2)
                || member(membership, "enabled").as_bool() != Some(true)
                || !member(membership, "providerId").is_null()
            {
                continue;
            }
            let Some(envelope) = member(membership, "key")
                .as_str()
                .and_then(|value| UnsignedSharedKey::from_str(value).ok())
            else {
                continue;
            };
            if !matches!(
                envelope,
                UnsignedSharedKey::Rsa2048_OaepSha256_B64 { .. }
                    | UnsignedSharedKey::Rsa2048_OaepSha1_B64 { .. }
            ) {
                continue;
            }
            // Vaultwarden's confirmed membership envelope uses the SDK's legacy RSA format.
            #[allow(deprecated)]
            if let Ok(key) = envelope.decapsulate_key_unsigned(&private_key) {
                keys.insert(id, key);
            }
        }
        let mut permitted = HashMap::new();
        seen.clear();
        for collection in collections {
            let Some(id) = member(collection, "id").as_str() else {
                continue;
            };
            if !seen.insert(id) {
                return None;
            }
            let Some(organization) = member(collection, "organizationId").as_str() else {
                continue;
            };
            if member(collection, "hidePasswords").as_bool() != Some(false)
                || !member(collection, "readOnly").is_boolean()
                || member(collection, "type").as_u64() != Some(0)
            {
                continue;
            }
            let Some(key) = keys.get(organization) else {
                continue;
            };
            if let Ok(Some(name)) = decrypt_optional(member(collection, "name"), key) {
                permitted.insert(id, (organization, name));
            }
        }
        Some((keys, permitted))
    })();
    result.unwrap_or_default()
}

fn decrypt_shared_item(
    item: &Value,
    organizations: &OrganizationKeys<'_>,
    collections: &SharedCollections<'_>,
) -> Option<Value> {
    if member(item, "viewPassword").as_bool() != Some(true) {
        return None;
    }
    let organization = member(item, "organizationId").as_str()?;
    let key = organizations.get(organization)?;
    let mut ids: Vec<_> = member(item, "collectionIds")
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|id| {
            collections
                .get(id)
                .is_some_and(|entry| entry.0 == organization)
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return None;
    }
    let mut view = decrypt_item_fields(item, key).ok()??;
    view["organizationId"] = json!(organization);
    view["collectionIds"] = json!(ids);
    Some(view)
}

fn text(value: &Value) -> Outcome<&str> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or("invalid")
}

fn kdf(value: &Value) -> Outcome<Kdf> {
    let bounded = |name: &str, minimum, maximum| {
        let raw = value[name].as_u64().ok_or("kdf")?;
        if !(minimum..=maximum).contains(&raw) {
            return Err("kdf");
        }
        NonZeroU32::new(raw as u32).ok_or("kdf")
    };
    match value["type"].as_u64() {
        Some(0) => Ok(Kdf::PBKDF2 {
            iterations: bounded("iterations", 5_000, 2_000_000)?,
        }),
        Some(1) => Ok(Kdf::Argon2id {
            iterations: bounded("iterations", 2, 10)?,
            memory: bounded("memory", 16, 256)?,
            parallelism: bounded("parallelism", 1, 16)?,
        }),
        _ => Err("kdf"),
    }
}

// Use the canonical or the legacy spelling for a known wire field only.
fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
    if let Some(value) = value.get(name) {
        return value;
    }
    let mut legacy = name.to_owned();
    if let Some(first) = legacy.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    &value[legacy]
}

fn encrypted(value: &Value) -> Outcome<EncString> {
    let parsed =
        EncString::from_str(text(value).map_err(|_| "ciphertext")?).map_err(|_| "ciphertext")?;
    match parsed {
        EncString::Aes256Cbc_HmacSha256_B64 { .. } | EncString::Cose_Encrypt0_B64 { .. } => {
            Ok(parsed)
        }
        _ => Err("ciphertext"),
    }
}

fn decrypt_optional(value: &Value, key: &SymmetricCryptoKey) -> Outcome<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    encrypted(value)?
        .decrypt_with_key(key)
        .map(Some)
        .map_err(|_| "ciphertext")
}

const LOGIN: &[(&str, &str, bool)] = &[
    ("username", "Username", false),
    ("password", "Password", true),
];
const CARD: &[(&str, &str, bool)] = &[
    ("cardholderName", "Cardholder name", false),
    ("brand", "Brand", false),
    ("number", "Number", true),
    ("expMonth", "Expiration month", false),
    ("expYear", "Expiration year", false),
    ("code", "Security code", true),
];
const IDENTITY: &[(&str, &str, bool)] = &[
    ("title", "Title", false),
    ("firstName", "First name", false),
    ("middleName", "Middle name", false),
    ("lastName", "Last name", false),
    ("username", "Username", false),
    ("company", "Company", false),
    ("email", "Email", false),
    ("phone", "Phone", false),
    ("address1", "Address", false),
    ("address2", "Address, line 2", false),
    ("address3", "Address, line 3", false),
    ("city", "City", false),
    ("state", "State", false),
    ("postalCode", "Postal code", false),
    ("country", "Country", false),
    ("ssn", "Social security number", true),
    ("passportNumber", "Passport number", true),
    ("licenseNumber", "License number", true),
];

fn unwrap_item_key(
    item: &Value,
    user_key: &SymmetricCryptoKey,
) -> Outcome<Option<SymmetricCryptoKey>> {
    let wrapped = member(item, "key");
    if wrapped.is_null() {
        return Ok(None);
    }
    let wrapped_key = encrypted(wrapped)?;
    if !matches!(wrapped_key, EncString::Aes256Cbc_HmacSha256_B64 { .. }) {
        return Err("unsupported-key");
    }
    let key_bytes: Vec<u8> = wrapped_key
        .decrypt_with_key(user_key)
        .map_err(|_| "ciphertext")?;
    SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(key_bytes))
        .map(Some)
        .map_err(|_| "ciphertext")
}

fn encrypt_item_edit(
    item: &Value,
    change: &Value,
    user_key: &SymmetricCryptoKey,
) -> Outcome<Value> {
    if !unambiguous(item) || decrypt_item(item, user_key)?.is_none() {
        return Err("invalid");
    }
    let fields = change.as_object().ok_or("invalid")?;
    let field = text(&change["field"])?;
    if matches!(field, "clearNotes" | "clearTotp" | "clearWebsite") && fields.len() == 1 {
        return Ok(json!({"field": field}));
    }
    if fields.len() != 2 {
        return Err("invalid");
    }
    let value = text(&change["value"])?;
    match field {
        "name" if value.len() <= 256 && !value.trim().is_empty() => {}
        "notes" if value.len() <= 8192 => {}
        "username"
            if value.len() <= 512 && member(item, "type").as_u64() == Some(1) => {}
        "password"
            if !value.is_empty() && value.len() <= 4096 && member(item, "type").as_u64() == Some(1) => {}
        "totp"
            if value.len() <= 1024 && member(item, "type").as_u64() == Some(1) => {}
        "website"
            if value.len() <= 2048 && member(item, "type").as_u64() == Some(1) => {}
        "customName" if value.len() <= 256 => {}
        "customValue" if value.len() <= 4096 => {}
        "changePassword"
            if !value.is_empty()
                && value.len() <= 4096
                && member(item, "type").as_u64() == Some(1)
                && member(item, "edit").as_bool() == Some(true)
                && member(member(item, "login"), "password").as_str()
                    .is_some_and(|password| password.starts_with("2.")) => {}
        _ if field.starts_with("card.")
            && value.len() <= 8192
            && member(item, "type").as_u64() == Some(3)
            && CARD.iter().any(|(key, _, _)| *key == &field[5..]) => {}
        _ if field.starts_with("identity.")
            && value.len() <= 8192
            && member(item, "type").as_u64() == Some(4)
            && IDENTITY.iter().any(|(key, _, _)| *key == &field[9..]) => {}
        _ => return Err("invalid"),
    }
    let item_key = unwrap_item_key(item, user_key)?;
    let encrypted: EncString = value
        .encrypt_with_key(item_key.as_ref().unwrap_or(user_key))
        .map_err(|_| "ciphertext")?;
    if !matches!(encrypted, EncString::Aes256Cbc_HmacSha256_B64 { .. }) {
        return Err("unsupported-key");
    }
    Ok(json!({"field": field, "value": encrypted.to_string()}))
}

fn decrypt_item(item: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Option<Value>> {
    if !member(item, "organizationId").is_null() {
        return Ok(None);
    }
    decrypt_item_fields(item, user_key)
}

fn decrypt_item_fields(item: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Option<Value>> {
    decrypt_item_fields_inner(item, user_key, false)
}

fn decrypt_item_fields_inner(
    item: &Value,
    user_key: &SymmetricCryptoKey,
    allow_inactive: bool,
) -> Outcome<Option<Value>> {
    const SSH_KEY: &[(&str, &str, bool)] = &[
        ("privateKey", "Private key", true),
        ("publicKey", "Public key", false),
        ("keyFingerprint", "Fingerprint", false),
    ];
    let id = text(member(item, "id"))?;
    let disallowed_keys: &[&str] = if allow_inactive {
        &["partialData", "data"]
    } else {
        &["partialData", "data", "deletedDate", "archivedDate"]
    };
    if disallowed_keys
        .iter()
        .any(|name| !member(item, name).is_null())
        || !matches!(member(item, "viewPassword"), Value::Bool(true))
    {
        return Ok(None);
    }
    if let Some(permissions) = member(item, "permissions").as_object() {
        if permissions.len() != 2
            || !member(member(item, "permissions"), "delete").is_boolean()
            || !member(member(item, "permissions"), "restore").is_boolean()
        {
            return Ok(None);
        }
    } else {
        return Ok(None);
    }
    let reprompt = match member(item, "reprompt") {
        Value::Number(value) if value.as_u64() == Some(0) => false,
        Value::Number(value) if value.as_u64() == Some(1) => true,
        _ => return Ok(None),
    };
    let (kind, section, field_map) = match member(item, "type").as_u64() {
        Some(1) => ("login", "login", LOGIN),
        Some(2) => ("note", "secureNote", &[][..]),
        Some(3) => ("card", "card", CARD),
        Some(4) => ("identity", "identity", IDENTITY),
        Some(5) => ("sshKey", "sshKey", SSH_KEY),
        _ => return Ok(None),
    };
    let item_key = match unwrap_item_key(item, user_key) {
        Err("unsupported-key") => return Ok(None),
        result => result?,
    };
    let key = item_key.as_ref().unwrap_or(user_key);
    let name = decrypt_optional(member(item, "name"), key)?.ok_or("ciphertext")?;
    let favorite = member(item, "favorite").as_bool().unwrap_or(false);
    let folder_id = member(item, "folderId").as_str();
    let creation_date = member(item, "creationDate").as_str();
    let revision_date = member(item, "revisionDate").as_str();
    let section = member(item, section);
    if !section.is_object() {
        return Err("ciphertext");
    }
    let mut fields = Vec::new();
    for (wire, label, secret) in field_map {
        if let Some(value) = decrypt_optional(member(section, wire), key)? {
            fields.push(json!({"id":wire,"label":label,"value":value,"secret":secret}));
        }
    }
    let mut credential_uris = Vec::new();
    let mut fido2_credentials = Vec::new();
    if kind == "login" {
        let uris = member(section, "uris");
        if let Some(uris) = uris.as_array() {
            for (index, entry) in uris.iter().enumerate() {
                if let Some(value) = decrypt_optional(member(entry, "uri"), key)? {
                    let match_rule = member(entry, "match").as_u64();
                    credential_uris.push(json!({"uri":value,"match":match_rule}));
                    fields.push(json!({"id":format!("uri-{}", index),"label":"Website","value":value,"secret":false}));
                }
            }
        } else if !uris.is_null() {
            return Err("ciphertext");
        }
        if let Some(passkeys) = member(section, "fido2Credentials").as_array() {
            for pk in passkeys {
                if !pk.is_object() {
                    continue;
                }
                let mut out = serde_json::Map::new();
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
                    let raw = member(pk, field_name);
                    if let Some(decrypted) = decrypt_optional(raw, key)? {
                        out.insert(field_name.to_owned(), Value::String(decrypted));
                    } else if !raw.is_null() && !raw.is_string() {
                        out.insert(field_name.to_owned(), raw.clone());
                    }
                }
                if let Some(cd) = member(pk, "creationDate").as_str() {
                    out.insert("creationDate".to_owned(), Value::String(cd.to_owned()));
                }
                if !out.is_empty() {
                    fido2_credentials.push(Value::Object(out));
                }
            }
        }
    }
    if let Some(notes) = decrypt_optional(member(item, "notes"), key)? {
        fields.push(json!({"id":"notes","label":"Notes","value":notes,"secret":kind != "note"}));
    }
    let custom_fields = member(item, "fields");
    if let Some(custom_fields) = custom_fields.as_array() {
        for (index, field) in custom_fields.iter().enumerate() {
            let Some(field_type) = member(field, "type").as_u64() else {
                continue;
            };
            if field_type > 3 {
                continue;
            }
            let label = decrypt_optional(member(field, "name"), key)?
                .unwrap_or_else(|| "Custom field".to_owned());
            let value = decrypt_optional(member(field, "value"), key)?.unwrap_or_default();
            let linked_id = member(field, "linkedId").as_u64();
            if label != CREATE_MARKER_LABEL
                || !matches!(kind, "note" | "login" | "card" | "identity" | "sshKey")
                || field_type != 1
            {
                fields.push(json!({
                    "id": format!("field-{}", index),
                    "label": label,
                    "value": value,
                    "secret": field_type == 1,
                    "fieldType": field_type,
                    "linkedId": linked_id
                }));
            }
        }
    } else if !custom_fields.is_null() {
        return Err("ciphertext");
    }
    let totp = if kind == "login" {
        decrypt_optional(member(section, "totp"), key)?
    } else {
        None
    };
    let mut password_history = Vec::new();
    if let Some(entries) = member(item, "passwordHistory").as_array() {
        for entry in entries {
            if let Some(pw) = decrypt_optional(member(entry, "password"), key)? {
                let last_used = member(entry, "lastUsedDate").as_str();
                password_history.push(json!({"password": pw, "lastUsedDate": last_used}));
            }
        }
    }
    let attachments: Vec<Value> = if member(item, "organizationId").is_null() {
        member(item, "attachments").as_array().into_iter().flatten().filter_map(|entry| {
            let id = member(entry, "id").as_str()?;
            if id.len() != 20 || !id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
                return None;
            }
            let size = member(entry, "size").as_str()?.parse::<usize>().ok()?;
            if size == 0 || size > MAX_ATTACHMENT_BYTES { return None; }
            let name = decrypt_optional(member(entry, "fileName"), key).ok()??;
            Some(json!({"id":id,"name":name,"encryptedSize":size}))
        }).collect()
    } else {
        Vec::new()
    };
    Ok(Some(
        json!({
            "id": id,
            "name": name,
            "kind": kind,
            "favorite": favorite,
            "folderId": folder_id,
            "reprompt": reprompt,
            "creationDate": creation_date,
            "revisionDate": revision_date,
            "fields": fields,
            "totp": totp,
            "credentialURIs": credential_uris,
            "fido2Credentials": fido2_credentials,
            "attachments": attachments,
            "passwordHistory": password_history
        }),
    ))
}

#[cfg(test)]
mod crash_guard_tests {
    use super::member;
    use serde_json::json;

    #[test]
    fn member_handles_empty_key_without_panicking() {
        let obj = json!({"Name": "Legacy"});
        assert!(member(&obj, "").is_null());
        assert_eq!(member(&obj, "name"), &json!("Legacy"));
    }
}

#[cfg(test)]
mod tests;
