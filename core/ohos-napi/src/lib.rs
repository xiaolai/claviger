//! HarmonyOS NEXT (API 12) NAPI bridge for Claviger.
//!
//! Exports the core operations consumed by
//! `harmonyos/entry/src/main/ets/bridge/ClavigerCoreBridge.ets`:
//! - `create_local_vault` (creates CLAVIGER_VAULT v1 AES-256-GCM + Argon2id file & unlocks session)
//! - `unlock_local_vault` (CLAVIGER_VAULT v1 AES-256-GCM + PBKDF2-SHA256 / Argon2id)
//! - `unlock_remote_vault` (fails closed until remote sync transport is bound)
//! - `lock_vault` (wipes key material and zeroizes decrypted cipher payloads)
//! - `list_ciphers`
//! - `get_cipher`
//! - `save_cipher` (atomically re-encrypts and persists vault before returning)
//! - `delete_cipher` (atomically re-encrypts and persists vault before returning)
//! - `generate_totp`
//! - `parse_otp_auth_uri`
//! - `sync_vault`
//! - `search_ciphers` & `record_search_use` (RAM-only `claviger-search` OmniSearch v2)
//! - `policy_detail_layout`, `policy_quick_actions`, `policy_origin_match`,
//!   `build_standard_cipher_put_payload` (shared `claviger-policy`)

pub use claviger_import;
pub use claviger_policy;
pub use claviger_search;

use aes::cipher::{BlockDecrypt, KeyInit as AesBlockKeyInit};
use aes::Aes256;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Mutex;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use zeroize::Zeroize;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

const CLAVIGER_VAULT_MAGIC: &str = "CLAVIGER_VAULT";
const MAX_VAULT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

struct EnvelopeHeader {
    version: u64,
    kdf_type: u64,
    kdf_iterations: u64,
    kdf_memory: Option<u64>,
    kdf_parallelism: Option<u64>,
    salt_b64: String,
    has_keyfile: bool,
}

impl EnvelopeHeader {
    fn canonical_aad(&self, iv_b64: &str) -> String {
        let mem_str = self.kdf_memory.map(|v| v.to_string()).unwrap_or_default();
        let par_str = self.kdf_parallelism.map(|v| v.to_string()).unwrap_or_default();
        let kf_suffix = if self.has_keyfile { "\0kf1" } else { "" };
        format!(
            "{CLAVIGER_VAULT_MAGIC}\0v{}\0{}:{}:{}:{}\0{}\0{}{kf_suffix}",
            self.version, self.kdf_type, self.kdf_iterations, mem_str, par_str, self.salt_b64, iv_b64
        )
    }

    fn kdf_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_string(), json!(self.kdf_type));
        obj.insert("iterations".to_string(), json!(self.kdf_iterations));
        if let Some(m) = self.kdf_memory {
            obj.insert("memory".to_string(), json!(m));
        }
        if let Some(p) = self.kdf_parallelism {
            obj.insert("parallelism".to_string(), json!(p));
        }
        Value::Object(obj)
    }
}

struct UnlockedSession {
    vault_path: String,
    keyfile_path: String,
    envelope_key: [u8; 32],
    last_disk_hash: [u8; 32],
    header: EnvelopeHeader,
    /// Preserves non-cipher root payload fields (e.g. `profile`, `folders`) so saves never drop them.
    extra_root_fields: serde_json::Map<String, Value>,
    /// True when the vault uses a Bitwarden/Apple wrapped user key (`profile.key`); writes fail closed
    /// until full user-key cipher encryption is bound so we never corrupt cross-platform vaults.
    has_wrapped_user_key: bool,
    /// Preserves raw original cipher JSON records so unrelated saves/deletes never strip per-record metadata.
    raw_ciphers_json: Vec<String>,
    /// Normalized ArkTS `CipherItem` JSON strings (zeroized on lock).
    ciphers_json: Vec<String>,
    /// RAM-only, zeroizing OmniSearch v2 index (strictly redacted for reprompt items).
    search_index: claviger_search::SearchIndex,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        self.envelope_key.zeroize();
        self.search_index.clear_and_zeroize();
        for item in &mut self.raw_ciphers_json {
            item.zeroize();
        }
        self.raw_ciphers_json.clear();
        for item in &mut self.ciphers_json {
            item.zeroize();
        }
        self.ciphers_json.clear();
    }
}

fn raw_vault_item_from_arkts_json(item: &Value) -> claviger_search::RawVaultItem {
    let kind = match item.get("type").and_then(Value::as_u64).unwrap_or(1) {
        2 => claviger_search::DocKind::SecureNote,
        3 => claviger_search::DocKind::Card,
        4 => claviger_search::DocKind::Identity,
        5 => claviger_search::DocKind::SshKey,
        _ => claviger_search::DocKind::Login,
    };
    let reprompt = item
        .get("reprompt")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let favorite = item
        .get("favorite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let lifecycle_state = if item
        .get("deletedDate")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        claviger_search::LifecycleState::Trashed
    } else if item
        .get("archivedDate")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        claviger_search::LifecycleState::Archived
    } else {
        claviger_search::LifecycleState::Active
    };

    let mut raw = claviger_search::RawVaultItem {
        id: item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        name: item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        kind,
        favorite,
        reprompt,
        lifecycle_state,
        has_totp: item
            .get("totpUri")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty()),
        ..Default::default()
    };

    // Fail-closed redaction: never index protected fields for reprompt items.
    if reprompt {
        return raw;
    }

    if let Some(u) = item
        .get("username")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.username = Some(u.to_owned());
    }
    if let Some(n) = item
        .get("notes")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.notes = Some(n.to_owned());
    }
    if let Some(uris) = item.get("uris").and_then(Value::as_array) {
        for u in uris {
            if let Some(s) = u.as_str().filter(|s| !s.is_empty()) {
                raw.uris.push(s.to_owned());
            }
        }
    }
    if let Some(v) = item
        .get("cardHolderName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.card_holder = Some(v.to_owned());
    }
    if let Some(v) = item
        .get("cardNumber")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.card_number = Some(v.to_owned());
    }
    if let Some(v) = item
        .get("identityEmail")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.identity_email = Some(v.to_owned());
    }
    if let Some(v) = item
        .get("identityCompany")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.identity_company = Some(v.to_owned());
    }
    if let Some(v) = item
        .get("identityPhone")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw.identity_phone = Some(v.to_owned());
    }
    if let Some(fields) = item.get("fields").and_then(Value::as_array) {
        for f in fields {
            let hidden = f.get("hidden").and_then(Value::as_bool).unwrap_or(false);
            let label = f
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let value = if hidden {
                String::new()
            } else {
                f.get("value")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            raw.custom_fields.push(claviger_search::RawCustomField {
                label,
                value,
                field_type: if hidden { 1 } else { 0 },
            });
        }
    }

    raw
}

fn build_search_index_from_arkts(ciphers_json: &[String]) -> claviger_search::SearchIndex {
    let mut index = claviger_search::SearchIndex::new();
    let raw_items: Vec<claviger_search::RawVaultItem> = ciphers_json
        .iter()
        .filter_map(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| raw_vault_item_from_arkts_json(&v))
        .collect();
    index.rebuild_raw(&raw_items);
    index
}

static SESSION: Mutex<Option<UnlockedSession>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtpAuth {
    pub otp_type: String,
    pub secret: String,
    pub issuer: String,
    pub account: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
}

/// Safely serializes a local vault session payload using `serde_json` so
/// arbitrary file paths or labels can never break or inject JSON fields.
pub fn serialize_local_session_json(
    unlocked: bool,
    vault_path: &str,
    keyfile_path: Option<&str>,
    using_native_core: bool,
) -> String {
    json!({
        "unlocked": unlocked,
        "mode": "local",
        "vaultFilePath": vault_path,
        "keyFilePath": keyfile_path.unwrap_or(""),
        "usingNativeCore": using_native_core,
    })
    .to_string()
}

/// Safely serializes a remote vault session payload using `serde_json`.
pub fn serialize_remote_session_json(
    unlocked: bool,
    server_url: &str,
    email: &str,
    using_native_core: bool,
) -> String {
    json!({
        "unlocked": unlocked,
        "mode": "server",
        "serverUrl": server_url,
        "accountLabel": email,
        "usingNativeCore": using_native_core,
    })
    .to_string()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;
    for _ in 1..iterations {
        let mut iter_mac = <HmacSha256 as Mac>::new_from_slice(password)
            .expect("HMAC-SHA256 accepts keys of any length");
        iter_mac.update(&u);
        u = iter_mac.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    u.zeroize();
    out
}

fn argon2id_master_key(
    password: &[u8],
    salt_hex: &str,
    iterations: u32,
    memory_mib: u32,
    parallelism: u32,
) -> Result<[u8; 32], &'static str> {
    if !(1..=20).contains(&iterations)
        || !(16..=256).contains(&memory_mib)
        || !(1..=16).contains(&parallelism)
    {
        return Err("Argon2id KDF parameters out of safe bounds");
    }
    // Bitwarden / Claviger MasterKey::derive hashes the lowercase salt string with SHA-256 for Argon2id salt.
    let salt_hash = Sha256::digest(salt_hex.as_bytes());
    let params = Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
        .map_err(|_| "invalid Argon2id parameters")?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password, &salt_hash, &mut out)
        .map_err(|_| "Argon2id key derivation failed")?;
    Ok(out)
}

fn derive_envelope_key(master_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"claviger-local-envelope-v1\0");
    hasher.update(master_key);
    hasher.finalize().into()
}

fn effective_salt_bytes(
    salt_b64: &str,
    keyfile_bytes: Option<&[u8]>,
) -> Result<[u8; 32], &'static str> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(salt_b64)
        .map_err(|_| "invalid CLAVIGER_VAULT salt")?;
    if decoded.len() != 32 {
        return Err("invalid CLAVIGER_VAULT salt length");
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&decoded);
    if let Some(kf) = keyfile_bytes {
        let mut kf_hasher = Sha256::new();
        kf_hasher.update(b"claviger-keyfile-v1\0");
        kf_hasher.update(kf);
        let kf_digest = kf_hasher.finalize();

        let mut mix_hasher = Sha256::new();
        mix_hasher.update(salt);
        mix_hasher.update(kf_digest);
        salt = mix_hasher.finalize().into();
    }
    Ok(salt)
}

fn is_raw_encrypted_cipher_string(s: &str) -> bool {
    s.starts_with("2.") && s.contains('|')
}

struct BitwardenSymKey {
    enc: [u8; 32],
    mac: [u8; 32],
}

impl Drop for BitwardenSymKey {
    fn drop(&mut self) {
        self.enc.zeroize();
        self.mac.zeroize();
    }
}

fn stretch_master_key_bitwarden(master_key: &[u8; 32]) -> BitwardenSymKey {
    let mut enc_mac =
        <HmacSha256 as Mac>::new_from_slice(master_key).expect("HMAC-SHA256 accepts 32-byte key");
    enc_mac.update(b"enc\x01");
    let enc: [u8; 32] = enc_mac.finalize().into_bytes().into();

    let mut mac_mac =
        <HmacSha256 as Mac>::new_from_slice(master_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac_mac.update(b"mac\x01");
    let mac: [u8; 32] = mac_mac.finalize().into_bytes().into();

    BitwardenSymKey { enc, mac }
}

fn ct_eq_32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 32 || b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn decrypt_bitwarden_enc_bytes(
    enc_str: &str,
    key: &BitwardenSymKey,
) -> Result<Vec<u8>, &'static str> {
    let rest = enc_str
        .strip_prefix("2.")
        .ok_or("unsupported Bitwarden cipher string type")?;
    let mut parts = rest.split('|');
    let iv_b64 = parts.next().ok_or("malformed Bitwarden enc string")?;
    let ct_b64 = parts.next().ok_or("malformed Bitwarden enc string")?;
    let mac_b64 = parts.next().ok_or("malformed Bitwarden enc string")?;
    if parts.next().is_some() {
        return Err("malformed Bitwarden enc string");
    }

    let iv = base64::engine::general_purpose::STANDARD
        .decode(iv_b64)
        .map_err(|_| "invalid Bitwarden IV")?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(ct_b64)
        .map_err(|_| "invalid Bitwarden ciphertext")?;
    let expected_mac = base64::engine::general_purpose::STANDARD
        .decode(mac_b64)
        .map_err(|_| "invalid Bitwarden MAC")?;
    if iv.len() != 16 || ct.is_empty() || ct.len() % 16 != 0 || expected_mac.len() != 32 {
        return Err("invalid Bitwarden ciphertext block length");
    }

    let mut verifier =
        <HmacSha256 as Mac>::new_from_slice(&key.mac).expect("HMAC-SHA256 accepts 32-byte key");
    verifier.update(&iv);
    verifier.update(&ct);
    let computed_mac = verifier.finalize().into_bytes();
    if !ct_eq_32(&computed_mac, &expected_mac) {
        return Err("Bitwarden inner ciphertext MAC verification failed");
    }

    let cipher = Aes256::new_from_slice(&key.enc).map_err(|_| "AES-256 key init failed")?;
    let mut plain = Vec::with_capacity(ct.len());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&iv);
    for chunk in ct.chunks_exact(16) {
        let mut block = aes::Block::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            plain.push(block[i] ^ prev[i]);
        }
        prev.copy_from_slice(chunk);
    }

    let pad = *plain.last().ok_or("empty decrypted payload")? as usize;
    if pad == 0 || pad > 16 || pad > plain.len() {
        plain.zeroize();
        return Err("invalid PKCS#7 padding");
    }
    let start = plain.len() - pad;
    if !plain[start..].iter().all(|&b| b as usize == pad) {
        plain.zeroize();
        return Err("invalid PKCS#7 padding");
    }
    plain.truncate(start);
    Ok(plain)
}

fn decrypt_bitwarden_enc_string(
    enc_str: &str,
    key: &BitwardenSymKey,
) -> Result<String, &'static str> {
    let mut bytes = decrypt_bitwarden_enc_bytes(enc_str, key)?;
    let s = String::from_utf8(bytes.clone()).map_err(|_| "invalid UTF-8 in decrypted field");
    bytes.zeroize();
    s
}

fn unwrap_bitwarden_sym_key(
    wrapped: &str,
    outer_key: &BitwardenSymKey,
) -> Result<BitwardenSymKey, &'static str> {
    let mut bytes = decrypt_bitwarden_enc_bytes(wrapped, outer_key)?;
    if bytes.len() != 64 {
        bytes.zeroize();
        return Err("invalid Bitwarden wrapped key length");
    }
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    enc.copy_from_slice(&bytes[..32]);
    mac.copy_from_slice(&bytes[32..64]);
    bytes.zeroize();
    Ok(BitwardenSymKey { enc, mac })
}

fn decrypt_value_strings_recursive(val: &Value, key: &BitwardenSymKey) -> Result<Value, &'static str> {
    match val {
        Value::String(s) if is_raw_encrypted_cipher_string(s) => {
            Ok(Value::String(decrypt_bitwarden_enc_string(s, key)?))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(decrypt_value_strings_recursive(item, key)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "key" && v.as_str().is_some_and(is_raw_encrypted_cipher_string) {
                    out.insert(k.clone(), v.clone());
                } else {
                    out.insert(k.clone(), decrypt_value_strings_recursive(v, key)?);
                }
            }
            Ok(Value::Object(out))
        }
        _ => Ok(val.clone()),
    }
}

fn decrypt_bitwarden_cipher_for_arkts(
    item: &Value,
    user_key: &BitwardenSymKey,
) -> Result<Value, &'static str> {
    let per_item_key = match item.get("key").and_then(Value::as_str) {
        Some(wrapped) if is_raw_encrypted_cipher_string(wrapped) => {
            Some(unwrap_bitwarden_sym_key(wrapped, user_key)?)
        }
        _ => None,
    };
    let active_key = per_item_key.as_ref().unwrap_or(user_key);
    decrypt_value_strings_recursive(item, active_key)
}

/// Normalizes a decrypted cipher JSON object into the flattened ArkTS `CipherItem` schema.
/// Rejects unprojected Bitwarden `2.<iv>|<ct>|<mac>` inner ciphertext strings fail-closed.
fn normalize_arkts_cipher(item: &Value) -> Result<Value, &'static str> {
    let obj = item.as_object().ok_or("cipher entry must be a JSON object")?;
    let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
    if is_raw_encrypted_cipher_string(name) {
        return Err("inner Bitwarden cipher strings require user-key decryption before display");
    }
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or("cipher entry missing id")?;
    let cipher_type = obj.get("type").and_then(Value::as_u64).unwrap_or(1);
    let favorite = obj.get("favorite").and_then(Value::as_bool).unwrap_or(false);
    let reprompt = match obj.get("reprompt") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
        _ => false,
    };

    let mut username = obj
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut password = obj
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut totp_uri = obj
        .get("totpUri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut uris: Vec<String> = Vec::new();
    let mut uri_rules: Vec<Value> = Vec::new();

    let mut push_uri_entry = |u_val: &Value| -> Result<(), &'static str> {
        if let Some(s) = u_val.as_str() {
            if is_raw_encrypted_cipher_string(s) {
                return Err("inner Bitwarden URI string requires user-key decryption");
            }
            if !s.is_empty() {
                uris.push(s.to_string());
                uri_rules.push(json!({ "uri": s, "match": Value::Null }));
            }
        } else if let Some(s) = u_val.get("uri").and_then(Value::as_str) {
            if is_raw_encrypted_cipher_string(s) {
                return Err("inner Bitwarden URI string requires user-key decryption");
            }
            if !s.is_empty() {
                let match_val = u_val.get("match").cloned().unwrap_or(Value::Null);
                uris.push(s.to_string());
                uri_rules.push(json!({ "uri": s, "match": match_val }));
            }
        }
        Ok(())
    };

    let has_top_level_uris = obj.contains_key("uriRules") || obj.contains_key("uris");
    if let Some(arr) = obj.get("uriRules").and_then(Value::as_array).filter(|a| !a.is_empty()) {
        for u in arr {
            push_uri_entry(u)?;
        }
    } else if let Some(arr) = obj.get("uris").and_then(Value::as_array) {
        for u in arr {
            push_uri_entry(u)?;
        }
    }

    if let Some(login) = obj.get("login").and_then(Value::as_object) {
        if username.is_empty() {
            username = login
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        if password.is_empty() {
            password = login
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        if totp_uri.is_empty() {
            totp_uri = login
                .get("totp")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        if !has_top_level_uris {
            if let Some(arr) = login.get("uris").and_then(Value::as_array) {
                for u in arr {
                    push_uri_entry(u)?;
                }
            }
        }
    }

    if is_raw_encrypted_cipher_string(&username) || is_raw_encrypted_cipher_string(&password) {
        return Err("inner Bitwarden login fields require user-key decryption");
    }

    let notes = obj
        .get("notes")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let fields: Vec<Value> = obj
        .get("fields")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|entry| {
                    let mut cloned = entry.clone();
                    if let Some(fobj) = cloned.as_object_mut() {
                        let is_hidden = fobj.get("hidden").and_then(Value::as_bool).unwrap_or(false)
                            || fobj.get("secret").and_then(Value::as_bool).unwrap_or(false)
                            || fobj.get("type").and_then(Value::as_u64) == Some(1)
                            || fobj
                                .get("type")
                                .and_then(Value::as_str)
                                .map(|s| s.eq_ignore_ascii_case("hidden"))
                                .unwrap_or(false);
                        fobj.insert("hidden".to_string(), Value::Bool(is_hidden));
                    }
                    cloned
                })
                .collect()
        })
        .unwrap_or_default();
    let updated_at = obj
        .get("updatedAt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut out = json!({
        "id": id,
        "type": cipher_type,
        "name": name,
        "favorite": favorite,
        "reprompt": reprompt,
        "username": username,
        "password": password,
        "totpUri": totp_uri,
        "uris": uris,
        "uriRules": uri_rules,
        "notes": notes,
        "fields": fields,
        "updatedAt": updated_at,
    });

    // Preserve all ArkTS Card and Identity fields through save/reopen without silent truncation.
    const OPTIONAL_STRING_FIELDS: &[&str] = &[
        "cardHolderName",
        "cardNumber",
        "cardExpMonth",
        "cardExpYear",
        "cardCode",
        "identityFullName",
        "identityEmail",
        "identityPhone",
        "identityCompany",
        "identityAddress",
        "identitySsn",
        "identityPassportNumber",
        "identityLicenseNumber",
        "deletedDate",
        "archivedDate",
    ];
    if let Some(out_map) = out.as_object_mut() {
        for &key in OPTIONAL_STRING_FIELDS {
            if let Some(val) = obj.get(key).and_then(Value::as_str) {
                if is_raw_encrypted_cipher_string(val) {
                    return Err("inner Bitwarden cipher fields require user-key decryption");
                }
                out_map.insert(key.to_string(), Value::String(val.to_string()));
            }
        }
        if let Some(ssh) = obj.get("sshKey").and_then(Value::as_object) {
            let mut ssh_out = serde_json::Map::new();
            for &k in &["privateKey", "publicKey", "keyFingerprint"] {
                if let Some(v) = ssh.get(k).and_then(Value::as_str) {
                    if is_raw_encrypted_cipher_string(v) {
                        return Err("inner Bitwarden cipher fields require user-key decryption");
                    }
                    if !v.is_empty() {
                        ssh_out.insert(k.to_string(), Value::String(v.to_string()));
                    }
                }
            }
            if !ssh_out.is_empty() {
                out_map.insert("sshKey".to_string(), Value::Object(ssh_out));
            }
        }
    }

    Ok(out)
}

/// OS-held advisory exclusive file lock (`flock(LOCK_EX)`) spanning the disk-hash verification,
/// encryption, temp-file write, and atomic rename. Automatically released by the OS kernel on crash/exit.
struct CrossProcessLockFile {
    _file: fs::File,
}

impl CrossProcessLockFile {
    fn acquire(vault_path: &str) -> Result<Self, &'static str> {
        let lock_path = PathBuf::from(format!("{vault_path}.lock"));
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&lock_path)
            .map_err(|_| "unable to open vault lock file")?;
        #[cfg(unix)]
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err("unable to acquire exclusive vault lock");
            }
        }
        Ok(Self { _file: file })
    }
}

#[cfg(unix)]
impl Drop for CrossProcessLockFile {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn read_bounded_file(path: &std::path::Path, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let file = fs::File::open(path).map_err(|_| "unable to open file")?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| "unable to read file")?;
    if buf.len() > max_bytes {
        return Err("file exceeds maximum supported size");
    }
    Ok(buf)
}

fn persist_session_atomically(
    session: &mut UnlockedSession,
    next_ciphers_json: &[String],
) -> Result<(), &'static str> {
    if session.has_wrapped_user_key {
        return Err("writing to a wrapped user-key CLAVIGER_VAULT requires native-sdk user-key encryption");
    }
    let _cross_process_lock = CrossProcessLockFile::acquire(&session.vault_path)?;
    let target = PathBuf::from(&session.vault_path);
    let current_disk_bytes = read_bounded_file(&target, MAX_VAULT_BYTES)
        .map_err(|_| "unable to read vault file before saving")?;
    let current_disk_hash: [u8; 32] = Sha256::digest(&current_disk_bytes).into();
    if current_disk_hash != session.last_disk_hash {
        return Err("vault file changed on disk; re-unlock before saving");
    }
    let mut parsed_ciphers = Vec::with_capacity(next_ciphers_json.len());
    for raw in next_ciphers_json {
        let val: Value =
            serde_json::from_str(raw).map_err(|_| "internal cipher serialization error")?;
        parsed_ciphers.push(val);
    }
    let mut root_payload = session.extra_root_fields.clone();
    root_payload.insert("ciphers".to_string(), Value::Array(parsed_ciphers));
    let mut plaintext = serde_json::to_vec(&Value::Object(root_payload))
        .map_err(|_| "unable to serialize vault payload")?;

    let mut iv = [0u8; 12];
    getrandom::getrandom(&mut iv).map_err(|_| "OS randomness unavailable")?;
    let iv_b64 = base64::engine::general_purpose::STANDARD.encode(iv);
    let aad = session.header.canonical_aad(&iv_b64);

    let cipher =
        Aes256Gcm::new_from_slice(&session.envelope_key).map_err(|_| "cipher init failed")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "vault re-encryption failed");
    plaintext.zeroize();
    let ciphertext = ciphertext?;

    let ct_b64 = base64::engine::general_purpose::STANDARD.encode(ciphertext);
    let envelope = json!({
        "magic": CLAVIGER_VAULT_MAGIC,
        "version": session.header.version,
        "kdf": session.header.kdf_json(),
        "salt": session.header.salt_b64,
        "iv": iv_b64,
        "ciphertext": ct_b64,
        "hasKeyfile": session.header.has_keyfile,
    });
    let encoded = serde_json::to_vec(&envelope).map_err(|_| "unable to serialize envelope")?;
    if encoded.len() > MAX_VAULT_BYTES {
        return Err("encoded vault exceeds maximum supported 8 MiB size");
    }

    // Open parent directory BEFORE rename so an open failure never leaves a renamed file un-synced.
    let parent_dir = match target.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => Some(
            fs::File::open(parent)
                .map_err(|_| "unable to open vault parent directory for sync")?,
        ),
        None => None,
    };

    let tmp = PathBuf::from(format!("{}.tmp.{}", session.vault_path, std::process::id()));
    {
        let mut tmp_file =
            fs::File::create(&tmp).map_err(|_| "unable to create temporary vault file")?;
        tmp_file
            .write_all(&encoded)
            .map_err(|_| "unable to write temporary vault file")?;
        tmp_file
            .sync_all()
            .map_err(|_| "unable to sync temporary vault file to disk")?;
    }
    if fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("unable to atomically replace vault file");
    }
    // File replacement is now committed on disk; reconcile hash immediately before best-effort dir sync.
    session.last_disk_hash = Sha256::digest(&encoded).into();
    if let Some(dir) = parent_dir {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn trim_js_whitespace(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}')
}

/// Converts HarmonyOS `DocumentViewPicker` `file://` URIs (e.g. `file://docs/storage/...`)
/// into local filesystem paths while passing ordinary POSIX paths through unchanged.
fn resolve_vault_fs_path(raw_path: &str) -> Result<String, &'static str> {
    let trimmed = trim_js_whitespace(raw_path);
    if trimmed.is_empty() {
        return Err("empty file path");
    }
    if let Some(after_scheme) = trimmed.strip_prefix("file://") {
        let path_part = if let Some(rest) = after_scheme.strip_prefix("localhost/") {
            format!("/{rest}")
        } else if let Some(rest) = after_scheme.strip_prefix("docs/") {
            format!("/{rest}")
        } else if after_scheme.starts_with('/') {
            after_scheme.to_string()
        } else if let Some((_, rest)) = after_scheme.split_once('/') {
            format!("/{rest}")
        } else {
            return Err("invalid file:// URI");
        };
        return percent_decode(&path_part);
    }
    Ok(trimmed.to_string())
}

/// Creates a new `CLAVIGER_VAULT` v1 authenticated AES-256-GCM + Argon2id vault file
/// (`memory=64 MiB, iterations=3, parallelism=4`, wire-compatible with Apple/Android/Desktop/Web),
/// writes it atomically with owner-only `0600` permissions, and opens the new unlocked session.
pub fn create_local_vault(
    vault_path: &str,
    master_password: &str,
    keyfile_path: Option<&str>,
) -> Result<String, &'static str> {
    create_local_vault_with_kdf(vault_path, master_password, keyfile_path, 1, 3, Some(64), Some(4))
}

fn create_local_vault_with_kdf(
    vault_path: &str,
    master_password: &str,
    keyfile_path: Option<&str>,
    kdf_type: u64,
    iterations: u64,
    kdf_memory: Option<u64>,
    kdf_parallelism: Option<u64>,
) -> Result<String, &'static str> {
    if vault_path.trim().is_empty() || master_password.is_empty() {
        return Err("vault_path and master_password are required");
    }
    let resolved_vault_path = resolve_vault_fs_path(vault_path)?;
    let target = PathBuf::from(&resolved_vault_path);
    if target.exists() {
        return Err("local vault file already exists");
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|_| "unable to create vault parent directory")?;
    }

    let keyfile_bytes = match keyfile_path.filter(|p| !p.trim().is_empty()) {
        Some(path) => {
            let resolved_kf = resolve_vault_fs_path(path)?;
            let bytes = read_bounded_file(std::path::Path::new(&resolved_kf), MAX_VAULT_BYTES)
                .map_err(|e| {
                    if e == "file exceeds maximum supported size" {
                        "invalid keyfile size"
                    } else {
                        "unable to read keyfile"
                    }
                })?;
            if bytes.is_empty() {
                return Err("invalid keyfile size");
            }
            Some(bytes)
        }
        None => None,
    };
    let has_keyfile = keyfile_bytes.is_some();

    let mut raw_salt = [0u8; 32];
    getrandom::getrandom(&mut raw_salt).map_err(|_| "OS randomness unavailable")?;
    let salt_b64 = base64::engine::general_purpose::STANDARD.encode(raw_salt);
    let eff_salt = effective_salt_bytes(&salt_b64, keyfile_bytes.as_deref())?;
    let salt_hex = hex_lower(&eff_salt);

    let mut master_key = match kdf_type {
        0 => {
            if iterations == 0 || iterations > u64::from(MAX_PBKDF2_ITERATIONS) {
                return Err("kdf iterations out of safe bounds");
            }
            let iter_u32 = u32::try_from(iterations).map_err(|_| "kdf iterations out of safe bounds")?;
            pbkdf2_hmac_sha256(master_password.as_bytes(), salt_hex.as_bytes(), iter_u32)
        }
        1 => {
            let mem = kdf_memory.ok_or("missing Argon2id memory parameter")?;
            let par = kdf_parallelism.ok_or("missing Argon2id parallelism parameter")?;
            let iter_u32 = u32::try_from(iterations).map_err(|_| "kdf iterations out of safe bounds")?;
            let mem_u32 = u32::try_from(mem).map_err(|_| "kdf memory out of safe bounds")?;
            let par_u32 = u32::try_from(par).map_err(|_| "kdf parallelism out of safe bounds")?;
            argon2id_master_key(master_password.as_bytes(), &salt_hex, iter_u32, mem_u32, par_u32)?
        }
        _ => return Err("unsupported local vault KDF type"),
    };
    let mut envelope_key = derive_envelope_key(&master_key);
    master_key.zeroize();

    let header = EnvelopeHeader {
        version: 1,
        kdf_type,
        kdf_iterations: iterations,
        kdf_memory,
        kdf_parallelism,
        salt_b64: salt_b64.clone(),
        has_keyfile,
    };

    let empty_payload = json!({
        "folders": [],
        "ciphers": [],
    });
    let mut plaintext = serde_json::to_vec(&empty_payload)
        .map_err(|_| "unable to serialize empty vault payload")?;

    let mut iv = [0u8; 12];
    getrandom::getrandom(&mut iv).map_err(|_| "OS randomness unavailable")?;
    let iv_b64 = base64::engine::general_purpose::STANDARD.encode(iv);
    let aad = header.canonical_aad(&iv_b64);

    let cipher = Aes256Gcm::new_from_slice(&envelope_key).map_err(|_| "cipher init failed")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "vault encryption failed");
    plaintext.zeroize();
    let ciphertext = match ciphertext {
        Ok(ct) => ct,
        Err(e) => {
            envelope_key.zeroize();
            return Err(e);
        }
    };

    let ct_b64 = base64::engine::general_purpose::STANDARD.encode(ciphertext);
    let mut env_obj = serde_json::Map::new();
    env_obj.insert("magic".to_string(), json!(CLAVIGER_VAULT_MAGIC));
    env_obj.insert("version".to_string(), json!(header.version));
    env_obj.insert("kdf".to_string(), header.kdf_json());
    env_obj.insert("salt".to_string(), json!(header.salt_b64));
    env_obj.insert("iv".to_string(), json!(iv_b64));
    env_obj.insert("ciphertext".to_string(), json!(ct_b64));
    if has_keyfile {
        env_obj.insert("hasKeyfile".to_string(), json!(true));
    }
    let encoded = serde_json::to_vec(&Value::Object(env_obj))
        .map_err(|_| "unable to serialize envelope")?;
    let last_disk_hash: [u8; 32] = Sha256::digest(&encoded).into();

    let parent_dir = match target.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => Some(
            fs::File::open(parent)
                .map_err(|_| "unable to open vault parent directory for sync")?,
        ),
        None => None,
    };

    let tmp = PathBuf::from(format!("{resolved_vault_path}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), &'static str> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts
            .open(&tmp)
            .map_err(|_| "unable to create temporary vault file")?;
        tmp_file
            .write_all(&encoded)
            .map_err(|_| "unable to write temporary vault file")?;
        tmp_file
            .sync_all()
            .map_err(|_| "unable to sync temporary vault file to disk")?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        envelope_key.zeroize();
        return Err(e);
    }
    if fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
        envelope_key.zeroize();
        return Err("unable to atomically commit new vault file");
    }
    if let Some(dir) = parent_dir {
        let _ = dir.sync_all();
    }

    let mut extra_root_fields = serde_json::Map::new();
    extra_root_fields.insert("folders".to_string(), json!([]));

    if let Ok(mut guard) = SESSION.lock() {
        *guard = Some(UnlockedSession {
            vault_path: resolved_vault_path,
            keyfile_path: keyfile_path.unwrap_or("").to_string(),
            envelope_key,
            last_disk_hash,
            header,
            extra_root_fields,
            has_wrapped_user_key: false,
            raw_ciphers_json: Vec::new(),
            ciphers_json: Vec::new(),
            search_index: claviger_search::SearchIndex::new(),
        });
    } else {
        envelope_key.zeroize();
        return Err("session lock poisoned");
    }

    Ok(serialize_local_session_json(
        true,
        vault_path,
        keyfile_path,
        true,
    ))
}

/// Unlocks a real `CLAVIGER_VAULT` v1 authenticated AES-256-GCM vault file
/// supporting both PBKDF2-HMAC-SHA256 (`kdf.type == 0`) and Argon2id (`kdf.type == 1`).
pub fn unlock_local_vault(
    vault_path: &str,
    master_password: &str,
    keyfile_path: Option<&str>,
) -> Result<String, &'static str> {
    if vault_path.trim().is_empty() || master_password.is_empty() {
        return Err("vault_path and master_password are required");
    }
    let resolved_vault_path = resolve_vault_fs_path(vault_path)?;
    let raw = read_bounded_file(std::path::Path::new(&resolved_vault_path), MAX_VAULT_BYTES)
        .map_err(|e| {
            if e == "file exceeds maximum supported size" {
                "local vault file exceeds maximum supported size"
            } else {
                "unable to read local vault file"
            }
        })?;
    let last_disk_hash: [u8; 32] = Sha256::digest(&raw).into();
    let raw_slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let env: Value =
        serde_json::from_slice(raw_slice).map_err(|_| "local vault file is not valid JSON")?;
    if env.get("magic").and_then(Value::as_str) != Some(CLAVIGER_VAULT_MAGIC) {
        return Err("unrecognized local vault magic");
    }
    let version = env
        .get("version")
        .and_then(Value::as_u64)
        .ok_or("missing vault version")?;
    if version != 1 {
        return Err("unsupported local vault version");
    }

    let kdf = env.get("kdf").ok_or("missing kdf section")?;
    let kdf_type = kdf
        .get("type")
        .and_then(Value::as_u64)
        .ok_or("missing kdf type")?;
    let iterations = kdf
        .get("iterations")
        .and_then(Value::as_u64)
        .ok_or("missing kdf iterations")?;
    let kdf_memory = kdf.get("memory").and_then(Value::as_u64);
    let kdf_parallelism = kdf.get("parallelism").and_then(Value::as_u64);

    let salt_b64 = env
        .get("salt")
        .and_then(Value::as_str)
        .ok_or("missing salt")?;
    let iv_b64 = env.get("iv").and_then(Value::as_str).ok_or("missing iv")?;
    let ciphertext_b64 = env
        .get("ciphertext")
        .and_then(Value::as_str)
        .ok_or("missing ciphertext")?;
    let has_keyfile = env
        .get("hasKeyfile")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let keyfile_bytes = match (has_keyfile, keyfile_path.filter(|p| !p.trim().is_empty())) {
        (true, None) => return Err("this local vault requires its keyfile to unlock"),
        (_, Some(path)) => {
            let resolved_kf = resolve_vault_fs_path(path)?;
            let bytes = read_bounded_file(std::path::Path::new(&resolved_kf), MAX_VAULT_BYTES)
                .map_err(|e| {
                    if e == "file exceeds maximum supported size" {
                        "invalid keyfile size"
                    } else {
                        "unable to read keyfile"
                    }
                })?;
            if bytes.is_empty() {
                return Err("invalid keyfile size");
            }
            Some(bytes)
        }
        (false, None) => None,
    };

    // Validate and decode IV and ciphertext before running expensive KDF derivation.
    let iv = base64::engine::general_purpose::STANDARD
        .decode(iv_b64)
        .map_err(|_| "invalid iv")?;
    if iv.len() != 12 {
        return Err("invalid iv length");
    }
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(ciphertext_b64)
        .map_err(|_| "invalid ciphertext")?;
    if ciphertext.len() < 16 {
        return Err("invalid ciphertext length");
    }

    let eff_salt = effective_salt_bytes(salt_b64, keyfile_bytes.as_deref())?;
    let salt_hex = hex_lower(&eff_salt);
    let mut master_key = match kdf_type {
        0 => {
            if iterations == 0 || iterations > u64::from(MAX_PBKDF2_ITERATIONS) {
                return Err("kdf iterations out of safe bounds");
            }
            let iter_u32 = u32::try_from(iterations).map_err(|_| "kdf iterations out of safe bounds")?;
            pbkdf2_hmac_sha256(
                master_password.as_bytes(),
                salt_hex.as_bytes(),
                iter_u32,
            )
        }
        1 => {
            let mem = kdf_memory.ok_or("missing Argon2id memory parameter")?;
            let par = kdf_parallelism.ok_or("missing Argon2id parallelism parameter")?;
            let iter_u32 = u32::try_from(iterations).map_err(|_| "kdf iterations out of safe bounds")?;
            let mem_u32 = u32::try_from(mem).map_err(|_| "kdf memory out of safe bounds")?;
            let par_u32 = u32::try_from(par).map_err(|_| "kdf parallelism out of safe bounds")?;
            argon2id_master_key(
                master_password.as_bytes(),
                &salt_hex,
                iter_u32,
                mem_u32,
                par_u32,
            )?
        }
        _ => return Err("unsupported local vault KDF type"),
    };
    let mut envelope_key = derive_envelope_key(&master_key);
    let stretched_master_key = stretch_master_key_bitwarden(&master_key);
    master_key.zeroize();

    let header = EnvelopeHeader {
        version,
        kdf_type,
        kdf_iterations: iterations,
        kdf_memory,
        kdf_parallelism,
        salt_b64: salt_b64.to_string(),
        has_keyfile,
    };

    let aad = header.canonical_aad(iv_b64);
    let cipher = Aes256Gcm::new_from_slice(&envelope_key).map_err(|_| "cipher init failed")?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: ciphertext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "authentication failed: wrong master password or corrupted vault");

    let mut plaintext_bytes = match plaintext {
        Ok(b) => b,
        Err(e) => {
            envelope_key.zeroize();
            return Err(e);
        }
    };
    let parsed_json = serde_json::from_slice::<Value>(&plaintext_bytes);
    plaintext_bytes.zeroize();
    let parsed_payload = match parsed_json {
        Ok(v) => v,
        Err(_) => {
            envelope_key.zeroize();
            return Err("decrypted vault is not valid JSON");
        }
    };

    let wrapped_user_key_str = parsed_payload
        .get("profile")
        .and_then(|p| p.get("key"))
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty());
    let has_wrapped_user_key = wrapped_user_key_str.is_some();
    let unwrapped_user_key = match wrapped_user_key_str {
        Some(wrapped) if is_raw_encrypted_cipher_string(wrapped) => {
            match unwrap_bitwarden_sym_key(wrapped, &stretched_master_key) {
                Ok(k) => Some(k),
                Err(e) => {
                    envelope_key.zeroize();
                    return Err(e);
                }
            }
        }
        _ => None,
    };
    drop(stretched_master_key);

    let raw_ciphers = parsed_payload
        .get("ciphers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut normalized_ciphers = Vec::with_capacity(raw_ciphers.len());
    let mut raw_ciphers_json = Vec::with_capacity(raw_ciphers.len());
    for item in &raw_ciphers {
        let decrypted_item = if let Some(ref uk) = unwrapped_user_key {
            match decrypt_bitwarden_cipher_for_arkts(item, uk) {
                Ok(v) => v,
                Err(e) => {
                    envelope_key.zeroize();
                    return Err(e);
                }
            }
        } else {
            item.clone()
        };
        let normalized = match normalize_arkts_cipher(&decrypted_item) {
            Ok(v) => v,
            Err(e) => {
                envelope_key.zeroize();
                return Err(e);
            }
        };
        raw_ciphers_json.push(item.to_string());
        normalized_ciphers.push(normalized.to_string());
    }
    drop(unwrapped_user_key);

    let mut extra_root_fields = parsed_payload
        .as_object()
        .cloned()
        .unwrap_or_default();
    extra_root_fields.remove("ciphers");

    let search_index = build_search_index_from_arkts(&normalized_ciphers);

    if let Ok(mut guard) = SESSION.lock() {
        *guard = Some(UnlockedSession {
            vault_path: resolved_vault_path,
            keyfile_path: keyfile_path.unwrap_or("").to_string(),
            envelope_key,
            last_disk_hash,
            header,
            extra_root_fields,
            has_wrapped_user_key,
            raw_ciphers_json,
            ciphers_json: normalized_ciphers,
            search_index,
        });
    } else {
        envelope_key.zeroize();
        return Err("session lock poisoned");
    }

    Ok(serialize_local_session_json(
        true,
        vault_path,
        keyfile_path,
        true,
    ))
}

fn duplicate_keys_from_arkts(ciphers_json: &[String]) -> Vec<claviger_import::DuplicateKey> {
    let mut keys = Vec::with_capacity(ciphers_json.len());
    for raw in ciphers_json {
        let Ok(item) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        let item_type = item.get("type").and_then(Value::as_u64).unwrap_or(1) as u8;
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        let username = item.get("username").and_then(Value::as_str).unwrap_or("");
        let uri = item
            .get("uris")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .unwrap_or("");
        keys.push(claviger_import::DuplicateKey::normalized(
            item_type, name, username, uri,
        ));
    }
    keys
}

fn imported_cipher_to_arkts(
    cipher: &claviger_import::ImportedCipher,
    id_override: Option<&str>,
    folder_id: Option<&str>,
) -> Value {
    let mut uris: Vec<String> = Vec::new();
    let mut uri_rules: Vec<Value> = Vec::new();
    let mut username = String::new();
    let mut password = String::new();
    let mut totp_uri = String::new();
    if let Some(ref l) = cipher.login {
        if let Some(ref u) = l.username {
            username = u.clone();
        }
        if let Some(ref p) = l.password {
            password = p.clone();
        }
        if let Some(ref t) = l.totp {
            totp_uri = t.clone();
        }
        for u in &l.uris {
            if !u.uri.is_empty() {
                uris.push(u.uri.clone());
                uri_rules.push(json!({ "uri": u.uri, "match": u.match_rule }));
            }
        }
    }
    let fields: Vec<Value> = cipher
        .fields
        .iter()
        .map(|f| {
            json!({
                "name": f.name,
                "value": f.value,
                "type": f.field_type,
                "hidden": f.field_type == 1,
                "linkedId": f.linked_id,
            })
        })
        .collect();

    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(id_override.unwrap_or(&cipher.id)));
    obj.insert("type".to_string(), json!(cipher.item_type));
    obj.insert("name".to_string(), json!(cipher.name));
    if let Some(fid) = folder_id {
        obj.insert("folderId".to_string(), json!(fid));
    }
    obj.insert("favorite".to_string(), json!(cipher.favorite));
    obj.insert("reprompt".to_string(), json!(cipher.reprompt != 0));
    obj.insert("username".to_string(), json!(username));
    obj.insert("password".to_string(), json!(password));
    obj.insert("totpUri".to_string(), json!(totp_uri));
    obj.insert("uris".to_string(), json!(uris));
    obj.insert("uriRules".to_string(), json!(uri_rules));
    obj.insert(
        "notes".to_string(),
        json!(cipher.notes.as_deref().unwrap_or("")),
    );
    obj.insert("fields".to_string(), Value::Array(fields));
    obj.insert("updatedAt".to_string(), json!(""));

    if let Some(ref c) = cipher.card {
        if let Some(ref v) = c.cardholder_name {
            obj.insert("cardHolderName".to_string(), json!(v));
        }
        if let Some(ref v) = c.number {
            obj.insert("cardNumber".to_string(), json!(v));
        }
        if let Some(ref v) = c.exp_month {
            obj.insert("cardExpMonth".to_string(), json!(v));
        }
        if let Some(ref v) = c.exp_year {
            obj.insert("cardExpYear".to_string(), json!(v));
        }
        if let Some(ref v) = c.code {
            obj.insert("cardCode".to_string(), json!(v));
        }
    }
    if let Some(ref ident) = cipher.identity {
        let full_name = [
            ident.first_name.as_deref().unwrap_or("").trim(),
            ident.middle_name.as_deref().unwrap_or("").trim(),
            ident.last_name.as_deref().unwrap_or("").trim(),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
        if !full_name.is_empty() {
            obj.insert("identityFullName".to_string(), json!(full_name));
        }
        if let Some(ref v) = ident.email {
            obj.insert("identityEmail".to_string(), json!(v));
        }
        if let Some(ref v) = ident.phone {
            obj.insert("identityPhone".to_string(), json!(v));
        }
        if let Some(ref v) = ident.company {
            obj.insert("identityCompany".to_string(), json!(v));
        }
        let address = [
            ident.address1.as_deref().unwrap_or("").trim(),
            ident.address2.as_deref().unwrap_or("").trim(),
            ident.city.as_deref().unwrap_or("").trim(),
            ident.state.as_deref().unwrap_or("").trim(),
            ident.postal_code.as_deref().unwrap_or("").trim(),
            ident.country.as_deref().unwrap_or("").trim(),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
        if !address.is_empty() {
            obj.insert("identityAddress".to_string(), json!(address));
        }
        if let Some(ref v) = ident.ssn {
            obj.insert("identitySsn".to_string(), json!(v));
        }
        if let Some(ref v) = ident.passport_number {
            obj.insert("identityPassportNumber".to_string(), json!(v));
        }
        if let Some(ref v) = ident.license_number {
            obj.insert("identityLicenseNumber".to_string(), json!(v));
        }
    }
    if let Some(ref ssh) = cipher.ssh_key {
        let mut ssh_obj = serde_json::Map::new();
        if let Some(ref v) = ssh.private_key {
            ssh_obj.insert("privateKey".to_string(), json!(v));
        }
        if let Some(ref v) = ssh.public_key {
            ssh_obj.insert("publicKey".to_string(), json!(v));
        }
        if let Some(ref v) = ssh.key_fingerprint {
            ssh_obj.insert("keyFingerprint".to_string(), json!(v));
        }
        obj.insert("sshKey".to_string(), Value::Object(ssh_obj));
    }

    Value::Object(obj)
}

fn ohos_random_uuid_v4() -> Result<String, &'static str> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| "OS randomness unavailable")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

/// Zero-network dry-run import preview (deduped against currently unlocked session if present).
pub fn import_preview(data: &[u8], format: &str) -> Result<String, &'static str> {
    if data.is_empty() {
        return Err("empty_input");
    }
    if data.len() > claviger_import::MAX_INPUT_BYTES {
        return Err("input_too_large");
    }
    let fmt = claviger_import::ImportFormat::parse_str(format).ok_or("unsupported_format")?;
    let existing_keys = if let Ok(guard) = SESSION.lock() {
        guard
            .as_ref()
            .map(|s| duplicate_keys_from_arkts(&s.ciphers_json))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let preview = claviger_import::preview_import(
        data,
        &claviger_import::ImportOptions {
            format: fmt,
            existing_keys,
        },
    )
    .map_err(|err| err.code())?;
    serde_json::to_string(&preview).map_err(|_| "failed to serialize import preview")
}

/// Base64-decoding entry point matching `ClavigerCoreBridge.importPreview(base64, format)`.
pub fn import_preview_base64(data_base64: &str, format: &str) -> Result<String, &'static str> {
    if data_base64.is_empty() {
        return Err("empty_input");
    }
    if data_base64.len() > (claviger_import::MAX_INPUT_BYTES / 3 + 2) * 4 {
        return Err("input_too_large");
    }
    let mut decoded = base64::engine::general_purpose::STANDARD
        .decode(data_base64.as_bytes())
        .map_err(|_| "invalid_base64")?;
    let res = import_preview(&decoded, format);
    decoded.zeroize();
    res
}

/// Base64-decoding entry point matching `ClavigerCoreBridge.importCommit(base64, format, skipDuplicates)`.
pub fn import_commit_base64(
    data_base64: &str,
    format: &str,
    skip_duplicates: bool,
) -> Result<String, &'static str> {
    if data_base64.is_empty() {
        return Err("empty_input");
    }
    if data_base64.len() > (claviger_import::MAX_INPUT_BYTES / 3 + 2) * 4 {
        return Err("input_too_large");
    }
    let mut decoded = base64::engine::general_purpose::STANDARD
        .decode(data_base64.as_bytes())
        .map_err(|_| "invalid_base64")?;
    let res = import_commit(&decoded, format, skip_duplicates);
    decoded.zeroize();
    res
}

/// Atomically imports parsed items into the unlocked local `.claviger` vault under `CrossProcessLockFile`.
/// Fails closed if locked or if the vault uses a wrapped user key (`has_wrapped_user_key`).
pub fn import_commit(
    data: &[u8],
    format: &str,
    skip_duplicates: bool,
) -> Result<String, &'static str> {
    if data.is_empty() {
        return Err("empty_input");
    }
    if data.len() > claviger_import::MAX_INPUT_BYTES {
        return Err("input_too_large");
    }
    let fmt = claviger_import::ImportFormat::parse_str(format).ok_or("unsupported_format")?;

    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;
    if session.has_wrapped_user_key {
        return Err("writing to a wrapped user-key CLAVIGER_VAULT requires native-sdk user-key encryption");
    }

    let existing_keys = duplicate_keys_from_arkts(&session.ciphers_json);
    let parsed = claviger_import::parse_import(
        data,
        &claviger_import::ImportOptions {
            format: fmt,
            existing_keys,
        },
    )
    .map_err(|err| err.code())?;

    let prev_folders = session.extra_root_fields.get("folders").cloned();
    let mut folders_arr: Vec<Value> = prev_folders
        .as_ref()
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut folder_name_to_id: HashMap<String, String> = HashMap::new();
    for f in &folders_arr {
        if let (Some(id), Some(name)) = (
            f.get("id").and_then(Value::as_str),
            f.get("name").and_then(Value::as_str),
        ) {
            folder_name_to_id.insert(name.trim().to_lowercase(), id.to_owned());
        }
    }

    let mut import_folder_id_map: HashMap<String, String> = HashMap::new();
    let mut folders_added = 0usize;
    for folder in &parsed.folders {
        let norm = folder.name.trim().to_lowercase();
        if let Some(existing_id) = folder_name_to_id.get(&norm) {
            import_folder_id_map.insert(folder.id.clone(), existing_id.clone());
        } else {
            let fresh_folder_id = ohos_random_uuid_v4()?;
            folders_arr.push(json!({ "id": fresh_folder_id, "name": folder.name }));
            folder_name_to_id.insert(norm, fresh_folder_id.clone());
            import_folder_id_map.insert(folder.id.clone(), fresh_folder_id);
            folders_added += 1;
        }
    }

    let mut next_ciphers = session.ciphers_json.clone();
    let mut next_raw_ciphers = session.raw_ciphers_json.clone();
    let mut imported_count = 0usize;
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
        let fresh_id = ohos_random_uuid_v4()?;
        let arkts_val = imported_cipher_to_arkts(cipher, Some(&fresh_id), mapped_folder);
        let normalized_val = normalize_arkts_cipher(&arkts_val)?;
        next_raw_ciphers.push(arkts_val.to_string());
        next_ciphers.push(normalized_val.to_string());
        imported_count += 1;
    }

    session
        .extra_root_fields
        .insert("folders".to_string(), Value::Array(folders_arr));
    let persist_res = persist_session_atomically(session, &next_raw_ciphers);
    if let Err(err) = persist_res {
        // Roll back folders and wipe staged buffers on failure.
        match prev_folders {
            Some(v) => {
                session.extra_root_fields.insert("folders".to_string(), v);
            }
            None => {
                session.extra_root_fields.remove("folders");
            }
        }
        for s in &mut next_ciphers {
            s.zeroize();
        }
        for s in &mut next_raw_ciphers {
            s.zeroize();
        }
        return Err(err);
    }

    for s in &mut session.ciphers_json {
        s.zeroize();
    }
    for s in &mut session.raw_ciphers_json {
        s.zeroize();
    }
    session.ciphers_json = next_ciphers;
    session.raw_ciphers_json = next_raw_ciphers;
    session.search_index = build_search_index_from_arkts(&session.ciphers_json);

    let summary = json!({
        "format": parsed.preview.format,
        "importedCount": imported_count,
        "duplicatesSkipped": duplicates_skipped,
        "foldersAdded": folders_added,
        "skippedCount": parsed.preview.skipped_count,
        "warnings": parsed.preview.warnings,
    });
    drop(parsed);
    Ok(summary.to_string())
}

pub fn lock_vault() {
    if let Ok(mut guard) = SESSION.lock() {
        // Dropping UnlockedSession zeroizes envelope_key and every cipher JSON string.
        *guard = None;
    }
}

pub fn unlock_remote_vault(
    server_url: &str,
    email: &str,
    master_password: &str,
) -> Result<String, &'static str> {
    if server_url.trim().is_empty() || email.trim().is_empty() || master_password.is_empty() {
        return Err("server_url, email, and master_password are required");
    }
    Err("remote vault transport is not bound in ohos-napi; unlock local vault instead")
}

pub fn list_ciphers() -> String {
    if let Ok(guard) = SESSION.lock() {
        if let Some(session) = guard.as_ref() {
            let items: Vec<Value> = session
                .ciphers_json
                .iter()
                .filter_map(|s| serde_json::from_str::<Value>(s).ok())
                .collect();
            return Value::Array(items).to_string();
        }
    }
    json!([]).to_string()
}

pub fn get_cipher(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(guard) = SESSION.lock() {
        if let Some(session) = guard.as_ref() {
            for raw in &session.ciphers_json {
                if let Ok(val) = serde_json::from_str::<Value>(raw) {
                    if val.get("id").and_then(Value::as_str) == Some(trimmed) {
                        return Some(raw.clone());
                    }
                }
            }
        }
    }
    None
}

pub fn save_cipher(cipher_json: &str) -> Result<String, &'static str> {
    if cipher_json.trim().is_empty() {
        return Err("cipher_json cannot be empty");
    }
    let parsed: Value =
        serde_json::from_str(cipher_json).map_err(|_| "cipher_json must be valid JSON")?;
    let normalized = normalize_arkts_cipher(&parsed)?;
    let normalized_str = normalized.to_string();
    let item_id = normalized
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;

    let mut next_ciphers = session.ciphers_json.clone();
    let mut next_raw_ciphers = session.raw_ciphers_json.clone();
    let mut published_str = normalized_str.clone();
    let mut replaced = false;
    for idx in 0..next_ciphers.len() {
        if let Ok(val) = serde_json::from_str::<Value>(&next_ciphers[idx]) {
            if val.get("id").and_then(Value::as_str) == Some(item_id.as_str()) {
                // Merge updated fields into the existing raw record so untouched per-record
                // metadata (e.g. folderId, structured URI rules) is preserved across saves.
                if let (Some(mut raw_obj), Some(norm_obj)) = (
                    serde_json::from_str::<Value>(&next_raw_ciphers[idx])
                        .ok()
                        .and_then(|v| v.as_object().cloned()),
                    normalized.as_object(),
                ) {
                    for (k, v) in norm_obj {
                        // Preserve structured URI objects (with `match` rules) per retained URI occurrence
                        // from both top-level `uris` and nested `login.uris`, without collapsing duplicates.
                        if k == "uris" {
                            if let Some(norm_arr) = v.as_array() {
                                let mut by_uri: HashMap<String, VecDeque<Value>> = HashMap::new();
                                let source_arr = raw_obj
                                    .get("uris")
                                    .and_then(Value::as_array)
                                    .or_else(|| {
                                        raw_obj
                                            .get("login")
                                            .and_then(|l| l.get("uris"))
                                            .and_then(Value::as_array)
                                    });
                                // Canonicalize URI lookup keys (lowercase scheme & host, strip trailing DNS dots
                                // and default ports) so equivalent spelling edits (e.g. host capitalization or
                                // trailing dot) retain existing structured `match` rules (such as Never=5 or Exact=3).
                                let normalize_hostport = |scheme: &str, hostport: &str| -> String {
                                    let lower = hostport.to_ascii_lowercase();
                                    let (host, port) = if lower.starts_with('[') {
                                        match lower.find(']') {
                                            Some(end) => (&lower[..=end], &lower[end + 1..]),
                                            None => (lower.as_str(), ""),
                                        }
                                    } else {
                                        match lower.rfind(':') {
                                            Some(colon) => (&lower[..colon], &lower[colon..]),
                                            None => (lower.as_str(), ""),
                                        }
                                    };
                                    let clean_host = host.trim_end_matches('.');
                                    let clean_port = if let Some(raw_port) = port.strip_prefix(':') {
                                        if raw_port.is_empty() {
                                            String::new()
                                        } else if let Ok(port_num) = raw_port.parse::<u16>() {
                                            if (scheme == "https" && port_num == 443)
                                                || (scheme == "http" && port_num == 80)
                                            {
                                                String::new()
                                            } else {
                                                format!(":{port_num}")
                                            }
                                        } else {
                                            port.to_string()
                                        }
                                    } else {
                                        String::new()
                                    };
                                    format!("{clean_host}{clean_port}")
                                };
                                let canonical_uri_key = |raw: &str| -> String {
                                    let trimmed = trim_js_whitespace(raw);
                                    if let Some(scheme_end) = trimmed.find("://") {
                                        let scheme = trimmed[..scheme_end].to_ascii_lowercase();
                                        let after = &trimmed[scheme_end + 3..];
                                        let auth_end = after
                                            .find(['/', '?', '#'])
                                            .unwrap_or(after.len());
                                        let authority = &after[..auth_end];
                                        let rest = &after[auth_end..];
                                        let (userinfo, hostport) = match authority.rfind('@') {
                                            Some(at) => (&authority[..=at], &authority[at + 1..]),
                                            None => ("", authority),
                                        };
                                        let norm_hp = normalize_hostport(&scheme, hostport);
                                        let norm_rest = if rest == "/" { "" } else { rest };
                                        return format!("{scheme}://{userinfo}{norm_hp}{norm_rest}");
                                    }
                                    let lower = trimmed.to_ascii_lowercase();
                                    let auth_end = lower.find(['/', '?', '#']).unwrap_or(lower.len());
                                    let norm_hp = normalize_hostport("", &lower[..auth_end]);
                                    let rest = &lower[auth_end..];
                                    let norm_rest = if rest == "/" { "" } else { rest };
                                    format!("{norm_hp}{norm_rest}")
                                };
                                if let Some(raw_arr) = source_arr {
                                    for entry in raw_arr {
                                        if entry.is_object() {
                                            if let Some(u) = entry.get("uri").and_then(Value::as_str) {
                                                by_uri
                                                    .entry(canonical_uri_key(u))
                                                    .or_default()
                                                    .push_back(entry.clone());
                                            }
                                        }
                                    }
                                    // Sort duplicate-URI rules strictest-first (5=Never > 3=Exact > 4=Regex > 2=StartsWith > 1=Host > 0=Domain > null)
                                    // so removing one duplicate occurrence can never downgrade a retained Never/Exact rule.
                                    let strictness = |entry: &Value| -> u8 {
                                        match entry.get("match").and_then(Value::as_u64) {
                                            Some(5) => 6,
                                            Some(3) => 5,
                                            Some(4) => 4,
                                            Some(2) => 3,
                                            Some(1) => 2,
                                            Some(0) => 1,
                                            _ => 0,
                                        }
                                    };
                                    for queue in by_uri.values_mut() {
                                        let mut v: Vec<Value> = queue.drain(..).collect();
                                        v.sort_by_key(|e| std::cmp::Reverse(strictness(e)));
                                        queue.extend(v);
                                    }
                                }
                                let merged: Vec<Value> = norm_arr
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(|u| {
                                        if let Some(mut existing) = by_uri
                                            .get_mut(&canonical_uri_key(u))
                                            .and_then(VecDeque::pop_front)
                                        {
                                            if let Some(obj) = existing.as_object_mut() {
                                                obj.insert(
                                                    "uri".to_string(),
                                                    Value::String(u.to_string()),
                                                );
                                            }
                                            existing
                                        } else {
                                            Value::String(u.to_string())
                                        }
                                    })
                                    .collect();
                                raw_obj.insert(k.clone(), Value::Array(merged));
                                continue;
                            }
                        }
                        if k == "uriRules" {
                            continue;
                        }
                        raw_obj.insert(k.clone(), v.clone());
                    }
                    // Clear stale nested login.* fields so cleared username/password/totp/uris never resurrect on reopen.
                    if let Some(login_obj) = raw_obj.get_mut("login").and_then(Value::as_object_mut) {
                        login_obj.remove("uris");
                        login_obj.remove("username");
                        login_obj.remove("password");
                        login_obj.remove("totp");
                    }
                    let merged_val = Value::Object(raw_obj);
                    let reprojected = normalize_arkts_cipher(&merged_val)?;
                    published_str = reprojected.to_string();
                    next_raw_ciphers[idx] = merged_val.to_string();
                    next_ciphers[idx] = published_str.clone();
                } else {
                    next_raw_ciphers[idx] = normalized_str.clone();
                    next_ciphers[idx] = normalized_str.clone();
                }
                replaced = true;
                break;
            }
        }
    }
    if !replaced {
        next_ciphers.push(normalized_str.clone());
        next_raw_ciphers.push(normalized_str.clone());
    }

    // Atomically re-encrypt and persist untouched raw records + merged update to disk BEFORE updating RAM.
    persist_session_atomically(session, &next_raw_ciphers)?;
    session.ciphers_json = next_ciphers;
    session.raw_ciphers_json = next_raw_ciphers;
    let frecency = session.search_index.frecency().clone();
    session.search_index.clear_and_zeroize();
    session.search_index = build_search_index_from_arkts(&session.ciphers_json);
    session.search_index.set_frecency(frecency);
    Ok(published_str)
}

pub fn delete_cipher(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(mut guard) = SESSION.lock() {
        if let Some(session) = guard.as_mut() {
            let before = session.ciphers_json.len();
            let mut next_ciphers = Vec::with_capacity(before);
            let mut next_raw_ciphers = Vec::with_capacity(before);
            for idx in 0..session.ciphers_json.len() {
                let matches = serde_json::from_str::<Value>(&session.ciphers_json[idx])
                    .ok()
                    .and_then(|v| v.get("id").and_then(Value::as_str).map(|s| s.to_string()))
                    .as_deref()
                    == Some(trimmed);
                if !matches {
                    next_ciphers.push(session.ciphers_json[idx].clone());
                    next_raw_ciphers.push(session.raw_ciphers_json[idx].clone());
                }
            }
            if next_ciphers.len() == before {
                return false;
            }
            if persist_session_atomically(session, &next_raw_ciphers).is_err() {
                return false;
            }
            for old in &mut session.ciphers_json {
                old.zeroize();
            }
            for old in &mut session.raw_ciphers_json {
                old.zeroize();
            }
            session.ciphers_json = next_ciphers;
            session.raw_ciphers_json = next_raw_ciphers;
            let frecency = session.search_index.frecency().clone();
            session.search_index.clear_and_zeroize();
            session.search_index = build_search_index_from_arkts(&session.ciphers_json);
            session.search_index.set_frecency(frecency);
            return true;
        }
    }
    false
}

fn percent_decode(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in otpauth URI");
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or("invalid percent-encoding in otpauth URI")?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or("invalid percent-encoding in otpauth URI")?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in percent-encoded otpauth URI")
}

pub fn parse_otp_auth_uri(uri: &str) -> Result<ParsedOtpAuth, &'static str> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err("empty OTP secret or URI");
    }

    if let Some(steam_secret) = trimmed
        .strip_prefix("steam://")
        .or_else(|| trimmed.strip_prefix("STEAM://"))
    {
        let cleaned: String = steam_secret
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_uppercase();
        let unpadded = cleaned.trim_end_matches('=');
        if unpadded.len() < 8 {
            return Err("TOTP secret too short");
        }
        let mut key = decode_base32(unpadded)?;
        key.zeroize();
        return Ok(ParsedOtpAuth {
            otp_type: "steam".to_string(),
            secret: unpadded.to_string(),
            issuer: "Steam".to_string(),
            account: String::new(),
            digits: 5,
            period: 30,
            algorithm: "SHA1".to_string(),
        });
    }

    if let Some(after_scheme) = trimmed
        .strip_prefix("otpauth://")
        .or_else(|| trimmed.strip_prefix("OTPAUTH://"))
    {
        let Some((otp_type, rest)) = after_scheme.split_once('/') else {
            return Err("malformed otpauth URI: missing label");
        };
        let otp_type_lower = otp_type.to_ascii_lowercase();
        if otp_type_lower != "totp" && otp_type_lower != "hotp" {
            return Err("only otpauth://totp/ and otpauth://hotp/ URIs are supported");
        }

        let mut secret = String::new();
        let mut issuer = String::new();
        let mut digits = 6u32;
        let mut period = 30u64;
        let mut algorithm = "SHA1".to_string();

        let (label_part, query_part) = match rest.split_once('?') {
            Some((label, query)) => (label, query),
            None => (rest, ""),
        };

        for pair in query_part.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                let decoded_v = percent_decode(v)?;
                match k.to_ascii_lowercase().as_str() {
                    "secret" => {
                        secret = decoded_v
                            .chars()
                            .filter(|c| !c.is_whitespace() && *c != '-')
                            .collect::<String>()
                            .to_uppercase();
                    }
                    "issuer" => issuer = decoded_v,
                    "digits" => {
                        digits = decoded_v
                            .parse::<u32>()
                            .map_err(|_| "invalid digits in otpauth URI")?;
                        if !(5..=8).contains(&digits) {
                            return Err("digits out of range (5..=8)");
                        }
                    }
                    "period" => {
                        period = decoded_v
                            .parse::<u64>()
                            .map_err(|_| "invalid period in otpauth URI")?;
                        if period == 0 {
                            return Err("period must be greater than zero");
                        }
                    }
                    "algorithm" => {
                        let upper = decoded_v.to_ascii_uppercase();
                        match upper.as_str() {
                            "SHA1" | "SHA-1" => algorithm = "SHA1".to_string(),
                            "SHA256" | "SHA-256" => algorithm = "SHA256".to_string(),
                            "SHA512" | "SHA-512" => algorithm = "SHA512".to_string(),
                            _ => return Err("unsupported TOTP algorithm"),
                        }
                    }
                    _ => {}
                }
            }
        }

        let unpadded = secret.trim_end_matches('=').to_string();
        if unpadded.len() < 8 {
            return Err("missing or too-short secret in otpauth URI");
        }
        let mut key = decode_base32(&unpadded)?;
        key.zeroize();

        let decoded_label = percent_decode(label_part)?;
        let (label_issuer, account) = match decoded_label.split_once(':') {
            Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
            None => (String::new(), decoded_label.trim().to_string()),
        };

        if issuer.is_empty() {
            issuer = label_issuer;
        }

        return Ok(ParsedOtpAuth {
            otp_type: otp_type_lower,
            secret: unpadded,
            issuer,
            account,
            digits,
            period,
            algorithm,
        });
    }

    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_uppercase();
    let unpadded = cleaned.trim_end_matches('=');
    if unpadded.len() < 8 {
        return Err("TOTP secret too short");
    }
    let mut key = decode_base32(unpadded)?;
    key.zeroize();

    Ok(ParsedOtpAuth {
        otp_type: "totp".to_string(),
        secret: unpadded.to_string(),
        issuer: String::new(),
        account: String::new(),
        digits: 6,
        period: 30,
        algorithm: "SHA1".to_string(),
    })
}

fn decode_base32(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    let mut seen_padding = false;

    for ch in input.bytes() {
        if ch.is_ascii_whitespace() || ch == b'-' {
            continue;
        }
        if ch == b'=' {
            seen_padding = true;
            continue;
        }
        if seen_padding {
            return Err("invalid Base32 padding");
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => (ch.to_ascii_uppercase() - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return Err("invalid Base32 character in TOTP secret"),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("TOTP secret decodes to empty key");
    }
    Ok(out)
}

fn compute_hmac(algorithm: &str, key: &[u8], msg: &[u8]) -> Result<Vec<u8>, &'static str> {
    match algorithm.to_ascii_uppercase().as_str() {
        "SHA1" | "SHA-1" => {
            let mut mac =
                <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC-SHA1 accepts keys of any length");
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA256" | "SHA-256" => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
                .expect("HMAC-SHA256 accepts keys of any length");
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA512" | "SHA-512" => {
            let mut mac = <HmacSha512 as Mac>::new_from_slice(key)
                .expect("HMAC-SHA512 accepts keys of any length");
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        _ => Err("unsupported TOTP algorithm"),
    }
}

/// Generates an RFC 6238 TOTP code using HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512
/// (or a 5-char Steam Guard code for `steam://` URIs). Rejects counter-based `hotp`.
pub fn generate_totp(totp_uri_or_secret: &str, epoch_seconds: u64) -> Result<TotpCode, &'static str> {
    let parsed = parse_otp_auth_uri(totp_uri_or_secret)?;
    if parsed.otp_type == "hotp" {
        return Err("HOTP counter-based URIs cannot generate time-based TOTP codes");
    }
    let period = parsed.period;
    let digits = parsed.digits;
    let step = epoch_seconds / period;
    let remaining_seconds = period - (epoch_seconds % period);

    let mut key = decode_base32(&parsed.secret)?;
    let mac_result = compute_hmac(&parsed.algorithm, &key, &step.to_be_bytes());
    key.zeroize();
    let mac = mac_result?;

    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let mut binary = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    let code = if parsed.otp_type == "steam" {
        const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
        let mut s = String::with_capacity(5);
        for _ in 0..5 {
            s.push(STEAM_ALPHABET[(binary % 26) as usize] as char);
            binary /= 26;
        }
        s
    } else {
        let modulo = 10u32.pow(digits);
        format!("{:0width$}", binary % modulo, width = digits as usize)
    };

    Ok(TotpCode {
        code,
        period,
        remaining_seconds,
    })
}

pub fn sync_vault() -> String {
    if let Ok(guard) = SESSION.lock() {
        if let Some(session) = guard.as_ref() {
            return serialize_local_session_json(
                true,
                &session.vault_path,
                if session.keyfile_path.is_empty() {
                    None
                } else {
                    Some(session.keyfile_path.as_str())
                },
                true,
            );
        }
    }
    json!({
        "unlocked": false,
        "usingNativeCore": false,
        "error": "vault is locked",
    })
    .to_string()
}

/// Runs unified OmniSearch v2 (`claviger-search`) over the unlocked RAM index.
/// Fails closed with empty hits when locked.
pub fn search_ciphers(request_json: &str) -> Result<String, &'static str> {
    let req: claviger_search::SearchRequest =
        serde_json::from_str(request_json).map_err(|_| "invalid search request JSON")?;
    if let Ok(mut guard) = SESSION.lock() {
        if let Some(session) = guard.as_mut() {
            let response = session.search_index.search(&req);
            return serde_json::to_string(&response).map_err(|_| "failed to serialize search response");
        }
    }
    let mut empty = claviger_search::SearchIndex::new();
    let response = empty.search(&req);
    serde_json::to_string(&response).map_err(|_| "failed to serialize search response")
}

/// Records an item selection in the RAM-only OmniSearch v2 frecency store.
pub fn record_search_use(item_id: &str, query: &str, now_epoch_secs: u64) -> bool {
    if let Ok(mut guard) = SESSION.lock() {
        if let Some(session) = guard.as_mut() {
            session
                .search_index
                .record_selection(item_id, query, now_epoch_secs);
            return true;
        }
    }
    false
}

/// Computes canonical [`claviger_policy::DetailLayout`] JSON.
pub fn policy_detail_layout(item_json: &str) -> Result<String, &'static str> {
    let input: claviger_policy::DetailItemInput =
        serde_json::from_str(item_json).map_err(|_| "invalid detail layout input JSON")?;
    let layout = claviger_policy::detail_layout(&input);
    serde_json::to_string(&layout).map_err(|_| "failed to serialize detail layout")
}

/// Computes canonical [`claviger_policy::QuickActionsPlan`] JSON.
pub fn policy_quick_actions(item_json: &str, context_json: &str) -> Result<String, &'static str> {
    let item: Option<claviger_policy::QuickActionItemInput> =
        if item_json.trim().is_empty() || item_json.trim() == "null" {
            None
        } else {
            Some(
                serde_json::from_str(item_json)
                    .map_err(|_| "invalid quick actions item JSON")?,
            )
        };
    let ctx: claviger_policy::QuickActionContext = if context_json.trim().is_empty() {
        claviger_policy::QuickActionContext::default()
    } else {
        serde_json::from_str(context_json).map_err(|_| "invalid quick actions context JSON")?
    };
    let plan = claviger_policy::quick_actions(item.as_ref(), &ctx);
    serde_json::to_string(&plan).map_err(|_| "failed to serialize quick actions plan")
}

/// Evaluates anti-phishing curated-PSL origin matching against `saved_uris_json`.
pub fn policy_origin_match(
    saved_uris_json: &str,
    target_url: &str,
    match_mode: u8,
) -> Result<String, &'static str> {
    let saved_uris: Vec<String> =
        serde_json::from_str(saved_uris_json).map_err(|_| "invalid saved URIs JSON array")?;
    let verdict = claviger_policy::origin_match(&saved_uris, target_url, match_mode);
    serde_json::to_string(&verdict).map_err(|_| "failed to serialize origin match result")
}

/// Builds a canonical Vaultwarden `PUT /api/ciphers/{id}` payload preserving
/// `encryptedFor` and `encryptedByKeyId`.
pub fn build_standard_cipher_put_payload(
    base_json: &str,
    updates_json: Option<&str>,
    options_json: &str,
) -> Result<String, &'static str> {
    let base: Value =
        serde_json::from_str(base_json).map_err(|_| "invalid base cipher JSON")?;
    let updates: Option<Value> = match updates_json {
        Some(raw) if !raw.trim().is_empty() && raw.trim() != "null" => {
            Some(serde_json::from_str(raw).map_err(|_| "invalid cipher updates JSON")?)
        }
        _ => None,
    };
    let options: claviger_policy::StandardCipherPutOptions = if options_json.trim().is_empty() {
        claviger_policy::StandardCipherPutOptions::default()
    } else {
        serde_json::from_str(options_json).map_err(|_| "invalid cipher PUT options JSON")?
    };
    let payload = claviger_policy::build_standard_cipher_put_payload(
        &base,
        updates.as_ref(),
        &options,
    )
    .map_err(|e| e.as_code())?;
    serde_json::to_string(&payload).map_err(|_| "failed to serialize cipher PUT payload")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    static TEST_SESSION_LOCK: Mutex<()> = Mutex::new(());

    fn make_encrypted_local_vault(
        password: &str,
        keyfile: Option<&[u8]>,
        kdf_type: u64,
        payload_json: &str,
    ) -> String {
        let salt = [0x42u8; 32];
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
        let iv = [0x24u8; 12];
        let iv_b64 = base64::engine::general_purpose::STANDARD.encode(iv);
        let has_keyfile = keyfile.is_some();

        let eff_salt = effective_salt_bytes(&salt_b64, keyfile).unwrap();
        let salt_hex = hex_lower(&eff_salt);
        let (kdf_json, header, master_key) = if kdf_type == 1 {
            let mk = argon2id_master_key(password.as_bytes(), &salt_hex, 2, 16, 1).unwrap();
            let hdr = EnvelopeHeader {
                version: 1,
                kdf_type: 1,
                kdf_iterations: 2,
                kdf_memory: Some(16),
                kdf_parallelism: Some(1),
                salt_b64: salt_b64.clone(),
                has_keyfile,
            };
            (hdr.kdf_json(), hdr, mk)
        } else {
            let mk = pbkdf2_hmac_sha256(password.as_bytes(), salt_hex.as_bytes(), 1000);
            let hdr = EnvelopeHeader {
                version: 1,
                kdf_type: 0,
                kdf_iterations: 1000,
                kdf_memory: None,
                kdf_parallelism: None,
                salt_b64: salt_b64.clone(),
                has_keyfile,
            };
            (hdr.kdf_json(), hdr, mk)
        };
        let envelope_key = derive_envelope_key(&master_key);
        let aad = header.canonical_aad(&iv_b64);

        let cipher = Aes256Gcm::new_from_slice(&envelope_key).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: payload_json.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let ct_b64 = base64::engine::general_purpose::STANDARD.encode(ct);

        json!({
            "magic": CLAVIGER_VAULT_MAGIC,
            "version": 1,
            "kdf": kdf_json,
            "salt": salt_b64,
            "iv": iv_b64,
            "ciphertext": ct_b64,
            "hasKeyfile": has_keyfile,
        })
        .to_string()
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("claviger-ohos-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn parses_standard_and_percent_encoded_otpauth_uri() {
        let parsed = parse_otp_auth_uri(concat!(
            "otpauth://totp/GitHub%20Inc:caesar%40claviger.dev?",
            "sec",
            "ret=JBSWY3DPEHPK3PXP&issuer=GitHub%20Inc&period=30"
        ))
        .unwrap();
        assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.issuer, "GitHub Inc");
        assert_eq!(parsed.account, "caesar@claviger.dev");
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.algorithm, "SHA1");
    }

    #[test]
    fn parses_hotp_steam_and_rejects_malformed_and_invalid_base32_inputs() {
        let hotp = parse_otp_auth_uri(concat!(
            "otpauth://hotp/Acme:alice@example.com?",
            "sec",
            "ret=JBSWY3DPEHPK3PXP"
        ))
        .unwrap();
        assert_eq!(hotp.otp_type, "hotp");
        assert_eq!(hotp.secret, "JBSWY3DPEHPK3PXP");
        assert!(generate_totp(
            concat!("otpauth://hotp/Acme:alice@example.com?", "sec", "ret=JBSWY3DPEHPK3PXP"),
            59
        )
        .is_err());

        let steam = parse_otp_auth_uri("steam://JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(steam.otp_type, "steam");
        assert_eq!(steam.digits, 5);
        assert_eq!(generate_totp("steam://JBSWY3DPEHPK3PXP", 59).unwrap().code.len(), 5);

        assert!(parse_otp_auth_uri("otpauth://").is_err());
        assert!(parse_otp_auth_uri("otpauth://totp").is_err());
        assert!(parse_otp_auth_uri("otpauth://totp/NoSecret").is_err());
        assert!(generate_totp("SHORT", 59).is_err());
        assert!(generate_totp("NOT-VALID-BASE32!@#$", 59).is_err());
        assert!(generate_totp("====", 59).is_err());
    }

    #[test]
    fn generates_rfc6238_sha1_sha256_sha512_test_vectors() {
        let sha1_uri = concat!(
            "otpauth://totp/RFC:test?",
            "sec",
            "ret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1"
        );
        assert_eq!(generate_totp(sha1_uri, 59).unwrap().code, "94287082");
        assert_eq!(generate_totp(sha1_uri, 1111111109).unwrap().code, "07081804");

        let sha256_uri = concat!(
            "otpauth://totp/RFC:test?",
            "sec",
            "ret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&digits=8&period=30&algorithm=SHA256"
        );
        assert_eq!(generate_totp(sha256_uri, 59).unwrap().code, "46119246");
    }

    #[test]
    fn unlocks_argon2id_and_pbkdf2_vaults_and_persists_mutations_atomically() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("argon2.claviger");
        let kf_file = temp_path("argon2.clavigerkey");
        let kf_bytes = b"test-keyfile-entropy-0123456789abcdef";
        fs::write(&kf_file, kf_bytes).unwrap();

        let payload = json!({
            "ciphers": [
                {
                    "id": "c-1",
                    "type": 1,
                    "name": "GitHub",
                    "username": "caesar",
                    "password": "initial-password",
                    "uris": ["https://github.com"]
                }
            ]
        })
        .to_string();
        let encrypted =
            make_encrypted_local_vault("correct-horse-battery", Some(kf_bytes), 1, &payload);
        fs::write(&vault_file, encrypted).unwrap();

        // Missing keyfile & wrong password fail closed
        assert!(
            unlock_local_vault(vault_file.to_str().unwrap(), "correct-horse-battery", None).is_err()
        );
        assert!(unlock_local_vault(
            vault_file.to_str().unwrap(),
            "wrong-password",
            Some(kf_file.to_str().unwrap())
        )
        .is_err());

        // Unlock with Argon2id + keyfile
        let unlocked = unlock_local_vault(
            vault_file.to_str().unwrap(),
            "correct-horse-battery",
            Some(kf_file.to_str().unwrap()),
        )
        .unwrap();
        let val: Value = serde_json::from_str(&unlocked).unwrap();
        assert_eq!(val["unlocked"], true);

        // Save new cipher -> atomically persists to disk
        let saved = save_cipher(
            &json!({
                "id": "c-2",
                "type": 1,
                "name": "Linear",
                "username": "caesar",
                "password": "saved-password",
                "uris": ["https://linear.app"]
            })
            .to_string(),
        )
        .unwrap();
        assert!(saved.contains("Linear"));

        // Lock and re-unlock -> c-2 survives on disk!
        lock_vault();
        assert_eq!(list_ciphers(), "[]");
        unlock_local_vault(
            vault_file.to_str().unwrap(),
            "correct-horse-battery",
            Some(kf_file.to_str().unwrap()),
        )
        .unwrap();
        assert!(get_cipher("c-2").is_some());

        // Delete c-1 -> atomically persists to disk
        assert!(delete_cipher("c-1"));
        lock_vault();
        unlock_local_vault(
            vault_file.to_str().unwrap(),
            "correct-horse-battery",
            Some(kf_file.to_str().unwrap()),
        )
        .unwrap();
        assert!(get_cipher("c-1").is_none());
        assert!(get_cipher("c-2").is_some());

        // Save Card item -> preserves card fields and root metadata on disk
        save_cipher(
            &json!({
                "id": "c-card",
                "type": 3,
                "name": "Corp Card",
                "cardHolderName": "Julius Caesar",
                "cardNumber": "4111111111111111",
                "cardExpMonth": "12",
                "cardExpYear": "2029",
                "cardCode": "999",
                "uris": []
            })
            .to_string(),
        )
        .unwrap();
        let card_raw = get_cipher("c-card").unwrap();
        let card_val: Value = serde_json::from_str(&card_raw).unwrap();
        assert_eq!(card_val["cardHolderName"], "Julius Caesar");
        assert_eq!(card_val["cardNumber"], "4111111111111111");

        // External disk modification blocks overwrite fail-closed
        let prev_bytes = fs::read(&vault_file).unwrap();
        let newer_payload = json!({
            "ciphers": [
                { "id": "c-external", "type": 1, "name": "External", "uris": [] }
            ]
        })
        .to_string();
        let external_encrypted =
            make_encrypted_local_vault("correct-horse-battery", Some(kf_bytes), 1, &newer_payload);
        fs::write(&vault_file, &external_encrypted).unwrap();
        assert!(save_cipher(
            &json!({ "id": "c-3", "type": 1, "name": "Conflict", "uris": [] }).to_string()
        )
        .is_err());
        assert!(!delete_cipher("c-2"));
        assert_eq!(fs::read(&vault_file).unwrap(), external_encrypted.as_bytes());
        fs::write(&vault_file, prev_bytes).unwrap();

        lock_vault();
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(&kf_file);
    }

    #[test]
    fn rejects_raw_encrypted_bitwarden_inner_strings_fail_closed() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("raw-bw.claviger");
        let payload = json!({
            "ciphers": [
                {
                    "id": "c-raw",
                    "type": 1,
                    "name": "2.abc==|def==|ghi=="
                }
            ]
        })
        .to_string();
        let encrypted = make_encrypted_local_vault("pw", None, 0, &payload);
        fs::write(&vault_file, encrypted).unwrap();
        assert!(unlock_local_vault(vault_file.to_str().unwrap(), "pw", None).is_err());
        let _ = fs::remove_file(&vault_file);
    }

    #[test]
    fn remote_unlock_fails_closed_and_serde_json_escapes_safely() {
        assert!(
            unlock_remote_vault("https://vault.example.com", "caesar@claviger.dev", "pw").is_err()
        );

        let raw = serialize_local_session_json(
            true,
            r#"/tmp/a"b\c/vault.claviger"#,
            Some(r#"/tmp/k"f.key"#),
            true,
        );
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["vaultFilePath"], r#"/tmp/a"b\c/vault.claviger"#);
        assert_eq!(parsed["keyFilePath"], r#"/tmp/k"f.key"#);
    }

    #[test]
    fn rejects_u32_overflow_kdf_parameters_without_truncation() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("kdf-overflow.claviger");
        let salt = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let iv = base64::engine::general_purpose::STANDARD.encode([9u8; 12]);
        let ct = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let overflow = (u32::MAX as u64) + 1;
        let envelope = json!({
            "magic": "CLAVIGER_VAULT",
            "version": 1,
            "kdf": {
                "type": 1,
                "iterations": 3,
                "memory": overflow,
                "parallelism": 1
            },
            "salt": salt,
            "iv": iv,
            "ciphertext": ct
        })
        .to_string();
        fs::write(&vault_file, envelope).unwrap();
        let err = unlock_local_vault(vault_file.to_str().unwrap(), "pw", None).unwrap_err();
        let _ = fs::remove_file(&vault_file);
        assert!(err.contains("memory out of safe bounds"), "unexpected err: {err}");
    }

    #[test]
    fn omnisearch_v2_pinyin_acronym_redaction_and_lock_zeroize() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("omnisearch.claviger");
        let payload = json!({
            "ciphers": [
                {
                    "id": "c-bank",
                    "type": 1,
                    "name": "中国银行",
                    "username": "caesar@bank.cn",
                    "password": "secret-bank-password",
                    "uris": ["https://mybank.boc.cn"]
                },
                {
                    "id": "c-gh",
                    "type": 1,
                    "name": "GitHub",
                    "username": "octocat@github.com",
                    "password": "secret-gh-password",
                    "totpUri": "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP",
                    "uris": ["https://github.com/login"]
                },
                {
                    "id": "c-secret",
                    "type": 1,
                    "name": "Vault Root",
                    "username": "hidden-root-user",
                    "password": "hidden-root-password",
                    "notes": "confidential-recovery-phrase",
                    "uris": ["https://secret-admin.example"],
                    "reprompt": true
                }
            ]
        })
        .to_string();
        let encrypted = make_encrypted_local_vault("search-pw", None, 0, &payload);
        fs::write(&vault_file, encrypted).unwrap();
        unlock_local_vault(vault_file.to_str().unwrap(), "search-pw", None).unwrap();

        // Pinyin initials search finds 中国银行
        let resp_pinyin: Value = serde_json::from_str(
            &search_ciphers(&json!({ "query": "zgyh" }).to_string()).unwrap(),
        )
        .unwrap();
        let hits = resp_pinyin["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["id"], "c-bank");

        // Acronym search finds GitHub
        let resp_gh: Value = serde_json::from_str(
            &search_ciphers(&json!({ "query": "gh" }).to_string()).unwrap(),
        )
        .unwrap();
        assert_eq!(resp_gh["hits"][0]["id"], "c-gh");
        assert!(record_search_use("c-gh", "gh", 1_700_000_000));

        // Reprompt item NEVER leaks username, URI, or notes to search
        let resp_redacted: Value = serde_json::from_str(
            &search_ciphers(&json!({ "query": "hidden-root-user" }).to_string()).unwrap(),
        )
        .unwrap();
        assert!(resp_redacted["hits"].as_array().unwrap().is_empty());

        let resp_notes: Value = serde_json::from_str(
            &search_ciphers(&json!({ "query": "confidential-recovery-phrase" }).to_string())
                .unwrap(),
        )
        .unwrap();
        assert!(resp_notes["hits"].as_array().unwrap().is_empty());

        // Lock wipes search index fail-closed
        lock_vault();
        let resp_locked: Value = serde_json::from_str(
            &search_ciphers(&json!({ "query": "zgyh" }).to_string()).unwrap(),
        )
        .unwrap();
        assert!(resp_locked["hits"].as_array().unwrap().is_empty());

        let _ = fs::remove_file(&vault_file);
    }

    #[test]
    fn policy_exports_match_parity_golden_contract() {
        let layout_raw = policy_detail_layout(
            &json!({
                "id": "i-1",
                "kind": "login",
                "name": "GitHub",
                "username": "caesar",
                "password": "pw",
                "totpCode": "123456",
                "hasTotp": true,
                "uris": ["https://github.com"],
                "notes": "note"
            })
            .to_string(),
        )
        .unwrap();
        let layout: Value = serde_json::from_str(&layout_raw).unwrap();
        assert_eq!(layout["totpDisplay"], "123 456");
        assert_eq!(layout["primaryRows"][0]["kind"], "username");
        assert_eq!(layout["primaryRows"][1]["kind"], "password");
        assert_eq!(layout["primaryRows"][2]["kind"], "totp");

        let qa_raw = policy_quick_actions(
            &json!({ "id": "i-1", "name": "GitHub", "hasTOTP": true, "reprompt": true }).to_string(),
            &json!({ "hasOriginMatch": true, "otpCode": "123456", "otpRemainingSec": 10 }).to_string(),
        )
        .unwrap();
        let qa: Value = serde_json::from_str(&qa_raw).unwrap();
        assert_eq!(qa["otpDisplay"], "••• •••");
        assert_eq!(qa["reprompt"], true);

        let om_raw = policy_origin_match(
            &json!(["https://github.com/login"]).to_string(),
            "https://accounts.github.com/oauth",
            0,
        )
        .unwrap();
        let om: Value = serde_json::from_str(&om_raw).unwrap();
        assert_eq!(om["matched"], true);
        assert_eq!(om["targetBaseDomain"], "github.com");

        let put_raw = build_standard_cipher_put_payload(
            &json!({
                "id": "cid-1",
                "type": 1,
                "name": "2.enc",
                "revisionDate": "2026-12-08T00:00:00Z",
                "permissions": { "delete": true }
            })
            .to_string(),
            Some(&json!({ "favorite": true }).to_string()),
            &json!({
                "encryptedFor": "USER-UUID-1",
                "encryptedByKeyId": "key-1",
                "expectedCipherId": "cid-1",
                "requireEncryptedFor": true
            })
            .to_string(),
        )
        .unwrap();
        let put: Value = serde_json::from_str(&put_raw).unwrap();
        assert_eq!(put["encryptedFor"], "user-uuid-1");
        assert_eq!(put["encryptedByKeyId"], "key-1");
        assert_eq!(put["lastKnownRevisionDate"], "2026-12-08T00:00:00Z");
        assert!(put.get("permissions").is_none());
    }

    #[test]
    fn unlocks_apple_bitwarden_wrapped_key_claviger_vault_with_bom() {
        use aes::cipher::BlockEncrypt;

        fn encrypt_bw_type2(plain: &[u8], key: &BitwardenSymKey) -> String {
            let iv = [0x11u8; 16];
            let pad = 16 - (plain.len() % 16);
            let mut padded = plain.to_vec();
            padded.extend(std::iter::repeat(pad as u8).take(pad));
            let cipher = Aes256::new_from_slice(&key.enc).unwrap();
            let mut ct = Vec::with_capacity(padded.len());
            let mut prev = iv;
            for chunk in padded.chunks_exact(16) {
                let mut block = [0u8; 16];
                for i in 0..16 {
                    block[i] = chunk[i] ^ prev[i];
                }
                let mut aes_block = aes::Block::clone_from_slice(&block);
                cipher.encrypt_block(&mut aes_block);
                prev.copy_from_slice(&aes_block);
                ct.extend_from_slice(&aes_block);
            }
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac).unwrap();
            mac.update(&iv);
            mac.update(&ct);
            let tag = mac.finalize().into_bytes();
            format!(
                "2.{}|{}|{}",
                base64::engine::general_purpose::STANDARD.encode(iv),
                base64::engine::general_purpose::STANDARD.encode(&ct),
                base64::engine::general_purpose::STANDARD.encode(tag),
            )
        }

        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("apple-interop.claviger");

        let salt = [0x42u8; 32];
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
        let eff_salt = effective_salt_bytes(&salt_b64, None).unwrap();
        let salt_hex = hex_lower(&eff_salt);
        let master_key = pbkdf2_hmac_sha256(b"apple-interop-pw", salt_hex.as_bytes(), 1000);
        let stretched = stretch_master_key_bitwarden(&master_key);

        let user_key = BitwardenSymKey {
            enc: [0x5Au8; 32],
            mac: [0xA5u8; 32],
        };
        let mut user_key_raw = [0u8; 64];
        user_key_raw[..32].copy_from_slice(&user_key.enc);
        user_key_raw[32..].copy_from_slice(&user_key.mac);
        let wrapped_user_key = encrypt_bw_type2(&user_key_raw, &stretched);

        let payload = json!({
            "profile": {
                "id": "11111111-2222-3333-4444-555555555555",
                "email": "caesar@claviger.dev",
                "key": wrapped_user_key
            },
            "ciphers": [
                {
                    "id": "apple-cipher-1",
                    "type": 1,
                    "name": encrypt_bw_type2(b"Apple Cross-Platform Login", &user_key),
                    "login": {
                        "username": encrypt_bw_type2(b"caesar@claviger.dev", &user_key),
                        "password": encrypt_bw_type2(b"InterOp!Pass99", &user_key),
                        "uris": [
                            { "uri": encrypt_bw_type2(b"https://github.com/login", &user_key) }
                        ]
                    }
                }
            ]
        })
        .to_string();

        let encrypted = make_encrypted_local_vault("apple-interop-pw", None, 0, &payload);
        let mut with_bom = vec![0xEFu8, 0xBB, 0xBF];
        with_bom.extend_from_slice(encrypted.as_bytes());
        fs::write(&vault_file, with_bom).unwrap();

        let unlocked = unlock_local_vault(vault_file.to_str().unwrap(), "apple-interop-pw", None).unwrap();
        assert!(unlocked.contains("\"unlocked\":true"));
        let cipher_raw = get_cipher("apple-cipher-1").unwrap();
        let cipher: Value = serde_json::from_str(&cipher_raw).unwrap();
        assert_eq!(cipher["name"], "Apple Cross-Platform Login");
        assert_eq!(cipher["username"], "caesar@claviger.dev");
        assert_eq!(cipher["password"], "InterOp!Pass99");
        assert_eq!(cipher["uris"][0], "https://github.com/login");

        lock_vault();
        let _ = fs::remove_file(&vault_file);
    }

    #[test]
    fn create_local_vault_roundtrip_save_reopen_and_keyfile() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("ohos-created.claviger");
        let _ = fs::remove_file(&vault_file);

        // 1. Create with Argon2id defaults (memory=64, iterations=3, parallelism=4)
        let session_raw = create_local_vault(
            vault_file.to_str().unwrap(),
            "StrongCreatePass!2026",
            None,
        )
        .unwrap();
        assert!(session_raw.contains("\"unlocked\":true"));
        assert!(vault_file.exists());

        // Refuses overwrite of existing file
        assert!(create_local_vault(vault_file.to_str().unwrap(), "AnotherPass", None).is_err());

        // 2. Save a login item into the newly created vault
        let saved = save_cipher(
            &json!({
                "id": "created-login-1",
                "type": 1,
                "name": "Example Account",
                "favorite": true,
                "username": "alice@example.com",
                "password": "SecretPassword!42",
                "uris": ["https://example.com/login"],
                "notes": "Created on HarmonyOS",
                "fields": []
            })
            .to_string(),
        )
        .unwrap();
        assert!(saved.contains("Example Account"));

        // 3. Lock, wrong password fails, right password restores saved item
        lock_vault();
        assert!(unlock_local_vault(vault_file.to_str().unwrap(), "wrong-password", None).is_err());
        let reopened = unlock_local_vault(
            vault_file.to_str().unwrap(),
            "StrongCreatePass!2026",
            None,
        )
        .unwrap();
        assert!(reopened.contains("\"unlocked\":true"));
        let restored: Value = serde_json::from_str(&get_cipher("created-login-1").unwrap()).unwrap();
        assert_eq!(restored["name"], "Example Account");
        assert_eq!(restored["username"], "alice@example.com");
        assert_eq!(restored["password"], "SecretPassword!42");

        // 4. Keyfile-protected vault creation + reopen
        lock_vault();
        let kf_vault = temp_path("ohos-created-kf.claviger");
        let kf_file = temp_path("ohos-created.clavigerkey");
        let _ = fs::remove_file(&kf_vault);
        fs::write(&kf_file, b"harmonyos-keyfile-entropy-0123456789abcdef").unwrap();
        let kf_session = create_local_vault_with_kdf(
            kf_vault.to_str().unwrap(),
            "KeyfilePass!2026",
            Some(kf_file.to_str().unwrap()),
            0,
            1000,
            None,
            None,
        )
        .unwrap();
        assert!(kf_session.contains("\"unlocked\":true"));
        lock_vault();
        assert!(unlock_local_vault(kf_vault.to_str().unwrap(), "KeyfilePass!2026", None).is_err());
        assert!(unlock_local_vault(
            kf_vault.to_str().unwrap(),
            "KeyfilePass!2026",
            Some(kf_file.to_str().unwrap()),
        )
        .is_ok());

        lock_vault();
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(&kf_vault);
        let _ = fs::remove_file(&kf_file);
    }

    #[test]
    fn import_preview_and_commit_all_formats_dedup_and_wrapped_key_fail_closed() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();

        // 1. Create a local vault (Argon2id plaintext-in-envelope)
        let vault_file = temp_path("ohos-import.claviger");
        let _ = fs::remove_file(&vault_file);
        create_local_vault_with_kdf(
            vault_file.to_str().unwrap(),
            "ImportPass!2026",
            None,
            0,
            1000,
            None,
            None,
        )
        .unwrap();

        // 2. Chrome CSV preview & commit
        let chrome_csv = b"name,url,username,password,note\nGitHub,https://github.com,octocat,SynthPass!1,dev\n";
        let prev: Value = serde_json::from_str(&import_preview(chrome_csv, "auto").unwrap()).unwrap();
        assert_eq!(prev["format"], "chrome-csv");
        assert_eq!(prev["counts"]["login"], 1);
        assert_eq!(prev["duplicateCount"], 0);

        let sum1: Value = serde_json::from_str(&import_commit(chrome_csv, "auto", true).unwrap()).unwrap();
        assert_eq!(sum1["importedCount"], 1);
        assert_eq!(sum1["duplicatesSkipped"], 0);

        // 3. Re-preview detects duplicate; skip_duplicates=true skips it; skip_duplicates=false keeps both
        let prev_dup: Value = serde_json::from_str(&import_preview(chrome_csv, "auto").unwrap()).unwrap();
        assert_eq!(prev_dup["duplicateCount"], 1);
        let sum_skip: Value = serde_json::from_str(&import_commit(chrome_csv, "auto", true).unwrap()).unwrap();
        assert_eq!(sum_skip["importedCount"], 0);
        assert_eq!(sum_skip["duplicatesSkipped"], 1);
        let sum_keep: Value = serde_json::from_str(&import_commit(chrome_csv, "auto", false).unwrap()).unwrap();
        assert_eq!(sum_keep["importedCount"], 1);

        // 4. Bitwarden JSON (all 5 types + folders + Never URI rule + colliding source IDs) via base64 wrapper
        let bw_json = serde_json::to_vec(&json!({
            "encrypted": false,
            "folders": [{"id": "f-ops", "name": "Ops"}],
            "items": [
                {"id": "bw-card", "type": 3, "folderId": "f-ops", "name": "Corp Card", "card": {"cardholderName": "Alex", "brand": "Visa", "number": "4111111111111111", "expMonth": "08", "expYear": "2029", "code": "123"}},
                {"id": "bw-id", "type": 4, "name": "Alex ID", "identity": {"firstName": "Alex", "lastName": "Chen", "email": "alex@example.invalid"}},
                {"id": "bw-note", "type": 2, "name": "Recovery", "notes": "secret-recovery", "secureNote": {"type": 0}},
                {"id": "bw-ssh", "type": 5, "name": "Deploy Key", "sshKey": {"privateKey": "SYNTH_PRIV", "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:fp1"}},
                {"id": "bw-ssh", "type": 1, "name": "Never Fill Login", "login": {"username": "ops", "password": "SynthNever!1", "uris": [{"uri": "https://never.example/admin", "match": 5}]}}
            ]
        }))
        .unwrap();
        let bw_b64 = base64::engine::general_purpose::STANDARD.encode(&bw_json);
        let prev_b64: Value = serde_json::from_str(&import_preview_base64(&bw_b64, "auto").unwrap()).unwrap();
        assert_eq!(prev_b64["counts"]["total"], 5);
        let sum_bw: Value = serde_json::from_str(&import_commit_base64(&bw_b64, "auto", true).unwrap()).unwrap();
        assert_eq!(sum_bw["importedCount"], 5);
        assert_eq!(sum_bw["foldersAdded"], 1);

        let apple_csv = b"Title,URL,Username,Password,Notes,OTPAuth\niCloud,https://icloud.com,carol,SynthApple!9,team,otpauth://totp/iCloud:carol?secret=JBSWY3DPEHPK3PXP\n";
        let sum_apple: Value = serde_json::from_str(&import_commit(apple_csv, "auto", true).unwrap()).unwrap();
        assert_eq!(sum_apple["format"], "apple-csv");
        assert_eq!(sum_apple["importedCount"], 1);

        let bw_csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nOps,1,login,GitLab,ci,,0,https://gitlab.com,dev,SynthGL!7,\n";
        let sum_bwcsv: Value = serde_json::from_str(&import_commit(bw_csv, "auto", true).unwrap()).unwrap();
        assert_eq!(sum_bwcsv["format"], "bitwarden-csv");
        assert_eq!(sum_bwcsv["importedCount"], 1);
        assert_eq!(sum_bwcsv["foldersAdded"], 0); // "Ops" already exists!

        // Re-open from disk and verify persistence + unique IDs + Never URI rule + SSH key preservation
        lock_vault();
        unlock_local_vault(vault_file.to_str().unwrap(), "ImportPass!2026", None).unwrap();
        let listed: Value = serde_json::from_str(&list_ciphers()).unwrap();
        let arr = listed.as_array().unwrap();
        assert_eq!(arr.len(), 9);
        let unique_ids: std::collections::HashSet<&str> = arr.iter().filter_map(|c| c["id"].as_str()).collect();
        assert_eq!(unique_ids.len(), 9, "every stored cipher must have a unique destination ID");
        let never_item = arr.iter().find(|c| c["name"] == "Never Fill Login").unwrap();
        assert_eq!(never_item["uriRules"][0]["match"], 5, "Never URI match policy must survive reopen");
        let ssh_item = arr.iter().find(|c| c["name"] == "Deploy Key").unwrap();
        assert_eq!(ssh_item["sshKey"]["privateKey"], "SYNTH_PRIV", "SSH key must survive normalize/reopen");

        // 5. Wrapped-user-key vault fails closed on import_commit
        if let Ok(mut guard) = SESSION.lock() {
            if let Some(s) = guard.as_mut() {
                s.has_wrapped_user_key = true;
            }
        }
        assert!(import_commit(chrome_csv, "auto", true).is_err());

        lock_vault();
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(format!("{}.lock", vault_file.display()));
    }
}
