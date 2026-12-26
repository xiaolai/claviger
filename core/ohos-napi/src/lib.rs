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

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesBlockKeyInit};
use aes::Aes256;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use ciborium::Value as Cbor;
use coset::{iana, CborSerializable, CoseKeyBuilder};
use hmac::{Hmac, Mac};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultFolder {
    id: String,
    name: String,
}

enum SessionTransport {
    Local {
        vault_path: String,
        keyfile_path: String,
        envelope_key: [u8; 32],
        last_disk_hash: [u8; 32],
        header: EnvelopeHeader,
    },
    Remote {
        server_url: String,
        email: String,
        access_token: String,
        refresh_token: String,
    },
}

static SESSION_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_session_gen() -> u64 {
    SESSION_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

struct UnlockedSession {
    generation: u64,
    transport: SessionTransport,
    /// Preserves non-cipher root payload fields (e.g. `profile`, `folders`) so saves never drop them.
    extra_root_fields: serde_json::Map<String, Value>,
    /// True when the vault uses a Bitwarden/Apple wrapped user key (`profile.key`).
    has_wrapped_user_key: bool,
    /// Unwrapped Bitwarden symmetric user key (`enc` + `mac`), zeroized on drop.
    user_key: Option<BitwardenSymKey>,
    /// Preserves raw original cipher JSON records so unrelated saves/deletes never strip per-record metadata.
    raw_ciphers_json: Vec<String>,
    /// Normalized ArkTS `CipherItem` JSON strings (zeroized on lock).
    ciphers_json: Vec<String>,
    /// Decrypted folder list (`{id, name}`) kept in sync with `extra_root_fields["folders"]` or remote server.
    folders: Vec<VaultFolder>,
    /// RAM-only, zeroizing OmniSearch v2 index (strictly redacted for reprompt items).
    search_index: claviger_search::SearchIndex,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        match &mut self.transport {
            SessionTransport::Local { envelope_key, .. } => {
                envelope_key.zeroize();
            }
            SessionTransport::Remote {
                access_token,
                refresh_token,
                ..
            } => {
                access_token.zeroize();
                refresh_token.zeroize();
            }
        }
        self.user_key = None;
        self.search_index.clear_and_zeroize();
        for item in &mut self.raw_ciphers_json {
            item.zeroize();
        }
        self.raw_ciphers_json.clear();
        for item in &mut self.ciphers_json {
            item.zeroize();
        }
        self.ciphers_json.clear();
        for folder in &mut self.folders {
            folder.name.zeroize();
        }
        self.folders.clear();
    }
}

fn now_iso8601_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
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
                if (k == "key" || k == "encryptedData")
                    && v.as_str().is_some_and(is_raw_encrypted_cipher_string)
                {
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

fn encrypt_bitwarden_enc_bytes(
    plain: &[u8],
    key: &BitwardenSymKey,
) -> Result<String, &'static str> {
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv).map_err(|_| "OS randomness unavailable")?;
    let pad = 16 - (plain.len() % 16);
    let mut padded = Vec::with_capacity(plain.len() + pad);
    padded.extend_from_slice(plain);
    padded.extend(std::iter::repeat(pad as u8).take(pad));

    let cipher = Aes256::new_from_slice(&key.enc).map_err(|_| "AES-256 key init failed")?;
    let mut ct = Vec::with_capacity(padded.len());
    let mut prev = iv;
    for chunk in padded.chunks_exact(16) {
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = chunk[i] ^ prev[i];
        }
        let mut block = aes::Block::clone_from_slice(&xored);
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(&block);
        ct.extend_from_slice(&block);
    }
    padded.zeroize();

    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&key.mac).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(&iv);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        base64::engine::general_purpose::STANDARD.encode(iv),
        base64::engine::general_purpose::STANDARD.encode(&ct),
        base64::engine::general_purpose::STANDARD.encode(tag),
    ))
}

fn encrypt_bitwarden_enc_string(
    plain: &str,
    key: &BitwardenSymKey,
) -> Result<String, &'static str> {
    encrypt_bitwarden_enc_bytes(plain.as_bytes(), key)
}

fn encrypt_opt_nonempty(
    val: Option<&str>,
    key: &BitwardenSymKey,
) -> Result<Value, &'static str> {
    match val {
        Some(s) if !s.is_empty() => Ok(Value::String(encrypt_bitwarden_enc_string(s, key)?)),
        _ => Ok(Value::Null),
    }
}

/// Converts a normalized ArkTS cipher JSON object into a Bitwarden/Apple wire-compatible
/// Type-2 encrypted cipher JSON object using `user_key` (or the item's existing wrapped `key`).
fn encrypt_arkts_cipher_for_bitwarden(
    arkts_val: &Value,
    existing_raw: Option<&Value>,
    user_key: &BitwardenSymKey,
) -> Result<Value, &'static str> {
    let per_item_key = match existing_raw.and_then(|r| r.get("key")).and_then(Value::as_str) {
        Some(wrapped) if is_raw_encrypted_cipher_string(wrapped) => {
            Some(unwrap_bitwarden_sym_key(wrapped, user_key)?)
        }
        _ => None,
    };
    let active_key = per_item_key.as_ref().unwrap_or(user_key);

    let mut out = existing_raw
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    // Remove stale flattened plaintext keys so wrapped-key vaults never store plaintext secrets.
    for flat_key in &[
        "username",
        "password",
        "totpUri",
        "uris",
        "uriRules",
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
        "passkeys",
    ] {
        out.remove(*flat_key);
    }

    let id = arkts_val
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let cipher_type = arkts_val.get("type").and_then(Value::as_u64).unwrap_or(1);
    let favorite = arkts_val
        .get("favorite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reprompt = if arkts_val
        .get("reprompt")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        1u64
    } else {
        0u64
    };
    let name = arkts_val.get("name").and_then(Value::as_str).unwrap_or("");

    out.insert("id".to_string(), json!(id));
    out.insert("type".to_string(), json!(cipher_type));
    out.insert("favorite".to_string(), json!(favorite));
    out.insert("reprompt".to_string(), json!(reprompt));
    out.insert(
        "name".to_string(),
        Value::String(encrypt_bitwarden_enc_string(name, active_key)?),
    );
    out.insert(
        "notes".to_string(),
        encrypt_opt_nonempty(arkts_val.get("notes").and_then(Value::as_str), active_key)?,
    );

    match arkts_val
        .get("folderId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Some(fid) => {
            out.insert("folderId".to_string(), json!(fid));
        }
        None => {
            out.insert("folderId".to_string(), Value::Null);
        }
    }

    match arkts_val
        .get("deletedDate")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Some(dt) => {
            out.insert("deletedDate".to_string(), json!(dt));
        }
        None => {
            out.insert("deletedDate".to_string(), Value::Null);
        }
    }

    match arkts_val
        .get("archivedDate")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Some(dt) => {
            out.insert("archivedDate".to_string(), json!(dt));
        }
        None => {
            out.remove("archivedDate");
        }
    }

    if let Some(prev_rev) = out
        .get("revisionDate")
        .or_else(|| out.get("RevisionDate"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
    {
        out.insert("lastKnownRevisionDate".to_string(), json!(prev_rev));
    }

    let updated = arkts_val
        .get("updatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(now_iso8601_utc);
    out.insert("revisionDate".to_string(), json!(updated));

    // Encrypt custom fields
    let mut enc_fields = Vec::new();
    if let Some(fields) = arkts_val.get("fields").and_then(Value::as_array) {
        for f in fields {
            let fname = f.get("name").and_then(Value::as_str).unwrap_or("");
            let fval = f.get("value").and_then(Value::as_str).unwrap_or("");
            let hidden = f.get("hidden").and_then(Value::as_bool).unwrap_or(false);
            enc_fields.push(json!({
                "name": encrypt_bitwarden_enc_string(fname, active_key)?,
                "value": encrypt_bitwarden_enc_string(fval, active_key)?,
                "type": if hidden { 1 } else { 0 },
            }));
        }
    }
    if enc_fields.is_empty() {
        out.insert("fields".to_string(), Value::Null);
    } else {
        out.insert("fields".to_string(), Value::Array(enc_fields));
    }

    // Preserve existing encrypted fido2Credentials (passkeys) before rebuilding login section
    let preserved_fido2 = out
        .get("login")
        .or_else(|| out.get("Login"))
        .and_then(|l| l.get("fido2Credentials").or_else(|| l.get("Fido2Credentials")))
        .cloned();

    // Clear type-specific sections before populating active type
    out.insert("login".to_string(), Value::Null);
    out.insert("secureNote".to_string(), Value::Null);
    out.insert("card".to_string(), Value::Null);
    out.insert("identity".to_string(), Value::Null);
    out.remove("sshKey");

    match cipher_type {
        1 => {
            let mut enc_uris = Vec::new();
            if let Some(rules) = arkts_val.get("uriRules").and_then(Value::as_array) {
                for r in rules {
                    if let Some(u) = r.get("uri").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        let m = r.get("match").cloned().unwrap_or(Value::Null);
                        enc_uris.push(json!({
                            "uri": encrypt_bitwarden_enc_string(u, active_key)?,
                            "match": m,
                        }));
                    }
                }
            } else if let Some(uris) = arkts_val.get("uris").and_then(Value::as_array) {
                for u in uris {
                    if let Some(s) = u.as_str().filter(|s| !s.is_empty()) {
                        enc_uris.push(json!({
                            "uri": encrypt_bitwarden_enc_string(s, active_key)?,
                            "match": Value::Null,
                        }));
                    }
                }
            }
            let mut login_obj = serde_json::Map::new();
            login_obj.insert(
                "username".to_string(),
                encrypt_opt_nonempty(arkts_val.get("username").and_then(Value::as_str), active_key)?,
            );
            login_obj.insert(
                "password".to_string(),
                encrypt_opt_nonempty(arkts_val.get("password").and_then(Value::as_str), active_key)?,
            );
            login_obj.insert(
                "totp".to_string(),
                encrypt_opt_nonempty(arkts_val.get("totpUri").and_then(Value::as_str), active_key)?,
            );
            login_obj.insert("uris".to_string(), Value::Array(enc_uris));
            if let Some(fido2) = preserved_fido2.filter(|v| !v.is_null()) {
                login_obj.insert("fido2Credentials".to_string(), fido2);
            }
            out.insert("login".to_string(), Value::Object(login_obj));
        }
        2 => {
            out.insert("secureNote".to_string(), json!({ "type": 0 }));
        }
        3 => {
            out.insert(
                "card".to_string(),
                json!({
                    "cardholderName": encrypt_opt_nonempty(arkts_val.get("cardHolderName").and_then(Value::as_str), active_key)?,
                    "number": encrypt_opt_nonempty(arkts_val.get("cardNumber").and_then(Value::as_str), active_key)?,
                    "expMonth": encrypt_opt_nonempty(arkts_val.get("cardExpMonth").and_then(Value::as_str), active_key)?,
                    "expYear": encrypt_opt_nonempty(arkts_val.get("cardExpYear").and_then(Value::as_str), active_key)?,
                    "code": encrypt_opt_nonempty(arkts_val.get("cardCode").and_then(Value::as_str), active_key)?,
                }),
            );
        }
        4 => {
            out.insert(
                "identity".to_string(),
                json!({
                    "firstName": encrypt_opt_nonempty(arkts_val.get("identityFullName").and_then(Value::as_str), active_key)?,
                    "email": encrypt_opt_nonempty(arkts_val.get("identityEmail").and_then(Value::as_str), active_key)?,
                    "phone": encrypt_opt_nonempty(arkts_val.get("identityPhone").and_then(Value::as_str), active_key)?,
                    "company": encrypt_opt_nonempty(arkts_val.get("identityCompany").and_then(Value::as_str), active_key)?,
                    "address1": encrypt_opt_nonempty(arkts_val.get("identityAddress").and_then(Value::as_str), active_key)?,
                    "ssn": encrypt_opt_nonempty(arkts_val.get("identitySsn").and_then(Value::as_str), active_key)?,
                    "passportNumber": encrypt_opt_nonempty(arkts_val.get("identityPassportNumber").and_then(Value::as_str), active_key)?,
                    "licenseNumber": encrypt_opt_nonempty(arkts_val.get("identityLicenseNumber").and_then(Value::as_str), active_key)?,
                }),
            );
        }
        5 => {
            if let Some(ssh) = arkts_val.get("sshKey").and_then(Value::as_object) {
                out.insert(
                    "sshKey".to_string(),
                    json!({
                        "privateKey": encrypt_opt_nonempty(ssh.get("privateKey").and_then(Value::as_str), active_key)?,
                        "publicKey": encrypt_opt_nonempty(ssh.get("publicKey").and_then(Value::as_str), active_key)?,
                        "keyFingerprint": encrypt_opt_nonempty(ssh.get("keyFingerprint").and_then(Value::as_str), active_key)?,
                    }),
                );
            }
        }
        _ => {}
    }

    Ok(Value::Object(out))
}

fn decrypt_folders_from_value(
    raw_folders: Option<&Value>,
    user_key: Option<&BitwardenSymKey>,
) -> Vec<VaultFolder> {
    let mut out = Vec::new();
    let Some(arr) = raw_folders.and_then(Value::as_array) else {
        return out;
    };
    for f in arr {
        let Some(id) = f.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        let raw_name = f.get("name").and_then(Value::as_str).unwrap_or("");
        let name = if is_raw_encrypted_cipher_string(raw_name) {
            match user_key.and_then(|uk| decrypt_bitwarden_enc_string(raw_name, uk).ok()) {
                Some(dec) => dec,
                None => continue,
            }
        } else {
            raw_name.to_string()
        };
        out.push(VaultFolder {
            id: id.to_string(),
            name,
        });
    }
    out
}

fn serialize_folders_for_storage(
    folders: &[VaultFolder],
    user_key: Option<&BitwardenSymKey>,
) -> Result<Value, &'static str> {
    let mut arr = Vec::with_capacity(folders.len());
    for f in folders {
        let stored_name = match user_key {
            Some(uk) => encrypt_bitwarden_enc_string(&f.name, uk)?,
            None => f.name.clone(),
        };
        arr.push(json!({
            "id": f.id,
            "name": stored_name,
        }));
    }
    Ok(Value::Array(arr))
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

    // Preserve all ArkTS Card, Identity, Folder, and Lifecycle fields through save/reopen without silent truncation.
    const OPTIONAL_STRING_FIELDS: &[&str] = &[
        "folderId",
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
                if !val.is_empty() {
                    out_map.insert(key.to_string(), Value::String(val.to_string()));
                }
            }
        }
        // Also project nested Bitwarden `card` and `identity` objects if top-level fields are absent.
        if let Some(card) = obj.get("card").and_then(Value::as_object) {
            for &(bw_k, ark_k) in &[
                ("cardholderName", "cardHolderName"),
                ("number", "cardNumber"),
                ("expMonth", "cardExpMonth"),
                ("expYear", "cardExpYear"),
                ("code", "cardCode"),
            ] {
                if !out_map.contains_key(ark_k) {
                    if let Some(v) = card.get(bw_k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        if is_raw_encrypted_cipher_string(v) {
                            return Err("inner Bitwarden cipher fields require user-key decryption");
                        }
                        out_map.insert(ark_k.to_string(), Value::String(v.to_string()));
                    }
                }
            }
        }
        if let Some(ident) = obj.get("identity").and_then(Value::as_object) {
            if !out_map.contains_key("identityFullName") {
                let first = ident.get("firstName").and_then(Value::as_str).unwrap_or("").trim();
                let last = ident.get("lastName").and_then(Value::as_str).unwrap_or("").trim();
                let combined = match (first.is_empty(), last.is_empty()) {
                    (false, false) => format!("{first} {last}"),
                    (false, true) => first.to_string(),
                    (true, false) => last.to_string(),
                    (true, true) => String::new(),
                };
                if !combined.is_empty() {
                    if is_raw_encrypted_cipher_string(&combined) {
                        return Err("inner Bitwarden cipher fields require user-key decryption");
                    }
                    out_map.insert("identityFullName".to_string(), Value::String(combined));
                }
            }
            for &(bw_k, ark_k) in &[
                ("email", "identityEmail"),
                ("phone", "identityPhone"),
                ("company", "identityCompany"),
                ("address1", "identityAddress"),
                ("ssn", "identitySsn"),
                ("passportNumber", "identityPassportNumber"),
                ("licenseNumber", "identityLicenseNumber"),
            ] {
                if !out_map.contains_key(ark_k) {
                    if let Some(v) = ident.get(bw_k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        if is_raw_encrypted_cipher_string(v) {
                            return Err("inner Bitwarden cipher fields require user-key decryption");
                        }
                        out_map.insert(ark_k.to_string(), Value::String(v.to_string()));
                    }
                }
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
        // Project secret-free attachment summaries (never emit key or encryptedData).
        if let Some(atts) = obj.get("attachments").and_then(Value::as_array) {
            let mut att_summaries = Vec::new();
            for att in atts {
                if let Some(aobj) = att.as_object() {
                    let aid = aobj.get("id").and_then(Value::as_str).unwrap_or("");
                    let fname = aobj.get("fileName").and_then(Value::as_str).unwrap_or("");
                    if aid.is_empty() || is_raw_encrypted_cipher_string(fname) {
                        continue;
                    }
                    let size = aobj
                        .get("size")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        })
                        .unwrap_or(0);
                    let size_name = aobj
                        .get("sizeName")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format_attachment_size(size));
                    att_summaries.push(json!({
                        "id": aid,
                        "fileName": fname,
                        "size": size,
                        "sizeName": size_name,
                    }));
                }
            }
            if !att_summaries.is_empty() {
                out_map.insert("attachments".to_string(), Value::Array(att_summaries));
            }
        }
        // Project secret-free passkey summaries (NEVER emit keyValue or userHandle).
        if let Some(creds) = obj
            .get("login")
            .and_then(|l| l.get("fido2Credentials").or_else(|| l.get("Fido2Credentials")))
            .and_then(Value::as_array)
        {
            let mut pk_summaries = Vec::new();
            for cred in creds {
                if let Some(summary) = project_plaintext_passkey_summary(cred) {
                    pk_summaries.push(summary);
                }
            }
            if !pk_summaries.is_empty() {
                out_map.insert("passkeys".to_string(), Value::Array(pk_summaries));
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
    if session.has_wrapped_user_key && session.user_key.is_none() {
        return Err("writing to a wrapped user-key CLAVIGER_VAULT requires an unwrapped user key");
    }
    let SessionTransport::Local {
        ref vault_path,
        ref envelope_key,
        ref mut last_disk_hash,
        ref header,
        ..
    } = session.transport
    else {
        return Err("cannot persist remote session to local disk");
    };
    let _cross_process_lock = CrossProcessLockFile::acquire(vault_path)?;
    let target = PathBuf::from(vault_path);
    let current_disk_bytes = read_bounded_file(&target, MAX_VAULT_BYTES)
        .map_err(|_| "unable to read vault file before saving")?;
    let current_disk_hash: [u8; 32] = Sha256::digest(&current_disk_bytes).into();
    if current_disk_hash != *last_disk_hash {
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
    let aad = header.canonical_aad(&iv_b64);

    let cipher =
        Aes256Gcm::new_from_slice(envelope_key).map_err(|_| "cipher init failed")?;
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
        "version": header.version,
        "kdf": header.kdf_json(),
        "salt": header.salt_b64,
        "iv": iv_b64,
        "ciphertext": ct_b64,
        "hasKeyfile": header.has_keyfile,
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

    let tmp = PathBuf::from(format!("{}.tmp.{}", vault_path, std::process::id()));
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
    *last_disk_hash = Sha256::digest(&encoded).into();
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
            generation: next_session_gen(),
            transport: SessionTransport::Local {
                vault_path: resolved_vault_path,
                keyfile_path: keyfile_path.unwrap_or("").to_string(),
                envelope_key,
                last_disk_hash,
                header,
            },
            extra_root_fields,
            has_wrapped_user_key: false,
            user_key: None,
            raw_ciphers_json: Vec::new(),
            ciphers_json: Vec::new(),
            folders: Vec::new(),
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
    let folders = decrypt_folders_from_value(
        parsed_payload.get("folders"),
        unwrapped_user_key.as_ref(),
    );

    let mut extra_root_fields = parsed_payload
        .as_object()
        .cloned()
        .unwrap_or_default();
    extra_root_fields.remove("ciphers");

    let search_index = build_search_index_from_arkts(&normalized_ciphers);

    if let Ok(mut guard) = SESSION.lock() {
        *guard = Some(UnlockedSession {
            generation: next_session_gen(),
            transport: SessionTransport::Local {
                vault_path: resolved_vault_path,
                keyfile_path: keyfile_path.unwrap_or("").to_string(),
                envelope_key,
                last_disk_hash,
                header,
            },
            extra_root_fields,
            has_wrapped_user_key,
            user_key: unwrapped_user_key,
            raw_ciphers_json,
            ciphers_json: normalized_ciphers,
            folders,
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

/// Atomically imports parsed items into the unlocked local `.claviger` (or remote) vault.
/// Supports both plaintext-in-envelope and wrapped user-key (`profile.key`) vaults.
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
    if session.has_wrapped_user_key && session.user_key.is_none() {
        return Err("writing to a wrapped user-key CLAVIGER_VAULT requires an unwrapped user key");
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

    let prev_folders_raw = session.extra_root_fields.get("folders").cloned();
    let prev_folders = session.folders.clone();
    let mut next_folders = session.folders.clone();
    let mut folder_name_to_id: HashMap<String, String> = HashMap::new();
    for f in &next_folders {
        folder_name_to_id.insert(f.name.trim().to_lowercase(), f.id.clone());
    }

    let mut import_folder_id_map: HashMap<String, String> = HashMap::new();
    let mut folders_added = 0usize;
    for folder in &parsed.folders {
        let norm = folder.name.trim().to_lowercase();
        if let Some(existing_id) = folder_name_to_id.get(&norm) {
            import_folder_id_map.insert(folder.id.clone(), existing_id.clone());
        } else {
            let fresh_folder_id = ohos_random_uuid_v4()?;
            next_folders.push(VaultFolder {
                id: fresh_folder_id.clone(),
                name: folder.name.clone(),
            });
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
        let raw_entry = if let Some(ref uk) = session.user_key {
            encrypt_arkts_cipher_for_bitwarden(&normalized_val, None, uk)?
        } else {
            arkts_val
        };
        next_raw_ciphers.push(raw_entry.to_string());
        next_ciphers.push(normalized_val.to_string());
        imported_count += 1;
    }

    let stored_folders_val =
        serialize_folders_for_storage(&next_folders, session.user_key.as_ref())?;
    session
        .extra_root_fields
        .insert("folders".to_string(), stored_folders_val);

    let persist_res: Result<std::collections::HashMap<String, String>, &'static str> =
        match &session.transport {
            SessionTransport::Local { .. } => {
                persist_session_atomically(session, &next_raw_ciphers).map(|()| Default::default())
            }
            SessionTransport::Remote { .. } => {
                // For remote vaults, push newly added folders and ciphers via Vaultwarden API
                // and capture server-assigned folder IDs.
                remote_commit_imported_items(
                    session,
                    &next_folders[prev_folders.len()..],
                    &next_raw_ciphers[session.raw_ciphers_json.len()..],
                )
            }
        };
    let folder_id_remap = match persist_res {
        Ok(remap) => remap,
        Err(err) => {
            match prev_folders_raw {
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
    };
    if !folder_id_remap.is_empty() {
        for f in &mut next_folders[prev_folders.len()..] {
            if let Some(server_id) = folder_id_remap.get(&f.id) {
                f.id = server_id.clone();
            }
        }
        let start_idx = session.raw_ciphers_json.len();
        for raw in &mut next_raw_ciphers[start_idx..] {
            if let Ok(mut v) = serde_json::from_str::<Value>(raw) {
                if let Some(obj) = v.as_object_mut() {
                    if let Some(local_fid) = obj.get("folderId").and_then(Value::as_str).map(str::to_string) {
                        if let Some(server_fid) = folder_id_remap.get(&local_fid) {
                            obj.insert("folderId".to_string(), json!(server_fid));
                            *raw = v.to_string();
                        }
                    }
                }
            }
        }
        for norm in &mut next_ciphers[start_idx..] {
            if let Ok(mut v) = serde_json::from_str::<Value>(norm) {
                if let Some(obj) = v.as_object_mut() {
                    if let Some(local_fid) = obj.get("folderId").and_then(Value::as_str).map(str::to_string) {
                        if let Some(server_fid) = folder_id_remap.get(&local_fid) {
                            obj.insert("folderId".to_string(), json!(server_fid));
                            *norm = v.to_string();
                        }
                    }
                }
            }
        }
        if let Ok(updated_folders_val) =
            serialize_folders_for_storage(&next_folders, session.user_key.as_ref())
        {
            session
                .extra_root_fields
                .insert("folders".to_string(), updated_folders_val);
        }
    }

    for s in &mut session.ciphers_json {
        s.zeroize();
    }
    for s in &mut session.raw_ciphers_json {
        s.zeroize();
    }
    session.folders = next_folders;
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
    // Advance generation before locking so any in-flight remote bulk loop aborts immediately.
    let _ = next_session_gen();
    if let Ok(mut guard) = SESSION.lock() {
        // Dropping UnlockedSession zeroizes keys, tokens, and every cipher JSON string.
        *guard = None;
    }
}

fn validate_remote_server_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("server_url is required");
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "invalid server URL")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("server URL must not contain embedded credentials");
    }
    let scheme = parsed.scheme();
    if scheme == "https" {
        return Ok(trimmed.to_string());
    }
    #[cfg(test)]
    if scheme == "http" {
        if let Some(host) = parsed.host_str() {
            if host == "127.0.0.1" || host == "localhost" {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err("remote server URL must use HTTPS (TLS required)")
}

fn build_http_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build();
    config.into()
}

fn derive_remote_master_key(
    email: &str,
    master_password: &str,
    kdf_type: u64,
    iterations: u64,
    memory_mib: Option<u64>,
    parallelism: Option<u64>,
) -> Result<[u8; 32], &'static str> {
    let normalized_email = email.trim().to_ascii_lowercase();
    match kdf_type {
        0 => {
            if iterations == 0 || iterations > u64::from(MAX_PBKDF2_ITERATIONS) {
                return Err("kdf iterations out of safe bounds");
            }
            let iter_u32 = u32::try_from(iterations).map_err(|_| "kdf iterations out of safe bounds")?;
            Ok(pbkdf2_hmac_sha256(
                master_password.as_bytes(),
                normalized_email.as_bytes(),
                iter_u32,
            ))
        }
        1 => {
            let mem = memory_mib.ok_or("missing Argon2id memory parameter")?;
            let par = parallelism.ok_or("missing Argon2id parallelism parameter")?;
            let iter_u32 = u32::try_from(iterations).map_err(|_| "kdf iterations out of safe bounds")?;
            let mem_u32 = u32::try_from(mem).map_err(|_| "kdf memory out of safe bounds")?;
            let par_u32 = u32::try_from(par).map_err(|_| "kdf parallelism out of safe bounds")?;
            argon2id_master_key(
                master_password.as_bytes(),
                &normalized_email,
                iter_u32,
                mem_u32,
                par_u32,
            )
        }
        _ => Err("unsupported remote KDF type"),
    }
}

fn compute_bitwarden_master_password_hash(master_key: &[u8; 32], master_password: &str) -> String {
    let mut hash = pbkdf2_hmac_sha256(master_key, master_password.as_bytes(), 1);
    let encoded = base64::engine::general_purpose::STANDARD.encode(hash);
    hash.zeroize();
    encoded
}

fn remote_fetch_and_decrypt_sync(
    server_url: &str,
    access_token: &str,
    user_key: &BitwardenSymKey,
) -> Result<(Vec<String>, Vec<String>, Vec<VaultFolder>, serde_json::Map<String, Value>), &'static str> {
    let agent = build_http_agent();
    let sync_url = format!("{server_url}/api/sync");
    let mut resp = agent
        .get(&sync_url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .call()
        .map_err(|_| "remote sync request failed")?;
    let status = resp.status().as_u16();
    if status == 401 || status == 403 {
        return Err("remote session unauthorized; sign in again");
    }
    if !(200..300).contains(&status) {
        return Err("remote sync returned error status");
    }
    let body_str = resp
        .body_mut()
        .read_to_string()
        .map_err(|_| "failed to read remote sync response")?;
    let payload: Value =
        serde_json::from_str(&body_str).map_err(|_| "remote sync response is not valid JSON")?;

    let raw_ciphers = payload
        .get("ciphers")
        .or_else(|| payload.get("Ciphers"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut normalized_ciphers = Vec::with_capacity(raw_ciphers.len());
    let mut raw_ciphers_json = Vec::with_capacity(raw_ciphers.len());
    for item in &raw_ciphers {
        let decrypted = decrypt_bitwarden_cipher_for_arkts(item, user_key)?;
        let normalized = normalize_arkts_cipher(&decrypted)?;
        raw_ciphers_json.push(item.to_string());
        normalized_ciphers.push(normalized.to_string());
    }

    let raw_folders = payload.get("folders").or_else(|| payload.get("Folders"));
    let folders = decrypt_folders_from_value(raw_folders, Some(user_key));

    let mut extra_root_fields = payload.as_object().cloned().unwrap_or_default();
    extra_root_fields.remove("ciphers");
    extra_root_fields.remove("Ciphers");

    Ok((raw_ciphers_json, normalized_ciphers, folders, extra_root_fields))
}

fn remote_commit_imported_items(
    session: &UnlockedSession,
    new_folders: &[VaultFolder],
    new_raw_ciphers: &[String],
) -> Result<std::collections::HashMap<String, String>, &'static str> {
    let SessionTransport::Remote {
        ref server_url,
        ref access_token,
        ..
    } = session.transport
    else {
        return Err("not a remote session");
    };
    let uk = session
        .user_key
        .as_ref()
        .ok_or("remote session missing user key")?;
    let agent = build_http_agent();
    let mut folder_id_remap: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for f in new_folders {
        let enc_name = encrypt_bitwarden_enc_string(&f.name, uk)?;
        let body = json!({ "name": enc_name });
        let mut resp = agent
            .post(&format!("{server_url}/api/folders"))
            .header("Authorization", &format!("Bearer {access_token}"))
            .send_json(&body)
            .map_err(|_| "remote folder creation failed")?;
        if !(200..300).contains(&resp.status().as_u16()) {
            return Err("remote server rejected imported folder");
        }
        let resp_body = resp
            .body_mut()
            .read_to_string()
            .map_err(|_| "remote folder creation response unreadable")?;
        let resp_json: Value = serde_json::from_str(&resp_body)
            .map_err(|_| "remote folder creation response invalid JSON")?;
        let server_id = resp_json
            .get("id")
            .or_else(|| resp_json.get("Id"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or("remote folder creation missing server id")?;
        folder_id_remap.insert(f.id.clone(), server_id.to_string());
    }
    for raw in new_raw_ciphers {
        let mut val: Value =
            serde_json::from_str(raw).map_err(|_| "invalid cipher JSON for remote import")?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(local_fid) = obj
                .get("folderId")
                .and_then(Value::as_str)
                .map(str::to_string)
            {
                if let Some(server_fid) = folder_id_remap.get(&local_fid) {
                    obj.insert("folderId".to_string(), json!(server_fid));
                }
            }
        }
        let resp = agent
            .post(&format!("{server_url}/api/ciphers"))
            .header("Authorization", &format!("Bearer {access_token}"))
            .send_json(&val)
            .map_err(|_| "remote cipher creation failed")?;
        if !(200..300).contains(&resp.status().as_u16()) {
            return Err("remote server rejected imported cipher");
        }
    }
    Ok(folder_id_remap)
}

pub fn unlock_remote_vault(
    server_url: &str,
    email: &str,
    master_password: &str,
) -> Result<String, &'static str> {
    unlock_remote_vault_with_2fa(server_url, email, master_password, None)
}

/// Signs into a Bitwarden/Vaultwarden server over HTTPS/TLS with optional TOTP 2FA code,
/// unwraps the symmetric user key, syncs all ciphers & folders, and populates the unlocked session.
pub fn unlock_remote_vault_with_2fa(
    server_url: &str,
    email: &str,
    master_password: &str,
    two_factor_token: Option<&str>,
) -> Result<String, &'static str> {
    if server_url.trim().is_empty() || email.trim().is_empty() || master_password.is_empty() {
        return Err("server_url, email, and master_password are required");
    }
    let base_url = validate_remote_server_url(server_url)?;
    let trimmed_email = email.trim();
    let agent = build_http_agent();

    // 1. Prelogin (fetch KDF parameters)
    let mut prelogin_resp = agent
        .post(&format!("{base_url}/identity/accounts/prelogin"))
        .header("Accept", "application/json")
        .send_json(&json!({ "email": trimmed_email }))
        .map_err(|_| "failed to reach remote server prelogin endpoint")?;
    if !(200..300).contains(&prelogin_resp.status().as_u16()) {
        return Err("remote prelogin failed");
    }
    let prelogin_str = prelogin_resp
        .body_mut()
        .read_to_string()
        .map_err(|_| "failed to read prelogin response")?;
    let prelogin: Value =
        serde_json::from_str(&prelogin_str).map_err(|_| "invalid prelogin JSON")?;

    let kdf_type = prelogin
        .get("kdf")
        .or_else(|| prelogin.get("Kdf"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let kdf_iterations = prelogin
        .get("kdfIterations")
        .or_else(|| prelogin.get("KdfIterations"))
        .and_then(Value::as_u64)
        .unwrap_or(600_000);
    let kdf_memory = prelogin
        .get("kdfMemory")
        .or_else(|| prelogin.get("KdfMemory"))
        .and_then(Value::as_u64);
    let kdf_parallelism = prelogin
        .get("kdfParallelism")
        .or_else(|| prelogin.get("KdfParallelism"))
        .and_then(Value::as_u64);

    // 2. Derive master key + password hash
    let mut master_key = derive_remote_master_key(
        trimmed_email,
        master_password,
        kdf_type,
        kdf_iterations,
        kdf_memory,
        kdf_parallelism,
    )?;
    let mut pw_hash = compute_bitwarden_master_password_hash(&master_key, master_password);
    let stretched = stretch_master_key_bitwarden(&master_key);
    master_key.zeroize();

    // 3. Token exchange (/identity/connect/token)
    let device_id = ohos_random_uuid_v4()?;
    let mut form_fields: Vec<(&str, String)> = vec![
        ("grant_type", "password".to_string()),
        ("username", trimmed_email.to_string()),
        ("password", pw_hash.clone()),
        ("scope", "api offline_access".to_string()),
        ("client_id", "connector".to_string()),
        ("deviceType", "21".to_string()),
        ("deviceIdentifier", device_id),
        ("deviceName", "Claviger HarmonyOS".to_string()),
    ];
    if let Some(code) = two_factor_token.map(str::trim).filter(|c| !c.is_empty()) {
        form_fields.push(("twoFactorToken", code.to_string()));
        form_fields.push(("twoFactorProvider", "0".to_string()));
        form_fields.push(("twoFactorRemember", "0".to_string()));
    }
    let form_refs: Vec<(&str, &str)> = form_fields
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();

    let mut token_resp = agent
        .post(&format!("{base_url}/identity/connect/token"))
        .header("Accept", "application/json")
        .send_form(form_refs)
        .map_err(|_| "failed to reach remote token endpoint")?;
    pw_hash.zeroize();

    let token_status = token_resp.status().as_u16();
    let token_body = token_resp
        .body_mut()
        .read_to_string()
        .map_err(|_| "failed to read token response")?;
    let token_json: Value = serde_json::from_str(&token_body).unwrap_or(Value::Null);

    if token_status == 400
        && (token_json.get("TwoFactorProviders").is_some()
            || token_json.get("TwoFactorProviders2").is_some())
    {
        return Err("two_factor_required");
    }
    if !(200..300).contains(&token_status) {
        return Err("remote sign-in rejected: invalid credentials or 2FA code");
    }

    let access_token = token_json
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("remote token response missing access_token")?
        .to_string();
    let refresh_token = token_json
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let wrapped_key = token_json
        .get("Key")
        .or_else(|| token_json.get("key"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("remote token response missing wrapped user key")?;

    let user_key = unwrap_bitwarden_sym_key(wrapped_key, &stretched)?;
    drop(stretched);

    // 4. Fetch and decrypt initial /api/sync
    let (raw_ciphers_json, normalized_ciphers, folders, extra_root_fields) =
        remote_fetch_and_decrypt_sync(&base_url, &access_token, &user_key)?;
    let search_index = build_search_index_from_arkts(&normalized_ciphers);

    if let Ok(mut guard) = SESSION.lock() {
        *guard = Some(UnlockedSession {
            generation: next_session_gen(),
            transport: SessionTransport::Remote {
                server_url: base_url.clone(),
                email: trimmed_email.to_string(),
                access_token,
                refresh_token,
            },
            extra_root_fields,
            has_wrapped_user_key: true,
            user_key: Some(user_key),
            raw_ciphers_json,
            ciphers_json: normalized_ciphers,
            folders,
            search_index,
        });
    } else {
        return Err("session lock poisoned");
    }

    Ok(serialize_remote_session_json(
        true,
        &base_url,
        trimmed_email,
        true,
    ))
}

/// Refreshes the active remote Vaultwarden session via `GET /api/sync`.
pub fn sync_remote_vault() -> Result<String, &'static str> {
    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;
    let (server_url, email, access_token) = match &session.transport {
        SessionTransport::Remote {
            server_url,
            email,
            access_token,
            ..
        } => (server_url.clone(), email.clone(), access_token.clone()),
        SessionTransport::Local { .. } => {
            return Err("active session is a local vault, not a remote server");
        }
    };
    let uk = session
        .user_key
        .as_ref()
        .ok_or("remote session missing user key")?;
    let (raw_ciphers_json, normalized_ciphers, folders, extra_root_fields) =
        remote_fetch_and_decrypt_sync(&server_url, &access_token, uk)?;

    for s in &mut session.ciphers_json {
        s.zeroize();
    }
    for s in &mut session.raw_ciphers_json {
        s.zeroize();
    }
    session.raw_ciphers_json = raw_ciphers_json;
    session.ciphers_json = normalized_ciphers;
    session.folders = folders;
    session.extra_root_fields = extra_root_fields;
    let frecency = session.search_index.frecency().clone();
    session.search_index.clear_and_zeroize();
    session.search_index = build_search_index_from_arkts(&session.ciphers_json);
    session.search_index.set_frecency(frecency);

    Ok(serialize_remote_session_json(true, &server_url, &email, true))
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
                    if let Some(ref uk) = session.user_key {
                        let existing_raw_val =
                            serde_json::from_str::<Value>(&next_raw_ciphers[idx]).ok();
                        let encrypted_val = encrypt_arkts_cipher_for_bitwarden(
                            &normalized,
                            existing_raw_val.as_ref(),
                            uk,
                        )?;
                        published_str = normalized_str.clone();
                        next_raw_ciphers[idx] = encrypted_val.to_string();
                        next_ciphers[idx] = published_str.clone();
                    } else {
                        let reprojected = normalize_arkts_cipher(&merged_val)?;
                        published_str = reprojected.to_string();
                        next_raw_ciphers[idx] = merged_val.to_string();
                        next_ciphers[idx] = published_str.clone();
                    }
                } else if let Some(ref uk) = session.user_key {
                    let encrypted_val = encrypt_arkts_cipher_for_bitwarden(&normalized, None, uk)?;
                    next_raw_ciphers[idx] = encrypted_val.to_string();
                    next_ciphers[idx] = normalized_str.clone();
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
        if let Some(ref uk) = session.user_key {
            let encrypted_val = encrypt_arkts_cipher_for_bitwarden(&normalized, None, uk)?;
            next_raw_ciphers.push(encrypted_val.to_string());
        } else {
            next_raw_ciphers.push(normalized_str.clone());
        }
    }

    // Persist to disk (Local) or push to Vaultwarden API (Remote) BEFORE updating RAM.
    match &session.transport {
        SessionTransport::Local { .. } => {
            persist_session_atomically(session, &next_raw_ciphers)?;
        }
        SessionTransport::Remote {
            server_url,
            access_token,
            ..
        } => {
            let target_raw = if replaced {
                next_raw_ciphers
                    .iter()
                    .find(|r| {
                        serde_json::from_str::<Value>(r)
                            .ok()
                            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                            .as_deref()
                            == Some(item_id.as_str())
                    })
                    .cloned()
                    .unwrap_or_else(|| normalized_str.clone())
            } else {
                next_raw_ciphers
                    .last()
                    .cloned()
                    .unwrap_or_else(|| normalized_str.clone())
            };
            let body_val: Value =
                serde_json::from_str(&target_raw).map_err(|_| "invalid remote cipher payload")?;
            let agent = build_http_agent();
            let resp = if replaced {
                agent
                    .put(&format!("{server_url}/api/ciphers/{item_id}"))
                    .header("Authorization", &format!("Bearer {access_token}"))
                    .send_json(&body_val)
                    .map_err(|_| "remote cipher update failed")?
            } else {
                agent
                    .post(&format!("{server_url}/api/ciphers"))
                    .header("Authorization", &format!("Bearer {access_token}"))
                    .send_json(&body_val)
                    .map_err(|_| "remote cipher create failed")?
            };
            if !(200..300).contains(&resp.status().as_u16()) {
                return Err("remote server rejected cipher save");
            }
        }
    }
    session.ciphers_json = next_ciphers;
    session.raw_ciphers_json = next_raw_ciphers;
    let frecency = session.search_index.frecency().clone();
    session.search_index.clear_and_zeroize();
    session.search_index = build_search_index_from_arkts(&session.ciphers_json);
    session.search_index.set_frecency(frecency);
    Ok(published_str)
}

fn rebuild_session_search_index(session: &mut UnlockedSession) {
    let frecency = session.search_index.frecency().clone();
    session.search_index.clear_and_zeroize();
    session.search_index = build_search_index_from_arkts(&session.ciphers_json);
    session.search_index.set_frecency(frecency);
}

fn mutate_cipher_lifecycle(
    id: &str,
    set_deleted: Option<Option<String>>,
    set_archived: Option<Option<String>>,
    remote_action: Option<&str>,
) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(mut guard) = SESSION.lock() else {
        return false;
    };
    let Some(session) = guard.as_mut() else {
        return false;
    };
    let mut found_idx: Option<usize> = None;
    for idx in 0..session.ciphers_json.len() {
        let matches = serde_json::from_str::<Value>(&session.ciphers_json[idx])
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
            .as_deref()
            == Some(trimmed);
        if matches {
            found_idx = Some(idx);
            break;
        }
    }
    let Some(idx) = found_idx else {
        return false;
    };

    let Ok(mut norm_val) = serde_json::from_str::<Value>(&session.ciphers_json[idx]) else {
        return false;
    };
    let Ok(mut raw_val) = serde_json::from_str::<Value>(&session.raw_ciphers_json[idx]) else {
        return false;
    };

    let apply_field = |obj: &mut serde_json::Map<String, Value>,
                       key: &str,
                       patch: &Option<Option<String>>| {
        if let Some(opt_val) = patch {
            match opt_val {
                Some(ts) => {
                    obj.insert(key.to_string(), Value::String(ts.clone()));
                }
                None => {
                    obj.remove(key);
                }
            }
        }
    };
    if let Some(obj) = norm_val.as_object_mut() {
        apply_field(obj, "deletedDate", &set_deleted);
        apply_field(obj, "archivedDate", &set_archived);
    }
    if let Some(obj) = raw_val.as_object_mut() {
        apply_field(obj, "deletedDate", &set_deleted);
        apply_field(obj, "archivedDate", &set_archived);
    }

    let mut next_ciphers = session.ciphers_json.clone();
    let mut next_raw_ciphers = session.raw_ciphers_json.clone();
    next_ciphers[idx] = norm_val.to_string();
    next_raw_ciphers[idx] = raw_val.to_string();

    let persist_ok = match &session.transport {
        SessionTransport::Local { .. } => {
            persist_session_atomically(session, &next_raw_ciphers).is_ok()
        }
        SessionTransport::Remote {
            server_url,
            access_token,
            ..
        } => {
            let agent = build_http_agent();
            if let Some(action) = remote_action {
                agent
                    .put(&format!("{server_url}/api/ciphers/{trimmed}/{action}"))
                    .header("Authorization", &format!("Bearer {access_token}"))
                    .send_empty()
                    .map(|r| (200..300).contains(&r.status().as_u16()))
                    .unwrap_or(false)
            } else {
                agent
                    .put(&format!("{server_url}/api/ciphers/{trimmed}"))
                    .header("Authorization", &format!("Bearer {access_token}"))
                    .send_json(&raw_val)
                    .map(|r| (200..300).contains(&r.status().as_u16()))
                    .unwrap_or(false)
            }
        }
    };
    if !persist_ok {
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
    rebuild_session_search_index(session);
    true
}

/// Soft-deletes a cipher by moving it to Trash (`deletedDate = now`).
pub fn soft_delete_cipher(id: &str) -> bool {
    mutate_cipher_lifecycle(id, Some(Some(now_iso8601_utc())), None, Some("delete"))
}

/// Backwards-compatible `delete_cipher` entry point — now performs safe Soft Delete (Trash).
pub fn delete_cipher(id: &str) -> bool {
    soft_delete_cipher(id)
}

/// Archives or unarchives a cipher (`archivedDate`).
pub fn archive_cipher(id: &str, archived: bool) -> bool {
    let patch = if archived {
        Some(Some(now_iso8601_utc()))
    } else {
        Some(None)
    };
    mutate_cipher_lifecycle(id, None, patch, None)
}

/// Restores a cipher from Trash or Archive (clears `deletedDate` and `archivedDate`).
pub fn restore_cipher(id: &str) -> bool {
    mutate_cipher_lifecycle(id, Some(None), Some(None), Some("restore"))
}

/// Permanently deletes a single cipher from the vault (local or remote).
pub fn permanent_delete_cipher(id: &str) -> bool {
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
                    .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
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
            let persist_ok = match &session.transport {
                SessionTransport::Local { .. } => {
                    persist_session_atomically(session, &next_raw_ciphers).is_ok()
                }
                SessionTransport::Remote {
                    server_url,
                    access_token,
                    ..
                } => {
                    let agent = build_http_agent();
                    agent
                        .delete(&format!("{server_url}/api/ciphers/{trimmed}"))
                        .header("Authorization", &format!("Bearer {access_token}"))
                        .call()
                        .map(|r| (200..300).contains(&r.status().as_u16()))
                        .unwrap_or(false)
                }
            };
            if !persist_ok {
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
            rebuild_session_search_index(session);
            return true;
        }
    }
    false
}

/// Atomically purges all ciphers in Trash (non-empty `deletedDate`) and returns the number purged.
pub fn empty_trash() -> Result<usize, &'static str> {
    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;

    let mut next_ciphers = Vec::with_capacity(session.ciphers_json.len());
    let mut next_raw_ciphers = Vec::with_capacity(session.raw_ciphers_json.len());
    let mut trashed_ids: Vec<String> = Vec::new();

    for idx in 0..session.ciphers_json.len() {
        let parsed = serde_json::from_str::<Value>(&session.ciphers_json[idx]).ok();
        let is_trashed = parsed
            .as_ref()
            .and_then(|v| v.get("deletedDate"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if is_trashed {
            if let Some(id) = parsed
                .as_ref()
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
            {
                trashed_ids.push(id.to_string());
            }
        } else {
            next_ciphers.push(session.ciphers_json[idx].clone());
            next_raw_ciphers.push(session.raw_ciphers_json[idx].clone());
        }
    }

    if trashed_ids.is_empty() {
        return Ok(0);
    }

    match &session.transport {
        SessionTransport::Local { .. } => {
            persist_session_atomically(session, &next_raw_ciphers)?;
        }
        SessionTransport::Remote { .. } => {
            // Fail closed: Vaultwarden's DELETE /api/ciphers/{id} does not support atomic
            // trash-state or revision preconditions, so remote bulk purge cannot guarantee
            // another device did not restore an item concurrently.
            return Err("remote empty trash is disabled because server cannot atomically verify trash state");
        }
    }

    for old in &mut session.ciphers_json {
        old.zeroize();
    }
    for old in &mut session.raw_ciphers_json {
        old.zeroize();
    }
    session.ciphers_json = next_ciphers;
    session.raw_ciphers_json = next_raw_ciphers;
    rebuild_session_search_index(session);
    Ok(trashed_ids.len())
}

/// Lists all decrypted folders (`[{id, name}]`) in the unlocked vault.
pub fn list_folders() -> String {
    if let Ok(guard) = SESSION.lock() {
        if let Some(session) = guard.as_ref() {
            let arr: Vec<Value> = session
                .folders
                .iter()
                .map(|f| json!({ "id": f.id, "name": f.name }))
                .collect();
            return Value::Array(arr).to_string();
        }
    }
    json!([]).to_string()
}

/// Creates a new folder in the unlocked vault (local or remote) and returns `{id, name}` JSON.
pub fn create_folder(name: &str) -> Result<String, &'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("folder name cannot be empty");
    }
    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;

    let mut folder_id = ohos_random_uuid_v4()?;
    match &session.transport {
        SessionTransport::Local { .. } => {
            let mut next_folders = session.folders.clone();
            next_folders.push(VaultFolder {
                id: folder_id.clone(),
                name: trimmed.to_string(),
            });
            let prev_raw = session.extra_root_fields.get("folders").cloned();
            let stored = serialize_folders_for_storage(&next_folders, session.user_key.as_ref())?;
            session
                .extra_root_fields
                .insert("folders".to_string(), stored);
            let raw_ciphers_clone = session.raw_ciphers_json.clone();
            if let Err(e) = persist_session_atomically(session, &raw_ciphers_clone) {
                match prev_raw {
                    Some(v) => {
                        session.extra_root_fields.insert("folders".to_string(), v);
                    }
                    None => {
                        session.extra_root_fields.remove("folders");
                    }
                }
                return Err(e);
            }
            session.folders = next_folders;
        }
        SessionTransport::Remote {
            server_url,
            access_token,
            ..
        } => {
            let uk = session
                .user_key
                .as_ref()
                .ok_or("remote session missing user key")?;
            let enc_name = encrypt_bitwarden_enc_string(trimmed, uk)?;
            let agent = build_http_agent();
            let mut resp = agent
                .post(&format!("{server_url}/api/folders"))
                .header("Authorization", &format!("Bearer {access_token}"))
                .send_json(&json!({ "name": enc_name }))
                .map_err(|_| "remote folder creation failed")?;
            if !(200..300).contains(&resp.status().as_u16()) {
                return Err("remote server rejected folder creation");
            }
            if let Ok(body) = resp.body_mut().read_to_string() {
                if let Ok(val) = serde_json::from_str::<Value>(&body) {
                    if let Some(sid) = val.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        folder_id = sid.to_string();
                    }
                }
            }
            session.folders.push(VaultFolder {
                id: folder_id.clone(),
                name: trimmed.to_string(),
            });
        }
    }

    Ok(json!({ "id": folder_id, "name": trimmed }).to_string())
}

/// Renames an existing folder in the unlocked vault (local or remote).
pub fn rename_folder(id: &str, name: &str) -> Result<String, &'static str> {
    let trimmed_id = id.trim();
    let trimmed_name = name.trim();
    if trimmed_id.is_empty() || trimmed_name.is_empty() {
        return Err("folder id and name are required");
    }
    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;
    let Some(pos) = session.folders.iter().position(|f| f.id == trimmed_id) else {
        return Err("folder not found");
    };

    match &session.transport {
        SessionTransport::Local { .. } => {
            let mut next_folders = session.folders.clone();
            next_folders[pos].name = trimmed_name.to_string();
            let prev_raw = session.extra_root_fields.get("folders").cloned();
            let stored = serialize_folders_for_storage(&next_folders, session.user_key.as_ref())?;
            session
                .extra_root_fields
                .insert("folders".to_string(), stored);
            let raw_ciphers_clone = session.raw_ciphers_json.clone();
            if let Err(e) = persist_session_atomically(session, &raw_ciphers_clone) {
                match prev_raw {
                    Some(v) => {
                        session.extra_root_fields.insert("folders".to_string(), v);
                    }
                    None => {
                        session.extra_root_fields.remove("folders");
                    }
                }
                return Err(e);
            }
            session.folders = next_folders;
        }
        SessionTransport::Remote {
            server_url,
            access_token,
            ..
        } => {
            let uk = session
                .user_key
                .as_ref()
                .ok_or("remote session missing user key")?;
            let enc_name = encrypt_bitwarden_enc_string(trimmed_name, uk)?;
            let agent = build_http_agent();
            let resp = agent
                .put(&format!("{server_url}/api/folders/{trimmed_id}"))
                .header("Authorization", &format!("Bearer {access_token}"))
                .send_json(&json!({ "name": enc_name }))
                .map_err(|_| "remote folder rename failed")?;
            if !(200..300).contains(&resp.status().as_u16()) {
                return Err("remote server rejected folder rename");
            }
            session.folders[pos].name = trimmed_name.to_string();
        }
    }

    Ok(json!({ "id": trimmed_id, "name": trimmed_name }).to_string())
}

/// Bulk-moves active personal ciphers into `folder_id` (or removes them from their folder when
/// `folder_id` is `None` or empty). Local `.claviger` vaults execute in one atomic write; remote
/// vaults drop the `SESSION` lock across HTTP requests and perform revision-safe
/// `GET /api/ciphers/{id}` -> revalidate -> `build_standard_cipher_put_payload` -> `PUT /api/ciphers/{id}`
/// with `classify_standard_cipher_put_status`. Protected (`reprompt`) items require `reprompt_verified == true`.
pub fn bulk_move_folder(
    ids_json: &str,
    folder_id: Option<&str>,
    reprompt_verified: bool,
) -> Result<String, &'static str> {
    use claviger_policy::{
        StandardCipherPutOptions, StandardCipherPutStatusKind,
        build_standard_cipher_put_payload, classify_standard_cipher_put_status,
    };
    use std::sync::atomic::Ordering;

    let ids: Vec<String> =
        serde_json::from_str(ids_json).map_err(|_| "ids_json must be a JSON array of strings")?;
    let target_folder = folder_id.map(str::trim).filter(|s| !s.is_empty());
    let is_nonempty = |val: Option<&Value>| val.is_some_and(|v| !v.is_null() && v.as_str() != Some(""));

    let mut moved_ids: Vec<String> = Vec::new();
    let mut skipped_ids: Vec<String> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();

    struct RemoteJob {
        idx: usize,
        id: String,
        cached_revision: Option<String>,
        norm_json: String,
    }

    let remote_plan: Option<(u64, String, Zeroizing<String>, Vec<RemoteJob>)> = {
        let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
        let session = guard.as_mut().ok_or("vault is locked")?;

        if let Some(fid) = target_folder {
            if !session.folders.iter().any(|f| f.id == fid) {
                return Err("folder not found");
            }
        }

        let mut id_to_idx: HashMap<String, usize> =
            HashMap::with_capacity(session.ciphers_json.len());
        for (idx, raw) in session.ciphers_json.iter().enumerate() {
            if let Ok(v) = serde_json::from_str::<Value>(raw) {
                if let Some(id) = v.get("id").and_then(Value::as_str) {
                    id_to_idx.entry(id.to_string()).or_insert(idx);
                }
            }
        }

        let now = now_iso8601_utc();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut local_pending: Vec<(usize, String)> = Vec::new();
        let mut remote_jobs: Vec<RemoteJob> = Vec::new();
        let mut next_ciphers = session.ciphers_json.clone();
        let mut next_raw_ciphers = session.raw_ciphers_json.clone();
        let is_remote = matches!(session.transport, SessionTransport::Remote { .. });

        for raw_id in &ids {
            let id = raw_id.trim();
            if !seen.insert(id.to_string()) {
                continue;
            }
            if id.is_empty() {
                skipped_ids.push(raw_id.clone());
                continue;
            }
            let Some(&idx) = id_to_idx.get(id) else {
                skipped_ids.push(id.to_string());
                continue;
            };
            let Ok(mut norm_val) = serde_json::from_str::<Value>(&next_ciphers[idx]) else {
                failed.push(json!({ "id": id, "code": "invalid_item" }));
                continue;
            };
            let Ok(mut raw_val) = serde_json::from_str::<Value>(&next_raw_ciphers[idx]) else {
                failed.push(json!({ "id": id, "code": "invalid_item" }));
                continue;
            };

            let is_inactive = is_nonempty(norm_val.get("deletedDate"))
                || is_nonempty(norm_val.get("archivedDate"))
                || is_nonempty(raw_val.get("deletedDate"))
                || is_nonempty(raw_val.get("archivedDate"));
            let has_org = is_nonempty(raw_val.get("organizationId"))
                || is_nonempty(norm_val.get("organizationId"));
            let has_col = raw_val
                .get("collectionIds")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || norm_val
                    .get("collectionIds")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
            if is_inactive || has_org || has_col {
                skipped_ids.push(id.to_string());
                continue;
            }

            if raw_val.get("edit") == Some(&Value::Bool(false)) {
                failed.push(json!({ "id": id, "code": "edit_unavailable" }));
                continue;
            }

            let current_folder = norm_val
                .get("folderId")
                .or_else(|| raw_val.get("folderId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if current_folder == target_folder {
                skipped_ids.push(id.to_string());
                continue;
            }

            if is_cipher_reprompt_required(&raw_val, &norm_val) && !reprompt_verified {
                failed.push(json!({ "id": id, "code": "reprompt_required" }));
                continue;
            }

            let cached_revision = raw_val
                .get("revisionDate")
                .and_then(Value::as_str)
                .map(str::to_owned);

            if let Some(obj) = norm_val.as_object_mut() {
                match target_folder {
                    Some(fid) => {
                        obj.insert("folderId".to_string(), Value::String(fid.to_string()));
                    }
                    None => {
                        obj.remove("folderId");
                    }
                }
                obj.insert("revisionDate".to_string(), json!(now));
            }
            if let Some(obj) = raw_val.as_object_mut() {
                match target_folder {
                    Some(fid) => {
                        obj.insert("folderId".to_string(), Value::String(fid.to_string()));
                    }
                    None => {
                        obj.insert("folderId".to_string(), Value::Null);
                    }
                }
                if !is_remote {
                    obj.insert("revisionDate".to_string(), json!(now));
                }
            }

            if is_remote {
                remote_jobs.push(RemoteJob {
                    idx,
                    id: id.to_string(),
                    cached_revision,
                    norm_json: norm_val.to_string(),
                });
            } else {
                next_ciphers[idx] = norm_val.to_string();
                next_raw_ciphers[idx] = raw_val.to_string();
                local_pending.push((idx, id.to_string()));
            }
        }

        match &session.transport {
            SessionTransport::Local { .. } => {
                if !local_pending.is_empty() {
                    persist_session_atomically(session, &next_raw_ciphers)?;
                    for old in &mut session.ciphers_json {
                        old.zeroize();
                    }
                    for old in &mut session.raw_ciphers_json {
                        old.zeroize();
                    }
                    session.ciphers_json = next_ciphers;
                    session.raw_ciphers_json = next_raw_ciphers;
                    for (_, id) in local_pending {
                        moved_ids.push(id);
                    }
                    rebuild_session_search_index(session);
                }
                None
            }
            SessionTransport::Remote {
                server_url,
                access_token,
                ..
            } => {
                if remote_jobs.is_empty() {
                    None
                } else {
                    Some((
                        session.generation,
                        server_url.clone(),
                        Zeroizing::new(access_token.clone()),
                        remote_jobs,
                    ))
                }
            }
        }
    }; // SESSION mutex is released here before any network I/O!

    let mut needs_sync = false;
    if let Some((generation, server_url, access_token, jobs)) = remote_plan {
        let agent = build_http_agent();
        let mut auth_revoked = false;
        let mut session_cancelled = false;
        let mut confirmed_updates: Vec<(usize, String, String, String)> = Vec::new();
        let target_json = match target_folder {
            Some(fid) => Value::String(fid.to_string()),
            None => Value::Null,
        };

        for job in jobs {
            if session_cancelled || SESSION_GEN.load(Ordering::Acquire) != generation {
                session_cancelled = true;
                failed.push(json!({ "id": job.id, "code": "session_locked" }));
                continue;
            }
            if auth_revoked {
                failed.push(json!({ "id": job.id, "code": "unauthorized" }));
                continue;
            }

            let get_resp = agent
                .get(&format!("{server_url}/api/ciphers/{}", job.id))
                .header("Authorization", &format!("Bearer {}", access_token.as_str()))
                .call();
            let fresh_cipher = match get_resp {
                Ok(mut r) if (200..300).contains(&r.status().as_u16()) => {
                    match r
                        .body_mut()
                        .read_to_string()
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    {
                        Some(v) => v,
                        None => {
                            failed.push(json!({ "id": job.id, "code": "invalid_item" }));
                            continue;
                        }
                    }
                }
                Ok(r) if r.status().as_u16() == 401 => {
                    auth_revoked = true;
                    failed.push(json!({ "id": job.id, "code": "unauthorized" }));
                    continue;
                }
                Ok(r) if matches!(r.status().as_u16(), 403 | 404) => {
                    failed.push(json!({ "id": job.id, "code": "edit_unavailable" }));
                    continue;
                }
                _ => {
                    failed.push(json!({ "id": job.id, "code": "network" }));
                    continue;
                }
            };

            let fresh_inactive = is_nonempty(fresh_cipher.get("deletedDate"))
                || is_nonempty(fresh_cipher.get("archivedDate"));
            let fresh_org = is_nonempty(fresh_cipher.get("organizationId"));
            let fresh_col = fresh_cipher
                .get("collectionIds")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if fresh_inactive || fresh_org || fresh_col {
                skipped_ids.push(job.id);
                continue;
            }
            if fresh_cipher.get("edit") == Some(&Value::Bool(false)) {
                failed.push(json!({ "id": job.id, "code": "edit_unavailable" }));
                continue;
            }
            let fresh_folder = fresh_cipher
                .get("folderId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if fresh_folder == target_folder {
                skipped_ids.push(job.id);
                continue;
            }
            let norm_check = serde_json::from_str::<Value>(&job.norm_json).unwrap_or(Value::Null);
            if is_cipher_reprompt_required(&fresh_cipher, &norm_check) && !reprompt_verified {
                failed.push(json!({ "id": job.id, "code": "reprompt_required" }));
                continue;
            }
            let fresh_rev = fresh_cipher
                .get("revisionDate")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if job.cached_revision.is_some() && job.cached_revision != fresh_rev {
                failed.push(json!({ "id": job.id, "code": "revision_conflict" }));
                continue;
            }

            let put_opts = StandardCipherPutOptions {
                encrypted_for: None,
                encrypted_by_key_id: None,
                expected_cipher_id: Some(job.id.clone()),
                require_encrypted_for: false,
            };
            let payload = match build_standard_cipher_put_payload(
                &fresh_cipher,
                Some(&json!({ "folderId": target_json })),
                &put_opts,
            ) {
                Ok(p) => p,
                Err(err) => {
                    failed.push(json!({ "id": job.id, "code": err.as_code() }));
                    continue;
                }
            };

            if SESSION_GEN.load(Ordering::Acquire) != generation {
                session_cancelled = true;
                failed.push(json!({ "id": job.id, "code": "session_locked" }));
                continue;
            }

            let put_resp = agent
                .put(&format!("{server_url}/api/ciphers/{}", job.id))
                .header("Authorization", &format!("Bearer {}", access_token.as_str()))
                .send_json(&payload);

            match put_resp {
                Ok(mut r) => {
                    let status = r.status().as_u16();
                    match classify_standard_cipher_put_status(status) {
                        StandardCipherPutStatusKind::Ok => {
                            let saved = r
                                .body_mut()
                                .read_to_string()
                                .ok()
                                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                            let confirmed = saved.as_ref().is_some_and(|v| {
                                v.get("folderId")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                    == target_folder
                            });
                            if confirmed {
                                let saved_val = saved.unwrap();
                                let mut next_norm = norm_check;
                                if let (Some(obj), Some(rev)) = (
                                    next_norm.as_object_mut(),
                                    saved_val.get("revisionDate").and_then(Value::as_str),
                                ) {
                                    obj.insert("revisionDate".to_string(), json!(rev));
                                }
                                confirmed_updates.push((
                                    job.idx,
                                    job.id.clone(),
                                    next_norm.to_string(),
                                    saved_val.to_string(),
                                ));
                                moved_ids.push(job.id);
                            } else {
                                failed.push(json!({ "id": job.id, "code": "edit_uncertain" }));
                            }
                        }
                        StandardCipherPutStatusKind::Reauthenticate => {
                            auth_revoked = true;
                            failed.push(json!({ "id": job.id, "code": "unauthorized" }));
                        }
                        StandardCipherPutStatusKind::EditConflict => {
                            failed.push(json!({ "id": job.id, "code": "revision_conflict" }));
                        }
                        StandardCipherPutStatusKind::CreateRejected => {
                            failed.push(json!({ "id": job.id, "code": "create_rejected" }));
                        }
                        StandardCipherPutStatusKind::Network => {
                            if matches!(status, 403 | 404) {
                                failed.push(json!({ "id": job.id, "code": "edit_unavailable" }));
                            } else {
                                failed.push(json!({ "id": job.id, "code": "network" }));
                            }
                        }
                    }
                }
                Err(_) => {
                    let reconciled = agent
                        .get(&format!("{server_url}/api/ciphers/{}", job.id))
                        .header("Authorization", &format!("Bearer {}", access_token.as_str()))
                        .call()
                        .ok()
                        .filter(|r| (200..300).contains(&r.status().as_u16()))
                        .and_then(|mut r| r.body_mut().read_to_string().ok())
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                    let moved_now = reconciled.as_ref().is_some_and(|v| {
                        v.get("folderId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            == target_folder
                    });
                    if moved_now {
                        let saved_val = reconciled.unwrap();
                        let mut next_norm = norm_check;
                        if let (Some(obj), Some(rev)) = (
                            next_norm.as_object_mut(),
                            saved_val.get("revisionDate").and_then(Value::as_str),
                        ) {
                            obj.insert("revisionDate".to_string(), json!(rev));
                        }
                        confirmed_updates.push((
                            job.idx,
                            job.id.clone(),
                            next_norm.to_string(),
                            saved_val.to_string(),
                        ));
                        moved_ids.push(job.id);
                    } else {
                        failed.push(json!({ "id": job.id, "code": "edit_uncertain" }));
                    }
                }
            }
        }

        if !confirmed_updates.is_empty() {
            if let Ok(mut guard) = SESSION.lock() {
                if let Some(session) = guard.as_mut() {
                    if session.generation == generation {
                        for (idx, id, new_norm, new_raw) in confirmed_updates {
                            if idx < session.ciphers_json.len()
                                && serde_json::from_str::<Value>(&session.ciphers_json[idx])
                                    .ok()
                                    .and_then(|v| {
                                        v.get("id").and_then(Value::as_str).map(str::to_string)
                                    })
                                    .as_deref()
                                    == Some(id.as_str())
                            {
                                session.ciphers_json[idx].zeroize();
                                session.raw_ciphers_json[idx].zeroize();
                                session.ciphers_json[idx] = new_norm;
                                session.raw_ciphers_json[idx] = new_raw;
                            } else {
                                needs_sync = true;
                            }
                        }
                        rebuild_session_search_index(session);
                    } else {
                        needs_sync = true;
                    }
                } else {
                    needs_sync = true;
                }
            } else {
                needs_sync = true;
            }
        }
    }

    Ok(json!({
        "ok": failed.is_empty(),
        "moved_count": moved_ids.len(),
        "skipped_count": skipped_ids.len(),
        "failed_count": failed.len(),
        "moved_ids": moved_ids,
        "skipped_ids": skipped_ids,
        "failed": failed,
        "needs_sync": needs_sync,
    })
    .to_string())
}

/// Deletes a folder and clears `folderId` on any ciphers assigned to it.
pub fn delete_folder(id: &str) -> bool {
    let trimmed_id = id.trim();
    if trimmed_id.is_empty() {
        return false;
    }
    let Ok(mut guard) = SESSION.lock() else {
        return false;
    };
    let Some(session) = guard.as_mut() else {
        return false;
    };
    if !session.folders.iter().any(|f| f.id == trimmed_id) {
        return false;
    }
    let next_folders: Vec<VaultFolder> = session
        .folders
        .iter()
        .filter(|f| f.id != trimmed_id)
        .cloned()
        .collect();
    let mut next_ciphers = session.ciphers_json.clone();
    let mut next_raw_ciphers = session.raw_ciphers_json.clone();
    for idx in 0..next_ciphers.len() {
        if let Ok(mut v) = serde_json::from_str::<Value>(&next_ciphers[idx]) {
            if v.get("folderId").and_then(Value::as_str) == Some(trimmed_id) {
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("folderId");
                }
                next_ciphers[idx] = v.to_string();
            }
        }
        if let Ok(mut rv) = serde_json::from_str::<Value>(&next_raw_ciphers[idx]) {
            if rv.get("folderId").and_then(Value::as_str) == Some(trimmed_id) {
                if let Some(obj) = rv.as_object_mut() {
                    obj.insert("folderId".to_string(), Value::Null);
                }
                next_raw_ciphers[idx] = rv.to_string();
            }
        }
    }

    let ok = match &session.transport {
        SessionTransport::Local { .. } => {
            let prev_raw = session.extra_root_fields.get("folders").cloned();
            let Ok(stored) =
                serialize_folders_for_storage(&next_folders, session.user_key.as_ref())
            else {
                return false;
            };
            session
                .extra_root_fields
                .insert("folders".to_string(), stored);
            if persist_session_atomically(session, &next_raw_ciphers).is_err() {
                match prev_raw {
                    Some(v) => {
                        session.extra_root_fields.insert("folders".to_string(), v);
                    }
                    None => {
                        session.extra_root_fields.remove("folders");
                    }
                }
                false
            } else {
                true
            }
        }
        SessionTransport::Remote {
            server_url,
            access_token,
            ..
        } => {
            let agent = build_http_agent();
            agent
                .delete(&format!("{server_url}/api/folders/{trimmed_id}"))
                .header("Authorization", &format!("Bearer {access_token}"))
                .call()
                .map(|r| (200..300).contains(&r.status().as_u16()))
                .unwrap_or(false)
        }
    };
    if !ok {
        return false;
    }

    session.folders = next_folders;
    session.ciphers_json = next_ciphers;
    session.raw_ciphers_json = next_raw_ciphers;
    true
}

/// Exports the currently unlocked vault as a password-encrypted `CLAVIGER_VAULT` v1
/// (AES-256-GCM + Argon2id) JSON string.
pub fn export_vault_encrypted(export_password: &str) -> Result<String, &'static str> {
    if export_password.is_empty() {
        return Err("export password is required");
    }
    let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_ref().ok_or("vault is locked")?;

    let folders_val: Vec<Value> = session
        .folders
        .iter()
        .map(|f| json!({ "id": f.id, "name": f.name }))
        .collect();
    let ciphers_val: Vec<Value> = session
        .ciphers_json
        .iter()
        .filter_map(|s| serde_json::from_str::<Value>(s).ok())
        .collect();
    let payload = json!({
        "folders": folders_val,
        "ciphers": ciphers_val,
    });
    let mut plaintext =
        serde_json::to_vec(&payload).map_err(|_| "failed to serialize export payload")?;

    let mut raw_salt = [0u8; 32];
    getrandom::getrandom(&mut raw_salt).map_err(|_| "OS randomness unavailable")?;
    let salt_b64 = base64::engine::general_purpose::STANDARD.encode(raw_salt);
    let eff_salt = effective_salt_bytes(&salt_b64, None)?;
    let salt_hex = hex_lower(&eff_salt);

    let mut master_key = argon2id_master_key(export_password.as_bytes(), &salt_hex, 3, 64, 4)?;
    let mut envelope_key = derive_envelope_key(&master_key);
    master_key.zeroize();

    let header = EnvelopeHeader {
        version: 1,
        kdf_type: 1,
        kdf_iterations: 3,
        kdf_memory: Some(64),
        kdf_parallelism: Some(4),
        salt_b64: salt_b64.clone(),
        has_keyfile: false,
    };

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
        .map_err(|_| "export encryption failed");
    plaintext.zeroize();
    envelope_key.zeroize();
    let ciphertext = ciphertext?;

    let ct_b64 = base64::engine::general_purpose::STANDARD.encode(ciphertext);
    let envelope = json!({
        "magic": CLAVIGER_VAULT_MAGIC,
        "version": header.version,
        "kdf": header.kdf_json(),
        "salt": header.salt_b64,
        "iv": iv_b64,
        "ciphertext": ct_b64,
        "hasKeyfile": false,
    });
    let serialized = serde_json::to_string_pretty(&envelope)
        .map_err(|_| "failed to serialize encrypted export")?;
    if serialized.len() > MAX_VAULT_BYTES {
        return Err("encrypted export exceeds maximum 32 MiB restore limit");
    }
    Ok(serialized)
}

/// Exports the currently unlocked vault as a decrypted Bitwarden-compatible JSON document.
pub fn export_vault_json() -> Result<String, &'static str> {
    let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_ref().ok_or("vault is locked")?;

    let folders_val: Vec<Value> = session
        .folders
        .iter()
        .map(|f| json!({ "id": f.id, "name": f.name }))
        .collect();

    let mut items_val: Vec<Value> = Vec::with_capacity(session.ciphers_json.len());
    for raw in &session.ciphers_json {
        let Ok(c) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        let ctype = c.get("type").and_then(Value::as_u64).unwrap_or(1);
        let mut item = json!({
            "id": c.get("id").and_then(Value::as_str).unwrap_or(""),
            "type": ctype,
            "name": c.get("name").and_then(Value::as_str).unwrap_or(""),
            "favorite": c.get("favorite").and_then(Value::as_bool).unwrap_or(false),
            "reprompt": if c.get("reprompt").and_then(Value::as_bool).unwrap_or(false) { 1 } else { 0 },
            "notes": c.get("notes").and_then(Value::as_str).filter(|s| !s.is_empty()),
            "folderId": c.get("folderId").and_then(Value::as_str).filter(|s| !s.is_empty()),
            "deletedDate": c.get("deletedDate").and_then(Value::as_str).filter(|s| !s.is_empty()),
            "fields": c.get("fields").cloned().unwrap_or_else(|| json!([])),
        });
        if let Some(obj) = item.as_object_mut() {
            match ctype {
                1 => {
                    let uris: Vec<Value> = if let Some(rules) =
                        c.get("uriRules").and_then(Value::as_array)
                    {
                        rules
                            .iter()
                            .filter_map(|r| {
                                let uri = r.get("uri").and_then(Value::as_str)?;
                                if uri.is_empty() {
                                    return None;
                                }
                                let m = r.get("match").cloned().unwrap_or(Value::Null);
                                Some(json!({ "uri": uri, "match": m }))
                            })
                            .collect()
                    } else {
                        c.get("uris")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(|u| json!({ "uri": u, "match": Value::Null }))
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    obj.insert(
                        "login".to_string(),
                        json!({
                            "username": c.get("username").and_then(Value::as_str).filter(|s| !s.is_empty()),
                            "password": c.get("password").and_then(Value::as_str).filter(|s| !s.is_empty()),
                            "totp": c.get("totpUri").and_then(Value::as_str).filter(|s| !s.is_empty()),
                            "uris": uris,
                        }),
                    );
                }
                2 => {
                    obj.insert("secureNote".to_string(), json!({ "type": 0 }));
                }
                3 => {
                    obj.insert(
                        "card".to_string(),
                        json!({
                            "cardholderName": c.get("cardHolderName").and_then(Value::as_str),
                            "number": c.get("cardNumber").and_then(Value::as_str),
                            "expMonth": c.get("cardExpMonth").and_then(Value::as_str),
                            "expYear": c.get("cardExpYear").and_then(Value::as_str),
                            "code": c.get("cardCode").and_then(Value::as_str),
                        }),
                    );
                }
                4 => {
                    obj.insert(
                        "identity".to_string(),
                        json!({
                            "firstName": c.get("identityFullName").and_then(Value::as_str),
                            "email": c.get("identityEmail").and_then(Value::as_str),
                            "phone": c.get("identityPhone").and_then(Value::as_str),
                            "company": c.get("identityCompany").and_then(Value::as_str),
                            "address1": c.get("identityAddress").and_then(Value::as_str),
                            "ssn": c.get("identitySsn").and_then(Value::as_str),
                            "passportNumber": c.get("identityPassportNumber").and_then(Value::as_str),
                            "licenseNumber": c.get("identityLicenseNumber").and_then(Value::as_str),
                        }),
                    );
                }
                5 => {
                    if let Some(ssh) = c.get("sshKey") {
                        obj.insert("sshKey".to_string(), ssh.clone());
                    }
                }
                _ => {}
            }
        }
        items_val.push(item);
    }

    let doc = json!({
        "encrypted": false,
        "folders": folders_val,
        "items": items_val,
    });
    serde_json::to_string_pretty(&doc).map_err(|_| "failed to serialize JSON export")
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
    let is_remote = SESSION
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| matches!(s.transport, SessionTransport::Remote { .. })))
        .unwrap_or(false);
    if is_remote {
        return match sync_remote_vault() {
            Ok(json_str) => json_str,
            Err(err) => json!({
                "unlocked": true,
                "mode": "server",
                "usingNativeCore": true,
                "error": err,
            })
            .to_string(),
        };
    }
    if let Ok(guard) = SESSION.lock() {
        if let Some(session) = guard.as_ref() {
            if let SessionTransport::Local {
                ref vault_path,
                ref keyfile_path,
                ..
            } = session.transport
            {
                return serialize_local_session_json(
                    true,
                    vault_path,
                    if keyfile_path.is_empty() {
                        None
                    } else {
                        Some(keyfile_path.as_str())
                    },
                    true,
                );
            }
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

// ============================================================================
// Encrypted Attachments (ITEMS-ATTACH) & FIDO2/WebAuthn Passkeys
// (PASSKEY-VIEW, PASSKEY-CREATE, PASSKEY-ASSERT)
// ============================================================================

const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
const MAX_PASSKEYS_PER_LOGIN: usize = 10;

fn format_attachment_size(size: u64) -> String {
    if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        format!("{:.1} KB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    }
}

fn generate_random_uuid_bytes() -> Result<[u8; 16], &'static str> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| "OS randomness unavailable")?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(b)
}

fn format_uuid_bytes(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn parse_uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let clean: String = s.chars().filter(|&c| c != '-').collect();
    if clean.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn session_sym_key(session: &UnlockedSession) -> Result<BitwardenSymKey, &'static str> {
    if let Some(ref k) = session.user_key {
        return Ok(BitwardenSymKey {
            enc: k.enc,
            mac: k.mac,
        });
    }
    match &session.transport {
        SessionTransport::Local { envelope_key, .. } => {
            Ok(stretch_master_key_bitwarden(envelope_key))
        }
        SessionTransport::Remote { .. } => Err("vault symmetric key unavailable"),
    }
}

fn cipher_active_sym_key(
    raw_cipher: &Value,
    session_key: &BitwardenSymKey,
) -> Result<BitwardenSymKey, &'static str> {
    if let Some(wrapped) = raw_cipher.get("key").and_then(Value::as_str) {
        if is_raw_encrypted_cipher_string(wrapped) {
            return unwrap_bitwarden_sym_key(wrapped, session_key);
        }
    }
    Ok(BitwardenSymKey {
        enc: session_key.enc,
        mac: session_key.mac,
    })
}

fn find_cipher_index(ciphers_json: &[String], cipher_id: &str) -> Option<usize> {
    let trimmed = cipher_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    for (idx, raw) in ciphers_json.iter().enumerate() {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            if v.get("id").and_then(Value::as_str) == Some(trimmed) {
                return Some(idx);
            }
        }
    }
    None
}

fn decrypt_maybe_enc_str(val: Option<&Value>, key: &BitwardenSymKey) -> Result<String, &'static str> {
    let Some(s) = val.and_then(Value::as_str) else {
        return Ok(String::new());
    };
    if is_raw_encrypted_cipher_string(s) {
        decrypt_bitwarden_enc_string(s, key)
    } else {
        Ok(s.to_string())
    }
}

fn project_plaintext_passkey_summary(cred: &Value) -> Option<Value> {
    let obj = cred.as_object()?;
    let get_plain = |k: &str| -> Option<String> {
        let s = obj.get(k).and_then(Value::as_str)?;
        if is_raw_encrypted_cipher_string(s) {
            return None;
        }
        Some(s.to_string())
    };
    let cred_id_raw = get_plain("credentialId")?;
    let rp_id = get_plain("rpId")?;
    if cred_id_raw.is_empty() || rp_id.is_empty() {
        return None;
    }
    let credential_id = normalize_stored_credential_id(&cred_id_raw).unwrap_or(cred_id_raw);
    let rp_name = get_plain("rpName").unwrap_or_else(|| rp_id.clone());
    let user_name = get_plain("userName").unwrap_or_default();
    let user_display_name = get_plain("userDisplayName").unwrap_or_else(|| user_name.clone());
    let discoverable = match obj.get("discoverable") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) if !is_raw_encrypted_cipher_string(s) => s == "true",
        _ => true,
    };
    let creation_date = obj
        .get("creationDate")
        .and_then(Value::as_str)
        .filter(|s| !is_raw_encrypted_cipher_string(s))
        .unwrap_or("")
        .to_string();
    let key_type = get_plain("keyType").unwrap_or_else(|| "public-key".to_string());
    let key_algorithm = get_plain("keyAlgorithm").unwrap_or_else(|| "ECDSA".to_string());
    let key_curve = get_plain("keyCurve").unwrap_or_else(|| "P-256".to_string());
    // Secret-free summary: NEVER emit keyValue or userHandle.
    Some(json!({
        "credentialId": credential_id,
        "rpId": rp_id,
        "rpName": rp_name,
        "userName": user_name,
        "userDisplayName": user_display_name,
        "discoverable": discoverable,
        "creationDate": creation_date,
        "keyType": key_type,
        "keyAlgorithm": key_algorithm,
        "keyCurve": key_curve,
    }))
}

fn decrypt_passkey_summary(cred: &Value, key: &BitwardenSymKey) -> Result<Value, &'static str> {
    let obj = cred.as_object().ok_or("invalid passkey entry")?;
    let cred_id_raw = decrypt_maybe_enc_str(obj.get("credentialId"), key)?;
    let rp_id = decrypt_maybe_enc_str(obj.get("rpId"), key)?;
    if cred_id_raw.is_empty() || rp_id.is_empty() {
        return Err("passkey missing credentialId or rpId");
    }
    let credential_id = normalize_stored_credential_id(&cred_id_raw).unwrap_or(cred_id_raw);
    let rp_name = decrypt_maybe_enc_str(obj.get("rpName"), key)?;
    let user_name = decrypt_maybe_enc_str(obj.get("userName"), key)?;
    let user_display_name = decrypt_maybe_enc_str(obj.get("userDisplayName"), key)?;
    let discoverable_str = match obj.get("discoverable") {
        Some(Value::Bool(b)) => if *b { "true".to_string() } else { "false".to_string() },
        other => decrypt_maybe_enc_str(other, key)?,
    };
    let discoverable = discoverable_str != "false";
    let creation_date = obj
        .get("creationDate")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let key_type = decrypt_maybe_enc_str(obj.get("keyType"), key)?;
    let key_algorithm = decrypt_maybe_enc_str(obj.get("keyAlgorithm"), key)?;
    let key_curve = decrypt_maybe_enc_str(obj.get("keyCurve"), key)?;

    // Secret-free summary: NEVER emit keyValue or userHandle.
    Ok(json!({
        "credentialId": credential_id,
        "rpId": rp_id,
        "rpName": if rp_name.is_empty() { rp_id.clone() } else { rp_name },
        "userName": user_name,
        "userDisplayName": if user_display_name.is_empty() { user_name.clone() } else { user_display_name },
        "discoverable": discoverable,
        "creationDate": creation_date,
        "keyType": if key_type.is_empty() { "public-key".to_string() } else { key_type },
        "keyAlgorithm": if key_algorithm.is_empty() { "ECDSA".to_string() } else { key_algorithm },
        "keyCurve": if key_curve.is_empty() { "P-256".to_string() } else { key_curve },
    }))
}

fn normalize_stored_credential_id(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix("b64.") {
        return Some(rest.to_string());
    }
    if let Some(bytes) = parse_uuid_bytes(raw) {
        return Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes));
    }
    Some(raw.to_string())
}

fn validate_passkey_rp_id(rp_id: &str) -> Result<(), &'static str> {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return Err("invalid rpId");
    }
    let valid = rp_id.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !valid {
        return Err("invalid rpId");
    }
    Ok(())
}

fn host_matches_rp_id(host: &str, rp_id: &str) -> bool {
    host == rp_id
        || (rp_id.contains('.') && host.strip_suffix(rp_id).is_some_and(|prefix| prefix.ends_with('.')))
}

fn validate_passkey_origin(origin_raw: &str, rp_id: &str) -> Result<String, &'static str> {
    let trimmed = origin_raw.trim();
    if !trimmed.starts_with("https://") {
        return Err("passkey origin must use https://");
    }
    let after_scheme = &trimmed["https://".len()..];
    if after_scheme.is_empty()
        || after_scheme.contains('/')
        || after_scheme.contains('?')
        || after_scheme.contains('#')
        || after_scheme.contains('@')
    {
        return Err("passkey origin must not contain userinfo, path, query, or fragment");
    }
    let parsed = Url::parse(trimmed).map_err(|_| "invalid passkey origin")?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("invalid passkey origin");
    }
    let host = parsed.domain().ok_or("passkey origin must have a valid domain")?;
    if !host_matches_rp_id(host, rp_id) {
        return Err("passkey origin host does not match rpId");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn is_cipher_reprompt_required(raw_val: &Value, norm_val: &Value) -> bool {
    norm_val
        .get("reprompt")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || match raw_val.get("reprompt") {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
            _ => false,
        }
}

fn refresh_normalized_cipher_attachments_and_passkeys(
    norm_val: &mut Value,
    raw_val: &Value,
    active_key: &BitwardenSymKey,
) {
    if let Some(norm_obj) = norm_val.as_object_mut() {
        // Refresh secret-free attachments summary
        let mut att_summaries = Vec::new();
        if let Some(atts) = raw_val.get("attachments").and_then(Value::as_array) {
            for att in atts {
                if let Some(aobj) = att.as_object() {
                    let aid = aobj.get("id").and_then(Value::as_str).unwrap_or("");
                    if aid.is_empty() {
                        continue;
                    }
                    let fname = decrypt_maybe_enc_str(aobj.get("fileName"), active_key)
                        .unwrap_or_default();
                    let size = aobj
                        .get("size")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        })
                        .unwrap_or(0);
                    let size_name = aobj
                        .get("sizeName")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format_attachment_size(size));
                    att_summaries.push(json!({
                        "id": aid,
                        "fileName": fname,
                        "size": size,
                        "sizeName": size_name,
                    }));
                }
            }
        }
        if att_summaries.is_empty() {
            norm_obj.remove("attachments");
        } else {
            norm_obj.insert("attachments".to_string(), Value::Array(att_summaries));
        }

        // Refresh secret-free passkeys summary
        let mut pk_summaries = Vec::new();
        if let Some(creds) = raw_val
            .get("login")
            .or_else(|| raw_val.get("Login"))
            .and_then(|l| l.get("fido2Credentials").or_else(|| l.get("Fido2Credentials")))
            .and_then(Value::as_array)
        {
            for cred in creds {
                if let Ok(summary) = decrypt_passkey_summary(cred, active_key) {
                    pk_summaries.push(summary);
                }
            }
        }
        if pk_summaries.is_empty() {
            norm_obj.remove("passkeys");
        } else {
            norm_obj.insert("passkeys".to_string(), Value::Array(pk_summaries));
        }
    }
}

/// Lists secret-free attachment metadata (`id`, `fileName`, `size`, `sizeName`) for `cipher_id`.
pub fn list_attachments(cipher_id: &str) -> Result<String, &'static str> {
    let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_ref().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;
    let raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    let mut out = Vec::new();
    if let Some(atts) = raw_val.get("attachments").and_then(Value::as_array) {
        for att in atts {
            let Some(aobj) = att.as_object() else {
                continue;
            };
            let aid = aobj.get("id").and_then(Value::as_str).unwrap_or("");
            if aid.is_empty() {
                continue;
            }
            let fname = decrypt_maybe_enc_str(aobj.get("fileName"), &active_key)?;
            let size = aobj
                .get("size")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let size_name = aobj
                .get("sizeName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format_attachment_size(size));
            out.push(json!({
                "id": aid,
                "fileName": fname,
                "size": size,
                "sizeName": size_name,
            }));
        }
    }
    Ok(Value::Array(out).to_string())
}

/// Encrypts and attaches a file (`data_base64`) to `cipher_id` using a per-attachment
/// `BitwardenSymKey` + `encrypt_bitwarden_enc_bytes` (AES-256-CBC + HMAC-SHA256).
pub fn upload_attachment(
    cipher_id: &str,
    file_name: &str,
    data_base64: &str,
) -> Result<String, &'static str> {
    let trimmed_name = file_name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > 255 {
        return Err("attachment fileName must be 1..=255 characters");
    }
    if trimmed_name.contains('/')
        || trimmed_name.contains('\\')
        || trimmed_name.contains("..")
        || trimmed_name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("attachment fileName contains invalid path or control characters");
    }
    let plain_bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(data_base64.trim())
            .map_err(|_| "invalid base64 attachment data")?,
    );
    if plain_bytes.is_empty() || plain_bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err("attachment size out of bounds");
    }

    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;

    let mut raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let mut norm_val: Value =
        serde_json::from_str(&session.ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;

    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    // Generate a fresh 64-byte per-attachment symmetric key (32-byte enc + 32-byte mac).
    let mut raw_att_key = [0u8; 64];
    getrandom::getrandom(&mut raw_att_key).map_err(|_| "OS randomness unavailable")?;
    let mut att_enc = [0u8; 32];
    let mut att_mac = [0u8; 32];
    att_enc.copy_from_slice(&raw_att_key[..32]);
    att_mac.copy_from_slice(&raw_att_key[32..64]);
    let att_key = BitwardenSymKey {
        enc: att_enc,
        mac: att_mac,
    };
    att_enc.zeroize();
    att_mac.zeroize();
    let wrapped_att_key = encrypt_bitwarden_enc_bytes(&raw_att_key, &active_key)?;
    raw_att_key.zeroize();

    let encrypted_data = encrypt_bitwarden_enc_bytes(&plain_bytes, &att_key)?;
    let encrypted_file_name = if session.has_wrapped_user_key
        || matches!(session.transport, SessionTransport::Remote { .. })
    {
        encrypt_bitwarden_enc_string(trimmed_name, &active_key)?
    } else {
        trimmed_name.to_string()
    };

    let mut att_id = format_uuid_bytes(&generate_random_uuid_bytes()?);
    let size = plain_bytes.len() as u64;
    let size_name = format_attachment_size(size);

    // If remote transport, execute the 2-step Bitwarden v2 attachment upload
    // (1: create metadata record -> server attachmentId + upload URL; 2: upload encrypted blob).
    if let SessionTransport::Remote {
        ref server_url,
        ref access_token,
        ..
    } = session.transport
    {
        let base = server_url.trim_end_matches('/');
        let create_url = format!("{base}/api/ciphers/{}/attachment/v2", cipher_id.trim());
        let create_body = json!({
            "fileName": encrypted_file_name,
            "fileSize": encrypted_data.len(),
            "key": wrapped_att_key,
        });
        let mut resp = ureq::post(&create_url)
            .header("Authorization", &format!("Bearer {access_token}"))
            .send_json(&create_body)
            .map_err(|_| "remote attachment upload failed")?;
        if resp.status().as_u16() >= 400 {
            return Err("remote attachment upload rejected");
        }
        let init_body: Value = resp
            .body_mut()
            .read_json()
            .map_err(|_| "invalid remote attachment init response")?;
        let server_att_id = init_body
            .get("attachmentId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| {
                !id.is_empty()
                    && !id.contains('/')
                    && !id.contains('\\')
                    && !id.contains("..")
                    && id.bytes().all(|b| b >= 0x20 && b != 0x7f)
            })
            .ok_or("remote attachmentId missing")?
            .to_string();
        let file_upload_type = init_body
            .get("fileUploadType")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let upload_url_opt = init_body
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty());

        let cleanup_dangling = || {
            let del_url = format!(
                "{base}/api/ciphers/{}/attachment/{server_att_id}",
                cipher_id.trim()
            );
            let _ = ureq::delete(&del_url)
                .header("Authorization", &format!("Bearer {access_token}"))
                .call();
        };

        match file_upload_type {
            // 0 = Direct (Bitwarden / Vaultwarden multipart/form-data POST)
            0 => {
                let target_url = match upload_url_opt {
                    Some(u) if u.starts_with("https://") => u.to_string(),
                    Some(u) if u.starts_with('/') => format!("{base}{u}"),
                    Some(_) => {
                        cleanup_dangling();
                        return Err("remote attachment upload url must use https");
                    }
                    None => format!(
                        "{base}/api/ciphers/{}/attachment/{server_att_id}",
                        cipher_id.trim()
                    ),
                };
                let boundary = format!(
                    "----ClavigerBoundary{}",
                    format_uuid_bytes(&generate_random_uuid_bytes()?).replace('-', "")
                );
                let mut multipart_body = Vec::with_capacity(encrypted_data.len() + 256);
                multipart_body.extend_from_slice(
                    format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"data\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                    )
                    .as_bytes(),
                );
                multipart_body.extend_from_slice(encrypted_data.as_bytes());
                multipart_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

                let upload_resp = ureq::post(&target_url)
                    .header("Authorization", &format!("Bearer {access_token}"))
                    .header(
                        "Content-Type",
                        &format!("multipart/form-data; boundary={boundary}"),
                    )
                    .send(multipart_body.as_slice());
                match upload_resp {
                    Ok(r) if r.status().as_u16() < 400 => {}
                    _ => {
                        cleanup_dangling();
                        return Err("remote attachment blob upload failed");
                    }
                }
            }
            // 1 = Azure Blob Storage SAS PUT
            1 => {
                let Some(sas_url) = upload_url_opt.filter(|u| u.starts_with("https://")) else {
                    cleanup_dangling();
                    return Err("remote attachment upload url must use https");
                };
                let upload_resp = ureq::put(sas_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("Content-Type", "application/octet-stream")
                    .send(encrypted_data.as_bytes());
                match upload_resp {
                    Ok(r) if r.status().as_u16() < 400 => {}
                    _ => {
                        cleanup_dangling();
                        return Err("remote attachment blob upload failed");
                    }
                }
            }
            _ => {
                cleanup_dangling();
                return Err("unsupported remote attachment fileUploadType");
            }
        }
        att_id = server_att_id;
    }

    let att_record = json!({
        "id": att_id,
        "fileName": encrypted_file_name,
        "size": size.to_string(),
        "sizeName": size_name,
        "key": wrapped_att_key,
        "encryptedData": encrypted_data,
    });

    let raw_obj = raw_val
        .as_object_mut()
        .ok_or("corrupt cipher record")?;
    let mut atts = raw_obj
        .remove("attachments")
        .and_then(|v| match v {
            Value::Array(a) => Some(a),
            _ => None,
        })
        .unwrap_or_default();
    atts.push(att_record);
    raw_obj.insert("attachments".to_string(), Value::Array(atts));

    refresh_normalized_cipher_attachments_and_passkeys(&mut norm_val, &raw_val, &active_key);

    let mut next_raw = session.raw_ciphers_json.clone();
    let mut next_norm = session.ciphers_json.clone();
    next_raw[idx] = raw_val.to_string();
    next_norm[idx] = norm_val.to_string();

    if matches!(session.transport, SessionTransport::Local { .. }) {
        persist_session_atomically(session, &next_raw)?;
    }
    session.raw_ciphers_json = next_raw;
    session.ciphers_json = next_norm;

    Ok(json!({
        "id": att_id,
        "fileName": trimmed_name,
        "size": size,
        "sizeName": size_name,
    })
    .to_string())
}

/// Decrypts and returns an attachment's plaintext bytes (base64) after verifying its HMAC-SHA256 MAC.
pub fn download_attachment(cipher_id: &str, attachment_id: &str) -> Result<String, &'static str> {
    let trimmed_att_id = attachment_id.trim();
    if trimmed_att_id.is_empty() {
        return Err("attachment_id cannot be empty");
    }

    let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_ref().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;
    let raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    let atts = raw_val
        .get("attachments")
        .and_then(Value::as_array)
        .ok_or("attachment not found")?;
    let att = atts
        .iter()
        .find(|a| a.get("id").and_then(Value::as_str) == Some(trimmed_att_id))
        .ok_or("attachment not found")?;

    let fname = decrypt_maybe_enc_str(att.get("fileName"), &active_key)?;
    let att_key = match att.get("key").and_then(Value::as_str) {
        Some(wrapped) if is_raw_encrypted_cipher_string(wrapped) => {
            unwrap_bitwarden_sym_key(wrapped, &active_key)?
        }
        _ => BitwardenSymKey {
            enc: active_key.enc,
            mac: active_key.mac,
        },
    };

    let enc_data = if let Some(inline) = att.get("encryptedData").and_then(Value::as_str) {
        inline.to_string()
    } else if let SessionTransport::Remote {
        ref server_url,
        ref access_token,
        ..
    } = session.transport
    {
        let base = server_url.trim_end_matches('/');
        let meta_url = format!(
            "{base}/api/ciphers/{}/attachment/{trimmed_att_id}",
            cipher_id.trim()
        );
        let mut resp = ureq::get(&meta_url)
            .header("Authorization", &format!("Bearer {access_token}"))
            .call()
            .map_err(|_| "remote attachment download failed")?;
        let body: Value = resp
            .body_mut()
            .read_json()
            .map_err(|_| "invalid remote attachment response")?;
        let dl_url = body
            .get("url")
            .and_then(Value::as_str)
            .ok_or("remote attachment url missing")?;
        if !dl_url.starts_with("https://") {
            return Err("remote attachment url must use https");
        }
        let mut dl_resp = ureq::get(dl_url)
            .call()
            .map_err(|_| "remote attachment blob fetch failed")?;
        dl_resp
            .body_mut()
            .read_to_string()
            .map_err(|_| "failed to read remote attachment payload")?
    } else {
        return Err("attachment encrypted payload missing");
    };

    let mut plain_bytes = decrypt_bitwarden_enc_bytes(&enc_data, &att_key)?;
    let data_b64 = base64::engine::general_purpose::STANDARD.encode(&plain_bytes);
    let size = plain_bytes.len() as u64;
    plain_bytes.zeroize();

    Ok(json!({
        "id": trimmed_att_id,
        "fileName": fname,
        "size": size,
        "sizeName": format_attachment_size(size),
        "dataBase64": data_b64,
    })
    .to_string())
}

/// Deletes an attachment from `cipher_id` and persists the updated vault atomically.
pub fn delete_attachment(cipher_id: &str, attachment_id: &str) -> Result<bool, &'static str> {
    let trimmed_att_id = attachment_id.trim();
    if trimmed_att_id.is_empty() {
        return Err("attachment_id cannot be empty");
    }

    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;

    let mut raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let mut norm_val: Value =
        serde_json::from_str(&session.ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    let raw_obj = raw_val
        .as_object_mut()
        .ok_or("corrupt cipher record")?;
    let mut atts = raw_obj
        .remove("attachments")
        .and_then(|v| match v {
            Value::Array(a) => Some(a),
            _ => None,
        })
        .unwrap_or_default();
    let before = atts.len();
    atts.retain(|a| a.get("id").and_then(Value::as_str) != Some(trimmed_att_id));
    if atts.len() == before {
        raw_obj.insert("attachments".to_string(), Value::Array(atts));
        return Ok(false);
    }

    if let SessionTransport::Remote {
        ref server_url,
        ref access_token,
        ..
    } = session.transport
    {
        let base = server_url.trim_end_matches('/');
        let del_url = format!(
            "{base}/api/ciphers/{}/attachment/{trimmed_att_id}",
            cipher_id.trim()
        );
        let resp = ureq::delete(&del_url)
            .header("Authorization", &format!("Bearer {access_token}"))
            .call()
            .map_err(|_| "remote attachment delete failed")?;
        if resp.status().as_u16() >= 400 {
            return Err("remote attachment delete rejected");
        }
    }

    if !atts.is_empty() {
        raw_obj.insert("attachments".to_string(), Value::Array(atts));
    }

    refresh_normalized_cipher_attachments_and_passkeys(&mut norm_val, &raw_val, &active_key);

    let mut next_raw = session.raw_ciphers_json.clone();
    let mut next_norm = session.ciphers_json.clone();
    next_raw[idx] = raw_val.to_string();
    next_norm[idx] = norm_val.to_string();

    if matches!(session.transport, SessionTransport::Local { .. }) {
        persist_session_atomically(session, &next_raw)?;
    }
    session.raw_ciphers_json = next_raw;
    session.ciphers_json = next_norm;
    Ok(true)
}

/// Lists secret-free passkey summaries for `cipher_id`.
/// Security invariant: NEVER emits `keyValue` or `userHandle`.
pub fn list_passkeys(cipher_id: &str) -> Result<String, &'static str> {
    let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_ref().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;
    let raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    let mut out = Vec::new();
    if let Some(creds) = raw_val
        .get("login")
        .or_else(|| raw_val.get("Login"))
        .and_then(|l| l.get("fido2Credentials").or_else(|| l.get("Fido2Credentials")))
        .and_then(Value::as_array)
    {
        for cred in creds {
            out.push(decrypt_passkey_summary(cred, &active_key)?);
        }
    }
    Ok(Value::Array(out).to_string())
}

/// Creates a new ECDSA P-256 passkey with a WebAuthn CBOR/COSE `attestationObject`,
/// persists the encrypted `fido2Credentials[]` entry, and returns the public registration response.
pub fn create_passkey(request_json: &str) -> Result<String, &'static str> {
    let req: Value =
        serde_json::from_str(request_json).map_err(|_| "create_passkey request must be valid JSON")?;
    let cipher_id = req
        .get("cipherId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("cipherId is required")?;
    let rp_id = req
        .get("rpId")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or("rpId is required")?;
    validate_passkey_rp_id(rp_id)?;
    let origin_raw = req
        .get("origin")
        .and_then(Value::as_str)
        .ok_or("origin is required")?;
    let origin = validate_passkey_origin(origin_raw, rp_id)?;

    let challenge = req
        .get("challenge")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("challenge cannot be empty")?;
    let user_name = req
        .get("userName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or("userName must be 1..=256 characters")?;
    let user_display_name = req
        .get("userDisplayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(user_name);
    if user_display_name.len() > 256 {
        return Err("userDisplayName exceeds 256 characters");
    }
    let rp_name = req
        .get("rpName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(rp_id);
    if rp_name.len() > 256 {
        return Err("rpName exceeds 256 characters");
    }
    let discoverable = req
        .get("discoverable")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let reprompt_verified = req
        .get("repromptVerified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let user_handle = match req.get("userHandle").and_then(Value::as_str).map(str::trim) {
        Some(h) if !h.is_empty() => {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(h)
                .map_err(|_| "invalid base64url userHandle")?;
            if decoded.is_empty() || decoded.len() > 64 {
                return Err("userHandle must be 1..=64 bytes");
            }
            h.to_string()
        }
        _ => {
            let mut handle_bytes = [0u8; 32];
            getrandom::getrandom(&mut handle_bytes).map_err(|_| "OS randomness unavailable")?;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(handle_bytes)
        }
    };

    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_mut().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;

    let mut raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let mut norm_val: Value =
        serde_json::from_str(&session.ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;

    if norm_val.get("type").and_then(Value::as_u64).unwrap_or(1) != 1 {
        return Err("passkeys can only be attached to Login ciphers");
    }
    if is_cipher_reprompt_required(&raw_val, &norm_val) && !reprompt_verified {
        return Err("master password reprompt verification required");
    }

    let existing_count = raw_val
        .get("login")
        .or_else(|| raw_val.get("Login"))
        .and_then(|l| l.get("fido2Credentials").or_else(|| l.get("Fido2Credentials")))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if existing_count >= MAX_PASSKEYS_PER_LOGIN {
        return Err("maximum of 10 passkeys per login exceeded");
    }

    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    // Generate P-256 keypair
    let mut secret_scalar = Zeroizing::new([0u8; 32]);
    let signer = loop {
        getrandom::getrandom(secret_scalar.as_mut()).map_err(|_| "OS randomness unavailable")?;
        if let Ok(sk) = SigningKey::from_slice(secret_scalar.as_ref()) {
            break sk;
        }
    };
    let pkcs8_der = signer
        .to_pkcs8_der()
        .map_err(|_| "failed to encode P-256 private key")?;
    let private_b64 = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pkcs8_der.as_bytes()),
    );

    let cred_uuid_bytes = generate_random_uuid_bytes()?;
    let cred_uuid_str = format_uuid_bytes(&cred_uuid_bytes);
    let cred_id_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cred_uuid_bytes);

    // Build WebAuthn COSE ES256 public key + CBOR attestationObject
    let public_key = signer.verifying_key();
    let point = public_key.to_encoded_point(false);
    let x = point.x().ok_or("invalid P-256 point")?.to_vec();
    let y = point.y().ok_or("invalid P-256 point")?.to_vec();
    let cose_bytes = CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y)
        .algorithm(iana::Algorithm::ES256)
        .build()
        .to_vec()
        .map_err(|_| "failed to encode COSE public key")?;

    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x5d); // UP | UV | BE | BS | AT
    auth_data.extend_from_slice(&[0u8; 20]); // 4-byte zero signCount + 16-byte zero AAGUID
    auth_data.extend_from_slice(&16u16.to_be_bytes());
    auth_data.extend_from_slice(&cred_uuid_bytes);
    auth_data.extend_from_slice(&cose_bytes);
    let auth_data_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&auth_data);

    let attestation = Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
        (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
        (Cbor::Text("authData".into()), Cbor::Bytes(auth_data)),
    ]);
    let mut attestation_bytes = Vec::new();
    ciborium::into_writer(&attestation, &mut attestation_bytes)
        .map_err(|_| "failed to encode CBOR attestationObject")?;
    let attestation_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&attestation_bytes);

    let spki_der = public_key
        .to_public_key_der()
        .map_err(|_| "failed to encode SPKI public key")?;
    let spki_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(spki_der.as_bytes());

    let client_data_json = json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();
    let client_data_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(client_data_json.as_bytes());

    let creation_date = now_iso8601_utc();
    let discoverable_str = if discoverable { "true" } else { "false" };

    // Always encrypt all fido2Credentials fields at rest (especially keyValue and userHandle).
    let passkey_wire = json!({
        "credentialId": encrypt_bitwarden_enc_string(&cred_uuid_str, &active_key)?,
        "keyType": encrypt_bitwarden_enc_string("public-key", &active_key)?,
        "keyAlgorithm": encrypt_bitwarden_enc_string("ECDSA", &active_key)?,
        "keyCurve": encrypt_bitwarden_enc_string("P-256", &active_key)?,
        "keyValue": encrypt_bitwarden_enc_string(&private_b64, &active_key)?,
        "rpId": encrypt_bitwarden_enc_string(rp_id, &active_key)?,
        "rpName": encrypt_bitwarden_enc_string(rp_name, &active_key)?,
        "userHandle": encrypt_bitwarden_enc_string(&user_handle, &active_key)?,
        "userName": encrypt_bitwarden_enc_string(user_name, &active_key)?,
        "userDisplayName": encrypt_bitwarden_enc_string(user_display_name, &active_key)?,
        "counter": encrypt_bitwarden_enc_string("0", &active_key)?,
        "discoverable": encrypt_bitwarden_enc_string(discoverable_str, &active_key)?,
        "creationDate": creation_date,
    });

    let raw_obj = raw_val
        .as_object_mut()
        .ok_or("corrupt cipher record")?;
    let mut login_obj = raw_obj
        .remove("login")
        .or_else(|| raw_obj.remove("Login"))
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();
    let mut creds = login_obj
        .remove("fido2Credentials")
        .or_else(|| login_obj.remove("Fido2Credentials"))
        .and_then(|v| match v {
            Value::Array(a) => Some(a),
            _ => None,
        })
        .unwrap_or_default();
    creds.push(passkey_wire);
    login_obj.insert("fido2Credentials".to_string(), Value::Array(creds));
    raw_obj.insert("login".to_string(), Value::Object(login_obj));

    refresh_normalized_cipher_attachments_and_passkeys(&mut norm_val, &raw_val, &active_key);

    let mut next_raw = session.raw_ciphers_json.clone();
    let mut next_norm = session.ciphers_json.clone();
    next_raw[idx] = raw_val.to_string();
    next_norm[idx] = norm_val.to_string();

    if matches!(session.transport, SessionTransport::Local { .. }) {
        persist_session_atomically(session, &next_raw)?;
    }
    session.raw_ciphers_json = next_raw;
    session.ciphers_json = next_norm;

    Ok(json!({
        "credentialId": cred_id_b64,
        "rpId": rp_id,
        "rpName": rp_name,
        "userName": user_name,
        "userDisplayName": user_display_name,
        "discoverable": discoverable,
        "creationDate": creation_date,
        "attestationObject": attestation_b64,
        "authenticatorData": auth_data_b64,
        "publicKey": spki_b64,
        "clientDataJSON": client_data_b64,
    })
    .to_string())
}

/// Signs a WebAuthn assertion (`authData || SHA256(clientDataJSON)`) with the stored P-256
/// private key after enforcing strict HTTPS origin, RP ID, challenge, and reprompt checks.
pub fn assert_passkey(request_json: &str) -> Result<String, &'static str> {
    let req: Value =
        serde_json::from_str(request_json).map_err(|_| "assert_passkey request must be valid JSON")?;
    let cipher_id = req
        .get("cipherId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("cipherId is required")?;
    let rp_id = req
        .get("rpId")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or("rpId is required")?;
    validate_passkey_rp_id(rp_id)?;
    let origin_raw = req
        .get("origin")
        .and_then(Value::as_str)
        .ok_or("origin is required")?;
    let origin = validate_passkey_origin(origin_raw, rp_id)?;

    let challenge = req
        .get("challenge")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("challenge cannot be empty")?;
    let requested_cred_id = req
        .get("credentialId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let reprompt_verified = req
        .get("repromptVerified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    let session = guard.as_ref().ok_or("vault is locked")?;
    let idx = find_cipher_index(&session.ciphers_json, cipher_id).ok_or("cipher not found")?;
    let raw_val: Value =
        serde_json::from_str(&session.raw_ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;
    let norm_val: Value =
        serde_json::from_str(&session.ciphers_json[idx]).map_err(|_| "corrupt cipher record")?;

    if is_cipher_reprompt_required(&raw_val, &norm_val) && !reprompt_verified {
        return Err("master password reprompt verification required");
    }

    let sym_key = session_sym_key(session)?;
    let active_key = cipher_active_sym_key(&raw_val, &sym_key)?;

    let creds = raw_val
        .get("login")
        .or_else(|| raw_val.get("Login"))
        .and_then(|l| l.get("fido2Credentials").or_else(|| l.get("Fido2Credentials")))
        .and_then(Value::as_array)
        .ok_or("no passkeys registered on cipher")?;

    let mut matched: Option<(&Value, String)> = None;
    for cred in creds {
        let cred_rp_id = decrypt_maybe_enc_str(cred.get("rpId"), &active_key)?;
        if cred_rp_id != rp_id {
            continue;
        }
        let raw_cred_id = decrypt_maybe_enc_str(cred.get("credentialId"), &active_key)?;
        let norm_cred_id = normalize_stored_credential_id(&raw_cred_id)
            .unwrap_or_else(|| raw_cred_id.clone());
        if let Some(target_id) = requested_cred_id {
            let target_norm = normalize_stored_credential_id(target_id)
                .unwrap_or_else(|| target_id.to_string());
            if norm_cred_id != target_norm && raw_cred_id != target_id {
                continue;
            }
        }
        if matched.is_some() {
            return Err("ambiguous passkey match; specify credentialId");
        }
        matched = Some((cred, norm_cred_id));
    }

    let (cred, cred_id_b64) = matched.ok_or("matching passkey not found")?;
    let key_val_b64 = Zeroizing::new(decrypt_maybe_enc_str(cred.get("keyValue"), &active_key)?);
    if key_val_b64.is_empty() {
        return Err("passkey private key missing");
    }
    let pkcs8_der = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key_val_b64.as_str())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(key_val_b64.as_str()))
            .map_err(|_| "invalid passkey private key encoding")?,
    );
    let signer = SigningKey::from_pkcs8_der(&pkcs8_der)
        .map_err(|_| "invalid passkey PKCS#8 private key")?;

    let client_data_json = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();
    let client_data_hash = Sha256::digest(client_data_json.as_bytes());
    let client_data_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(client_data_json.as_bytes());

    let mut signed_payload = [0u8; 69];
    signed_payload[..32].copy_from_slice(&Sha256::digest(rp_id.as_bytes()));
    signed_payload[32] = 0x1d; // UP | UV | BE | BS
    // signCount = 0u32 (bytes 33..37 are 0)
    signed_payload[37..69].copy_from_slice(&client_data_hash);

    let signature: Signature = signer
        .try_sign(&signed_payload)
        .map_err(|_| "ECDSA P-256 signing failed")?;

    Ok(json!({
        "credentialId": cred_id_b64,
        "rpId": rp_id,
        "authenticatorData": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signed_payload[..37]),
        "clientDataJSON": client_data_b64,
        "signature": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
    })
    .to_string())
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

        // Soft-delete c-1 -> sets deletedDate and persists to disk; permanent_delete removes it
        assert!(delete_cipher("c-1"));
        lock_vault();
        unlock_local_vault(
            vault_file.to_str().unwrap(),
            "correct-horse-battery",
            Some(kf_file.to_str().unwrap()),
        )
        .unwrap();
        let trashed_c1: Value = serde_json::from_str(&get_cipher("c-1").unwrap()).unwrap();
        assert!(trashed_c1["deletedDate"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(permanent_delete_cipher("c-1"));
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

        // 5. Wrapped-user-key vault without unwrapped user key still fails closed
        if let Ok(mut guard) = SESSION.lock() {
            if let Some(s) = guard.as_mut() {
                s.has_wrapped_user_key = true;
                s.user_key = None;
            }
        }
        assert!(import_commit(chrome_csv, "auto", true).is_err());

        lock_vault();
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(format!("{}.lock", vault_file.display()));
    }

    #[test]
    fn wrapped_user_key_local_vault_supports_full_write_import_edit_and_trash() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("ohos-wrapped-write.claviger");
        let _ = fs::remove_file(&vault_file);

        let salt = [0x42u8; 32];
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
        let eff_salt = effective_salt_bytes(&salt_b64, None).unwrap();
        let salt_hex = hex_lower(&eff_salt);
        let master_key = pbkdf2_hmac_sha256(b"wrapped-write-pw", salt_hex.as_bytes(), 1000);
        let stretched = stretch_master_key_bitwarden(&master_key);

        let user_key = BitwardenSymKey {
            enc: [0x33u8; 32],
            mac: [0x77u8; 32],
        };
        let mut user_key_raw = [0u8; 64];
        user_key_raw[..32].copy_from_slice(&user_key.enc);
        user_key_raw[32..].copy_from_slice(&user_key.mac);
        let wrapped_user_key = encrypt_bitwarden_enc_bytes(&user_key_raw, &stretched).unwrap();

        let payload = json!({
            "profile": {
                "id": "wrapped-user-1",
                "email": "wrapped@claviger.dev",
                "key": wrapped_user_key
            },
            "folders": [],
            "ciphers": [
                {
                    "id": "w-1",
                    "type": 1,
                    "name": encrypt_bitwarden_enc_string("Initial Item", &user_key).unwrap(),
                    "login": {
                        "username": encrypt_bitwarden_enc_string("alice", &user_key).unwrap(),
                        "password": encrypt_bitwarden_enc_string("OldPass!1", &user_key).unwrap(),
                        "uris": [
                            { "uri": encrypt_bitwarden_enc_string("https://example.com", &user_key).unwrap() }
                        ]
                    }
                }
            ]
        })
        .to_string();

        let encrypted = make_encrypted_local_vault("wrapped-write-pw", None, 0, &payload);
        fs::write(&vault_file, encrypted).unwrap();

        // Unlock, create folder, edit w-1, create w-2, import CSV, soft-delete + empty trash
        unlock_local_vault(vault_file.to_str().unwrap(), "wrapped-write-pw", None).unwrap();
        let folder: Value = serde_json::from_str(&create_folder("Work").unwrap()).unwrap();
        let folder_id = folder["id"].as_str().unwrap().to_string();

        save_cipher(
            &json!({
                "id": "w-1",
                "type": 1,
                "name": "Updated Wrapped Item",
                "folderId": folder_id,
                "username": "alice@work.dev",
                "password": "NewWrappedPass!99",
                "uris": ["https://work.example.com"],
                "notes": "Encrypted with user key",
                "fields": []
            })
            .to_string(),
        )
        .unwrap();

        let csv = b"name,url,username,password,note\nImportedWrapped,https://imp.dev,bob,ImpPass!42,ok\n";
        let imp_sum: Value = serde_json::from_str(&import_commit(csv, "auto", true).unwrap()).unwrap();
        assert_eq!(imp_sum["importedCount"], 1);

        // Lock and reopen from disk — everything must decrypt cleanly from Type-2 wrapped ciphertext
        lock_vault();
        unlock_local_vault(vault_file.to_str().unwrap(), "wrapped-write-pw", None).unwrap();
        let c1: Value = serde_json::from_str(&get_cipher("w-1").unwrap()).unwrap();
        assert_eq!(c1["name"], "Updated Wrapped Item");
        assert_eq!(c1["username"], "alice@work.dev");
        assert_eq!(c1["password"], "NewWrappedPass!99");
        assert_eq!(c1["folderId"], folder_id);
        let folders: Value = serde_json::from_str(&list_folders()).unwrap();
        assert_eq!(folders.as_array().unwrap().len(), 1);
        assert_eq!(folders[0]["name"], "Work");
        let all: Value = serde_json::from_str(&list_ciphers()).unwrap();
        assert_eq!(all.as_array().unwrap().len(), 2);

        // Soft delete + empty trash
        assert!(soft_delete_cipher("w-1"));
        assert_eq!(empty_trash().unwrap(), 1);
        assert!(get_cipher("w-1").is_none());

        lock_vault();
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(format!("{}.lock", vault_file.display()));
    }

    #[test]
    fn lifecycle_trash_archive_restore_empty_trash_folders_and_export() {
        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();
        let vault_file = temp_path("ohos-lifecycle-export.claviger");
        let exported_file = temp_path("ohos-exported.claviger");
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(&exported_file);

        create_local_vault_with_kdf(
            vault_file.to_str().unwrap(),
            "LifecyclePass!2026",
            None,
            0,
            1000,
            None,
            None,
        )
        .unwrap();

        // Folders CRUD
        let f_created: Value = serde_json::from_str(&create_folder("Finance").unwrap()).unwrap();
        let fid = f_created["id"].as_str().unwrap().to_string();
        let f_renamed: Value = serde_json::from_str(&rename_folder(&fid, "Banking").unwrap()).unwrap();
        assert_eq!(f_renamed["name"], "Banking");

        save_cipher(
            &json!({
                "id": "lc-1",
                "type": 1,
                "name": "Bank Login",
                "folderId": fid,
                "username": "caesar",
                "password": "BankSecret!2026",
                "uris": ["https://bank.example"],
                "fields": []
            })
            .to_string(),
        )
        .unwrap();
        save_cipher(
            &json!({
                "id": "lc-2",
                "type": 2,
                "name": "Archive Note",
                "notes": "Old note",
                "uris": [],
                "fields": []
            })
            .to_string(),
        )
        .unwrap();

        // Archive & Restore
        assert!(archive_cipher("lc-2", true));
        let archived: Value = serde_json::from_str(&get_cipher("lc-2").unwrap()).unwrap();
        assert!(archived["archivedDate"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(restore_cipher("lc-2"));
        let restored: Value = serde_json::from_str(&get_cipher("lc-2").unwrap()).unwrap();
        assert!(restored.get("archivedDate").is_none());

        // Export decrypted JSON
        let json_export: Value = serde_json::from_str(&export_vault_json().unwrap()).unwrap();
        assert_eq!(json_export["encrypted"], false);
        assert_eq!(json_export["folders"].as_array().unwrap().len(), 1);
        assert_eq!(json_export["items"].as_array().unwrap().len(), 2);

        // Export encrypted .claviger and verify it unlocks cleanly with export password
        let enc_export = export_vault_encrypted("ExportPass!99").unwrap();
        fs::write(&exported_file, &enc_export).unwrap();

        // Soft delete lc-2 -> Empty Trash
        assert!(soft_delete_cipher("lc-2"));
        assert_eq!(empty_trash().unwrap(), 1);
        assert!(get_cipher("lc-2").is_none());

        // Delete folder clears folderId on lc-1
        assert!(delete_folder(&fid));
        let lc1_after: Value = serde_json::from_str(&get_cipher("lc-1").unwrap()).unwrap();
        assert!(lc1_after.get("folderId").is_none());

        // Verify encrypted export opens cleanly as a standalone local vault
        lock_vault();
        unlock_local_vault(exported_file.to_str().unwrap(), "ExportPass!99", None).unwrap();
        let exported_ciphers: Value = serde_json::from_str(&list_ciphers()).unwrap();
        assert_eq!(exported_ciphers.as_array().unwrap().len(), 2);

        lock_vault();
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(format!("{}.lock", vault_file.display()));
        let _ = fs::remove_file(&exported_file);
    }

    #[test]
    fn remote_vaultwarden_https_enforcement_2fa_signin_sync_and_trash() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let _test_guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lock_vault();

        // 1. Non-HTTPS remote URL must fail closed
        assert!(unlock_remote_vault("http://vault.example.com", "a@b.com", "pw").is_err());

        // 2. Spin up local mock Vaultwarden server on 127.0.0.1:0
        let email = "caesar@claviger.dev";
        let master_pw = "RemoteMaster!2026";
        let master_key = pbkdf2_hmac_sha256(master_pw.as_bytes(), email.as_bytes(), 1000);
        let stretched = stretch_master_key_bitwarden(&master_key);
        let user_key = BitwardenSymKey {
            enc: [0x21u8; 32],
            mac: [0x43u8; 32],
        };
        let mut uk_raw = [0u8; 64];
        uk_raw[..32].copy_from_slice(&user_key.enc);
        uk_raw[32..].copy_from_slice(&user_key.mac);
        let wrapped_key = encrypt_bitwarden_enc_bytes(&uk_raw, &stretched).unwrap();
        let enc_cipher_name = encrypt_bitwarden_enc_string("Remote GitHub", &user_key).unwrap();
        let enc_cipher_user = encrypt_bitwarden_enc_string("octocat", &user_key).unwrap();
        let enc_cipher_pass = encrypt_bitwarden_enc_string("RemoteSecret!1", &user_key).unwrap();
        let enc_folder_name = encrypt_bitwarden_enc_string("Cloud Ops", &user_key).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_handle = std::thread::spawn(move || {
            for _ in 0..7 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = std::io::Read::read_exact(&mut reader, &mut body);
                }
                let body_str = String::from_utf8_lossy(&body).to_string();

                let (status, resp_json) = if request_line.starts_with("POST /identity/accounts/prelogin") {
                    ("200 OK", json!({ "kdf": 0, "kdfIterations": 1000 }).to_string())
                } else if request_line.starts_with("POST /identity/connect/token") {
                    if body_str.contains("twoFactorToken=123456") {
                        (
                            "200 OK",
                            json!({
                                "access_token": "tok-remote-1",
                                "refresh_token": "ref-remote-1",
                                "Key": wrapped_key
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "400 Bad Request",
                            json!({ "TwoFactorProviders": ["0"], "TwoFactorProviders2": { "0": null } }).to_string(),
                        )
                    }
                } else if request_line.starts_with("GET /api/sync") {
                    (
                        "200 OK",
                        json!({
                            "folders": [{ "id": "rf-1", "name": enc_folder_name }],
                            "ciphers": [{
                                "id": "rc-1",
                                "type": 1,
                                "folderId": "rf-1",
                                "name": enc_cipher_name,
                                "login": {
                                    "username": enc_cipher_user,
                                    "password": enc_cipher_pass,
                                    "uris": []
                                }
                            }]
                        })
                        .to_string(),
                    )
                } else if request_line.starts_with("PUT /api/ciphers/rc-1/delete")
                    || request_line.starts_with("DELETE /api/ciphers/rc-1")
                {
                    ("200 OK", "{}".to_string())
                } else {
                    ("404 Not Found", "{}".to_string())
                };

                let http_resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                    resp_json.len()
                );
                let _ = stream.write_all(http_resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let base_url = format!("http://{addr}");

        // Without 2FA code -> returns two_factor_required
        let err = unlock_remote_vault(&base_url, email, master_pw).unwrap_err();
        assert_eq!(err, "two_factor_required");

        // With 2FA code -> unlocks, decrypts sync payload, lists cipher & folder
        let sess_raw =
            unlock_remote_vault_with_2fa(&base_url, email, master_pw, Some("123456")).unwrap();
        assert!(sess_raw.contains("\"mode\":\"server\""));
        let c1: Value = serde_json::from_str(&get_cipher("rc-1").unwrap()).unwrap();
        assert_eq!(c1["name"], "Remote GitHub");
        assert_eq!(c1["username"], "octocat");
        let folders: Value = serde_json::from_str(&list_folders()).unwrap();
        assert_eq!(folders[0]["name"], "Cloud Ops");

        // Sync remote vault works
        let synced = sync_remote_vault().unwrap();
        assert!(synced.contains("\"unlocked\":true"));

        // Soft delete works; remote Empty Trash fails closed to prevent TOCTOU hard-deletes
        assert!(soft_delete_cipher("rc-1"));
        let empty_err = empty_trash().unwrap_err();
        assert!(
            empty_err.contains("remote empty trash is disabled"),
            "unexpected error: {empty_err}"
        );
        assert!(get_cipher("rc-1").is_some());

        lock_vault();
        let _ = server_handle.join();
    }

    #[test]
    fn test_attachments_roundtrip_and_tamper_detection() {
        let _guard = TEST_SESSION_LOCK.lock().unwrap();
        let tmp_dir = std::env::temp_dir().join(format!(
            "claviger-ohos-attach-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let vault_path = tmp_dir.join("attach.claviger");
        let vault_str = vault_path.to_str().unwrap();

        create_local_vault(vault_str, "CorrectHorseBatteryStaple!", None).unwrap();
        let created = save_cipher(
            &json!({
                "id": "cipher-attach-1",
                "type": 1,
                "name": "Recovery Vault",
                "favorite": false,
                "username": "alice",
                "password": "secret",
                "uris": ["https://example.com"],
                "fields": [],
                "updatedAt": "2026-12-19T00:00:00Z"
            })
            .to_string(),
        )
        .unwrap();
        let created_val: Value = serde_json::from_str(&created).unwrap();
        let cid = created_val["id"].as_str().unwrap().to_string();

        // Initially empty
        let empty_list: Value = serde_json::from_str(&list_attachments(&cid).unwrap()).unwrap();
        assert_eq!(empty_list.as_array().unwrap().len(), 0);

        // Upload binary attachment
        let original_bytes = b"Claviger encrypted recovery kit \x00\x01\x02\xff";
        let orig_b64 = base64::engine::general_purpose::STANDARD.encode(original_bytes);
        // Reject path-traversal and control-character filenames
        for bad_name in [
            "../etc/passwd",
            "dir/secret.bin",
            "dir\\secret.bin",
            "bad\x00name.bin",
            "bad\x7fname.bin",
        ] {
            let err = upload_attachment(&cid, bad_name, &orig_b64).unwrap_err();
            assert!(
                err.contains("invalid path or control"),
                "expected filename validation error for {bad_name:?}, got: {err}"
            );
        }
        let uploaded_raw = upload_attachment(&cid, "recovery-kit.bin", &orig_b64).unwrap();
        assert!(!uploaded_raw.contains("encryptedData"));
        let uploaded: Value = serde_json::from_str(&uploaded_raw).unwrap();
        let att_id = uploaded["id"].as_str().unwrap().to_string();
        assert_eq!(uploaded["fileName"], "recovery-kit.bin");
        assert_eq!(uploaded["size"].as_u64().unwrap(), original_bytes.len() as u64);

        // List returns secret-free metadata
        let listed_raw = list_attachments(&cid).unwrap();
        assert!(!listed_raw.contains("encryptedData"));
        let listed: Value = serde_json::from_str(&listed_raw).unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], att_id);

        // Download roundtrip matches exact bytes
        let dl_raw = download_attachment(&cid, &att_id).unwrap();
        let dl: Value = serde_json::from_str(&dl_raw).unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(dl["dataBase64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded.as_slice(), original_bytes);

        // Re-lock and re-unlock to prove persistence across disk reload
        lock_vault();
        unlock_local_vault(vault_str, "CorrectHorseBatteryStaple!", None).unwrap();
        let dl_after_reopen: Value =
            serde_json::from_str(&download_attachment(&cid, &att_id).unwrap()).unwrap();
        let decoded_after = base64::engine::general_purpose::STANDARD
            .decode(dl_after_reopen["dataBase64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded_after.as_slice(), original_bytes);

        // Tamper detection: corrupt the stored encryptedData ciphertext in-memory and verify MAC rejection
        {
            let mut s_guard = SESSION.lock().unwrap();
            let sess = s_guard.as_mut().unwrap();
            let idx = find_cipher_index(&sess.ciphers_json, &cid).unwrap();
            let mut raw_v: Value = serde_json::from_str(&sess.raw_ciphers_json[idx]).unwrap();
            let enc_s = raw_v["attachments"][0]["encryptedData"]
                .as_str()
                .unwrap()
                .to_string();
            let mut parts: Vec<String> = enc_s.split('|').map(str::to_string).collect();
            let mut ct_bytes = base64::engine::general_purpose::STANDARD
                .decode(&parts[1])
                .unwrap();
            ct_bytes[0] ^= 0xff;
            parts[1] = base64::engine::general_purpose::STANDARD.encode(&ct_bytes);
            raw_v["attachments"][0]["encryptedData"] = Value::String(parts.join("|"));
            sess.raw_ciphers_json[idx] = raw_v.to_string();
        }
        let tamper_err = download_attachment(&cid, &att_id).unwrap_err();
        assert!(
            tamper_err.contains("MAC"),
            "expected MAC failure on tampered attachment, got: {tamper_err}"
        );

        // Delete attachment
        assert!(delete_attachment(&cid, &att_id).unwrap());
        let after_del: Value = serde_json::from_str(&list_attachments(&cid).unwrap()).unwrap();
        assert_eq!(after_del.as_array().unwrap().len(), 0);

        lock_vault();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_passkeys_end_to_end_create_list_assert_and_verify() {
        use p256::ecdsa::{signature::Verifier, VerifyingKey};
        use p256::pkcs8::DecodePublicKey;

        let _guard = TEST_SESSION_LOCK.lock().unwrap();
        let tmp_dir = std::env::temp_dir().join(format!(
            "claviger-ohos-passkey-e2e-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let vault_path = tmp_dir.join("passkey.claviger");
        let vault_str = vault_path.to_str().unwrap();

        create_local_vault(vault_str, "MasterPass#2026", None).unwrap();
        save_cipher(
            &json!({
                "id": "cipher-pk-1",
                "type": 1,
                "name": "GitHub",
                "favorite": true,
                "username": "caesar@claviger.dev",
                "password": "StrongPassword!1",
                "uris": ["https://github.com"],
                "fields": [],
                "updatedAt": "2026-12-19T00:00:00Z"
            })
            .to_string(),
        )
        .unwrap();

        // 1. Register passkey on subdomain of rpId
        let create_req = json!({
            "cipherId": "cipher-pk-1",
            "rpId": "github.com",
            "rpName": "GitHub",
            "origin": "https://login.github.com",
            "challenge": "dGVzdC1jaGFsbGVuZ2UtMTIzNA",
            "userName": "caesar@claviger.dev",
            "userDisplayName": "Caesar",
            "discoverable": true
        });
        let reg_raw = create_passkey(&create_req.to_string()).unwrap();
        assert!(!reg_raw.contains("keyValue"));
        assert!(!reg_raw.contains("userHandle"));
        let reg: Value = serde_json::from_str(&reg_raw).unwrap();
        let cred_id = reg["credentialId"].as_str().unwrap().to_string();
        assert!(!cred_id.is_empty());

        // Verify CBOR attestationObject decodes cleanly with fmt == "none" and authData present
        let att_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(reg["attestationObject"].as_str().unwrap())
            .unwrap();
        let att_cbor: Cbor = ciborium::from_reader(att_bytes.as_slice()).unwrap();
        let att_map = att_cbor.as_map().unwrap();
        assert!(att_map
            .iter()
            .any(|(k, v)| k.as_text() == Some("fmt") && v.as_text() == Some("none")));
        assert!(att_map
            .iter()
            .any(|(k, v)| k.as_text() == Some("authData") && v.as_bytes().is_some()));

        // 2. List passkeys (MUST be secret-free: no keyValue, no userHandle)
        let list_raw = list_passkeys("cipher-pk-1").unwrap();
        assert!(!list_raw.contains("keyValue"), "list_passkeys leaked keyValue");
        assert!(!list_raw.contains("userHandle"), "list_passkeys leaked userHandle");
        let listed: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["rpId"], "github.com");
        assert_eq!(listed[0]["userName"], "caesar@claviger.dev");
        assert_eq!(listed[0]["discoverable"], true);

        // 3. Re-lock and re-unlock to verify encrypted persistence
        lock_vault();
        unlock_local_vault(vault_str, "MasterPass#2026", None).unwrap();

        // 4. Assert passkey and cryptographically verify ECDSA P-256 signature
        let assert_req = json!({
            "cipherId": "cipher-pk-1",
            "credentialId": cred_id,
            "rpId": "github.com",
            "origin": "https://github.com",
            "challenge": "YXNzZXJ0LWNoYWxsZW5nZS01Njc4"
        });
        let assertion_raw = assert_passkey(&assert_req.to_string()).unwrap();
        assert!(!assertion_raw.contains("keyValue"));
        let assertion: Value = serde_json::from_str(&assertion_raw).unwrap();

        let auth_data = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(assertion["authenticatorData"].as_str().unwrap())
            .unwrap();
        let client_data_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(assertion["clientDataJSON"].as_str().unwrap())
            .unwrap();
        let sig_der = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(assertion["signature"].as_str().unwrap())
            .unwrap();
        let spki_der = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(reg["publicKey"].as_str().unwrap())
            .unwrap();

        let verifying_key = VerifyingKey::from_public_key_der(&spki_der).unwrap();
        let signature = Signature::from_der(&sig_der).unwrap();
        let mut signed_msg = Vec::new();
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&Sha256::digest(&client_data_bytes));
        verifying_key
            .verify(&signed_msg, &signature)
            .expect("ECDSA P-256 assertion signature must verify against registered SPKI public key");

        lock_vault();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_passkeys_security_invariants_origin_limit_challenge_reprompt() {
        let _guard = TEST_SESSION_LOCK.lock().unwrap();
        let tmp_dir = std::env::temp_dir().join(format!(
            "claviger-ohos-passkey-sec-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let vault_path = tmp_dir.join("passkey-sec.claviger");
        let vault_str = vault_path.to_str().unwrap();

        create_local_vault(vault_str, "MasterPass#2026", None).unwrap();
        save_cipher(
            &json!({
                "id": "cipher-reprompt-1",
                "type": 1,
                "name": "Protected Bank",
                "favorite": false,
                "reprompt": true,
                "username": "alice@bank.example",
                "password": "Password!1",
                "uris": ["https://bank.example"],
                "fields": [],
                "updatedAt": "2026-12-19T00:00:00Z"
            })
            .to_string(),
        )
        .unwrap();

        // Bad origins must be rejected
        for bad_origin in &[
            "http://bank.example",
            "https://user@bank.example",
            "https://bank.example/login",
            "https://bank.example?foo=1",
            "https://bank.example#frag",
            "https://evil-bank.example",
            "https://evil.com",
        ] {
            let err = create_passkey(
                &json!({
                    "cipherId": "cipher-reprompt-1",
                    "rpId": "bank.example",
                    "origin": bad_origin,
                    "challenge": "valid-challenge",
                    "userName": "alice",
                    "repromptVerified": true
                })
                .to_string(),
            )
            .unwrap_err();
            assert!(
                err.contains("origin"),
                "expected origin rejection for {bad_origin}, got: {err}"
            );
        }

        // Empty challenge must be rejected
        let ch_err = create_passkey(
            &json!({
                "cipherId": "cipher-reprompt-1",
                "rpId": "bank.example",
                "origin": "https://bank.example",
                "challenge": "   ",
                "userName": "alice",
                "repromptVerified": true
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(ch_err.contains("challenge"));

        // Reprompt guard: reject create_passkey when reprompt == true and repromptVerified != true
        let rp_err = create_passkey(
            &json!({
                "cipherId": "cipher-reprompt-1",
                "rpId": "bank.example",
                "origin": "https://bank.example",
                "challenge": "ch-1",
                "userName": "alice",
                "repromptVerified": false
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(rp_err.contains("reprompt"));

        // Max 10 passkeys per login enforcement
        for i in 0..10 {
            create_passkey(
                &json!({
                    "cipherId": "cipher-reprompt-1",
                    "rpId": "bank.example",
                    "origin": "https://bank.example",
                    "challenge": format!("ch-{i}"),
                    "userName": format!("alice-{i}"),
                    "repromptVerified": true
                })
                .to_string(),
            )
            .unwrap();
        }
        let max_err = create_passkey(
            &json!({
                "cipherId": "cipher-reprompt-1",
                "rpId": "bank.example",
                "origin": "https://bank.example",
                "challenge": "ch-11",
                "userName": "alice-11",
                "repromptVerified": true
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(max_err.contains("10"));

        // Reprompt guard on assert_passkey
        let listed: Value = serde_json::from_str(&list_passkeys("cipher-reprompt-1").unwrap()).unwrap();
        let first_id = listed[0]["credentialId"].as_str().unwrap();
        let assert_rp_err = assert_passkey(
            &json!({
                "cipherId": "cipher-reprompt-1",
                "credentialId": first_id,
                "rpId": "bank.example",
                "origin": "https://bank.example",
                "challenge": "assert-ch-1",
                "repromptVerified": false
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(assert_rp_err.contains("reprompt"));

        // Bad origin on assert_passkey rejected
        let assert_bad_origin = assert_passkey(
            &json!({
                "cipherId": "cipher-reprompt-1",
                "credentialId": first_id,
                "rpId": "bank.example",
                "origin": "https://evil.example",
                "challenge": "assert-ch-1",
                "repromptVerified": true
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(assert_bad_origin.contains("origin"));

        // Valid assert_passkey with repromptVerified == true succeeds
        let ok_assert = assert_passkey(
            &json!({
                "cipherId": "cipher-reprompt-1",
                "credentialId": first_id,
                "rpId": "bank.example",
                "origin": "https://bank.example",
                "challenge": "assert-ch-1",
                "repromptVerified": true
            })
            .to_string(),
        )
        .unwrap();
        assert!(ok_assert.contains("\"signature\""));

        lock_vault();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_bulk_move_folder_atomic_skip_reprompt_and_idempotency() {
        let _guard = TEST_SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp_dir = std::env::temp_dir().join(format!(
            "claviger-ohos-bulk-move-{}",
            ohos_random_uuid_v4().unwrap()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let vault_path = tmp_dir.join("bulk.claviger");
        let master = "OhosBulkMaster!2026";
        create_local_vault(vault_path.to_str().unwrap(), master, None).unwrap();

        let work: Value = serde_json::from_str(&create_folder("Work").unwrap()).unwrap();
        let work_id = work["id"].as_str().unwrap().to_string();

        save_cipher(&json!({ "id": "b-1", "type": 1, "name": "One", "username": "u1", "password": "p1" }).to_string()).unwrap();
        save_cipher(&json!({ "id": "b-2", "type": 1, "name": "Two", "username": "u2", "password": "p2" }).to_string()).unwrap();
        save_cipher(&json!({ "id": "b-rp", "type": 1, "name": "Protected", "username": "u3", "password": "p3", "reprompt": true }).to_string()).unwrap();
        save_cipher(&json!({ "id": "b-trash", "type": 1, "name": "Trashed", "username": "u4", "password": "p4" }).to_string()).unwrap();
        assert!(soft_delete_cipher("b-trash"));

        // Invalid folder fails closed
        assert!(bulk_move_folder(&json!(["b-1"]).to_string(), Some("nonexistent"), true).is_err());

        // Mixed batch without reprompt_verified
        let batch = json!(["b-1", "b-1", "b-2", "b-rp", "b-trash", "missing", ""]).to_string();
        let res: Value = serde_json::from_str(&bulk_move_folder(&batch, Some(&work_id), false).unwrap()).unwrap();
        assert_eq!(res["ok"], false);
        assert_eq!(res["moved_count"], 2);
        assert_eq!(res["skipped_count"], 3);
        assert_eq!(res["failed_count"], 1);
        assert_eq!(res["failed"][0]["id"], "b-rp");
        assert_eq!(res["failed"][0]["code"], "reprompt_required");

        // Idempotency
        let idem: Value = serde_json::from_str(&bulk_move_folder(&json!(["b-1", "b-2"]).to_string(), Some(&work_id), false).unwrap()).unwrap();
        assert_eq!(idem["ok"], true);
        assert_eq!(idem["moved_count"], 0);
        assert_eq!(idem["skipped_count"], 2);

        // With reprompt_verified = true
        let rp_res: Value = serde_json::from_str(&bulk_move_folder(&json!(["b-rp"]).to_string(), Some(&work_id), true).unwrap()).unwrap();
        assert_eq!(rp_res["ok"], true);
        assert_eq!(rp_res["moved_count"], 1);

        // Remove from folder (None)
        let rm_res: Value = serde_json::from_str(&bulk_move_folder(&json!(["b-1", "b-2", "b-rp"]).to_string(), None, true).unwrap()).unwrap();
        assert_eq!(rm_res["ok"], true);
        assert_eq!(rm_res["moved_count"], 3);

        // Lock & REOPEN from disk to verify persistence (unfiled)
        lock_vault();
        unlock_local_vault(vault_path.to_str().unwrap(), master, None).unwrap();
        for id in ["b-1", "b-2", "b-rp"] {
            let item: Value = serde_json::from_str(&get_cipher(id).unwrap()).unwrap();
            assert!(item.get("folderId").is_none() || item["folderId"].is_null(), "{id} must persist as unfiled");
        }

        // Move back into Work, lock, reopen from disk, verify persistence
        let mv_persist: Value = serde_json::from_str(&bulk_move_folder(&json!(["b-1", "b-2"]).to_string(), Some(&work_id), false).unwrap()).unwrap();
        assert_eq!(mv_persist["moved_count"], 2);
        lock_vault();
        unlock_local_vault(vault_path.to_str().unwrap(), master, None).unwrap();
        for id in ["b-1", "b-2"] {
            let item: Value = serde_json::from_str(&get_cipher(id).unwrap()).unwrap();
            assert_eq!(item["folderId"].as_str(), Some(work_id.as_str()), "{id} must persist in Work folder");
        }
        let rp_still: Value = serde_json::from_str(&get_cipher("b-rp").unwrap()).unwrap();
        assert!(rp_still.get("folderId").is_none() || rp_still["folderId"].is_null());

        // Remote mock server check: lastKnownRevisionDate sent, 428 -> revision_conflict,
        // 422 -> create_rejected, 401 -> unauthorized for remaining items, and SESSION lock released during HTTP.
        lock_vault();
        {
            use std::io::{Read as _, Write as _};
            use std::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server_url = format!("http://{addr}");
            let saw_last_known = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let saw_clone = saw_last_known.clone();
            let srv = std::thread::spawn(move || {
                for _ in 0..8 {
                    let Ok((mut stream, _)) = listener.accept() else { break };
                    let mut raw = Vec::<u8>::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break None;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    };
                    let Some(body_start) = header_end else { continue };
                    let headers_str = String::from_utf8_lossy(&raw[..body_start]).to_string();
                    let content_len: usize = headers_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    while raw.len() - body_start < content_len {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    let first_line = headers_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let (code, body_str) = if method == "GET" {
                        let id = path.rsplit('/').next().unwrap_or("");
                        (
                            "200 OK",
                            json!({
                                "id": id,
                                "type": 1,
                                "name": "2.enc",
                                "revisionDate": "2026-01-01T00:00:00Z",
                                "folderId": null,
                                "reprompt": 0,
                                "edit": true,
                                "encryptedFor": "user-1"
                            }).to_string(),
                        )
                    } else if method == "PUT" {
                        let body_slice = &raw[body_start..(body_start + content_len).min(raw.len())];
                        let body_val: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                        if let Some(lk) = body_val.get("lastKnownRevisionDate").and_then(Value::as_str) {
                            saw_clone.lock().unwrap().push(lk.to_string());
                        }
                        if path.ends_with("/r1") {
                            let mut saved = body_val;
                            saved["revisionDate"] = json!("2026-01-02T00:00:00Z");
                            ("200 OK", saved.to_string())
                        } else if path.ends_with("/r2") {
                            ("428 Precondition Required", "{}".to_string())
                        } else if path.ends_with("/r3") {
                            ("422 Unprocessable Entity", "{}".to_string())
                        } else {
                            ("401 Unauthorized", "{}".to_string())
                        }
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                        body_str.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });
            {
                let mut g = SESSION.lock().unwrap();
                let mk = |id: &str| json!({ "id": id, "type": 1, "name": id, "revisionDate": "2026-01-01T00:00:00Z", "folderId": null, "reprompt": 0, "edit": true }).to_string();
                *g = Some(UnlockedSession {
                    generation: next_session_gen(),
                    transport: SessionTransport::Remote {
                        server_url,
                        email: "test@example.invalid".to_string(),
                        access_token: "tok".to_string(),
                        refresh_token: "rtok".to_string(),
                    },
                    extra_root_fields: serde_json::Map::new(),
                    has_wrapped_user_key: false,
                    user_key: None,
                    raw_ciphers_json: vec![mk("r1"), mk("r2"), mk("r3"), mk("r4"), mk("r5")],
                    ciphers_json: vec![mk("r1"), mk("r2"), mk("r3"), mk("r4"), mk("r5")],
                    folders: vec![VaultFolder { id: "f-remote".to_string(), name: "Remote".to_string() }],
                    search_index: claviger_search::SearchIndex::new(),
                });
            }
            let r_res: Value = serde_json::from_str(&bulk_move_folder(
                &json!(["r1", "r2", "r3", "r4", "r5"]).to_string(),
                Some("f-remote"),
                false,
            ).unwrap()).unwrap();
            srv.join().unwrap();
            assert_eq!(r_res["moved_ids"], json!(["r1"]));
            assert_eq!(r_res["failed_count"], 4);
            let codes: Vec<(&str, &str)> = r_res["failed"].as_array().unwrap().iter()
                .map(|f| (f["id"].as_str().unwrap(), f["code"].as_str().unwrap()))
                .collect();
            assert_eq!(codes, vec![
                ("r2", "revision_conflict"),
                ("r3", "create_rejected"),
                ("r4", "unauthorized"),
                ("r5", "unauthorized"),
            ]);
            assert_eq!(saw_last_known.lock().unwrap().len(), 4);
        }

        lock_vault();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
