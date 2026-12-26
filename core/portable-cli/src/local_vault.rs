//! Local `.claviger` (`CLAVIGER_VAULT` v1) encrypted vault reader/writer for `claviger-cli`.
//!
//! Wire-compatible with Apple (`LocalVaultEnvelope.swift`) and HarmonyOS (`core/ohos-napi`):
//! - Envelope: JSON with `magic: "CLAVIGER_VAULT"`, `version: 1`, `kdf`, `salt` (32B base64),
//!   `iv` (12B base64), `ciphertext` (AES-256-GCM + 16B tag base64), optional `hasKeyfile`.
//! - AAD: `CLAVIGER_VAULT\0v{ver}\0{type}:{iterations}:{memory}:{parallelism}\0{salt_b64}\0{iv_b64}[\0kf1]`.
//! - Supports both wrapped-user-key Bitwarden payloads (`profile.key`) and plaintext-inside-envelope
//!   JSON payloads.

use crate::client::Failure;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use claviger_native_sdk::{
    VaultKey,
    claviger_import::{
        ImportFormat, ImportOptions, parse_import,
    },
    create_local_vault_material, derive_local_vault_envelope_key,
    import_ffi::{
        encrypt_imported_cipher_with_id, encrypt_imported_folder,
        extract_duplicate_keys_from_decrypted_items,
    },
};
#[cfg(feature = "desktop")]
use claviger_native_sdk::claviger_import::{MAX_INPUT_BYTES, preview_import};
use ring::{
    aead, digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const CLAVIGER_VAULT_MAGIC: &str = "CLAVIGER_VAULT";
const MAX_VAULT_BYTES: usize = 32 * 1024 * 1024;
const MAX_KEYFILE_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
pub(crate) struct EnvelopeHeader {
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
        let par_str = self
            .kdf_parallelism
            .map(|v| v.to_string())
            .unwrap_or_default();
        let kf_suffix = if self.has_keyfile { "\0kf1" } else { "" };
        format!(
            "{CLAVIGER_VAULT_MAGIC}\0v{}\0{}:{}:{}:{}\0{}\0{}{kf_suffix}",
            self.version,
            self.kdf_type,
            self.kdf_iterations,
            mem_str,
            par_str,
            self.salt_b64,
            iv_b64
        )
    }

    fn kdf_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("type".to_owned(), json!(self.kdf_type));
        obj.insert("iterations".to_owned(), json!(self.kdf_iterations));
        if let Some(m) = self.kdf_memory {
            obj.insert("memory".to_owned(), json!(m));
        }
        if let Some(p) = self.kdf_parallelism {
            obj.insert("parallelism".to_owned(), json!(p));
        }
        Value::Object(obj)
    }
}

#[allow(dead_code)]
#[derive(Clone)]
pub(crate) struct LocalVaultContext {
    pub(crate) vault_path: PathBuf,
    pub(crate) keyfile_path: Option<PathBuf>,
    pub(crate) header: EnvelopeHeader,
    pub(crate) envelope_key: Zeroizing<[u8; 32]>,
    pub(crate) effective_salt: [u8; 32],
    pub(crate) wrapped_user_key: Option<VaultKey>,
}

pub(crate) struct LocalVaultVerifier {
    envelope_key: Zeroizing<[u8; 32]>,
    effective_salt: [u8; 32],
    kdf: Value,
}

impl LocalVaultVerifier {
    pub(crate) fn verify_password(&self, password: &str) -> bool {
        let Ok((derived, _)) =
            derive_local_vault_envelope_key(password, &self.effective_salt, &self.kdf)
        else {
            return false;
        };
        let derived = Zeroizing::new(derived);
        let mut diff = 0u8;
        for (a, b) in derived.iter().zip(self.envelope_key.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

fn read_bounded_with_err(path: &Path, max_bytes: usize, err: Failure) -> Result<Vec<u8>, Failure> {
    let meta = fs::metadata(path).map_err(|_| err)?;
    if !meta.is_file() || meta.len() as usize > max_bytes {
        return Err(err);
    }
    let file = fs::File::open(path).map_err(|_| err)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| err)?;
    if buf.len() > max_bytes {
        return Err(err);
    }
    Ok(buf)
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, Failure> {
    read_bounded_with_err(path, max_bytes, Failure::VaultNotFound)
}

#[cfg(feature = "desktop")]
pub(crate) fn now_iso8601() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn effective_salt_bytes(salt_b64: &str, keyfile: Option<&[u8]>) -> Result<[u8; 32], Failure> {
    let decoded = B64.decode(salt_b64).map_err(|_| Failure::Schema)?;
    if decoded.len() != 32 {
        return Err(Failure::Schema);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&decoded);
    if let Some(kf) = keyfile {
        let mut kf_ctx = digest::Context::new(&digest::SHA256);
        kf_ctx.update(b"claviger-keyfile-v1\0");
        kf_ctx.update(kf);
        let kf_digest = kf_ctx.finish();

        let mut mix_ctx = digest::Context::new(&digest::SHA256);
        mix_ctx.update(&salt);
        mix_ctx.update(kf_digest.as_ref());
        let mixed = mix_ctx.finish();
        salt.copy_from_slice(mixed.as_ref());
    }
    Ok(salt)
}

struct OpenedLocalEnvelope {
    header: EnvelopeHeader,
    envelope_key: Zeroizing<[u8; 32]>,
    effective_salt: [u8; 32],
    salt_hex: String,
    payload: Value,
    wrapped_user_key: Option<VaultKey>,
}

fn open_envelope(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<OpenedLocalEnvelope, Failure> {
    if password.is_empty() {
        return Err(Failure::Credentials);
    }
    let raw = read_bounded(vault_path, MAX_VAULT_BYTES)?;
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let env: Value = serde_json::from_slice(slice).map_err(|_| Failure::Schema)?;
    if env.get("magic").and_then(Value::as_str) != Some(CLAVIGER_VAULT_MAGIC) {
        return Err(Failure::Schema);
    }
    let version = env
        .get("version")
        .and_then(Value::as_u64)
        .ok_or(Failure::Schema)?;
    if version != 1 {
        return Err(Failure::Schema);
    }

    let kdf = env.get("kdf").ok_or(Failure::Schema)?;
    let kdf_type = kdf
        .get("type")
        .and_then(Value::as_u64)
        .ok_or(Failure::Schema)?;
    let kdf_iterations = kdf
        .get("iterations")
        .and_then(Value::as_u64)
        .ok_or(Failure::Schema)?;
    let kdf_memory = kdf.get("memory").and_then(Value::as_u64);
    let kdf_parallelism = kdf.get("parallelism").and_then(Value::as_u64);
    let salt_b64 = env
        .get("salt")
        .and_then(Value::as_str)
        .ok_or(Failure::Schema)?
        .to_owned();
    let iv_b64 = env
        .get("iv")
        .and_then(Value::as_str)
        .ok_or(Failure::Schema)?;
    let ct_b64 = env
        .get("ciphertext")
        .and_then(Value::as_str)
        .ok_or(Failure::Schema)?;
    let has_keyfile = env
        .get("hasKeyfile")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let keyfile_bytes = match (has_keyfile, keyfile_path) {
        (true, None) => return Err(Failure::Credentials),
        (_, Some(path)) => {
            let bytes = read_bounded(path, MAX_KEYFILE_BYTES)?;
            if bytes.is_empty() {
                return Err(Failure::Credentials);
            }
            Some(Zeroizing::new(bytes))
        }
        (false, None) => None,
    };

    let iv = B64.decode(iv_b64).map_err(|_| Failure::Schema)?;
    if iv.len() != 12 {
        return Err(Failure::Schema);
    }
    let mut ciphertext = Zeroizing::new(B64.decode(ct_b64).map_err(|_| Failure::Schema)?);
    if ciphertext.len() < 16 {
        return Err(Failure::Schema);
    }

    let header = EnvelopeHeader {
        version,
        kdf_type,
        kdf_iterations,
        kdf_memory,
        kdf_parallelism,
        salt_b64,
        has_keyfile,
    };
    let effective_salt =
        effective_salt_bytes(&header.salt_b64, keyfile_bytes.as_deref().map(Vec::as_slice))?;
    let kdf_json = header.kdf_json();
    let (raw_env_key, salt_hex) =
        derive_local_vault_envelope_key(password, &effective_salt, &kdf_json)
            .map_err(|_| Failure::Credentials)?;
    let envelope_key = Zeroizing::new(raw_env_key);

    let aad = header.canonical_aad(iv_b64);
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &*envelope_key).map_err(|_| Failure::Schema)?,
    );
    let nonce = aead::Nonce::try_assume_unique_for_key(&iv).map_err(|_| Failure::Schema)?;
    let plain_len = key
        .open_in_place(nonce, aead::Aad::from(aad.as_bytes()), &mut ciphertext)
        .map_err(|_| Failure::Credentials)?
        .len();
    ciphertext.truncate(plain_len);

    let payload: Value = serde_json::from_slice(&ciphertext).map_err(|_| Failure::Schema)?;
    drop(ciphertext);

    let wrapped_key_str = payload
        .get("profile")
        .and_then(|p| p.get("key"))
        .and_then(Value::as_str)
        .filter(|s| s.starts_with("2.") && s.contains('|'));

    let wrapped_user_key = if let Some(wrapped) = wrapped_key_str {
        let params = json!({
            "kdf": header.kdf_json(),
            "salt": salt_hex,
            "password": password,
            "wrappedKey": wrapped,
        });
        let vk = VaultKey::open(&params).map_err(|_| Failure::Credentials)?;
        Some(vk)
    } else {
        None
    };

    Ok(OpenedLocalEnvelope {
        header,
        envelope_key,
        effective_salt,
        salt_hex,
        payload,
        wrapped_user_key,
    })
}

fn project_plaintext_vault(payload: &Value) -> Result<Value, Failure> {
    let folders: Vec<Value> = payload
        .get("folders")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| {
                    let id = f.get("id").and_then(Value::as_str)?;
                    let name = f.get("name").and_then(Value::as_str)?;
                    Some(json!({ "id": id, "name": name }))
                })
                .collect()
        })
        .unwrap_or_default();

    let raw_ciphers = payload
        .get("ciphers")
        .and_then(Value::as_array)
        .ok_or(Failure::Schema)?;

    let mut items = Vec::with_capacity(raw_ciphers.len());
    let mut inactive = Vec::new();
    for cipher in raw_ciphers {
        let Some(id) = cipher.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = cipher.get("name").and_then(Value::as_str) else {
            continue;
        };
        let item_type = cipher.get("type").and_then(Value::as_u64).unwrap_or(1);
        let kind = match item_type {
            1 => "login",
            2 => "note",
            3 => "card",
            4 => "identity",
            5 => "sshKey",
            _ => continue,
        };
        let is_deleted = !cipher.get("deletedDate").is_none_or(Value::is_null);
        let is_archived = !cipher.get("archivedDate").is_none_or(Value::is_null);
        if is_deleted || is_archived {
            inactive.push(json!({
                "id": id,
                "name": name,
                "kind": kind,
                "state": if is_deleted { "trash" } else { "archived" },
            }));
            continue;
        }
        let favorite = cipher
            .get("favorite")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let folder_id = cipher.get("folderId").and_then(Value::as_str);
        let reprompt = match cipher.get("reprompt") {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0) > 0,
            _ => false,
        };

        let mut fields = Vec::new();
        let mut credential_uris = Vec::new();
        let mut fido2_credentials = Vec::new();
        let mut totp: Option<String> = None;

        match kind {
            "login" => {
                if let Some(login) = cipher.get("login").and_then(Value::as_object) {
                    if let Some(u) = login.get("username").and_then(Value::as_str) {
                        if !u.is_empty() {
                            fields.push(json!({"id":"username","label":"Username","value":u,"secret":false}));
                        }
                    }
                    if let Some(p) = login.get("password").and_then(Value::as_str) {
                        if !p.is_empty() {
                            fields.push(json!({"id":"password","label":"Password","value":p,"secret":true}));
                        }
                    }
                    if let Some(t) = login.get("totp").and_then(Value::as_str) {
                        if !t.is_empty() {
                            totp = Some(t.to_owned());
                        }
                    }
                    if let Some(uris) = login.get("uris").and_then(Value::as_array) {
                        for (idx, entry) in uris.iter().enumerate() {
                            if let Some(u) = entry.get("uri").and_then(Value::as_str) {
                                let m = entry.get("match").and_then(Value::as_u64);
                                credential_uris.push(json!({"uri":u,"match":m}));
                                fields.push(json!({"id":format!("uri-{idx}"),"label":"Website","value":u,"secret":false}));
                            }
                        }
                    }
                    if let Some(pks) = login.get("fido2Credentials").and_then(Value::as_array) {
                        fido2_credentials = pks.clone();
                    }
                }
            }
            "card" => {
                if let Some(card) = cipher.get("card").and_then(Value::as_object) {
                    for (wire, label, secret) in [
                        ("cardholderName", "Cardholder", false),
                        ("brand", "Brand", false),
                        ("number", "Number", true),
                        ("expMonth", "Expiration month", false),
                        ("expYear", "Expiration year", false),
                        ("code", "Security code", true),
                    ] {
                        if let Some(v) = card.get(wire).and_then(Value::as_str) {
                            if !v.is_empty() {
                                fields.push(json!({"id":wire,"label":label,"value":v,"secret":secret}));
                            }
                        }
                    }
                }
            }
            "identity" => {
                if let Some(ident) = cipher.get("identity").and_then(Value::as_object) {
                    for (wire, label, secret) in [
                        ("title", "Title", false),
                        ("firstName", "First name", false),
                        ("middleName", "Middle name", false),
                        ("lastName", "Last name", false),
                        ("company", "Company", false),
                        ("email", "Email", false),
                        ("phone", "Phone", false),
                        ("username", "Username", false),
                        ("address1", "Address 1", false),
                        ("address2", "Address 2", false),
                        ("address3", "Address 3", false),
                        ("city", "City", false),
                        ("state", "State", false),
                        ("postalCode", "Postal code", false),
                        ("country", "Country", false),
                        ("ssn", "Social Security number", true),
                        ("passportNumber", "Passport number", true),
                        ("licenseNumber", "License number", true),
                    ] {
                        if let Some(v) = ident.get(wire).and_then(Value::as_str) {
                            if !v.is_empty() {
                                fields.push(json!({"id":wire,"label":label,"value":v,"secret":secret}));
                            }
                        }
                    }
                }
            }
            "sshKey" => {
                if let Some(ssh) = cipher.get("sshKey").and_then(Value::as_object) {
                    for (wire, label, secret) in [
                        ("publicKey", "Public key", false),
                        ("keyFingerprint", "Fingerprint", false),
                        ("privateKey", "Private key", true),
                    ] {
                        if let Some(v) = ssh.get(wire).and_then(Value::as_str) {
                            if !v.is_empty() {
                                fields.push(json!({"id":wire,"label":label,"value":v,"secret":secret}));
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        if let Some(notes) = cipher.get("notes").and_then(Value::as_str) {
            if !notes.is_empty() {
                fields.push(json!({"id":"notes","label":"Notes","value":notes,"secret":kind != "note"}));
            }
        }
        if let Some(custom) = cipher.get("fields").and_then(Value::as_array) {
            for (idx, f) in custom.iter().enumerate() {
                let ftype = f.get("type").and_then(Value::as_u64).unwrap_or(0);
                let label = f
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Custom field");
                let value = f.get("value").and_then(Value::as_str).unwrap_or("");
                let linked_id = f.get("linkedId").and_then(Value::as_u64);
                fields.push(json!({
                    "id": format!("field-{idx}"),
                    "label": label,
                    "value": value,
                    "secret": ftype == 1,
                    "fieldType": ftype,
                    "linkedId": linked_id,
                }));
            }
        }

        items.push(json!({
            "id": id,
            "name": name,
            "kind": kind,
            "favorite": favorite,
            "folderId": folder_id,
            "reprompt": reprompt,
            "creationDate": cipher.get("creationDate").and_then(Value::as_str),
            "revisionDate": cipher.get("revisionDate").and_then(Value::as_str),
            "fields": fields,
            "totp": totp,
            "credentialURIs": credential_uris,
            "fido2Credentials": fido2_credentials,
            "attachments": [],
            "passwordHistory": [],
        }));
    }

    Ok(json!({
        "items": items,
        "folders": folders,
        "inactive": inactive,
    }))
}

pub(crate) fn create_local_vault(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    create_local_vault_with_kdf(vault_path, password, keyfile_path, None)
}

pub(crate) fn create_local_vault_with_kdf(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
    kdf_override: Option<Value>,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    if password.is_empty() || vault_path.as_os_str().is_empty() {
        return Err(Failure::Input);
    }
    if vault_path.exists() {
        return Err(Failure::Destination);
    }
    if let Some(parent) = vault_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|_| Failure::Destination)?;
    }
    let keyfile_bytes = match keyfile_path {
        Some(path) => {
            let bytes = read_bounded(path, MAX_KEYFILE_BYTES)?;
            if bytes.is_empty() {
                return Err(Failure::Input);
            }
            Some(Zeroizing::new(bytes))
        }
        None => None,
    };
    let has_keyfile = keyfile_bytes.is_some();

    let mut raw_salt = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw_salt)
        .map_err(|_| Failure::Schema)?;
    let raw_salt_b64 = B64.encode(raw_salt);
    let effective_salt =
        effective_salt_bytes(&raw_salt_b64, keyfile_bytes.as_deref().map(Vec::as_slice))?;
    let eff_salt_b64 = B64.encode(effective_salt);

    let material = create_local_vault_material(password, Some(&eff_salt_b64), kdf_override.as_ref())
        .map_err(|_| Failure::Schema)?;
    let wrapped_key = material["wrappedKey"]
        .as_str()
        .ok_or(Failure::Schema)?
        .to_owned();
    let env_key_b64 = material["envelopeKey"].as_str().ok_or(Failure::Schema)?;
    let env_key_vec = Zeroizing::new(B64.decode(env_key_b64).map_err(|_| Failure::Schema)?);
    if env_key_vec.len() != 32 {
        return Err(Failure::Schema);
    }
    let mut envelope_key = Zeroizing::new([0u8; 32]);
    envelope_key.copy_from_slice(&env_key_vec);

    let kdf_val = &material["kdf"];
    let header = EnvelopeHeader {
        version: 1,
        kdf_type: kdf_val["type"].as_u64().ok_or(Failure::Schema)?,
        kdf_iterations: kdf_val["iterations"].as_u64().ok_or(Failure::Schema)?,
        kdf_memory: kdf_val.get("memory").and_then(Value::as_u64),
        kdf_parallelism: kdf_val.get("parallelism").and_then(Value::as_u64),
        salt_b64: raw_salt_b64,
        has_keyfile,
    };

    let account_id = uuid::Uuid::new_v4().to_string();
    let security_stamp = uuid::Uuid::new_v4().to_string();
    let email = vault_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("personal.claviger")
        .to_ascii_lowercase();

    let empty_payload = json!({
        "profile": {
            "id": account_id,
            "email": email,
            "key": wrapped_key,
            "securityStamp": security_stamp,
            "organizations": [],
        },
        "folders": [],
        "collections": [],
        "ciphers": [],
        "policies": [],
        "localAttachments": {},
    });

    let mut salt_hex = String::with_capacity(64);
    for byte in &effective_salt {
        use std::fmt::Write as _;
        let _ = write!(&mut salt_hex, "{byte:02x}");
    }
    let mut vk_params = json!({
        "kdf": header.kdf_json(),
        "salt": salt_hex,
        "password": password,
        "wrappedKey": wrapped_key,
    });
    let wrapped_res = VaultKey::open(&vk_params);
    if let Some(Value::String(pw_buf)) = vk_params.get_mut("password") {
        pw_buf.zeroize();
    }
    let wrapped_user_key = Some(wrapped_res.map_err(|_| Failure::Schema)?);

    write_envelope_atomic(vault_path, &header, &envelope_key, &empty_payload)?;

    let verifier = LocalVaultVerifier {
        envelope_key: envelope_key.clone(),
        effective_salt,
        kdf: header.kdf_json(),
    };
    let context = LocalVaultContext {
        vault_path: vault_path.to_path_buf(),
        keyfile_path: keyfile_path.map(Path::to_path_buf),
        header,
        envelope_key,
        effective_salt,
        wrapped_user_key,
    };
    let projection = json!({
        "items": [],
        "folders": [],
        "collections": [],
        "inactive": [],
        "unavailable": 0,
    });
    Ok((projection, verifier, context))
}

#[cfg(all(test, feature = "desktop"))]
pub(crate) fn test_open_envelope_parts(
    vault_path: &Path,
    password: &str,
) -> Result<(Value, String, Value, VaultKey), Failure> {
    let opened = open_envelope(vault_path, password, None)?;
    let vk = opened.wrapped_user_key.ok_or(Failure::Schema)?;
    Ok((opened.payload, opened.salt_hex, opened.header.kdf_json(), vk))
}

pub(crate) fn open_local_vault(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    let opened = open_envelope(vault_path, password, keyfile_path)?;
    let _ = &opened.salt_hex;
    let projection = project_opened_payload(&opened.payload, opened.wrapped_user_key.as_ref())?;

    let verifier = LocalVaultVerifier {
        envelope_key: opened.envelope_key.clone(),
        effective_salt: opened.effective_salt,
        kdf: opened.header.kdf_json(),
    };
    let context = LocalVaultContext {
        vault_path: vault_path.to_path_buf(),
        keyfile_path: keyfile_path.map(Path::to_path_buf),
        header: opened.header,
        envelope_key: opened.envelope_key,
        effective_salt: opened.effective_salt,
        wrapped_user_key: opened.wrapped_user_key,
    };
    Ok((projection, verifier, context))
}

fn project_opened_payload(
    payload: &Value,
    wrapped_user_key: Option<&VaultKey>,
) -> Result<Value, Failure> {
    if let Some(vk) = wrapped_user_key {
        let ciphers = payload.get("ciphers").cloned().unwrap_or_else(|| json!([]));
        let folders = payload.get("folders").cloned().unwrap_or_else(|| json!([]));
        vk.decrypt(ciphers, folders).map_err(|_| Failure::Schema)
    } else {
        project_plaintext_vault(payload)
    }
}

#[cfg(feature = "desktop")]
fn open_envelope_with_key(
    vault_path: &Path,
    envelope_key: &[u8; 32],
) -> Result<(EnvelopeHeader, Value), Failure> {
    let raw = read_bounded(vault_path, MAX_VAULT_BYTES)?;
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let env: Value = serde_json::from_slice(slice).map_err(|_| Failure::Schema)?;
    if env.get("magic").and_then(Value::as_str) != Some(CLAVIGER_VAULT_MAGIC) {
        return Err(Failure::Schema);
    }
    let version = env.get("version").and_then(Value::as_u64).ok_or(Failure::Schema)?;
    if version != 1 {
        return Err(Failure::Schema);
    }
    let kdf = env.get("kdf").ok_or(Failure::Schema)?;
    let header = EnvelopeHeader {
        version,
        kdf_type: kdf.get("type").and_then(Value::as_u64).ok_or(Failure::Schema)?,
        kdf_iterations: kdf.get("iterations").and_then(Value::as_u64).ok_or(Failure::Schema)?,
        kdf_memory: kdf.get("memory").and_then(Value::as_u64),
        kdf_parallelism: kdf.get("parallelism").and_then(Value::as_u64),
        salt_b64: env
            .get("salt")
            .and_then(Value::as_str)
            .ok_or(Failure::Schema)?
            .to_owned(),
        has_keyfile: env
            .get("hasKeyfile")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    let iv_b64 = env.get("iv").and_then(Value::as_str).ok_or(Failure::Schema)?;
    let ct_b64 = env.get("ciphertext").and_then(Value::as_str).ok_or(Failure::Schema)?;
    let iv = B64.decode(iv_b64).map_err(|_| Failure::Schema)?;
    if iv.len() != 12 {
        return Err(Failure::Schema);
    }
    let mut ciphertext = Zeroizing::new(B64.decode(ct_b64).map_err(|_| Failure::Schema)?);
    if ciphertext.len() < 16 {
        return Err(Failure::Schema);
    }
    let aad = header.canonical_aad(iv_b64);
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, envelope_key).map_err(|_| Failure::Schema)?,
    );
    let nonce = aead::Nonce::try_assume_unique_for_key(&iv).map_err(|_| Failure::Schema)?;
    let plain_len = key
        .open_in_place(nonce, aead::Aad::from(aad.as_bytes()), &mut ciphertext)
        .map_err(|_| Failure::Credentials)?
        .len();
    ciphertext.truncate(plain_len);
    let payload: Value = serde_json::from_slice(&ciphertext).map_err(|_| Failure::Schema)?;
    Ok((header, payload))
}

fn write_envelope_atomic(
    vault_path: &Path,
    header: &EnvelopeHeader,
    envelope_key: &[u8; 32],
    payload: &Value,
) -> Result<(), Failure> {
    let mut plain = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| Failure::Schema)?);
    let mut iv = [0u8; 12];
    SystemRandom::new()
        .fill(&mut iv)
        .map_err(|_| Failure::Schema)?;
    let iv_b64 = B64.encode(iv);
    let aad = header.canonical_aad(&iv_b64);

    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, envelope_key).map_err(|_| Failure::Schema)?,
    );
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(iv),
        aead::Aad::from(aad.as_bytes()),
        &mut *plain,
    )
    .map_err(|_| Failure::Schema)?;

    let mut env_obj = Map::new();
    env_obj.insert("magic".to_owned(), json!(CLAVIGER_VAULT_MAGIC));
    env_obj.insert("version".to_owned(), json!(header.version));
    env_obj.insert("kdf".to_owned(), header.kdf_json());
    env_obj.insert("salt".to_owned(), json!(header.salt_b64));
    env_obj.insert("iv".to_owned(), json!(iv_b64));
    env_obj.insert("ciphertext".to_owned(), json!(B64.encode(&*plain)));
    if header.has_keyfile {
        env_obj.insert("hasKeyfile".to_owned(), json!(true));
    }

    let encoded = serde_json::to_vec_pretty(&Value::Object(env_obj)).map_err(|_| Failure::Schema)?;
    if encoded.len() > MAX_VAULT_BYTES {
        return Err(Failure::Input);
    }
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(".claviger-import-{}.tmp", uuid::Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|_| Failure::Destination)?;
    let write_res = file.write_all(&encoded).and_then(|_| file.sync_all());
    drop(file);
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Failure::Destination);
    }
    if fs::rename(&tmp_path, vault_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Failure::Destination);
    }
    #[cfg(unix)]
    if let Some(parent) = vault_path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir) = fs::File::open(dir_path) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

struct VaultFileLock {
    _file: fs::File,
}

impl VaultFileLock {
    fn acquire(vault_path: &Path) -> Result<Self, Failure> {
        let mut lock_os = vault_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let mut opts = fs::OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path).map_err(|_| Failure::Destination)?;
        file.lock().map_err(|_| Failure::Destination)?;
        Ok(Self { _file: file })
    }
}

fn apply_import_to_payload(
    payload: &mut Value,
    projection: &Value,
    vk_ref: Option<&VaultKey>,
    import_bytes: &[u8],
    format: ImportFormat,
    skip_duplicates: bool,
) -> Result<Value, Failure> {
    let existing_keys = projection["items"]
        .as_array()
        .map(|items| extract_duplicate_keys_from_decrypted_items(items))
        .unwrap_or_default();

    let mut folder_name_to_id: HashMap<String, String> = HashMap::new();
    if let Some(folders) = projection["folders"].as_array() {
        for f in folders {
            if let (Some(id), Some(name)) = (f["id"].as_str(), f["name"].as_str()) {
                folder_name_to_id.insert(name.trim().to_lowercase(), id.to_owned());
            }
        }
    }

    let parsed = parse_import(
        import_bytes,
        &ImportOptions {
            format,
            existing_keys,
        },
    )
    .map_err(|_| Failure::ImportInvalid)?;

    let payload_obj = payload.as_object_mut().ok_or(Failure::Schema)?;
    if !payload_obj.contains_key("folders") {
        payload_obj.insert("folders".to_owned(), json!([]));
    }
    if !payload_obj.contains_key("ciphers") {
        payload_obj.insert("ciphers".to_owned(), json!([]));
    }

    let mut import_folder_id_map: HashMap<String, String> = HashMap::new();
    let mut folders_added = 0usize;
    {
        let stored_folders = payload_obj
            .get_mut("folders")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        for folder in &parsed.folders {
            let key = folder.name.trim().to_lowercase();
            if let Some(existing_id) = folder_name_to_id.get(&key) {
                import_folder_id_map.insert(folder.id.clone(), existing_id.clone());
            } else {
                let fresh_folder_id = uuid::Uuid::new_v4().to_string();
                let mut enc_folder =
                    encrypt_imported_folder(folder, vk_ref).map_err(|_| Failure::Schema)?;
                if let Some(obj) = enc_folder.as_object_mut() {
                    obj.insert("id".to_owned(), json!(fresh_folder_id));
                }
                stored_folders.push(enc_folder);
                folder_name_to_id.insert(key, fresh_folder_id.clone());
                import_folder_id_map.insert(folder.id.clone(), fresh_folder_id);
                folders_added += 1;
            }
        }
    }

    let mut imported_count = 0usize;
    let mut duplicates_skipped = 0usize;
    {
        let stored_ciphers = payload_obj
            .get_mut("ciphers")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        for cipher in &parsed.ciphers {
            if cipher.is_duplicate && skip_duplicates {
                duplicates_skipped += 1;
                continue;
            }
            let mapped_folder = cipher
                .folder_id
                .as_deref()
                .and_then(|fid| import_folder_id_map.get(fid).map(String::as_str));
            let fresh_id = uuid::Uuid::new_v4().to_string();
            stored_ciphers.push(
                encrypt_imported_cipher_with_id(
                    cipher,
                    Some(&fresh_id),
                    mapped_folder,
                    vk_ref,
                )
                .map_err(|_| Failure::Schema)?,
            );
            imported_count += 1;
        }
    }

    Ok(json!({
        "format": parsed.preview.format,
        "importedCount": imported_count,
        "duplicatesSkipped": duplicates_skipped,
        "foldersAdded": folders_added,
        "skippedCount": parsed.preview.skipped_count,
        "warnings": parsed.preview.warnings,
    }))
}

#[cfg(feature = "desktop")]
pub(crate) fn preview_import_file_against_items(
    file_path: &Path,
    format: ImportFormat,
    items: &[Value],
) -> Result<Value, Failure> {
    let raw = Zeroizing::new(read_bounded_with_err(
        file_path,
        MAX_INPUT_BYTES,
        Failure::ImportInvalid,
    )?);
    let existing_keys = extract_duplicate_keys_from_decrypted_items(items);
    let preview = preview_import(
        &raw,
        &ImportOptions {
            format,
            existing_keys,
        },
    )
    .map_err(|_| Failure::ImportInvalid)?;
    serde_json::to_value(preview).map_err(|_| Failure::Schema)
}

#[cfg(feature = "desktop")]
pub(crate) fn import_file_with_context(
    ctx: &LocalVaultContext,
    file_path: &Path,
    format: ImportFormat,
    skip_duplicates: bool,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext, Value), Failure> {
    let raw = Zeroizing::new(read_bounded_with_err(
        file_path,
        MAX_INPUT_BYTES,
        Failure::ImportInvalid,
    )?);
    let _vault_lock = VaultFileLock::acquire(&ctx.vault_path)?;
    let (header, mut payload) = open_envelope_with_key(&ctx.vault_path, &ctx.envelope_key)?;
    let current_projection = project_opened_payload(&payload, ctx.wrapped_user_key.as_ref())?;
    let summary = apply_import_to_payload(
        &mut payload,
        &current_projection,
        ctx.wrapped_user_key.as_ref(),
        &raw,
        format,
        skip_duplicates,
    )?;
    // Verify the mutated payload decrypts/projects cleanly BEFORE replacing the vault file on disk.
    let new_projection = project_opened_payload(&payload, ctx.wrapped_user_key.as_ref())?;
    write_envelope_atomic(&ctx.vault_path, &header, &ctx.envelope_key, &payload)?;
    let verifier = LocalVaultVerifier {
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        kdf: header.kdf_json(),
    };
    let next_ctx = LocalVaultContext {
        vault_path: ctx.vault_path.clone(),
        keyfile_path: ctx.keyfile_path.clone(),
        header,
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        wrapped_user_key: ctx.wrapped_user_key.clone(),
    };
    Ok((new_projection, verifier, next_ctx, summary))
}

#[cfg(feature = "desktop")]
fn enc_opt(vk: Option<&VaultKey>, value: &str) -> Result<Value, Failure> {
    if value.is_empty() {
        return Ok(Value::Null);
    }
    match vk {
        Some(key) => key
            .encrypt_string(value)
            .map(Value::String)
            .map_err(|_| Failure::Schema),
        None => Ok(Value::String(value.to_owned())),
    }
}

#[cfg(feature = "desktop")]
fn enc_req(vk: Option<&VaultKey>, value: &str) -> Result<Value, Failure> {
    match vk {
        Some(key) => key
            .encrypt_string(value)
            .map(Value::String)
            .map_err(|_| Failure::Schema),
        None => Ok(Value::String(value.to_owned())),
    }
}

#[cfg(feature = "desktop")]
fn mutate_local_vault<T>(
    ctx: &LocalVaultContext,
    mutate: impl FnOnce(&mut Value, Option<&VaultKey>) -> Result<T, Failure>,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext, T), Failure> {
    let _vault_lock = VaultFileLock::acquire(&ctx.vault_path)?;
    let (header, mut payload) = open_envelope_with_key(&ctx.vault_path, &ctx.envelope_key)?;
    let out = mutate(&mut payload, ctx.wrapped_user_key.as_ref())?;
    let new_projection = project_opened_payload(&payload, ctx.wrapped_user_key.as_ref())?;
    write_envelope_atomic(&ctx.vault_path, &header, &ctx.envelope_key, &payload)?;
    let verifier = LocalVaultVerifier {
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        kdf: header.kdf_json(),
    };
    let next_ctx = LocalVaultContext {
        vault_path: ctx.vault_path.clone(),
        keyfile_path: ctx.keyfile_path.clone(),
        header,
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        wrapped_user_key: ctx.wrapped_user_key.clone(),
    };
    Ok((new_projection, verifier, next_ctx, out))
}

#[cfg(feature = "desktop")]
pub(crate) fn reload_local_vault(
    ctx: &LocalVaultContext,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    let _vault_lock = VaultFileLock::acquire(&ctx.vault_path)?;
    let (header, payload) = open_envelope_with_key(&ctx.vault_path, &ctx.envelope_key)?;
    let projection = project_opened_payload(&payload, ctx.wrapped_user_key.as_ref())?;
    let verifier = LocalVaultVerifier {
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        kdf: header.kdf_json(),
    };
    let next_ctx = LocalVaultContext {
        vault_path: ctx.vault_path.clone(),
        keyfile_path: ctx.keyfile_path.clone(),
        header,
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        wrapped_user_key: ctx.wrapped_user_key.clone(),
    };
    Ok((projection, verifier, next_ctx))
}

#[cfg(feature = "desktop")]
pub(crate) fn local_create_item(
    ctx: &LocalVaultContext,
    kind: i32,
    name: &str,
    fields: &std::collections::BTreeMap<String, String>,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext, uuid::Uuid), Failure> {
    if name.trim().is_empty() {
        return Err(Failure::Input);
    }
    let item_type: u64 = match kind {
        1..=5 => kind as u64,
        _ => return Err(Failure::Input),
    };
    mutate_local_vault(ctx, |payload, vk| {
        let now = now_iso8601();
        let id = uuid::Uuid::new_v4();
        let enc_name = enc_req(vk, name.trim())?;
        let notes_str = fields.get("notes").map(String::as_str).unwrap_or("");
        let enc_notes = enc_opt(vk, notes_str)?;
        let mut cipher = json!({
            "id": id.to_string(),
            "type": item_type,
            "name": enc_name,
            "notes": enc_notes,
            "favorite": false,
            "folderId": Value::Null,
            "organizationId": Value::Null,
            "collectionIds": [],
            "reprompt": 0,
            "edit": true,
            "viewPassword": true,
            "permissions": { "delete": true, "restore": true },
            "creationDate": now,
            "revisionDate": now,
            "deletedDate": Value::Null,
            "archivedDate": Value::Null,
            "fields": [],
            "attachments": [],
            "passwordHistory": [],
            "login": Value::Null,
            "secureNote": Value::Null,
            "card": Value::Null,
            "identity": Value::Null,
            "sshKey": Value::Null,
        });
        match item_type {
            1 => {
                let u = fields.get("username").map(String::as_str).unwrap_or("");
                let p = fields.get("password").map(String::as_str).unwrap_or("");
                let t = fields.get("totp").map(String::as_str).unwrap_or("");
                let w = fields.get("website").map(String::as_str).unwrap_or("");
                let uris = if w.trim().is_empty() {
                    json!([])
                } else {
                    json!([{ "uri": enc_req(vk, w.trim())?, "match": Value::Null }])
                };
                cipher["login"] = json!({
                    "username": enc_opt(vk, u)?,
                    "password": enc_opt(vk, p)?,
                    "totp": enc_opt(vk, t)?,
                    "uris": uris,
                    "fido2Credentials": [],
                });
            }
            2 => {
                cipher["secureNote"] = json!({ "type": 0 });
            }
            3 => {
                let mut card = Map::new();
                for key in ["cardholderName", "brand", "number", "expMonth", "expYear", "code"] {
                    let v = fields.get(key).map(String::as_str).unwrap_or("");
                    card.insert(key.to_owned(), enc_opt(vk, v)?);
                }
                cipher["card"] = Value::Object(card);
            }
            4 => {
                let mut ident = Map::new();
                for key in [
                    "title", "firstName", "middleName", "lastName", "company", "email", "phone",
                    "username", "address1", "address2", "address3", "city", "state", "postalCode",
                    "country", "ssn", "passportNumber", "licenseNumber",
                ] {
                    let v = fields.get(key).map(String::as_str).unwrap_or("");
                    ident.insert(key.to_owned(), enc_opt(vk, v)?);
                }
                cipher["identity"] = Value::Object(ident);
            }
            5 => {
                let mut ssh = Map::new();
                for key in ["publicKey", "privateKey", "keyFingerprint"] {
                    let v = fields.get(key).map(String::as_str).unwrap_or("");
                    ssh.insert(key.to_owned(), enc_opt(vk, v)?);
                }
                cipher["sshKey"] = Value::Object(ssh);
            }
            _ => return Err(Failure::Input),
        }
        let obj = payload.as_object_mut().ok_or(Failure::Schema)?;
        if !obj.contains_key("ciphers") {
            obj.insert("ciphers".to_owned(), json!([]));
        }
        obj.get_mut("ciphers")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?
            .push(cipher);
        Ok(id)
    })
}

#[cfg(all(feature = "desktop", feature = "lifecycle"))]
pub(crate) fn local_change_lifecycle(
    ctx: &LocalVaultContext,
    item_id: &str,
    action: crate::client::LifecycleAction,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    use crate::client::LifecycleAction;
    let (proj, ver, next, _) = mutate_local_vault(ctx, |payload, _vk| {
        let ciphers = payload
            .get_mut("ciphers")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        let pos = ciphers
            .iter()
            .position(|c| c.get("id").and_then(Value::as_str) == Some(item_id))
            .ok_or(Failure::LifecycleConflict)?;
        if matches!(action, LifecycleAction::PermanentDelete) {
            ciphers.remove(pos);
            return Ok(());
        }
        let now = now_iso8601();
        let cipher = ciphers[pos].as_object_mut().ok_or(Failure::Schema)?;
        match action {
            LifecycleAction::Archive => {
                cipher.insert("archivedDate".to_owned(), json!(now));
            }
            LifecycleAction::Unarchive => {
                cipher.insert("archivedDate".to_owned(), Value::Null);
            }
            LifecycleAction::Trash => {
                cipher.insert("deletedDate".to_owned(), json!(now));
            }
            LifecycleAction::Restore => {
                cipher.insert("deletedDate".to_owned(), Value::Null);
            }
            LifecycleAction::PermanentDelete => unreachable!(),
        }
        cipher.insert("revisionDate".to_owned(), json!(now));
        Ok(())
    })?;
    Ok((proj, ver, next))
}

#[cfg(all(feature = "desktop", feature = "lifecycle"))]
pub(crate) fn local_empty_trash(
    ctx: &LocalVaultContext,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext, usize), Failure> {
    mutate_local_vault(ctx, |payload, _vk| {
        let ciphers = payload
            .get_mut("ciphers")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        let before = ciphers.len();
        ciphers.retain(|c| c.get("deletedDate").is_none_or(Value::is_null));
        Ok(before - ciphers.len())
    })
}

#[cfg(all(feature = "desktop", feature = "edit"))]
pub(crate) fn local_edit_item(
    ctx: &LocalVaultContext,
    item_id: &str,
    change: &crate::client::EditChange,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    use crate::client::EditChange;
    let (proj, ver, next, _) = mutate_local_vault(ctx, |payload, vk| {
        let ciphers = payload
            .get_mut("ciphers")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        let cipher = ciphers
            .iter_mut()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(item_id))
            .ok_or(Failure::EditConflict)?;
        let obj = cipher.as_object_mut().ok_or(Failure::Schema)?;
        let now = now_iso8601();
        match change {
            EditChange::Name(v) => {
                if v.trim().is_empty() || v.len() > 256 {
                    return Err(Failure::Input);
                }
                obj.insert("name".to_owned(), enc_req(vk, v.trim())?);
            }
            EditChange::Notes(v) => {
                obj.insert("notes".to_owned(), enc_opt(vk, v)?);
            }
            EditChange::ClearNotes => {
                obj.insert("notes".to_owned(), Value::Null);
            }
            EditChange::Favorite(b) => {
                obj.insert("favorite".to_owned(), Value::Bool(*b));
            }
            EditChange::MoveFolder(fid) => {
                obj.insert("folderId".to_owned(), Value::String(fid.clone()));
            }
            EditChange::RemoveFolder => {
                obj.insert("folderId".to_owned(), Value::Null);
            }
            EditChange::ChangePassword(v) => {
                let login = obj
                    .entry("login")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                login.insert("password".to_owned(), enc_opt(vk, v)?);
            }
            EditChange::Username(v) => {
                let login = obj
                    .entry("login")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                login.insert("username".to_owned(), enc_opt(vk, v)?);
            }
            EditChange::Website(v) => {
                let login = obj
                    .entry("login")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                let uris = if v.trim().is_empty() {
                    json!([])
                } else {
                    json!([{ "uri": enc_req(vk, v.trim())?, "match": Value::Null }])
                };
                login.insert("uris".to_owned(), uris);
            }
            EditChange::Totp(v) => {
                let login = obj
                    .entry("login")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                login.insert("totp".to_owned(), enc_opt(vk, v.trim())?);
            }
            EditChange::CardField(key, v) => {
                let card = obj
                    .entry("card")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                card.insert(key.clone(), enc_opt(vk, v)?);
            }
            EditChange::IdentityField(key, v) => {
                let ident = obj
                    .entry("identity")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                ident.insert(key.clone(), enc_opt(vk, v)?);
            }
            EditChange::SshKeyField(key, v) => {
                let ssh = obj
                    .entry("sshKey")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(Failure::Schema)?;
                ssh.insert(key.clone(), enc_opt(vk, v)?);
            }
        }
        obj.insert("revisionDate".to_owned(), json!(now));
        Ok(())
    })?;
    Ok((proj, ver, next))
}

#[cfg(all(feature = "desktop", feature = "edit"))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BulkMoveFailure {
    pub id: String,
    pub code: String,
}

#[cfg(all(feature = "desktop", feature = "edit"))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BulkMoveResult {
    pub ok: bool,
    pub moved_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub moved_ids: Vec<String>,
    pub skipped_ids: Vec<String>,
    pub failed: Vec<BulkMoveFailure>,
    #[serde(default)]
    pub needs_sync: bool,
}

#[cfg(all(feature = "desktop", feature = "edit"))]
fn is_nonempty_json_field(val: Option<&Value>) -> bool {
    val.is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
}

/// Atomically moves active personal items into `folder_id` (or clears `folderId` when `None`)
/// in a single locked read-modify-write transaction. Skips missing/empty/duplicate/inactive/
/// org-shared/already-in-target items, and rejects reprompt items when `allow_reprompt` is false.
/// Only writes to disk when at least one item actually changes.
#[cfg(all(feature = "desktop", feature = "edit"))]
pub(crate) fn local_bulk_move_folder(
    ctx: &LocalVaultContext,
    ids: &[String],
    folder_id: Option<&str>,
    allow_reprompt: bool,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext, BulkMoveResult), Failure> {
    let target_folder = match folder_id {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(Failure::Input);
            }
            Some(trimmed)
        }
    };

    let _vault_lock = VaultFileLock::acquire(&ctx.vault_path)?;
    let (header, mut payload) = open_envelope_with_key(&ctx.vault_path, &ctx.envelope_key)?;

    if let Some(fid) = target_folder {
        let folder_exists = payload
            .get("folders")
            .and_then(Value::as_array)
            .is_some_and(|folders| {
                folders
                    .iter()
                    .any(|f| f.get("id").and_then(Value::as_str) == Some(fid))
            });
        if !folder_exists {
            return Err(Failure::Input);
        }
    }

    let ciphers = payload
        .get_mut("ciphers")
        .and_then(Value::as_array_mut)
        .ok_or(Failure::Schema)?;

    let mut id_to_pos: HashMap<String, usize> = HashMap::with_capacity(ciphers.len());
    for (pos, cipher) in ciphers.iter().enumerate() {
        if let Some(id) = cipher.get("id").and_then(Value::as_str) {
            id_to_pos.entry(id.to_owned()).or_insert(pos);
        }
    }

    let now = now_iso8601();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut moved_ids: Vec<String> = Vec::new();
    let mut skipped_ids: Vec<String> = Vec::new();
    let mut failed: Vec<BulkMoveFailure> = Vec::new();

    for raw_id in ids {
        let id = raw_id.trim();
        if !seen.insert(id.to_owned()) {
            continue;
        }
        if id.is_empty() {
            skipped_ids.push(raw_id.clone());
            continue;
        }
        let Some(&pos) = id_to_pos.get(id) else {
            skipped_ids.push(id.to_owned());
            continue;
        };
        let Some(obj) = ciphers[pos].as_object_mut() else {
            failed.push(BulkMoveFailure {
                id: id.to_owned(),
                code: "invalid_item".to_owned(),
            });
            continue;
        };

        if is_nonempty_json_field(obj.get("deletedDate"))
            || is_nonempty_json_field(obj.get("archivedDate"))
        {
            skipped_ids.push(id.to_owned());
            continue;
        }

        let has_org = is_nonempty_json_field(obj.get("organizationId"));
        let has_col = obj
            .get("collectionIds")
            .and_then(Value::as_array)
            .is_some_and(|cols| !cols.is_empty());
        if has_org || has_col {
            skipped_ids.push(id.to_owned());
            continue;
        }

        if obj.get("edit") == Some(&Value::Bool(false)) {
            failed.push(BulkMoveFailure {
                id: id.to_owned(),
                code: "edit_unavailable".to_owned(),
            });
            continue;
        }

        let current_folder = obj
            .get("folderId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if current_folder == target_folder {
            skipped_ids.push(id.to_owned());
            continue;
        }

        let needs_reprompt = match obj.get("reprompt") {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
            _ => false,
        };
        if needs_reprompt && !allow_reprompt {
            failed.push(BulkMoveFailure {
                id: id.to_owned(),
                code: "reprompt_required".to_owned(),
            });
            continue;
        }

        match target_folder {
            Some(fid) => {
                obj.insert("folderId".to_owned(), Value::String(fid.to_owned()));
            }
            None => {
                obj.insert("folderId".to_owned(), Value::Null);
            }
        }
        obj.insert("revisionDate".to_owned(), json!(now));
        moved_ids.push(id.to_owned());
    }

    let new_projection = project_opened_payload(&payload, ctx.wrapped_user_key.as_ref())?;
    if !moved_ids.is_empty() {
        write_envelope_atomic(&ctx.vault_path, &header, &ctx.envelope_key, &payload)?;
    }

    let verifier = LocalVaultVerifier {
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        kdf: header.kdf_json(),
    };
    let next_ctx = LocalVaultContext {
        vault_path: ctx.vault_path.clone(),
        keyfile_path: ctx.keyfile_path.clone(),
        header,
        envelope_key: ctx.envelope_key.clone(),
        effective_salt: ctx.effective_salt,
        wrapped_user_key: ctx.wrapped_user_key.clone(),
    };
    let result = BulkMoveResult {
        ok: failed.is_empty(),
        moved_count: moved_ids.len(),
        skipped_count: skipped_ids.len(),
        failed_count: failed.len(),
        moved_ids,
        skipped_ids,
        failed,
        needs_sync: false,
    };
    Ok((new_projection, verifier, next_ctx, result))
}

#[cfg(feature = "desktop")]
pub(crate) struct PasskeyRecordPlain {
    pub credential_id: String,
    pub key_value_b64url: zeroize::Zeroizing<String>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle_b64url: String,
    pub user_name: String,
    pub user_display_name: String,
    pub creation_date: String,
}

#[cfg(feature = "desktop")]
pub(crate) fn local_add_passkey(
    ctx: &LocalVaultContext,
    item_id: &str,
    record: &PasskeyRecordPlain,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    let (proj, ver, next, _) = mutate_local_vault(ctx, |payload, vk| {
        let ciphers = payload
            .get_mut("ciphers")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        let cipher = ciphers
            .iter_mut()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(item_id))
            .ok_or(Failure::Input)?;
        let obj = cipher.as_object_mut().ok_or(Failure::Schema)?;
        if obj.get("type").and_then(Value::as_u64) != Some(1) {
            return Err(Failure::Input);
        }
        let login = obj
            .entry("login")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or(Failure::Schema)?;
        if !login.contains_key("fido2Credentials") || login["fido2Credentials"].is_null() {
            login.insert("fido2Credentials".to_owned(), json!([]));
        }
        let creds = login
            .get_mut("fido2Credentials")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        if creds.len() >= 10 {
            return Err(Failure::Input);
        }
        creds.push(json!({
            "credentialId": enc_req(vk, &record.credential_id)?,
            "keyType": enc_req(vk, "public-key")?,
            "keyAlgorithm": enc_req(vk, "ECDSA")?,
            "keyCurve": enc_req(vk, "P-256")?,
            "keyValue": enc_req(vk, record.key_value_b64url.as_str())?,
            "rpId": enc_req(vk, &record.rp_id)?,
            "rpName": enc_req(vk, &record.rp_name)?,
            "userHandle": enc_req(vk, &record.user_handle_b64url)?,
            "userName": enc_req(vk, &record.user_name)?,
            "userDisplayName": enc_req(vk, &record.user_display_name)?,
            "counter": enc_req(vk, "0")?,
            "discoverable": enc_req(vk, "true")?,
            "creationDate": record.creation_date,
        }));
        obj.insert("revisionDate".to_owned(), json!(now_iso8601()));
        Ok(())
    })?;
    Ok((proj, ver, next))
}

#[cfg(feature = "desktop")]
pub(crate) fn local_folder_create(
    ctx: &LocalVaultContext,
    name: &str,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext, String), Failure> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(Failure::Input);
    }
    mutate_local_vault(ctx, |payload, vk| {
        let id = uuid::Uuid::new_v4().to_string();
        let enc_name = enc_req(vk, trimmed)?;
        let obj = payload.as_object_mut().ok_or(Failure::Schema)?;
        if !obj.contains_key("folders") {
            obj.insert("folders".to_owned(), json!([]));
        }
        obj.get_mut("folders")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?
            .push(json!({ "id": id, "name": enc_name }));
        Ok(id)
    })
}

#[cfg(feature = "desktop")]
pub(crate) fn local_folder_rename(
    ctx: &LocalVaultContext,
    folder_id: &str,
    name: &str,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(Failure::Input);
    }
    let (proj, ver, next, _) = mutate_local_vault(ctx, |payload, vk| {
        let folders = payload
            .get_mut("folders")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        let folder = folders
            .iter_mut()
            .find(|f| f.get("id").and_then(Value::as_str) == Some(folder_id))
            .ok_or(Failure::Input)?;
        folder
            .as_object_mut()
            .ok_or(Failure::Schema)?
            .insert("name".to_owned(), enc_req(vk, trimmed)?);
        Ok(())
    })?;
    Ok((proj, ver, next))
}

#[cfg(feature = "desktop")]
pub(crate) fn local_folder_delete(
    ctx: &LocalVaultContext,
    folder_id: &str,
) -> Result<(Value, LocalVaultVerifier, LocalVaultContext), Failure> {
    let (proj, ver, next, _) = mutate_local_vault(ctx, |payload, _vk| {
        let folders = payload
            .get_mut("folders")
            .and_then(Value::as_array_mut)
            .ok_or(Failure::Schema)?;
        let before = folders.len();
        folders.retain(|f| f.get("id").and_then(Value::as_str) != Some(folder_id));
        if folders.len() == before {
            return Err(Failure::Input);
        }
        if let Some(ciphers) = payload.get_mut("ciphers").and_then(Value::as_array_mut) {
            for c in ciphers.iter_mut() {
                if c.get("folderId").and_then(Value::as_str) == Some(folder_id) {
                    if let Some(obj) = c.as_object_mut() {
                        obj.insert("folderId".to_owned(), Value::Null);
                    }
                }
            }
        }
        Ok(())
    })?;
    Ok((proj, ver, next))
}

#[cfg(feature = "desktop")]
pub(crate) fn export_decrypted_json(projection: &Value, dest_path: &Path) -> Result<(), Failure> {
    crate::client::available_destination(dest_path)?;
    let folders = projection
        .get("folders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let raw_items = projection
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut bw_items = Vec::with_capacity(raw_items.len());
    for item in &raw_items {
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("login");
        let item_type: u64 = match kind {
            "login" => 1,
            "note" => 2,
            "card" => 3,
            "identity" => 4,
            "sshKey" => 5,
            _ => 1,
        };
        let mut field_map: HashMap<&str, &str> = HashMap::new();
        let mut custom_fields = Vec::new();
        if let Some(fields) = item.get("fields").and_then(Value::as_array) {
            for f in fields {
                let fid = f.get("id").and_then(Value::as_str).unwrap_or("");
                let val = f.get("value").and_then(Value::as_str).unwrap_or("");
                if fid.starts_with("field-") {
                    custom_fields.push(json!({
                        "name": f.get("label").and_then(Value::as_str).unwrap_or(""),
                        "value": val,
                        "type": f.get("fieldType").and_then(Value::as_u64).unwrap_or(0),
                    }));
                } else {
                    field_map.insert(fid, val);
                }
            }
        }
        let mut entry = json!({
            "id": item.get("id").cloned().unwrap_or(Value::Null),
            "type": item_type,
            "name": item.get("name").cloned().unwrap_or(json!("")),
            "notes": field_map.get("notes").copied(),
            "favorite": item.get("favorite").and_then(Value::as_bool).unwrap_or(false),
            "folderId": item.get("folderId").cloned().unwrap_or(Value::Null),
            "reprompt": if item.get("reprompt").and_then(Value::as_bool).unwrap_or(false) { 1 } else { 0 },
            "fields": custom_fields,
        });
        match item_type {
            1 => {
                let uris: Vec<Value> = item
                    .get("credentialURIs")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|u| {
                                let s = u.get("uri").and_then(Value::as_str)?;
                                Some(json!({ "uri": s, "match": u.get("match").cloned().unwrap_or(Value::Null) }))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                entry["login"] = json!({
                    "username": field_map.get("username").copied(),
                    "password": field_map.get("password").copied(),
                    "totp": item.get("totp").and_then(Value::as_str),
                    "uris": uris,
                });
            }
            2 => {
                entry["secureNote"] = json!({ "type": 0 });
            }
            3 => {
                let mut card = Map::new();
                for k in ["cardholderName", "brand", "number", "expMonth", "expYear", "code"] {
                    if let Some(v) = field_map.get(k) {
                        card.insert(k.to_owned(), json!(v));
                    }
                }
                entry["card"] = Value::Object(card);
            }
            4 => {
                let mut ident = Map::new();
                for k in [
                    "title", "firstName", "middleName", "lastName", "company", "email", "phone",
                    "username", "address1", "address2", "address3", "city", "state", "postalCode",
                    "country", "ssn", "passportNumber", "licenseNumber",
                ] {
                    if let Some(v) = field_map.get(k) {
                        ident.insert(k.to_owned(), json!(v));
                    }
                }
                entry["identity"] = Value::Object(ident);
            }
            5 => {
                let mut ssh = Map::new();
                for k in ["publicKey", "privateKey", "keyFingerprint"] {
                    if let Some(v) = field_map.get(k) {
                        ssh.insert(k.to_owned(), json!(v));
                    }
                }
                entry["sshKey"] = Value::Object(ssh);
            }
            _ => {}
        }
        bw_items.push(entry);
    }
    let doc = json!({
        "encrypted": false,
        "folders": folders,
        "items": bw_items,
    });
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(&doc).map_err(|_| Failure::Schema)?);
    crate::client::save_attachment(dest_path, &bytes)
}

#[cfg(feature = "desktop")]
pub(crate) fn export_encrypted_claviger(
    ctx: Option<&LocalVaultContext>,
    projection: &Value,
    password: &str,
    dest_path: &Path,
) -> Result<(), Failure> {
    crate::client::available_destination(dest_path)?;
    if let Some(local) = ctx {
        let _lock = VaultFileLock::acquire(&local.vault_path)?;
        let (header, payload) = open_envelope_with_key(&local.vault_path, &local.envelope_key)?;
        return write_envelope_atomic(dest_path, &header, &local.envelope_key, &payload);
    }
    // Server vault: fail closed if the projection contains passkeys, attachments, or inactive
    // records that cannot be losslessly reconstructed from the active projection alone.
    if projection
        .get("inactive")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        return Err(Failure::Input);
    }
    if let Some(items) = projection.get("items").and_then(Value::as_array) {
        for item in items {
            if item
                .get("fido2Credentials")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
                || item
                    .get("attachments")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| !arr.is_empty())
            {
                return Err(Failure::Input);
            }
        }
    }
    let (_proj, _ver, new_ctx) = create_local_vault(dest_path, password, None)?;
    let expected_items = projection
        .get("items")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let mutate_res = mutate_local_vault(&new_ctx, |payload, vk| {
        let obj = payload.as_object_mut().ok_or(Failure::Schema)?;
        if let Some(folders) = projection.get("folders").and_then(Value::as_array) {
            let mut out_folders = Vec::with_capacity(folders.len());
            for f in folders {
                if let (Some(id), Some(name)) =
                    (f.get("id").and_then(Value::as_str), f.get("name").and_then(Value::as_str))
                {
                    out_folders.push(json!({ "id": id, "name": enc_req(vk, name)? }));
                }
            }
            obj.insert("folders".to_owned(), Value::Array(out_folders));
        }
        if let Some(items) = projection.get("items").and_then(Value::as_array) {
            let mut out_ciphers = Vec::with_capacity(items.len());
            let now = now_iso8601();
            for item in items {
                let kind = item.get("kind").and_then(Value::as_str).unwrap_or("login");
                let item_type: u64 = match kind {
                    "login" => 1,
                    "note" => 2,
                    "card" => 3,
                    "identity" => 4,
                    "sshKey" => 5,
                    _ => 1,
                };
                let mut field_map: HashMap<&str, &str> = HashMap::new();
                let mut custom_fields_out = Vec::new();
                if let Some(fields) = item.get("fields").and_then(Value::as_array) {
                    for f in fields {
                        if let Some(ft) = f.get("fieldType").and_then(Value::as_u64) {
                            let label = f.get("label").and_then(Value::as_str).unwrap_or("");
                            let val = f.get("value").and_then(Value::as_str).unwrap_or("");
                            custom_fields_out.push(json!({
                                "name": enc_opt(vk, label)?,
                                "value": enc_opt(vk, val)?,
                                "type": ft,
                                "linkedId": f.get("linkedId").cloned().unwrap_or(Value::Null),
                            }));
                        } else if let (Some(fid), Some(val)) = (
                            f.get("id").and_then(Value::as_str),
                            f.get("value").and_then(Value::as_str),
                        ) {
                            field_map.insert(fid, val);
                        }
                    }
                }
                let mut pw_history_out = Vec::new();
                if let Some(hist) = item.get("passwordHistory").and_then(Value::as_array) {
                    for h in hist {
                        if let Some(pw) = h.get("password").and_then(Value::as_str) {
                            pw_history_out.push(json!({
                                "password": enc_req(vk, pw)?,
                                "lastUsedDate": h.get("lastUsedDate").cloned().unwrap_or_else(|| json!(now)),
                            }));
                        }
                    }
                }
                let creation_date = item
                    .get("creationDate")
                    .and_then(Value::as_str)
                    .unwrap_or(&now);
                let revision_date = item
                    .get("revisionDate")
                    .and_then(Value::as_str)
                    .unwrap_or(&now);
                let name = item.get("name").and_then(Value::as_str).unwrap_or("Untitled");
                let mut cipher = json!({
                    "id": item.get("id").and_then(Value::as_str).unwrap_or(""),
                    "type": item_type,
                    "name": enc_req(vk, name)?,
                    "notes": enc_opt(vk, field_map.get("notes").copied().unwrap_or(""))?,
                    "favorite": item.get("favorite").and_then(Value::as_bool).unwrap_or(false),
                    "folderId": item.get("folderId").cloned().unwrap_or(Value::Null),
                    "organizationId": Value::Null,
                    "collectionIds": [],
                    "reprompt": if item.get("reprompt").and_then(Value::as_bool).unwrap_or(false) { 1 } else { 0 },
                    "edit": true,
                    "viewPassword": true,
                    "permissions": { "delete": true, "restore": true },
                    "creationDate": creation_date,
                    "revisionDate": revision_date,
                    "deletedDate": Value::Null,
                    "archivedDate": Value::Null,
                    "fields": custom_fields_out,
                    "attachments": [],
                    "passwordHistory": pw_history_out,
                    "login": Value::Null,
                    "secureNote": Value::Null,
                    "card": Value::Null,
                    "identity": Value::Null,
                    "sshKey": Value::Null,
                });
                match item_type {
                    1 => {
                        let mut uris = Vec::new();
                        if let Some(arr) = item.get("credentialURIs").and_then(Value::as_array) {
                            for u in arr {
                                if let Some(s) = u.get("uri").and_then(Value::as_str) {
                                    uris.push(json!({ "uri": enc_req(vk, s)?, "match": u.get("match").cloned().unwrap_or(Value::Null) }));
                                }
                            }
                        }
                        cipher["login"] = json!({
                            "username": enc_opt(vk, field_map.get("username").copied().unwrap_or(""))?,
                            "password": enc_opt(vk, field_map.get("password").copied().unwrap_or(""))?,
                            "totp": enc_opt(vk, item.get("totp").and_then(Value::as_str).unwrap_or(""))?,
                            "uris": uris,
                            "fido2Credentials": [],
                        });
                    }
                    2 => {
                        cipher["secureNote"] = json!({ "type": 0 });
                    }
                    3 => {
                        let mut card = Map::new();
                        for k in ["cardholderName", "brand", "number", "expMonth", "expYear", "code"] {
                            card.insert(k.to_owned(), enc_opt(vk, field_map.get(k).copied().unwrap_or(""))?);
                        }
                        cipher["card"] = Value::Object(card);
                    }
                    4 => {
                        let mut ident = Map::new();
                        for k in [
                            "title", "firstName", "middleName", "lastName", "company", "email", "phone",
                            "username", "address1", "address2", "address3", "city", "state", "postalCode",
                            "country", "ssn", "passportNumber", "licenseNumber",
                        ] {
                            ident.insert(k.to_owned(), enc_opt(vk, field_map.get(k).copied().unwrap_or(""))?);
                        }
                        cipher["identity"] = Value::Object(ident);
                    }
                    5 => {
                        let mut ssh = Map::new();
                        for k in ["publicKey", "privateKey", "keyFingerprint"] {
                            ssh.insert(k.to_owned(), enc_opt(vk, field_map.get(k).copied().unwrap_or(""))?);
                        }
                        cipher["sshKey"] = Value::Object(ssh);
                    }
                    _ => {}
                }
                out_ciphers.push(cipher);
            }
            obj.insert("ciphers".to_owned(), Value::Array(out_ciphers));
        }
        Ok(())
    });
    match mutate_res {
        Ok((reopened, _ver, _ctx, ())) => {
            let actual_items = reopened
                .get("items")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if actual_items != expected_items {
                let _ = fs::remove_file(dest_path);
                return Err(Failure::Schema);
            }
            Ok(())
        }
        Err(err) => {
            let _ = fs::remove_file(dest_path);
            Err(err)
        }
    }
}

pub fn import_into_local_vault(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
    import_bytes: &[u8],
    format: ImportFormat,
    skip_duplicates: bool,
) -> Result<Value, Failure> {
    let _vault_lock = VaultFileLock::acquire(vault_path)?;
    let mut opened = open_envelope(vault_path, password, keyfile_path)?;
    let projection = project_opened_payload(&opened.payload, opened.wrapped_user_key.as_ref())?;
    let summary = apply_import_to_payload(
        &mut opened.payload,
        &projection,
        opened.wrapped_user_key.as_ref(),
        import_bytes,
        format,
        skip_duplicates,
    )?;
    // Verify the mutated payload decrypts/projects cleanly BEFORE replacing the vault file on disk.
    let _verified_projection =
        project_opened_payload(&opened.payload, opened.wrapped_user_key.as_ref())?;

    write_envelope_atomic(
        vault_path,
        &opened.header,
        &opened.envelope_key,
        &opened.payload,
    )?;

    Ok(summary)
}

// ---------------------------------------------------------------------------
// Desktop-Linked Biometric CLI Socket Client (0600 UID-verified UNIX socket)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub mod biometric_agent {
    use crate::client::Failure;
    use serde_json::{Value, json};
    use std::{
        env, fs,
        io::{Read, Write},
        os::unix::fs::{FileTypeExt, MetadataExt},
        os::unix::net::UnixStream,
        path::{Path, PathBuf},
        time::Duration,
    };

    const MAX_RPC_FRAME: usize = 1_048_576;

    pub fn candidate_socket_paths() -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(explicit) = env::var("CLAVIGER_CLI_SOCKET") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                out.push(PathBuf::from(trimmed));
                return out;
            }
        }
        if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR") {
            if !xdg.is_empty() {
                out.push(PathBuf::from(xdg).join("claviger-cli.sock"));
            }
        }
        if let Some(home) = env::var_os("HOME") {
            let h = PathBuf::from(home);
            out.push(h.join("Library/Group Containers/group.pro.claviger/claviger-cli.sock"));
            out.push(h.join(".claviger/cli-agent.sock"));
        }
        out
    }

    pub fn detect_socket_path() -> Option<PathBuf> {
        candidate_socket_paths()
            .into_iter()
            .find(|p| validate_socket(p).is_ok())
    }

    fn validate_socket(path: &Path) -> Result<(), Failure> {
        let meta = fs::symlink_metadata(path).map_err(|_| Failure::Network)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(Failure::Credentials);
        }
        let perms = meta.mode() & 0o777;
        if perms & 0o077 != 0 {
            return Err(Failure::Credentials);
        }
        Ok(())
    }

    fn rpc_call(socket_path: &Path, method: &str, params: Value) -> Result<Value, Failure> {
        validate_socket(socket_path)?;
        let mut stream = UnixStream::connect(socket_path).map_err(|_| Failure::Network)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let req = json!({
            "version": 1,
            "id": uuid::Uuid::new_v4().to_string(),
            "method": method,
            "params": params,
        });
        let encoded = serde_json::to_vec(&req).map_err(|_| Failure::Schema)?;
        if encoded.is_empty() || encoded.len() > MAX_RPC_FRAME {
            return Err(Failure::Schema);
        }
        stream
            .write_all(&(encoded.len() as u32).to_le_bytes())
            .and_then(|_| stream.write_all(&encoded))
            .and_then(|_| stream.flush())
            .map_err(|_| Failure::Network)?;

        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .map_err(|_| Failure::Network)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_RPC_FRAME {
            return Err(Failure::Schema);
        }
        let mut resp_buf = vec![0u8; len];
        stream
            .read_exact(&mut resp_buf)
            .map_err(|_| Failure::Network)?;

        let resp: Value = serde_json::from_slice(&resp_buf).map_err(|_| Failure::Schema)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(Failure::Credentials);
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn request_session_grant(socket_path: &Path) -> Result<String, Failure> {
        let res = rpc_call(socket_path, "cli_session_grant", json!({}))?;
        res.get("grantToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or(Failure::Credentials)
    }

    pub fn cli_list(socket_path: &Path, grant_token: &str) -> Result<Value, Failure> {
        rpc_call(socket_path, "cli_list", json!({ "grantToken": grant_token }))
    }

    pub fn cli_get(
        socket_path: &Path,
        grant_token: &str,
        query: &str,
        field: Option<&str>,
    ) -> Result<Value, Failure> {
        rpc_call(
            socket_path,
            "cli_get",
            json!({ "grantToken": grant_token, "query": query, "field": field }),
        )
    }

    pub fn cli_read(
        socket_path: &Path,
        grant_token: &str,
        reference: &str,
    ) -> Result<Value, Failure> {
        rpc_call(
            socket_path,
            "cli_read",
            json!({ "grantToken": grant_token, "reference": reference }),
        )
    }

    pub fn cli_totp(
        socket_path: &Path,
        grant_token: &str,
        item_id: uuid::Uuid,
    ) -> Result<Value, Failure> {
        rpc_call(
            socket_path,
            "cli_totp",
            json!({ "grantToken": grant_token, "itemId": item_id.to_string() }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ConnectedVault;
    use uuid::Uuid;

    fn write_test_vault(
        path: &Path,
        password: &str,
        keyfile: Option<&[u8]>,
        payload: &Value,
    ) {
        let salt = [7u8; 32];
        let salt_b64 = B64.encode(salt);
        let header = EnvelopeHeader {
            version: 1,
            kdf_type: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
            salt_b64,
            has_keyfile: keyfile.is_some(),
        };
        let eff_salt = effective_salt_bytes(&header.salt_b64, keyfile).unwrap();
        let (env_key, _) =
            derive_local_vault_envelope_key(password, &eff_salt, &header.kdf_json()).unwrap();
        write_envelope_atomic(path, &header, &env_key, payload).unwrap();
    }

    #[test]
    fn opens_local_claviger_vault_and_imports_without_duplicates() {
        let dir = std::env::temp_dir().join(format!("claviger-local-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("test.claviger");
        let kf_path = dir.join("test.clavigerkey");
        let kf_bytes = b"synthetic-32-byte-keyfile-material!!";
        fs::write(&kf_path, kf_bytes).unwrap();

        let item_id = Uuid::new_v4();
        let protected_id = Uuid::new_v4();
        let initial = json!({
            "folders": [{"id": "f1", "name": "Work"}],
            "ciphers": [
                {
                    "id": item_id.to_string(),
                    "type": 1,
                    "name": "Example App",
                    "folderId": "f1",
                    "favorite": true,
                    "reprompt": 0,
                    "login": {
                        "username": "alice@example.invalid",
                        "password": "synthetic-initial-password-123",
                        "totp": "JBSWY3DPEHPK3PXP",
                        "uris": [{"uri": "https://app.example.invalid", "match": 0}]
                    },
                    "fields": []
                },
                {
                    "id": protected_id.to_string(),
                    "type": 1,
                    "name": "Protected Prod",
                    "reprompt": 1,
                    "login": {
                        "username": "root@example.invalid",
                        "password": "synthetic-protected-password",
                        "uris": []
                    },
                    "fields": []
                }
            ]
        });

        let master = "synthetic-master-pass-999";
        write_test_vault(&vault_path, master, Some(kf_bytes), &initial);

        // Wrong password and missing keyfile both fail closed.
        assert!(ConnectedVault::open_local(&vault_path, "wrong-pass", Some(&kf_path)).is_err());
        assert!(ConnectedVault::open_local(&vault_path, master, None).is_err());

        // Valid unlock supports list, search, health, get, read, totp, and reprompt check.
        let vault = ConnectedVault::open_local(&vault_path, master, Some(&kf_path)).unwrap();
        assert_eq!(vault.list().unwrap().as_array().unwrap().len(), 2);
        let search = vault.search("Example").unwrap();
        assert!(!search["hits"].as_array().unwrap().is_empty());
        assert_eq!(vault.health().unwrap()["passwordsChecked"], 1);
        let pw = vault
            .read_secret("claviger://Example App/password", 1_700_000_000, None)
            .unwrap();
        assert_eq!(pw.as_str(), "synthetic-initial-password-123");
        let totp = vault.totp_with_proof(item_id, 1_700_000_000, None).unwrap();
        assert_eq!(totp["code"].as_str().unwrap().len(), 6);

        // Reprompt item requires master password proof.
        assert!(vault
            .get_item(&protected_id.to_string(), Some("password"), 1_700_000_000, None)
            .is_err());
        let prot_pw = vault
            .get_item(
                &protected_id.to_string(),
                Some("password"),
                1_700_000_000,
                Some(master),
            )
            .unwrap();
        assert_eq!(prot_pw.as_str(), "synthetic-protected-password");

        // Import Chrome CSV with 1 duplicate + 1 new item.
        let csv = b"name,url,username,password,note\n\
Example App,https://app.example.invalid/,alice@example.invalid,other,dup\n\
New Service,https://new.example.invalid,bob@example.invalid,synth-new-pw-456,fresh\n";
        let summary = import_into_local_vault(
            &vault_path,
            master,
            Some(&kf_path),
            csv,
            ImportFormat::Auto,
            true,
        )
        .unwrap();
        assert_eq!(summary["importedCount"], 1);
        assert_eq!(summary["duplicatesSkipped"], 1);

        // Re-open vault and confirm imported item is live.
        let reopened = ConnectedVault::open_local(&vault_path, master, Some(&kf_path)).unwrap();
        assert_eq!(reopened.list().unwrap().as_array().unwrap().len(), 3);
        let new_pw = reopened
            .read_secret("claviger://New Service/password", 1_700_000_000, None)
            .unwrap();
        assert_eq!(new_pw.as_str(), "synth-new-pw-456");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn biometric_agent_client_roundtrip_over_0600_unix_socket() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::thread;

        let sock_path = std::path::PathBuf::from(format!(
            "/tmp/clv-bio-{}.sock",
            std::process::id()
        ));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Permissive 0644 socket must be rejected.
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(biometric_agent::request_session_grant(&sock_path).is_err());

        // Strict 0600 socket succeeds across grant -> list -> get -> read -> totp.
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let item_id = Uuid::new_v4();
        let server = thread::spawn(move || {
            for _ in 0..5 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut lb = [0u8; 4];
                conn.read_exact(&mut lb).unwrap();
                let len = u32::from_le_bytes(lb) as usize;
                let mut buf = vec![0u8; len];
                conn.read_exact(&mut buf).unwrap();
                let req: Value = serde_json::from_slice(&buf).unwrap();
                let reply = match req["method"].as_str().unwrap() {
                    "cli_session_grant" => json!({"version":1,"id":req["id"],"ok":true,"result":{"grantToken":"tok-bio-1","expiresIn":300}}),
                    "cli_list" => json!({"version":1,"id":req["id"],"ok":true,"result":[{"id":item_id.to_string(),"name":"GitHub","type":"login"}]}),
                    "cli_get" => json!({"version":1,"id":req["id"],"ok":true,"result":"octocat"}),
                    "cli_read" => json!({"version":1,"id":req["id"],"ok":true,"result":"synth-bio-secret"}),
                    "cli_totp" => json!({"version":1,"id":req["id"],"ok":true,"result":{"code":"654321","period":30}}),
                    _ => json!({"version":1,"id":req["id"],"ok":false,"error":"unknown"}),
                };
                let encoded = serde_json::to_vec(&reply).unwrap();
                conn.write_all(&(encoded.len() as u32).to_le_bytes()).unwrap();
                conn.write_all(&encoded).unwrap();
                conn.flush().unwrap();
            }
        });

        let token = biometric_agent::request_session_grant(&sock_path).unwrap();
        assert_eq!(token, "tok-bio-1");
        let list = biometric_agent::cli_list(&sock_path, &token).unwrap();
        assert_eq!(list[0]["name"], "GitHub");
        let got = biometric_agent::cli_get(&sock_path, &token, "GitHub", Some("username")).unwrap();
        assert_eq!(got.as_str(), Some("octocat"));
        let read = biometric_agent::cli_read(&sock_path, &token, "claviger://GitHub/password").unwrap();
        assert_eq!(read.as_str(), Some("synth-bio-secret"));
        let totp = biometric_agent::cli_totp(&sock_path, &token, item_id).unwrap();
        assert_eq!(totp["code"], "654321");

        server.join().unwrap();
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn create_local_vault_cross_platform_roundtrip_and_import() {
        use crate::client::ConnectedVault;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("claviger-create-local-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("Personal.claviger");
        let kf_path = dir.join("Personal.clavigerkey");
        fs::write(&kf_path, b"desktop-keyfile-entropy-0123456789").unwrap();
        let master = "CreateLocalMaster!2026";

        // Create canonical Argon2id + AES-256-GCM .claviger file with wrapped profile.key
        let created = ConnectedVault::create_local(&vault_path, master, Some(&kf_path)).unwrap();
        assert_eq!(created.list().unwrap().as_array().unwrap().len(), 0);
        assert!(vault_path.exists());

        // Refuses overwriting existing file
        assert!(ConnectedVault::create_local(&vault_path, master, Some(&kf_path)).is_err());

        // Inspect on-disk JSON envelope matches CLAVIGER_VAULT v1 Argon2id + hasKeyfile
        let disk_json: Value = serde_json::from_slice(&fs::read(&vault_path).unwrap()).unwrap();
        assert_eq!(disk_json["magic"], "CLAVIGER_VAULT");
        assert_eq!(disk_json["version"], 1);
        assert_eq!(disk_json["kdf"]["type"], 1);
        assert_eq!(disk_json["kdf"]["iterations"], 3);
        assert_eq!(disk_json["kdf"]["memory"], 64);
        assert_eq!(disk_json["kdf"]["parallelism"], 4);
        assert_eq!(disk_json["hasKeyfile"], true);

        // Missing keyfile or wrong password fails closed
        assert!(ConnectedVault::open_local(&vault_path, master, None).is_err());
        assert!(ConnectedVault::open_local(&vault_path, "wrong-pw", Some(&kf_path)).is_err());

        // Import an item into the newly created vault & re-open to verify wrapped-user-key roundtrip
        let csv = b"name,url,username,password,note\nGitHub,https://github.com/login,caesar,SynthPass!99,notes\n";
        let summary = import_into_local_vault(
            &vault_path,
            master,
            Some(&kf_path),
            csv,
            ImportFormat::Auto,
            true,
        )
        .unwrap();
        assert_eq!(summary["importedCount"], 1);

        let reopened = ConnectedVault::open_local(&vault_path, master, Some(&kf_path)).unwrap();
        assert_eq!(reopened.list().unwrap().as_array().unwrap().len(), 1);
        let secret = reopened
            .read_secret("claviger://GitHub/password", 1_700_000_000, None)
            .unwrap();
        assert_eq!(secret.as_str(), "SynthPass!99");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "desktop", feature = "edit"))]
    #[test]
    fn bulk_move_folder_handles_empty_partial_invalid_reprompt_idempotency_and_atomicity() {
        let dir = std::env::temp_dir().join(format!("claviger-bulk-move-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("bulk.claviger");
        let master = "BulkMoveMaster!2026";

        let initial = json!({
            "folders": [
                {"id": "f-work", "name": "Work"},
                {"id": "f-pers", "name": "Personal"}
            ],
            "ciphers": [
                {"id": "i-active-1", "type": 1, "name": "Active 1", "folderId": null, "reprompt": 0, "edit": true, "login": {"username": "a", "password": "p1", "uris": []}, "fields": []},
                {"id": "i-active-2", "type": 1, "name": "Active 2", "folderId": "f-pers", "reprompt": 0, "edit": true, "login": {"username": "b", "password": "p2", "uris": []}, "fields": []},
                {"id": "i-already", "type": 1, "name": "Already In Work", "folderId": "f-work", "reprompt": 0, "edit": true, "login": {"username": "c", "password": "p3", "uris": []}, "fields": []},
                {"id": "i-archived", "type": 1, "name": "Archived", "folderId": null, "archivedDate": "2026-01-01T00:00:00Z", "reprompt": 0, "edit": true, "login": {"username": "d", "password": "p4", "uris": []}, "fields": []},
                {"id": "i-trashed", "type": 1, "name": "Trashed", "folderId": null, "deletedDate": "2026-01-01T00:00:00Z", "reprompt": 0, "edit": true, "login": {"username": "e", "password": "p5", "uris": []}, "fields": []},
                {"id": "i-org", "type": 1, "name": "Org Item", "folderId": null, "organizationId": "org-1", "reprompt": 0, "edit": true, "login": {"username": "f", "password": "p6", "uris": []}, "fields": []},
                {"id": "i-col", "type": 1, "name": "Collection Item", "folderId": null, "collectionIds": ["col-1"], "reprompt": 0, "edit": true, "login": {"username": "g", "password": "p7", "uris": []}, "fields": []},
                {"id": "i-reprompt", "type": 1, "name": "Reprompt Item", "folderId": null, "reprompt": 1, "edit": true, "login": {"username": "h", "password": "p8", "uris": []}, "fields": []}
            ]
        });
        write_test_vault(&vault_path, master, None, &initial);
        let (_, _, ctx) = open_local_vault(&vault_path, master, None).unwrap();
        let bytes_initial = fs::read(&vault_path).unwrap();

        // Empty list returns ok with zero writes (vault bytes identical).
        let (_, _, ctx, empty_res) = local_bulk_move_folder(&ctx, &[], Some("f-work"), true).unwrap();
        assert!(empty_res.ok);
        assert_eq!(empty_res.moved_count, 0);
        assert_eq!(empty_res.skipped_count, 0);
        assert_eq!(empty_res.failed_count, 0);
        assert_eq!(fs::read(&vault_path).unwrap(), bytes_initial);

        // Nonexistent target folder fails atomically (even with valid items AND empty list).
        assert!(local_bulk_move_folder(&ctx, &["i-active-1".into()], Some("f-missing"), true).is_err());
        assert!(local_bulk_move_folder(&ctx, &[], Some("f-missing"), true).is_err());
        assert!(local_bulk_move_folder(&ctx, &["i-active-1".into()], Some("   "), true).is_err());
        assert_eq!(fs::read(&vault_path).unwrap(), bytes_initial);

        // Mixed batch with allow_reprompt=false moves only active non-reprompt items, skips
        // missing/empty/duplicate/archived/trashed/org/collection/already-in-target, and fails reprompt.
        let batch: Vec<String> = vec![
            "i-active-1".into(),
            "i-active-1".into(), // duplicate
            "i-active-2".into(),
            "i-already".into(),
            "i-archived".into(),
            "i-trashed".into(),
            "i-org".into(),
            "i-col".into(),
            "i-reprompt".into(),
            "does-not-exist".into(),
            "".into(),
        ];
        let (proj, _, ctx, res) =
            local_bulk_move_folder(&ctx, &batch, Some("f-work"), false).unwrap();
        assert!(!res.ok);
        assert_eq!(res.moved_ids, vec!["i-active-1", "i-active-2"]);
        assert_eq!(res.moved_count, 2);
        assert_eq!(res.skipped_count, 7);
        assert_eq!(res.failed_count, 1);
        assert_eq!(res.failed[0].id, "i-reprompt");
        assert_eq!(res.failed[0].code, "reprompt_required");
        // Verify projection reflects moved items and untouched items.
        let items = proj["items"].as_array().unwrap();
        let folder_of = |id: &str| {
            items
                .iter()
                .find(|it| it["id"].as_str() == Some(id))
                .and_then(|it| it["folderId"].as_str())
                .map(str::to_owned)
        };
        assert_eq!(folder_of("i-active-1").as_deref(), Some("f-work"));
        assert_eq!(folder_of("i-active-2").as_deref(), Some("f-work"));
        assert_eq!(folder_of("i-reprompt"), None);
        assert_eq!(folder_of("i-org"), None);

        // Idempotency: repeating the same move for already-moved items does not rewrite disk.
        let bytes_after_move = fs::read(&vault_path).unwrap();
        let (_, _, ctx, idem) =
            local_bulk_move_folder(&ctx, &["i-active-1".into(), "i-active-2".into()], Some("f-work"), false).unwrap();
        assert!(idem.ok);
        assert_eq!(idem.moved_count, 0);
        assert_eq!(idem.skipped_count, 2);
        assert_eq!(fs::read(&vault_path).unwrap(), bytes_after_move);

        // With allow_reprompt=true, reprompt item moves cleanly.
        let (_, _, ctx, rp_ok) =
            local_bulk_move_folder(&ctx, &["i-reprompt".into()], Some("f-work"), true).unwrap();
        assert!(rp_ok.ok);
        assert_eq!(rp_ok.moved_ids, vec!["i-reprompt"]);

        // Bulk remove from folder (None) clears folderId on all requested active items atomically.
        let (_, _, _ctx, cleared) = local_bulk_move_folder(
            &ctx,
            &["i-active-1".into(), "i-active-2".into(), "i-already".into(), "i-reprompt".into()],
            None,
            true,
        )
        .unwrap();
        assert!(cleared.ok);
        assert_eq!(cleared.moved_count, 4);

        // Re-open from disk and confirm all 4 are unfiled while archived/trashed/org/col stay untouched.
        let (reopened_proj, _, _) = open_local_vault(&vault_path, master, None).unwrap();
        let reopened_items = reopened_proj["items"].as_array().unwrap();
        for id in ["i-active-1", "i-active-2", "i-already", "i-reprompt"] {
            let item = reopened_items.iter().find(|it| it["id"].as_str() == Some(id)).unwrap();
            assert!(item["folderId"].is_null(), "{id} should be unfiled");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
