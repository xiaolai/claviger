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
        DuplicateKey, ImportFormat, ImportOptions, ImportedCipher, ImportedFolder, parse_import,
    },
    create_local_vault_material, derive_local_vault_envelope_key,
};
use ring::{
    aead, digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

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

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, Failure> {
    let meta = fs::metadata(path).map_err(|_| Failure::Input)?;
    if !meta.is_file() || meta.len() as usize > max_bytes {
        return Err(Failure::Input);
    }
    let file = fs::File::open(path).map_err(|_| Failure::Input)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| Failure::Input)?;
    if buf.len() > max_bytes {
        return Err(Failure::Input);
    }
    Ok(buf)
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
        let mut params = json!({
            "kdf": header.kdf_type,
            "kdfIterations": header.kdf_iterations,
            "salt": salt_hex,
            "password": password,
            "wrappedKey": wrapped,
        });
        if let Some(m) = header.kdf_memory {
            params["kdfMemory"] = json!(m);
        }
        if let Some(p) = header.kdf_parallelism {
            params["kdfParallelism"] = json!(p);
        }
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
    for cipher in raw_ciphers {
        if !cipher.get("deletedDate").is_none_or(Value::is_null)
            || !cipher.get("archivedDate").is_none_or(Value::is_null)
        {
            continue;
        }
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
    }))
}

pub(crate) fn create_local_vault(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<(Value, LocalVaultVerifier), Failure> {
    create_local_vault_with_kdf(vault_path, password, keyfile_path, None)
}

pub(crate) fn create_local_vault_with_kdf(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
    kdf_override: Option<Value>,
) -> Result<(Value, LocalVaultVerifier), Failure> {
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

    write_envelope_atomic(vault_path, &header, &envelope_key, &empty_payload)?;

    let verifier = LocalVaultVerifier {
        envelope_key,
        effective_salt,
        kdf: header.kdf_json(),
    };
    let projection = json!({
        "items": [],
        "folders": [],
        "collections": [],
        "inactive": [],
        "unavailable": 0,
    });
    Ok((projection, verifier))
}

pub(crate) fn open_local_vault(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<(Value, LocalVaultVerifier), Failure> {
    let opened = open_envelope(vault_path, password, keyfile_path)?;
    let _ = &opened.salt_hex;
    let projection = if let Some(ref vk) = opened.wrapped_user_key {
        let ciphers = opened
            .payload
            .get("ciphers")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let folders = opened
            .payload
            .get("folders")
            .cloned()
            .unwrap_or_else(|| json!([]));
        vk.decrypt(ciphers, folders).map_err(|_| Failure::Schema)?
    } else {
        project_plaintext_vault(&opened.payload)?
    };

    let verifier = LocalVaultVerifier {
        envelope_key: opened.envelope_key,
        effective_salt: opened.effective_salt,
        kdf: opened.header.kdf_json(),
    };
    Ok((projection, verifier))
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
    Ok(())
}

fn build_stored_folder(folder: &ImportedFolder, vk: Option<&VaultKey>) -> Result<Value, Failure> {
    let name = match vk {
        Some(key) => key.encrypt_string(&folder.name).map_err(|_| Failure::Schema)?,
        None => folder.name.clone(),
    };
    Ok(json!({ "id": folder.id, "name": name }))
}

fn enc_opt(val: Option<&str>, vk: Option<&VaultKey>) -> Result<Value, Failure> {
    match val {
        Some(s) if !s.is_empty() => match vk {
            Some(key) => Ok(Value::String(
                key.encrypt_string(s).map_err(|_| Failure::Schema)?,
            )),
            None => Ok(Value::String(s.to_owned())),
        },
        _ => Ok(Value::Null),
    }
}

fn build_stored_cipher(
    cipher: &ImportedCipher,
    folder_id: Option<&str>,
    vk: Option<&VaultKey>,
) -> Result<Value, Failure> {
    let name = match vk {
        Some(key) => key.encrypt_string(&cipher.name).map_err(|_| Failure::Schema)?,
        None => cipher.name.clone(),
    };
    let notes = enc_opt(cipher.notes.as_deref(), vk)?;
    let mut fields = Vec::with_capacity(cipher.fields.len());
    for f in &cipher.fields {
        fields.push(json!({
            "name": enc_opt(Some(&f.name), vk)?,
            "value": enc_opt(Some(&f.value), vk)?,
            "type": f.field_type,
            "linkedId": f.linked_id,
        }));
    }

    let login = match &cipher.login {
        Some(l) => {
            let mut uris = Vec::with_capacity(l.uris.len());
            for u in &l.uris {
                uris.push(json!({
                    "uri": enc_opt(Some(&u.uri), vk)?,
                    "match": u.match_rule,
                }));
            }
            json!({
                "username": enc_opt(l.username.as_deref(), vk)?,
                "password": enc_opt(l.password.as_deref(), vk)?,
                "totp": enc_opt(l.totp.as_deref(), vk)?,
                "uris": uris,
                "fido2Credentials": l.fido2_credentials,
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
            "cardholderName": enc_opt(c.cardholder_name.as_deref(), vk)?,
            "brand": enc_opt(c.brand.as_deref(), vk)?,
            "number": enc_opt(c.number.as_deref(), vk)?,
            "expMonth": enc_opt(c.exp_month.as_deref(), vk)?,
            "expYear": enc_opt(c.exp_year.as_deref(), vk)?,
            "code": enc_opt(c.code.as_deref(), vk)?,
        }),
        None => Value::Null,
    };

    let identity = match &cipher.identity {
        Some(i) => json!({
            "title": enc_opt(i.title.as_deref(), vk)?,
            "firstName": enc_opt(i.first_name.as_deref(), vk)?,
            "middleName": enc_opt(i.middle_name.as_deref(), vk)?,
            "lastName": enc_opt(i.last_name.as_deref(), vk)?,
            "address1": enc_opt(i.address1.as_deref(), vk)?,
            "address2": enc_opt(i.address2.as_deref(), vk)?,
            "address3": enc_opt(i.address3.as_deref(), vk)?,
            "city": enc_opt(i.city.as_deref(), vk)?,
            "state": enc_opt(i.state.as_deref(), vk)?,
            "postalCode": enc_opt(i.postal_code.as_deref(), vk)?,
            "country": enc_opt(i.country.as_deref(), vk)?,
            "company": enc_opt(i.company.as_deref(), vk)?,
            "email": enc_opt(i.email.as_deref(), vk)?,
            "phone": enc_opt(i.phone.as_deref(), vk)?,
            "ssn": enc_opt(i.ssn.as_deref(), vk)?,
            "username": enc_opt(i.username.as_deref(), vk)?,
            "passportNumber": enc_opt(i.passport_number.as_deref(), vk)?,
            "licenseNumber": enc_opt(i.license_number.as_deref(), vk)?,
        }),
        None => Value::Null,
    };

    let ssh_key = match &cipher.ssh_key {
        Some(s) => json!({
            "privateKey": enc_opt(s.private_key.as_deref(), vk)?,
            "publicKey": enc_opt(s.public_key.as_deref(), vk)?,
            "keyFingerprint": enc_opt(s.key_fingerprint.as_deref(), vk)?,
        }),
        None => Value::Null,
    };

    Ok(json!({
        "id": cipher.id,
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

pub fn import_into_local_vault(
    vault_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
    import_bytes: &[u8],
    format: ImportFormat,
) -> Result<Value, Failure> {
    let mut opened = open_envelope(vault_path, password, keyfile_path)?;
    let projection = if let Some(ref vk) = opened.wrapped_user_key {
        let ciphers = opened
            .payload
            .get("ciphers")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let folders = opened
            .payload
            .get("folders")
            .cloned()
            .unwrap_or_else(|| json!([]));
        vk.decrypt(ciphers, folders).map_err(|_| Failure::Schema)?
    } else {
        project_plaintext_vault(&opened.payload)?
    };

    // Collect existing duplicate keys & folder name -> id mapping.
    let mut existing_keys = Vec::new();
    if let Some(items) = projection["items"].as_array() {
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
            existing_keys.push(DuplicateKey::normalized(item_type, name, username, uri));
        }
    }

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
    .map_err(|_| Failure::Input)?;

    let vk_ref = opened.wrapped_user_key.as_ref();
    let payload_obj = opened.payload.as_object_mut().ok_or(Failure::Schema)?;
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
                stored_folders.push(build_stored_folder(folder, vk_ref)?);
                folder_name_to_id.insert(key, folder.id.clone());
                import_folder_id_map.insert(folder.id.clone(), folder.id.clone());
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
            if cipher.is_duplicate {
                duplicates_skipped += 1;
                continue;
            }
            let mapped_folder = cipher
                .folder_id
                .as_deref()
                .and_then(|fid| import_folder_id_map.get(fid).map(String::as_str))
                .or(cipher.folder_id.as_deref());
            stored_ciphers.push(build_stored_cipher(cipher, mapped_folder, vk_ref)?);
            imported_count += 1;
        }
    }

    write_envelope_atomic(
        vault_path,
        &opened.header,
        &opened.envelope_key,
        &opened.payload,
    )?;

    Ok(json!({
        "format": parsed.preview.format,
        "importedCount": imported_count,
        "duplicatesSkipped": duplicates_skipped,
        "foldersAdded": folders_added,
        "skippedCount": parsed.preview.skipped_count,
        "warnings": parsed.preview.warnings,
    }))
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
}
