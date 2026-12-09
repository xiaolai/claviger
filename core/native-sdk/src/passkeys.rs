use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ciborium::Value as Cbor;
use coset::{CborSerializable, CoseKeyBuilder, iana};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    BitwardenLegacyKeyBytes, EncString, HashSet, KeyEncryptable, Outcome, SymmetricCryptoKey,
    Value, decrypt_optional, json, member, text, unambiguous, unwrap_item_key,
};
use claviger_policy::READ_ONLY_PUT_KEYS;

const MAX_PASSKEYS_PER_LOGIN: usize = 10;
const ANDROID_APK_KEY_HASH_PREFIX: &str = "android:apk-key-hash:";

enum RegistrationOrigin<'a> {
    Https(Url),
    AndroidApkKeyHash(&'a str),
}

impl<'a> RegistrationOrigin<'a> {
    fn parse(raw: &'a str, rp_id: &str) -> Outcome<Self> {
        if let Some(hash) = raw.strip_prefix(ANDROID_APK_KEY_HASH_PREFIX) {
            if hash.len() != 43 || decode(hash, 32)?.len() != 32 {
                return Err("invalid");
            }
            return Ok(Self::AndroidApkKeyHash(raw));
        }
        let origin = Url::parse(raw).map_err(|_| "invalid")?;
        let host = origin.domain().ok_or("invalid")?;
        if origin.scheme() != "https"
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !host_matches_rp_id(host, rp_id)
        {
            return Err("invalid");
        }
        Ok(Self::Https(origin))
    }

    fn parse_for_targets(raw: &'a str, rp_id: Option<&str>) -> Outcome<Self> {
        if let Some(rp_id) = rp_id {
            valid_relying_party(rp_id)?;
            return Self::parse(raw, rp_id);
        }
        if let Some(hash) = raw.strip_prefix(ANDROID_APK_KEY_HASH_PREFIX) {
            if hash.len() != 43 || decode(hash, 32)?.len() != 32 {
                return Err("invalid");
            }
            return Ok(Self::AndroidApkKeyHash(raw));
        }
        let origin = Url::parse(raw).map_err(|_| "invalid")?;
        if origin.scheme() != "https" {
            return Err("invalid");
        }
        Ok(Self::Https(origin))
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Https(url) => url.as_str(),
            Self::AndroidApkKeyHash(raw) => raw,
        }
    }
}

fn host_matches_rp_id(host: &str, rp_id: &str) -> bool {
    host == rp_id
        || (rp_id.contains('.') && host.strip_suffix(rp_id).is_some_and(|x| x.ends_with('.')))
}

struct Request<'a> {
    rp_id: &'a str,
    allowed: Vec<&'a str>,
}

impl<'a> Request<'a> {
    fn parse(input: &'a Value) -> Outcome<Self> {
        let rp_id = text(&input["rpId"])?;
        valid_relying_party(rp_id)?;
        Ok(Self {
            rp_id,
            allowed: descriptor_ids(&input["allowedCredentialIds"])?,
        })
    }
}

fn valid_relying_party(rp_id: &str) -> Outcome<()> {
    if rp_id.len() > 253
        || !rp_id.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    {
        return Err("invalid");
    }
    Ok(())
}

fn descriptor_ids(value: &Value) -> Outcome<Vec<&str>> {
    let ids = value.as_array().ok_or("invalid")?;
    if ids.len() > 256 {
        return Err("invalid");
    }
    ids.iter()
        .map(|value| {
            let id = text(value)?;
            decode(id, 1023)?;
            Ok(id)
        })
        .collect()
}

struct Record<'a> {
    item: &'a Value,
    id: Uuid,
    credentials: &'a [Value],
    reprompt: bool,
    key: Option<SymmetricCryptoKey>,
}

impl<'a> Record<'a> {
    fn open(item: &'a Value, user_key: &SymmetricCryptoKey) -> Outcome<Self> {
        if member(item, "type").as_u64() != Some(1)
            || !unambiguous(item)
            || ![
                "organizationId",
                "partialData",
                "data",
                "deletedDate",
                "archivedDate",
            ]
            .iter()
            .all(|name| member(item, name).is_null())
            || member(item, "viewPassword") != &Value::Bool(true)
        {
            return Err("permission");
        }
        let permissions = member(item, "permissions");
        if permissions.as_object().map(|fields| fields.len()) != Some(2)
            || !["delete", "restore"]
                .iter()
                .all(|name| member(permissions, name).is_boolean())
        {
            return Err("permission");
        }
        let reprompt = match member(item, "reprompt").as_u64() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err("permission"),
        };
        let id = Uuid::parse_str(text(member(item, "id"))?).map_err(|_| "invalid")?;
        let login = member(item, "login");
        if !login.is_object() {
            return Err("invalid");
        }
        let credentials = match member(login, "fido2Credentials") {
            Value::Null => &[],
            value => value.as_array().ok_or("invalid")?.as_slice(),
        };
        let key = unwrap_item_key(item, user_key)?;
        Ok(Self {
            item,
            id,
            credentials,
            reprompt,
            key,
        })
    }
}

struct Credential<'a> {
    wire: &'a Value,
    id: String,
    user_handle: Option<String>,
}

impl<'a> Credential<'a> {
    fn open(wire: &'a Value, key: &SymmetricCryptoKey, request: &Request<'_>) -> Outcome<Self> {
        if clear(wire, "rpId", key)? != request.rp_id {
            return Err("permission");
        }
        let id = stored_id(&clear(wire, "credentialId", key)?)?;
        let discoverable = match clear(wire, "discoverable", key)?.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err("invalid"),
        };
        if request.allowed.is_empty() && !discoverable
            || !request.allowed.is_empty() && !request.allowed.contains(&id.as_str())
            || clear(wire, "keyType", key)? != "public-key"
            || clear(wire, "keyAlgorithm", key)? != "ECDSA"
            || clear(wire, "keyCurve", key)? != "P-256"
            || clear(wire, "counter", key)? != "0"
        {
            return Err("permission");
        }
        let user_handle = decrypt_optional(member(wire, "userHandle"), key)?;
        if let Some(handle) = &user_handle {
            decode(handle, 64)?;
        } else if discoverable {
            return Err("invalid");
        }
        Ok(Self {
            wire,
            id,
            user_handle,
        })
    }
}

pub(super) fn candidates(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let request = Request::parse(input)?;
    let items = input["ciphers"].as_array().ok_or("invalid")?;
    let mut available = Vec::new();
    for item in items {
        let Ok(record) = Record::open(item, user_key) else {
            continue;
        };
        let key = record.key.as_ref().unwrap_or(user_key);
        let Ok(title) = clear(record.item, "name", key) else {
            continue;
        };
        let mut matching = Vec::new();
        for wire in record.credentials {
            if let Ok(credential) = Credential::open(wire, key, &request) {
                matching.push(credential);
            }
        }
        let mut seen = HashSet::new();
        let duplicates: HashSet<_> = matching
            .iter()
            .map(|credential| &credential.id)
            .filter(|id| !seen.insert(*id))
            .collect();
        for credential in &matching {
            if duplicates.contains(&credential.id) {
                continue;
            }
            let Ok(name) = decrypt_optional(member(credential.wire, "userName"), key) else {
                continue;
            };
            available.push(json!({
                "itemId": record.id.to_string(), "title": title, "requiresPassword": record.reprompt,
                "credentialId": credential.id, "userHandle": credential.user_handle, "userName": name,
            }));
        }
    }
    Ok(Value::Array(available))
}

/// The OS provider must bind the request to its selected vault item and verify the user
/// before invoking this operation. The private key stays inside the SDK.
pub(super) fn assertion(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let request = Request::parse(input)?;
    let client_hash = decode(text(&input["clientDataHash"])?, 32)?;
    if client_hash.len() != 32 {
        return Err("invalid");
    }
    let id = text(&input["credentialId"])?;
    decode(id, 1023)?;
    let record = Record::open(&input["item"], user_key)?;
    let key = record.key.as_ref().unwrap_or(user_key);
    let mut matching = record
        .credentials
        .iter()
        .filter_map(|wire| Credential::open(wire, key, &request).ok())
        .filter(|credential| credential.id == id);
    let credential = matching.next().ok_or("permission")?;
    if matching.next().is_some() {
        return Err("permission");
    }

    let encoded_key = Zeroizing::new(clear(credential.wire, "keyValue", key)?);
    let private_key = Zeroizing::new(decode(&encoded_key, 512)?);
    let signer = SigningKey::from_pkcs8_der(&private_key).map_err(|_| "invalid")?;
    let mut signed = [0_u8; 69];
    signed[..32].copy_from_slice(&Sha256::digest(request.rp_id.as_bytes()));
    // User presence, fresh user verification, and a backed-up, backup-eligible credential.
    // The zero counter matches the stored synced credential.
    signed[32] = 0x1d;
    signed[37..].copy_from_slice(&client_hash);
    let signature: Signature = signer.try_sign(&signed).map_err(|_| "internal")?;
    Ok(json!({
        "credentialId": credential.id,
        "userHandle": credential.user_handle,
        "authenticatorData": URL_SAFE_NO_PAD.encode(&signed[..37]),
        "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
    }))
}

/// Lists secret-free discoverable passkey identities across active, non-shared, non-reprompt
/// personal login ciphers for OS QuickType / AutoFill indexing (e.g. `ASCredentialIdentityStore`).
/// Never decrypts or exports `keyValue`.
pub(super) fn list_identities(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let items = input["ciphers"].as_array().ok_or("invalid")?;
    let mut identities = Vec::new();
    for item in items {
        let Ok(record) = Record::open(item, user_key) else {
            continue;
        };
        if record.reprompt {
            continue;
        }
        let key = record.key.as_ref().unwrap_or(user_key);
        let mut parsed = Vec::new();
        for wire in record.credentials {
            let Ok(rp_id) = clear(wire, "rpId", key) else {
                continue;
            };
            if valid_relying_party(&rp_id).is_err() {
                continue;
            }
            let Ok(id) = clear(wire, "credentialId", key).and_then(|raw| stored_id(&raw)) else {
                continue;
            };
            if clear(wire, "discoverable", key).ok().as_deref() != Some("true")
                || clear(wire, "keyType", key).ok().as_deref() != Some("public-key")
                || clear(wire, "keyAlgorithm", key).ok().as_deref() != Some("ECDSA")
                || clear(wire, "keyCurve", key).ok().as_deref() != Some("P-256")
                || clear(wire, "counter", key).ok().as_deref() != Some("0")
            {
                continue;
            }
            let Ok(Some(user_handle)) = decrypt_optional(member(wire, "userHandle"), key) else {
                continue;
            };
            if decode(&user_handle, 64).is_err() {
                continue;
            }
            let user_name = decrypt_optional(member(wire, "userName"), key)
                .ok()
                .flatten()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    decrypt_optional(member(wire, "userDisplayName"), key)
                        .ok()
                        .flatten()
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_default();
            parsed.push((rp_id, id, user_handle, user_name));
        }
        let mut seen = HashSet::new();
        let duplicates: HashSet<String> = parsed
            .iter()
            .map(|(_, id, _, _)| id.clone())
            .filter(|id| !seen.insert(id.clone()))
            .collect();
        for (rp_id, credential_id, user_handle, user_name) in parsed {
            if duplicates.contains(&credential_id) {
                continue;
            }
            identities.push(json!({
                "itemId": record.id.to_string(),
                "rpId": rp_id,
                "userName": user_name,
                "credentialId": credential_id,
                "userHandle": user_handle,
                "reprompt": false,
            }));
        }
    }
    Ok(Value::Array(identities))
}

fn clear(wire: &Value, field: &str, key: &SymmetricCryptoKey) -> Outcome<String> {
    decrypt_optional(member(wire, field), key)?.ok_or("ciphertext")
}

/// Prepares the exact encrypted mutation, standard Bitwarden/Vaultwarden cipher payload,
/// and public registration response. A provider returns the response only after the vault
/// has acknowledged the mutation or standard cipher write.
pub(super) fn registration(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let rp_id = text(&input["rpId"])?;
    valid_relying_party(rp_id)?;
    let origin = RegistrationOrigin::parse(text(&input["origin"])?, rp_id)?;
    if decode(text(&input["clientDataHash"])?, 32)?.len() != 32 {
        return Err("invalid");
    }
    let handle = text(&input["userHandle"])?;
    decode(handle, 64)?;
    let username = text(&input["userName"])?;
    let display = input["userDisplayName"].as_str().unwrap_or(username);
    let rp_name = input["rpName"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(rp_id);
    if username.len() > 256 || display.len() > 256 || rp_name.len() > 256 {
        return Err("invalid");
    }
    let records = input["ciphers"].as_array().ok_or("invalid")?;
    let excluded = descriptor_ids(&input["excludedCredentialIds"])?;
    if !excluded.is_empty() {
        for item in records {
            let Ok(record) = Record::open(item, user_key) else {
                continue;
            };
            let key = record.key.as_ref().unwrap_or(user_key);
            for wire in record.credentials {
                if clear(wire, "rpId", key).is_ok_and(|rp| rp == rp_id)
                    && clear(wire, "credentialId", key)
                        .and_then(|id| stored_id(&id))
                        .is_ok_and(|id| excluded.contains(&id.as_str()))
                {
                    return Err("excluded");
                }
            }
        }
    }

    let selected = match &input["item"] {
        Value::Null => None,
        item => {
            let record = Record::open(item, user_key)?;
            if !can_append(&record, user_key, &origin, Some(rp_id))? {
                return Err("permission");
            }
            Some(record)
        }
    };
    let salt = Zeroizing::new(rand::random::<[u8; 32]>());
    let signer = SigningKey::from_slice(salt.as_ref()).map_err(|_| "internal")?;
    let private = signer.to_pkcs8_der().map_err(|_| "internal")?;
    let private = Zeroizing::new(URL_SAFE_NO_PAD.encode(private.as_bytes()));
    let id = Uuid::new_v4();
    let response = registration_response(&signer, rp_id, id)?;
    let operation = Uuid::new_v4().to_string();

    let passkey = |key: &SymmetricCryptoKey| -> Outcome<Value> {
        Ok(json!({
            "credentialId": seal(&id.to_string(), key)?,
            "keyType": seal("public-key", key)?,
            "keyAlgorithm": seal("ECDSA", key)?,
            "keyCurve": seal("P-256", key)?,
            "keyValue": seal(&private, key)?,
            "rpId": seal(rp_id, key)?,
            "rpName": seal(rp_name, key)?,
            "userHandle": seal(handle, key)?,
            "userName": seal(username, key)?,
            "userDisplayName": seal(display, key)?,
            "counter": seal("0", key)?,
            "discoverable": seal("true", key)?,
            "creationDate": super::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        }))
    };

    let (mutation, standard_cipher) = if let Some(record) = selected {
        let key = record.key.as_ref().unwrap_or(user_key);
        let passkey_wire = passkey(key)?;
        let encrypted_credential_id = passkey_wire["credentialId"].clone();
        let mutation = json!({
            "operation": operation,
            "itemId": record.id.to_string(),
            "change": {"field": "addPasskey", "value": passkey_wire.clone()}
        });
        let standard_cipher = build_standard_cipher_update(&record, passkey_wire, encrypted_credential_id)?;
        (mutation, standard_cipher)
    } else {
        let item_key = BitwardenLegacyKeyBytes::from(rand::random::<[u8; 64]>().to_vec());
        let key = SymmetricCryptoKey::try_from(&item_key).map_err(|_| "internal")?;
        let wrapped: EncString = item_key
            .encrypt_with_key(user_key)
            .map_err(|_| "ciphertext")?;
        let wrapped_str = wrapped.to_string();
        let encrypted_name = seal(rp_id, &key)?;
        let encrypted_username = seal(username, &key)?;
        let uri = origin.as_str();
        let encrypted_uri = seal(uri, &key)?;
        let encrypted_uri_checksum = seal(&STANDARD.encode(Sha256::digest(uri.as_bytes())), &key)?;
        let passkey_wire = passkey(&key)?;
        let encrypted_credential_id = passkey_wire["credentialId"].clone();

        let mutation = json!({
            "operation": operation,
            "key": wrapped_str,
            "name": encrypted_name,
            "item": {
                "type": "passkeyLogin",
                "fields": {
                    "username": encrypted_username,
                    "website": {"uri": encrypted_uri, "uriChecksum": encrypted_uri_checksum},
                    "passkey": passkey_wire,
                }
            }
        });
        let standard_cipher = json!({
            "mode": "create",
            "itemId": Value::Null,
            "lastKnownRevisionDate": Value::Null,
            "encryptedCredentialId": encrypted_credential_id,
            "body": {
                "type": 1,
                "name": encrypted_name,
                "key": wrapped_str,
                "folderId": Value::Null,
                "favorite": false,
                "reprompt": 0,
                "login": {
                    "username": encrypted_username,
                    "uris": [{
                        "uri": encrypted_uri,
                        "uriChecksum": encrypted_uri_checksum,
                        "match": 3,
                    }],
                    "fido2Credentials": [passkey_wire],
                }
            }
        });
        (mutation, standard_cipher)
    };
    Ok(json!({"response": response, "mutation": mutation, "standardCipher": standard_cipher}))
}

fn build_standard_cipher_update(
    record: &Record<'_>,
    passkey_wire: Value,
    encrypted_credential_id: Value,
) -> Outcome<Value> {
    let mut body = record.item.as_object().ok_or("invalid")?.clone();
    let last_known_revision = member(record.item, "revisionDate")
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(ref rev) = last_known_revision {
        body.insert("lastKnownRevisionDate".to_owned(), Value::String(rev.clone()));
    }

    // Normalize login section and append new passkey while preserving existing credentials & fields.
    let login_key = if body.contains_key("login") {
        "login"
    } else if body.contains_key("Login") {
        "Login"
    } else {
        return Err("invalid");
    };
    let mut login = body
        .remove(login_key)
        .and_then(|v| match v {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .ok_or("invalid")?;
    let creds_key = if login.contains_key("fido2Credentials") {
        "fido2Credentials"
    } else if login.contains_key("Fido2Credentials") {
        "Fido2Credentials"
    } else {
        "fido2Credentials"
    };
    let mut creds = match login.remove(creds_key) {
        Some(Value::Array(arr)) => arr,
        Some(Value::Null) | None => Vec::new(),
        _ => return Err("invalid"),
    };
    creds.push(passkey_wire);
    login.insert("fido2Credentials".to_owned(), Value::Array(creds));
    body.insert("login".to_owned(), Value::Object(login));

    for &ro_key in READ_ONLY_PUT_KEYS {
        body.remove(ro_key);
        // Also strip PascalCase equivalent if present on legacy fixtures.
        if let Some(first) = ro_key.chars().next() {
            let mut pascal = String::with_capacity(ro_key.len());
            pascal.extend(first.to_uppercase());
            pascal.push_str(&ro_key[first.len_utf8()..]);
            body.remove(&pascal);
        }
    }

    Ok(json!({
        "mode": "update",
        "itemId": record.id.to_string(),
        "lastKnownRevisionDate": last_known_revision,
        "encryptedCredentialId": encrypted_credential_id,
        "body": Value::Object(body),
    }))
}

pub(super) fn registration_targets(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let rp_id = input["rpId"].as_str();
    let origin = RegistrationOrigin::parse_for_targets(text(&input["origin"])?, rp_id)?;
    let items = input["ciphers"].as_array().ok_or("invalid")?;
    let mut choices = Vec::new();
    for item in items {
        let Ok(record) = Record::open(item, user_key) else {
            continue;
        };
        if !matches!(can_append(&record, user_key, &origin, rp_id), Ok(true)) {
            continue;
        }
        let key = record.key.as_ref().unwrap_or(user_key);
        let Ok(title) = clear(item, "name", key) else {
            continue;
        };
        choices.push(json!({"id":record.id.to_string(), "title":title, "requiresPassword":true}));
    }
    Ok(Value::Array(choices))
}

fn can_append(
    record: &Record<'_>,
    user_key: &SymmetricCryptoKey,
    origin: &RegistrationOrigin<'_>,
    rp_id: Option<&str>,
) -> Outcome<bool> {
    if member(record.item, "edit").as_bool() != Some(true)
        || record.credentials.len() >= MAX_PASSKEYS_PER_LOGIN
    {
        return Ok(false);
    }
    let key = record.key.as_ref().unwrap_or(user_key);
    // Refuse appending to a login that already contains duplicate credentialIds.
    let mut seen_ids = HashSet::new();
    for wire in record.credentials {
        if let Ok(cred_id) = clear(wire, "credentialId", key).and_then(|raw| stored_id(&raw)) {
            if !seen_ids.insert(cred_id) {
                return Ok(false);
            }
        }
    }
    match origin {
        RegistrationOrigin::Https(url) => has_origin(record.item, key, url),
        RegistrationOrigin::AndroidApkKeyHash(raw) => {
            has_android_origin(record.item, key, raw, rp_id)
        }
    }
}

fn has_origin(item: &Value, key: &SymmetricCryptoKey, expected: &Url) -> Outcome<bool> {
    let uris = member(member(item, "login"), "uris")
        .as_array()
        .ok_or("permission")?;
    for entry in uris {
        let Some(uri) = decrypt_optional(member(entry, "uri"), key)? else {
            continue;
        };
        if let Ok(url) = Url::parse(&uri) {
            if url.origin() == expected.origin()
                && url.username().is_empty()
                && url.password().is_none()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn has_android_origin(
    item: &Value,
    key: &SymmetricCryptoKey,
    expected_raw: &str,
    rp_id: Option<&str>,
) -> Outcome<bool> {
    let uris = member(member(item, "login"), "uris")
        .as_array()
        .ok_or("permission")?;
    for entry in uris {
        let Some(uri) = decrypt_optional(member(entry, "uri"), key)? else {
            continue;
        };
        if uri == expected_raw {
            return Ok(true);
        }
        if let Some(rp_id) = rp_id {
            if let Ok(url) = Url::parse(&uri) {
                if url.scheme() == "https"
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.domain().is_some_and(|host| host_matches_rp_id(host, rp_id))
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn seal(value: &str, key: &SymmetricCryptoKey) -> Outcome<String> {
    let ciphertext: EncString = value.encrypt_with_key(key).map_err(|_| "ciphertext")?;
    Ok(ciphertext.to_string())
}

fn registration_response(signer: &SigningKey, rp_id: &str, id: Uuid) -> Outcome<Value> {
    let public = signer.verifying_key();
    let point = public.to_encoded_point(false);
    let x = point.x().ok_or("internal")?.to_vec();
    let y = point.y().ok_or("internal")?.to_vec();
    let cose = CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y)
        .algorithm(iana::Algorithm::ES256)
        .build()
        .to_vec()
        .map_err(|_| "internal")?;
    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    // Presence, verification, synced backup flags and attested credential data.
    auth_data.push(0x5d);
    auth_data.extend_from_slice(&[0; 20]); // Zero counter and anonymous AAGUID.
    auth_data.extend_from_slice(&16_u16.to_be_bytes());
    auth_data.extend_from_slice(id.as_bytes());
    auth_data.extend(cose);
    let auth_data_b64 = URL_SAFE_NO_PAD.encode(&auth_data);
    let attestation = Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
        (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
        (Cbor::Text("authData".into()), Cbor::Bytes(auth_data)),
    ]);
    let mut object = Vec::new();
    ciborium::into_writer(&attestation, &mut object).map_err(|_| "internal")?;
    let spki = public.to_public_key_der().map_err(|_| "internal")?;
    Ok(json!({
        "credentialId": URL_SAFE_NO_PAD.encode(id.as_bytes()),
        "attestationObject": URL_SAFE_NO_PAD.encode(object),
        "authenticatorData": auth_data_b64,
        "publicKey": URL_SAFE_NO_PAD.encode(spki.as_bytes()),
    }))
}

pub(crate) fn registration_authenticator_data(input: &Value) -> Outcome<Value> {
    let bytes = decode(text(&input["attestationObject"])?, 1024)?;
    let object: Cbor = ciborium::from_reader(bytes.as_slice()).map_err(|_| "invalid")?;
    let fields = object.as_map().ok_or("invalid")?;
    let (_, value) = fields
        .iter()
        .find(|(key, _)| key.as_text() == Some("authData"))
        .ok_or("invalid")?;
    let authenticator_data = value.as_bytes().ok_or("invalid")?;
    Ok(json!(URL_SAFE_NO_PAD.encode(authenticator_data)))
}

fn stored_id(id: &str) -> Outcome<String> {
    if let Some(value) = id.strip_prefix("b64.") {
        decode(value, 1023)?;
        return Ok(value.to_owned());
    }
    let uuid = Uuid::parse_str(id).map_err(|_| "invalid")?;
    Ok(URL_SAFE_NO_PAD.encode(uuid.as_bytes()))
}

fn decode(encoded: &str, max_length: usize) -> Outcome<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > (max_length * 4).div_ceil(3) {
        return Err("invalid");
    }
    let value = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| "invalid")?;
    if value.len() > max_length {
        return Err("invalid");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BitwardenLegacyKeyBytes, EncString, KeyEncryptable};
    use p256::{ecdsa::signature::Verifier, pkcs8::EncodePrivateKey};

    const RECORD_ID: &str = "00112233-4455-4677-8899-aabbccddeeff";
    const CREDENTIAL_ID: &str = "d548826e-79b4-db40-a3d8-11116f7e8349";
    const RP: &str = "login.example.test";

    fn encrypt(value: &str, key: &SymmetricCryptoKey) -> Value {
        let encrypted: EncString = value.encrypt_with_key(key).unwrap();
        json!(encrypted.to_string())
    }

    fn fixture() -> (SymmetricCryptoKey, SymmetricCryptoKey, SigningKey, Value) {
        let user =
            SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7; 64])).unwrap();
        let item =
            SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(vec![8; 64])).unwrap();
        let item_envelope: EncString = BitwardenLegacyKeyBytes::from(vec![8; 64])
            .encrypt_with_key(&user)
            .unwrap();
        let signer = SigningKey::from_slice(&[3; 32]).unwrap();
        let private_der = signer.to_pkcs8_der().unwrap();
        let wire = json!({
            "credentialId": encrypt(CREDENTIAL_ID, &item),
            "keyType": encrypt("public-key", &item),
            "keyAlgorithm": encrypt("ECDSA", &item),
            "keyCurve": encrypt("P-256", &item),
            "keyValue": encrypt(&URL_SAFE_NO_PAD.encode(private_der.as_bytes()), &item),
            "rpId": encrypt(RP, &item),
            "discoverable": encrypt("true", &item),
            "counter": encrypt("0", &item),
            "userHandle": encrypt("AQID", &item),
            "userName": encrypt("demo", &item),
        });
        let record = json!({
            "id": RECORD_ID, "type": 1, "name": encrypt("Website fixture", &item),
            "key": item_envelope.to_string(), "viewPassword": true, "reprompt": 1,
            "permissions": {"delete": true, "restore": true},
            "login": {"fido2Credentials": [wire]},
        });
        (user, item, signer, record)
    }

    #[test]
    fn assertion_matches_the_rp_and_credential_and_signs_without_exporting_key_material() {
        let (user, _, signer, record) = fixture();
        let id = stored_id(CREDENTIAL_ID).unwrap();
        let hash = [9_u8; 32];
        let request = json!({"rpId":RP, "allowedCredentialIds":[id], "credentialId":id,
            "clientDataHash":URL_SAFE_NO_PAD.encode(hash), "item":record});
        let signed = assertion(&request, &user).unwrap();
        assert_eq!(signed.as_object().unwrap().len(), 4);
        assert_eq!(signed["credentialId"], id);
        assert_eq!(signed["userHandle"], "AQID");
        let data = decode(signed["authenticatorData"].as_str().unwrap(), 37).unwrap();
        assert_eq!(&data[..32], Sha256::digest(RP.as_bytes()).as_slice());
        assert_eq!(&data[32..], &[0x1d, 0, 0, 0, 0]);
        let signature =
            Signature::from_der(&decode(signed["signature"].as_str().unwrap(), 72).unwrap())
                .unwrap();
        let message = [data.as_slice(), &hash].concat();
        assert!(signer.verifying_key().verify(&message, &signature).is_ok());
        let mut changed = message;
        changed[68] ^= 1;
        assert!(signer.verifying_key().verify(&changed, &signature).is_err());
        for (field, value) in [
            ("rpId", json!("unrelated.example.test")),
            ("allowedCredentialIds", json!(["AQID"])),
            ("credentialId", json!("AQID")),
            ("clientDataHash", json!("AQID")),
        ] {
            let mut wrong = request.clone();
            wrong[field] = value;
            assert!(assertion(&wrong, &user).is_err());
        }
    }

    #[test]
    fn candidate_projection_refuses_inactive_shared_and_ambiguous_records() {
        let (user, item, _, record) = fixture();
        let mut archived = record.clone();
        archived["archivedDate"] = json!("2026-11-29T00:00:00Z");
        let mut shared = record.clone();
        shared["organizationId"] = json!("00112233-4455-4677-8899-aabbccddeeff");
        let mut ambiguous = record.clone();
        ambiguous["ViewPassword"] = json!(false);
        let mut unsupported = record.clone();
        unsupported["login"]["fido2Credentials"][0]["counter"] = encrypt("1", &item);
        let mut duplicate = record.clone();
        let repeated = duplicate["login"]["fido2Credentials"][0].clone();
        duplicate["login"]["fido2Credentials"]
            .as_array_mut()
            .unwrap()
            .push(repeated);
        let id = stored_id(CREDENTIAL_ID).unwrap();
        let projected = candidates(
            &json!({"rpId":RP, "allowedCredentialIds":[],
            "ciphers":[archived, shared, ambiguous, unsupported, duplicate, record]}),
            &user,
        )
        .unwrap();
        assert_eq!(
            projected,
            json!([{"itemId":RECORD_ID, "title":"Website fixture", "requiresPassword":true,
            "credentialId":id, "userName":"demo", "userHandle":"AQID"}])
        );
    }

    #[test]
    fn imported_base64_id_requires_the_allowlist_for_a_nondiscoverable_credential() {
        let (user, item, _, mut record) = fixture();
        let wire = &mut record["login"]["fido2Credentials"][0];
        wire["credentialId"] = encrypt("b64.AQID", &item);
        wire["userHandle"] = Value::Null;
        wire["discoverable"] = encrypt("false", &item);
        let mut request = json!({"rpId":RP, "allowedCredentialIds":[], "ciphers":[record]});
        assert_eq!(candidates(&request, &user).unwrap(), json!([]));
        request["allowedCredentialIds"] = json!(["AQID"]);
        let picked = candidates(&request, &user).unwrap();
        assert_eq!(picked[0]["credentialId"], "AQID");
        assert!(picked[0]["userHandle"].is_null());
        request["allowedCredentialIds"] = json!(["AQID="]);
        assert!(candidates(&request, &user).is_err());
    }

    #[test]
    fn registration_attestation_matches_the_encrypted_key_and_acknowledgeable_mutation() {
        use p256::{ecdsa::VerifyingKey, pkcs8::DecodePublicKey};
        let (user, item_key, _, record) = fixture();
        let hash = URL_SAFE_NO_PAD.encode([9_u8; 32]);
        let mut request = json!({"rpId":RP, "origin":"https://login.example.test:19426/",
            "clientDataHash":hash, "userHandle":"AQID", "userName":"fixture",
            "excludedCredentialIds":[], "ciphers":[record.clone()]});
        let prepared = registration(&request, &user).unwrap();
        let response = &prepared["response"];
        let mutation = &prepared["mutation"];
        let id = response["credentialId"].as_str().unwrap();
        assert!(!prepared.to_string().contains("login.example.test"));
        let bytes = decode(response["attestationObject"].as_str().unwrap(), 1024).unwrap();
        let object: Cbor = ciborium::from_reader(bytes.as_slice()).unwrap();
        let object = object.as_map().unwrap();
        let fields = |field: &str| {
            &object
                .iter()
                .find(|(key, _)| key.as_text() == Some(field))
                .unwrap()
                .1
        };
        assert_eq!(fields("fmt").as_text(), Some("none"));
        assert!(fields("attStmt").as_map().unwrap().is_empty());
        let auth = fields("authData").as_bytes().unwrap();
        assert_eq!(
            registration_authenticator_data(response).unwrap(),
            URL_SAFE_NO_PAD.encode(auth)
        );
        assert_eq!(&auth[..32], Sha256::digest(RP.as_bytes()).as_slice());
        assert_eq!(auth[32], 0x5d);
        assert_eq!(&auth[37..55], &[vec![0; 16], vec![0, 16]].concat());
        assert_eq!(URL_SAFE_NO_PAD.encode(&auth[55..71]), id);
        let cose = coset::CoseKey::from_slice(&auth[71..]).unwrap();
        assert_eq!(
            cose.alg,
            Some(coset::Algorithm::Assigned(iana::Algorithm::ES256))
        );
        let public = VerifyingKey::from_public_key_der(
            &decode(response["publicKey"].as_str().unwrap(), 128).unwrap(),
        )
        .unwrap();
        let coordinate = |label| {
            cose.params
                .iter()
                .find(|(key, _)| *key == coset::Label::Int(label))
                .unwrap()
                .1
                .as_bytes()
                .unwrap()
                .as_slice()
        };
        let encoded_point = public.to_encoded_point(false);
        assert_eq!(coordinate(-2), encoded_point.x().unwrap().as_slice());
        assert_eq!(coordinate(-3), encoded_point.y().unwrap().as_slice());
        let saved = json!({"id":RECORD_ID, "type":1, "name":mutation["name"], "key":mutation["key"],
            "viewPassword":true,"reprompt":0, "permissions":{"delete":true,"restore":true},
            "login":{"fido2Credentials":[mutation["item"]["fields"]["passkey"]]}});
        let answer = assertion(
            &json!({"rpId":RP,"allowedCredentialIds":[id],
            "credentialId":id, "clientDataHash":hash, "item":saved}),
            &user,
        )
        .unwrap();
        let signature =
            Signature::from_der(&decode(answer["signature"].as_str().unwrap(), 72).unwrap())
                .unwrap();
        let data = decode(answer["authenticatorData"].as_str().unwrap(), 37).unwrap();
        assert!(
            public
                .verify(&[data, vec![9; 32]].concat(), &signature)
                .is_ok()
        );

        request["excludedCredentialIds"] = json!([stored_id(CREDENTIAL_ID).unwrap()]);
        let mut legacy = record.clone();
        legacy["login"]["fido2Credentials"][0]["credentialId"] = json!("unreadable");
        request["ciphers"] = json!([legacy.clone(), record.clone()]);
        assert_eq!(registration(&request, &user), Err("excluded"));
        request["ciphers"] = json!([legacy]);
        assert!(registration(&request, &user).is_ok());
        request["excludedCredentialIds"] = json!([]);
        let mut selected = record;
        selected["edit"] = json!(true);
        selected["login"]["fido2Credentials"] = json!([]);
        selected["login"]["uris"] =
            json!([{"uri":encrypt("https://login.example.test:19426/path", &item_key)}]);
        request["item"] = selected;
        let edited = registration(&request, &user).unwrap();
        assert_eq!(edited["mutation"]["change"]["field"], "addPasskey");
        let credential = &edited["mutation"]["change"]["value"];
        assert!(clear(credential, "keyValue", &item_key).is_ok());
        assert!(clear(credential, "keyValue", &user).is_err());
        request["origin"] = json!("https://login.example.test:19427/");
        assert_eq!(registration(&request, &user), Err("permission"));
    }

    #[test]
    fn standard_cipher_create_and_update_roundtrip_to_assertion_and_preserves_fields() {
        use p256::{ecdsa::VerifyingKey, pkcs8::DecodePublicKey};
        let (user, item_key, existing_signer, mut record) = fixture();
        let hash = URL_SAFE_NO_PAD.encode([11_u8; 32]);

        // 1. Create mode (item == null) -> stock Vaultwarden POST /api/ciphers body
        let create_req = json!({
            "rpId": RP,
            "rpName": "Example Corp",
            "origin": "https://login.example.test/",
            "clientDataHash": hash,
            "userHandle": "BAUG",
            "userName": "alice@example.test",
            "userDisplayName": "Alice",
            "excludedCredentialIds": [],
            "ciphers": [],
            "item": null
        });
        let created = registration(&create_req, &user).unwrap();
        let resp = &created["response"];
        let sc = &created["standardCipher"];
        assert_eq!(sc["mode"], "create");
        assert!(sc["itemId"].is_null());
        assert!(sc["lastKnownRevisionDate"].is_null());
        assert!(sc["encryptedCredentialId"].is_string());
        assert_eq!(
            resp["authenticatorData"],
            registration_authenticator_data(resp).unwrap()
        );

        let body = &sc["body"];
        assert_eq!(body["type"], 1);
        assert!(body["key"].is_string());
        assert!(body["name"].is_string());
        assert_eq!(body["reprompt"], 0);
        assert_eq!(body["favorite"], false);
        assert!(body["folderId"].is_null());
        assert_eq!(body["login"]["uris"][0]["match"], 3);
        assert_eq!(body["login"]["fido2Credentials"].as_array().unwrap().len(), 1);
        assert_eq!(
            body["login"]["fido2Credentials"][0]["credentialId"],
            sc["encryptedCredentialId"]
        );

        // Simulate server assigning an ID & returning the created standard cipher -> assertion() must verify!
        let mut stored_created = body.clone();
        stored_created["id"] = json!(RECORD_ID);
        stored_created["viewPassword"] = json!(true);
        stored_created["permissions"] = json!({"delete": true, "restore": true});
        let new_id = resp["credentialId"].as_str().unwrap();
        let ans = assertion(
            &json!({
                "rpId": RP,
                "allowedCredentialIds": [new_id],
                "credentialId": new_id,
                "clientDataHash": hash,
                "item": stored_created,
            }),
            &user,
        )
        .unwrap();
        let pub_key = VerifyingKey::from_public_key_der(
            &decode(resp["publicKey"].as_str().unwrap(), 128).unwrap(),
        )
        .unwrap();
        let sig = Signature::from_der(&decode(ans["signature"].as_str().unwrap(), 72).unwrap()).unwrap();
        let auth_data = decode(ans["authenticatorData"].as_str().unwrap(), 37).unwrap();
        assert!(pub_key.verify(&[auth_data, vec![11; 32]].concat(), &sig).is_ok());

        // 2. Update mode (existing login with 1 passkey + password + totp + notes + revisionDate + encryptedFor)
        record["edit"] = json!(true);
        record["revisionDate"] = json!("2026-12-08T10:15:30.000Z");
        record["encryptedFor"] = json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        record["notes"] = encrypt("Keep this note", &item_key);
        record["login"]["password"] = encrypt("s3cr3t!", &item_key);
        record["login"]["totp"] = encrypt("JBSWY3DPEHPK3PXP", &item_key);
        record["login"]["uris"] = json!([{"uri": encrypt("https://login.example.test/signin", &item_key), "match": 0}]);
        record["object"] = json!("cipher");
        record["creationDate"] = json!("2026-01-01T00:00:00.000Z");

        let update_req = json!({
            "rpId": RP,
            "rpName": "Example Corp",
            "origin": "https://login.example.test/",
            "clientDataHash": hash,
            "userHandle": "BwgJ",
            "userName": "bob@example.test",
            "userDisplayName": "Bob",
            "excludedCredentialIds": [],
            "ciphers": [record.clone()],
            "item": record.clone()
        });
        let updated = registration(&update_req, &user).unwrap();
        let usc = &updated["standardCipher"];
        assert_eq!(usc["mode"], "update");
        assert_eq!(usc["itemId"], RECORD_ID);
        assert_eq!(usc["lastKnownRevisionDate"], "2026-12-08T10:15:30.000Z");
        let ubody = &usc["body"];
        assert_eq!(ubody["lastKnownRevisionDate"], "2026-12-08T10:15:30.000Z");
        assert_eq!(ubody["encryptedFor"], "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        assert_eq!(clear(ubody, "notes", &item_key).unwrap(), "Keep this note");
        assert_eq!(clear(&ubody["login"], "password", &item_key).unwrap(), "s3cr3t!");
        assert_eq!(clear(&ubody["login"], "totp", &item_key).unwrap(), "JBSWY3DPEHPK3PXP");
        // Read-only keys must be stripped for PUT /api/ciphers/{id}
        for ro in ["object", "revisionDate", "creationDate", "edit", "viewPassword", "permissions"] {
            assert!(ubody.get(ro).is_none(), "read-only key {ro} leaked into standardCipher.body");
        }
        // Existing credential preserved + new credential appended = 2
        let creds = ubody["login"]["fido2Credentials"].as_array().unwrap();
        assert_eq!(creds.len(), 2);
        assert_eq!(clear(&creds[1], "rpName", &item_key).unwrap(), "Example Corp");

        // Both original and newly appended passkeys assert cleanly on the updated cipher
        let mut stored_updated = ubody.clone();
        stored_updated["viewPassword"] = json!(true);
        stored_updated["permissions"] = json!({"delete": true, "restore": true});
        let orig_id = stored_id(CREDENTIAL_ID).unwrap();
        let orig_ans = assertion(
            &json!({"rpId": RP, "allowedCredentialIds": [orig_id], "credentialId": orig_id, "clientDataHash": hash, "item": stored_updated}),
            &user,
        )
        .unwrap();
        let orig_sig = Signature::from_der(&decode(orig_ans["signature"].as_str().unwrap(), 72).unwrap()).unwrap();
        let orig_auth = decode(orig_ans["authenticatorData"].as_str().unwrap(), 37).unwrap();
        assert!(existing_signer.verifying_key().verify(&[orig_auth, vec![11; 32]].concat(), &orig_sig).is_ok());

        let second_id = updated["response"]["credentialId"].as_str().unwrap();
        let second_ans = assertion(
            &json!({"rpId": RP, "allowedCredentialIds": [second_id], "credentialId": second_id, "clientDataHash": hash, "item": stored_updated}),
            &user,
        )
        .unwrap();
        let second_pub = VerifyingKey::from_public_key_der(
            &decode(updated["response"]["publicKey"].as_str().unwrap(), 128).unwrap(),
        )
        .unwrap();
        let second_sig = Signature::from_der(&decode(second_ans["signature"].as_str().unwrap(), 72).unwrap()).unwrap();
        let second_auth = decode(second_ans["authenticatorData"].as_str().unwrap(), 37).unwrap();
        assert!(second_pub.verify(&[second_auth, vec![11; 32]].concat(), &second_sig).is_ok());
    }

    #[test]
    fn registration_allows_up_to_ten_passkeys_per_login_and_rejects_eleventh_and_duplicates() {
        let (user, item_key, _, mut record) = fixture();
        record["edit"] = json!(true);
        record["login"]["uris"] = json!([{"uri": encrypt("https://login.example.test/", &item_key)}]);
        let hash = URL_SAFE_NO_PAD.encode([5_u8; 32]);

        // Start with 1 credential, append 9 more -> reaches 10
        for expected_count in 2..=10 {
            let req = json!({
                "rpId": RP,
                "origin": "https://login.example.test/",
                "clientDataHash": hash,
                "userHandle": "AQID",
                "userName": format!("user{expected_count}"),
                "excludedCredentialIds": [],
                "ciphers": [record.clone()],
                "item": record.clone(),
            });
            let out = registration(&req, &user).unwrap();
            let creds = out["standardCipher"]["body"]["login"]["fido2Credentials"]
                .as_array()
                .unwrap();
            assert_eq!(creds.len(), expected_count);
            record["login"]["fido2Credentials"] = Value::Array(creds.clone());
        }
        assert_eq!(record["login"]["fido2Credentials"].as_array().unwrap().len(), 10);

        // 11th must be rejected with permission
        let req_11 = json!({
            "rpId": RP,
            "origin": "https://login.example.test/",
            "clientDataHash": hash,
            "userHandle": "AQID",
            "userName": "user11",
            "excludedCredentialIds": [],
            "ciphers": [record.clone()],
            "item": record.clone(),
        });
        assert_eq!(registration(&req_11, &user), Err("permission"));

        // registration_targets also excludes logins already at 10 passkeys
        let targets = registration_targets(
            &json!({"origin": "https://login.example.test/", "ciphers": [record.clone()]}),
            &user,
        )
        .unwrap();
        assert_eq!(targets, json!([]));

        // Duplicate credentialId on record (even with < 10 entries) is refused
        let mut dup_record = fixture().3;
        dup_record["edit"] = json!(true);
        dup_record["login"]["uris"] = json!([{"uri": encrypt("https://login.example.test/", &item_key)}]);
        let cloned = dup_record["login"]["fido2Credentials"][0].clone();
        dup_record["login"]["fido2Credentials"].as_array_mut().unwrap().push(cloned);
        let dup_req = json!({
            "rpId": RP,
            "origin": "https://login.example.test/",
            "clientDataHash": hash,
            "userHandle": "AQID",
            "userName": "dup",
            "excludedCredentialIds": [],
            "ciphers": [dup_record.clone()],
            "item": dup_record,
        });
        assert_eq!(registration(&dup_req, &user), Err("permission"));
    }

    #[test]
    fn registration_accepts_android_apk_key_hash_origin_and_rejects_malformed() {
        let (user, item_key, _, mut record) = fixture();
        let hash = URL_SAFE_NO_PAD.encode([12_u8; 32]);
        let apk_hash = URL_SAFE_NO_PAD.encode([0xAB_u8; 32]);
        assert_eq!(apk_hash.len(), 43);
        let android_origin = format!("android:apk-key-hash:{apk_hash}");

        // Create mode with android:apk-key-hash: origin
        let create_req = json!({
            "rpId": RP,
            "origin": android_origin,
            "clientDataHash": hash,
            "userHandle": "AQID",
            "userName": "android-user",
            "excludedCredentialIds": [],
            "ciphers": [],
            "item": null,
        });
        let created = registration(&create_req, &user).unwrap();
        assert_eq!(created["standardCipher"]["mode"], "create");
        let created_key = unwrap_item_key(&created["standardCipher"]["body"], &user).unwrap().unwrap();
        let stored_uri = clear(&created["standardCipher"]["body"]["login"]["uris"][0], "uri", &created_key).unwrap();
        assert_eq!(stored_uri, android_origin);

        // Update mode matching an existing login with https://login.example.test/ URI
        record["edit"] = json!(true);
        record["login"]["uris"] = json!([{"uri": encrypt("https://login.example.test/", &item_key)}]);
        let update_req = json!({
            "rpId": RP,
            "origin": android_origin,
            "clientDataHash": hash,
            "userHandle": "AQID",
            "userName": "android-user",
            "excludedCredentialIds": [],
            "ciphers": [record.clone()],
            "item": record.clone(),
        });
        let updated = registration(&update_req, &user).unwrap();
        assert_eq!(updated["standardCipher"]["mode"], "update");
        assert_eq!(updated["standardCipher"]["body"]["login"]["fido2Credentials"].as_array().unwrap().len(), 2);

        // registration_targets with android origin + rpId finds the login
        let targets = registration_targets(
            &json!({"origin": android_origin, "rpId": RP, "ciphers": [record]}),
            &user,
        )
        .unwrap();
        assert_eq!(targets.as_array().unwrap().len(), 1);

        // Malformed android origins must be rejected
        for bad in [
            "android:apk-key-hash:",
            "android:apk-key-hash:too-short",
            &format!("android:apk-key-hash:{apk_hash}="),
            "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!",
            "http://login.example.test/",
        ] {
            let mut bad_req = create_req.clone();
            bad_req["origin"] = json!(bad);
            assert_eq!(registration(&bad_req, &user), Err("invalid"), "origin {bad} should fail");
        }
    }

    #[test]
    fn list_identities_returns_secret_free_personal_discoverable_identities_and_never_leaks_private_key() {
        let (user, item_key, signer, mut record) = fixture();
        // Fixture starts with reprompt: 1 -> must be skipped by list_identities!
        let reprompt_record = record.clone();

        // Active non-reprompt record -> must be returned
        record["reprompt"] = json!(0);

        // Skipped variants: archived, deleted, shared org, non-discoverable, invalid counter, duplicate credentialId
        let mut archived = record.clone();
        archived["archivedDate"] = json!("2026-12-01T00:00:00Z");
        let mut deleted = record.clone();
        deleted["deletedDate"] = json!("2026-12-01T00:00:00Z");
        let mut shared = record.clone();
        shared["organizationId"] = json!("11111111-2222-4333-8444-555555555555");
        let mut non_disc = record.clone();
        non_disc["login"]["fido2Credentials"][0]["discoverable"] = encrypt("false", &item_key);
        let mut bad_counter = record.clone();
        bad_counter["login"]["fido2Credentials"][0]["counter"] = encrypt("2", &item_key);
        let mut duplicate = record.clone();
        let dup_cred = duplicate["login"]["fido2Credentials"][0].clone();
        duplicate["login"]["fido2Credentials"].as_array_mut().unwrap().push(dup_cred);

        let ciphers = json!([reprompt_record, archived, deleted, shared, non_disc, bad_counter, duplicate, record]);
        let result = list_identities(&json!({"ciphers": ciphers}), &user).unwrap();
        let expected_id = stored_id(CREDENTIAL_ID).unwrap();
        assert_eq!(
            result,
            json!([{
                "itemId": RECORD_ID,
                "rpId": RP,
                "userName": "demo",
                "credentialId": expected_id,
                "userHandle": "AQID",
                "reprompt": false,
            }])
        );

        // Assert zero private key exposure in serialized JSON
        let serialized = result.to_string();
        let private_der_b64 = URL_SAFE_NO_PAD.encode(signer.to_pkcs8_der().unwrap().as_bytes());
        assert!(!serialized.contains("keyValue"));
        assert!(!serialized.contains(&private_der_b64));

        // Verify FFI op "list-passkey-identities" through claviger_sdk_invoke
        let req_bytes = serde_json::to_vec(&json!({
            "op": "list-passkey-identities",
            "ciphers": ciphers,
        }))
        .unwrap();
        let mut out_len = 0usize;
        let ptr = unsafe {
            crate::claviger_sdk_invoke(
                req_bytes.as_ptr(),
                req_bytes.len(),
                &mut out_len,
                &user as *const SymmetricCryptoKey,
            )
        };
        assert!(!ptr.is_null());
        let resp: Value = unsafe {
            let slice = std::slice::from_raw_parts(ptr, out_len);
            let parsed = serde_json::from_slice(slice).unwrap();
            crate::claviger_sdk_release(ptr, out_len);
            parsed
        };
        assert_eq!(resp["result"], result);
    }
}
