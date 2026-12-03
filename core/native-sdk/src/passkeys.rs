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

fn clear(wire: &Value, field: &str, key: &SymmetricCryptoKey) -> Outcome<String> {
    decrypt_optional(member(wire, field), key)?.ok_or("ciphertext")
}

/// Prepares the exact encrypted mutation and its public registration response.
/// A provider returns the response only after the vault has acknowledged the mutation.
pub(super) fn registration(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let rp_id = text(&input["rpId"])?;
    valid_relying_party(rp_id)?;
    let origin = Url::parse(text(&input["origin"])?).map_err(|_| "invalid")?;
    let host = origin.domain().ok_or("invalid")?;
    if origin.scheme() != "https"
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || (host != rp_id
            && !(rp_id.contains('.') && host.strip_suffix(rp_id).is_some_and(|x| x.ends_with('.'))))
        || decode(text(&input["clientDataHash"])?, 32)?.len() != 32
    {
        return Err("invalid");
    }
    let handle = text(&input["userHandle"])?;
    decode(handle, 64)?;
    let username = text(&input["userName"])?;
    let display = input["userDisplayName"].as_str().unwrap_or(username);
    if username.len() > 256 || display.len() > 256 {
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
            if !can_append(&record, user_key, &origin)? {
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
            "keyType": seal("public-key", key)?, "keyAlgorithm": seal("ECDSA", key)?,
            "keyCurve": seal("P-256", key)?, "keyValue": seal(&private, key)?,
            "rpId": seal(rp_id, key)?, "userHandle": seal(handle, key)?,
            "userName": seal(username, key)?, "userDisplayName": seal(display, key)?,
            "counter": seal("0", key)?, "discoverable": seal("true", key)?,
            "creationDate": super::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        }))
    };
    let mutation = if let Some(record) = selected {
        json!({"operation":operation, "itemId":record.id.to_string(),
            "change":{"field":"addPasskey","value":passkey(record.key.as_ref().unwrap_or(user_key))?}})
    } else {
        let item_key = BitwardenLegacyKeyBytes::from(rand::random::<[u8; 64]>().to_vec());
        let key = SymmetricCryptoKey::try_from(&item_key).map_err(|_| "internal")?;
        let wrapped: EncString = item_key
            .encrypt_with_key(user_key)
            .map_err(|_| "ciphertext")?;
        let uri = origin.as_str();
        json!({"operation":operation, "key":wrapped.to_string(), "name":seal(rp_id, &key)?,
            "item":{"type":"passkeyLogin","fields":{
                "username":seal(username, &key)?,
                "website":{"uri":seal(uri, &key)?, "uriChecksum":seal(&STANDARD.encode(Sha256::digest(uri.as_bytes())), &key)?},
                "passkey":passkey(&key)?,
        }}})
    };
    Ok(json!({"response": response, "mutation": mutation}))
}

pub(super) fn registration_targets(input: &Value, user_key: &SymmetricCryptoKey) -> Outcome<Value> {
    let origin = Url::parse(text(&input["origin"])?).map_err(|_| "invalid")?;
    let items = input["ciphers"].as_array().ok_or("invalid")?;
    let mut choices = Vec::new();
    for item in items {
        let Ok(record) = Record::open(item, user_key) else {
            continue;
        };
        if !matches!(can_append(&record, user_key, &origin), Ok(true)) {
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

fn can_append(record: &Record<'_>, user_key: &SymmetricCryptoKey, origin: &Url) -> Outcome<bool> {
    if origin.scheme() != "https"
        || member(record.item, "edit").as_bool() != Some(true)
        || !record.credentials.is_empty()
    {
        return Ok(false);
    }
    has_origin(record.item, record.key.as_ref().unwrap_or(user_key), origin)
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
    let attestation = Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
        (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
        (Cbor::Text("authData".into()), Cbor::Bytes(auth_data)),
    ]);
    let mut object = Vec::new();
    ciborium::into_writer(&attestation, &mut object).map_err(|_| "internal")?;
    let spki = public.to_public_key_der().map_err(|_| "internal")?;
    Ok(json!({"credentialId":URL_SAFE_NO_PAD.encode(id.as_bytes()),
        "attestationObject":URL_SAFE_NO_PAD.encode(object), "publicKey":URL_SAFE_NO_PAD.encode(spki.as_bytes())}))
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
}
