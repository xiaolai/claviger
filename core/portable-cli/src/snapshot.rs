use crate::client::{ConnectedVault, Failure};
use ring::{
    aead, digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const NONCE: usize = 12;
pub const MAX_ENVELOPE: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    key: Value,
    ciphers: Value,
    folders: Value,
}

fn scope(server: &Url, email: &str) -> String {
    format!("Claviger desktop snapshot v1\n{server}\n{email}")
}

pub fn identifier(server: &Url, email: &str) -> String {
    digest::digest(&digest::SHA256, scope(server, email).as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn cipher(key: &[u8; 32]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key).expect("AES-256 key is 32 bytes"),
    )
}

pub fn new_key(key: &mut [u8; 32]) -> bool {
    SystemRandom::new().fill(key).is_ok()
}

fn seal(scope: &str, data: &[u8], os_key: &[u8; 32]) -> Result<Vec<u8>, Failure> {
    let mut nonce = [0; NONCE];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Failure::Schema)?;
    if data.len() > MAX_ENVELOPE - 1 - NONCE - aead::AES_256_GCM.tag_len() {
        return Err(Failure::Schema);
    }
    let mut encrypted = Zeroizing::new(data.to_vec());
    cipher(os_key)
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(scope),
            &mut *encrypted,
        )
        .map_err(|_| Failure::Schema)?;
    let mut envelope = Vec::with_capacity(1 + NONCE + encrypted.len());
    envelope.push(VERSION);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&encrypted);
    Ok(envelope)
}

fn unseal(scope: &str, envelope: &[u8], os_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if !(1 + NONCE + aead::AES_256_GCM.tag_len()..=MAX_ENVELOPE).contains(&envelope.len())
        || envelope[0] != VERSION
    {
        return Err(Failure::Schema);
    }
    let nonce = aead::Nonce::try_assume_unique_for_key(&envelope[1..1 + NONCE])
        .map_err(|_| Failure::Schema)?;
    let mut data = Zeroizing::new(envelope[1 + NONCE..].to_vec());
    let plaintext = cipher(os_key)
        .open_in_place(nonce, aead::Aad::from(scope), &mut *data)
        .map_err(|_| Failure::Schema)?
        .len();
    data.truncate(plaintext);
    Ok(data)
}

pub fn export(
    vault: &ConnectedVault,
    server: &Url,
    email: &str,
    os_key: &[u8; 32],
) -> Result<Vec<u8>, Failure> {
    let key = vault.key_settings();
    if key["salt"].as_str() != Some(email) {
        return Err(Failure::Input);
    }
    let (origin, ciphers, folders) = vault.encrypted_records.as_ref().ok_or(Failure::Schema)?;
    if origin != server {
        return Err(Failure::Input);
    }
    let data =
        Zeroizing::new(serde_json::to_vec(&(key, ciphers, folders)).map_err(|_| Failure::Schema)?);
    seal(&scope(server, email), &data, os_key)
}

pub fn open(
    server: &Url,
    email: &str,
    password: &str,
    envelope: &[u8],
    os_key: &[u8; 32],
) -> Result<ConnectedVault, Failure> {
    let data = unseal(&scope(server, email), envelope, os_key)?;
    let (key, ciphers, folders) =
        serde_json::from_slice::<(Value, Value, Value)>(&data).map_err(|_| Failure::Schema)?;
    let payload = Snapshot {
        key,
        ciphers,
        folders,
    };
    if payload.key["salt"].as_str() != Some(email) || !payload.ciphers.is_array() {
        return Err(Failure::Schema);
    }
    let mut vault = ConnectedVault::open(
        payload.key,
        payload.ciphers,
        payload.folders,
        password,
        server,
    )?;
    // Re-enrollment always requires an authenticated online sync.
    vault.encrypted_records = None;
    Ok(vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_cache_refuses_other_accounts_keys_and_tampering() {
        let key = [9; 32];
        let payload = b"expected data";
        let first = seal("first account", payload, &key).unwrap_or_else(|_| panic!("seal"));
        let second = seal("first account", payload, &key).unwrap_or_else(|_| panic!("seal"));
        assert_ne!(first, second);
        assert_eq!(
            &*unseal("first account", &first, &key).unwrap_or_else(|_| panic!("open")),
            payload
        );
        assert!(unseal("second account", &first, &key).is_err());
        assert!(unseal("first account", &first, &[8; 32]).is_err());
        let mut damaged = first;
        *damaged.last_mut().unwrap() ^= 1;
        assert!(unseal("first account", &damaged, &key).is_err());
        assert!(unseal("first account", &damaged[..5], &key).is_err());
    }
}
