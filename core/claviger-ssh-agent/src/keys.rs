use base64::{
    engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD},
    Engine as _,
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const PEM_BEGIN: &str = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
const PEM_END: &str = concat!("-----END ", "OPENSSH PRIVATE KEY-----");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeyType {
    Ed25519,
    EcdsaP256,
}

impl SshKeyType {
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "ed25519" | "ssh-ed25519" => Some(Self::Ed25519),
            "ecdsa" | "ecdsa-p256" | "nistp256" | "ecdsa-sha2-nistp256" => Some(Self::EcdsaP256),
            _ => None,
        }
    }

    pub fn ssh_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaP256 => "ecdsa-sha2-nistp256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    UnsupportedKeyType(String),
    EncryptedKeyUnsupported,
    MalformedKey(String),
    CryptoFailure,
}

impl SshError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedKeyType(_) => "unsupported_key_type",
            Self::EncryptedKeyUnsupported => "encrypted_key_unsupported",
            Self::MalformedKey(_) => "malformed_key",
            Self::CryptoFailure => "crypto_failure",
        }
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedKeyType(t) => write!(f, "unsupported SSH key type: {t}"),
            Self::EncryptedKeyUnsupported => {
                write!(f, "passphrase-encrypted OpenSSH keys are not supported yet")
            }
            Self::MalformedKey(msg) => write!(f, "malformed SSH key: {msg}"),
            Self::CryptoFailure => write!(f, "cryptographic operation failed"),
        }
    }
}

impl std::error::Error for SshError {}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedSshKey {
    #[zeroize(skip)]
    pub key_type: String,
    pub private_key: String,
    #[zeroize(skip)]
    pub public_key: String,
    #[zeroize(skip)]
    pub key_fingerprint: String,
    #[zeroize(skip)]
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectedSshKey {
    pub key_type: String,
    pub public_key: String,
    pub key_fingerprint: String,
    pub comment: String,
    pub encrypted: bool,
}

enum SecretMaterial {
    Ed25519Seed(Zeroizing<[u8; 32]>),
    EcdsaP256Pkcs8(Zeroizing<Vec<u8>>),
}

/// Live signing key held in RAM with zeroized private material.
pub struct SshSigningKey {
    pub key_type: SshKeyType,
    pub public_blob: Vec<u8>,
    pub public_key: String,
    pub fingerprint: String,
    pub comment: String,
    secret: SecretMaterial,
}

impl SshSigningKey {
    /// Signs `data` and returns the RFC 4253 / RFC 5656 OpenSSH wire signature blob.
    pub fn sign_ssh_blob(&self, data: &[u8]) -> Result<Vec<u8>, SshError> {
        match &self.secret {
            SecretMaterial::Ed25519Seed(seed) => {
                let kp = Ed25519KeyPair::from_seed_unchecked(&seed[..])
                    .map_err(|_| SshError::CryptoFailure)?;
                let sig = kp.sign(data);
                let mut blob = Vec::with_capacity(4 + 11 + 4 + 64);
                write_ssh_string(&mut blob, b"ssh-ed25519");
                write_ssh_string(&mut blob, sig.as_ref());
                Ok(blob)
            }
            SecretMaterial::EcdsaP256Pkcs8(pkcs8) => {
                let rng = SystemRandom::new();
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
                    .map_err(|_| SshError::CryptoFailure)?;
                let sig = kp.sign(&rng, data).map_err(|_| SshError::CryptoFailure)?;
                let raw = sig.as_ref();
                if raw.len() != 64 {
                    return Err(SshError::CryptoFailure);
                }
                let mut inner = Vec::with_capacity(80);
                write_ssh_mpint(&mut inner, &raw[..32]);
                write_ssh_mpint(&mut inner, &raw[32..64]);
                let mut blob = Vec::with_capacity(4 + 19 + 4 + inner.len());
                write_ssh_string(&mut blob, b"ecdsa-sha2-nistp256");
                write_ssh_string(&mut blob, &inner);
                Ok(blob)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// OpenSSH wire primitives
// ---------------------------------------------------------------------------

pub(crate) fn write_ssh_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn write_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    write_ssh_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

pub(crate) fn write_ssh_mpint(out: &mut Vec<u8>, unsigned_be: &[u8]) {
    let first_nz = unsigned_be
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(unsigned_be.len());
    let trimmed = &unsigned_be[first_nz..];
    if trimmed.is_empty() {
        write_ssh_u32(out, 0);
        return;
    }
    let needs_zero_prefix = (trimmed[0] & 0x80) != 0;
    let total = trimmed.len() + usize::from(needs_zero_prefix);
    write_ssh_u32(out, total as u32);
    if needs_zero_prefix {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
}

pub(crate) struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, SshError> {
        let slice = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| SshError::MalformedKey("unexpected EOF reading u32".to_owned()))?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub(crate) fn read_string(&mut self) -> Result<&'a [u8], SshError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| SshError::MalformedKey("length overflow".to_owned()))?;
        let slice = self
            .data
            .get(self.pos..self.pos + len)
            .ok_or_else(|| SshError::MalformedKey("unexpected EOF reading string".to_owned()))?;
        self.pos += len;
        Ok(slice)
    }

    pub(crate) fn read_fixed(&mut self, len: usize) -> Result<&'a [u8], SshError> {
        let slice = self
            .data
            .get(self.pos..self.pos + len)
            .ok_or_else(|| SshError::MalformedKey("unexpected EOF reading bytes".to_owned()))?;
        self.pos += len;
        Ok(slice)
    }
}

/// Computes OpenSSH `SHA256:<base64-no-pad>` fingerprint matching `ssh-keygen -lf`.
pub fn ssh_fingerprint_sha256(public_blob: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, public_blob);
    format!("SHA256:{}", B64_NO_PAD.encode(hash.as_ref()))
}

fn format_openssh_pem(raw_der: &[u8]) -> String {
    let b64 = B64.encode(raw_der);
    let mut pem = String::with_capacity(b64.len() + 128);
    pem.push_str(PEM_BEGIN);
    pem.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    pem
}

fn build_openssh_container(public_blob: &[u8], private_section_body: &[u8]) -> Result<Vec<u8>, SshError> {
    let mut checkint = [0u8; 4];
    SystemRandom::new()
        .fill(&mut checkint)
        .map_err(|_| SshError::CryptoFailure)?;

    let mut priv_sec = Zeroizing::new(Vec::with_capacity(private_section_body.len() + 24));
    priv_sec.extend_from_slice(&checkint);
    priv_sec.extend_from_slice(&checkint);
    priv_sec.extend_from_slice(private_section_body);
    // Pad to 8-byte block boundary with 1, 2, 3, ...
    let mut pad_byte = 1u8;
    while (priv_sec.len() % 8) != 0 {
        priv_sec.push(pad_byte);
        pad_byte = pad_byte.wrapping_add(1);
    }

    let mut container = Vec::with_capacity(64 + public_blob.len() + priv_sec.len());
    container.extend_from_slice(OPENSSH_MAGIC);
    write_ssh_string(&mut container, b"none"); // ciphername
    write_ssh_string(&mut container, b"none"); // kdfname
    write_ssh_string(&mut container, b""); // kdfoptions
    write_ssh_u32(&mut container, 1); // number of keys
    write_ssh_string(&mut container, public_blob);
    write_ssh_string(&mut container, &priv_sec);
    Ok(container)
}

/// Generates a new OpenSSH keypair (`Ed25519` or `EcdsaP256`) with zeroized private buffers.
pub fn generate_ssh_key(key_type: SshKeyType, comment: &str) -> Result<GeneratedSshKey, SshError> {
    let rng = SystemRandom::new();
    let comment_clean = comment.trim();

    match key_type {
        SshKeyType::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rng.fill(&mut seed[..]).map_err(|_| SshError::CryptoFailure)?;
            let kp = Ed25519KeyPair::from_seed_unchecked(&seed[..])
                .map_err(|_| SshError::CryptoFailure)?;
            let pub_bytes = kp.public_key().as_ref();

            let mut pub_blob = Vec::with_capacity(4 + 11 + 4 + 32);
            write_ssh_string(&mut pub_blob, b"ssh-ed25519");
            write_ssh_string(&mut pub_blob, pub_bytes);

            let mut priv_64 = Zeroizing::new([0u8; 64]);
            priv_64[..32].copy_from_slice(&seed[..]);
            priv_64[32..].copy_from_slice(pub_bytes);

            let mut body = Zeroizing::new(Vec::with_capacity(128));
            write_ssh_string(&mut body, b"ssh-ed25519");
            write_ssh_string(&mut body, pub_bytes);
            write_ssh_string(&mut body, &priv_64[..]);
            write_ssh_string(&mut body, comment_clean.as_bytes());

            let container = Zeroizing::new(build_openssh_container(&pub_blob, &body)?);
            let pem = format_openssh_pem(&container);
            let fp = ssh_fingerprint_sha256(&pub_blob);
            let pub_line = if comment_clean.is_empty() {
                format!("ssh-ed25519 {}", B64.encode(&pub_blob))
            } else {
                format!("ssh-ed25519 {} {}", B64.encode(&pub_blob), comment_clean)
            };
            Ok(GeneratedSshKey {
                key_type: "ssh-ed25519".to_owned(),
                private_key: pem,
                public_key: pub_line,
                key_fingerprint: fp,
                comment: comment_clean.to_owned(),
            })
        }
        SshKeyType::EcdsaP256 => {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| SshError::CryptoFailure)?;
            let kp = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .map_err(|_| SshError::CryptoFailure)?;
            let pub_point = kp.public_key().as_ref(); // 65-byte uncompressed SEC1 point
            let scalar = extract_p256_scalar_from_pkcs8(pkcs8.as_ref())?;

            let mut pub_blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + pub_point.len());
            write_ssh_string(&mut pub_blob, b"ecdsa-sha2-nistp256");
            write_ssh_string(&mut pub_blob, b"nistp256");
            write_ssh_string(&mut pub_blob, pub_point);

            let mut body = Zeroizing::new(Vec::with_capacity(192));
            write_ssh_string(&mut body, b"ecdsa-sha2-nistp256");
            write_ssh_string(&mut body, b"nistp256");
            write_ssh_string(&mut body, pub_point);
            write_ssh_mpint(&mut body, &scalar[..]);
            write_ssh_string(&mut body, comment_clean.as_bytes());

            let container = Zeroizing::new(build_openssh_container(&pub_blob, &body)?);
            let pem = format_openssh_pem(&container);
            let fp = ssh_fingerprint_sha256(&pub_blob);
            let pub_line = if comment_clean.is_empty() {
                format!("ecdsa-sha2-nistp256 {}", B64.encode(&pub_blob))
            } else {
                format!(
                    "ecdsa-sha2-nistp256 {} {}",
                    B64.encode(&pub_blob),
                    comment_clean
                )
            };
            Ok(GeneratedSshKey {
                key_type: "ecdsa-sha2-nistp256".to_owned(),
                private_key: pem,
                public_key: pub_line,
                key_fingerprint: fp,
                comment: comment_clean.to_owned(),
            })
        }
    }
}

/// Extracts the 32-byte private scalar from ring's P-256 PKCS#8 v1/v2 DER.
fn extract_p256_scalar_from_pkcs8(der: &[u8]) -> Result<Zeroizing<[u8; 32]>, SshError> {
    // Inside ring's P-256 PKCS#8 DER, the inner ECPrivateKey has:
    // 0x02 0x01 0x01 (version=1) 0x04 0x20 <32-byte private scalar>
    let marker = [0x02u8, 0x01, 0x01, 0x04, 0x20];
    let pos = der
        .windows(marker.len())
        .position(|w| w == marker)
        .ok_or(SshError::CryptoFailure)?;
    let start = pos + marker.len();
    let slice = der
        .get(start..start + 32)
        .ok_or(SshError::CryptoFailure)?;
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(slice);
    Ok(scalar)
}

/// Wraps a 32-byte P-256 private scalar + 65-byte uncompressed public point into PKCS#8 v2 DER
/// accepted by `ring::signature::EcdsaKeyPair::from_pkcs8`.
fn build_p256_pkcs8_der(scalar: &[u8; 32], pub_point: &[u8]) -> Result<Zeroizing<Vec<u8>>, SshError> {
    if pub_point.len() != 65 || pub_point[0] != 0x04 {
        return Err(SshError::MalformedKey(
            "invalid P-256 uncompressed public key".to_owned(),
        ));
    }
    // Inner ECPrivateKey:
    // SEQUENCE {
    //   INTEGER 1
    //   OCTET STRING (32 bytes scalar)
    //   [1] EXPLICIT BIT STRING (0x00 || 65 bytes pub_point)
    // }
    // Length: 3 (ver) + 34 (octet) + 70 ([1] BIT STRING) = 107 = 0x6B
    let mut ec_priv = Zeroizing::new(Vec::with_capacity(110));
    ec_priv.extend_from_slice(&[0x30, 0x6B]);
    ec_priv.extend_from_slice(&[0x02, 0x01, 0x01]);
    ec_priv.extend_from_slice(&[0x04, 0x20]);
    ec_priv.extend_from_slice(scalar);
    ec_priv.extend_from_slice(&[0xA1, 0x44, 0x03, 0x42, 0x00]);
    ec_priv.extend_from_slice(pub_point);

    // Outer PKCS#8 PrivateKeyInfo:
    // SEQUENCE {
    //   INTEGER 0
    //   SEQUENCE { OID 1.2.840.10045.2.1 (ecPublicKey), OID 1.2.840.10045.3.1.7 (prime256v1) }
    //   OCTET STRING (ec_priv)
    // }
    let alg_id: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86,
        0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    ];
    let inner_len = 3 + alg_id.len() + 2 + ec_priv.len();
    let mut pkcs8 = Zeroizing::new(Vec::with_capacity(inner_len + 4));
    pkcs8.push(0x30);
    if inner_len < 128 {
        pkcs8.push(inner_len as u8);
    } else {
        pkcs8.push(0x81);
        pkcs8.push(inner_len as u8);
    }
    pkcs8.extend_from_slice(&[0x02, 0x01, 0x00]);
    pkcs8.extend_from_slice(alg_id);
    pkcs8.extend_from_slice(&[0x04, ec_priv.len() as u8]);
    pkcs8.extend_from_slice(&ec_priv);
    Ok(pkcs8)
}

fn decode_openssh_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, SshError> {
    let trimmed = pem.trim();
    let start = trimmed
        .find(PEM_BEGIN)
        .ok_or_else(|| SshError::MalformedKey("missing OPENSSH PRIVATE KEY header".to_owned()))?;
    let after_begin = &trimmed[start + PEM_BEGIN.len()..];
    let end = after_begin
        .find(PEM_END)
        .ok_or_else(|| SshError::MalformedKey("missing OPENSSH PRIVATE KEY footer".to_owned()))?;
    let b64: String = after_begin[..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let bytes = B64
        .decode(b64.as_bytes())
        .map_err(|_| SshError::MalformedKey("invalid base64 in PEM".to_owned()))?;
    Ok(Zeroizing::new(bytes))
}

/// Parses an unencrypted OpenSSH private key (`openssh-key-v1`) into a live [`SshSigningKey`].
pub fn parse_openssh_private_key(pem: &str) -> Result<SshSigningKey, SshError> {
    let raw = decode_openssh_pem(pem)?;
    let mut r = WireReader::new(&raw);
    let magic = r.read_fixed(OPENSSH_MAGIC.len())?;
    if magic != OPENSSH_MAGIC {
        return Err(SshError::MalformedKey("invalid openssh-key-v1 magic".to_owned()));
    }
    let ciphername = std::str::from_utf8(r.read_string()?)
        .map_err(|_| SshError::MalformedKey("invalid ciphername".to_owned()))?;
    let kdfname = std::str::from_utf8(r.read_string()?)
        .map_err(|_| SshError::MalformedKey("invalid kdfname".to_owned()))?;
    let _kdfopts = r.read_string()?;
    if ciphername != "none" || kdfname != "none" {
        return Err(SshError::EncryptedKeyUnsupported);
    }
    let num_keys = r.read_u32()?;
    if num_keys != 1 {
        return Err(SshError::MalformedKey("expected exactly 1 key in container".to_owned()));
    }
    let pub_blob = r.read_string()?.to_vec();
    let priv_section = r.read_string()?;

    let mut pr = WireReader::new(priv_section);
    let check1 = pr.read_u32()?;
    let check2 = pr.read_u32()?;
    if check1 != check2 {
        return Err(SshError::MalformedKey("checkint mismatch".to_owned()));
    }
    let key_type_str = std::str::from_utf8(pr.read_string()?)
        .map_err(|_| SshError::MalformedKey("invalid key type string".to_owned()))?;

    let (key_type, secret) = match key_type_str {
        "ssh-ed25519" => {
            let _pk = pr.read_string()?;
            let sk = pr.read_string()?;
            if sk.len() != 64 {
                return Err(SshError::MalformedKey("ed25519 private key must be 64 bytes".to_owned()));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&sk[..32]);
            (SshKeyType::Ed25519, SecretMaterial::Ed25519Seed(seed))
        }
        "ecdsa-sha2-nistp256" => {
            let curve = pr.read_string()?;
            if curve != b"nistp256" {
                return Err(SshError::UnsupportedKeyType(
                    String::from_utf8_lossy(curve).into_owned(),
                ));
            }
            let pub_point = pr.read_string()?;
            let scalar_mpint = pr.read_string()?;
            let scalar_trimmed = scalar_mpint.strip_prefix(&[0]).unwrap_or(scalar_mpint);
            if scalar_trimmed.len() > 32 {
                return Err(SshError::MalformedKey("P-256 scalar exceeds 32 bytes".to_owned()));
            }
            let mut scalar = Zeroizing::new([0u8; 32]);
            let offset = 32 - scalar_trimmed.len();
            scalar[offset..].copy_from_slice(scalar_trimmed);
            let pkcs8 = build_p256_pkcs8_der(&scalar, pub_point)?;
            (SshKeyType::EcdsaP256, SecretMaterial::EcdsaP256Pkcs8(pkcs8))
        }
        other => return Err(SshError::UnsupportedKeyType(other.to_owned())),
    };

    let comment = std::str::from_utf8(pr.read_string()?)
        .unwrap_or("")
        .to_owned();
    let fingerprint = ssh_fingerprint_sha256(&pub_blob);
    let public_key = if comment.is_empty() {
        format!("{} {}", key_type.ssh_name(), B64.encode(&pub_blob))
    } else {
        format!("{} {} {}", key_type.ssh_name(), B64.encode(&pub_blob), comment)
    };

    Ok(SshSigningKey {
        key_type,
        public_blob: pub_blob,
        public_key,
        fingerprint,
        comment,
        secret,
    })
}

/// Inspects either an OpenSSH private key PEM (encrypted or unencrypted) OR an OpenSSH public key line,
/// returning its key type, normalized public key, `SHA256:...` fingerprint, comment, and encryption state.
pub fn inspect_ssh_key(input: &str) -> Result<InspectedSshKey, SshError> {
    let trimmed = input.trim();
    if trimmed.contains(PEM_BEGIN) {
        let raw = decode_openssh_pem(trimmed)?;
        let mut r = WireReader::new(&raw);
        let magic = r.read_fixed(OPENSSH_MAGIC.len())?;
        if magic != OPENSSH_MAGIC {
            return Err(SshError::MalformedKey("invalid openssh-key-v1 magic".to_owned()));
        }
        let ciphername = std::str::from_utf8(r.read_string()?)
            .map_err(|_| SshError::MalformedKey("invalid ciphername".to_owned()))?;
        let kdfname = std::str::from_utf8(r.read_string()?)
            .map_err(|_| SshError::MalformedKey("invalid kdfname".to_owned()))?;
        let _kdfopts = r.read_string()?;
        let encrypted = ciphername != "none" || kdfname != "none";
        let num_keys = r.read_u32()?;
        if num_keys < 1 {
            return Err(SshError::MalformedKey("container has no keys".to_owned()));
        }
        let pub_blob = r.read_string()?;
        let mut pub_r = WireReader::new(pub_blob);
        let key_type = std::str::from_utf8(pub_r.read_string()?)
            .map_err(|_| SshError::MalformedKey("invalid public key type".to_owned()))?
            .to_owned();
        let comment = if !encrypted {
            parse_openssh_private_key(trimmed)
                .map(|k| k.comment)
                .unwrap_or_default()
        } else {
            String::new()
        };
        let fingerprint = ssh_fingerprint_sha256(pub_blob);
        let public_key = if comment.is_empty() {
            format!("{key_type} {}", B64.encode(pub_blob))
        } else {
            format!("{key_type} {} {comment}", B64.encode(pub_blob))
        };
        return Ok(InspectedSshKey {
            key_type,
            public_key,
            key_fingerprint: fingerprint,
            comment,
            encrypted,
        });
    }

    // OpenSSH authorized_keys public key line: "<type> <base64> [comment...]"
    let mut parts = trimmed.splitn(3, char::is_whitespace);
    let key_type = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SshError::MalformedKey("empty SSH key".to_owned()))?;
    let b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SshError::MalformedKey("missing public key base64".to_owned()))?;
    let comment = parts.next().map(str::trim).unwrap_or("").to_owned();
    let pub_blob = B64
        .decode(b64.as_bytes())
        .map_err(|_| SshError::MalformedKey("invalid public key base64".to_owned()))?;
    let mut pub_r = WireReader::new(&pub_blob);
    let embedded_type = std::str::from_utf8(pub_r.read_string()?)
        .map_err(|_| SshError::MalformedKey("invalid embedded key type".to_owned()))?;
    if embedded_type != key_type {
        return Err(SshError::MalformedKey("public key type mismatch".to_owned()));
    }
    let fingerprint = ssh_fingerprint_sha256(&pub_blob);
    let public_key = if comment.is_empty() {
        format!("{key_type} {b64}")
    } else {
        format!("{key_type} {b64} {comment}")
    };
    Ok(InspectedSshKey {
        key_type: key_type.to_owned(),
        public_key,
        key_fingerprint: fingerprint,
        comment,
        encrypted: false,
    })
}
