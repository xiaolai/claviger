use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum accepted raw input byte length (64 MiB).
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum decompressed byte length for archive formats such as `.1pux` (64 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of ciphers accepted in a single import batch.
pub const MAX_IMPORT_ITEMS: usize = 100_000;
/// Maximum number of detailed warnings retained in an import preview/result.
pub const MAX_IMPORT_WARNINGS: usize = 200;

/// Pushes a warning while enforcing `MAX_IMPORT_WARNINGS` so malformed/skipped
/// records cannot cause unbounded warning allocations.
pub fn push_capped_warning(warnings: &mut Vec<ImportWarning>, warning: ImportWarning) {
    if warnings.len() < MAX_IMPORT_WARNINGS {
        warnings.push(warning);
    }
}

/// Recursively scrubs all JSON string buffers in place before deallocation.
pub fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
            map.clear();
        }
        _ => {}
    }
}

/// RAII wrapper that recursively zeroizes all strings inside a `serde_json::Value` on drop.
pub struct ZeroizingJson(pub Value);

impl std::ops::Deref for ZeroizingJson {
    type Target = Value;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingJson {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingJson {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportFormat {
    #[default]
    Auto,
    #[serde(rename = "1pux")]
    OnePux,
    #[serde(rename = "1pif")]
    OnePif,
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    AppleCsv,
}

impl ImportFormat {
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Some(Self::Auto),
            "1pux" | "onepux" | "1password" | "1password-1pux" => Some(Self::OnePux),
            "1pif" | "onepif" | "1password-1pif" => Some(Self::OnePif),
            "bitwarden-json" | "bitwarden_json" | "bw-json" | "json" => Some(Self::BitwardenJson),
            "bitwarden-csv" | "bitwarden_csv" | "bw-csv" => Some(Self::BitwardenCsv),
            "chrome-csv" | "chrome_csv" | "edge-csv" | "brave-csv" | "browser-csv" => {
                Some(Self::ChromeCsv)
            }
            "apple-csv" | "apple_csv" | "safari-csv" | "icloud-csv" => Some(Self::AppleCsv),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OnePux => "1pux",
            Self::OnePif => "1pif",
            Self::BitwardenJson => "bitwarden-json",
            Self::BitwardenCsv => "bitwarden-csv",
            Self::ChromeCsv => "chrome-csv",
            Self::AppleCsv => "apple-csv",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    EmptyInput,
    InputTooLarge,
    UnsupportedFormat(String),
    EncryptedExportUnsupported,
    MalformedArchive(String),
    ArchiveLimitExceeded,
    MalformedJson(String),
    MalformedCsv(String),
    TooManyItems,
}

impl ImportError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptyInput => "empty_input",
            Self::InputTooLarge => "input_too_large",
            Self::UnsupportedFormat(_) => "unsupported_format",
            Self::EncryptedExportUnsupported => "encrypted_export_unsupported",
            Self::MalformedArchive(_) => "malformed_archive",
            Self::ArchiveLimitExceeded => "archive_limit_exceeded",
            Self::MalformedJson(_) => "malformed_json",
            Self::MalformedCsv(_) => "malformed_csv",
            Self::TooManyItems => "too_many_items",
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "import input is empty"),
            Self::InputTooLarge => write!(f, "import input exceeds 64 MiB limit"),
            Self::UnsupportedFormat(msg) => write!(f, "unsupported import format: {msg}"),
            Self::EncryptedExportUnsupported => {
                write!(f, "encrypted Bitwarden JSON exports are not supported; export unencrypted JSON instead")
            }
            Self::MalformedArchive(msg) => write!(f, "malformed .1pux archive: {msg}"),
            Self::ArchiveLimitExceeded => {
                write!(f, "decompressed archive exceeds 64 MiB safety limit")
            }
            Self::MalformedJson(msg) => write!(f, "malformed JSON import: {msg}"),
            Self::MalformedCsv(msg) => write!(f, "malformed CSV import: {msg}"),
            Self::TooManyItems => write!(f, "import exceeds maximum supported item count"),
        }
    }
}

impl std::error::Error for ImportError {}

/// Canonical duplicate-detection tuple: `(type, name, username, uri)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateKey {
    pub item_type: u8,
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub uri: String,
}

impl DuplicateKey {
    pub fn normalized(item_type: u8, name: &str, username: &str, uri: &str) -> Self {
        Self {
            item_type,
            name: name.trim().to_lowercase(),
            username: username.trim().to_lowercase(),
            uri: normalize_uri_for_dedup(uri),
        }
    }
}

pub fn normalize_uri_for_dedup(raw: &str) -> String {
    let trimmed = raw.trim().to_lowercase();
    trimmed.trim_end_matches('/').to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportOptions {
    #[serde(default = "default_auto_format")]
    pub format: ImportFormat,
    #[serde(default)]
    pub existing_keys: Vec<DuplicateKey>,
}

fn default_auto_format() -> ImportFormat {
    ImportFormat::Auto
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportWarning {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportCounts {
    pub total: usize,
    pub login: usize,
    pub note: usize,
    pub card: usize,
    pub identity: usize,
    pub ssh_key: usize,
}

impl ImportCounts {
    pub fn record(&mut self, item_type: u8) {
        self.total += 1;
        match item_type {
            1 => self.login += 1,
            2 => self.note += 1,
            3 => self.card += 1,
            4 => self.identity += 1,
            5 => self.ssh_key += 1,
            _ => {}
        }
    }
}

/// Secret-free summary row for dry-run import preview UIs (never includes passwords, notes, CVV, TOTP, or private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewItem {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub is_duplicate: bool,
}

/// Maximum number of secret-free preview rows included in `ImportPreview::sample_items`.
pub const MAX_PREVIEW_SAMPLE_ITEMS: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub format: String,
    pub folder_count: usize,
    pub counts: ImportCounts,
    pub duplicate_count: usize,
    pub skipped_count: usize,
    pub warnings: Vec<ImportWarning>,
    #[serde(default)]
    pub sample_items: Vec<ImportPreviewItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedUri {
    pub uri: String,
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_rule: Option<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedLogin {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<ImportedUri>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fido2_credentials: Vec<Value>,
}

impl Zeroize for ImportedLogin {
    fn zeroize(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.totp.zeroize();
        for pk in self.fido2_credentials.iter_mut() {
            zeroize_json_value(pk);
        }
        self.fido2_credentials.clear();
    }
}

impl Drop for ImportedLogin {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ImportedLogin {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedSecureNote {
    #[serde(rename = "type")]
    pub note_type: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCard {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct ImportedIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passport_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_number: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct ImportedSshKey {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCustomField {
    pub name: String,
    pub value: String,
    #[serde(rename = "type")]
    #[zeroize(skip)]
    pub field_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub linked_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCipher {
    pub id: String,
    #[serde(rename = "type")]
    pub item_type: u8,
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub favorite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub reprompt: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<ImportedLogin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_note: Option<ImportedSecureNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<ImportedCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<ImportedIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<ImportedSshKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ImportedCustomField>,
    pub is_duplicate: bool,
}

impl ImportedCipher {
    pub fn duplicate_key(&self) -> DuplicateKey {
        let username = self
            .login
            .as_ref()
            .and_then(|l| l.username.as_deref())
            .or_else(|| self.identity.as_ref().and_then(|i| i.username.as_deref()))
            .unwrap_or("");
        let uri = self
            .login
            .as_ref()
            .and_then(|l| l.uris.first())
            .map(|u| u.uri.as_str())
            .unwrap_or("");
        DuplicateKey::normalized(self.item_type, &self.name, username, uri)
    }

    /// Secret-free subtitle for preview rows (never exposes passwords, notes, CVV, card numbers, TOTP, SSN, or private keys).
    pub fn preview_subtitle(&self) -> String {
        match self.item_type {
            1 => {
                if let Some(login) = &self.login {
                    if let Some(user) = login.username.as_deref().filter(|s| !s.trim().is_empty()) {
                        return user.trim().to_owned();
                    }
                    if let Some(uri) = login.uris.first().map(|u| u.uri.trim()).filter(|s| !s.is_empty()) {
                        return sanitize_preview_host(uri);
                    }
                }
                String::new()
            }
            3 => {
                if let Some(card) = &self.card {
                    if let Some(brand) = card.brand.as_deref().filter(|s| !s.trim().is_empty()) {
                        return brand.trim().to_owned();
                    }
                    if let Some(holder) = card.cardholder_name.as_deref().filter(|s| !s.trim().is_empty()) {
                        return holder.trim().to_owned();
                    }
                }
                String::new()
            }
            4 => {
                if let Some(ident) = &self.identity {
                    if let Some(email) = ident.email.as_deref().filter(|s| !s.trim().is_empty()) {
                        return email.trim().to_owned();
                    }
                    let full = [
                        ident.first_name.as_deref().unwrap_or("").trim(),
                        ident.last_name.as_deref().unwrap_or("").trim(),
                    ]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                    if !full.is_empty() {
                        return full;
                    }
                    if let Some(company) = ident.company.as_deref().filter(|s| !s.trim().is_empty()) {
                        return company.trim().to_owned();
                    }
                }
                String::new()
            }
            5 => {
                if let Some(ssh) = &self.ssh_key {
                    if let Some(fp) = ssh.key_fingerprint.as_deref().filter(|s| !s.trim().is_empty()) {
                        return fp.trim().to_owned();
                    }
                }
                String::new()
            }
            _ => String::new(),
        }
    }
}

impl Drop for ImportedCipher {
    fn drop(&mut self) {
        self.name.zeroize();
        if let Some(notes) = &mut self.notes {
            notes.zeroize();
        }
    }
}

/// Reduces a raw login URI to its host/domain only (strips userinfo, path, query tokens, and fragments).
fn sanitize_preview_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let after_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    // Strip userinfo (user:pass@host) so credentials embedded in URLs never leak into preview.
    let host_port = authority.rsplit('@').next().unwrap_or("").trim();
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|h| format!("{h}]")).unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or("").trim().to_owned()
    };
    if host.is_empty() {
        return String::new();
    }
    host.chars().take(120).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub preview: ImportPreview,
    pub folders: Vec<ImportedFolder>,
    pub ciphers: Vec<ImportedCipher>,
}

pub fn kind_for_type(item_type: u8) -> &'static str {
    match item_type {
        1 => "login",
        2 => "note",
        3 => "card",
        4 => "identity",
        5 => "sshKey",
        _ => "note",
    }
}

/// Deterministic UUID-shaped identifier (v5-like FNV-1a 128-bit) so repeated
/// imports of the exact same input produce identical IDs with zero randomness.
pub fn deterministic_uuid(namespace: &str, seed: &str) -> String {
    const FNV_OFFSET_1: u64 = 0xcbf29ce484222325;
    const FNV_OFFSET_2: u64 = 0x84222325cbf29ce4;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut h1 = FNV_OFFSET_1;
    let mut h2 = FNV_OFFSET_2;
    for byte in namespace
        .as_bytes()
        .iter()
        .chain(std::iter::once(&0u8))
        .chain(seed.as_bytes())
    {
        h1 ^= u64::from(*byte);
        h1 = h1.wrapping_mul(FNV_PRIME);
        h2 = h2.wrapping_mul(FNV_PRIME);
        h2 ^= u64::from(*byte).rotate_left(3);
    }

    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&h1.to_be_bytes());
    bytes[8..].copy_from_slice(&h2.to_be_bytes());
    // Set RFC 4122 version 5 and variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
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

pub fn non_empty_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
