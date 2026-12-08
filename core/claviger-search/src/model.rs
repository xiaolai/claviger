//! Core data structures for `claviger-search`.
//!
//! All sensitive indexed strings are wrapped in [`zeroize::Zeroizing`] so memory
//! is explicitly scrubbed on `Drop`, `clear_and_zeroize()`, and `lock()`.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Vault item category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    #[default]
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    Passkey,
}

impl DocKind {
    /// Canonical lowercase label and aliases recognized in `type:` / `cat:` DSL queries.
    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SecureNote => "note",
            Self::Card => "card",
            Self::Identity => "identity",
            Self::SshKey => "ssh",
            Self::Passkey => "passkey",
        }
    }

    /// Parses a `type:` / `cat:` value into a `DocKind`.
    pub fn parse_filter(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "login" | "logins" | "password" | "passwords" | "account" => Some(Self::Login),
            "note" | "notes" | "secure_note" | "securenote" | "secure-note" => {
                Some(Self::SecureNote)
            }
            "card" | "cards" | "creditcard" | "credit_card" | "payment" => Some(Self::Card),
            "identity" | "identities" | "id" | "person" => Some(Self::Identity),
            "ssh" | "sshkey" | "ssh_key" | "ssh-key" | "key" => Some(Self::SshKey),
            "passkey" | "passkeys" | "fido2" | "webauthn" => Some(Self::Passkey),
            _ => None,
        }
    }
}

/// Item lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    #[default]
    Active,
    Archived,
    Trashed,
}

/// Custom field input from a decrypted vault item.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawCustomField {
    pub label: String,
    pub value: String,
    /// Bitwarden field type: `0` = text, `1` = hidden (secret), `2` = boolean, `3` = linked.
    pub field_type: u8,
}

/// Passkey metadata input from a decrypted vault item (no private key material).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawPasskeyMeta {
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: Option<String>,
}

/// Raw decrypted vault item passed into [`crate::redaction::build_search_doc`].
///
/// Secret fields (passwords, password history, TOTP seeds, CVVs, full card numbers,
/// SSNs, passport/license numbers, SSH private keys, hidden custom field values) are
/// accepted here ONLY so the redactor can strip them strictly and extract safe signals
/// (e.g. `has_totp`, card `last4`, hidden field *labels*).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawVaultItem {
    pub id: String,
    pub name: String,
    pub kind: DocKind,
    #[serde(default)]
    pub folder_name: Option<String>,
    #[serde(default)]
    pub collection_names: Vec<String>,
    #[serde(default)]
    pub vault_name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Quick Template identifier (e.g. `"ssh"`, `"api"`, `"server"`, `"database"`, `"license"`, `"document"`).
    #[serde(default)]
    pub template_kind: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub lifecycle_state: LifecycleState,

    // Login fields
    #[serde(default)]
    pub username: Option<String>,
    /// Raw password — NEVER indexed or retained.
    #[serde(default)]
    pub password: Option<String>,
    /// Raw password history — NEVER indexed or retained.
    #[serde(default)]
    pub password_history: Vec<String>,
    /// Raw TOTP secret — NEVER indexed or retained; converted only to `has_totp`.
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub uris: Vec<String>,

    // Notes
    #[serde(default)]
    pub notes: Option<String>,

    // Custom fields (hidden `field_type == 1` values NEVER indexed)
    #[serde(default)]
    pub custom_fields: Vec<RawCustomField>,

    // Attachments (names only; never file contents)
    #[serde(default)]
    pub attachment_names: Vec<String>,

    // Card fields (PAN & CVV NEVER indexed; only brand, holder, and last4)
    #[serde(default)]
    pub card_brand: Option<String>,
    #[serde(default)]
    pub card_holder: Option<String>,
    /// Full PAN — NEVER indexed or retained; only last 4 digits extracted.
    #[serde(default)]
    pub card_number: Option<String>,
    /// Explicit last 4 digits if caller already extracted them.
    #[serde(default)]
    pub card_last4: Option<String>,
    /// CVV/CVC — NEVER indexed or retained.
    #[serde(default)]
    pub card_cvv: Option<String>,

    // Identity fields (SSN, passport, license numbers NEVER indexed)
    #[serde(default)]
    pub identity_first_name: Option<String>,
    #[serde(default)]
    pub identity_last_name: Option<String>,
    #[serde(default)]
    pub identity_email: Option<String>,
    #[serde(default)]
    pub identity_company: Option<String>,
    #[serde(default)]
    pub identity_phone: Option<String>,
    #[serde(default)]
    pub identity_username: Option<String>,
    #[serde(default)]
    pub identity_city: Option<String>,
    /// SSN — NEVER indexed or retained.
    #[serde(default)]
    pub identity_ssn: Option<String>,
    /// Passport number — NEVER indexed or retained.
    #[serde(default)]
    pub identity_passport_number: Option<String>,
    /// Driver's license number — NEVER indexed or retained.
    #[serde(default)]
    pub identity_license_number: Option<String>,

    // Passkeys
    #[serde(default)]
    pub passkeys: Vec<RawPasskeyMeta>,

    // SSH Key (Bitwarden type 5 — private key NEVER indexed)
    #[serde(default)]
    pub ssh_public_key: Option<String>,
    #[serde(default)]
    pub ssh_key_fingerprint: Option<String>,
    /// Private SSH key — NEVER indexed or retained.
    #[serde(default)]
    pub ssh_private_key: Option<String>,

    // Security hygiene flags
    #[serde(default)]
    pub is_weak: bool,
    #[serde(default)]
    pub is_reused: bool,

    /// Optional last-used or revision timestamp in epoch milliseconds for recency-first ranking.
    #[serde(default)]
    pub last_used_ms: u64,
}

/// Safe, non-hidden custom field stored inside [`SearchDoc`].
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct SafeCustomField {
    pub label: Zeroizing<String>,
    pub value: Zeroizing<String>,
}

/// Safe passkey metadata stored inside [`SearchDoc`].
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct SafePasskey {
    pub rp_id: Zeroizing<String>,
    pub user_name: Zeroizing<String>,
}

/// Strictly redacted, zeroizing searchable document stored in RAM.
///
/// Construct via [`crate::redaction::build_search_doc`] (and also sanitized defensively
/// on [`crate::SearchIndex::upsert_doc`]).
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct SearchDoc {
    pub id: Zeroizing<String>,
    pub name: Zeroizing<String>,
    /// Display subtitle (safe non-secret summary, e.g. username, `"Visa •••• 4242"`, identity email/name).
    pub subtitle: Zeroizing<String>,
    #[zeroize(skip)]
    pub kind: DocKind,
    pub folder_name: Option<Zeroizing<String>>,
    pub collection_names: Vec<Zeroizing<String>>,
    pub vault_name: Option<Zeroizing<String>>,
    pub tags: Vec<Zeroizing<String>>,
    pub template_kind: Option<Zeroizing<String>>,
    pub favorite: bool,
    pub reprompt: bool,
    #[zeroize(skip)]
    pub lifecycle_state: LifecycleState,

    // Safe searchable fields (ALL empty when `reprompt == true`)
    pub username: Option<Zeroizing<String>>,
    pub uris: Vec<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
    pub custom_fields: Vec<SafeCustomField>,
    /// Labels ONLY of hidden (`type == 1`) custom fields — never values.
    pub hidden_field_labels: Vec<Zeroizing<String>>,
    pub attachment_names: Vec<Zeroizing<String>>,

    // Card (brand, holder, last4 only)
    pub card_brand: Option<Zeroizing<String>>,
    pub card_holder: Option<Zeroizing<String>>,
    pub card_last4: Option<Zeroizing<String>>,

    // Identity (non-secret fields only)
    pub identity_parts: Vec<Zeroizing<String>>,

    // Passkeys (rp_id + user_name only)
    pub passkeys: Vec<SafePasskey>,

    // SSH Key (public key + fingerprint only)
    pub ssh_public_key: Option<Zeroizing<String>>,
    pub ssh_key_fingerprint: Option<Zeroizing<String>>,

    // Safe boolean flags (false when `reprompt == true` to avoid search-oracle leaks)
    pub has_totp: bool,
    pub has_passkey: bool,
    pub has_attachments: bool,
    pub is_weak: bool,
    pub is_reused: bool,
    pub last_used_ms: u64,
}

/// Active UI / browser / Quick Access context for context-aware boosting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchContext {
    /// Active browser origin or URL (e.g. `"https://console.aws.amazon.com/ec2"` or `"github.com"`).
    #[serde(default)]
    pub origin: Option<String>,
    /// Active native application bundle identifier (e.g. `"com.apple.Safari"`, `"com.github.GitHubClient"`).
    #[serde(default)]
    pub bundle_id: Option<String>,
    /// Active browser tab or window title (e.g. `"Pull Requests · xiaolai/claviger"`).
    #[serde(default)]
    pub active_tab_title: Option<String>,
}

/// Active UI scope filter (controls `active_scope_count` vs cross-scope buckets).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchScope {
    /// Optional lifecycle override; defaults to `LifecycleState::Active` unless DSL specifies `is:archived|trash|all`.
    #[serde(default)]
    pub lifecycle: Option<LifecycleState>,
    /// Optional active folder filter in the sidebar.
    #[serde(default)]
    pub folder: Option<String>,
    /// Optional active vault filter.
    #[serde(default)]
    pub vault: Option<String>,
    /// Optional active item kind filter.
    #[serde(default)]
    pub kind: Option<DocKind>,
    /// Optional favorite-only filter.
    #[serde(default)]
    pub favorites_only: bool,
}

/// Complete search request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchRequest {
    pub query: String,
    #[serde(default)]
    pub context: SearchContext,
    #[serde(default)]
    pub scope: SearchScope,
    /// Maximum hits to return (`0` defaults to `50`).
    #[serde(default)]
    pub limit: usize,
    /// Current UNIX timestamp in seconds for frecency decay (if `0`, decay uses `0` days).
    #[serde(default)]
    pub now_epoch_secs: u64,
}

/// Exact highlight span inside a display string (both UTF-8 byte offsets and UTF-16 code unit offsets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HighlightRange {
    pub byte_start: usize,
    pub byte_end: usize,
    pub utf16_start: usize,
    pub utf16_end: usize,
}

/// Which field produced a match reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchField {
    Title,
    Host,
    UrlPath,
    Username,
    Folder,
    Collection,
    Vault,
    Tag,
    Card,
    Identity,
    Passkey,
    SshKey,
    CustomField,
    Attachment,
    Notes,
    Context,
}

/// Redacted 1-line explanation of why an item matched (especially when not in Title).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchReason {
    pub field: MatchField,
    pub label: Option<String>,
    pub snippet: String,
    pub ranges: Vec<HighlightRange>,
    pub redacted: bool,
}

/// Ranked search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub score: i32,
    #[serde(default)]
    pub last_used_ms: u64,
    pub title_ranges: Vec<HighlightRange>,
    pub subtitle_ranges: Vec<HighlightRange>,
    pub match_reason: Option<MatchReason>,
}

/// Cross-scope bucket counts for empty-state recovery footers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeBuckets {
    pub active_scope_count: usize,
    pub all_vault_count: usize,
    pub archive_count: usize,
    pub trash_count: usize,
}

/// Autocomplete suggestion for an incomplete DSL operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutocompleteSuggestion {
    pub insert_text: String,
    pub label: String,
    pub description: String,
    pub replace_byte_start: usize,
    pub replace_byte_end: usize,
}

/// Full structured OmniSearch v2 response.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchResponse {
    pub hits: Vec<SearchHit>,
    pub buckets: ScopeBuckets,
    pub did_you_mean: Option<String>,
    pub autocomplete: Vec<AutocompleteSuggestion>,
}
