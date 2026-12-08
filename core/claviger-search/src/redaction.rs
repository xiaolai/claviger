//! Strict security redaction boundary between decrypted vault items and the RAM search index.
//!
//! Enforces two non-negotiable invariants:
//! 1. **Never index raw secrets:** passwords, password history, TOTP secrets, full card PANs,
//!    CVVs, SSNs, passport/driver's license numbers, SSH private keys, and hidden (`type == 1`)
//!    custom field values are strictly discarded.
//! 2. **`reprompt == true` items:** Index ONLY `name`, `kind`, `folder_name`, `collection_names`,
//!    `vault_name`, `favorite`, and `lifecycle_state`. All other fields and probing flags are
//!    wiped so protected items cannot be discovered through side-channel search queries.

use zeroize::Zeroizing;

use crate::model::{DocKind, RawVaultItem, SafeCustomField, SafePasskey, SearchDoc};

fn non_empty_zeroizing(s: Option<&str>) -> Option<Zeroizing<String>> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| Zeroizing::new(v.to_owned()))
}

fn clean_vec(items: &[String]) -> Vec<Zeroizing<String>> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()))
        .collect()
}

/// Extracts ONLY the last 4 ASCII digits from a card number or explicit `last4` string.
pub fn extract_safe_card_last4(
    explicit_last4: Option<&str>,
    raw_number: Option<&str>,
) -> Option<Zeroizing<String>> {
    let source = explicit_last4
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| raw_number.map(str::trim).filter(|s| !s.is_empty()))?;
    let digits: Vec<char> = source.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 4 {
        let last4: String = digits[digits.len() - 4..].iter().collect();
        Some(Zeroizing::new(last4))
    } else {
        None
    }
}

/// Infers a card network brand from standard BIN prefixes ONLY when `card_brand` was omitted.
fn infer_card_brand_from_pan(raw_number: Option<&str>) -> Option<&'static str> {
    let pan = raw_number?;
    let digits: String = pan.chars().filter(char::is_ascii_digit).take(6).collect();
    if digits.starts_with('4') {
        Some("Visa")
    } else if digits.starts_with("34") || digits.starts_with("37") {
        Some("American Express")
    } else if digits.starts_with("62") {
        Some("UnionPay")
    } else if digits.starts_with("6011") || digits.starts_with("65") {
        Some("Discover")
    } else if digits.starts_with("35") {
        Some("JCB")
    } else if let Some(prefix2) = digits.get(0..2).and_then(|s| s.parse::<u32>().ok()) {
        if (51..=55).contains(&prefix2) {
            return Some("Mastercard");
        }
        if let Some(prefix4) = digits.get(0..4).and_then(|s| s.parse::<u32>().ok()) {
            if (2221..=2720).contains(&prefix4) {
                return Some("Mastercard");
            }
        }
        None
    } else {
        None
    }
}

/// Strips raw credentials (`user:pass@`) from a URI before storing/displaying it,
/// so embedded basic-auth passwords are never indexed or leaked in snippets.
fn sanitize_uri(raw: &str) -> Option<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(scheme_pos) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_pos + 3..];
        let auth_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let mut cleaned = String::with_capacity(trimmed.len());
            cleaned.push_str(&trimmed[..scheme_pos + 3]);
            cleaned.push_str(&after_scheme[at_pos + 1..]);
            return Some(Zeroizing::new(cleaned));
        }
    }
    Some(Zeroizing::new(trimmed.to_owned()))
}

/// Builds a strictly redacted, zeroizing [`SearchDoc`] from a decrypted [`RawVaultItem`].
pub fn build_search_doc(raw: &RawVaultItem) -> SearchDoc {
    let id = Zeroizing::new(raw.id.trim().to_owned());
    let name = Zeroizing::new(raw.name.trim().to_owned());
    let folder_name = non_empty_zeroizing(raw.folder_name.as_deref());
    let collection_names = clean_vec(&raw.collection_names);
    let vault_name = non_empty_zeroizing(raw.vault_name.as_deref());

    // Strict reprompt boundary: NEVER index or expose any field beyond
    // name, kind, folder_name, collection_names, vault_name, favorite, lifecycle_state.
    if raw.reprompt {
        return SearchDoc {
            id,
            name,
            subtitle: Zeroizing::new(String::new()),
            kind: raw.kind,
            folder_name,
            collection_names,
            vault_name,
            tags: Vec::new(),
            template_kind: None,
            favorite: raw.favorite,
            reprompt: true,
            lifecycle_state: raw.lifecycle_state,
            username: None,
            uris: Vec::new(),
            notes: None,
            custom_fields: Vec::new(),
            hidden_field_labels: Vec::new(),
            attachment_names: Vec::new(),
            card_brand: None,
            card_holder: None,
            card_last4: None,
            identity_parts: Vec::new(),
            passkeys: Vec::new(),
            ssh_public_key: None,
            ssh_key_fingerprint: None,
            has_totp: false,
            has_passkey: false,
            has_attachments: false,
            is_weak: false,
            is_reused: false,
            last_used_ms: raw.last_used_ms,
        };
    }

    let username = non_empty_zeroizing(raw.username.as_deref());
    let uris: Vec<Zeroizing<String>> = raw.uris.iter().filter_map(|u| sanitize_uri(u)).collect();
    let notes = non_empty_zeroizing(raw.notes.as_deref());

    let mut custom_fields = Vec::new();
    let mut hidden_field_labels = Vec::new();
    for cf in &raw.custom_fields {
        let label = cf.label.trim();
        if cf.field_type == 1 {
            // Hidden (secret) custom field: NEVER store or index value — label ONLY!
            if !label.is_empty() {
                hidden_field_labels.push(Zeroizing::new(label.to_owned()));
            }
        } else {
            let value = cf.value.trim();
            if !label.is_empty() || !value.is_empty() {
                custom_fields.push(SafeCustomField {
                    label: Zeroizing::new(label.to_owned()),
                    value: Zeroizing::new(value.to_owned()),
                });
            }
        }
    }

    let attachment_names = clean_vec(&raw.attachment_names);
    let card_brand = non_empty_zeroizing(raw.card_brand.as_deref()).or_else(|| {
        infer_card_brand_from_pan(raw.card_number.as_deref())
            .map(|b| Zeroizing::new(b.to_owned()))
    });
    let card_holder = non_empty_zeroizing(raw.card_holder.as_deref());
    let card_last4 =
        extract_safe_card_last4(raw.card_last4.as_deref(), raw.card_number.as_deref());

    let mut identity_parts = Vec::new();
    let full_name = match (
        raw.identity_first_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        raw.identity_last_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(f), Some(l)) => Some(format!("{f} {l}")),
        (Some(f), None) => Some(f.to_owned()),
        (None, Some(l)) => Some(l.to_owned()),
        (None, None) => None,
    };
    if let Some(full) = full_name {
        identity_parts.push(Zeroizing::new(full));
    }
    for opt in [
        raw.identity_email.as_deref(),
        raw.identity_company.as_deref(),
        raw.identity_phone.as_deref(),
        raw.identity_username.as_deref(),
        raw.identity_city.as_deref(),
    ] {
        if let Some(val) = non_empty_zeroizing(opt) {
            identity_parts.push(val);
        }
    }

    let passkeys: Vec<SafePasskey> = raw
        .passkeys
        .iter()
        .filter(|p| !p.rp_id.trim().is_empty() || !p.user_name.trim().is_empty())
        .map(|p| SafePasskey {
            rp_id: Zeroizing::new(p.rp_id.trim().to_owned()),
            user_name: Zeroizing::new(p.user_name.trim().to_owned()),
        })
        .collect();

    let ssh_public_key = non_empty_zeroizing(raw.ssh_public_key.as_deref());
    let ssh_key_fingerprint = non_empty_zeroizing(raw.ssh_key_fingerprint.as_deref());

    let has_totp = raw.has_totp
        || raw
            .totp_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let has_passkey = !passkeys.is_empty() || raw.kind == DocKind::Passkey;
    let has_attachments = !attachment_names.is_empty();

    let mut doc = SearchDoc {
        id,
        name,
        subtitle: Zeroizing::new(String::new()),
        kind: raw.kind,
        folder_name,
        collection_names,
        vault_name,
        tags: clean_vec(&raw.tags),
        template_kind: non_empty_zeroizing(raw.template_kind.as_deref()),
        favorite: raw.favorite,
        reprompt: false,
        lifecycle_state: raw.lifecycle_state,
        username,
        uris,
        notes,
        custom_fields,
        hidden_field_labels,
        attachment_names,
        card_brand,
        card_holder,
        card_last4,
        identity_parts,
        passkeys,
        ssh_public_key,
        ssh_key_fingerprint,
        has_totp,
        has_passkey,
        has_attachments,
        is_weak: raw.is_weak,
        is_reused: raw.is_reused,
        last_used_ms: raw.last_used_ms,
    };
    doc.subtitle = Zeroizing::new(compute_safe_subtitle(&doc));
    doc
}

fn compute_safe_subtitle(doc: &SearchDoc) -> String {
    match doc.kind {
        DocKind::Login => doc.username.as_deref().map(String::as_str).unwrap_or("").to_owned(),
        DocKind::Card => {
            let mut parts = Vec::new();
            if let Some(ref brand) = doc.card_brand {
                parts.push(brand.as_str().to_owned());
            }
            if let Some(ref last4) = doc.card_last4 {
                parts.push(format!("•••• {}", last4.as_str()));
            }
            if parts.is_empty() {
                if let Some(ref holder) = doc.card_holder {
                    parts.push(holder.as_str().to_owned());
                }
            }
            parts.join(" ")
        }
        DocKind::Identity => doc
            .identity_parts
            .iter()
            .take(2)
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" · "),
        DocKind::Passkey => doc
            .passkeys
            .first()
            .map(|p| {
                if p.user_name.is_empty() {
                    p.rp_id.as_str().to_owned()
                } else {
                    format!("{} ({})", p.user_name.as_str(), p.rp_id.as_str())
                }
            })
            .unwrap_or_default(),
        DocKind::SshKey => doc
            .ssh_key_fingerprint
            .as_deref()
            .map(String::as_str)
            .unwrap_or("")
            .to_owned(),
        DocKind::SecureNote => String::new(),
    }
}

/// Defense-in-depth sanitizer invoked inside [`crate::SearchIndex::upsert_doc`].
/// Guarantees that even directly-constructed `SearchDoc` values with `reprompt == true`
/// never retain protected fields in RAM.
pub fn sanitize_search_doc(mut doc: SearchDoc) -> SearchDoc {
    if doc.reprompt {
        doc.subtitle = Zeroizing::new(String::new());
        doc.tags.clear();
        doc.template_kind = None;
        doc.username = None;
        doc.uris.clear();
        doc.notes = None;
        doc.custom_fields.clear();
        doc.hidden_field_labels.clear();
        doc.attachment_names.clear();
        doc.card_brand = None;
        doc.card_holder = None;
        doc.card_last4 = None;
        doc.identity_parts.clear();
        doc.passkeys.clear();
        doc.ssh_public_key = None;
        doc.ssh_key_fingerprint = None;
        doc.has_totp = false;
        doc.has_passkey = false;
        doc.has_attachments = false;
        doc.is_weak = false;
        doc.is_reused = false;
    } else {
        // Strip embedded credentials from any URIs even if constructed directly (zero-alloc fast path when clean).
        if doc.uris.iter().any(|u| u.contains('@')) {
            doc.uris = doc
                .uris
                .iter()
                .filter_map(|u| sanitize_uri(u.as_str()))
                .collect();
        }
        // Ensure card_last4 never accidentally contains more than 4 digits.
        if let Some(ref l4) = doc.card_last4 {
            if l4.len() != 4 || !l4.bytes().all(|b| b.is_ascii_digit()) {
                doc.card_last4 = extract_safe_card_last4(Some(l4.as_str()), None);
            }
        }
    }
    doc
}
