//! Canonical item detail layout policy.
//!
//! Guarantees that Login items ALWAYS render `Username -> Password -> TOTP`
//! in the primary section ahead of `URIs`, `Notes`, and `Custom` fields,
//! formats TOTP codes (`123 456` / `1234 5678`), and fails closed when
//! `reprompt == true && !reprompt_verified`.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MASKED_TOTP_DISPLAY: &str = "••• •••";

#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldInput {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct DetailItemInput {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp_code: String,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub uris: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomFieldInput>,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub reprompt_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DetailRowKind {
    Username,
    Password,
    Totp,
    Uri,
    Notes,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DetailSection {
    Primary,
    Secondary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct DetailRow {
    #[zeroize(skip)]
    pub kind: DetailRowKind,
    #[zeroize(skip)]
    pub section: DetailSection,
    pub label: String,
    pub display_value: String,
    pub masked: bool,
    pub copyable: bool,
    pub requires_reprompt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct DetailLayout {
    pub item_id: String,
    pub reprompt_locked: bool,
    pub totp_display: String,
    pub primary_rows: Vec<DetailRow>,
    pub secondary_rows: Vec<DetailRow>,
}

/// Formats a 6-digit (`123 456`) or 8-digit (`1234 5678`) TOTP code.
/// Returns `MASKED_TOTP_DISPLAY` when empty.
pub fn format_totp_code(code: &str) -> String {
    let clean: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() == 6 {
        format!("{} {}", &clean[..3], &clean[3..])
    } else if clean.len() == 8 {
        format!("{} {}", &clean[..4], &clean[4..])
    } else if clean.is_empty() {
        MASKED_TOTP_DISPLAY.to_string()
    } else {
        clean
    }
}

/// Computes the canonical detail layout for a vault item.
pub fn detail_layout(item: &DetailItemInput) -> DetailLayout {
    let reprompt_locked = item.reprompt && !item.reprompt_verified;
    let mut primary_rows = Vec::new();
    let mut secondary_rows = Vec::new();

    let is_login = item.kind.is_empty() || item.kind.eq_ignore_ascii_case("login");
    let has_totp = item.has_totp || !item.totp_code.trim().is_empty();

    let totp_display = if has_totp {
        if reprompt_locked {
            MASKED_TOTP_DISPLAY.to_string()
        } else {
            format_totp_code(&item.totp_code)
        }
    } else {
        String::new()
    };

    if is_login {
        if !item.username.trim().is_empty() {
            primary_rows.push(DetailRow {
                kind: DetailRowKind::Username,
                section: DetailSection::Primary,
                label: "Username".to_string(),
                display_value: if reprompt_locked {
                    "••••••••".to_string()
                } else {
                    item.username.clone()
                },
                masked: reprompt_locked,
                copyable: true,
                requires_reprompt: reprompt_locked,
            });
        }
        if !item.password.is_empty() {
            primary_rows.push(DetailRow {
                kind: DetailRowKind::Password,
                section: DetailSection::Primary,
                label: "Password".to_string(),
                // Passwords are always masked by default in detail view until revealed.
                display_value: "••••••••••••".to_string(),
                masked: true,
                copyable: true,
                requires_reprompt: reprompt_locked,
            });
        }
        if has_totp {
            primary_rows.push(DetailRow {
                kind: DetailRowKind::Totp,
                section: DetailSection::Primary,
                label: "Authenticator Code".to_string(),
                display_value: totp_display.clone(),
                masked: reprompt_locked,
                copyable: true,
                requires_reprompt: reprompt_locked,
            });
        }
    } else if has_totp {
        primary_rows.push(DetailRow {
            kind: DetailRowKind::Totp,
            section: DetailSection::Primary,
            label: "Authenticator Code".to_string(),
            display_value: totp_display.clone(),
            masked: reprompt_locked,
            copyable: true,
            requires_reprompt: reprompt_locked,
        });
    }

    for uri in &item.uris {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            continue;
        }
        secondary_rows.push(DetailRow {
            kind: DetailRowKind::Uri,
            section: DetailSection::Secondary,
            label: "Website".to_string(),
            display_value: if reprompt_locked {
                "••••••••".to_string()
            } else {
                trimmed.to_string()
            },
            masked: reprompt_locked,
            copyable: true,
            requires_reprompt: reprompt_locked,
        });
    }

    if !item.notes.trim().is_empty() {
        secondary_rows.push(DetailRow {
            kind: DetailRowKind::Notes,
            section: DetailSection::Secondary,
            label: "Notes".to_string(),
            display_value: if reprompt_locked {
                "••••••••".to_string()
            } else {
                item.notes.clone()
            },
            masked: reprompt_locked,
            copyable: true,
            requires_reprompt: reprompt_locked,
        });
    }

    for field in &item.custom_fields {
        let masked = reprompt_locked || field.hidden;
        let label = if field.name.trim().is_empty() {
            "Custom Field".to_string()
        } else {
            field.name.clone()
        };
        secondary_rows.push(DetailRow {
            kind: DetailRowKind::Custom,
            section: DetailSection::Secondary,
            label,
            display_value: if masked {
                "••••••••".to_string()
            } else {
                field.value.clone()
            },
            masked,
            copyable: true,
            requires_reprompt: reprompt_locked,
        });
    }

    DetailLayout {
        item_id: item.id.clone(),
        reprompt_locked,
        totp_display,
        primary_rows,
        secondary_rows,
    }
}
