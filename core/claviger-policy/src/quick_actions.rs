//! Canonical Quick Actions policy shared across Browser MV3, Apple, Android,
//! Web Vault, HarmonyOS, and Desktop.
//!
//! Enforces fail-closed reprompt masking (`••• •••` OTP display and `requiresReprompt = true`
//! on all sensitive actions) and exact parity with `browser-native/src/popup.js`.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::detail_layout::{format_totp_code, MASKED_TOTP_DISPLAY};

#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct QuickActionItemInput {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub host: String,
    #[serde(default, alias = "hasTOTP")]
    pub has_totp: bool,
    #[serde(default)]
    pub reprompt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct QuickActionContext {
    #[serde(default)]
    pub has_origin_match: bool,
    #[serde(default)]
    pub otp_code: String,
    #[serde(default = "default_remaining_sec")]
    pub otp_remaining_sec: u32,
    #[serde(default)]
    pub otp_warn: bool,
}

fn default_remaining_sec() -> u32 {
    30
}

impl Default for QuickActionContext {
    fn default() -> Self {
        Self {
            has_origin_match: false,
            otp_code: String::new(),
            otp_remaining_sec: 30,
            otp_warn: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QuickActionId {
    Fill,
    CopyUser,
    CopyPass,
    CopyOtp,
    OpenInApp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickActionDescriptor {
    pub id: QuickActionId,
    pub label: String,
    pub sensitive: bool,
    pub requires_reprompt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickActionsPlan {
    pub visible: bool,
    pub item_id: String,
    pub label: String,
    pub has_otp: bool,
    pub reprompt: bool,
    pub otp_display: String,
    pub otp_remaining_sec: u32,
    pub otp_warn: bool,
    pub can_fill: bool,
    pub can_copy_user: bool,
    pub can_copy_pass: bool,
    pub can_open: bool,
    pub actions: Vec<QuickActionDescriptor>,
}

/// Computes the canonical quick actions plan for a selected vault item and context.
pub fn quick_actions(
    item: Option<&QuickActionItemInput>,
    ctx: &QuickActionContext,
) -> QuickActionsPlan {
    let Some(item) = item.filter(|it| !it.id.trim().is_empty()) else {
        return QuickActionsPlan {
            visible: false,
            item_id: String::new(),
            label: String::new(),
            has_otp: false,
            reprompt: false,
            otp_display: MASKED_TOTP_DISPLAY.to_string(),
            otp_remaining_sec: 30,
            otp_warn: false,
            can_fill: false,
            can_copy_user: false,
            can_copy_pass: false,
            can_open: false,
            actions: Vec::new(),
        };
    };

    let reprompt = item.reprompt;
    let has_otp = item.has_totp;
    let can_fill = ctx.has_origin_match;

    let label = if !item.name.trim().is_empty() {
        item.name.clone()
    } else if !item.username.trim().is_empty() {
        item.username.clone()
    } else if !item.host.trim().is_empty() {
        item.host.clone()
    } else {
        "Login".to_string()
    };

    let otp_display = if has_otp {
        if reprompt {
            MASKED_TOTP_DISPLAY.to_string()
        } else {
            format_totp_code(&ctx.otp_code)
        }
    } else {
        String::new()
    };

    let mut actions = Vec::with_capacity(5);
    if can_fill {
        actions.push(QuickActionDescriptor {
            id: QuickActionId::Fill,
            label: "Fill".to_string(),
            sensitive: true,
            requires_reprompt: reprompt,
        });
    }
    actions.push(QuickActionDescriptor {
        id: QuickActionId::CopyUser,
        label: "Copy User".to_string(),
        sensitive: true,
        requires_reprompt: reprompt,
    });
    actions.push(QuickActionDescriptor {
        id: QuickActionId::CopyPass,
        label: "Copy Password".to_string(),
        sensitive: true,
        requires_reprompt: reprompt,
    });
    if has_otp {
        actions.push(QuickActionDescriptor {
            id: QuickActionId::CopyOtp,
            label: "Copy OTP".to_string(),
            sensitive: true,
            requires_reprompt: reprompt,
        });
    }
    actions.push(QuickActionDescriptor {
        id: QuickActionId::OpenInApp,
        label: "Open in Claviger".to_string(),
        sensitive: false,
        requires_reprompt: false,
    });

    QuickActionsPlan {
        visible: true,
        item_id: item.id.clone(),
        label,
        has_otp,
        reprompt,
        otp_display,
        otp_remaining_sec: ctx.otp_remaining_sec,
        otp_warn: ctx.otp_warn,
        can_fill,
        can_copy_user: true,
        can_copy_pass: true,
        can_open: true,
        actions,
    }
}
