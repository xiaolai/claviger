//! Compile-time gated (`--features fixture`) sample vault state for UI visual verification.
//! Zero bytes of this module are compiled into Release shipping binaries.

use crate::{KResult, KernelState};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub struct FixtureItem {
    pub title: &'static str,
    pub subtitle: &'static str,
    pub kind: &'static str,
    pub username: &'static str,
    pub notes: &'static str,
    pub folder: &'static str,
    pub has_totp: bool,
    pub passkey_count: usize,
    pub attachment_count: usize,
    pub favorite: bool,
}

pub struct FixtureVault {
    pub locked: bool,
    pub items: Vec<FixtureItem>,
}

const SAMPLE_ITEMS: &[FixtureItem] = &[
    FixtureItem { title: "GitHub Production", subtitle: "https://github.com/settings/security", kind: "login", username: "demo@claviger.invalid", notes: "Hardware security key & passkey enrolled.", folder: "Work", has_totp: true, passkey_count: 2, attachment_count: 1, favorite: true },
    FixtureItem { title: "Stripe Billing Console", subtitle: "https://dashboard.stripe.com", kind: "login", username: "billing@claviger.invalid", notes: "Restricted treasury role.", folder: "Finance", has_totp: true, passkey_count: 1, attachment_count: 0, favorite: true },
    FixtureItem { title: "AWS Root Break-Glass", subtitle: "https://console.aws.amazon.com", kind: "login", username: "root@claviger.invalid", notes: "Use only for emergency IAM recovery.", folder: "Work", has_totp: true, passkey_count: 0, attachment_count: 2, favorite: false },
    FixtureItem { title: "Cloudflare DNS Admin", subtitle: "https://dash.cloudflare.com", kind: "login", username: "dns@claviger.invalid", notes: "Primary zone records and WAF rules.", folder: "Work", has_totp: true, passkey_count: 1, attachment_count: 0, favorite: false },
    FixtureItem { title: "Prod Bastion Ed25519", subtitle: "SHA256:9xK2mP7vL4qR8nT1wY5zB3cF6hJ0dG", kind: "ssh_key", username: "deploy", notes: "Rotated quarterly via SSH agent.", folder: "Work", has_totp: false, passkey_count: 0, attachment_count: 0, favorite: true },
    FixtureItem { title: "Corporate Visa Card", subtitle: "•••• •••• •••• 4242 · 09/29", kind: "card", username: "Demo Holder", notes: "Software subscriptions only.", folder: "Finance", has_totp: false, passkey_count: 0, attachment_count: 0, favorite: false },
    FixtureItem { title: "Emergency Recovery Note", subtitle: "Encrypted secure note", kind: "note", username: "", notes: "Store physical backup sheet inside fireproof safe.", folder: "Personal", has_totp: false, passkey_count: 0, attachment_count: 1, favorite: false },
    FixtureItem { title: "Passport Identity", subtitle: "Travel & KYC profile", kind: "identity", username: "demo@claviger.invalid", notes: "Expires 2034-06-18.", folder: "Personal", has_totp: false, passkey_count: 0, attachment_count: 1, favorite: false },
];

pub fn build(mode: &str) -> (FixtureVault, Option<Value>, &'static str) {
    let m = mode.to_ascii_lowercase();
    if m == "locked" {
        return (FixtureVault { locked: true, items: Vec::new() }, None, "locked");
    }
    if m == "empty" {
        return (FixtureVault { locked: false, items: Vec::new() }, None, "vault");
    }
    let items: Vec<FixtureItem> = SAMPLE_ITEMS.iter().map(|i| FixtureItem {
        title: i.title, subtitle: i.subtitle, kind: i.kind, username: i.username, notes: i.notes,
        folder: i.folder, has_totp: i.has_totp, passkey_count: i.passkey_count,
        attachment_count: i.attachment_count, favorite: i.favorite,
    }).collect();
    if m == "conflict" {
        let diff = json!({
            "item_title": "GitHub Production",
            "local_revision": "rev 42 · Updated 2 min ago",
            "remote_revision": "rev 43 · Updated 45 sec ago",
            "local_summary": "Password rotated + passkey enrolled",
            "remote_summary": "Note updated from mobile device",
            "fields": [
                { "label": "Password", "local": "Updated (22 chars)", "remote": "Unchanged", "changed": true },
                { "label": "Notes", "local": "Hardware security key.", "remote": "Hardware security key & mobile passkey.", "changed": true },
                { "label": "Username", "local": "demo@claviger.invalid", "remote": "demo@claviger.invalid", "changed": false }
            ]
        });
        return (FixtureVault { locked: false, items }, Some(diff), "sync-conflict");
    }
    (FixtureVault { locked: false, items }, None, "vault")
}

impl FixtureVault {
    pub fn reveal_field(&self, idx: usize, field: &str) -> KResult<Zeroizing<String>> {
        let _item = self.items.get(idx).ok_or((1, "fixture item missing".into()))?;
        let val = match field {
            "username" => _item.username.to_string(),
            "notes" => _item.notes.to_string(),
            _ => "K9!mP2#xL8$vR4@qT7&z".to_string(),
        };
        Ok(Zeroizing::new(val))
    }

    pub fn totp_code(&self, idx: usize, remaining: u64) -> String {
        let seed = (idx as u64 + 1) * 1315423911u64 + (remaining / 30);
        let num = seed % 1_000_000;
        format!("{:03} {:03}", num / 1000, num % 1000)
    }

    pub fn health_json(&self, threshold: i64) -> Value {
        json!({
            "ok": true,
            "checked": self.items.len(),
            "threshold": threshold,
            "reused": [1, 3],
            "short": [2]
        })
    }

    pub fn snapshot_json(&self, state: &KernelState, period: u64, remaining: u64) -> Value {
        let q = state.search_query.trim().to_ascii_lowercase();
        let kind_filter = match state.type_filter {
            1 => Some("login"),
            2 => Some("note"),
            3 => Some("card"),
            4 => Some("identity"),
            5 => Some("ssh_key"),
            _ => None,
        };
        let folders = vec![
            json!({ "index": 0, "id": "work", "name": "Work" }),
            json!({ "index": 1, "id": "finance", "name": "Finance" }),
            json!({ "index": 2, "id": "personal", "name": "Personal" }),
        ];
        let mut items = Vec::new();
        for (idx, it) in self.items.iter().enumerate() {
            if let Some(kf) = kind_filter {
                if it.kind != kf { continue; }
            }
            if state.folder_filter.0 == 1 && !it.favorite { continue; }
            if state.folder_filter.0 == 3 {
                let want = match state.folder_filter.1 { 0 => "Work", 1 => "Finance", _ => "Personal" };
                if it.folder != want { continue; }
            }
            if !q.is_empty() && !it.title.to_ascii_lowercase().contains(&q) && !it.subtitle.to_ascii_lowercase().contains(&q) && !it.username.to_ascii_lowercase().contains(&q) {
                continue;
            }
            items.push(json!({
                "index": idx,
                "title": it.title,
                "subtitle": it.subtitle,
                "kind": it.kind,
                "username": it.username,
                "notes": it.notes,
                "folder": it.folder,
                "has_totp": it.has_totp,
                "passkey_count": it.passkey_count,
                "attachment_count": it.attachment_count,
                "favorite": it.favorite,
            }));
        }
        let selected_detail = state.selected_index.and_then(|sel| items.iter().find(|it| it["index"] == sel).cloned()).or_else(|| items.first().cloned());
        json!({
            "abi_version": crate::ffi::SPINA_KERNEL_ABI_VERSION,
            "route": state.route,
            "locked": self.locked,
            "locale": state.locale,
            "item_count": self.items.len(),
            "items": items,
            "folders": folders,
            "selected_index": selected_detail.as_ref().and_then(|d| d["index"].as_u64()),
            "selected_detail": selected_detail,
            "totp_period_seconds": period,
            "totp_remaining_seconds": remaining,
            "conflict": state.conflict,
            "settings": state.settings.to_json(),
            "last_sync_epoch": state.last_sync_epoch,
            "last_error": state.last_error,
            "can_create": true,
            "can_import": true,
            "fixture_active": true,
        })
    }
}
