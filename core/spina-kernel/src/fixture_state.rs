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
    pub fn visible_indices(&self, state: &KernelState) -> Vec<usize> {
        self.items
            .iter()
            .enumerate()
            .filter_map(|(idx, it)| self.matches_filters(it, state).then_some(idx))
            .collect()
    }

    pub fn matches_filters(&self, item: &FixtureItem, state: &KernelState) -> bool {
        let q = state.search_query.trim().to_ascii_lowercase();
        let kind_filter = match state.type_filter {
            1 => Some("login"),
            2 => Some("note"),
            3 => Some("card"),
            4 => Some("identity"),
            5 => Some("ssh_key"),
            _ => None,
        };
        if let Some(kf) = kind_filter {
            if item.kind != kf {
                return false;
            }
        }
        match state.folder_filter.0 {
            0 => {}
            1 => {
                if !item.favorite {
                    return false;
                }
            }
            2 => {
                // Filter 2 matches unfiled items (`folderId` is null) in `desktop_matches_filter`.
                if !item.folder.is_empty() {
                    return false;
                }
            }
            3 => {
                let want = match state.folder_filter.1 {
                    0 => "Work",
                    1 => "Finance",
                    2 => "Personal",
                    _ => return false,
                };
                if item.folder != want {
                    return false;
                }
            }
            _ => return false,
        }
        if !q.is_empty()
            && !item.title.to_ascii_lowercase().contains(&q)
            && !item.subtitle.to_ascii_lowercase().contains(&q)
            && !item.username.to_ascii_lowercase().contains(&q)
        {
            return false;
        }
        true
    }

    pub fn reveal_field(&self, idx: usize, field: &str) -> KResult<Zeroizing<String>> {
        if self.locked {
            return Err((5, "vault is locked".into()));
        }
        let item = self.items.get(idx).ok_or((1, "fixture item missing".into()))?;
        let val = match field {
            "username" => item.username.to_string(),
            "notes" => item.notes.to_string(),
            "uri" => item.subtitle.to_string(),
            "password" => "K9!mP2#xL8$vR4@qT7&z".to_string(),
            _ => return Err((1, format!("unsupported field: {field}"))),
        };
        Ok(Zeroizing::new(val))
    }

    pub fn totp_code(&self, idx: usize, epoch: u64, period: u64) -> KResult<String> {
        if self.locked {
            return Err((5, "vault is locked".into()));
        }
        let item = self.items.get(idx).ok_or((1, "fixture item missing".into()))?;
        if !item.has_totp {
            return Err((1, "no TOTP configured".into()));
        }
        let safe_period = period.max(15);
        let step = epoch / safe_period;
        let seed = (idx as u64 + 1).wrapping_mul(1315423911u64).wrapping_add(step);
        let num = seed % 1_000_000;
        Ok(format!("{:03} {:03}", num / 1000, num % 1000))
    }

    pub fn health_json(&self, threshold: i64) -> KResult<Value> {
        if self.locked {
            return Err((5, "vault is locked".into()));
        }
        let reused: Vec<usize> = [1usize, 3usize].into_iter().filter(|&i| i < self.items.len()).collect();
        let short: Vec<usize> = [2usize].into_iter().filter(|&i| i < self.items.len()).collect();
        Ok(json!({
            "ok": true,
            "checked": self.items.len(),
            "threshold": threshold,
            "reused": reused,
            "short": short
        }))
    }

    pub fn snapshot_json(&self, state: &KernelState, period: u64, remaining: u64) -> Value {
        let folders = vec![
            json!({ "index": 0, "id": "work", "name": "Work" }),
            json!({ "index": 1, "id": "finance", "name": "Finance" }),
            json!({ "index": 2, "id": "personal", "name": "Personal" }),
        ];
        let mut items = Vec::new();
        for (idx, it) in self.items.iter().enumerate() {
            if !self.matches_filters(it, state) {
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
        // Keep reported selection strictly aligned with `state.selected_index` (no silent fallback to item 0).
        let selected_detail = state
            .selected_index
            .and_then(|sel| items.iter().find(|it| it["index"] == sel).cloned());
        let reported_selected_index = selected_detail.as_ref().and_then(|d| d["index"].as_u64());
        json!({
            "abi_version": crate::ffi::SPINA_KERNEL_ABI_VERSION,
            "route": state.route,
            "locked": self.locked,
            "locale": state.locale,
            "item_count": self.items.len(),
            "items": items,
            "folders": folders,
            "selected_index": reported_selected_index,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_filters_totp_health_and_selection_match_contract() {
        let mut st = KernelState::open(&[]).unwrap();
        let (fv, _, _) = build("populated");
        st.fixture = Some(fv);
        st.selected_index = Some(0); // GitHub Production (login)
        st.type_filter = 3; // card (Corporate Visa Card, index 5)
        let snap = st.snapshot_json();
        assert_eq!(snap["items"].as_array().unwrap().len(), 1);
        assert!(snap["selected_index"].is_null());
        assert!(snap["selected_detail"].is_null());

        st.type_filter = 0;
        st.folder_filter = (2, 0); // unfiled -> 0 matches
        assert_eq!(st.snapshot_json()["items"].as_array().unwrap().len(), 0);
        st.folder_filter = (3, 99); // invalid folder -> 0 matches
        assert_eq!(st.snapshot_json()["items"].as_array().unwrap().len(), 0);

        let f = st.fixture.as_ref().unwrap();
        // Period stability: equal across entire window, changes on boundary for both 15s and 30s.
        assert_eq!(f.totp_code(0, 0, 15).unwrap(), f.totp_code(0, 14, 15).unwrap());
        assert_ne!(f.totp_code(0, 14, 15).unwrap(), f.totp_code(0, 15, 15).unwrap());
        assert_eq!(f.totp_code(0, 30, 30).unwrap(), f.totp_code(0, 59, 30).unwrap());
        assert_ne!(f.totp_code(0, 59, 30).unwrap(), f.totp_code(0, 60, 30).unwrap());
        assert!(f.totp_code(5, 0, 30).is_err()); // card has no TOTP
        assert!(f.totp_code(99, 0, 30).is_err()); // missing item

        // Filtered-out selection must fail implicit reveal/totp.
        st.type_filter = 3;
        st.folder_filter = (0, 0);
        st.selected_index = Some(0);
        assert!(st.dispatch_json(br#"{"op":"reveal_field","field":"password"}"#).is_err());
        assert!(st.dispatch_json(br#"{"op":"totp_code"}"#).is_err());
        assert!(st.dispatch_json(br#"{"op":"reveal_field","index":5,"field":null}"#).is_err());

        let (empty_fv, _, _) = build("empty");
        let h = empty_fv.health_json(12).unwrap();
        assert_eq!(h["reused"].as_array().unwrap().len(), 0);
        assert_eq!(h["short"].as_array().unwrap().len(), 0);

        let (locked_fv, _, _) = build("locked");
        assert!(locked_fv.health_json(12).is_err());
        assert!(locked_fv.totp_code(0, 0, 30).is_err());
        assert!(locked_fv.reveal_field(0, "password").is_err());
    }
}
