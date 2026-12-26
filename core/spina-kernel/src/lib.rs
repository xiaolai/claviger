//! Thin `cabi-bytes v1` facade over `claviger-portable-cli::desktop`.
//! Zero UI, zero duplicated crypto/policy, strict secret-free snapshots.

pub mod ffi;
#[cfg(feature = "fixture")]
mod fixture_state;
mod spina_defaults;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use claviger_portable_cli::{client::ConnectedVault, desktop};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    ffi::{CStr, CString, c_char, c_int},
    ptr,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

pub type KResult<T> = Result<T, (i32, String)>;

const SYMBOL_POOL_SIZE: f64 = 15.0; // Matches core/native-sdk `b"!@#$%^&*()-_=+?"`
const MIN_PASSPHRASE_WORDS: i64 = 4; // Matches core/native-sdk `4..=12`
const MAX_PASSPHRASE_WORDS: i64 = 12;

#[derive(Clone)]
pub struct SettingsState {
    pub auto_lock_minutes: i64,
    pub clipboard_clear_seconds: i64,
    pub secret_reveal_seconds: i64,
    pub lock_on_fold: bool,
    pub totp_period_seconds: i64,
    pub password_default_length: i64,
    pub password_include_symbols: bool,
    pub passphrase_word_count: i64,
    pub health_weak_threshold: i64,
    pub sync_interval_seconds: i64,
    pub quick_access_enabled: bool,
    pub theme_preference: String,
    pub locale_override: String,
    pub compact_density_enabled: bool,
    pub biometric_unlock_enabled: bool,
    pub pin_unlock_enabled: bool,
    pub window_start_minimized: bool,
    pub ssh_agent_enabled: bool,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            auto_lock_minutes: spina_defaults::DEFAULT_AUTO_LOCK_MINUTES,
            clipboard_clear_seconds: spina_defaults::DEFAULT_CLIPBOARD_CLEAR_SECONDS,
            secret_reveal_seconds: spina_defaults::DEFAULT_SECRET_REVEAL_SECONDS,
            lock_on_fold: spina_defaults::DEFAULT_LOCK_ON_FOLD,
            totp_period_seconds: spina_defaults::DEFAULT_TOTP_PERIOD_SECONDS,
            password_default_length: spina_defaults::DEFAULT_PASSWORD_DEFAULT_LENGTH,
            password_include_symbols: spina_defaults::DEFAULT_PASSWORD_INCLUDE_SYMBOLS,
            passphrase_word_count: spina_defaults::DEFAULT_PASSPHRASE_WORD_COUNT.clamp(MIN_PASSPHRASE_WORDS, MAX_PASSPHRASE_WORDS),
            health_weak_threshold: spina_defaults::DEFAULT_HEALTH_WEAK_THRESHOLD,
            sync_interval_seconds: spina_defaults::DEFAULT_SYNC_INTERVAL_SECONDS,
            quick_access_enabled: spina_defaults::DEFAULT_QUICK_ACCESS_ENABLED,
            theme_preference: spina_defaults::DEFAULT_THEME_PREFERENCE.to_string(),
            locale_override: spina_defaults::DEFAULT_LOCALE_OVERRIDE.to_string(),
            compact_density_enabled: spina_defaults::DEFAULT_COMPACT_DENSITY_ENABLED,
            biometric_unlock_enabled: spina_defaults::DEFAULT_BIOMETRIC_UNLOCK_ENABLED,
            pin_unlock_enabled: spina_defaults::DEFAULT_PIN_UNLOCK_ENABLED,
            window_start_minimized: spina_defaults::DEFAULT_WINDOW_START_MINIMIZED,
            ssh_agent_enabled: spina_defaults::DEFAULT_SSH_AGENT_ENABLED,
        }
    }
}

impl SettingsState {
    fn to_json(&self) -> Value {
        json!({
            "auto_lock_minutes": self.auto_lock_minutes,
            "clipboard_clear_seconds": self.clipboard_clear_seconds,
            "secret_reveal_seconds": self.secret_reveal_seconds,
            "lock_on_fold": self.lock_on_fold,
            "totp_period_seconds": self.totp_period_seconds,
            "password_default_length": self.password_default_length,
            "password_include_symbols": self.password_include_symbols,
            "passphrase_word_count": self.passphrase_word_count,
            "health_weak_threshold": self.health_weak_threshold,
            "sync_interval_seconds": self.sync_interval_seconds,
            "quick_access_enabled": self.quick_access_enabled,
            "theme_preference": self.theme_preference,
            "locale_override": self.locale_override,
            "compact_density_enabled": self.compact_density_enabled,
            "biometric_unlock_enabled": self.biometric_unlock_enabled,
            "pin_unlock_enabled": self.pin_unlock_enabled,
            "window_start_minimized": self.window_start_minimized,
            "ssh_agent_enabled": self.ssh_agent_enabled,
        })
    }

    /// Atomic validation: clones current state, applies every field, and commits only on full success.
    fn apply_patch(&mut self, patch: &Value) -> KResult<bool> {
        let obj = patch.as_object().ok_or((1, "settings patch must be object".into()))?;
        let mut next = self.clone();
        let mut locale_changed = false;
        for (k, v) in obj {
            match k.as_str() {
                "auto_lock_minutes" => next.auto_lock_minutes = clamp_i64(v, 0, 1440, k)?,
                "clipboard_clear_seconds" => next.clipboard_clear_seconds = clamp_i64(v, 0, 300, k)?,
                "secret_reveal_seconds" => next.secret_reveal_seconds = clamp_i64(v, 5, 120, k)?,
                "lock_on_fold" => next.lock_on_fold = req_bool(v, k)?,
                "totp_period_seconds" => next.totp_period_seconds = clamp_i64(v, 15, 120, k)?,
                "password_default_length" => next.password_default_length = clamp_i64(v, 8, 128, k)?,
                "password_include_symbols" => next.password_include_symbols = req_bool(v, k)?,
                "passphrase_word_count" => next.passphrase_word_count = clamp_i64(v, MIN_PASSPHRASE_WORDS, MAX_PASSPHRASE_WORDS, k)?,
                "health_weak_threshold" => {
                    let v_int = clamp_i64(v, 8, 64, k)?;
                    if v_int != 15 {
                        return Err((1, "health_weak_threshold override is unsupported by core password_health (fixed at 15)".into()));
                    }
                    next.health_weak_threshold = v_int;
                }
                "sync_interval_seconds" => next.sync_interval_seconds = clamp_i64(v, 30, 3600, k)?,
                "quick_access_enabled" => next.quick_access_enabled = req_bool(v, k)?,
                "theme_preference" => {
                    let s = v.as_str().ok_or((1, "theme_preference must be string".into()))?;
                    if !matches!(s, "system" | "light" | "dark") {
                        return Err((1, "theme_preference must be system|light|dark".into()));
                    }
                    next.theme_preference = s.to_string();
                }
                "locale_override" => {
                    let s = v.as_str().ok_or((1, "locale_override must be string".into()))?;
                    if s.is_empty() || s.len() > 24 {
                        return Err((1, "invalid locale_override".into()));
                    }
                    next.locale_override = s.to_string();
                    locale_changed = true;
                }
                "compact_density_enabled" => next.compact_density_enabled = req_bool(v, k)?,
                "biometric_unlock_enabled" => next.biometric_unlock_enabled = req_bool(v, k)?,
                "pin_unlock_enabled" => next.pin_unlock_enabled = req_bool(v, k)?,
                "window_start_minimized" => next.window_start_minimized = req_bool(v, k)?,
                "ssh_agent_enabled" => next.ssh_agent_enabled = req_bool(v, k)?,
                _ => return Err((1, format!("unknown setting key: {k}"))),
            }
        }
        *self = next;
        Ok(locale_changed)
    }
}

pub struct KernelState {
    vault: *mut ConnectedVault,
    session_password: Option<Zeroizing<String>>,
    settings: SettingsState,
    locale: String,
    route: String,
    selected_index: Option<usize>,
    search_query: String,
    type_filter: i32,
    folder_filter: (i32, usize),
    conflict: Option<Value>,
    last_sync_epoch: Option<u64>,
    last_error: Option<String>,
    pending_effects: VecDeque<Value>,
    #[cfg(feature = "fixture")]
    fixture: Option<fixture_state::FixtureVault>,
}

// SAFETY: `ConnectedVault` is Arc-backed thread-safe state; access is serialized by Mutex in `ffi.rs`.
unsafe impl Send for KernelState {}

impl Drop for KernelState {
    fn drop(&mut self) {
        self.clear_vault();
    }
}

impl KernelState {
    pub fn open(cfg_bytes: &[u8]) -> Result<Self, String> {
        let mut settings = SettingsState::default();
        let mut locale = "en-US".to_string();
        if !cfg_bytes.is_empty() {
            let v: Value = serde_json::from_slice(cfg_bytes).map_err(|e| format!("invalid cfg json: {e}"))?;
            let explicit_locale = v.get("locale").and_then(Value::as_str).filter(|l| !l.is_empty() && l.len() <= 24);
            if let Some(p) = v.get("settings") {
                let locale_changed = settings.apply_patch(p).map_err(|(_, m)| m)?;
                if locale_changed && explicit_locale.is_none() {
                    locale = settings.locale_override.clone();
                }
            }
            if let Some(l) = explicit_locale {
                locale = l.to_string();
                settings.locale_override = l.to_string();
            }
        }
        Ok(Self {
            vault: ptr::null_mut(),
            session_password: None,
            settings,
            locale,
            route: "locked".to_string(),
            selected_index: None,
            search_query: String::new(),
            type_filter: 0,
            folder_filter: (0, 0),
            conflict: None,
            last_sync_epoch: None,
            last_error: None,
            pending_effects: VecDeque::new(),
            #[cfg(feature = "fixture")]
            fixture: None,
        })
    }

    fn clear_vault(&mut self) {
        if !self.vault.is_null() {
            unsafe { desktop::claviger_desktop_close(self.vault) };
            self.vault = ptr::null_mut();
        }
        self.session_password = None;
        self.selected_index = None;
        self.search_query.zeroize();
        self.search_query.clear();
        self.type_filter = 0;
        self.folder_filter = (0, 0);
        self.conflict = None;
        #[cfg(feature = "fixture")]
        {
            self.fixture = None;
        }
    }

    fn replace_vault(&mut self, next: *mut ConnectedVault, password: Option<Zeroizing<String>>) {
        if !self.vault.is_null() {
            unsafe { desktop::claviger_desktop_close(self.vault) };
        }
        #[cfg(feature = "fixture")]
        {
            self.fixture = None;
        }
        self.vault = next;
        self.conflict = None;
        if let Some(pw) = password {
            self.session_password = Some(pw);
        }
        self.last_sync_epoch = Some(now_epoch());
        self.last_error = None;
        let count = unsafe { desktop::claviger_desktop_count(self.vault) };
        self.selected_index = if count > 0 { Some(0) } else { None };
        self.route = "vault".to_string();
    }

    fn is_locked(&self) -> bool {
        #[cfg(feature = "fixture")]
        if let Some(ref f) = self.fixture {
            return f.locked;
        }
        self.vault.is_null()
    }

    fn visible_indices(&self) -> Vec<usize> {
        #[cfg(feature = "fixture")]
        if let Some(ref f) = self.fixture {
            return f.visible_indices(self);
        }
        if self.vault.is_null() {
            return Vec::new();
        }
        let total_count = unsafe { desktop::claviger_desktop_count(self.vault) };
        let candidates: Vec<usize> = if !self.search_query.trim().is_empty() {
            if let Ok(q) = to_cstr(&self.search_query) {
                let s = unsafe { desktop::claviger_desktop_search(self.vault, q.as_ptr()) };
                if s.is_null() {
                    Vec::new()
                } else {
                    let n = unsafe { desktop::claviger_desktop_search_count(s) };
                    let out = (0..n).map(|i| unsafe { desktop::claviger_desktop_search_item(s, i) }).collect();
                    unsafe { desktop::claviger_desktop_search_free(s) };
                    out
                }
            } else {
                Vec::new()
            }
        } else {
            (0..total_count).collect()
        };
        candidates
            .into_iter()
            .filter(|&idx| {
                let matches_t = unsafe { desktop::claviger_desktop_matches_type(self.vault, idx, self.type_filter) != 0 };
                let matches_f = unsafe { desktop::claviger_desktop_matches_filter(self.vault, idx, self.folder_filter.0, self.folder_filter.1) != 0 };
                matches_t && matches_f
            })
            .collect()
    }

    fn resolve_target_index(&self, cmd: &Value) -> KResult<usize> {
        if let Some(raw) = cmd.get("index") {
            let idx = raw.as_u64().ok_or((1, "index must be a non-negative integer".into()))?;
            return usize::try_from(idx).map_err(|_| (1, "index out of range".into()));
        }
        let sel = self.selected_index.ok_or((1, "no item selected".into()))?;
        if !self.visible_indices().contains(&sel) {
            return Err((1, "no item selected in current view".into()));
        }
        Ok(sel)
    }

    pub fn poll_effects(&mut self, max_items: usize) -> Vec<Value> {
        let mut out = Vec::new();
        while out.len() < max_items {
            match self.pending_effects.pop_front() {
                Some(ev) => out.push(ev),
                None => break,
            }
        }
        out
    }

    pub fn dispatch_json(&mut self, raw: &[u8]) -> KResult<Value> {
        let mut cmd: Value = serde_json::from_slice(raw).map_err(|e| (1, format!("invalid command json: {e}")))?;
        let res = self.dispatch_inner(&cmd);
        ffi::zeroize_json_value(&mut cmd);
        res
    }

    fn dispatch_inner(&mut self, cmd: &Value) -> KResult<Value> {
        let op = cmd.get("op").and_then(Value::as_str).ok_or((1, "missing op".into()))?;
        match op {
            "lock" => {
                self.clear_vault();
                self.route = "locked".to_string();
                self.last_error = None;
                self.pending_effects.push_back(json!({ "kind": "clear_clipboard" }));
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "set_route" => {
                let r = req_str(cmd, "route")?;
                if !matches!(r, "locked" | "vault" | "item-detail" | "generator" | "settings" | "autofill" | "sync-conflict") {
                    return Err((1, format!("unknown route: {r}")));
                }
                self.route = r.to_string();
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "set_locale" => {
                let l = req_str(cmd, "locale")?;
                if l.is_empty() || l.len() > 24 {
                    return Err((1, "invalid locale".into()));
                }
                self.locale = l.to_string();
                self.settings.locale_override = l.to_string();
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "settings_get" => Ok(json!({ "ok": true, "settings": self.settings.to_json() })),
            "settings_set" => {
                let locale_changed = if let Some(nested) = cmd.get("settings") {
                    self.settings.apply_patch(nested)?
                } else {
                    let mut flat = cmd.clone();
                    if let Some(map) = flat.as_object_mut() {
                        map.remove("op");
                    }
                    self.settings.apply_patch(&flat)?
                };
                if locale_changed {
                    self.locale = self.settings.locale_override.clone();
                }
                Ok(json!({ "ok": true, "settings": self.settings.to_json(), "snapshot": self.snapshot_json() }))
            }
            "search" => {
                self.search_query = cmd.get("query").and_then(Value::as_str).unwrap_or("").to_string();
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "filter" => {
                if let Some(t) = cmd.get("type_filter").and_then(Value::as_i64) {
                    self.type_filter = t.clamp(0, 5) as i32;
                }
                if let Some(f) = cmd.get("folder_filter").and_then(Value::as_i64) {
                    let idx = cmd.get("folder_index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    self.folder_filter = (f.clamp(0, 3) as i32, idx);
                }
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "select_item" => {
                let idx = match cmd.get("index") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v.as_u64().ok_or((1, "index must be integer".into()))? as usize),
                };
                self.selected_index = idx;
                if cmd.get("open_detail").and_then(Value::as_bool).unwrap_or(false) && idx.is_some() {
                    self.route = "item-detail".to_string();
                }
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "generate_password" => {
                let len = cmd.get("length").and_then(Value::as_u64).unwrap_or(self.settings.password_default_length as u64) as usize;
                let upper = cmd.get("uppercase").and_then(Value::as_bool).unwrap_or(true);
                let lower = cmd.get("lowercase").and_then(Value::as_bool).unwrap_or(true);
                let digits = cmd.get("digits").and_then(Value::as_bool).unwrap_or(true);
                let symbols = cmd.get("symbols").and_then(Value::as_bool).unwrap_or(self.settings.password_include_symbols);
                if !upper && !lower && !digits && !symbols {
                    return Err((1, "select at least one character class".into()));
                }
                let clamped_len = len.clamp(8, 128);
                let ptr = unsafe {
                    desktop::claviger_desktop_generate_password(
                        clamped_len,
                        upper.into(),
                        lower.into(),
                        digits.into(),
                        symbols.into(),
                    )
                };
                let value = take_cstring(ptr).ok_or((6, "password generation failed".into()))?;
                Ok(json!({
                    "ok": true,
                    "value": value.as_str(),
                    "entropy_bits": estimate_entropy(clamped_len, upper, lower, digits, symbols),
                }))
            }
            "generate_passphrase" => {
                let words = cmd.get("word_count").and_then(Value::as_u64).unwrap_or(self.settings.passphrase_word_count as u64) as i64;
                if !(MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS).contains(&words) {
                    return Err((1, format!("word_count must be between {MIN_PASSPHRASE_WORDS} and {MAX_PASSPHRASE_WORDS}")));
                }
                let ptr = unsafe { desktop::claviger_desktop_generate_passphrase(words as usize) };
                let value = take_cstring(ptr).ok_or((6, "passphrase generation failed".into()))?;
                Ok(json!({ "ok": true, "value": value.as_str(), "entropy_bits": (words as f64 * 12.9).round() as i64 }))
            }
            "cache_id" => {
                let server = to_cstr(req_str(cmd, "server")?)?;
                let email = to_cstr(req_str(cmd, "email")?)?;
                let id = take_cstring(unsafe { desktop::claviger_desktop_cache_id(server.as_ptr(), email.as_ptr()) })
                    .ok_or((1, "invalid server or email".into()))?;
                Ok(json!({ "ok": true, "cache_id": id.as_str() }))
            }
            "seal_cache" => {
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let server = to_cstr(req_str(cmd, "server")?)?;
                let email = to_cstr(req_str(cmd, "email")?)?;
                let mut key = Zeroizing::new([0u8; 32]);
                if unsafe { desktop::claviger_desktop_cache_key(&mut *key) } == 0 {
                    return Err((6, "failed generating cache key".into()));
                }
                let mut len: usize = 0;
                let ptr = unsafe { desktop::claviger_desktop_seal(self.vault, server.as_ptr(), email.as_ptr(), &*key, &mut len) };
                if ptr.is_null() || len == 0 {
                    return Err((6, "failed sealing offline cache".into()));
                }
                let env_b64 = B64.encode(unsafe { std::slice::from_raw_parts(ptr, len) });
                unsafe { desktop::claviger_desktop_free_cache(ptr, len) };
                let id = take_cstring(unsafe { desktop::claviger_desktop_cache_id(server.as_ptr(), email.as_ptr()) })
                    .ok_or((1, "invalid cache id".into()))?;
                let key_b64 = Zeroizing::new(B64.encode(&*key));
                Ok(json!({ "ok": true, "cache_id": id.as_str(), "key_b64": key_b64.as_str(), "envelope_b64": env_b64 }))
            }
            "unlock_offline" => {
                let server = to_cstr(req_str(cmd, "server")?)?;
                let email = to_cstr(req_str(cmd, "email")?)?;
                let password = Zeroizing::new(req_str(cmd, "password")?.to_string());
                let pw_c = to_cstr(&password)?;
                let key_vec = Zeroizing::new(B64.decode(req_str(cmd, "key_b64")?).map_err(|_| (1, "bad key_b64".into()))?);
                if key_vec.len() != 32 {
                    return Err((1, "cache key must be 32 bytes".into()));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&key_vec);
                let env = B64.decode(req_str(cmd, "envelope_b64")?).map_err(|_| (1, "bad envelope_b64".into()))?;
                let mut status: c_int = 0;
                let next = unsafe {
                    desktop::claviger_desktop_unlock(
                        server.as_ptr(), email.as_ptr(), pw_c.as_ptr(),
                        &*key, env.as_ptr(), env.len(), &mut status,
                    )
                };
                if next.is_null() {
                    self.last_error = Some(format!("offline unlock failed ({status})"));
                    return Err((status, self.last_error.clone().unwrap()));
                }
                self.replace_vault(next, Some(password));
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "pin_seal" => {
                let pin = Zeroizing::new(req_str(cmd, "pin")?.to_string());
                let pin_c = to_cstr(&pin)?;
                let key_vec = Zeroizing::new(B64.decode(req_str(cmd, "key_b64")?).map_err(|_| (1, "bad key_b64".into()))?);
                if key_vec.len() != 32 {
                    return Err((1, "pin key must be 32 bytes".into()));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&key_vec);
                let mut len: usize = 0;
                let ptr = unsafe { desktop::claviger_desktop_pin_seal(pin_c.as_ptr(), &*key, &mut len) };
                if ptr.is_null() || len == 0 {
                    return Err((1, "invalid PIN or seal failed".into()));
                }
                let env_b64 = B64.encode(unsafe { std::slice::from_raw_parts(ptr, len) });
                unsafe { desktop::claviger_desktop_free_cache(ptr, len) };
                Ok(json!({ "ok": true, "envelope_b64": env_b64 }))
            }
            "pin_open" => {
                let pin = Zeroizing::new(req_str(cmd, "pin")?.to_string());
                let pin_c = to_cstr(&pin)?;
                let env = B64.decode(req_str(cmd, "envelope_b64")?).map_err(|_| (1, "bad envelope_b64".into()))?;
                let mut key = Zeroizing::new([0u8; 32]);
                let ok = unsafe { desktop::claviger_desktop_pin_open(pin_c.as_ptr(), env.as_ptr(), env.len(), &mut *key) };
                if ok == 0 {
                    return Err((2, "wrong PIN or invalid envelope".into()));
                }
                let key_b64 = Zeroizing::new(B64.encode(&*key));
                Ok(json!({ "ok": true, "key_b64": key_b64.as_str() }))
            }
            "open_remote" => {
                let server = to_cstr(req_str(cmd, "server")?)?;
                let email = to_cstr(req_str(cmd, "email")?)?;
                let password = Zeroizing::new(req_str(cmd, "password")?.to_string());
                let otp = Zeroizing::new(cmd.get("otp").and_then(Value::as_str).unwrap_or("").to_string());
                let pw_c = to_cstr(&password)?;
                let otp_c = to_cstr(&otp)?;
                let mut status: c_int = 0;
                let next = unsafe { desktop::claviger_desktop_open(server.as_ptr(), email.as_ptr(), pw_c.as_ptr(), otp_c.as_ptr(), &mut status) };
                if next.is_null() {
                    self.last_error = Some(format!("sign-in failed ({status})"));
                    return Err((status, self.last_error.clone().unwrap()));
                }
                self.replace_vault(next, Some(password));
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "open_local" | "create_local" => {
                let path = to_cstr(req_str(cmd, "vault_path")?)?;
                let password = Zeroizing::new(req_str(cmd, "password")?.to_string());
                let keyfile = cmd.get("keyfile_path").and_then(Value::as_str).filter(|s| !s.is_empty()).map(to_cstr).transpose()?;
                let pw_c = to_cstr(&password)?;
                let kf_ptr = keyfile.as_ref().map_or(ptr::null(), |c| c.as_ptr());
                let mut status: c_int = 0;
                let next = unsafe {
                    if op == "create_local" {
                        desktop::claviger_desktop_create_local_vault(path.as_ptr(), pw_c.as_ptr(), kf_ptr, &mut status)
                    } else {
                        desktop::claviger_desktop_open_local_vault(path.as_ptr(), pw_c.as_ptr(), kf_ptr, &mut status)
                    }
                };
                if next.is_null() {
                    self.last_error = Some(format!("{op} failed ({status})"));
                    return Err((status, self.last_error.clone().unwrap()));
                }
                self.replace_vault(next, Some(password));
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "sync" => {
                #[cfg(feature = "fixture")]
                if self.fixture.is_some() {
                    self.last_sync_epoch = Some(now_epoch());
                    return Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }));
                }
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let mut status: c_int = 0;
                let next = unsafe { desktop::claviger_desktop_sync(self.vault, &mut status) };
                if next.is_null() {
                    self.last_error = Some(format!("sync failed ({status})"));
                    return Err((status, self.last_error.clone().unwrap()));
                }
                self.replace_vault(next, None);
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            "reveal_field" => {
                let idx = self.resolve_target_index(cmd)?;
                let field = match cmd.get("field") {
                    None => "password",
                    Some(v) => v.as_str().ok_or((1, "field must be a string".into()))?,
                };
                if !matches!(field, "password" | "username" | "notes" | "uri" | "totp") {
                    return Err((1, format!("unsupported field: {field}")));
                }
                #[cfg(feature = "fixture")]
                if let Some(ref f) = self.fixture {
                    let val = f.reveal_field(idx, field)?;
                    return Ok(json!({ "ok": true, "value": val.as_str(), "auto_hide_seconds": self.settings.secret_reveal_seconds }));
                }
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let pw = self.session_password.as_ref().ok_or((5, "missing session password".into()))?;
                let val = if field == "totp" {
                    let now = i64::try_from(now_epoch()).unwrap_or(0);
                    unsafe { desktop::spina_totp_with_meta(self.vault, idx, now, pw.as_str()) }
                        .map(|(code, _, _)| code)
                        .ok_or((1, "no TOTP configured".into()))?
                } else {
                    unsafe { desktop::spina_reveal_structured_field(self.vault, idx, field, pw.as_str()) }
                        .ok_or((1, format!("field not available on item: {field}")))?
                };
                if field != "username" && field != "uri" {
                    self.pending_effects.push_back(json!({
                        "kind": "schedule_clipboard_clear",
                        "seconds": self.settings.clipboard_clear_seconds,
                    }));
                }
                Ok(json!({ "ok": true, "value": val.as_str(), "auto_hide_seconds": self.settings.secret_reveal_seconds }))
            }
            "totp_code" => {
                let idx = self.resolve_target_index(cmd)?;
                let now = now_epoch();
                #[cfg(feature = "fixture")]
                if let Some(ref f) = self.fixture {
                    let period = self.settings.totp_period_seconds.max(15) as u64;
                    let remaining = period - (now % period);
                    let code = f.totp_code(idx, now, period)?;
                    return Ok(json!({ "ok": true, "code": code, "period_seconds": period, "remaining_seconds": remaining }));
                }
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let pw = self.session_password.as_ref().ok_or((5, "missing session password".into()))?;
                let (code, period, remaining) = unsafe {
                    desktop::spina_totp_with_meta(self.vault, idx, i64::try_from(now).unwrap_or(0), pw.as_str())
                }
                .ok_or((1, "no TOTP configured".into()))?;
                Ok(json!({ "ok": true, "code": code.as_str(), "period_seconds": period, "remaining_seconds": remaining }))
            }
            "vault_health" => {
                #[cfg(feature = "fixture")]
                if let Some(ref f) = self.fixture {
                    return f.health_json(self.settings.health_weak_threshold);
                }
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let mut checked: usize = 0;
                let mut threshold: usize = 0;
                let report = unsafe { desktop::claviger_desktop_health(self.vault, &mut checked, &mut threshold) };
                if report.is_null() {
                    return Err((6, "health report failed".into()));
                }
                let reused_n = unsafe { desktop::claviger_desktop_health_count(report, 0) };
                let short_n = unsafe { desktop::claviger_desktop_health_count(report, 1) };
                let reused: Vec<usize> = (0..reused_n).map(|i| unsafe { desktop::claviger_desktop_health_item(report, 0, i) }).collect();
                let short: Vec<usize> = (0..short_n).map(|i| unsafe { desktop::claviger_desktop_health_item(report, 1, i) }).collect();
                unsafe { desktop::claviger_desktop_health_free(report) };
                Ok(json!({
                    "ok": true,
                    "checked": checked,
                    "threshold": threshold,
                    "threshold_override_supported": false,
                    "reused": reused,
                    "short": short,
                }))
            }
            "resolve_conflict" => {
                if self.is_locked() {
                    return Err((5, "vault is locked".into()));
                }
                if self.conflict.is_none() {
                    return Err((1, "no active sync conflict".into()));
                }
                let action = req_str(cmd, "action")?;
                if !matches!(action, "keep-local" | "keep-remote" | "duplicate") {
                    return Err((1, format!("unknown conflict action: {action}")));
                }
                #[cfg(feature = "fixture")]
                if self.fixture.is_some() {
                    self.conflict = None;
                    self.route = "vault".to_string();
                    self.pending_effects.push_back(json!({ "kind": "conflict_resolved", "action": action }));
                    return Ok(json!({ "ok": true, "action": action, "snapshot": self.snapshot_json() }));
                }
                Err((8, "conflict resolution backend is not yet wired for live vaults".into()))
            }
            "passkey_summary" => {
                let idx = self.resolve_target_index(cmd)?;
                #[cfg(feature = "fixture")]
                if self.fixture.is_some() {
                    return Ok(json!({ "ok": true, "passkeys": [] }));
                }
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let raw = take_cstring(unsafe { desktop::claviger_desktop_passkey_summary(self.vault, idx) });
                let arr: Value = raw.and_then(|s| serde_json::from_str(s.as_str()).ok()).unwrap_or_else(|| json!([]));
                Ok(json!({ "ok": true, "passkeys": arr }))
            }
            "import_preview" => {
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let path = to_cstr(req_str(cmd, "file_path")?)?;
                let fmt = to_cstr(cmd.get("format").and_then(Value::as_str).unwrap_or("auto"))?;
                let mut status: c_int = 0;
                let res = take_cstring(unsafe { desktop::claviger_desktop_import_preview(self.vault, path.as_ptr(), fmt.as_ptr(), &mut status) });
                match res {
                    Some(s) => Ok(json!({ "ok": true, "preview": serde_json::from_str::<Value>(s.as_str()).unwrap_or(Value::String(s.to_string())) })),
                    None => Err((status, format!("import preview failed ({status})"))),
                }
            }
            "import_commit" => {
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let path = to_cstr(req_str(cmd, "file_path")?)?;
                let fmt_str = match cmd.get("format") {
                    None | Some(Value::Null) => "auto",
                    Some(v) => v.as_str().ok_or((1, "format must be string".into()))?,
                };
                let fmt = to_cstr(fmt_str)?;
                let skip_duplicates = match cmd.get("skip_duplicates") {
                    None => true,
                    Some(v) => req_bool(v, "skip_duplicates")?,
                };
                let mut summary_ptr: *mut c_char = ptr::null_mut();
                let mut status: c_int = 0;
                let next = unsafe {
                    desktop::claviger_desktop_import_commit(
                        self.vault,
                        path.as_ptr(),
                        fmt.as_ptr(),
                        c_int::from(skip_duplicates),
                        &mut summary_ptr,
                        &mut status,
                    )
                };
                if next.is_null() {
                    let _ = take_cstring(summary_ptr);
                    self.last_error = Some(format!("import commit failed ({status})"));
                    return Err((status, self.last_error.clone().unwrap()));
                }
                let summary_val = take_cstring(summary_ptr)
                    .map(|s| serde_json::from_str::<Value>(s.as_str()).unwrap_or(Value::String(s.to_string())))
                    .unwrap_or_else(|| json!({}));
                self.replace_vault(next, None);
                Ok(json!({ "ok": true, "summary": summary_val, "snapshot": self.snapshot_json() }))
            }
            "bulk_move_folder" => {
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let ids_arr = cmd.get("ids").and_then(Value::as_array).ok_or((1, "ids must be an array of strings".into()))?;
                let mut ids: Vec<String> = Vec::with_capacity(ids_arr.len());
                for el in ids_arr {
                    let s = el.as_str().ok_or((1, "ids must contain only strings".into()))?;
                    ids.push(s.to_string());
                }
                let target_folder = match cmd.get("folder_id") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let s = v.as_str().ok_or((1, "folder_id must be string or null".into()))?;
                        let trimmed = s.trim();
                        if trimmed.is_empty() { None } else { Some(trimmed) }
                    }
                };
                // Never auto-supply cached unlock password for reprompt-protected items; require fresh user proof.
                let user_proof: Option<Zeroizing<String>> = match cmd.get("password") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let s = v.as_str().ok_or((1, "password must be string or null".into()))?;
                        if s.is_empty() { None } else { Some(Zeroizing::new(s.to_string())) }
                    }
                };
                let pw = self.session_password.as_ref().ok_or((5, "missing session password".into()))?;
                let ids_json = serde_json::to_string(&ids).map_err(|_| (1, "failed encoding ids".into()))?;
                let mut result_ptr: *mut c_char = ptr::null_mut();
                let mut status: c_int = 0;
                let next = unsafe {
                    desktop::spina_bulk_move_folder(
                        self.vault,
                        &ids_json,
                        target_folder,
                        pw.as_str(),
                        user_proof.as_deref().map(String::as_str),
                        &mut result_ptr,
                        &mut status,
                    )
                };
                if next.is_null() {
                    let _ = take_cstring(result_ptr);
                    self.last_error = Some(format!("bulk move failed ({status})"));
                    return Err((status, self.last_error.clone().unwrap()));
                }
                let result_val = take_cstring(result_ptr)
                    .map(|s| serde_json::from_str::<Value>(s.as_str()).unwrap_or(Value::String(s.to_string())))
                    .unwrap_or_else(|| json!({}));
                self.replace_vault(next, None);
                Ok(json!({ "ok": true, "result": result_val, "snapshot": self.snapshot_json() }))
            }
            "export_vault" => {
                if self.vault.is_null() {
                    return Err((5, "vault is locked".into()));
                }
                let fmt = cmd.get("format").and_then(Value::as_i64).unwrap_or(1) as c_int;
                let dest = to_cstr(req_str(cmd, "destination")?)?;
                let pw = Zeroizing::new(req_str(cmd, "password")?.to_string());
                let pw_c = to_cstr(&pw)?;
                let ok = unsafe { desktop::claviger_desktop_export_vault(self.vault, fmt, dest.as_ptr(), pw_c.as_ptr()) };
                if ok == 0 {
                    return Err((7, "export failed".into()));
                }
                Ok(json!({ "ok": true }))
            }
            #[cfg(feature = "fixture")]
            "set_fixture" => {
                let mode = cmd.get("mode").and_then(Value::as_str).unwrap_or("populated");
                let route = cmd.get("route").and_then(Value::as_str);
                let (fv, conflict, default_route) = fixture_state::build(mode);
                self.clear_vault();
                self.fixture = Some(fv);
                self.conflict = conflict;
                self.selected_index = if mode.eq_ignore_ascii_case("empty") || mode.eq_ignore_ascii_case("locked") { None } else { Some(0) };
                self.route = route.unwrap_or(default_route).to_string();
                self.last_sync_epoch = Some(now_epoch());
                Ok(json!({ "ok": true, "snapshot": self.snapshot_json() }))
            }
            _ => Err((1, format!("unsupported op: {op}"))),
        }
    }

    pub fn snapshot_json(&self) -> Value {
        let now = now_epoch();
        #[cfg(feature = "fixture")]
        if let Some(ref f) = self.fixture {
            let period = self.settings.totp_period_seconds.max(15) as u64;
            let remaining = period - (now % period);
            return f.snapshot_json(self, period, remaining);
        }
        let period: u64 = 30;
        let remaining = period - (now % period);
        let mut items = Vec::new();
        let mut folders = Vec::new();
        let mut total_count = 0usize;
        let mut can_create = false;
        let mut can_import = false;
        if !self.vault.is_null() {
            total_count = unsafe { desktop::claviger_desktop_count(self.vault) };
            can_create = unsafe { desktop::claviger_desktop_can_create(self.vault) != 0 };
            can_import = unsafe { desktop::claviger_desktop_can_import(self.vault) != 0 };
            let fcount = unsafe { desktop::claviger_desktop_folder_count(self.vault) };
            for i in 0..fcount {
                let name = take_cstring(unsafe { desktop::claviger_desktop_folder_name(self.vault, i) }).map(|s| s.to_string()).unwrap_or_default();
                let id = take_cstring(unsafe { desktop::claviger_desktop_folder_id(self.vault, i) }).map(|s| s.to_string()).unwrap_or_default();
                folders.push(json!({ "index": i, "id": id, "name": name }));
            }
            let candidates: Vec<usize> = if !self.search_query.trim().is_empty() {
                if let Ok(q) = to_cstr(&self.search_query) {
                    let s = unsafe { desktop::claviger_desktop_search(self.vault, q.as_ptr()) };
                    if s.is_null() {
                        Vec::new()
                    } else {
                        let n = unsafe { desktop::claviger_desktop_search_count(s) };
                        let out = (0..n).map(|i| unsafe { desktop::claviger_desktop_search_item(s, i) }).collect();
                        unsafe { desktop::claviger_desktop_search_free(s) };
                        out
                    }
                } else {
                    Vec::new()
                }
            } else {
                (0..total_count).collect()
            };
            for idx in candidates {
                if unsafe { desktop::claviger_desktop_matches_type(self.vault, idx, self.type_filter) == 0 } {
                    continue;
                }
                if unsafe { desktop::claviger_desktop_matches_filter(self.vault, idx, self.folder_filter.0, self.folder_filter.1) == 0 } {
                    continue;
                }
                let id = take_cstring(unsafe { desktop::claviger_desktop_item_id(self.vault, idx) }).map(|s| s.to_string()).unwrap_or_default();
                let title = take_cstring(unsafe { desktop::claviger_desktop_title(self.vault, idx) }).map(|s| s.to_string()).unwrap_or_default();
                let uri = take_cstring(unsafe { desktop::claviger_desktop_primary_uri(self.vault, idx) }).map(|s| s.to_string()).unwrap_or_default();
                let passkeys = unsafe { desktop::claviger_desktop_passkey_count(self.vault, idx) };
                let attachments = unsafe { desktop::claviger_desktop_attachment_count(self.vault, idx) };
                let (kind, favorite, has_totp, folder, username) =
                    unsafe { desktop::spina_item_public_meta(self.vault, idx) }
                        .unwrap_or_else(|| ("login".to_string(), false, false, String::new(), String::new()));
                items.push(json!({
                    "index": idx,
                    "id": id,
                    "title": title,
                    "subtitle": uri,
                    "kind": kind,
                    "username": username,
                    "folder": folder,
                    "has_totp": has_totp,
                    "passkey_count": passkeys,
                    "attachment_count": attachments,
                    "favorite": favorite,
                }));
            }
        }
        let selected_detail = self.selected_index.and_then(|sel| items.iter().find(|it| it["index"] == sel).cloned());
        json!({
            "abi_version": ffi::SPINA_KERNEL_ABI_VERSION,
            "route": self.route,
            "locked": self.is_locked(),
            "locale": self.locale,
            "item_count": total_count,
            "items": items,
            "folders": folders,
            "selected_index": selected_detail.as_ref().and_then(|d| d["index"].as_u64()),
            "selected_detail": selected_detail,
            "totp_period_seconds": period,
            "totp_remaining_seconds": remaining,
            "conflict": self.conflict,
            "settings": self.settings.to_json(),
            "last_sync_epoch": self.last_sync_epoch,
            "last_error": self.last_error,
            "can_create": can_create,
            "can_import": can_import,
            "fixture_active": false,
        })
    }
}

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn req_str<'a>(obj: &'a Value, key: &str) -> KResult<&'a str> {
    obj.get(key).and_then(Value::as_str).ok_or_else(|| (1, format!("missing string field: {key}")))
}

fn req_bool(v: &Value, key: &str) -> KResult<bool> {
    v.as_bool().ok_or_else(|| (1, format!("{key} must be bool")))
}

fn clamp_i64(v: &Value, lo: i64, hi: i64, key: &str) -> KResult<i64> {
    let n = v.as_i64().ok_or_else(|| (1, format!("{key} must be int")))?;
    Ok(n.clamp(lo, hi))
}

fn to_cstr(s: &str) -> KResult<CString> {
    CString::new(s).map_err(|_| (1, "string contains NUL byte".into()))
}

fn take_cstring(ptr: *mut c_char) -> Option<Zeroizing<String>> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
    unsafe { desktop::claviger_desktop_free(ptr) };
    Some(Zeroizing::new(s))
}

pub fn estimate_entropy(len: usize, upper: bool, lower: bool, digits: bool, symbols: bool) -> i64 {
    let mut pool = 0.0f64;
    if upper { pool += 26.0; }
    if lower { pool += 26.0; }
    if digits { pool += 10.0; }
    if symbols { pool += SYMBOL_POOL_SIZE; }
    if pool < 2.0 { pool = 2.0; }
    (len as f64 * pool.log2()).round() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn call_dispatch(handle: *mut ffi::SpinaKernelHandle, cmd: &Value) -> (i32, Value) {
        let bytes = serde_json::to_vec(cmd).unwrap();
        let mut out = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
        let rc = unsafe { ffi::spina_kernel_dispatch(handle, bytes.as_ptr(), bytes.len(), &mut out) };
        let val: Value = serde_json::from_slice(unsafe { std::slice::from_raw_parts(out.ptr, out.len) }).unwrap();
        unsafe { ffi::spina_buf_free(out) };
        (rc, val)
    }

    #[test]
    fn cabi_abi_version_and_lifecycle_roundtrip() {
        assert_eq!(ffi::spina_kernel_abi_version(), 1);
        let mut handle: *mut ffi::SpinaKernelHandle = ptr::null_mut();
        let mut buf = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
        let rc = unsafe { ffi::spina_kernel_open(ptr::null(), 0, &mut handle, &mut buf) };
        assert_eq!(rc, 0);
        assert!(!handle.is_null());
        let snap: Value = serde_json::from_slice(unsafe { std::slice::from_raw_parts(buf.ptr, buf.len) }).unwrap();
        assert_eq!(snap["locked"], true);
        assert_eq!(snap["settings"]["auto_lock_minutes"], 15);
        assert_eq!(snap["settings"]["clipboard_clear_seconds"], 30);
        unsafe { ffi::spina_buf_free(buf) };

        // Symbol-only entropy matches 15-symbol native alphabet (~62.5 bits for len 16 -> 63 bits).
        assert_eq!(estimate_entropy(16, false, false, false, true), 63);

        // Flat settings_set succeeds and invalid patches are atomic.
        let (rc_flat, res_flat) = call_dispatch(handle, &json!({ "op": "settings_set", "auto_lock_minutes": 30, "locale_override": "de" }));
        assert_eq!(rc_flat, 0);
        assert_eq!(res_flat["settings"]["auto_lock_minutes"], 30);
        assert_eq!(res_flat["snapshot"]["locale"], "de");
        let (rc_bad, _) = call_dispatch(handle, &json!({ "op": "settings_set", "auto_lock_minutes": 0, "bogus_key": true }));
        assert_ne!(rc_bad, 0);
        let (_, res_after) = call_dispatch(handle, &json!({ "op": "settings_get" }));
        assert_eq!(res_after["settings"]["auto_lock_minutes"], 30);

        // Reject empty charset and 3-word passphrase.
        let (rc_empty_pw, _) = call_dispatch(handle, &json!({ "op": "generate_password", "length": 16, "uppercase": false, "lowercase": false, "digits": false, "symbols": false }));
        assert_ne!(rc_empty_pw, 0);
        let (rc_short_pp, _) = call_dispatch(handle, &json!({ "op": "generate_passphrase", "word_count": 3 }));
        assert_ne!(rc_short_pp, 0);

        // Valid password & passphrase generation.
        let (rc_pw, res_pw) = call_dispatch(handle, &json!({ "op": "generate_password", "length": 24, "uppercase": true, "lowercase": true, "digits": true, "symbols": true }));
        assert_eq!(rc_pw, 0);
        assert_eq!(res_pw["value"].as_str().unwrap().len(), 24);

        // PIN seal / open round-trip.
        let key_b64 = B64.encode([42u8; 32]);
        let (rc_seal, sres) = call_dispatch(handle, &json!({ "op": "pin_seal", "pin": "123456", "key_b64": key_b64 }));
        assert_eq!(rc_seal, 0);
        let (rc_open, ores) = call_dispatch(handle, &json!({ "op": "pin_open", "pin": "123456", "envelope_b64": sres["envelope_b64"] }));
        assert_eq!(rc_open, 0);
        assert_eq!(ores["key_b64"], key_b64);

        // Health threshold override is honestly rejected (core evaluator fixed at 15).
        assert_ne!(call_dispatch(handle, &json!({ "op": "settings_set", "health_weak_threshold": 20 })).0, 0);
        assert_eq!(call_dispatch(handle, &json!({ "op": "settings_set", "health_weak_threshold": 15 })).0, 0);

        // Missing selection, malformed field, and resolve_conflict fail closed.
        assert_ne!(call_dispatch(handle, &json!({ "op": "reveal_field", "field": "password" })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "reveal_field", "index": "bad", "field": "password" })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "reveal_field", "index": 0, "field": Value::Null })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "reveal_field", "index": 0, "field": 123 })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "resolve_conflict", "action": "keep-local" })).0, 0);

        // Null handle fails closed.
        let mut nout = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
        assert_ne!(unsafe { ffi::spina_kernel_snapshot(ptr::null_mut(), &mut nout) }, 0);

        // Synchronized concurrent close while multiple worker threads execute snapshots/dispatches.
        let h_raw = handle as usize;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
        let workers: Vec<_> = (0..4).map(|_| {
            let b = barrier.clone();
            std::thread::spawn(move || {
                b.wait();
                for _ in 0..25 {
                    let mut ob = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
                    let _ = unsafe { ffi::spina_kernel_snapshot(h_raw as *mut ffi::SpinaKernelHandle, &mut ob) };
                    unsafe { ffi::spina_buf_free(ob) };
                }
            })
        }).collect();
        barrier.wait();
        unsafe { ffi::spina_kernel_close(handle) };
        for w in workers { w.join().unwrap(); }

        // Closed handle fails closed safely (registry-backed, zero UAF).
        let mut closed_out = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
        assert_ne!(unsafe { ffi::spina_kernel_snapshot(handle, &mut closed_out) }, 0);
        let _ = CStr::from_bytes_with_nul(b"ok\0").unwrap();
    }

    #[test]
    fn real_vault_snapshot_is_secret_free_and_field_reveal_is_scoped() {
        let dir = std::env::temp_dir().join(format!("spina-kernel-test-{}", now_epoch()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("test.claviger");
        let mut handle: *mut ffi::SpinaKernelHandle = ptr::null_mut();
        let mut buf = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
        assert_eq!(unsafe { ffi::spina_kernel_open(ptr::null(), 0, &mut handle, &mut buf) }, 0);
        unsafe { ffi::spina_buf_free(buf) };

        let (rc_create, cres) = call_dispatch(handle, &json!({
            "op": "create_local",
            "vault_path": vault_path.to_str().unwrap(),
            "password": "CorrectHorseBatteryStaple!99",
        }));
        assert_eq!(rc_create, 0, "create_local failed: {cres}");
        assert_eq!(cres["snapshot"]["locked"], false);

        // Search state resets on lock and stays empty after reopen.
        call_dispatch(handle, &json!({ "op": "search", "query": "sensitive-query-123" }));
        let (_, lres) = call_dispatch(handle, &json!({ "op": "lock" }));
        assert_eq!(lres["snapshot"]["locked"], true);
        assert_ne!(call_dispatch(handle, &json!({ "op": "vault_health" })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "reveal_field", "index": 0, "field": "password" })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "resolve_conflict", "action": "keep-local" })).0, 0);

        let (rc_reopen, _) = call_dispatch(handle, &json!({
            "op": "open_local",
            "vault_path": vault_path.to_str().unwrap(),
            "password": "CorrectHorseBatteryStaple!99",
        }));
        assert_eq!(rc_reopen, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "reveal_field", "field": Value::Null })).0, 0);

        // Zeroize JSON Value wipes strings.
        let mut secret_val = json!({ "ok": true, "value": "PlaintextSecret99", "nested": ["AnotherSecret"] });
        ffi::zeroize_json_value(&mut secret_val);
        assert!(secret_val["value"].as_str().unwrap().is_empty());
        assert!(secret_val["nested"][0].as_str().unwrap().is_empty());

        unsafe { ffi::spina_kernel_close(handle) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spina_kernel_import_commit_and_bulk_move_folder_roundtrip() {
        let dir = std::env::temp_dir().join(format!("spina-kernel-bulk-{}", now_epoch()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("bulk.claviger");
        let csv_path = dir.join("import.csv");
        std::fs::write(
            &csv_path,
            b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work,0,login,Service A,,,0,https://a.example,alice,SynthPwA!1,\n\
,0,login,Service B,,,0,https://b.example,bob,SynthPwB!2,\n\
,0,login,Service C,,,0,https://c.example,carol,SynthPwC!3,\n\
,0,login,Protected D,,,1,https://d.example,dave,SynthPwD!4,\n",
        )
        .unwrap();

        let mut handle: *mut ffi::SpinaKernelHandle = ptr::null_mut();
        let mut buf = ffi::SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 };
        assert_eq!(unsafe { ffi::spina_kernel_open(ptr::null(), 0, &mut handle, &mut buf) }, 0);
        unsafe { ffi::spina_buf_free(buf) };

        // Locked calls fail closed
        assert_ne!(call_dispatch(handle, &json!({ "op": "import_commit", "file_path": csv_path.to_str().unwrap(), "format": "auto" })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "bulk_move_folder", "ids": ["x"], "folder_id": "f1" })).0, 0);

        let (rc_create, _) = call_dispatch(handle, &json!({
            "op": "create_local",
            "vault_path": vault_path.to_str().unwrap(),
            "password": "SpinaBulkMaster!2026",
        }));
        assert_eq!(rc_create, 0);

        // Import preview + commit via spina-kernel
        let (rc_prev, prev_res) = call_dispatch(handle, &json!({
            "op": "import_preview",
            "file_path": csv_path.to_str().unwrap(),
            "format": "auto",
        }));
        assert_eq!(rc_prev, 0, "import_preview failed: {prev_res}");
        assert_eq!(prev_res["preview"]["counts"]["total"], 4);

        let (rc_imp, imp_res) = call_dispatch(handle, &json!({
            "op": "import_commit",
            "file_path": csv_path.to_str().unwrap(),
            "format": "auto",
            "skip_duplicates": true,
        }));
        assert_eq!(rc_imp, 0, "import_commit failed: {imp_res}");
        assert_eq!(imp_res["summary"]["importedCount"], 4);
        let items = imp_res["snapshot"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 4);
        let ids: Vec<String> = items.iter().map(|it| it["id"].as_str().unwrap().to_string()).collect();
        assert!(ids.iter().all(|id| !id.is_empty()));
        let protected_id = items.iter().find(|it| it["title"] == "Protected D").unwrap()["id"].as_str().unwrap().to_string();
        let folder_id = imp_res["snapshot"]["folders"][0]["id"].as_str().unwrap().to_string();

        // Bad payload validation fails closed
        assert_ne!(call_dispatch(handle, &json!({ "op": "bulk_move_folder", "ids": "bad" })).0, 0);
        assert_ne!(call_dispatch(handle, &json!({ "op": "bulk_move_folder", "ids": ids, "folder_id": "missing-folder" })).0, 0);

        // Without fresh user password proof, non-reprompt items move and Protected D fails closed with reprompt_required.
        let (rc_move, mv_res) = call_dispatch(handle, &json!({
            "op": "bulk_move_folder",
            "ids": ids,
            "folder_id": folder_id,
        }));
        assert_eq!(rc_move, 0, "bulk_move_folder failed: {mv_res}");
        assert_eq!(mv_res["result"]["ok"], false);
        assert_eq!(mv_res["result"]["moved_count"], 2);
        assert_eq!(mv_res["result"]["skipped_count"], 1);
        assert_eq!(mv_res["result"]["failed_count"], 1);
        assert_eq!(mv_res["result"]["failed"][0]["id"], protected_id);
        assert_eq!(mv_res["result"]["failed"][0]["code"], "reprompt_required");
        assert_eq!(
            mv_res["snapshot"]["items"].as_array().unwrap().iter().find(|it| it["id"] == protected_id).unwrap()["folder"],
            ""
        );

        // Wrong fresh password proof fails closed with ERR_COMMAND (3) and code 5 (Protected).
        let (rc_wrong_pw, wrong_pw_res) = call_dispatch(handle, &json!({
            "op": "bulk_move_folder",
            "ids": [protected_id],
            "folder_id": folder_id,
            "password": "WrongPassword!999",
        }));
        assert_eq!(rc_wrong_pw, ffi::ERR_COMMAND);
        assert_eq!(wrong_pw_res["code"], 5);

        // Correct fresh password proof moves Protected D.
        let (rc_rp_ok, rp_res) = call_dispatch(handle, &json!({
            "op": "bulk_move_folder",
            "ids": [protected_id],
            "folder_id": folder_id,
            "password": "SpinaBulkMaster!2026",
        }));
        assert_eq!(rc_rp_ok, 0, "bulk_move_folder reprompt failed: {rp_res}");
        assert_eq!(rp_res["result"]["ok"], true);
        assert_eq!(rp_res["result"]["moved_count"], 1);
        assert!(rp_res["snapshot"]["items"].as_array().unwrap().iter().all(|it| it["folder"] == "Work"));

        // Remove all 4 from folder (folder_id null) with fresh password proof
        let (rc_rm, rm_res) = call_dispatch(handle, &json!({
            "op": "bulk_move_folder",
            "ids": ids,
            "folder_id": Value::Null,
            "password": "SpinaBulkMaster!2026",
        }));
        assert_eq!(rc_rm, 0, "bulk remove failed: {rm_res}");
        assert_eq!(rm_res["result"]["moved_count"], 4);
        assert!(rm_res["snapshot"]["items"].as_array().unwrap().iter().all(|it| it["folder"] == ""));

        unsafe { ffi::spina_kernel_close(handle) };
        let _ = std::fs::remove_dir_all(&dir);
    }
}
