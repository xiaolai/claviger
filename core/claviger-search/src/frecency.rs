//! Personal frecency & query-prefix affinity store.
//!
//! Compact, serializable state intended to live in unlocked RAM (or sealed inside
//! existing encrypted `VaultStorage` — NEVER written to plaintext disk or preferences).
//!
//! Scoring formula:
//! - Base frecency uses exponential decay `exp(-0.07 * days_elapsed)` (~10-day half-life),
//!   contributing up to `+200`.
//! - Query-prefix affinity tracks which item Caesar repeatedly picks for a given query prefix
//!   (e.g. `"gh"` -> GitHub Work, `"zgyh"` -> 中国银行), contributing up to `+250`.
//! - Combined boost is capped at `+450`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::normalize::normalize_simple;

const DECAY_LAMBDA_PER_DAY: f64 = 0.07;
const SECS_PER_DAY: f64 = 86_400.0;
const MAX_BASE_BOOST: f64 = 200.0;
const MAX_AFFINITY_BOOST: f64 = 250.0;
const MAX_TOTAL_BOOST: i32 = 450;
const MAX_QUERY_BUCKETS: usize = 256;
const MAX_ITEMS_PER_QUERY: usize = 6;

#[derive(Debug, Clone, Serialize, Deserialize, Default, Zeroize)]
pub struct FrecencyEntry {
    /// Decayed accumulated selection weight at `last_used_epoch_secs`.
    pub score: f64,
    pub last_used_epoch_secs: u64,
    pub use_count: u32,
}

impl FrecencyEntry {
    fn decayed_at(&self, now_epoch_secs: u64) -> f64 {
        if self.score <= 0.0 {
            return 0.0;
        }
        if now_epoch_secs <= self.last_used_epoch_secs || now_epoch_secs == 0 {
            return self.score;
        }
        let days = (now_epoch_secs - self.last_used_epoch_secs) as f64 / SECS_PER_DAY;
        self.score * (-DECAY_LAMBDA_PER_DAY * days).exp()
    }

    fn record(&mut self, now_epoch_secs: u64, weight: f64) {
        let decayed = self.decayed_at(now_epoch_secs);
        self.score = (decayed + weight).min(50.0);
        if now_epoch_secs > self.last_used_epoch_secs {
            self.last_used_epoch_secs = now_epoch_secs;
        }
        self.use_count = self.use_count.saturating_add(1);
    }
}

/// Serializable, encrypted-vault-ready frecency and query-affinity store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrecencyStore {
    pub version: u8,
    /// `item_id -> FrecencyEntry`
    pub items: HashMap<String, FrecencyEntry>,
    /// `normalized_query_prefix -> (item_id -> FrecencyEntry)`
    pub query_affinity: HashMap<String, HashMap<String, FrecencyEntry>>,
}

impl FrecencyStore {
    pub fn new() -> Self {
        Self {
            version: 1,
            items: HashMap::new(),
            query_affinity: HashMap::new(),
        }
    }

    /// Records that the user selected `item_id` after typing `query` at `now_epoch_secs`.
    pub fn record_selection(&mut self, item_id: &str, query: &str, now_epoch_secs: u64) {
        if item_id.is_empty() {
            return;
        }
        self.items
            .entry(item_id.to_owned())
            .or_default()
            .record(now_epoch_secs, 1.0);

        let q = normalize_simple(query.trim());
        if !q.is_empty() && q.chars().count() <= 32 {
            // Record full query and prefix (len >= 2) for rapid repeat recall
            let mut keys = vec![q.clone()];
            let chars: Vec<char> = q.chars().collect();
            if chars.len() >= 3 {
                let prefix2: String = chars[..2].iter().collect();
                keys.push(prefix2);
            }
            if chars.len() >= 5 {
                let prefix4: String = chars[..4].iter().collect();
                keys.push(prefix4);
            }

            for (idx, key) in keys.into_iter().enumerate() {
                let weight = if idx == 0 { 1.0 } else { 0.55 };
                let bucket = self.query_affinity.entry(key).or_default();
                bucket
                    .entry(item_id.to_owned())
                    .or_default()
                    .record(now_epoch_secs, weight);

                // Bound per-query fanout
                if bucket.len() > MAX_ITEMS_PER_QUERY {
                    if let Some(min_key) = bucket
                        .iter()
                        .min_by(|a, b| {
                            a.1.decayed_at(now_epoch_secs)
                                .total_cmp(&b.1.decayed_at(now_epoch_secs))
                        })
                        .map(|(k, _)| k.clone())
                    {
                        bucket.remove(&min_key);
                    }
                }
            }

            // Bound total query buckets to keep encrypted blob compact
            if self.query_affinity.len() > MAX_QUERY_BUCKETS {
                if let Some(oldest_key) = self
                    .query_affinity
                    .iter()
                    .min_by_key(|(_, m)| {
                        m.values()
                            .map(|e| e.last_used_epoch_secs)
                            .max()
                            .unwrap_or(0)
                    })
                    .map(|(k, _)| k.clone())
                {
                    self.query_affinity.remove(&oldest_key);
                }
            }
        }
    }

    /// Returns the last-used timestamp in epoch milliseconds recorded for `item_id` (or `0`).
    pub fn last_used_ms_for(&self, item_id: &str) -> u64 {
        self.items
            .get(item_id)
            .map(|e| e.last_used_epoch_secs.saturating_mul(1000))
            .unwrap_or(0)
    }

    /// Computes the combined frecency + query-affinity score boost (`0..=450`) for `item_id`.
    pub fn boost_for(&self, item_id: &str, query_norm: &str, now_epoch_secs: u64) -> i32 {
        let base_raw = self
            .items
            .get(item_id)
            .map(|e| e.decayed_at(now_epoch_secs))
            .unwrap_or(0.0);
        // Smoothly saturate toward MAX_BASE_BOOST using `1 - exp(-0.45 * raw)`
        let base_boost = if base_raw > 0.0 {
            MAX_BASE_BOOST * (1.0 - (-0.45 * base_raw).exp())
        } else {
            0.0
        };

        let affinity_raw = if !query_norm.is_empty() {
            let exact = self
                .query_affinity
                .get(query_norm)
                .and_then(|m| m.get(item_id))
                .map(|e| e.decayed_at(now_epoch_secs))
                .unwrap_or(0.0);
            if exact > 0.0 {
                exact
            } else {
                // Check prefix match in affinity table
                let mut best = 0.0f64;
                for (q_key, map) in &self.query_affinity {
                    if q_key.starts_with(query_norm) || query_norm.starts_with(q_key.as_str()) {
                        if let Some(e) = map.get(item_id) {
                            let val = e.decayed_at(now_epoch_secs) * 0.7;
                            if val > best {
                                best = val;
                            }
                        }
                    }
                }
                best
            }
        } else {
            0.0
        };

        let affinity_boost = if affinity_raw > 0.0 {
            MAX_AFFINITY_BOOST * (1.0 - (-0.65 * affinity_raw).exp())
        } else {
            0.0
        };

        ((base_boost + affinity_boost).round() as i32).clamp(0, MAX_TOTAL_BOOST)
    }

    /// Removes all entries for a deleted item.
    pub fn remove_item(&mut self, item_id: &str) {
        self.items.remove(item_id);
        for map in self.query_affinity.values_mut() {
            map.remove(item_id);
        }
        self.query_affinity.retain(|_, m| !m.is_empty());
    }

    /// Serializes to compact JSON bytes for sealing inside encrypted `VaultStorage`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Deserializes from decrypted `VaultStorage` JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    /// Explicitly zeroes and clears all frecency & query history in RAM.
    pub fn clear_and_zeroize(&mut self) {
        for (mut k, mut v) in self.items.drain() {
            k.zeroize();
            v.zeroize();
        }
        for (mut qk, mut bucket) in self.query_affinity.drain() {
            qk.zeroize();
            for (mut ik, mut v) in bucket.drain() {
                ik.zeroize();
                v.zeroize();
            }
        }
    }
}

impl Drop for FrecencyStore {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}
