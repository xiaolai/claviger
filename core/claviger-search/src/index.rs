//! RAM-only, zeroizing OmniSearch v2 index engine.
//!
//! Zero disk I/O, zero `unsafe`, explicit zeroization on `clear_and_zeroize()`, `lock()`, and `Drop`.

use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet},
    hash::{BuildHasher, Hash, Hasher},
};

use zeroize::{Zeroize, Zeroizing};

use crate::{
    frecency::FrecencyStore,
    fuzzy::{
        bounded_osa, extract_boundary_initials, match_acronym_or_subsequence, match_pinyin_spans,
        max_fuzzy_distance, AcronymMatchKind, PinyinMatchKind,
    },
    model::{
        HighlightRange, LifecycleState, MatchField, MatchReason, RawVaultItem, ScopeBuckets,
        SearchContext, SearchDoc, SearchHit, SearchRequest, SearchResponse, SearchScope,
    },
    normalize::{
        char_bitmask, collect_multilingual_tokens, collect_pinyin_index_tokens,
        extract_hanzi_from_mapped, extract_hanzi_info, find_substring_ranges,
        merge_highlight_ranges, normalize_simple, normalize_with_spans, tokenize_ascii_fast,
        tokenize_mapped, HanziCharInfo,
    },
    pinyin_data::is_cjk,
    query::{suggest_autocomplete, ExplicitLifecycle, FieldFilter, HasFilter, IsFilter, QueryAst, QueryTerm},
    redaction::{build_search_doc, sanitize_search_doc},
    url_alias::{
        alias_group_ids_for, bundle_id_tokens, extract_etld1_str, parse_uri,
        push_alias_group_ids_norm, ParsedUri,
    },
};

/// Fast, deterministic, zero-`unsafe` FxHasher for internal RAM vocab maps.
#[derive(Default, Clone)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517cc1b727220a95;
        let mut h = self.0;
        for &b in bytes {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
        }
        self.0 = h;
    }
}

#[derive(Default, Clone)]
struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;
    #[inline]
    fn build_hasher(&self) -> FxHasher {
        FxHasher(0)
    }
}

type FxMap<K, V> = HashMap<K, V, FxBuildHasher>;
type FxSet<T> = HashSet<T, FxBuildHasher>;

/// Zeroizing string key implementing `Hash`, `Eq`, and `Borrow<str>` so RAM hash maps
/// support zero-allocation `&str` lookups while scrubbing keys on drop.
#[derive(Clone, Debug)]
struct ZKey(Zeroizing<String>);

impl ZKey {
    #[inline]
    fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    #[inline]
    fn from_zeroizing(z: Zeroizing<String>) -> Self {
        Self(z)
    }

    #[inline]
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq for ZKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for ZKey {}

impl Hash for ZKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl Borrow<str> for ZKey {
    #[inline]
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl Zeroize for ZKey {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone)]
struct VocabEntry {
    token: ZKey,
    slots: Vec<u32>,
    char_len: u16,
    mask: u32,
    is_primary_field: bool,
}

impl Zeroize for VocabEntry {
    fn zeroize(&mut self) {
        self.token.zeroize();
        self.slots.clear();
        self.char_len = 0;
        self.mask = 0;
        self.is_primary_field = false;
    }
}

struct TitleMeta {
    slot: u32,
    mask: u32,
    len: u16,
}

struct IndexedDoc {
    doc: SearchDoc,
    title_norm: Zeroizing<String>,
    title_tokens: Vec<Zeroizing<String>>,
    title_initials: Zeroizing<String>,
    title_hanzi: Vec<HanziCharInfo>,
    title_mask: u32,
    subtitle_norm: Zeroizing<String>,
    username_norm: Option<Zeroizing<String>>,
    parsed_uris: Vec<ParsedUri>,
    alias_groups: Vec<u16>,
    folder_norm: Option<Zeroizing<String>>,
    collections_norm: Vec<Zeroizing<String>>,
    vault_norm: Option<Zeroizing<String>>,
    tags_norm: Vec<Zeroizing<String>>,
    template_norm: Option<Zeroizing<String>>,
    card_brand_norm: Option<Zeroizing<String>>,
    card_holder_norm: Option<Zeroizing<String>>,
    card_last4_norm: Option<Zeroizing<String>>,
    identity_norm: Vec<Zeroizing<String>>,
    passkey_norm: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    ssh_pub_norm: Option<Zeroizing<String>>,
    ssh_fp_norm: Option<Zeroizing<String>>,
    custom_fields_norm: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    hidden_labels_norm: Vec<Zeroizing<String>>,
    attachments_norm: Vec<Zeroizing<String>>,
    notes_norm: Option<Zeroizing<String>>,
}

impl IndexedDoc {
    fn clear_and_zeroize(&mut self) {
        self.doc.zeroize();
        self.title_norm.zeroize();
        for t in &mut self.title_tokens {
            t.zeroize();
        }
        self.title_tokens.clear();
        self.title_initials.zeroize();
        self.title_hanzi.clear();
        self.subtitle_norm.zeroize();
        if let Some(ref mut u) = self.username_norm {
            u.zeroize();
        }
        for uri in &mut self.parsed_uris {
            uri.raw_display.zeroize();
            uri.host.zeroize();
            uri.etld1.zeroize();
            for s in &mut uri.subdomain_tokens {
                s.zeroize();
            }
            for p in &mut uri.path_tokens {
                p.zeroize();
            }
        }
        self.parsed_uris.clear();
        self.alias_groups.clear();
        if let Some(ref mut f) = self.folder_norm {
            f.zeroize();
        }
        for c in &mut self.collections_norm {
            c.zeroize();
        }
        if let Some(ref mut v) = self.vault_norm {
            v.zeroize();
        }
        for t in &mut self.tags_norm {
            t.zeroize();
        }
        if let Some(ref mut t) = self.template_norm {
            t.zeroize();
        }
        if let Some(ref mut b) = self.card_brand_norm {
            b.zeroize();
        }
        if let Some(ref mut h) = self.card_holder_norm {
            h.zeroize();
        }
        if let Some(ref mut l) = self.card_last4_norm {
            l.zeroize();
        }
        for i in &mut self.identity_norm {
            i.zeroize();
        }
        for (rp, un) in &mut self.passkey_norm {
            rp.zeroize();
            un.zeroize();
        }
        if let Some(ref mut s) = self.ssh_pub_norm {
            s.zeroize();
        }
        if let Some(ref mut s) = self.ssh_fp_norm {
            s.zeroize();
        }
        for (l, v) in &mut self.custom_fields_norm {
            l.zeroize();
            v.zeroize();
        }
        for l in &mut self.hidden_labels_norm {
            l.zeroize();
        }
        for a in &mut self.attachments_norm {
            a.zeroize();
        }
        if let Some(ref mut n) = self.notes_norm {
            n.zeroize();
        }
    }
}

impl Drop for IndexedDoc {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

/// Unified, RAM-only, zeroizing OmniSearch v2 engine.
pub struct SearchIndex {
    slots: Vec<Option<IndexedDoc>>,
    id_to_slot: FxMap<ZKey, u32>,
    /// Pending postings from incremental `upsert_doc` calls waiting to merge into `sorted_vocab`.
    pending_postings: FxMap<ZKey, (Vec<u32>, bool)>,
    alias_postings: FxMap<u16, Vec<u32>>,
    sorted_vocab: Vec<VocabEntry>,
    title_metas: Vec<TitleMeta>,
    vocab_dirty: bool,
    known_folders: Vec<String>,
    known_collections: Vec<String>,
    known_vaults: Vec<String>,
    known_tags: Vec<String>,
    metadata_dirty: bool,
    frecency: FrecencyStore,
}

impl Default for SearchIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl SearchIndex {
    /// Creates an empty RAM-only search index.
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            id_to_slot: FxMap::default(),
            pending_postings: FxMap::default(),
            alias_postings: FxMap::default(),
            sorted_vocab: Vec::new(),
            title_metas: Vec::new(),
            vocab_dirty: false,
            known_folders: Vec::new(),
            known_collections: Vec::new(),
            known_vaults: Vec::new(),
            known_tags: Vec::new(),
            metadata_dirty: false,
            frecency: FrecencyStore::new(),
        }
    }

    /// Number of currently live indexed documents.
    pub fn len(&self) -> usize {
        self.id_to_slot.len()
    }

    /// Returns true if zero documents are indexed.
    pub fn is_empty(&self) -> bool {
        self.id_to_slot.is_empty()
    }

    /// Provides mutable access to the local [`FrecencyStore`] (for recording selections
    /// or restoring from decrypted `VaultStorage`).
    pub fn frecency_mut(&mut self) -> &mut FrecencyStore {
        &mut self.frecency
    }

    /// Provides read access to the [`FrecencyStore`] (for serializing into encrypted `VaultStorage`).
    pub fn frecency(&self) -> &FrecencyStore {
        &self.frecency
    }

    /// Replaces the frecency store (e.g. after decrypting sealed frecency state on unlock).
    pub fn set_frecency(&mut self, store: FrecencyStore) {
        self.frecency.clear_and_zeroize();
        self.frecency = store;
    }

    /// Records a user item selection for frecency & query-prefix affinity boosting.
    pub fn record_selection(&mut self, item_id: &str, query: &str, now_epoch_secs: u64) {
        self.frecency
            .record_selection(item_id, query, now_epoch_secs);
    }

    /// Convenience helper: builds a strictly redacted [`SearchDoc`] from [`RawVaultItem`]
    /// and upserts it into the RAM index.
    pub fn upsert_raw(&mut self, raw: &RawVaultItem) {
        let doc = build_search_doc(raw);
        self.upsert_doc(doc);
    }

    /// Rebuilds the entire index from raw decrypted vault items (strictly redacting every item).
    pub fn rebuild_raw(&mut self, items: &[RawVaultItem]) {
        let docs: Vec<SearchDoc> = items.iter().map(build_search_doc).collect();
        self.rebuild(docs);
    }

    /// Rebuilds the entire RAM index cleanly from a batch of [`SearchDoc`] items.
    /// Zeroizes any previous state before indexing.
    pub fn rebuild(&mut self, docs: Vec<SearchDoc>) {
        // Keep frecency across vault sync rebuilds; zeroize document slabs only.
        self.clear_index_only();

        let n = docs.len();
        self.slots = Vec::with_capacity(n);
        self.id_to_slot = FxMap::with_capacity_and_hasher(n, FxBuildHasher);
        let mut build_postings: FxMap<ZKey, (Vec<u32>, bool)> =
            FxMap::with_capacity_and_hasher(n * 2, FxBuildHasher);
        self.alias_postings = FxMap::with_capacity_and_hasher(64, FxBuildHasher);
        self.title_metas = Vec::with_capacity(n);

        let mut ascii_buf = String::with_capacity(64);
        let mut py_scratch: Vec<String> = Vec::with_capacity(32);

        for raw_doc in docs {
            let doc = sanitize_search_doc(raw_doc);
            if doc.id.is_empty() {
                continue;
            }
            if let Some(&existing_slot) = self.id_to_slot.get(doc.id.as_str()) {
                if let Some(mut old) = self.slots[existing_slot as usize].take() {
                    old.clear_and_zeroize();
                }
                let indexed = build_indexed_doc(
                    doc,
                    existing_slot,
                    &mut build_postings,
                    &mut self.alias_postings,
                    &mut ascii_buf,
                    &mut py_scratch,
                );
                self.slots[existing_slot as usize] = Some(indexed);
                continue;
            }

            let slot = self.slots.len() as u32;
            let id_key = ZKey::from_zeroizing(doc.id.clone());
            let indexed = build_indexed_doc(
                doc,
                slot,
                &mut build_postings,
                &mut self.alias_postings,
                &mut ascii_buf,
                &mut py_scratch,
            );
            self.title_metas.push(TitleMeta {
                slot,
                mask: indexed.title_mask,
                len: indexed.title_norm.len().min(u16::MAX as usize) as u16,
            });
            self.id_to_slot.insert(id_key, slot);
            self.slots.push(Some(indexed));
        }

        // Move postings straight into `sorted_vocab` with zero string cloning!
        self.sorted_vocab = Vec::with_capacity(build_postings.len());
        for (tok, (slots, is_primary_field)) in build_postings {
            let char_len = if tok.as_str().is_ascii() {
                tok.as_str().len()
            } else {
                tok.as_str().chars().count()
            }
            .min(u16::MAX as usize) as u16;
            let mask = char_bitmask(tok.as_str());
            self.sorted_vocab.push(VocabEntry {
                token: tok,
                slots,
                char_len,
                mask,
                is_primary_field,
            });
        }
        self.sorted_vocab
            .sort_unstable_by(|a, b| a.token.as_str().cmp(b.token.as_str()));
        self.vocab_dirty = false;
        self.metadata_dirty = true;
    }

    /// Incrementally inserts or updates a single document in RAM.
    pub fn upsert_doc(&mut self, raw_doc: SearchDoc) {
        let doc = sanitize_search_doc(raw_doc);
        if doc.id.is_empty() {
            return;
        }
        let mut ascii_buf = String::with_capacity(64);
        let mut py_scratch = Vec::with_capacity(16);

        if let Some(&old_slot) = self.id_to_slot.get(doc.id.as_str()) {
            // Tombstone old slot and allocate fresh slot so stale postings are automatically skipped
            if let Some(mut old) = self.slots[old_slot as usize].take() {
                old.clear_and_zeroize();
            }
        }

        let slot = self.slots.len() as u32;
        let id_key = ZKey::from_zeroizing(doc.id.clone());
        let indexed = build_indexed_doc(
            doc,
            slot,
            &mut self.pending_postings,
            &mut self.alias_postings,
            &mut ascii_buf,
            &mut py_scratch,
        );
        self.title_metas.push(TitleMeta {
            slot,
            mask: indexed.title_mask,
            len: indexed.title_norm.len().min(u16::MAX as usize) as u16,
        });
        self.id_to_slot.insert(id_key, slot);
        self.slots.push(Some(indexed));
        self.vocab_dirty = true;
        self.metadata_dirty = true;
    }

    /// Incrementally removes a document by ID and zeroizes its RAM slot immediately.
    pub fn remove_doc(&mut self, id: &str) -> bool {
        if let Some(slot) = self.id_to_slot.remove(id) {
            if let Some(mut old) = self.slots[slot as usize].take() {
                old.clear_and_zeroize();
            }
            self.metadata_dirty = true;
            true
        } else {
            false
        }
    }

    /// Explicitly zeroizes and drops ALL indexed documents, postings, vocabulary, and frecency state.
    pub fn clear_and_zeroize(&mut self) {
        self.clear_index_only();
        self.frecency.clear_and_zeroize();
    }

    /// Vault-lock alias for [`Self::clear_and_zeroize`].
    pub fn lock(&mut self) {
        self.clear_and_zeroize();
    }

    fn clear_index_only(&mut self) {
        for slot in &mut self.slots {
            if let Some(mut doc) = slot.take() {
                doc.clear_and_zeroize();
            }
        }
        self.slots.clear();
        for (mut k, _) in self.id_to_slot.drain() {
            k.zeroize();
        }
        for (mut k, (mut v, _)) in self.pending_postings.drain() {
            k.zeroize();
            v.clear();
        }
        self.alias_postings.clear();
        for entry in &mut self.sorted_vocab {
            entry.zeroize();
        }
        self.sorted_vocab.clear();
        self.title_metas.clear();
        for s in &mut self.known_folders {
            s.zeroize();
        }
        self.known_folders.clear();
        for s in &mut self.known_collections {
            s.zeroize();
        }
        self.known_collections.clear();
        for s in &mut self.known_vaults {
            s.zeroize();
        }
        self.known_vaults.clear();
        for s in &mut self.known_tags {
            s.zeroize();
        }
        self.known_tags.clear();
        self.vocab_dirty = false;
        self.metadata_dirty = false;
    }

    fn ensure_vocab(&mut self) {
        if !self.vocab_dirty {
            return;
        }
        if self.pending_postings.is_empty() {
            self.vocab_dirty = false;
            return;
        }
        let mut added_new = false;
        for (tok, (slots, is_primary)) in self.pending_postings.drain() {
            if let Ok(idx) = self
                .sorted_vocab
                .binary_search_by(|e| e.token.as_str().cmp(tok.as_str()))
            {
                let entry = &mut self.sorted_vocab[idx];
                entry.is_primary_field |= is_primary;
                for s in slots {
                    if entry.slots.last().copied() != Some(s) {
                        entry.slots.push(s);
                    }
                }
            } else {
                let char_len = if tok.as_str().is_ascii() {
                    tok.as_str().len()
                } else {
                    tok.as_str().chars().count()
                }
                .min(u16::MAX as usize) as u16;
                let mask = char_bitmask(tok.as_str());
                self.sorted_vocab.push(VocabEntry {
                    token: tok,
                    slots,
                    char_len,
                    mask,
                    is_primary_field: is_primary,
                });
                added_new = true;
            }
        }
        if added_new {
            self.sorted_vocab
                .sort_unstable_by(|a, b| a.token.as_str().cmp(b.token.as_str()));
        }
        self.vocab_dirty = false;
    }

    fn ensure_metadata(&mut self) {
        if !self.metadata_dirty {
            return;
        }
        let mut folders = HashSet::new();
        let mut cols = HashSet::new();
        let mut vaults = HashSet::new();
        let mut tags = HashSet::new();
        for doc in self.slots.iter().flatten() {
            if let Some(ref f) = doc.doc.folder_name {
                folders.insert(f.as_str().to_owned());
            }
            for c in &doc.doc.collection_names {
                cols.insert(c.as_str().to_owned());
            }
            if let Some(ref v) = doc.doc.vault_name {
                vaults.insert(v.as_str().to_owned());
            }
            for t in &doc.doc.tags {
                tags.insert(t.as_str().to_owned());
            }
        }
        self.known_folders = folders.into_iter().collect();
        self.known_folders.sort();
        self.known_collections = cols.into_iter().collect();
        self.known_collections.sort();
        self.known_vaults = vaults.into_iter().collect();
        self.known_vaults.sort();
        self.known_tags = tags.into_iter().collect();
        self.known_tags.sort();
        self.metadata_dirty = false;
    }

    /// Executes an OmniSearch v2 query with full scoring, context boost, frecency,
    /// cross-scope bucket counts, highlights, redacted snippets, autocomplete, and did-you-mean.
    pub fn search(&mut self, req: &SearchRequest) -> SearchResponse {
        self.ensure_vocab();

        let ast = QueryAst::parse(&req.query);
        let limit = if req.limit == 0 { 50 } else { req.limit };
        let query_norm = normalize_simple(req.query.trim());

        // Compute autocomplete only when user might be typing an operator/tag
        let autocomplete = if req.query.contains(':')
            || req.query.contains('#')
            || (!req.query.is_empty() && !req.query.ends_with(char::is_whitespace))
        {
            self.ensure_metadata();
            suggest_autocomplete(
                &req.query,
                &self.known_folders,
                &self.known_collections,
                &self.known_vaults,
                &self.known_tags,
            )
        } else {
            Vec::new()
        };

        let ctx_info = PreparedContext::from_context(&req.context);

        // Determine candidate slots across ALL lifecycle states so cross-scope buckets are exact
        let candidates = self.gather_candidates(&ast);

        let mut buckets = ScopeBuckets::default();
        let mut scored: Vec<(u32, i32, u64, Option<FieldMatchDetail>)> = Vec::new();

        let target_lifecycle = resolve_target_lifecycle(&ast, &req.scope);

        for slot in candidates {
            let Some(item) = self.slots.get(slot as usize).and_then(|s| s.as_ref()) else {
                continue;
            };

            // Check negated exclusions first (skipping lifecycle exclusions which are handled cleanly)
            if self.matches_any_excluded(item, &ast) {
                continue;
            }

            // Evaluate positive query clauses (ignoring lifecycle `is:archived|trash|all` so buckets count properly)
            let Some((query_score, best_non_title, all_in_title_or_host)) =
                self.evaluate_positive_clauses(item, &ast)
            else {
                continue;
            };

            // Cross-scope bucket accounting (matches query regardless of UI sidebar scope/lifecycle)
            match item.doc.lifecycle_state {
                LifecycleState::Active => buckets.all_vault_count += 1,
                LifecycleState::Archived => buckets.archive_count += 1,
                LifecycleState::Trashed => buckets.trash_count += 1,
            }

            // Check active lifecycle + UI SearchScope filter
            if !matches_lifecycle(item.doc.lifecycle_state, target_lifecycle) {
                continue;
            }
            if !matches_ui_scope(item, &req.scope, &ast) {
                continue;
            }

            buckets.active_scope_count += 1;

            let effective_last_used_ms = self
                .frecency
                .last_used_ms_for(item.doc.id.as_str())
                .max(item.doc.last_used_ms);

            // Total score = query_score + context_boost + locality + favorite + lifecycle + frecency
            let mut total_score = query_score;

            let context_boost = score_context(item, &ctx_info);
            total_score += context_boost;

            // Locality bonus (+300 when multi-token query matches all positive tokens in Title/Host)
            if ast.positive_text_terms.len() >= 2 && all_in_title_or_host {
                total_score += 300;
            }

            // Exact verbatim multi-token title phrase bonus
            if ast.positive_text_terms.len() >= 2
                && !query_norm.is_empty()
                && item.title_norm.contains(query_norm.as_str())
            {
                total_score += 120;
            }

            if item.doc.favorite {
                total_score += 80;
            }

            match item.doc.lifecycle_state {
                LifecycleState::Active => {}
                LifecycleState::Archived => total_score -= 150,
                LifecycleState::Trashed => total_score -= 400,
            }

            let frecency_boost =
                self.frecency
                    .boost_for(item.doc.id.as_str(), &query_norm, req.now_epoch_secs);
            total_score += frecency_boost;

            // For empty-query / default browsing, give any recently used item a clear recency tier boost
            // so most-recently-used items always sort ahead of untouched favorites/alphabetical items!
            if ast.is_empty() && effective_last_used_ms > 0 {
                total_score += 500;
            }

            // For empty query with context, keep context-matched and frecent items ranked naturally
            let reason_hint = if best_non_title.is_some() {
                best_non_title
            } else if ast.is_empty() && context_boost > 0 {
                Some(FieldMatchDetail {
                    field: MatchField::Context,
                    label: Some("Suggested".to_owned()),
                    raw_text: ctx_info.display_label.clone(),
                    matched_query: String::new(),
                    redacted: false,
                })
            } else {
                None
            };

            scored.push((slot, total_score, effective_last_used_ms, reason_hint));
        }

        // Deterministic sort:
        // - Empty query: context tier (score >= 2000) -> most-recently-used (`last_used_ms` desc) -> score desc -> lifecycle -> favorite -> name -> id
        // - Active query: score desc -> most-recently-used (`last_used_ms` desc) -> lifecycle -> favorite -> shorter title -> name -> id
        let is_empty_query = ast.is_empty();
        scored.sort_unstable_by(|a, b| {
            let cmp = if is_empty_query {
                let a_ctx = a.1 >= 1200;
                let b_ctx = b.1 >= 1200;
                b_ctx
                    .cmp(&a_ctx)
                    .then_with(|| if a_ctx { b.1.cmp(&a.1) } else { std::cmp::Ordering::Equal })
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| b.1.cmp(&a.1))
            } else {
                b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2))
            };
            cmp.then_with(|| {
                let da = self.slots[a.0 as usize].as_ref().unwrap();
                let db = self.slots[b.0 as usize].as_ref().unwrap();
                lifecycle_rank(da.doc.lifecycle_state)
                    .cmp(&lifecycle_rank(db.doc.lifecycle_state))
                    .then_with(|| db.doc.favorite.cmp(&da.doc.favorite))
                    .then_with(|| da.doc.name.len().cmp(&db.doc.name.len()))
                    .then_with(|| da.title_norm.as_str().cmp(db.title_norm.as_str()))
                    .then_with(|| da.doc.id.as_str().cmp(db.doc.id.as_str()))
            })
        });

        // Build highlights & redacted snippets ONLY for top `limit` hits
        let mut hits = Vec::with_capacity(scored.len().min(limit));
        for (slot, score, last_used_ms, reason_hint) in scored.into_iter().take(limit) {
            let item = self.slots[slot as usize].as_ref().unwrap();
            let title_ranges = compute_title_highlights(item, &ast.positive_text_terms);
            let subtitle_ranges =
                compute_plain_highlights(item.doc.subtitle.as_str(), &ast.positive_text_terms);
            let match_reason = build_match_reason(item, reason_hint, &title_ranges);
            hits.push(SearchHit {
                id: item.doc.id.as_str().to_owned(),
                score,
                last_used_ms,
                title_ranges,
                subtitle_ranges,
                match_reason,
            });
        }

        // Compute "did you mean" ONLY when 0 active hits and query has text terms
        let did_you_mean = if hits.is_empty() && !ast.positive_text_terms.is_empty() {
            self.suggest_did_you_mean(&req.query, &ast)
        } else {
            None
        };

        SearchResponse {
            hits,
            buckets,
            did_you_mean,
            autocomplete,
        }
    }

    /// Gathers candidate slot IDs using inverted prefix + alias + fuzzy + subsequence indexes.
    fn gather_candidates(&self, ast: &QueryAst) -> Vec<u32> {
        if ast.or_groups.is_empty() {
            return self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.is_some().then_some(i as u32))
                .collect();
        }

        // Collect candidate sets for each text/phrase OR group; intersect from smallest to largest
        let mut group_sets: Vec<Vec<u32>> = Vec::new();

        for group in &ast.or_groups {
            // If an OR group contains only metadata/lifecycle/has/is filters, don't narrow by postings
            let all_text_based = group
                .iter()
                .all(|t| matches!(t, QueryTerm::Text(_) | QueryTerm::Phrase(_)));
            if !all_text_based {
                continue;
            }

            let mut union_set: FxSet<u32> = FxSet::default();
            for term in group {
                match term {
                    QueryTerm::Text(q) => {
                        self.collect_text_candidates(q, &mut union_set);
                        if !q.contains('@') && (q.contains('-') || q.contains('.')) {
                            let compact: String = q.chars().filter(|&c| c != '-' && c != '.').collect();
                            if compact.len() >= 2 && compact != *q {
                                self.collect_text_candidates(&compact, &mut union_set);
                            }
                        }
                    }
                    QueryTerm::Phrase(p) => {
                        let sub_tokens: Vec<String> = p
                            .split_whitespace()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                        if let Some(first) = sub_tokens.first() {
                            let mut sub_set = FxSet::default();
                            self.collect_text_candidates(first, &mut sub_set);
                            for other in &sub_tokens[1..] {
                                let mut next_set = FxSet::default();
                                self.collect_text_candidates(other, &mut next_set);
                                sub_set.retain(|s| next_set.contains(s));
                            }
                            union_set.extend(sub_set);
                        }
                    }
                    _ => {}
                }
            }
            let mut vec: Vec<u32> = union_set.into_iter().collect();
            vec.sort_unstable();
            group_sets.push(vec);
        }

        if group_sets.is_empty() {
            return self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.is_some().then_some(i as u32))
                .collect();
        }

        group_sets.sort_by_key(Vec::len);
        let mut iter = group_sets.into_iter();
        let mut acc = iter.next().unwrap_or_default();
        for other in iter {
            acc = intersect_sorted(&acc, &other);
            if acc.is_empty() {
                break;
            }
        }
        acc
    }

    fn collect_text_candidates(&self, q: &str, out: &mut FxSet<u32>) {
        if q.is_empty() {
            return;
        }
        let q_char_len = q.chars().count();
        let q_mask = char_bitmask(q);

        // 1. Exact + prefix matches via binary search on `sorted_vocab` (zero HashMap lookups!)
        let start = self
            .sorted_vocab
            .partition_point(|e| e.token.as_str() < q);
        for entry in &self.sorted_vocab[start..] {
            if !entry.token.as_str().starts_with(q) {
                break;
            }
            out.extend(entry.slots.iter().copied());
        }

        // 2. Bilingual domain/brand alias group matches
        for gid in alias_group_ids_for(q) {
            if let Some(posts) = self.alias_postings.get(&gid) {
                out.extend(posts.iter().copied());
            }
        }

        // If query is a URL/domain like `mail.google.com`, also check eTLD+1 and host sub-parts
        if q.contains('.') {
            let etld = extract_etld1_str(q);
            if !etld.is_empty() && etld != q {
                if let Ok(idx) = self
                    .sorted_vocab
                    .binary_search_by(|e| e.token.as_str().cmp(etld))
                {
                    out.extend(self.sorted_vocab[idx].slots.iter().copied());
                }
                for gid in alias_group_ids_for(etld) {
                    if let Some(posts) = self.alias_postings.get(&gid) {
                        out.extend(posts.iter().copied());
                    }
                }
            }
        }

        // 3. Substring & bounded Damerau-Levenshtein fuzzy scan over `sorted_vocab`
        //    For full email tokens (`alice@gmail.com`), require exact/prefix/substring email
        //    matching rather than fuzzy typos so sibling accounts (`alica@gmail.com`) never bleed in.
        let is_email_token = q.contains('@');
        let max_dist = if is_email_token {
            0
        } else {
            max_fuzzy_distance(q_char_len)
        };
        let do_substring = q_char_len >= 2;
        if do_substring || max_dist > 0 {
            let q_len_u16 = q_char_len.min(u16::MAX as usize) as u16;
            let max_dist_u16 = max_dist as u16;
            let max_mask_diff = (max_dist as u32) * 2;
            let q_is_ascii = q.is_ascii();

            for entry in &self.sorted_vocab {
                // Substring check (only if not already covered by starts_with)
                if do_substring
                    && entry.char_len > q_len_u16
                    && (!q_is_ascii || (entry.mask & q_mask) == q_mask)
                    && entry.token.as_str().contains(q)
                {
                    out.extend(entry.slots.iter().copied());
                    continue;
                }

                // Fuzzy Damerau-Levenshtein check
                if max_dist > 0
                    && entry.char_len >= 3
                    && entry.char_len.abs_diff(q_len_u16) <= max_dist_u16
                    && (!q_is_ascii || (entry.mask ^ q_mask).count_ones() <= max_mask_diff)
                    && bounded_osa(q, entry.token.as_str(), max_dist).is_some()
                {
                    out.extend(entry.slots.iter().copied());
                }
            }
        }

        // 4. Word-boundary subsequence candidates on Titles (e.g. `gbe` -> `GitHub Enterprise`)
        if q_char_len >= 3 && q.is_ascii() && q.bytes().all(|b| b.is_ascii_alphanumeric()) {
            let q_len_u16 = q_char_len as u16;
            for tm in &self.title_metas {
                if tm.len >= q_len_u16 && (tm.mask & q_mask) == q_mask {
                    if let Some(Some(item)) = self.slots.get(tm.slot as usize) {
                        if match_acronym_or_subsequence(item.doc.name.as_str(), q).is_some() {
                            out.insert(tm.slot);
                        }
                    }
                }
            }
        }
    }

    fn matches_any_excluded(&self, item: &IndexedDoc, ast: &QueryAst) -> bool {
        for term in &ast.excluded {
            if evaluate_single_term(item, term, true).is_some() {
                return true;
            }
        }
        false
    }

    /// Evaluates all positive `or_groups` (conjunction of disjunctions).
    /// Returns `Some((summed_score, best_non_title_detail, all_text_tokens_in_title_or_host))`.
    fn evaluate_positive_clauses(
        &self,
        item: &IndexedDoc,
        ast: &QueryAst,
    ) -> Option<(i32, Option<FieldMatchDetail>, bool)> {
        if ast.or_groups.is_empty() {
            return Some((0, None, false));
        }

        let mut total = 0i32;
        let mut best_non_title: Option<(i32, FieldMatchDetail)> = None;
        let mut all_text_in_title_or_host = true;

        for group in &ast.or_groups {
            let mut best_in_group: Option<TermEval> = None;
            let mut group_has_lifecycle_only = true;

            for term in group {
                // Lifecycle terms (`is:archived`, `is:trash`, `is:all`) control scope filtering,
                // not bucket disqualification
                if matches!(
                    term,
                    QueryTerm::Is(IsFilter::Archived | IsFilter::Trash | IsFilter::All)
                ) {
                    continue;
                }
                group_has_lifecycle_only = false;
                if let Some(ev) = evaluate_single_term(item, term, false) {
                    let replace = match &best_in_group {
                        None => true,
                        Some(prev) => ev.score > prev.score,
                    };
                    if replace {
                        best_in_group = Some(ev);
                    }
                }
            }

            if group_has_lifecycle_only {
                continue;
            }

            let ev = best_in_group?;
            total += ev.score;
            if ev.is_text_clause && !ev.matched_title_or_host {
                all_text_in_title_or_host = false;
            }
            if let Some(detail) = ev.non_title_detail {
                let replace = match &best_non_title {
                    None => true,
                    Some((prev_score, _)) => ev.score > *prev_score,
                };
                if replace {
                    best_non_title = Some((ev.score, detail));
                }
            }
        }

        Some((
            total,
            best_non_title.map(|(_, d)| d),
            all_text_in_title_or_host,
        ))
    }

    fn suggest_did_you_mean(&self, raw_query: &str, ast: &QueryAst) -> Option<String> {
        let mut changed = false;
        let mut replacement_tokens = Vec::with_capacity(ast.positive_text_terms.len());

        for term in &ast.positive_text_terms {
            let len = term.chars().count();
            if len < 3 {
                replacement_tokens.push(term.clone());
                continue;
            }
            let max_d = if len <= 6 { 2 } else { 3 };
            let q_mask = char_bitmask(term);
            let mut best: Option<(usize, usize, &str)> = None;

            for entry in &self.sorted_vocab {
                if !entry.is_primary_field || entry.char_len < 3 {
                    continue;
                }
                if (entry.char_len as usize).abs_diff(len) > max_d {
                    continue;
                }
                if term.is_ascii() && (entry.mask ^ q_mask).count_ones() > (max_d as u32) * 2 + 1 {
                    continue;
                }
                if entry.token.as_str() == term {
                    best = None;
                    break;
                }
                if let Some(dist) = bounded_osa(term, entry.token.as_str(), max_d) {
                    let freq = entry.slots.len();
                    let better = match best {
                        None => true,
                        Some((prev_d, prev_freq, _)) => {
                            dist < prev_d || (dist == prev_d && freq > prev_freq)
                        }
                    };
                    if better {
                        best = Some((dist, freq, entry.token.as_str()));
                    }
                }
            }

            if let Some((_, _, candidate)) = best {
                changed = true;
                replacement_tokens.push(candidate.to_owned());
            } else {
                replacement_tokens.push(term.clone());
            }
        }

        if changed {
            let suggestion = replacement_tokens.join(" ");
            if suggestion != normalize_simple(raw_query.trim()) {
                return Some(suggestion);
            }
        }
        None
    }
}

impl Drop for SearchIndex {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

#[derive(Clone)]
struct FieldMatchDetail {
    field: MatchField,
    label: Option<String>,
    raw_text: String,
    matched_query: String,
    redacted: bool,
}

struct TermEval {
    score: i32,
    is_text_clause: bool,
    matched_title_or_host: bool,
    non_title_detail: Option<FieldMatchDetail>,
}

fn evaluate_single_term(item: &IndexedDoc, term: &QueryTerm, is_exclusion: bool) -> Option<TermEval> {
    match term {
        QueryTerm::Text(q) => evaluate_free_text(item, q),
        QueryTerm::Phrase(p) => evaluate_phrase(item, p),
        QueryTerm::Kind { kind, raw } => {
            let matched = kind.is_some_and(|k| item.doc.kind == k)
                || item
                    .template_norm
                    .as_deref()
                    .is_some_and(|t| t == raw || t.contains(raw.as_str()))
                || item.tags_norm.iter().any(|t| t.as_str() == raw);
            matched.then_some(TermEval {
                score: 120,
                is_text_clause: false,
                matched_title_or_host: false,
                non_title_detail: None,
            })
        }
        QueryTerm::Has(has) => {
            let matched = match has {
                HasFilter::Totp => item.doc.has_totp,
                HasFilter::Passkey => item.doc.has_passkey,
                HasFilter::File => item.doc.has_attachments,
            };
            matched.then_some(TermEval {
                score: 100,
                is_text_clause: false,
                matched_title_or_host: false,
                non_title_detail: None,
            })
        }
        QueryTerm::Is(is_f) => {
            let matched = match is_f {
                IsFilter::Favorite => item.doc.favorite,
                IsFilter::Weak => item.doc.is_weak,
                IsFilter::Reused => item.doc.is_reused,
                IsFilter::Reprompt => item.doc.reprompt,
                IsFilter::Archived => item.doc.lifecycle_state == LifecycleState::Archived,
                IsFilter::Trash => item.doc.lifecycle_state == LifecycleState::Trashed,
                IsFilter::All => !is_exclusion,
            };
            matched.then_some(TermEval {
                score: 80,
                is_text_clause: false,
                matched_title_or_host: false,
                non_title_detail: None,
            })
        }
        QueryTerm::Field { field, value } => evaluate_field_filter(item, *field, value),
    }
}

fn evaluate_field_filter(
    item: &IndexedDoc,
    field: FieldFilter,
    val: &str,
) -> Option<TermEval> {
    match field {
        FieldFilter::Folder => {
            let f = item.folder_norm.as_deref()?;
            if f.contains(val) || matches_pinyin_text(item.doc.folder_name.as_deref().map(String::as_str).unwrap_or(""), val) {
                return Some(TermEval {
                    score: 420,
                    is_text_clause: false,
                    matched_title_or_host: false,
                    non_title_detail: Some(FieldMatchDetail {
                        field: MatchField::Folder,
                        label: Some("Folder".to_owned()),
                        raw_text: item.doc.folder_name.as_deref().map(String::as_str).unwrap_or("").to_owned(),
                        matched_query: val.to_owned(),
                        redacted: false,
                    }),
                });
            }
            None
        }
        FieldFilter::Collection => {
            for (idx, c) in item.collections_norm.iter().enumerate() {
                if c.contains(val) {
                    return Some(TermEval {
                        score: 420,
                        is_text_clause: false,
                        matched_title_or_host: false,
                        non_title_detail: Some(FieldMatchDetail {
                            field: MatchField::Collection,
                            label: Some("Collection".to_owned()),
                            raw_text: item.doc.collection_names[idx].as_str().to_owned(),
                            matched_query: val.to_owned(),
                            redacted: false,
                        }),
                    });
                }
            }
            None
        }
        FieldFilter::Vault => {
            let v = item.vault_norm.as_deref()?;
            v.contains(val).then(|| TermEval {
                score: 420,
                is_text_clause: false,
                matched_title_or_host: false,
                non_title_detail: Some(FieldMatchDetail {
                    field: MatchField::Vault,
                    label: Some("Vault".to_owned()),
                    raw_text: item.doc.vault_name.as_deref().map(String::as_str).unwrap_or("").to_owned(),
                    matched_query: val.to_owned(),
                    redacted: false,
                }),
            })
        }
        FieldFilter::Tag => {
            for (idx, t) in item.tags_norm.iter().enumerate() {
                if t.contains(val) {
                    return Some(TermEval {
                        score: 430,
                        is_text_clause: false,
                        matched_title_or_host: false,
                        non_title_detail: Some(FieldMatchDetail {
                            field: MatchField::Tag,
                            label: Some("Tag".to_owned()),
                            raw_text: format!("#{}", item.doc.tags[idx].as_str()),
                            matched_query: val.to_owned(),
                            redacted: false,
                        }),
                    });
                }
            }
            None
        }
        FieldFilter::Site => {
            let q_aliases = alias_group_ids_for(val);
            for uri in &item.parsed_uris {
                if uri.host.contains(val)
                    || uri.etld1.contains(val)
                    || uri.path_tokens.iter().any(|p| p.contains(val))
                {
                    return Some(TermEval {
                        score: 720,
                        is_text_clause: false,
                        matched_title_or_host: true,
                        non_title_detail: Some(FieldMatchDetail {
                            field: MatchField::Host,
                            label: Some("URL".to_owned()),
                            raw_text: uri.raw_display.clone(),
                            matched_query: val.to_owned(),
                            redacted: false,
                        }),
                    });
                }
            }
            if q_aliases.iter().any(|g| item.alias_groups.contains(g)) {
                let display = item
                    .parsed_uris
                    .first()
                    .map(|u| u.raw_display.clone())
                    .unwrap_or_else(|| item.doc.name.as_str().to_owned());
                return Some(TermEval {
                    score: 660,
                    is_text_clause: false,
                    matched_title_or_host: true,
                    non_title_detail: Some(FieldMatchDetail {
                        field: MatchField::Host,
                        label: Some("URL".to_owned()),
                        raw_text: display,
                        matched_query: val.to_owned(),
                        redacted: false,
                    }),
                });
            }
            None
        }
        FieldFilter::User => {
            let u = item.username_norm.as_deref()?;
            u.contains(val).then(|| TermEval {
                score: 560,
                is_text_clause: false,
                matched_title_or_host: false,
                non_title_detail: Some(FieldMatchDetail {
                    field: MatchField::Username,
                    label: Some("User".to_owned()),
                    raw_text: item.doc.username.as_deref().map(String::as_str).unwrap_or("").to_owned(),
                    matched_query: val.to_owned(),
                    redacted: false,
                }),
            })
        }
        FieldFilter::Title => {
            if item.title_norm.contains(val)
                || match_pinyin_spans(&item.title_hanzi, val).is_some()
            {
                return Some(TermEval {
                    score: 860,
                    is_text_clause: false,
                    matched_title_or_host: true,
                    non_title_detail: None,
                });
            }
            None
        }
        FieldFilter::Note => {
            let n = item.notes_norm.as_deref()?;
            if n.contains(val) {
                return Some(TermEval {
                    score: 260,
                    is_text_clause: false,
                    matched_title_or_host: false,
                    non_title_detail: Some(FieldMatchDetail {
                        field: MatchField::Notes,
                        label: Some("Note".to_owned()),
                        raw_text: item.doc.notes.as_deref().map(String::as_str).unwrap_or("").to_owned(),
                        matched_query: val.to_owned(),
                        redacted: false,
                    }),
                });
            }
            None
        }
    }
}

fn evaluate_phrase(item: &IndexedDoc, phrase: &str) -> Option<TermEval> {
    if item.title_norm.contains(phrase) {
        return Some(TermEval {
            score: 1100,
            is_text_clause: true,
            matched_title_or_host: true,
            non_title_detail: None,
        });
    }
    for uri in &item.parsed_uris {
        if uri.raw_display.contains(phrase) || uri.host.contains(phrase) {
            return Some(TermEval {
                score: 900,
                is_text_clause: true,
                matched_title_or_host: true,
                non_title_detail: Some(FieldMatchDetail {
                    field: MatchField::Host,
                    label: Some("URL".to_owned()),
                    raw_text: uri.raw_display.clone(),
                    matched_query: phrase.to_owned(),
                    redacted: false,
                }),
            });
        }
    }
    if let Some(ref u) = item.username_norm {
        if u.contains(phrase) {
            return Some(TermEval {
                score: 750,
                is_text_clause: true,
                matched_title_or_host: false,
                non_title_detail: Some(FieldMatchDetail {
                    field: MatchField::Username,
                    label: Some("User".to_owned()),
                    raw_text: item.doc.username.as_deref().map(String::as_str).unwrap_or("").to_owned(),
                    matched_query: phrase.to_owned(),
                    redacted: false,
                }),
            });
        }
    }
    for (idx, (l, v)) in item.custom_fields_norm.iter().enumerate() {
        if l.contains(phrase) || v.contains(phrase) {
            let cf = &item.doc.custom_fields[idx];
            return Some(TermEval {
                score: 520,
                is_text_clause: true,
                matched_title_or_host: false,
                non_title_detail: Some(FieldMatchDetail {
                    field: MatchField::CustomField,
                    label: Some(cf.label.as_str().to_owned()),
                    raw_text: format!("{}: {}", cf.label.as_str(), cf.value.as_str()),
                    matched_query: phrase.to_owned(),
                    redacted: false,
                }),
            });
        }
    }
    if let Some(ref n) = item.notes_norm {
        if n.contains(phrase) {
            return Some(TermEval {
                score: 450,
                is_text_clause: true,
                matched_title_or_host: false,
                non_title_detail: Some(FieldMatchDetail {
                    field: MatchField::Notes,
                    label: Some("Note".to_owned()),
                    raw_text: item.doc.notes.as_deref().map(String::as_str).unwrap_or("").to_owned(),
                    matched_query: phrase.to_owned(),
                    redacted: false,
                }),
            });
        }
    }
    None
}

#[derive(Default)]
struct BestMatch {
    score: i32,
    matched_title_or_host: bool,
    non_title_detail: Option<FieldMatchDetail>,
}

impl BestMatch {
    #[inline]
    fn consider(&mut self, score: i32, in_th: bool, detail: Option<FieldMatchDetail>) {
        if in_th && score > 0 {
            self.matched_title_or_host = true;
        }
        if score > self.score {
            self.score = score;
            self.non_title_detail = detail;
        }
    }
}

/// Evaluates a free-text token across ALL indexed fields using the blueprint's field-weighted
/// scoring hierarchy (exact > prefix > host/alias > Pinyin > username > acronym > metadata >
/// card/identity/passkey/ssh > custom/attachment > notes > fuzzy).
fn evaluate_free_text(item: &IndexedDoc, q: &str) -> Option<TermEval> {
    let mut best = BestMatch::default();

    // 1. Title exact / word / prefix / substring
    let q_compact = if !q.contains('@') && (q.contains('-') || q.contains('.')) {
        let c: String = q.chars().filter(|&ch| ch != '-' && ch != '.').collect();
        (c.len() >= 2 && c != q).then_some(c)
    } else {
        None
    };
    if item.title_norm.as_str() == q {
        best.consider(1000, true, None);
    } else if item.title_norm.starts_with(q) {
        best.consider(900, true, None);
    } else if item.title_tokens.iter().any(|t| t.as_str() == q)
        || q_compact
            .as_deref()
            .is_some_and(|qc| item.title_tokens.iter().any(|t| t.as_str() == qc))
    {
        best.consider(920, true, None);
    } else if item.title_tokens.iter().any(|t| t.starts_with(q))
        || q_compact
            .as_deref()
            .is_some_and(|qc| item.title_tokens.iter().any(|t| t.starts_with(qc)))
    {
        best.consider(850, true, None);
    } else if item.title_norm.contains(q) {
        best.consider(520, true, None);
    }

    // 2. Domain / Host / eTLD+1 / Subdomain / URL Path
    let q_etld = if q.contains('.') {
        extract_etld1_str(q)
    } else {
        ""
    };
    for uri in &item.parsed_uris {
        if uri.host == q || uri.etld1 == q {
            best.consider(
                760,
                true,
                Some(FieldMatchDetail {
                    field: MatchField::Host,
                    label: Some("URL".to_owned()),
                    raw_text: uri.raw_display.clone(),
                    matched_query: q.to_owned(),
                    redacted: false,
                }),
            );
        } else if !q_etld.is_empty() && uri.etld1 == q_etld {
            best.consider(
                720,
                true,
                Some(FieldMatchDetail {
                    field: MatchField::Host,
                    label: Some("URL".to_owned()),
                    raw_text: uri.raw_display.clone(),
                    matched_query: q.to_owned(),
                    redacted: false,
                }),
            );
        } else if uri.subdomain_tokens.iter().any(|s| s == q) {
            best.consider(
                710,
                true,
                Some(FieldMatchDetail {
                    field: MatchField::Host,
                    label: Some("URL".to_owned()),
                    raw_text: uri.raw_display.clone(),
                    matched_query: q.to_owned(),
                    redacted: false,
                }),
            );
        } else if uri.host.starts_with(q)
            || uri.subdomain_tokens.iter().any(|s| s.starts_with(q))
            || uri.host.contains(q)
        {
            best.consider(
                690,
                true,
                Some(FieldMatchDetail {
                    field: MatchField::Host,
                    label: Some("URL".to_owned()),
                    raw_text: uri.raw_display.clone(),
                    matched_query: q.to_owned(),
                    redacted: false,
                }),
            );
        } else if uri
            .path_tokens
            .iter()
            .any(|p| p == q || p.starts_with(q))
        {
            best.consider(
                580,
                false,
                Some(FieldMatchDetail {
                    field: MatchField::UrlPath,
                    label: Some("URL".to_owned()),
                    raw_text: uri.raw_display.clone(),
                    matched_query: q.to_owned(),
                    redacted: false,
                }),
            );
        }
    }

    // 3. Bilingual Domain / Brand Alias Graph
    if best.score < 660 {
        let q_aliases = alias_group_ids_for(q);
        if q_aliases.iter().any(|g| item.alias_groups.contains(g)) {
            let reason = item.parsed_uris.first().map(|u| FieldMatchDetail {
                field: MatchField::Host,
                label: Some("URL".to_owned()),
                raw_text: u.raw_display.clone(),
                matched_query: q.to_owned(),
                redacted: false,
            });
            best.consider(660, true, reason);
        }
    }

    // 4. Title Pinyin (full > initials)
    if best.score < 640 && !item.title_hanzi.is_empty() && q.is_ascii() {
        if let Some((pkind, _)) = match_pinyin_spans(&item.title_hanzi, q) {
            let s = match pkind {
                PinyinMatchKind::FullPinyin => 640,
                PinyinMatchKind::Initials => 620,
            };
            best.consider(s, true, None);
        }
    }

    // 5. Username / Email
    if best.score < 580 {
        if let Some(ref u) = item.username_norm {
            let s = if u.as_str() == q {
                580
            } else if u.starts_with(q)
                || u.split(['@', '.', '_', '-', '+'])
                    .any(|part| part.starts_with(q))
            {
                550
            } else if u.contains(q) {
                500
            } else {
                0
            };
            if s > 0 {
                best.consider(
                    s,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Username,
                        label: Some("User".to_owned()),
                        raw_text: item
                            .doc
                            .username
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
    }

    // 6. Title Acronym & Word-Boundary Subsequence (`gh` -> `GitHub`, `gbe` -> `GitHub Enterprise`)
    if best.score < 500 && q.len() >= 2 && q.is_ascii() {
        if let Some((akind, _)) = match_acronym_or_subsequence(item.doc.name.as_str(), q) {
            let s = match akind {
                AcronymMatchKind::ExactAcronym => 500,
                AcronymMatchKind::BoundarySubsequence => 470,
            };
            best.consider(s, true, None);
        }
    }

    // 7. Folder / Collection / Vault / Tag / Quick Template
    if best.score < 450 {
        if let Some(ref tpl) = item.template_norm {
            if tpl.as_str() == q || tpl.starts_with(q) {
                best.consider(
                    450,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Tag,
                        label: Some("Template".to_owned()),
                        raw_text: item
                            .doc
                            .template_kind
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
        if item.doc.kind.canonical_name() == q {
            best.consider(420, false, None);
        }
        if let Some(ref f) = item.folder_norm {
            if f.as_str() == q
                || f.starts_with(q)
                || f.contains(q)
                || matches_pinyin_text(
                    item.doc
                        .folder_name
                        .as_deref()
                        .map(String::as_str)
                        .unwrap_or(""),
                    q,
                )
            {
                best.consider(
                    420,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Folder,
                        label: Some("Folder".to_owned()),
                        raw_text: item
                            .doc
                            .folder_name
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
        for (idx, c) in item.collections_norm.iter().enumerate() {
            if c.contains(q) {
                best.consider(
                    420,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Collection,
                        label: Some("Collection".to_owned()),
                        raw_text: item.doc.collection_names[idx].as_str().to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
                break;
            }
        }
        if let Some(ref v) = item.vault_norm {
            if v.contains(q) {
                best.consider(
                    420,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Vault,
                        label: Some("Vault".to_owned()),
                        raw_text: item
                            .doc
                            .vault_name
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
        for (idx, t) in item.tags_norm.iter().enumerate() {
            if t.as_str() == q || t.starts_with(q) || t.contains(q) {
                best.consider(
                    430,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Tag,
                        label: Some("Tag".to_owned()),
                        raw_text: format!("#{}", item.doc.tags[idx].as_str()),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
                break;
            }
        }
    }

    // 8. Card (brand/holder/last4), Identity, Passkey (rpId/userName), SSH public key/fingerprint
    if best.score < 400 {
        let card_hit = item
            .card_brand_norm
            .as_deref()
            .is_some_and(|b| b == q || b.starts_with(q) || b.contains(q))
            || item
                .card_last4_norm
                .as_deref()
                .is_some_and(|l4| l4 == q || l4.ends_with(q))
            || item
                .card_holder_norm
                .as_deref()
                .is_some_and(|h| h.contains(q));
        if card_hit {
            let mut summary = String::new();
            if let Some(ref b) = item.doc.card_brand {
                summary.push_str(b.as_str());
            }
            if let Some(ref l4) = item.doc.card_last4 {
                if !summary.is_empty() {
                    summary.push(' ');
                }
                summary.push_str(&format!("•••• {}", l4.as_str()));
            }
            if let Some(ref h) = item.doc.card_holder {
                if !summary.is_empty() {
                    summary.push_str(" · ");
                }
                summary.push_str(h.as_str());
            }
            best.consider(
                390,
                false,
                Some(FieldMatchDetail {
                    field: MatchField::Card,
                    label: Some("Card".to_owned()),
                    raw_text: summary,
                    matched_query: q.to_owned(),
                    redacted: false,
                }),
            );
        }

        for (idx, idp) in item.identity_norm.iter().enumerate() {
            if idp.contains(q) {
                best.consider(
                    370,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Identity,
                        label: Some("Identity".to_owned()),
                        raw_text: item.doc.identity_parts[idx].as_str().to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
                break;
            }
        }

        for (idx, (rp, un)) in item.passkey_norm.iter().enumerate() {
            if rp.contains(q) || un.contains(q) {
                let pk = &item.doc.passkeys[idx];
                best.consider(
                    380,
                    true,
                    Some(FieldMatchDetail {
                        field: MatchField::Passkey,
                        label: Some("Passkey".to_owned()),
                        raw_text: format!("{} ({})", pk.user_name.as_str(), pk.rp_id.as_str()),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
                break;
            }
        }

        if let Some(ref fp) = item.ssh_fp_norm {
            if fp.contains(q) {
                best.consider(
                    380,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::SshKey,
                        label: Some("SSH".to_owned()),
                        raw_text: item
                            .doc
                            .ssh_key_fingerprint
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
        if let Some(ref pubk) = item.ssh_pub_norm {
            if pubk.contains(q) {
                best.consider(
                    360,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::SshKey,
                        label: Some("SSH".to_owned()),
                        raw_text: item
                            .doc
                            .ssh_public_key
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
    }

    // 9. Custom Fields (non-hidden label+value, hidden label ONLY marked redacted: true) & Attachments
    if best.score < 340 {
        for (idx, (l, v)) in item.custom_fields_norm.iter().enumerate() {
            if l.contains(q) || v.contains(q) {
                let cf = &item.doc.custom_fields[idx];
                let score = if v.as_str() == q || l.as_str() == q {
                    340
                } else {
                    310
                };
                best.consider(
                    score,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::CustomField,
                        label: Some(cf.label.as_str().to_owned()),
                        raw_text: format!("{}: {}", cf.label.as_str(), cf.value.as_str()),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
                break;
            }
        }
        for (idx, hl) in item.hidden_labels_norm.iter().enumerate() {
            if hl.contains(q) {
                let raw_label = item.doc.hidden_field_labels[idx].as_str();
                best.consider(
                    320,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::CustomField,
                        label: Some(raw_label.to_owned()),
                        raw_text: format!("Field: {raw_label} (hidden)"),
                        matched_query: q.to_owned(),
                        redacted: true,
                    }),
                );
                break;
            }
        }
        for (idx, att) in item.attachments_norm.iter().enumerate() {
            if att.contains(q) {
                best.consider(
                    310,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Attachment,
                        label: Some("File".to_owned()),
                        raw_text: item.doc.attachment_names[idx].as_str().to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
                break;
            }
        }
    }

    // 10. Notes
    if best.score < 220 {
        if let Some(ref notes) = item.notes_norm {
            if notes.contains(q)
                || matches_pinyin_text(
                    item.doc.notes.as_deref().map(String::as_str).unwrap_or(""),
                    q,
                )
            {
                best.consider(
                    220,
                    false,
                    Some(FieldMatchDetail {
                        field: MatchField::Notes,
                        label: Some("Note".to_owned()),
                        raw_text: item
                            .doc
                            .notes
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        matched_query: q.to_owned(),
                        redacted: false,
                    }),
                );
            }
        }
    }

    // 11. Bounded Damerau-Levenshtein Fuzzy Typo Tolerance (disabled on full `@` email tokens
    //     so sibling multi-account addresses like `alica@gmail.com` vs `alice@gmail.com` stay exact)
    let max_dist = if q.contains('@') {
        0
    } else {
        max_fuzzy_distance(q.chars().count())
    };
    if best.score < 450 && max_dist > 0 {
        // Title tokens fuzzy
        let mut best_title_dist: Option<usize> = None;
        for t in &item.title_tokens {
            if let Some(d) = bounded_osa(q, t.as_str(), max_dist) {
                if best_title_dist.is_none_or(|prev| d < prev) {
                    best_title_dist = Some(d);
                }
            }
        }
        if let Some(d) = best_title_dist {
            let s = 450 - (d as i32) * 60;
            best.consider(s, true, None);
        }

        // Host tokens fuzzy
        if best.score < 380 {
            for uri in &item.parsed_uris {
                let mut found = None;
                for sub in &uri.subdomain_tokens {
                    if let Some(d) = bounded_osa(q, sub, max_dist) {
                        if found.is_none_or(|prev| d < prev) {
                            found = Some(d);
                        }
                    }
                }
                if let Some(d) = found {
                    let s = 380 - (d as i32) * 60;
                    best.consider(
                        s,
                        true,
                        Some(FieldMatchDetail {
                            field: MatchField::Host,
                            label: Some("URL".to_owned()),
                            raw_text: uri.raw_display.clone(),
                            matched_query: q.to_owned(),
                            redacted: false,
                        }),
                    );
                    break;
                }
            }
        }

        // Username / custom fields / notes fuzzy fallback (`120 - 40*dist` floor)
        if best.score == 0 {
            if let Some(ref u) = item.username_norm {
                for part in u.split(['@', '.', '_', '-']) {
                    if let Some(d) = bounded_osa(q, part, max_dist) {
                        best.consider(
                            180 - (d as i32) * 40,
                            false,
                            Some(FieldMatchDetail {
                                field: MatchField::Username,
                                label: Some("User".to_owned()),
                                raw_text: item
                                    .doc
                                    .username
                                    .as_deref()
                                    .map(String::as_str)
                                    .unwrap_or("")
                                    .to_owned(),
                                matched_query: q.to_owned(),
                                redacted: false,
                            }),
                        );
                        break;
                    }
                }
            }
        }
        if best.score == 0 {
            'cf_fuzzy: for (idx, (l, v)) in item.custom_fields_norm.iter().enumerate() {
                for word in l
                    .split(|c: char| !c.is_alphanumeric())
                    .chain(v.split(|c: char| !c.is_alphanumeric()))
                {
                    if let Some(d) = bounded_osa(q, word, max_dist) {
                        let cf = &item.doc.custom_fields[idx];
                        best.consider(
                            160 - (d as i32) * 40,
                            false,
                            Some(FieldMatchDetail {
                                field: MatchField::CustomField,
                                label: Some(cf.label.as_str().to_owned()),
                                raw_text: format!("{}: {}", cf.label.as_str(), cf.value.as_str()),
                                matched_query: word.to_owned(),
                                redacted: false,
                            }),
                        );
                        break 'cf_fuzzy;
                    }
                }
            }
        }
        if best.score == 0 {
            if let Some(ref notes) = item.notes_norm {
                for word in notes.split(|c: char| !c.is_alphanumeric()) {
                    if word.len() >= 4 {
                        if let Some(d) = bounded_osa(q, word, max_dist) {
                            best.consider(
                                (120 - (d as i32) * 40).max(20),
                                false,
                                Some(FieldMatchDetail {
                                    field: MatchField::Notes,
                                    label: Some("Note".to_owned()),
                                    raw_text: item
                                        .doc
                                        .notes
                                        .as_deref()
                                        .map(String::as_str)
                                        .unwrap_or("")
                                        .to_owned(),
                                    matched_query: word.to_owned(),
                                    redacted: false,
                                }),
                            );
                            break;
                        }
                    }
                }
            }
        }
    }

    (best.score > 0).then_some(TermEval {
        score: best.score,
        is_text_clause: true,
        matched_title_or_host: best.matched_title_or_host,
        non_title_detail: best.non_title_detail,
    })
}

fn matches_pinyin_text(raw: &str, q: &str) -> bool {
    if raw.is_ascii() || !q.is_ascii() || q.len() < 2 {
        return false;
    }
    let hanzi = extract_hanzi_info(raw);
    match_pinyin_spans(&hanzi, q).is_some()
}

struct PreparedContext {
    origin_host: Option<String>,
    origin_etld1: Option<String>,
    bundle_id_lower: Option<String>,
    alias_groups: Vec<u16>,
    tab_tokens: Vec<String>,
    display_label: String,
}

impl PreparedContext {
    fn from_context(ctx: &SearchContext) -> Self {
        let mut origin_host = None;
        let mut origin_etld1 = None;
        let mut alias_groups = Vec::new();
        let mut display_label = String::new();

        if let Some(ref origin) = ctx.origin {
            if let Some(parsed) = parse_uri(origin) {
                display_label = parsed.host.clone();
                for g in alias_group_ids_for(&parsed.host) {
                    if !alias_groups.contains(&g) {
                        alias_groups.push(g);
                    }
                }
                for g in alias_group_ids_for(&parsed.etld1) {
                    if !alias_groups.contains(&g) {
                        alias_groups.push(g);
                    }
                }
                origin_host = Some(parsed.host);
                origin_etld1 = Some(parsed.etld1);
            }
        }

        let bundle_id_lower = ctx
            .bundle_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        if let Some(ref bid) = bundle_id_lower {
            if display_label.is_empty() {
                display_label = bid.clone();
            }
            for tok in bundle_id_tokens(bid) {
                for g in alias_group_ids_for(&tok) {
                    if !alias_groups.contains(&g) {
                        alias_groups.push(g);
                    }
                }
            }
        }

        let mut tab_tokens = Vec::new();
        if let Some(ref tab) = ctx.active_tab_title {
            if display_label.is_empty() && !tab.trim().is_empty() {
                display_label = tab.trim().to_owned();
            }
            let norm = normalize_simple(tab);
            for tok in norm.split(|c: char| !c.is_alphanumeric() && !is_cjk(c)) {
                if tok.len() >= 3
                    && !matches!(
                        tok,
                        "the"
                            | "and"
                            | "for"
                            | "with"
                            | "login"
                            | "sign"
                            | "signin"
                            | "page"
                            | "home"
                            | "dashboard"
                            | "console"
                            | "account"
                            | "settings"
                    )
                {
                    tab_tokens.push(tok.to_owned());
                }
            }
        }

        Self {
            origin_host,
            origin_etld1,
            bundle_id_lower,
            alias_groups,
            tab_tokens,
            display_label,
        }
    }
}

fn score_context(item: &IndexedDoc, ctx: &PreparedContext) -> i32 {
    if ctx.origin_host.is_none()
        && ctx.bundle_id_lower.is_none()
        && ctx.tab_tokens.is_empty()
    {
        return 0;
    }

    let mut boost = 0i32;

    // 1. Exact active host or `app://<bundle_id>` (+5000)
    if let Some(ref oh) = ctx.origin_host {
        if item.parsed_uris.iter().any(|u| u.host == *oh) {
            boost = boost.max(5000);
        }
    }
    if let Some(ref bid) = ctx.bundle_id_lower {
        if item
            .parsed_uris
            .iter()
            .any(|u| u.is_app_uri && u.host == *bid)
        {
            boost = boost.max(5000);
        }
    }

    // 2. eTLD+1 or alias domain match (+3500)
    if boost < 3500 {
        if let Some(ref oe) = ctx.origin_etld1 {
            if item.parsed_uris.iter().any(|u| u.etld1 == *oe) {
                boost = boost.max(3500);
            }
        }
        if !ctx.alias_groups.is_empty()
            && ctx
                .alias_groups
                .iter()
                .any(|g| item.alias_groups.contains(g))
        {
            boost = boost.max(3500);
        }
    }

    // 3. Active browser tab title match (+2000)
    if boost < 2000 && !ctx.tab_tokens.is_empty() {
        let mut hits = 0i32;
        for tok in &ctx.tab_tokens {
            if item.title_tokens.iter().any(|t| t.as_str() == tok)
                || item
                    .parsed_uris
                    .iter()
                    .any(|u| u.subdomain_tokens.iter().any(|s| s == tok))
            {
                hits += 1;
            }
        }
        if hits > 0 {
            let tab_score = (1200 + (hits - 1) * 400).min(2000);
            boost = boost.max(tab_score);
        }
    }

    boost
}

fn resolve_target_lifecycle(ast: &QueryAst, scope: &SearchScope) -> ExplicitLifecycle {
    match ast.explicit_lifecycle {
        ExplicitLifecycle::DefaultActive => match scope.lifecycle {
            Some(LifecycleState::Archived) => ExplicitLifecycle::ArchivedOnly,
            Some(LifecycleState::Trashed) => ExplicitLifecycle::TrashOnly,
            Some(LifecycleState::Active) | None => ExplicitLifecycle::DefaultActive,
        },
        other => other,
    }
}

fn matches_lifecycle(state: LifecycleState, target: ExplicitLifecycle) -> bool {
    match target {
        ExplicitLifecycle::DefaultActive => state == LifecycleState::Active,
        ExplicitLifecycle::ArchivedOnly => state == LifecycleState::Archived,
        ExplicitLifecycle::TrashOnly => state == LifecycleState::Trashed,
        ExplicitLifecycle::All => true,
    }
}

fn matches_ui_scope(item: &IndexedDoc, scope: &SearchScope, ast: &QueryAst) -> bool {
    if ast.explicit_lifecycle == ExplicitLifecycle::All {
        return true;
    }
    if let Some(kind) = scope.kind {
        if item.doc.kind != kind {
            return false;
        }
    }
    if scope.favorites_only && !item.doc.favorite {
        return false;
    }
    if let Some(ref f) = scope.folder {
        let fn_norm = normalize_simple(f);
        if item.folder_norm.as_deref().map(String::as_str) != Some(fn_norm.as_str()) {
            return false;
        }
    }
    if let Some(ref v) = scope.vault {
        let vn_norm = normalize_simple(v);
        if item.vault_norm.as_deref().map(String::as_str) != Some(vn_norm.as_str()) {
            return false;
        }
    }
    true
}

fn lifecycle_rank(state: LifecycleState) -> u8 {
    match state {
        LifecycleState::Active => 0,
        LifecycleState::Archived => 1,
        LifecycleState::Trashed => 2,
    }
}

fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    out
}

fn compute_title_highlights(item: &IndexedDoc, terms: &[String]) -> Vec<HighlightRange> {
    if terms.is_empty() || item.doc.name.is_empty() {
        return Vec::new();
    }
    let raw = item.doc.name.as_str();
    let mut ranges = Vec::new();

    for q in terms {
        let sub = find_substring_ranges(raw, q);
        if !sub.is_empty() {
            ranges.extend(sub);
            continue;
        }
        // Pinyin -> exact Hanzi UTF-8/UTF-16 highlight span!
        if !item.title_hanzi.is_empty() && q.is_ascii() {
            if let Some((_, hr)) = match_pinyin_spans(&item.title_hanzi, q) {
                ranges.push(hr);
                continue;
            }
        }
        // English acronym / word-boundary subsequence highlight spans!
        if q.len() >= 2 && q.is_ascii() {
            if let Some((_, hrs)) = match_acronym_or_subsequence(raw, q) {
                ranges.extend(hrs);
                continue;
            }
        }
        // Fuzzy typo highlight: highlight the closest title token span
        let max_d = max_fuzzy_distance(q.chars().count());
        if max_d > 0 {
            let mapped = normalize_with_spans(raw);
            let spans = tokenize_mapped(&mapped);
            for ts in spans {
                if bounded_osa(q, &ts.text, max_d).is_some() {
                    ranges.push(ts.range);
                    break;
                }
            }
        }
    }

    merge_highlight_ranges(ranges)
}

fn compute_plain_highlights(raw: &str, terms: &[String]) -> Vec<HighlightRange> {
    if raw.is_empty() || terms.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    for q in terms {
        ranges.extend(find_substring_ranges(raw, q));
    }
    merge_highlight_ranges(ranges)
}

fn build_match_reason(
    item: &IndexedDoc,
    hint: Option<FieldMatchDetail>,
    title_ranges: &[HighlightRange],
) -> Option<MatchReason> {
    if let Some(detail) = hint {
        let snippet = match detail.field {
            MatchField::Host | MatchField::UrlPath => {
                format!("URL: {}", truncate_chars(&detail.raw_text, 64))
            }
            MatchField::Notes => {
                let excerpt = build_note_excerpt(&detail.raw_text, &detail.matched_query, 56);
                format!("Note: {excerpt}")
            }
            MatchField::CustomField if detail.redacted => detail.raw_text.clone(),
            MatchField::CustomField => truncate_chars(&detail.raw_text, 68),
            MatchField::Attachment => format!("File: {}", truncate_chars(&detail.raw_text, 60)),
            MatchField::Folder => format!("Folder: {}", truncate_chars(&detail.raw_text, 48)),
            MatchField::Collection => {
                format!("Collection: {}", truncate_chars(&detail.raw_text, 48))
            }
            MatchField::Vault => format!("Vault: {}", truncate_chars(&detail.raw_text, 48)),
            MatchField::Tag => format!("Tag: {}", truncate_chars(&detail.raw_text, 48)),
            MatchField::Card => format!("Card: {}", truncate_chars(&detail.raw_text, 60)),
            MatchField::Identity => format!("Identity: {}", truncate_chars(&detail.raw_text, 60)),
            MatchField::Passkey => format!("Passkey: {}", truncate_chars(&detail.raw_text, 60)),
            MatchField::SshKey => format!("SSH: {}", truncate_chars(&detail.raw_text, 60)),
            MatchField::Username => format!("User: {}", truncate_chars(&detail.raw_text, 60)),
            MatchField::Context => {
                if detail.raw_text.is_empty() {
                    "Suggested for active context".to_owned()
                } else {
                    format!("Suggested for {}", truncate_chars(&detail.raw_text, 48))
                }
            }
            MatchField::Title => truncate_chars(&detail.raw_text, 64),
        };
        let ranges = if detail.matched_query.is_empty() {
            Vec::new()
        } else {
            find_substring_ranges(&snippet, &detail.matched_query)
        };
        return Some(MatchReason {
            field: detail.field,
            label: detail.label,
            snippet,
            ranges,
            redacted: detail.redacted,
        });
    }

    if !title_ranges.is_empty() {
        return Some(MatchReason {
            field: MatchField::Title,
            label: Some("Title".to_owned()),
            snippet: item.doc.name.as_str().to_owned(),
            ranges: title_ranges.to_vec(),
            redacted: false,
        });
    }

    None
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

fn build_note_excerpt(raw: &str, query_norm: &str, window: usize) -> String {
    let single_line: String = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if single_line.chars().count() <= window {
        return single_line;
    }
    let ranges = find_substring_ranges(&single_line, query_norm);
    let Some(first) = ranges.first() else {
        return truncate_chars(&single_line, window);
    };

    // Convert byte offsets to char indices
    let mut char_offsets: Vec<usize> = single_line.char_indices().map(|(b, _)| b).collect();
    char_offsets.push(single_line.len());
    let match_char_start = char_offsets
        .binary_search(&first.byte_start)
        .unwrap_or_else(|x| x.saturating_sub(1));
    let total_chars = char_offsets.len() - 1;
    let half = window / 2;
    let start_c = match_char_start.saturating_sub(half);
    let end_c = (start_c + window).min(total_chars);
    let slice = &single_line[char_offsets[start_c]..char_offsets[end_c]];
    let prefix = if start_c > 0 { "…" } else { "" };
    let suffix = if end_c < total_chars { "…" } else { "" };
    format!("{prefix}{slice}{suffix}")
}

#[inline]
fn record_posting(
    postings: &mut FxMap<ZKey, (Vec<u32>, bool)>,
    slot: u32,
    tok: &str,
    is_primary: bool,
) {
    if tok.is_empty() {
        return;
    }
    if let Some((list, prim)) = postings.get_mut(tok) {
        *prim |= is_primary;
        if list.last().copied() != Some(slot) {
            list.push(slot);
        }
    } else {
        postings.insert(ZKey::new(tok.to_owned()), (vec![slot], is_primary));
    }
}

/// Zero-allocation ASCII tokenizer that streams directly into `postings` using a reusable buffer.
fn record_ascii_tokens(
    raw: &str,
    slot: u32,
    is_primary: bool,
    postings: &mut FxMap<ZKey, (Vec<u32>, bool)>,
    buf: &mut String,
) {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if !bytes[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let word = &bytes[start..i];
        buf.clear();
        for &b in word {
            buf.push(b.to_ascii_lowercase() as char);
        }
        record_posting(postings, slot, buf.as_str(), is_primary);

        if word.len() > 1 {
            let mut sub_start = 0usize;
            let mut emitted_split = false;
            for j in 1..word.len() {
                let prev = word[j - 1];
                let curr = word[j];
                let next_lower = word.get(j + 1).is_some_and(u8::is_ascii_lowercase);
                let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                    || (prev.is_ascii_uppercase() && curr.is_ascii_uppercase() && next_lower)
                    || (prev.is_ascii_alphabetic() != curr.is_ascii_alphabetic());
                if boundary {
                    emitted_split = true;
                    buf.clear();
                    for &b in &word[sub_start..j] {
                        buf.push(b.to_ascii_lowercase() as char);
                    }
                    record_posting(postings, slot, buf.as_str(), is_primary);
                    sub_start = j;
                }
            }
            if emitted_split && sub_start < word.len() {
                buf.clear();
                for &b in &word[sub_start..] {
                    buf.push(b.to_ascii_lowercase() as char);
                }
                record_posting(postings, slot, buf.as_str(), is_primary);
            }
        }
    }
}

/// Builds a compact [`IndexedDoc`] and records postings directly with zero intermediate clones.
fn build_indexed_doc(
    doc: SearchDoc,
    slot: u32,
    postings: &mut FxMap<ZKey, (Vec<u32>, bool)>,
    alias_postings: &mut FxMap<u16, Vec<u32>>,
    ascii_buf: &mut String,
    py_scratch: &mut Vec<String>,
) -> IndexedDoc {
    let mut alias_groups: Vec<u16> = Vec::new();

    // 1. Title (ASCII fast path vs full Unicode/CJK span path)
    let raw_title = doc.name.as_str();
    let title_norm;
    let mut title_tokens_plain = Vec::new();

    let title_hanzi = if raw_title.is_ascii() {
        title_norm = Zeroizing::new(raw_title.to_ascii_lowercase());
        tokenize_ascii_fast(raw_title, &mut title_tokens_plain);
        collect_multilingual_tokens(raw_title, &mut title_tokens_plain);
        Vec::new()
    } else {
        let mapped = normalize_with_spans(raw_title);
        title_norm = Zeroizing::new(mapped.iter().map(|m| m.ch).collect::<String>());
        for ts in tokenize_mapped(&mapped) {
            title_tokens_plain.push(ts.text);
        }
        collect_multilingual_tokens(raw_title, &mut title_tokens_plain);
        extract_hanzi_from_mapped(&mapped)
    };

    let title_mask = char_bitmask(title_norm.as_str());
    let title_initials = Zeroizing::new(extract_boundary_initials(raw_title));

    push_alias_group_ids_norm(title_norm.as_str(), &mut alias_groups);
    for t in &title_tokens_plain {
        push_alias_group_ids_norm(t, &mut alias_groups);
        record_posting(postings, slot, t.as_str(), true);
    }
    if title_initials.len() >= 2 {
        record_posting(postings, slot, title_initials.as_str(), false);
    }
    if !title_hanzi.is_empty() {
        py_scratch.clear();
        collect_pinyin_index_tokens(&title_hanzi, py_scratch);
        for p in py_scratch.drain(..) {
            record_posting(postings, slot, p.as_str(), false);
        }
    }

    let title_tokens: Vec<Zeroizing<String>> = title_tokens_plain
        .into_iter()
        .map(Zeroizing::new)
        .collect();

    let subtitle_norm = Zeroizing::new(normalize_simple(doc.subtitle.as_str()));

    // 2. Username
    let username_norm = doc.username.as_deref().map(|u| {
        let norm = normalize_simple(u);
        index_field_tokens(u, slot, true, postings, ascii_buf, py_scratch);
        record_posting(postings, slot, norm.as_str(), true);
        Zeroizing::new(norm)
    });

    // 3. URIs (PSL eTLD+1 + subdomains + paths + alias graph)
    let mut parsed_uris = Vec::with_capacity(doc.uris.len());
    for u in &doc.uris {
        if let Some(parsed) = parse_uri(u.as_str()) {
            push_alias_group_ids_norm(&parsed.host, &mut alias_groups);
            push_alias_group_ids_norm(&parsed.etld1, &mut alias_groups);
            record_posting(postings, slot, &parsed.host, true);
            if parsed.etld1 != parsed.host {
                record_posting(postings, slot, &parsed.etld1, true);
            }
            for sub in &parsed.subdomain_tokens {
                push_alias_group_ids_norm(sub, &mut alias_groups);
                record_posting(postings, slot, sub, true);
            }
            for pt in &parsed.path_tokens {
                record_posting(postings, slot, pt, false);
            }
            parsed_uris.push(parsed);
        }
    }

    // 4. Folder / Collections / Vault / Tags / Template
    let folder_norm = doc.folder_name.as_deref().map(|f| {
        index_field_tokens(f, slot, true, postings, ascii_buf, py_scratch);
        Zeroizing::new(normalize_simple(f))
    });
    let collections_norm: Vec<Zeroizing<String>> = doc
        .collection_names
        .iter()
        .map(|c| {
            index_field_tokens(c.as_str(), slot, true, postings, ascii_buf, py_scratch);
            Zeroizing::new(normalize_simple(c.as_str()))
        })
        .collect();
    let vault_norm = doc.vault_name.as_deref().map(|v| {
        index_field_tokens(v, slot, false, postings, ascii_buf, py_scratch);
        Zeroizing::new(normalize_simple(v))
    });
    let tags_norm: Vec<Zeroizing<String>> = doc
        .tags
        .iter()
        .map(|t| {
            index_field_tokens(t.as_str(), slot, true, postings, ascii_buf, py_scratch);
            Zeroizing::new(normalize_simple(t.as_str()))
        })
        .collect();
    let template_norm = doc.template_kind.as_deref().map(|t| {
        index_field_tokens(t, slot, true, postings, ascii_buf, py_scratch);
        let norm = normalize_simple(t);
        push_alias_group_ids_norm(&norm, &mut alias_groups);
        Zeroizing::new(norm)
    });
    record_posting(postings, slot, doc.kind.canonical_name(), false);

    // 5. Card (brand, holder, last4 ONLY)
    let card_brand_norm = doc.card_brand.as_deref().map(|b| {
        index_field_tokens(b, slot, true, postings, ascii_buf, py_scratch);
        let norm = normalize_simple(b);
        push_alias_group_ids_norm(&norm, &mut alias_groups);
        Zeroizing::new(norm)
    });
    let card_holder_norm = doc.card_holder.as_deref().map(|h| {
        index_field_tokens(h, slot, false, postings, ascii_buf, py_scratch);
        Zeroizing::new(normalize_simple(h))
    });
    let card_last4_norm = doc.card_last4.as_deref().map(|l4| {
        let norm = normalize_simple(l4);
        record_posting(postings, slot, norm.as_str(), false);
        Zeroizing::new(norm)
    });

    // 6. Identity (non-secret parts only)
    let identity_norm: Vec<Zeroizing<String>> = doc
        .identity_parts
        .iter()
        .map(|p| {
            index_field_tokens(p.as_str(), slot, false, postings, ascii_buf, py_scratch);
            Zeroizing::new(normalize_simple(p.as_str()))
        })
        .collect();

    // 7. Passkeys
    let passkey_norm: Vec<(Zeroizing<String>, Zeroizing<String>)> = doc
        .passkeys
        .iter()
        .map(|pk| {
            index_field_tokens(pk.rp_id.as_str(), slot, true, postings, ascii_buf, py_scratch);
            index_field_tokens(pk.user_name.as_str(), slot, false, postings, ascii_buf, py_scratch);
            let rp_norm = normalize_simple(pk.rp_id.as_str());
            push_alias_group_ids_norm(&rp_norm, &mut alias_groups);
            (
                Zeroizing::new(rp_norm),
                Zeroizing::new(normalize_simple(pk.user_name.as_str())),
            )
        })
        .collect();

    // 8. SSH Public Key & Fingerprint (private key never present)
    let ssh_pub_norm = doc.ssh_public_key.as_deref().map(|s| {
        index_field_tokens(s, slot, false, postings, ascii_buf, py_scratch);
        Zeroizing::new(normalize_simple(s))
    });
    let ssh_fp_norm = doc.ssh_key_fingerprint.as_deref().map(|s| {
        index_field_tokens(s, slot, false, postings, ascii_buf, py_scratch);
        Zeroizing::new(normalize_simple(s))
    });

    // 9. Custom fields (non-hidden label+value) + hidden field labels ONLY
    let custom_fields_norm: Vec<(Zeroizing<String>, Zeroizing<String>)> = doc
        .custom_fields
        .iter()
        .map(|cf| {
            index_field_tokens(cf.label.as_str(), slot, false, postings, ascii_buf, py_scratch);
            index_field_tokens(cf.value.as_str(), slot, false, postings, ascii_buf, py_scratch);
            let val_norm = normalize_simple(cf.value.as_str());
            push_alias_group_ids_norm(&val_norm, &mut alias_groups);
            (
                Zeroizing::new(normalize_simple(cf.label.as_str())),
                Zeroizing::new(val_norm),
            )
        })
        .collect();
    let hidden_labels_norm: Vec<Zeroizing<String>> = doc
        .hidden_field_labels
        .iter()
        .map(|hl| {
            index_field_tokens(hl.as_str(), slot, false, postings, ascii_buf, py_scratch);
            Zeroizing::new(normalize_simple(hl.as_str()))
        })
        .collect();

    // 10. Attachments (names only)
    let attachments_norm: Vec<Zeroizing<String>> = doc
        .attachment_names
        .iter()
        .map(|a| {
            index_field_tokens(a.as_str(), slot, false, postings, ascii_buf, py_scratch);
            Zeroizing::new(normalize_simple(a.as_str()))
        })
        .collect();

    // 11. Notes
    let notes_norm = doc.notes.as_deref().map(|n| {
        index_field_tokens(n, slot, false, postings, ascii_buf, py_scratch);
        Zeroizing::new(normalize_simple(n))
    });

    for &gid in &alias_groups {
        let list = alias_postings.entry(gid).or_default();
        if list.last().copied() != Some(slot) {
            list.push(slot);
        }
    }

    IndexedDoc {
        doc,
        title_norm,
        title_tokens,
        title_initials,
        title_hanzi,
        title_mask,
        subtitle_norm,
        username_norm,
        parsed_uris,
        alias_groups,
        folder_norm,
        collections_norm,
        vault_norm,
        tags_norm,
        template_norm,
        card_brand_norm,
        card_holder_norm,
        card_last4_norm,
        identity_norm,
        passkey_norm,
        ssh_pub_norm,
        ssh_fp_norm,
        custom_fields_norm,
        hidden_labels_norm,
        attachments_norm,
        notes_norm,
    }
}

fn index_field_tokens(
    raw: &str,
    slot: u32,
    is_primary: bool,
    postings: &mut FxMap<ZKey, (Vec<u32>, bool)>,
    ascii_buf: &mut String,
    py_scratch: &mut Vec<String>,
) {
    if raw.is_empty() {
        return;
    }
    if raw.is_ascii() {
        record_ascii_tokens(raw, slot, is_primary, postings, ascii_buf);
        return;
    }
    let mapped = normalize_with_spans(raw);
    for ts in tokenize_mapped(&mapped) {
        record_posting(postings, slot, ts.text.as_str(), is_primary);
    }
    let hanzi = extract_hanzi_from_mapped(&mapped);
    if !hanzi.is_empty() {
        py_scratch.clear();
        collect_pinyin_index_tokens(&hanzi, py_scratch);
        for p in py_scratch.drain(..) {
            record_posting(postings, slot, p.as_str(), false);
        }
    }
}
