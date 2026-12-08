//! Fuzzy matching (bounded Optimal String Alignment / Damerau-Levenshtein),
//! English acronym & word-boundary subsequence matching, and Pinyin-to-Hanzi
//! span matching.

use crate::{
    model::HighlightRange,
    normalize::{merge_highlight_ranges, normalize_with_spans, HanziCharInfo},
};

/// Returns the permitted Damerau-Levenshtein edit distance for a query token length.
/// - `len < 4`: `0` (exact/prefix/acronym/pinyin only)
/// - `len 4..=6`: `1`
/// - `len >= 7`: `2`
#[inline]
pub fn max_fuzzy_distance(char_len: usize) -> usize {
    if char_len < 4 {
        0
    } else if char_len <= 6 {
        1
    } else {
        2
    }
}

/// Bounded Optimal String Alignment (Damerau-Levenshtein) distance where adjacent
/// transpositions count as 1 edit (`gihub` <-> `github`, `gituhb` <-> `github`).
///
/// Uses stack buffers for common token lengths (<= 60 chars) for zero-allocation hot loops.
/// Returns `None` immediately if distance exceeds `max_dist`.
pub fn bounded_osa(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    if a == b {
        return Some(0);
    }
    if max_dist == 0 {
        return None;
    }

    // Fast ASCII byte path (99%+ of vault tokens)
    if a.is_ascii() && b.is_ascii() {
        let ab = a.as_bytes();
        let bb = b.as_bytes();
        let m = ab.len();
        let n = bb.len();
        if m.abs_diff(n) > max_dist {
            return None;
        }
        if m == 0 {
            return (n <= max_dist).then_some(n);
        }
        if n == 0 {
            return (m <= max_dist).then_some(m);
        }
        return bounded_osa_slice(ab, bb, max_dist);
    }

    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.len().abs_diff(bc.len()) > max_dist {
        return None;
    }
    bounded_osa_slice(&ac, &bc, max_dist)
}

fn bounded_osa_slice<T: PartialEq>(a: &[T], b: &[T], max_dist: usize) -> Option<usize> {
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > max_dist {
        return None;
    }
    let inf = max_dist + 1;

    // Stack-allocated path for tokens up to 62 elements (zero heap allocation!)
    if n <= 62 {
        let mut prev2 = [0usize; 64];
        let mut prev1 = [0usize; 64];
        let mut curr = [0usize; 64];
        for (j, slot) in prev1.iter_mut().enumerate().take(n + 1) {
            *slot = j;
        }
        for i in 1..=m {
            curr[0] = i;
            let j_lo = i.saturating_sub(max_dist).max(1);
            let j_hi = (i + max_dist).min(n);
            if j_lo > 1 {
                curr[j_lo - 1] = inf;
            }
            let mut row_min = curr[0];
            for j in j_lo..=j_hi {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                let del = prev1[j] + 1;
                let ins = curr[j - 1] + 1;
                let sub = prev1[j - 1] + cost;
                let mut best = del.min(ins).min(sub);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    let trans = prev2[j - 2] + 1;
                    if trans < best {
                        best = trans;
                    }
                }
                curr[j] = best;
                if best < row_min {
                    row_min = best;
                }
            }
            if j_hi < n {
                curr[j_hi + 1] = inf;
            }
            if row_min > max_dist {
                return None;
            }
            prev2[..=n].copy_from_slice(&prev1[..=n]);
            prev1[..=n].copy_from_slice(&curr[..=n]);
        }
        return (prev1[n] <= max_dist).then_some(prev1[n]);
    }

    // Heap fallback for unusually long tokens (> 62 chars)
    let mut prev2 = vec![0usize; n + 1];
    let mut prev1: Vec<usize> = (0..=n).collect();
    let mut curr = vec![inf; n + 1];
    for i in 1..=m {
        curr[0] = i;
        let j_lo = i.saturating_sub(max_dist).max(1);
        let j_hi = (i + max_dist).min(n);
        if j_lo > 1 {
            curr[j_lo - 1] = inf;
        }
        let mut row_min = curr[0];
        for j in j_lo..=j_hi {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (prev1[j] + 1).min(curr[j - 1] + 1).min(prev1[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
            if best < row_min {
                row_min = best;
            }
        }
        if j_hi < n {
            curr[j_hi + 1] = inf;
        }
        if row_min > max_dist {
            return None;
        }
        prev2.copy_from_slice(&prev1);
        prev1.copy_from_slice(&curr);
    }
    (prev1[n] <= max_dist).then_some(prev1[n])
}

/// Strength of an English acronym / word-boundary subsequence match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcronymMatchKind {
    /// Every query char matched a word-start or camelCase boundary (e.g. `gh` -> `GitHub`, `ghe` -> `GitHub Enterprise`).
    ExactAcronym,
    /// Word-boundary anchored subsequence (e.g. `gbe` -> `GitHub Enterprise`).
    BoundarySubsequence,
}

/// Extracts compact word-start / camelCase boundary initials string for fast indexing
/// (e.g. `"GitHub Enterprise"` -> `"ghe"`, `"GitHub"` -> `"gh"`).
pub fn extract_boundary_initials(raw: &str) -> String {
    if raw.is_ascii() {
        let bytes = raw.as_bytes();
        let mut initials = String::with_capacity(8);
        for (i, &b) in bytes.iter().enumerate() {
            if !b.is_ascii_alphanumeric() {
                continue;
            }
            let is_boundary = if i == 0 {
                true
            } else {
                let prev = bytes[i - 1];
                !prev.is_ascii_alphanumeric()
                    || (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                    || (prev.is_ascii_digit() != b.is_ascii_digit())
            };
            if is_boundary {
                initials.push(b.to_ascii_lowercase() as char);
            }
        }
        return initials;
    }

    let mapped = normalize_with_spans(raw);
    let mut initials = String::new();
    for i in 0..mapped.len() {
        let curr = mapped[i];
        if !curr.ch.is_ascii_alphanumeric() {
            continue;
        }
        let is_boundary = if i == 0 {
            true
        } else {
            let prev = mapped[i - 1];
            !prev.ch.is_ascii_alphanumeric()
                || (!prev.was_upper && prev.ch.is_ascii_alphabetic() && curr.was_upper)
                || (prev.ch.is_ascii_digit() != curr.ch.is_ascii_digit())
        };
        if is_boundary {
            initials.push(curr.ch);
        }
    }
    initials
}

/// Matches an ASCII query token (`len >= 2`) against `raw` as either an exact word/camelCase
/// acronym (`gh` -> `GitHub`) or a word-boundary subsequence (`gbe` -> `GitHub Enterprise`),
/// returning the exact original highlight spans.
pub fn match_acronym_or_subsequence(
    raw: &str,
    query: &str,
) -> Option<(AcronymMatchKind, Vec<HighlightRange>)> {
    if query.len() < 2 || !query.is_ascii() || !query.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mapped = normalize_with_spans(raw);
    if mapped.len() < query.len() {
        return None;
    }
    let q: Vec<char> = query.chars().map(|c| c.to_ascii_lowercase()).collect();

    // Mark word-start & camelCase boundaries
    let mut is_boundary = vec![false; mapped.len()];
    let mut boundary_indices = Vec::new();
    for i in 0..mapped.len() {
        let curr = mapped[i];
        if !curr.ch.is_ascii_alphanumeric() {
            continue;
        }
        let b = if i == 0 {
            true
        } else {
            let prev = mapped[i - 1];
            !prev.ch.is_ascii_alphanumeric()
                || (!prev.was_upper && prev.ch.is_ascii_alphabetic() && curr.was_upper)
                || (prev.ch.is_ascii_digit() != curr.ch.is_ascii_digit())
        };
        if b {
            is_boundary[i] = true;
            boundary_indices.push(i);
        }
    }

    // Pass 1: Strict contiguous acronym prefix/substring over word/camelCase boundaries
    // e.g. `gh` -> `GitHub`, `aws` -> `Amazon Web Services`, `gbe` if boundaries were G, B, E
    if boundary_indices.len() >= q.len() {
        for start in 0..=boundary_indices.len() - q.len() {
            let mut ok = true;
            for (k, &qc) in q.iter().enumerate() {
                if mapped[boundary_indices[start + k]].ch != qc {
                    ok = false;
                    break;
                }
            }
            if ok {
                let ranges: Vec<HighlightRange> = (0..q.len())
                    .map(|k| {
                        let m = mapped[boundary_indices[start + k]];
                        HighlightRange {
                            byte_start: m.byte_start,
                            byte_end: m.byte_end,
                            utf16_start: m.utf16_start,
                            utf16_end: m.utf16_end,
                        }
                    })
                    .collect();
                return Some((AcronymMatchKind::ExactAcronym, merge_highlight_ranges(ranges)));
            }
        }
    }

    // Pass 2: Word-boundary anchored subsequence (requires query len >= 3, first char at boundary,
    // and at least 2 boundary matches so random prose doesn't false-match).
    if q.len() >= 3 && boundary_indices.len() >= 2 {
        // Try starting at each boundary matching q[0]
        for &start_idx in &boundary_indices {
            if mapped[start_idx].ch != q[0] {
                continue;
            }
            let mut picks = Vec::with_capacity(q.len());
            picks.push(start_idx);
            let mut boundary_hits = 1usize;
            let mut cursor = start_idx + 1;
            let mut matched_all = true;

            for &qc in &q[1..] {
                // Prefer a boundary match first if one exists before the end of the string
                let mut found = None;
                for idx in cursor..mapped.len() {
                    if mapped[idx].ch == qc && is_boundary[idx] {
                        found = Some((idx, true));
                        break;
                    }
                }
                if found.is_none() {
                    for (idx, item) in mapped.iter().enumerate().skip(cursor) {
                        if item.ch == qc {
                            found = Some((idx, false));
                            break;
                        }
                    }
                }
                if let Some((idx, was_b)) = found {
                    picks.push(idx);
                    if was_b {
                        boundary_hits += 1;
                    }
                    cursor = idx + 1;
                } else {
                    matched_all = false;
                    break;
                }
            }

            if matched_all && boundary_hits >= 2 {
                // Ensure the span isn't wildly spread across a huge paragraph
                let span_chars = picks[picks.len() - 1] - picks[0] + 1;
                if span_chars <= q.len() * 10 + 8 {
                    let ranges: Vec<HighlightRange> = picks
                        .into_iter()
                        .map(|idx| {
                            let m = mapped[idx];
                            HighlightRange {
                                byte_start: m.byte_start,
                                byte_end: m.byte_end,
                                utf16_start: m.utf16_start,
                                utf16_end: m.utf16_end,
                            }
                        })
                        .collect();
                    return Some((
                        AcronymMatchKind::BoundarySubsequence,
                        merge_highlight_ranges(ranges),
                    ));
                }
            }
        }
    }

    None
}

/// Strength of a Pinyin match against a Hanzi sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinyinMatchKind {
    /// Matched full Pinyin syllable(s) (e.g. `yinhang` -> `银行`, `zhongguo` -> `中国`).
    FullPinyin,
    /// Matched initials or mixed initials + syllables (e.g. `zgyh` -> `中国银行`, `wx` -> `微信`).
    Initials,
}

/// Matches an ASCII Pinyin query (`zgyh`, `yinhang`, `zg`, `yh`, `zgyinhang`, `wx`, etc.)
/// against a slice of [`HanziCharInfo`], returning the exact original UTF-8/UTF-16 highlight
/// range covering the matched Hanzi characters!
pub fn match_pinyin_spans(
    hanzi: &[HanziCharInfo],
    query: &str,
) -> Option<(PinyinMatchKind, HighlightRange)> {
    if hanzi.is_empty() || query.is_empty() || !query.is_ascii() {
        return None;
    }
    let q = query.to_ascii_lowercase();
    if !q.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let qb = q.as_bytes();

    // Try matching starting at every Hanzi character index; prefer earlier & full-pinyin matches.
    let mut best: Option<(PinyinMatchKind, usize, usize)> = None;

    for start in 0..hanzi.len() {
        if let Some((end, all_full)) = match_pinyin_from(hanzi, start, qb, true) {
            let kind = if all_full {
                PinyinMatchKind::FullPinyin
            } else {
                PinyinMatchKind::Initials
            };
            let better = match best {
                None => true,
                Some((prev_kind, prev_start, _)) => {
                    (kind == PinyinMatchKind::FullPinyin && prev_kind != PinyinMatchKind::FullPinyin)
                        || (kind == prev_kind && start < prev_start)
                }
            };
            if better {
                best = Some((kind, start, end));
                if kind == PinyinMatchKind::FullPinyin && start == 0 {
                    break;
                }
            }
        }
    }

    best.map(|(kind, start, end)| {
        let first = hanzi[start].range;
        let last = hanzi[end - 1].range;
        (
            kind,
            HighlightRange {
                byte_start: first.byte_start,
                byte_end: last.byte_end,
                utf16_start: first.utf16_start,
                utf16_end: last.utf16_end,
            },
        )
    })
}

/// Recursive syllable/initial matcher with backtracking over polyphone readings.
/// Returns `Some((end_hanzi_idx_exclusive, matched_all_full_syllables))`.
fn match_pinyin_from(
    hanzi: &[HanziCharInfo],
    idx: usize,
    rem: &[u8],
    all_full_so_far: bool,
) -> Option<(usize, bool)> {
    if rem.is_empty() {
        return Some((idx, all_full_so_far));
    }
    if idx >= hanzi.len() {
        return None;
    }

    let info = &hanzi[idx];

    // 1. Try matching full syllable first (prefer FullPinyin over initials)
    for &reading in &info.readings {
        let rb = reading.as_bytes();
        if rb.is_empty() {
            continue;
        }
        if rem.starts_with(rb) {
            if let Some(res) = match_pinyin_from(hanzi, idx + 1, &rem[rb.len()..], all_full_so_far)
            {
                return Some(res);
            }
        }
    }

    // 2. If remaining query is a prefix of a single syllable (tail completion, e.g. `zhongg` -> `中国` or `yinh` -> `银行`)
    if rem.len() >= 2 {
        for &reading in &info.readings {
            let rb = reading.as_bytes();
            if rb.len() > rem.len() && rb.starts_with(rem) {
                return Some((idx + 1, all_full_so_far));
            }
        }
    }

    // 3. Try matching single initial letter (e.g. `z` of `zhong` in `zgyh`)
    let mut tried_initial = [false; 26];
    for &reading in &info.readings {
        let rb = reading.as_bytes();
        if rb.is_empty() {
            continue;
        }
        let first = rb[0];
        if first == rem[0] && first.is_ascii_lowercase() {
            let slot = (first - b'a') as usize;
            if !tried_initial[slot] {
                tried_initial[slot] = true;
                if let Some(res) = match_pinyin_from(hanzi, idx + 1, &rem[1..], false) {
                    return Some(res);
                }
            }
        }
    }

    None
}
