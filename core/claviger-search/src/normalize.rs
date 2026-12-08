//! Unicode NFKC/fullwidth folding, Latin diacritic stripping, case folding, S2T folding,
//! camelCase/multi-delimiter tokenization, and Hanzi -> Pinyin span tracking.
//!
//! Self-contained pure Rust (zero external Unicode crate dependencies) so it compiles cleanly
//! inside pinned Bitwarden `sdk-internal` workspaces across macOS, iOS, Android, WASM, and CLI.

use crate::{
    model::HighlightRange,
    pinyin_data::{contextual_primary_pinyin, is_cjk, pinyin_readings, to_simplified},
};

/// Returns true if `c` is a Unicode combining diacritical mark (Mn) to be stripped.
#[inline]
fn is_combining_diacritic(c: char) -> bool {
    let cp = c as u32;
    (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
}

/// Folds fullwidth ASCII (`U+FF01..=U+FF5E`), Latin accented letters, common ligatures,
/// and Traditional->Simplified Hanzi into lowercase base characters.
fn fold_non_ascii_char(c: char, out: &mut impl FnMut(char)) {
    if is_combining_diacritic(c) {
        return;
    }
    if is_cjk(c) {
        out(to_simplified(c));
        return;
    }
    let cp = c as u32;
    // Fullwidth ASCII variants (`！`..`～` -> `!`..`~`, ideographic space -> ` `)
    if (0xFF01..=0xFF5E).contains(&cp) {
        if let Some(ascii) = char::from_u32(cp - 0xFEE0) {
            out(ascii.to_ascii_lowercase());
            return;
        }
    }
    if cp == 0x3000 || cp == 0x00A0 {
        out(' ');
        return;
    }
    // Common typographic ligatures & multi-char Latin folds
    match c {
        'ß' | 'ẞ' => {
            out('s');
            out('s');
            return;
        }
        'æ' | 'Æ' => {
            out('a');
            out('e');
            return;
        }
        'œ' | 'Œ' => {
            out('o');
            out('e');
            return;
        }
        'ﬁ' => {
            out('f');
            out('i');
            return;
        }
        'ﬂ' => {
            out('f');
            out('l');
            return;
        }
        'ﬀ' => {
            out('f');
            out('f');
            return;
        }
        'ﬃ' => {
            out('f');
            out('f');
            out('i');
            return;
        }
        'ﬄ' => {
            out('f');
            out('f');
            out('l');
            return;
        }
        _ => {}
    }

    // Latin-1 Supplement & Latin Extended-A/B diacritic base folding
    let folded: Option<char> = match c {
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'Ā' | 'ā'
        | 'Ă' | 'ă' | 'Ą' | 'ą' | 'Ǎ' | 'ǎ' => Some('a'),
        'Ç' | 'ç' | 'Ć' | 'ć' | 'Ĉ' | 'ĉ' | 'Ċ' | 'ċ' | 'Č' | 'č' => Some('c'),
        'Ď' | 'ď' | 'Đ' | 'đ' | 'Ð' | 'ð' => Some('d'),
        'È' | 'É' | 'Ê' | 'Ë' | 'è' | 'é' | 'ê' | 'ë' | 'Ē' | 'ē' | 'Ĕ' | 'ĕ' | 'Ė' | 'ė'
        | 'Ę' | 'ę' | 'Ě' | 'ě' => Some('e'),
        'Ĝ' | 'ĝ' | 'Ğ' | 'ğ' | 'Ġ' | 'ġ' | 'Ģ' | 'ģ' => Some('g'),
        'Ĥ' | 'ĥ' | 'Ħ' | 'ħ' => Some('h'),
        'Ì' | 'Í' | 'Î' | 'Ï' | 'ì' | 'í' | 'î' | 'ï' | 'Ĩ' | 'ĩ' | 'Ī' | 'ī' | 'Ĭ' | 'ĭ'
        | 'Į' | 'į' | 'İ' | 'ı' | 'Ǐ' | 'ǐ' => Some('i'),
        'Ĵ' | 'ĵ' => Some('j'),
        'Ķ' | 'ķ' => Some('k'),
        'Ĺ' | 'ĺ' | 'Ļ' | 'ļ' | 'Ľ' | 'ľ' | 'Ŀ' | 'ŀ' | 'Ł' | 'ł' => Some('l'),
        'Ñ' | 'ñ' | 'Ń' | 'ń' | 'Ņ' | 'ņ' | 'Ň' | 'ň' => Some('n'),
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'Ō' | 'ō'
        | 'Ŏ' | 'ŏ' | 'Ő' | 'ő' | 'Ǒ' | 'ǒ' => Some('o'),
        'Ŕ' | 'ŕ' | 'Ŗ' | 'ŗ' | 'Ř' | 'ř' => Some('r'),
        'Ś' | 'ś' | 'Ŝ' | 'ŝ' | 'Ş' | 'ş' | 'Š' | 'š' | 'Ș' | 'ș' => Some('s'),
        'Ţ' | 'ţ' | 'Ť' | 'ť' | 'Ŧ' | 'ŧ' | 'Ț' | 'ț' => Some('t'),
        'Ù' | 'Ú' | 'Û' | 'Ü' | 'ù' | 'ú' | 'û' | 'ü' | 'Ũ' | 'ũ' | 'Ū' | 'ū' | 'Ŭ' | 'ŭ'
        | 'Ů' | 'ů' | 'Ű' | 'ű' | 'Ų' | 'ų' | 'Ǔ' | 'ǔ' => Some('u'),
        'Ŵ' | 'ŵ' => Some('w'),
        'Ý' | 'ý' | 'ÿ' | 'Ÿ' | 'Ŷ' | 'ŷ' => Some('y'),
        'Ź' | 'ź' | 'Ż' | 'ż' | 'Ž' | 'ž' => Some('z'),
        _ => None,
    };

    if let Some(base) = folded {
        out(base);
        return;
    }

    for lc in c.to_lowercase() {
        out(if is_cjk(lc) { to_simplified(lc) } else { lc });
    }
}

/// A single normalized character mapped back to its exact span in the original source string.
#[derive(Debug, Clone, Copy)]
pub struct MappedChar {
    pub ch: char,
    pub byte_start: usize,
    pub byte_end: usize,
    pub utf16_start: usize,
    pub utf16_end: usize,
    /// True if the original character started an uppercase transition (for camelCase splitting).
    pub was_upper: bool,
}

/// A normalized token together with its exact span in the original source string.
#[derive(Debug, Clone)]
pub struct TokenSpan {
    pub text: String,
    pub range: HighlightRange,
    /// True if this token was split from a larger compound token (e.g. `github` from `GitHubProd2`).
    pub is_subtoken: bool,
}

/// A contiguous run of CJK Hanzi characters with precomputed phrase-aware Pinyin and polyphones.
#[derive(Debug, Clone)]
pub struct HanziCharInfo {
    pub simplified: char,
    pub range: HighlightRange,
    /// Primary Pinyin syllable (phrase-aware, e.g. `hang` for `行` in `银行`).
    pub primary: &'static str,
    /// All candidate Pinyin readings (primary first).
    pub readings: Vec<&'static str>,
}

/// Fast ASCII-aware normalizer: fullwidth/NFKC + strip diacritics + lowercase + Traditional->Simplified.
pub fn normalize_simple(input: &str) -> String {
    if input.is_ascii() {
        return input.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            fold_non_ascii_char(c, &mut |fc| out.push(fc));
        }
    }
    out
}

/// Normalizes `input` while preserving exact UTF-8 byte & UTF-16 code unit spans per character.
pub fn normalize_with_spans(input: &str) -> Vec<MappedChar> {
    let mut out = Vec::with_capacity(input.len());
    let mut utf16_pos = 0usize;

    if input.is_ascii() {
        for (byte_idx, &b) in input.as_bytes().iter().enumerate() {
            out.push(MappedChar {
                ch: b.to_ascii_lowercase() as char,
                byte_start: byte_idx,
                byte_end: byte_idx + 1,
                utf16_start: byte_idx,
                utf16_end: byte_idx + 1,
                was_upper: b.is_ascii_uppercase(),
            });
        }
        return out;
    }

    for (byte_start, orig_ch) in input.char_indices() {
        let byte_end = byte_start + orig_ch.len_utf8();
        let utf16_len = orig_ch.len_utf16();
        let utf16_start = utf16_pos;
        let utf16_end = utf16_start + utf16_len;
        utf16_pos = utf16_end;

        if orig_ch.is_ascii() {
            out.push(MappedChar {
                ch: orig_ch.to_ascii_lowercase(),
                byte_start,
                byte_end,
                utf16_start,
                utf16_end,
                was_upper: orig_ch.is_ascii_uppercase(),
            });
        } else {
            let was_upper = orig_ch.is_uppercase();
            fold_non_ascii_char(orig_ch, &mut |mapped| {
                out.push(MappedChar {
                    ch: mapped,
                    byte_start,
                    byte_end,
                    utf16_start,
                    utf16_end,
                    was_upper,
                });
            });
        }
    }
    out
}

#[inline]
fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || is_cjk(c)
}

#[inline]
fn span_of(chars: &[MappedChar], start: usize, end: usize) -> HighlightRange {
    let first = chars[start];
    let last = chars[end - 1];
    HighlightRange {
        byte_start: first.byte_start,
        byte_end: last.byte_end,
        utf16_start: first.utf16_start,
        utf16_end: last.utf16_end,
    }
}

/// Tokenizes `input` with multi-delimiter splitting, camelCase splitting, letter<->digit
/// boundary splitting, and CJK separation, preserving exact UTF-8/UTF-16 highlight spans.
///
/// Example: `"GitHubProd2"` -> `["githubprod2", "github", "prod", "2"]`.
pub fn tokenize_with_spans(input: &str) -> Vec<TokenSpan> {
    let mapped = normalize_with_spans(input);
    tokenize_mapped(&mapped)
}

/// Fast ASCII-only tokenizer for index construction (avoids `MappedChar` vector allocation).
pub fn tokenize_ascii_fast(input: &str, out: &mut Vec<String>) {
    let bytes = input.as_bytes();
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
        let mut whole = String::with_capacity(word.len());
        for &b in word {
            whole.push(b.to_ascii_lowercase() as char);
        }
        out.push(whole);

        // Emit camelCase / letter<->digit subtokens if any boundaries exist.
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
                    let sub = &word[sub_start..j];
                    let mut s = String::with_capacity(sub.len());
                    for &b in sub {
                        s.push(b.to_ascii_lowercase() as char);
                    }
                    out.push(s);
                    sub_start = j;
                }
            }
            if emitted_split && sub_start < word.len() {
                let sub = &word[sub_start..];
                let mut s = String::with_capacity(sub.len());
                for &b in sub {
                    s.push(b.to_ascii_lowercase() as char);
                }
                out.push(s);
            }
        }
    }
}

/// Tokenizes an already-normalized `MappedChar` slice.
pub fn tokenize_mapped(mapped: &[MappedChar]) -> Vec<TokenSpan> {
    let mut tokens = Vec::new();
    let len = mapped.len();
    let mut i = 0usize;

    while i < len {
        if !is_token_char(mapped[i].ch) {
            i += 1;
            continue;
        }
        // CJK runs are emitted as a contiguous token plus individual Hanzi subtokens
        if is_cjk(mapped[i].ch) {
            let start = i;
            while i < len && is_cjk(mapped[i].ch) {
                i += 1;
            }
            let text: String = mapped[start..i].iter().map(|m| m.ch).collect();
            tokens.push(TokenSpan {
                text,
                range: span_of(mapped, start, i),
                is_subtoken: false,
            });
            continue;
        }

        // Alphanumeric Latin/digit compound run
        let start = i;
        while i < len && is_token_char(mapped[i].ch) && !is_cjk(mapped[i].ch) {
            i += 1;
        }
        let whole_text: String = mapped[start..i].iter().map(|m| m.ch).collect();
        tokens.push(TokenSpan {
            text: whole_text,
            range: span_of(mapped, start, i),
            is_subtoken: false,
        });

        // Emit camelCase and letter<->digit subtokens
        if i - start > 1 {
            let mut sub_start = start;
            let mut had_split = false;
            for j in (start + 1)..i {
                let prev = mapped[j - 1];
                let curr = mapped[j];
                let next_lower =
                    j + 1 < i && mapped[j + 1].ch.is_alphabetic() && !mapped[j + 1].was_upper;
                let camel = (!prev.was_upper && prev.ch.is_alphabetic() && curr.was_upper)
                    || (prev.was_upper && curr.was_upper && next_lower);
                let num_edge = prev.ch.is_ascii_digit() != curr.ch.is_ascii_digit();
                if camel || num_edge {
                    had_split = true;
                    let sub_text: String = mapped[sub_start..j].iter().map(|m| m.ch).collect();
                    tokens.push(TokenSpan {
                        text: sub_text,
                        range: span_of(mapped, sub_start, j),
                        is_subtoken: true,
                    });
                    sub_start = j;
                }
            }
            if had_split && sub_start < i {
                let sub_text: String = mapped[sub_start..i].iter().map(|m| m.ch).collect();
                tokens.push(TokenSpan {
                    text: sub_text,
                    range: span_of(mapped, sub_start, i),
                    is_subtoken: true,
                });
            }
        }
    }

    tokens
}

/// Extracts all Hanzi characters from `input` with phrase-aware primary Pinyin,
/// all polyphone readings, and exact original UTF-8/UTF-16 spans.
pub fn extract_hanzi_info(input: &str) -> Vec<HanziCharInfo> {
    if input.is_ascii() {
        return Vec::new();
    }
    let mapped = normalize_with_spans(input);
    extract_hanzi_from_mapped(&mapped)
}

/// Extracts Hanzi Pinyin metadata from an already-normalized `MappedChar` slice.
pub fn extract_hanzi_from_mapped(mapped: &[MappedChar]) -> Vec<HanziCharInfo> {
    let cjk_positions: Vec<usize> = mapped
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| is_cjk(m.ch).then_some(idx))
        .collect();
    if cjk_positions.is_empty() {
        return Vec::new();
    }

    let mut result = Vec::with_capacity(cjk_positions.len());
    for (pos_i, &m_idx) in cjk_positions.iter().enumerate() {
        let curr = mapped[m_idx];
        // Adjacent CJK neighbors (only if immediately adjacent in mapped text)
        let prev_cjk = if pos_i > 0 && cjk_positions[pos_i - 1] + 1 == m_idx {
            Some(mapped[m_idx - 1].ch)
        } else {
            None
        };
        let next_cjk = if pos_i + 1 < cjk_positions.len() && cjk_positions[pos_i + 1] == m_idx + 1 {
            Some(mapped[m_idx + 1].ch)
        } else {
            None
        };

        let base_readings = pinyin_readings(curr.ch);
        let ctx = contextual_primary_pinyin(prev_cjk, curr.ch, next_cjk);
        let mut readings: Vec<&'static str> = Vec::with_capacity(base_readings.len() + 1);
        if let Some(c_py) = ctx {
            readings.push(c_py);
        }
        for &r in base_readings {
            if !r.is_empty() && !readings.contains(&r) {
                readings.push(r);
            }
        }
        let primary = readings.first().copied().unwrap_or("");
        result.push(HanziCharInfo {
            simplified: curr.ch,
            range: HighlightRange {
                byte_start: curr.byte_start,
                byte_end: curr.byte_end,
                utf16_start: curr.utf16_start,
                utf16_end: curr.utf16_end,
            },
            primary,
            readings,
        });
    }
    result
}

/// Produces indexable Pinyin tokens (full contiguous strings, initials, individual syllables,
/// and 2..=6 initial n-grams including polyphone variants) for a Hanzi sequence.
pub fn collect_pinyin_index_tokens(hanzi: &[HanziCharInfo], out: &mut Vec<String>) {
    if hanzi.is_empty() {
        return;
    }

    // Split into contiguous runs (using byte adjacency — adjacent Hanzi in source)
    let mut run_start = 0usize;
    while run_start < hanzi.len() {
        let mut run_end = run_start + 1;
        while run_end < hanzi.len()
            && hanzi[run_end].range.byte_start == hanzi[run_end - 1].range.byte_end
        {
            run_end += 1;
        }
        let run = &hanzi[run_start..run_end];

        // Primary full Pinyin & primary initials
        let mut full = String::new();
        let mut initials = String::with_capacity(run.len());
        for h in run {
            if !h.primary.is_empty() {
                full.push_str(h.primary);
                if let Some(first) = h.primary.chars().next() {
                    initials.push(first);
                }
            }
            for &r in &h.readings {
                if !r.is_empty() {
                    out.push(r.to_owned());
                }
            }
        }
        if !full.is_empty() {
            out.push(full);
        }
        if !initials.is_empty() {
            out.push(initials.clone());
            // Emit contiguous initial substrings (len 2..=6) for O(1) lookup of e.g. `zgyh`, `yh`, `zg`
            let init_bytes = initials.as_bytes();
            let max_n = init_bytes.len().min(6);
            for start in 0..init_bytes.len() {
                for n in 2..=max_n {
                    if start + n <= init_bytes.len() {
                        if let Ok(sub) = std::str::from_utf8(&init_bytes[start..start + n]) {
                            out.push(sub.to_owned());
                        }
                    }
                }
            }
        }

        // Emit 2-char and 3-char compound Pinyin (e.g. `yinhang`, `zhongguo`, `weixin`, `zhifubao`)
        for start in 0..run.len() {
            let mut acc = String::new();
            for offset in 0..4.min(run.len() - start) {
                let p = run[start + offset].primary;
                if p.is_empty() {
                    break;
                }
                acc.push_str(p);
                if offset >= 1 {
                    out.push(acc.clone());
                }
            }
        }

        // Emit polyphone alternate initials for runs up to 8 chars with at least one polyphone
        if run.len() <= 8 && run.iter().any(|h| h.readings.len() > 1) {
            let mut alt_variants = vec![String::new()];
            for h in run {
                let mut distinct_inits: Vec<char> = Vec::new();
                for &r in &h.readings {
                    if let Some(ic) = r.chars().next() {
                        if !distinct_inits.contains(&ic) {
                            distinct_inits.push(ic);
                        }
                    }
                }
                if distinct_inits.is_empty() {
                    continue;
                }
                let mut next_variants = Vec::new();
                for base in &alt_variants {
                    for &ic in &distinct_inits {
                        if next_variants.len() < 16 {
                            let mut s = base.clone();
                            s.push(ic);
                            next_variants.push(s);
                        }
                    }
                }
                alt_variants = next_variants;
            }
            for v in alt_variants {
                if !v.is_empty() && v != initials {
                    out.push(v);
                }
            }
        }

        run_start = run_end;
    }
}

/// Computes a 32-bit character presence bitmask for fast fuzzy prefiltering.
#[inline]
pub fn char_bitmask(s: &str) -> u32 {
    let mut mask = 0u32;
    for b in s.bytes() {
        if b.is_ascii_lowercase() {
            mask |= 1u32 << (b - b'a');
        } else if b.is_ascii_uppercase() {
            mask |= 1u32 << (b - b'A');
        } else if b.is_ascii_digit() {
            mask |= 1u32 << (26 + (b - b'0') % 6);
        }
    }
    mask
}

/// Finds exact normalized substring highlight ranges inside `raw` for `query_norm`.
pub fn find_substring_ranges(raw: &str, query_norm: &str) -> Vec<HighlightRange> {
    if query_norm.is_empty() || raw.is_empty() {
        return Vec::new();
    }
    // Fast path for pure ASCII
    if raw.is_ascii() && query_norm.is_ascii() {
        let lower = raw.to_ascii_lowercase();
        let mut ranges = Vec::new();
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(query_norm) {
            let start = search_from + pos;
            let end = start + query_norm.len();
            ranges.push(HighlightRange {
                byte_start: start,
                byte_end: end,
                utf16_start: start,
                utf16_end: end,
            });
            search_from = end;
            if ranges.len() >= 4 {
                break;
            }
        }
        return ranges;
    }

    let mapped = normalize_with_spans(raw);
    let q_chars: Vec<char> = query_norm.chars().collect();
    if q_chars.is_empty() || mapped.len() < q_chars.len() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i + q_chars.len() <= mapped.len() {
        let mut matched = true;
        for (k, &qc) in q_chars.iter().enumerate() {
            if mapped[i + k].ch != qc {
                matched = false;
                break;
            }
        }
        if matched {
            ranges.push(span_of(&mapped, i, i + q_chars.len()));
            i += q_chars.len();
            if ranges.len() >= 4 {
                break;
            }
        } else {
            i += 1;
        }
    }
    ranges
}

/// Merges overlapping or adjacent highlight ranges in sorted order.
pub fn merge_highlight_ranges(mut ranges: Vec<HighlightRange>) -> Vec<HighlightRange> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_by_key(|r| (r.byte_start, r.byte_end));
    let mut merged: Vec<HighlightRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut() {
            if r.byte_start <= last.byte_end {
                if r.byte_end > last.byte_end {
                    last.byte_end = r.byte_end;
                    last.utf16_end = r.utf16_end;
                }
                continue;
            }
        }
        merged.push(r);
    }
    merged
}
