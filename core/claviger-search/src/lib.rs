//! # `claviger-search` — Unified RAM-Only OmniSearch v2 Engine
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero disk I/O, explicit [`zeroize::Zeroizing`] memory
//! hygiene on every sensitive string, embedded static ~56 KB Hanzi -> Pinyin + S2T table,
//! PSL URL/alias graph, structured DSL query parser, bounded Damerau-Levenshtein typo tolerance,
//! English acronym/subsequence matching, context boosting, and encrypted-vault-ready frecency.

#![forbid(unsafe_code)]

pub mod frecency;
pub mod fuzzy;
pub mod index;
pub mod model;
pub mod normalize;
pub mod pinyin_data;
pub mod query;
pub mod redaction;
pub mod url_alias;

pub use frecency::FrecencyStore;
pub use index::SearchIndex;
pub use model::{
    AutocompleteSuggestion, DocKind, HighlightRange, LifecycleState, MatchField, MatchReason,
    RawCustomField, RawPasskeyMeta, RawVaultItem, SafeCustomField, SafePasskey, ScopeBuckets,
    SearchContext, SearchDoc, SearchHit, SearchRequest, SearchResponse, SearchScope,
};
pub use query::{ExplicitLifecycle, FieldFilter, HasFilter, IsFilter, QueryAst, QueryTerm};
pub use redaction::{build_search_doc, sanitize_search_doc};

#[cfg(test)]
mod unit_tests {
    use crate::{
        frecency::FrecencyStore,
        fuzzy::{bounded_osa, match_acronym_or_subsequence, match_pinyin_spans, max_fuzzy_distance, AcronymMatchKind, PinyinMatchKind},
        normalize::{extract_hanzi_info, normalize_simple, tokenize_with_spans},
        pinyin_data::{pinyin_readings, to_simplified},
        query::{ExplicitLifecycle, QueryAst, QueryTerm},
        url_alias::{expand_aliases, extract_etld1, parse_uri},
    };

    #[test]
    fn normalizer_handles_nfkc_diacritics_s2t_and_camelcase() {
        assert_eq!(normalize_simple("Café"), "cafe");
        assert_eq!(normalize_simple("ＧｉｔＨｕｂ"), "github");
        assert_eq!(normalize_simple("中國銀行"), "中国银行");
        assert_eq!(to_simplified('銀'), '银');
        assert_eq!(to_simplified('繁'), '繁');
        assert_eq!(to_simplified('體'), '体');

        let toks: Vec<String> = tokenize_with_spans("GitHubProd2")
            .into_iter()
            .map(|t| t.text)
            .collect();
        assert_eq!(toks, vec!["githubprod2", "git", "hub", "prod", "2"]);

        let toks2: Vec<String> = tokenize_with_spans("GithubProd2")
            .into_iter()
            .map(|t| t.text)
            .collect();
        assert_eq!(toks2, vec!["githubprod2", "github", "prod", "2"]);
    }

    #[test]
    fn pinyin_polyphones_and_spans() {
        assert!(pinyin_readings('行').contains(&"hang"));
        assert!(pinyin_readings('行').contains(&"xing"));
        assert!(pinyin_readings('重').contains(&"chong"));
        assert!(pinyin_readings('重').contains(&"zhong"));
        assert!(pinyin_readings('长').contains(&"chang"));
        assert!(pinyin_readings('长').contains(&"zhang"));

        let title = "中国银行";
        let hanzi = extract_hanzi_info(title);
        let (kind_full, span_full) = match_pinyin_spans(&hanzi, "yinhang").unwrap();
        assert_eq!(kind_full, PinyinMatchKind::FullPinyin);
        assert_eq!(&title[span_full.byte_start..span_full.byte_end], "银行");

        let (kind_init, span_init) = match_pinyin_spans(&hanzi, "zgyh").unwrap();
        assert_eq!(kind_init, PinyinMatchKind::Initials);
        assert_eq!(&title[span_init.byte_start..span_init.byte_end], "中国银行");
        assert_eq!((span_init.utf16_start, span_init.utf16_end), (0, 4));
    }

    #[test]
    fn psl_etld1_and_bilingual_aliases() {
        assert_eq!(extract_etld1("console.aws.amazon.com"), "amazon.com");
        assert_eq!(extract_etld1("mybank.icbc.com.cn"), "icbc.com.cn");
        assert_eq!(extract_etld1("news.bbc.co.uk"), "bbc.co.uk");

        let parsed = parse_uri("https://console.aws.amazon.com/ec2/v2").unwrap();
        assert_eq!(parsed.host, "console.aws.amazon.com");
        assert_eq!(parsed.etld1, "amazon.com");
        assert!(parsed.subdomain_tokens.contains(&"aws".to_owned()));
        assert!(parsed.path_tokens.contains(&"ec2".to_owned()));

        assert!(expand_aliases("x.com").contains(&"twitter"));
        assert!(expand_aliases("alipay").contains(&"支付宝"));
        assert!(expand_aliases("zfb").contains(&"alipay"));
        assert!(expand_aliases("icbc").contains(&"中国工商银行"));
    }

    #[test]
    fn bounded_osa_and_acronyms() {
        assert_eq!(max_fuzzy_distance(3), 0);
        assert_eq!(max_fuzzy_distance(5), 1);
        assert_eq!(max_fuzzy_distance(8), 2);
        assert_eq!(bounded_osa("gihub", "github", 1), Some(1));
        assert_eq!(bounded_osa("gituhb", "github", 1), Some(1)); // transposition = 1
        assert_eq!(bounded_osa("facbook", "facebook", 2), Some(1));
        assert_eq!(bounded_osa("abcdef", "zzzzzz", 2), None);

        let (k1, _) = match_acronym_or_subsequence("GitHub", "gh").unwrap();
        assert_eq!(k1, AcronymMatchKind::ExactAcronym);
        let (k2, _) = match_acronym_or_subsequence("GitHub Enterprise", "gbe").unwrap();
        assert_eq!(k2, AcronymMatchKind::BoundarySubsequence);
    }

    #[test]
    fn query_ast_parses_dsl_quotes_exclusions_and_or() {
        let ast = QueryAst::parse(r#"type:login has:totp "vpc prod" aws | gcp -is:archived"#);
        assert_eq!(ast.or_groups.len(), 4);
        assert_eq!(ast.or_groups[3].len(), 2); // aws | gcp
        assert_eq!(ast.excluded.len(), 1);
        assert!(matches!(ast.or_groups[2][0], QueryTerm::Phrase(ref p) if p == "vpc prod"));

        let ast_arch = QueryAst::parse("is:archived aws");
        assert_eq!(ast_arch.explicit_lifecycle, ExplicitLifecycle::ArchivedOnly);
    }

    #[test]
    fn frecency_exponential_decay_and_zeroize() {
        let mut store = FrecencyStore::new();
        let t0 = 1_700_000_000u64;
        store.record_selection("id-1", "gh", t0);
        let b0 = store.boost_for("id-1", "gh", t0);
        let b10 = store.boost_for("id-1", "gh", t0 + 10 * 86_400);
        assert!(b0 > 0);
        assert!(b10 < b0);
        store.clear_and_zeroize();
        assert_eq!(store.boost_for("id-1", "gh", t0), 0);
    }
}
