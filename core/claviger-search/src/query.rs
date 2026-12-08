//! Structured `QueryAst` DSL parser and live operator autocomplete.
//!
//! Supported syntax:
//! - Operators: `type:`/`cat:`, `folder:`, `col:`/`collection:`, `vault:`, `tag:`/`#tag`,
//!   `site:`/`url:`/`host:`, `user:`/`username:`, `title:`/`name:`, `note:`/`notes:`,
//!   `has:totp|passkey|file`, `is:fav|weak|reused|reprompt|archived|trash|all`
//! - Exact phrase: `"exact phrase"`
//! - Exclusion / negation: `-term`, `-"exact phrase"`, `-is:archived`, `-type:card`
//! - Disjunction: `a | b` or `a OR b` (grouped cleanly inside outer whitespace `AND`)

use crate::{
    model::{AutocompleteSuggestion, DocKind},
    normalize::normalize_simple,
};

/// Target field restriction for a field-scoped operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldFilter {
    Folder,
    Collection,
    Vault,
    Tag,
    Site,
    User,
    Title,
    Note,
}

/// `has:` attribute check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HasFilter {
    Totp,
    Passkey,
    File,
}

/// `is:` state/hygiene flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsFilter {
    Favorite,
    Weak,
    Reused,
    Reprompt,
    Archived,
    Trash,
    All,
}

/// A single parsed clause inside the query AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryTerm {
    /// Free-text token (cross-field matching: exact, prefix, Pinyin, acronym, alias, fuzzy).
    Text(String),
    /// Quoted exact normalized phrase (`"aws prod"`).
    Phrase(String),
    /// Category / kind filter (`type:login`, `type:ssh`, `cat:card`, or Quick Template name).
    Kind { kind: Option<DocKind>, raw: String },
    /// Field-scoped query (`folder:work`, `site:github.com`, `user:alice`, `#prod`).
    Field { field: FieldFilter, value: String },
    /// `has:totp|passkey|file`.
    Has(HasFilter),
    /// `is:fav|weak|reused|reprompt|archived|trash|all`.
    Is(IsFilter),
}

/// A conjunction of OR-groups plus negated clauses.
///
/// Evaluation semantics:
/// - Every `or_groups` entry MUST match (at least one alternative in that group matches).
/// - NO entry in `excluded` may match.
#[derive(Debug, Clone, Default)]
pub struct QueryAst {
    /// Outer AND of inner OR groups (single-element group = simple positive requirement).
    pub or_groups: Vec<Vec<QueryTerm>>,
    /// Excluded (`-`) terms that disqualify an item.
    pub excluded: Vec<QueryTerm>,
    /// Convenience list of positive free-text/phrase tokens for scoring, locality & did-you-mean.
    pub positive_text_terms: Vec<String>,
    /// True if query explicitly requested `is:archived`, `is:trash`, or `is:all`.
    pub explicit_lifecycle: ExplicitLifecycle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExplicitLifecycle {
    #[default]
    DefaultActive,
    ArchivedOnly,
    TrashOnly,
    All,
}

impl QueryAst {
    /// Parses raw user input into a structured [`QueryAst`].
    pub fn parse(raw: &str) -> Self {
        let lexemes = lex_query(raw);
        let mut ast = Self::default();

        let mut i = 0usize;
        while i < lexemes.len() {
            let lex = &lexemes[i];

            // Standalone `|` or `OR` binds the previous group and next term into an OR group
            if !lex.quoted && !lex.negated && (lex.text == "|" || lex.text == "OR") {
                if !ast.or_groups.is_empty() {
                    if let Some(next_lex) = lexemes.get(i + 1) {
                        if let Some(term) = parse_lexeme(next_lex) {
                            record_term_metadata(&mut ast, &term, next_lex.negated);
                            if !next_lex.negated {
                                if let Some(prev_group) = ast.or_groups.last_mut() {
                                    prev_group.push(term);
                                }
                            } else {
                                ast.excluded.push(term);
                            }
                        }
                        i += 2;
                        continue;
                    }
                }
                i += 1;
                continue;
            }

            if let Some(term) = parse_lexeme(lex) {
                record_term_metadata(&mut ast, &term, lex.negated);
                if lex.negated {
                    ast.excluded.push(term);
                } else {
                    ast.or_groups.push(vec![term]);
                }
            }
            i += 1;
        }

        ast
    }

    /// Returns true if the query has no positive clauses and no exclusions.
    pub fn is_empty(&self) -> bool {
        self.or_groups.is_empty() && self.excluded.is_empty()
    }
}

fn record_term_metadata(ast: &mut QueryAst, term: &QueryTerm, negated: bool) {
    match term {
        QueryTerm::Text(s) | QueryTerm::Phrase(s) if !negated => {
            ast.positive_text_terms.push(s.clone());
        }
        QueryTerm::Is(IsFilter::Archived) if !negated => {
            ast.explicit_lifecycle = ExplicitLifecycle::ArchivedOnly;
        }
        QueryTerm::Is(IsFilter::Trash) if !negated => {
            ast.explicit_lifecycle = ExplicitLifecycle::TrashOnly;
        }
        QueryTerm::Is(IsFilter::All) if !negated => {
            ast.explicit_lifecycle = ExplicitLifecycle::All;
        }
        _ => {}
    }
}

#[derive(Debug, Clone)]
struct Lexeme {
    text: String,
    quoted: bool,
    negated: bool,
}

fn lex_query(raw: &str) -> Vec<Lexeme> {
    let mut out = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    while i < len {
        while i < len && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }

        // Standalone pipe operator `|`
        if chars[i] == '|' {
            out.push(Lexeme {
                text: "|".to_owned(),
                quoted: false,
                negated: false,
            });
            i += 1;
            continue;
        }

        let mut negated = false;
        if chars[i] == '-' && i + 1 < len && !chars[i + 1].is_whitespace() {
            negated = true;
            i += 1;
        }

        // Quoted phrase: `"exact phrase"`
        if chars[i] == '"' {
            i += 1;
            let mut buf = String::new();
            while i < len && chars[i] != '"' {
                buf.push(chars[i]);
                i += 1;
            }
            if i < len && chars[i] == '"' {
                i += 1;
            }
            let trimmed = buf.trim().to_owned();
            if !trimmed.is_empty() {
                out.push(Lexeme {
                    text: trimmed,
                    quoted: true,
                    negated,
                });
            }
            continue;
        }

        // Unquoted token, allowing operator with quoted value like `folder:"Work Ops"`
        let mut buf = String::new();
        while i < len && !chars[i].is_whitespace() && chars[i] != '|' {
            if chars[i] == '"' {
                i += 1;
                while i < len && chars[i] != '"' {
                    buf.push(chars[i]);
                    i += 1;
                }
                if i < len && chars[i] == '"' {
                    i += 1;
                }
            } else {
                buf.push(chars[i]);
                i += 1;
            }
        }
        if !buf.is_empty() {
            out.push(Lexeme {
                text: buf,
                quoted: false,
                negated,
            });
        }
    }
    out
}

fn parse_lexeme(lex: &Lexeme) -> Option<QueryTerm> {
    if lex.quoted {
        let norm = normalize_simple(&lex.text);
        return (!norm.is_empty()).then_some(QueryTerm::Phrase(norm));
    }

    // Hashtag shorthand: `#tag`
    if let Some(tag_raw) = lex.text.strip_prefix('#') {
        let val = normalize_simple(tag_raw);
        return (!val.is_empty()).then_some(QueryTerm::Field {
            field: FieldFilter::Tag,
            value: val,
        });
    }

    // Operator: `key:value`
    if let Some(colon) = lex.text.find(':') {
        let key = lex.text[..colon].to_ascii_lowercase();
        let val_raw = lex.text[colon + 1..].trim();
        let val_norm = normalize_simple(val_raw);

        match key.as_str() {
            "type" | "cat" | "category" => {
                if val_norm.is_empty() {
                    return None;
                }
                return Some(QueryTerm::Kind {
                    kind: DocKind::parse_filter(&val_norm),
                    raw: val_norm,
                });
            }
            "folder" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Folder,
                    value: val_norm,
                });
            }
            "col" | "collection" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Collection,
                    value: val_norm,
                });
            }
            "vault" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Vault,
                    value: val_norm,
                });
            }
            "tag" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Tag,
                    value: val_norm,
                });
            }
            "site" | "url" | "host" | "domain" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Site,
                    value: val_norm,
                });
            }
            "user" | "username" | "email" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::User,
                    value: val_norm,
                });
            }
            "title" | "name" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Title,
                    value: val_norm,
                });
            }
            "note" | "notes" => {
                return (!val_norm.is_empty()).then_some(QueryTerm::Field {
                    field: FieldFilter::Note,
                    value: val_norm,
                });
            }
            "has" => {
                let has = match val_norm.as_str() {
                    "totp" | "2fa" | "otp" | "mfa" => Some(HasFilter::Totp),
                    "passkey" | "passkeys" | "fido2" | "webauthn" => Some(HasFilter::Passkey),
                    "file" | "files" | "attachment" | "attachments" => Some(HasFilter::File),
                    _ => None,
                };
                return has.map(QueryTerm::Has);
            }
            "is" => {
                let is_f = match val_norm.as_str() {
                    "fav" | "favorite" | "favorites" | "starred" => Some(IsFilter::Favorite),
                    "weak" | "short" => Some(IsFilter::Weak),
                    "reused" | "duplicate" => Some(IsFilter::Reused),
                    "reprompt" | "protected" => Some(IsFilter::Reprompt),
                    "archived" | "archive" => Some(IsFilter::Archived),
                    "trash" | "trashed" | "deleted" => Some(IsFilter::Trash),
                    "all" => Some(IsFilter::All),
                    _ => None,
                };
                return is_f.map(QueryTerm::Is);
            }
            _ => {
                // Not a known DSL key (e.g. `https://example.com` or `localhost:8080`) -> fall through to free text
            }
        }
    }

    let norm = normalize_simple(&lex.text);
    (!norm.is_empty()).then_some(QueryTerm::Text(norm))
}

/// Computes live autocomplete suggestions when the user is typing an incomplete operator
/// (`type:`, `has:`, `is:`, `folder:`, `col:`, `vault:`, `tag:`, `#`, `-is:`, etc.).
pub fn suggest_autocomplete(
    raw_query: &str,
    known_folders: &[String],
    known_collections: &[String],
    known_vaults: &[String],
    known_tags: &[String],
) -> Vec<AutocompleteSuggestion> {
    if raw_query.is_empty() || raw_query.ends_with(char::is_whitespace) {
        return Vec::new();
    }

    // Locate trailing token
    let token_start = raw_query
        .rfind(char::is_whitespace)
        .map(|pos| pos + 1)
        .unwrap_or(0);
    let token = &raw_query[token_start..];
    let token_end = raw_query.len();

    let (neg_prefix, body) = if let Some(stripped) = token.strip_prefix('-') {
        ("-", stripped)
    } else {
        ("", token)
    };

    // `#tag` autocomplete
    if let Some(tag_prefix) = body.strip_prefix('#') {
        let tp = normalize_simple(tag_prefix);
        return known_tags
            .iter()
            .filter(|t| tp.is_empty() || normalize_simple(t).starts_with(&tp))
            .take(8)
            .map(|t| AutocompleteSuggestion {
                insert_text: format!("{neg_prefix}#{t}"),
                label: format!("#{t}"),
                description: "Filter by tag".to_owned(),
                replace_byte_start: token_start,
                replace_byte_end: token_end,
            })
            .collect();
    }

    // `op:val` autocomplete
    if let Some(colon) = body.find(':') {
        let op = body[..colon].to_ascii_lowercase();
        let val_prefix = normalize_simple(&body[colon + 1..]);
        let mut suggestions = Vec::new();

        match op.as_str() {
            "type" | "cat" | "category" => {
                let options = [
                    ("login", "Login items"),
                    ("note", "Secure Notes"),
                    ("card", "Payment Cards"),
                    ("identity", "Identities"),
                    ("ssh", "SSH Keys"),
                    ("passkey", "Passkeys"),
                ];
                for (val, desc) in options {
                    if val_prefix.is_empty() || val.starts_with(&val_prefix) {
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}{op}:{val}"),
                            label: format!("{op}:{val}"),
                            description: desc.to_owned(),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                    }
                }
            }
            "has" => {
                let options = [
                    ("totp", "Items with TOTP / 2FA codes"),
                    ("passkey", "Items with FIDO2 passkeys"),
                    ("file", "Items with file attachments"),
                ];
                for (val, desc) in options {
                    if val_prefix.is_empty() || val.starts_with(&val_prefix) {
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}has:{val}"),
                            label: format!("has:{val}"),
                            description: desc.to_owned(),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                    }
                }
            }
            "is" => {
                let options = [
                    ("fav", "Favorite items"),
                    ("weak", "Weak / short passwords"),
                    ("reused", "Reused passwords"),
                    ("reprompt", "Master-password reprompt items"),
                    ("archived", "Archived items"),
                    ("trash", "Trashed items"),
                    ("all", "Include Active, Archived & Trash"),
                ];
                for (val, desc) in options {
                    if val_prefix.is_empty() || val.starts_with(&val_prefix) {
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}is:{val}"),
                            label: format!("is:{val}"),
                            description: desc.to_owned(),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                    }
                }
            }
            "folder" => {
                for name in known_folders {
                    if val_prefix.is_empty() || normalize_simple(name).contains(&val_prefix) {
                        let formatted = format_op_value(name);
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}folder:{formatted}"),
                            label: format!("folder:{formatted}"),
                            description: format!("Folder: {name}"),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                        if suggestions.len() >= 8 {
                            break;
                        }
                    }
                }
            }
            "col" | "collection" => {
                for name in known_collections {
                    if val_prefix.is_empty() || normalize_simple(name).contains(&val_prefix) {
                        let formatted = format_op_value(name);
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}{op}:{formatted}"),
                            label: format!("{op}:{formatted}"),
                            description: format!("Collection: {name}"),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                        if suggestions.len() >= 8 {
                            break;
                        }
                    }
                }
            }
            "vault" => {
                for name in known_vaults {
                    if val_prefix.is_empty() || normalize_simple(name).contains(&val_prefix) {
                        let formatted = format_op_value(name);
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}vault:{formatted}"),
                            label: format!("vault:{formatted}"),
                            description: format!("Vault: {name}"),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                        if suggestions.len() >= 8 {
                            break;
                        }
                    }
                }
            }
            "tag" => {
                for name in known_tags {
                    if val_prefix.is_empty() || normalize_simple(name).starts_with(&val_prefix) {
                        suggestions.push(AutocompleteSuggestion {
                            insert_text: format!("{neg_prefix}tag:{name}"),
                            label: format!("tag:{name}"),
                            description: format!("Tag: #{name}"),
                            replace_byte_start: token_start,
                            replace_byte_end: token_end,
                        });
                        if suggestions.len() >= 8 {
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        return suggestions;
    }

    // Operator key prefix completion (only when user typed >= 2 chars like `ty`, `fo`, `ha`, `is`)
    if body.len() >= 2 && body.bytes().all(|b| b.is_ascii_alphabetic()) {
        let lower = body.to_ascii_lowercase();
        let ops = [
            ("type:", "Filter by item category"),
            ("folder:", "Filter by folder name"),
            ("col:", "Filter by collection"),
            ("vault:", "Filter by vault"),
            ("tag:", "Filter by tag"),
            ("site:", "Filter by website / domain"),
            ("user:", "Filter by username / email"),
            ("title:", "Filter by item title"),
            ("note:", "Filter inside notes"),
            ("has:", "Filter by totp, passkey, or file"),
            ("is:", "Filter by fav, weak, reused, archived, trash"),
        ];
        return ops
            .into_iter()
            .filter(|(op, _)| op.starts_with(&lower) && *op != lower)
            .map(|(op, desc)| AutocompleteSuggestion {
                insert_text: format!("{neg_prefix}{op}"),
                label: op.to_owned(),
                description: desc.to_owned(),
                replace_byte_start: token_start,
                replace_byte_end: token_end,
            })
            .collect();
    }

    Vec::new()
}

fn format_op_value(name: &str) -> String {
    if name.contains(char::is_whitespace) {
        format!("\"{name}\"")
    } else {
        name.to_owned()
    }
}
