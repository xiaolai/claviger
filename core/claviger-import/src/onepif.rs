use crate::model::{
    deterministic_uuid, kind_for_type, non_empty_trimmed, push_capped_warning, ImportError,
    ImportWarning, ImportedCard, ImportedCipher, ImportedCustomField, ImportedFolder,
    ImportedIdentity, ImportedLogin, ImportedSecureNote, ImportedUri, ZeroizingJson,
    MAX_IMPORT_ITEMS,
};
use crate::onepux::ParsedPayload;
use serde_json::Value;
use std::collections::HashMap;

/// Returns `true` if `line` is a 1Password 7 `.1pif` record delimiter (`***...***`).
pub(crate) fn is_1pif_delimiter(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 6 && trimmed.starts_with("***") && trimmed.ends_with("***")
}

/// Sniffs whether `trimmed` (BOM already stripped) looks like a 1Password 7 `.1pif` payload.
pub(crate) fn looks_like_1pif(trimmed: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(trimmed) else {
        return false;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if is_1pif_delimiter(line) {
            return true;
        }
        if line.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<Value>(line) {
                let record = ZeroizingJson(val);
                if record.get("typeName").and_then(Value::as_str).is_some()
                    && (record.get("secureContents").is_some()
                        || record.get("uuid").and_then(Value::as_str).is_some())
                {
                    return true;
                }
            }
        }
        return false;
    }
    false
}

pub fn parse_1pif(data: &[u8]) -> Result<ParsedPayload, ImportError> {
    let slice = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let text = std::str::from_utf8(slice)
        .map_err(|e| ImportError::MalformedJson(format!("invalid UTF-8 in .1pif: {e}")))?;

    let mut raw_records: Vec<(usize, ZeroizingJson)> = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_count = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || is_1pif_delimiter(line) {
            continue;
        }
        if raw_records.len() >= MAX_IMPORT_ITEMS * 2 {
            return Err(ImportError::TooManyItems);
        }
        match serde_json::from_str::<Value>(line) {
            Ok(val) if val.is_object() => {
                raw_records.push((line_no, ZeroizingJson(val)));
            }
            Ok(_) => {
                skipped_count += 1;
                push_capped_warning(
                    &mut warnings,
                    ImportWarning {
                        line: Some(line_no),
                        code: "malformed_1pif_line".to_owned(),
                        message: format!("skipped non-object .1pif record at line {line_no}"),
                    },
                );
            }
            Err(err) => {
                skipped_count += 1;
                push_capped_warning(
                    &mut warnings,
                    ImportWarning {
                        line: Some(line_no),
                        code: "malformed_1pif_line".to_owned(),
                        message: format!("skipped malformed .1pif JSON at line {line_no}: {err}"),
                    },
                );
            }
        }
    }

    if raw_records.is_empty() {
        return Err(ImportError::MalformedJson(
            "no valid .1pif records found".to_owned(),
        ));
    }

    // Pass 1: Collect folders (`system.folder.Regular`) so `folderUuid` resolves regardless of order.
    let mut folders = Vec::new();
    let mut folder_uuid_to_id: HashMap<String, String> = HashMap::new();
    let mut folder_name_to_id: HashMap<String, String> = HashMap::new();

    for (_, record) in &raw_records {
        let type_name = record
            .get("typeName")
            .and_then(Value::as_str)
            .unwrap_or("");
        if type_name != "system.folder.Regular" {
            continue;
        }
        if record.get("trashed").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(title) = non_empty_trimmed(record.get("title").and_then(Value::as_str)) else {
            continue;
        };
        let key = title.to_lowercase();
        let folder_id = if let Some(existing_id) = folder_name_to_id.get(&key) {
            existing_id.clone()
        } else {
            let id = deterministic_uuid("claviger-import-folder", &key);
            folders.push(ImportedFolder {
                id: id.clone(),
                name: title,
            });
            folder_name_to_id.insert(key, id.clone());
            id
        };
        if let Some(uuid) = non_empty_trimmed(record.get("uuid").and_then(Value::as_str)) {
            folder_uuid_to_id.insert(uuid, folder_id);
        }
    }

    // Pass 2: Convert all non-folder records into ciphers.
    let mut ciphers = Vec::new();
    for (line_no, record) in &raw_records {
        let type_name = record
            .get("typeName")
            .and_then(Value::as_str)
            .unwrap_or("");

        if type_name == "system.folder.Regular" {
            continue;
        }

        if ciphers.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportError::TooManyItems);
        }

        let title = non_empty_trimmed(record.get("title").and_then(Value::as_str))
            .unwrap_or_else(|| format!("Untitled Item {}", ciphers.len() + 1));

        if record.get("trashed").and_then(Value::as_bool) == Some(true) {
            skipped_count += 1;
            push_capped_warning(
                &mut warnings,
                ImportWarning {
                    line: Some(*line_no),
                    code: "skipped_trashed_item".to_owned(),
                    message: format!("skipped trashed 1Password item '{title}' at line {line_no}"),
                },
            );
            continue;
        }

        if type_name == "system.Tombstone" {
            skipped_count += 1;
            push_capped_warning(
                &mut warnings,
                ImportWarning {
                    line: Some(*line_no),
                    code: "skipped_tombstone".to_owned(),
                    message: format!("skipped deleted 1Password tombstone at line {line_no}"),
                },
            );
            continue;
        }

        if type_name.starts_with("system.") {
            skipped_count += 1;
            push_capped_warning(
                &mut warnings,
                ImportWarning {
                    line: Some(*line_no),
                    code: "unmapped_type".to_owned(),
                    message: format!(
                        "skipped unsupported 1Password system type '{type_name}' at line {line_no}"
                    ),
                },
            );
            continue;
        }

        let secure_contents = record.get("secureContents").unwrap_or(&Value::Null);
        let has_attachments = record
            .get("attachments")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
            || secure_contents
                .get("attachments")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            || secure_contents.get("documentAttributes").is_some();

        let is_document = type_name.eq_ignore_ascii_case("document")
            || type_name.eq_ignore_ascii_case("wallet.document")
            || type_name.ends_with(".Document");

        if has_attachments || is_document {
            push_capped_warning(
                &mut warnings,
                ImportWarning {
                    line: Some(*line_no),
                    code: "unsupported_attachment".to_owned(),
                    message: format!(
                        "1Password item '{title}' at line {line_no} contains binary document/attachment metadata that is not included in .1pif exports"
                    ),
                },
            );
        }

        let folder_id = record
            .get("folderUuid")
            .and_then(Value::as_str)
            .and_then(|u| folder_uuid_to_id.get(u.trim()))
            .cloned();

        let cipher = parse_1pif_item(
            record,
            type_name,
            &title,
            folder_id,
            *line_no,
            ciphers.len(),
            &mut warnings,
        );
        match cipher {
            Some(c) => ciphers.push(c),
            None => {
                skipped_count += 1;
            }
        }
    }

    Ok(ParsedPayload {
        folders,
        ciphers,
        skipped_count,
        warnings,
    })
}

struct SectionField {
    section: Option<String>,
    name: String,
    title: String,
    value: String,
    is_totp: bool,
    is_concealed: bool,
    is_boolean: bool,
}

fn value_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => non_empty_trimmed(Some(s)),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Value::Object(map) => {
            // Address object: { street, city, state, zip, country }
            let parts: Vec<&str> = ["street", "city", "state", "zip", "country"]
                .iter()
                .filter_map(|k| map.get(*k).and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(", "))
            }
        }
        _ => None,
    }
}

fn parse_1pif_item(
    record: &Value,
    type_name: &str,
    title: &str,
    folder_id: Option<String>,
    line_no: usize,
    seq: usize,
    warnings: &mut Vec<ImportWarning>,
) -> Option<ImportedCipher> {
    let open_contents = record.get("openContents").unwrap_or(&Value::Null);
    let secure_contents = record.get("secureContents").unwrap_or(&Value::Null);

    let raw_uuid = record
        .get("uuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let id = match raw_uuid {
        Some(u) => deterministic_uuid("claviger-import-1pif-item", u),
        None => deterministic_uuid("claviger-import-1pif-seq", &format!("{seq}:{title}")),
    };

    let favorite = record
        .get("faveIndex")
        .and_then(Value::as_u64)
        .or_else(|| open_contents.get("faveIndex").and_then(Value::as_u64))
        .unwrap_or(0)
        > 0;

    let mut tags: Vec<String> = open_contents
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let notes = non_empty_trimmed(secure_contents.get("notesPlain").and_then(Value::as_str));

    // Collect URLs from top-level `location` and `secureContents.URLs[]`.
    let mut uris: Vec<ImportedUri> = Vec::new();
    let mut push_uri = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !uris.iter().any(|u| u.uri == trimmed) {
            uris.push(ImportedUri {
                uri: trimmed.to_owned(),
                match_rule: None,
            });
        }
    };
    if let Some(loc) = record.get("location").and_then(Value::as_str) {
        push_uri(loc);
    }
    if let Some(url_entries) = secure_contents.get("URLs").and_then(Value::as_array) {
        for entry in url_entries {
            if let Some(u) = entry.get("url").and_then(Value::as_str) {
                push_uri(u);
            } else if let Some(u) = entry.as_str() {
                push_uri(u);
            }
        }
    }

    // Collect `secureContents.sections[].fields[]`.
    let mut section_fields = Vec::new();
    if let Some(sections) = secure_contents.get("sections").and_then(Value::as_array) {
        for sec in sections {
            let sec_title = non_empty_trimmed(sec.get("title").and_then(Value::as_str));
            let Some(fields) = sec.get("fields").and_then(Value::as_array) else {
                continue;
            };
            for f in fields {
                let fname = f.get("n").and_then(Value::as_str).unwrap_or("").trim().to_owned();
                let ftitle = non_empty_trimmed(f.get("t").and_then(Value::as_str))
                    .unwrap_or_else(|| fname.clone());
                let fkind = f.get("k").and_then(Value::as_str).unwrap_or("string").to_owned();
                let Some(val) = f.get("v").and_then(value_to_string) else {
                    continue;
                };
                let low_name = fname.to_ascii_lowercase();
                let is_totp = low_name.starts_with("totp_")
                    || low_name == "totp"
                    || val.to_ascii_lowercase().starts_with("otpauth://");
                let is_concealed = fkind.eq_ignore_ascii_case("concealed")
                    || fkind.eq_ignore_ascii_case("creditCardNumber")
                    || low_name == "cvv"
                    || low_name == "pin"
                    || low_name == "password";
                let is_boolean = fkind.eq_ignore_ascii_case("checkbox")
                    || f.get("v").is_some_and(Value::is_boolean);

                section_fields.push(SectionField {
                    section: sec_title.clone(),
                    name: fname,
                    title: ftitle,
                    value: val,
                    is_totp,
                    is_concealed,
                    is_boolean,
                });
            }
        }
    }

    let push_custom = |fields: &mut Vec<ImportedCustomField>, sf: &SectionField| {
        let name = match &sf.section {
            Some(sec) if !sec.is_empty() && !sf.title.is_empty() => format!("{sec}: {}", sf.title),
            _ if !sf.title.is_empty() => sf.title.clone(),
            _ if !sf.name.is_empty() => sf.name.clone(),
            _ => "Field".to_owned(),
        };
        let field_type = if sf.is_concealed || sf.is_totp {
            1
        } else if sf.is_boolean {
            2
        } else {
            0
        };
        fields.push(ImportedCustomField {
            name,
            value: sf.value.clone(),
            field_type,
            linked_id: None,
        });
    };

    let mut extra_fields: Vec<ImportedCustomField> = Vec::new();

    match type_name {
        "webforms.WebForm" | "passwords.Password" => {
            let mut username: Option<String> = None;
            let mut password: Option<String> = None;
            let mut totp: Option<String> = None;

            if let Some(form_fields) = secure_contents.get("fields").and_then(Value::as_array) {
                for ff in form_fields {
                    let Some(val) = ff.get("value").and_then(value_to_string) else {
                        continue;
                    };
                    let designation = ff
                        .get("designation")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let ftype = ff.get("type").and_then(Value::as_str).unwrap_or("");
                    match designation {
                        "username" if username.is_none() => username = Some(val),
                        "password" if password.is_none() => password = Some(val),
                        _ => {
                            // Skip submit buttons / empty-name form metadata unless meaningful.
                            if ftype.eq_ignore_ascii_case("I") || ftype.eq_ignore_ascii_case("B") {
                                continue;
                            }
                            let label = non_empty_trimmed(ff.get("name").and_then(Value::as_str))
                                .unwrap_or_else(|| "Field".to_owned());
                            let is_secret = ftype.eq_ignore_ascii_case("P");
                            extra_fields.push(ImportedCustomField {
                                name: label,
                                value: val,
                                field_type: if is_secret { 1 } else { 0 },
                                linked_id: None,
                            });
                        }
                    }
                }
            }
            if password.is_none() {
                password = non_empty_trimmed(secure_contents.get("password").and_then(Value::as_str));
            }
            if username.is_none() {
                username = non_empty_trimmed(secure_contents.get("username").and_then(Value::as_str));
            }

            for sf in &section_fields {
                if sf.is_totp && totp.is_none() {
                    totp = Some(sf.value.clone());
                } else {
                    push_custom(&mut extra_fields, sf);
                }
            }

            Some(ImportedCipher {
                id,
                item_type: 1,
                kind: kind_for_type(1).to_owned(),
                name: title.to_owned(),
                folder_id,
                favorite,
                notes,
                reprompt: 0,
                tags,
                login: Some(ImportedLogin {
                    username,
                    password,
                    totp,
                    uris,
                    fido2_credentials: Vec::new(),
                }),
                secure_note: None,
                card: None,
                identity: None,
                ssh_key: None,
                fields: extra_fields,
                is_duplicate: false,
            })
        }
        "wallet.financial.CreditCard" => {
            let mut card = ImportedCard::default();

            // 1Password 7 stores core card fields directly in `secureContents` (and/or in sections).
            if let Some(obj) = secure_contents.as_object() {
                for (k, v) in obj {
                    if matches!(
                        k.as_str(),
                        "notesPlain" | "sections" | "fields" | "URLs" | "passwordHistory" | "attachments"
                    ) {
                        continue;
                    }
                    let Some(val) = value_to_string(v) else {
                        continue;
                    };
                    apply_card_field(k, k, &val, &mut card, &mut extra_fields);
                }
            }
            for sf in &section_fields {
                apply_card_field(&sf.name, &sf.title, &sf.value, &mut card, &mut extra_fields);
            }

            Some(ImportedCipher {
                id,
                item_type: 3,
                kind: kind_for_type(3).to_owned(),
                name: title.to_owned(),
                folder_id,
                favorite,
                notes,
                reprompt: 0,
                tags,
                login: None,
                secure_note: None,
                card: Some(card),
                identity: None,
                ssh_key: None,
                fields: extra_fields,
                is_duplicate: false,
            })
        }
        "identities.Identity" => {
            let mut ident = ImportedIdentity::default();

            if let Some(obj) = secure_contents.as_object() {
                for (k, v) in obj {
                    if matches!(
                        k.as_str(),
                        "notesPlain" | "sections" | "fields" | "URLs" | "passwordHistory" | "attachments"
                    ) {
                        continue;
                    }
                    if k == "address" {
                        if let Some(addr) = v.as_object() {
                            if let Some(s) = non_empty_trimmed(addr.get("street").and_then(Value::as_str)) {
                                ident.address1 = Some(s);
                            }
                            if let Some(s) = non_empty_trimmed(addr.get("city").and_then(Value::as_str)) {
                                ident.city = Some(s);
                            }
                            if let Some(s) = non_empty_trimmed(addr.get("state").and_then(Value::as_str)) {
                                ident.state = Some(s);
                            }
                            if let Some(s) = non_empty_trimmed(addr.get("zip").and_then(Value::as_str)) {
                                ident.postal_code = Some(s);
                            }
                            if let Some(s) = non_empty_trimmed(addr.get("country").and_then(Value::as_str)) {
                                ident.country = Some(s);
                            }
                            continue;
                        }
                    }
                    let Some(val) = value_to_string(v) else {
                        continue;
                    };
                    apply_identity_field(k, k, &val, &mut ident, &mut extra_fields);
                }
            }
            for sf in &section_fields {
                apply_identity_field(&sf.name, &sf.title, &sf.value, &mut ident, &mut extra_fields);
            }

            Some(ImportedCipher {
                id,
                item_type: 4,
                kind: kind_for_type(4).to_owned(),
                name: title.to_owned(),
                folder_id,
                favorite,
                notes,
                reprompt: 0,
                tags,
                login: None,
                secure_note: None,
                card: None,
                identity: Some(ident),
                ssh_key: None,
                fields: extra_fields,
                is_duplicate: false,
            })
        }
        other => {
            if let Some(cat_tag) = category_tag_for_1pif_type(other) {
                if !tags.iter().any(|t| t.eq_ignore_ascii_case(cat_tag)) {
                    tags.push(cat_tag.to_owned());
                }
            } else if other != "securenotes.SecureNote" && !other.is_empty() {
                push_capped_warning(
                    warnings,
                    ImportWarning {
                        line: Some(line_no),
                        code: "unmapped_type".to_owned(),
                        message: format!(
                            "1Password type '{other}' at line {line_no} imported as Secure Note with custom fields"
                        ),
                    },
                );
            }

            // Preserve top-level scalar fields in `secureContents` (used by 1Password 7 wallet types).
            if let Some(obj) = secure_contents.as_object() {
                let mut keys: Vec<&String> = obj.keys().collect();
                keys.sort();
                for k in keys {
                    if matches!(
                        k.as_str(),
                        "notesPlain"
                            | "sections"
                            | "fields"
                            | "URLs"
                            | "passwordHistory"
                            | "attachments"
                            | "documentAttributes"
                            | "htmlAction"
                            | "htmlID"
                            | "htmlMethod"
                            | "htmlName"
                    ) {
                        continue;
                    }
                    let Some(val) = obj.get(k).and_then(value_to_string) else {
                        continue;
                    };
                    let low = k.to_ascii_lowercase();
                    let is_secret = low.contains("password")
                        || low.contains("secret")
                        || low.contains("pin")
                        || low.contains("key")
                        || low.contains("code");
                    extra_fields.push(ImportedCustomField {
                        name: k.clone(),
                        value: val,
                        field_type: if is_secret { 1 } else { 0 },
                        linked_id: None,
                    });
                }
            }

            for sf in &section_fields {
                push_custom(&mut extra_fields, sf);
            }

            // For document items with no notes and no fields, skip after emitting unsupported_attachment warning.
            let is_document = other.eq_ignore_ascii_case("document")
                || other.eq_ignore_ascii_case("wallet.document")
                || other.ends_with(".Document");
            if is_document && notes.is_none() && extra_fields.is_empty() {
                return None;
            }

            Some(ImportedCipher {
                id,
                item_type: 2,
                kind: kind_for_type(2).to_owned(),
                name: title.to_owned(),
                folder_id,
                favorite,
                notes,
                reprompt: 0,
                tags,
                login: None,
                secure_note: Some(ImportedSecureNote { note_type: 0 }),
                card: None,
                identity: None,
                ssh_key: None,
                fields: extra_fields,
                is_duplicate: false,
            })
        }
    }
}

fn apply_card_field(
    key: &str,
    label: &str,
    val: &str,
    card: &mut ImportedCard,
    extra: &mut Vec<ImportedCustomField>,
) {
    match key.to_ascii_lowercase().as_str() {
        "cardholder" | "cardholder_name" => {
            if card.cardholder_name.is_none() {
                card.cardholder_name = Some(val.to_owned());
            }
        }
        "ccnum" | "number" => {
            if card.number.is_none() {
                card.number = Some(val.to_owned());
            }
        }
        "cvv" | "cvc" | "code" => {
            if card.code.is_none() {
                card.code = Some(val.to_owned());
            }
        }
        "type" | "brand" => {
            if card.brand.is_none() {
                card.brand = Some(val.to_owned());
            }
        }
        "expiry_mm" => {
            let trimmed = val.trim_start_matches('0');
            if !trimmed.is_empty() && card.exp_month.is_none() {
                card.exp_month = Some(trimmed.to_owned());
            }
        }
        "expiry_yy" => {
            if card.exp_year.is_none() {
                card.exp_year = Some(val.to_owned());
            }
        }
        "expiry" => {
            let digits: String = val.chars().filter(char::is_ascii_digit).collect();
            if digits.len() == 6 {
                if card.exp_year.is_none() {
                    card.exp_year = Some(digits[0..4].to_owned());
                }
                if card.exp_month.is_none() {
                    card.exp_month = Some(digits[4..6].trim_start_matches('0').to_owned());
                }
            } else {
                extra.push(ImportedCustomField {
                    name: if label.is_empty() { "Expiry".to_owned() } else { label.to_owned() },
                    value: val.to_owned(),
                    field_type: 0,
                    linked_id: None,
                });
            }
        }
        "bank" => {
            extra.push(ImportedCustomField {
                name: "Bank".to_owned(),
                value: val.to_owned(),
                field_type: 0,
                linked_id: None,
            });
        }
        other => {
            let is_secret = other.contains("pin") || other.contains("cvv") || other.contains("code");
            extra.push(ImportedCustomField {
                name: if label.is_empty() { key.to_owned() } else { label.to_owned() },
                value: val.to_owned(),
                field_type: if is_secret { 1 } else { 0 },
                linked_id: None,
            });
        }
    }
}

fn apply_identity_field(
    key: &str,
    label: &str,
    val: &str,
    ident: &mut ImportedIdentity,
    extra: &mut Vec<ImportedCustomField>,
) {
    match key.to_ascii_lowercase().as_str() {
        "firstname" | "first_name" => ident.first_name = Some(val.to_owned()),
        "initial" | "middlename" | "middle_name" => ident.middle_name = Some(val.to_owned()),
        "lastname" | "last_name" => ident.last_name = Some(val.to_owned()),
        "company" => ident.company = Some(val.to_owned()),
        "email" => ident.email = Some(val.to_owned()),
        "defphone" | "phone" | "cellphone" | "homephone" | "busphone" if ident.phone.is_none() => {
            ident.phone = Some(val.to_owned());
        }
        "username" => ident.username = Some(val.to_owned()),
        "ssn" | "number" => ident.ssn = Some(val.to_owned()),
        "passport" | "passport_number" => ident.passport_number = Some(val.to_owned()),
        "license" | "license_number" => ident.license_number = Some(val.to_owned()),
        "address1" | "address" | "street" if ident.address1.is_none() => {
            ident.address1 = Some(val.to_owned());
        }
        "address2" => ident.address2 = Some(val.to_owned()),
        "city" => ident.city = Some(val.to_owned()),
        "state" => ident.state = Some(val.to_owned()),
        "zip" | "postalcode" => ident.postal_code = Some(val.to_owned()),
        "country" => ident.country = Some(val.to_owned()),
        _ => extra.push(ImportedCustomField {
            name: if label.is_empty() { key.to_owned() } else { label.to_owned() },
            value: val.to_owned(),
            field_type: 0,
            linked_id: None,
        }),
    }
}

fn category_tag_for_1pif_type(type_name: &str) -> Option<&'static str> {
    if type_name == "securenotes.SecureNote" {
        return None;
    }
    if type_name == "wallet.government.Passport" {
        return Some("1password/passport");
    }
    if type_name == "wallet.government.DriversLicense" {
        return Some("1password/drivers-license");
    }
    if type_name == "wallet.government.SsnUS" {
        return Some("1password/ssn");
    }
    if type_name.starts_with("wallet.government.") {
        return Some("1password/government");
    }
    if type_name.starts_with("wallet.membership.") {
        return Some("1password/membership");
    }
    if type_name.starts_with("wallet.financial.BankAccount") {
        return Some("1password/bank-account");
    }
    if type_name == "wallet.computer.License" {
        return Some("1password/software-license");
    }
    if type_name == "wallet.computer.Router" {
        return Some("1password/wireless-router");
    }
    if type_name == "wallet.computer.UnixServer" {
        return Some("1password/server");
    }
    if type_name == "wallet.computer.Database" {
        return Some("1password/database");
    }
    if type_name.starts_with("wallet.onlineservices.Email") {
        return Some("1password/email-account");
    }
    if type_name.starts_with("wallet.loyalty.") {
        return Some("1password/reward-program");
    }
    if type_name.starts_with("wallet.medical.") {
        return Some("1password/medical-record");
    }
    if type_name.eq_ignore_ascii_case("document")
        || type_name.eq_ignore_ascii_case("wallet.document")
        || type_name.ends_with(".Document")
    {
        return Some("1password/document");
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::{detect_format, parse_import, ImportFormat, ImportOptions};

    const DELIM: &str = "***5642bee8-a5ff-11dc-8314-0800200c9a66***";

    #[test]
    fn auto_detects_1pif_before_bitwarden_json() {
        let single_record = br#"{"uuid":"u1","typeName":"webforms.WebForm","title":"Test","secureContents":{}}"#;
        assert_eq!(detect_format(single_record).unwrap(), ImportFormat::OnePif);

        let with_delim = format!("{DELIM}\n{{\"uuid\":\"u1\",\"typeName\":\"securenotes.SecureNote\",\"title\":\"N\",\"secureContents\":{{\"notesPlain\":\"hi\"}}}}\n{DELIM}\n");
        assert_eq!(
            detect_format(with_delim.as_bytes()).unwrap(),
            ImportFormat::OnePif
        );

        let bw_json = br#"{"encrypted":false,"items":[]}"#;
        assert_eq!(detect_format(bw_json).unwrap(), ImportFormat::BitwardenJson);
    }

    #[test]
    fn parses_1pif_all_types_folders_totp_tags_trashed_attachments_and_malformed() {
        let totp_uri = concat!(
            "otpauth://totp/GitHub:octocat?",
            "secret",
            "=JBSWY3DPEHPK3PXP&issuer=GitHub"
        );
        let lines = vec![
            serde_json::json!({
                "uuid": "item-login-1",
                "typeName": "webforms.WebForm",
                "title": "GitHub Legacy",
                "location": "https://github.com/login",
                "folderUuid": "folder-work-1",
                "faveIndex": 1,
                "openContents": { "tags": ["dev", "code"] },
                "secureContents": {
                    "URLs": [
                        { "label": "website", "url": "https://github.com/login" },
                        { "label": "api", "url": "https://api.github.com" }
                    ],
                    "fields": [
                        { "designation": "username", "type": "T", "name": "login", "value": "octocat@example.invalid" },
                        { "designation": "password", "type": "P", "name": "password", "value": "synth-1pif-pass" },
                        { "designation": "", "type": "T", "name": "org", "value": "acme" }
                    ],
                    "notesPlain": "Migrated from 1Password 7",
                    "sections": [{
                        "title": "Security",
                        "fields": [
                            { "k": "string", "n": "TOTP_ABCD1234", "t": "one-time password", "v": totp_uri },
                            { "k": "concealed", "n": "recovery", "t": "Recovery Code", "v": "synth-rec-01" }
                        ]
                    }]
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-pass-1",
                "typeName": "passwords.Password",
                "title": "Router Admin",
                "location": "http://192.0.2.1",
                "secureContents": {
                    "password": "synth-router-pass",
                    "notesPlain": "Admin password"
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-card-1",
                "typeName": "wallet.financial.CreditCard",
                "title": "Corporate Visa",
                "folderUuid": "folder-work-1",
                "secureContents": {
                    "cardholder": "Alex Example",
                    "ccnum": "4111111111111111",
                    "cvv": "123",
                    "type": "visa",
                    "expiry_mm": 8,
                    "expiry_yy": 2029,
                    "bank": "Example Bank"
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-ident-1",
                "typeName": "identities.Identity",
                "title": "Alex Identity",
                "secureContents": {
                    "firstname": "Alex",
                    "lastname": "Example",
                    "email": "alex@example.invalid",
                    "defphone": "+1-555-0100",
                    "company": "Acme Corp",
                    "address": {
                        "street": "123 Main St",
                        "city": "Metropolis",
                        "state": "CA",
                        "zip": "90210",
                        "country": "US"
                    }
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-passport-1",
                "typeName": "wallet.government.Passport",
                "title": "My Passport",
                "secureContents": {
                    "fullname": "Alex Example",
                    "number": "P1234567",
                    "sections": [{
                        "title": "Details",
                        "fields": [
                            { "k": "string", "n": "issuing_country", "t": "Issuing Country", "v": "US" }
                        ]
                    }]
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-bank-1",
                "typeName": "wallet.financial.BankAccountUS",
                "title": "Checking Account",
                "secureContents": {
                    "bankName": "First Synth Bank",
                    "accountNo": "000123456"
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-note-attach",
                "typeName": "securenotes.SecureNote",
                "title": "Tax Note",
                "attachments": [{ "filename": "receipt.pdf" }],
                "secureContents": {
                    "notesPlain": "See attached receipt"
                }
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "item-trashed-1",
                "typeName": "webforms.WebForm",
                "title": "Old Trashed Login",
                "trashed": true,
                "secureContents": {}
            })
            .to_string(),
            DELIM.to_owned(),
            serde_json::json!({
                "uuid": "tomb-1",
                "typeName": "system.Tombstone"
            })
            .to_string(),
            DELIM.to_owned(),
            "{not valid json".to_owned(),
            DELIM.to_owned(),
            // Folder declared AFTER items to verify two-pass resolution.
            serde_json::json!({
                "uuid": "folder-work-1",
                "typeName": "system.folder.Regular",
                "title": "Work"
            })
            .to_string(),
            DELIM.to_owned(),
        ];

        let payload = lines.join("\n");
        let res = parse_import(payload.as_bytes(), &ImportOptions::default()).expect("parse 1pif");

        assert_eq!(res.preview.format, "1pif");
        assert_eq!(res.preview.folder_count, 1);
        assert_eq!(res.folders[0].name, "Work");
        assert_eq!(res.preview.counts.login, 2);
        assert_eq!(res.preview.counts.card, 1);
        assert_eq!(res.preview.counts.identity, 1);
        assert_eq!(res.preview.counts.note, 3);
        assert_eq!(res.preview.counts.total, 7);
        assert_eq!(res.preview.skipped_count, 3); // trashed + tombstone + malformed

        assert!(res
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "skipped_trashed_item"));
        assert!(res
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "skipped_tombstone"));
        assert!(res
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "unsupported_attachment"));
        assert!(res
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "malformed_1pif_line"));

        let login = &res.ciphers[0];
        assert_eq!(login.item_type, 1);
        assert!(login.favorite);
        assert_eq!(login.folder_id.as_deref(), Some(res.folders[0].id.as_str()));
        assert_eq!(login.tags, vec!["dev", "code"]);
        let l = login.login.as_ref().unwrap();
        assert_eq!(l.username.as_deref(), Some("octocat@example.invalid"));
        assert_eq!(l.password.as_deref(), Some("synth-1pif-pass"));
        assert_eq!(l.totp.as_deref(), Some(totp_uri));
        assert_eq!(l.uris.len(), 2);
        assert_eq!(login.fields.len(), 2);

        let card = res.ciphers[2].card.as_ref().unwrap();
        assert_eq!(card.cardholder_name.as_deref(), Some("Alex Example"));
        assert_eq!(card.number.as_deref(), Some("4111111111111111"));
        assert_eq!(card.exp_month.as_deref(), Some("8"));
        assert_eq!(card.exp_year.as_deref(), Some("2029"));
        assert_eq!(card.code.as_deref(), Some("123"));
        assert_eq!(card.brand.as_deref(), Some("visa"));
        assert!(res.ciphers[2]
            .fields
            .iter()
            .any(|f| f.name == "Bank" && f.value == "Example Bank"));

        let ident = res.ciphers[3].identity.as_ref().unwrap();
        assert_eq!(ident.first_name.as_deref(), Some("Alex"));
        assert_eq!(ident.last_name.as_deref(), Some("Example"));
        assert_eq!(ident.email.as_deref(), Some("alex@example.invalid"));
        assert_eq!(ident.address1.as_deref(), Some("123 Main St"));
        assert_eq!(ident.city.as_deref(), Some("Metropolis"));

        let passport = &res.ciphers[4];
        assert_eq!(passport.item_type, 2);
        assert!(passport.tags.contains(&"1password/passport".to_owned()));
        assert!(passport.fields.iter().any(|f| f.name == "Details: Issuing Country" && f.value == "US"));

        let bank = &res.ciphers[5];
        assert_eq!(bank.item_type, 2);
        assert!(bank.tags.contains(&"1password/bank-account".to_owned()));
    }

    #[test]
    fn explicit_format_aliases_parse_1pif() {
        assert_eq!(ImportFormat::parse_str("1pif"), Some(ImportFormat::OnePif));
        assert_eq!(ImportFormat::parse_str("onepif"), Some(ImportFormat::OnePif));
        assert_eq!(
            ImportFormat::parse_str("1password-1pif"),
            Some(ImportFormat::OnePif)
        );
    }
}
