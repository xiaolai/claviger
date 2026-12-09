use crate::model::{
    deterministic_uuid, kind_for_type, non_empty_trimmed, ImportError, ImportWarning, ImportedCard,
    ImportedCipher, ImportedCustomField, ImportedFolder, ImportedIdentity, ImportedLogin,
    ImportedSecureNote, ImportedSshKey, ImportedUri, MAX_IMPORT_ITEMS,
};
use crate::zip_reader::extract_zip_entry;
use serde_json::Value;
use std::collections::HashMap;

pub struct ParsedPayload {
    pub folders: Vec<ImportedFolder>,
    pub ciphers: Vec<ImportedCipher>,
    pub skipped_count: usize,
    pub warnings: Vec<ImportWarning>,
}

pub fn parse_1pux(archive: &[u8]) -> Result<ParsedPayload, ImportError> {
    let raw_export = extract_zip_entry(archive, "export.data")?;
    let json_bytes = raw_export
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&raw_export);
    let root: Value = serde_json::from_slice(json_bytes)
        .map_err(|e| ImportError::MalformedJson(format!("export.data invalid JSON: {e}")))?;

    let accounts = root
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ImportError::MalformedJson("export.data missing 'accounts' array".to_owned())
        })?;

    let mut folders = Vec::new();
    let mut folder_by_name: HashMap<String, String> = HashMap::new();
    let mut ciphers = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_count = 0usize;

    for account in accounts {
        let Some(vaults) = account.get("vaults").and_then(Value::as_array) else {
            continue;
        };
        for vault in vaults {
            let vault_name = vault
                .get("attrs")
                .and_then(|a| a.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let folder_id = if let Some(vname) = vault_name {
                let key = vname.to_lowercase();
                if let Some(existing_id) = folder_by_name.get(&key) {
                    Some(existing_id.clone())
                } else {
                    let id = deterministic_uuid("claviger-import-folder", &key);
                    folders.push(ImportedFolder {
                        id: id.clone(),
                        name: vname.to_owned(),
                    });
                    folder_by_name.insert(key, id.clone());
                    Some(id)
                }
            } else {
                None
            };

            let Some(items) = vault.get("items").and_then(Value::as_array) else {
                continue;
            };

            for (idx, item) in items.iter().enumerate() {
                if ciphers.len() >= MAX_IMPORT_ITEMS {
                    return Err(ImportError::TooManyItems);
                }

                let state = item
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("active");
                if state.eq_ignore_ascii_case("trashed") || state.eq_ignore_ascii_case("deleted") {
                    skipped_count += 1;
                    warnings.push(ImportWarning {
                        line: None,
                        code: "skipped_trashed_item".to_owned(),
                        message: format!("skipped trashed 1Password item at index {idx}"),
                    });
                    continue;
                }

                match parse_1pux_item(item, folder_id.as_deref(), ciphers.len()) {
                    Some(cipher) => ciphers.push(cipher),
                    None => {
                        skipped_count += 1;
                        warnings.push(ImportWarning {
                            line: None,
                            code: "malformed_1pux_item".to_owned(),
                            message: format!("skipped malformed 1Password item at index {idx}"),
                        });
                    }
                }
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

fn parse_1pux_item(item: &Value, folder_id: Option<&str>, seq: usize) -> Option<ImportedCipher> {
    let overview = item.get("overview").unwrap_or(&Value::Null);
    let details = item.get("details").unwrap_or(&Value::Null);

    let title = non_empty_trimmed(overview.get("title").and_then(Value::as_str))
        .unwrap_or_else(|| format!("Untitled Item {}", seq + 1));

    let raw_uuid = item
        .get("uuid")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let id = match raw_uuid {
        Some(u) => deterministic_uuid("claviger-import-1pux-item", u),
        None => deterministic_uuid("claviger-import-1pux-seq", &format!("{seq}:{title}")),
    };

    let favorite = item.get("favIndex").and_then(Value::as_u64).unwrap_or(0) > 0;
    let mut tags: Vec<String> = overview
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

    let notes = non_empty_trimmed(details.get("notesPlain").and_then(Value::as_str));
    let category = item
        .get("categoryUuid")
        .and_then(Value::as_str)
        .unwrap_or("001");

    // Collect URLs from overview.url and overview.urls[].
    let mut uris: Vec<ImportedUri> = Vec::new();
    if let Some(primary_url) = non_empty_trimmed(overview.get("url").and_then(Value::as_str)) {
        uris.push(ImportedUri {
            uri: primary_url,
            match_rule: None,
        });
    }
    if let Some(extra_urls) = overview.get("urls").and_then(Value::as_array) {
        for entry in extra_urls {
            if let Some(u) = non_empty_trimmed(entry.get("url").and_then(Value::as_str)) {
                if !uris.iter().any(|existing| existing.uri == u) {
                    uris.push(ImportedUri {
                        uri: u,
                        match_rule: None,
                    });
                }
            }
        }
    }

    // Collect loginFields (username / password / extra).
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut extra_fields: Vec<ImportedCustomField> = Vec::new();

    if let Some(login_fields) = details.get("loginFields").and_then(Value::as_array) {
        for lf in login_fields {
            let value = non_empty_trimmed(lf.get("value").and_then(Value::as_str));
            let Some(val) = value else { continue };
            let designation = lf
                .get("designation")
                .and_then(Value::as_str)
                .unwrap_or("");
            let field_type = lf.get("fieldType").and_then(Value::as_str).unwrap_or("");
            match designation {
                "username" if username.is_none() => username = Some(val),
                "password" if password.is_none() => password = Some(val),
                _ => {
                    let label = non_empty_trimmed(lf.get("name").and_then(Value::as_str))
                        .or_else(|| non_empty_trimmed(lf.get("id").and_then(Value::as_str)))
                        .unwrap_or_else(|| "Field".to_owned());
                    let is_secret = field_type == "P";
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
        password = non_empty_trimmed(details.get("password").and_then(Value::as_str));
    }

    // Flatten sections[].fields[] into structured helpers.
    struct SectionField {
        section: Option<String>,
        id: String,
        title: String,
        value: String,
        is_totp: bool,
        is_concealed: bool,
        is_boolean: bool,
        ssh_private: Option<String>,
        ssh_public: Option<String>,
        ssh_fingerprint: Option<String>,
    }

    let mut section_fields = Vec::new();
    if let Some(sections) = details.get("sections").and_then(Value::as_array) {
        for sec in sections {
            let sec_title = non_empty_trimmed(sec.get("title").and_then(Value::as_str));
            let Some(fields) = sec.get("fields").and_then(Value::as_array) else {
                continue;
            };
            for field in fields {
                let fid = field
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let ftitle = non_empty_trimmed(field.get("title").and_then(Value::as_str))
                    .unwrap_or_else(|| fid.clone());
                let val_obj = field.get("value").unwrap_or(&Value::Null);

                let mut is_totp = false;
                let mut is_concealed = false;
                let mut is_boolean = false;
                let mut ssh_private = None;
                let mut ssh_public = None;
                let mut ssh_fingerprint = None;

                let extracted = if let Some(s) = val_obj.get("totp").and_then(Value::as_str) {
                    is_totp = true;
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("concealed").and_then(Value::as_str) {
                    is_concealed = true;
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("string").and_then(Value::as_str) {
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("email").and_then(Value::as_str) {
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("url").and_then(Value::as_str) {
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("phone").and_then(Value::as_str) {
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("creditCardNumber").and_then(Value::as_str) {
                    is_concealed = true;
                    non_empty_trimmed(Some(s))
                } else if let Some(s) = val_obj.get("creditCardType").and_then(Value::as_str) {
                    non_empty_trimmed(Some(s))
                } else if let Some(n) = val_obj.get("monthYear").and_then(Value::as_i64) {
                    Some(n.to_string())
                } else if let Some(s) = val_obj.get("monthYear").and_then(Value::as_str) {
                    non_empty_trimmed(Some(s))
                } else if let Some(b) = val_obj.get("boolean").and_then(Value::as_bool) {
                    is_boolean = true;
                    Some(if b { "true" } else { "false" }.to_owned())
                } else if let Some(ssh) = val_obj.get("sshKey").and_then(Value::as_object) {
                    ssh_private = non_empty_trimmed(ssh.get("privateKey").and_then(Value::as_str));
                    ssh_public = non_empty_trimmed(
                        ssh.get("metadata")
                            .and_then(|m| m.get("publicKey"))
                            .and_then(Value::as_str),
                    )
                    .or_else(|| non_empty_trimmed(ssh.get("publicKey").and_then(Value::as_str)));
                    ssh_fingerprint = non_empty_trimmed(
                        ssh.get("metadata")
                            .and_then(|m| m.get("fingerprint"))
                            .and_then(Value::as_str),
                    )
                    .or_else(|| non_empty_trimmed(ssh.get("fingerprint").and_then(Value::as_str)));
                    ssh_private.clone().or_else(|| ssh_public.clone())
                } else if let Some(addr) = val_obj.get("address").and_then(Value::as_object) {
                    // Format address object cleanly if needed for non-identity items.
                    let parts: Vec<&str> = ["street", "city", "state", "zip", "country"]
                        .iter()
                        .filter_map(|k| addr.get(*k).and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if parts.is_empty() {
                        None
                    } else {
                        Some(parts.join(", "))
                    }
                } else if let Some(s) = val_obj.as_str() {
                    non_empty_trimmed(Some(s))
                } else {
                    None
                };

                if let Some(value) = extracted {
                    if !is_totp && value.to_ascii_lowercase().starts_with("otpauth://") {
                        is_totp = true;
                    }
                    section_fields.push(SectionField {
                        section: sec_title.clone(),
                        id: fid,
                        title: ftitle,
                        value,
                        is_totp,
                        is_concealed,
                        is_boolean,
                        ssh_private,
                        ssh_public,
                        ssh_fingerprint,
                    });
                }
            }
        }
    }

    let push_custom = |fields: &mut Vec<ImportedCustomField>, sf: &SectionField| {
        let name = match &sf.section {
            Some(sec) if !sec.is_empty() && !sf.title.is_empty() => format!("{sec}: {}", sf.title),
            _ if !sf.title.is_empty() => sf.title.clone(),
            _ => "Field".to_owned(),
        };
        let field_type = if sf.is_concealed {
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

    match category {
        // 001 = Login, 005 = Password
        "001" | "005" => {
            let mut totp: Option<String> = None;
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
                name: title,
                folder_id: folder_id.map(str::to_owned),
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
        // 002 = Credit Card
        "002" => {
            let mut card = ImportedCard::default();
            for sf in &section_fields {
                match sf.id.to_ascii_lowercase().as_str() {
                    "cardholder" | "cardholder_name" => card.cardholder_name = Some(sf.value.clone()),
                    "ccnum" | "number" => card.number = Some(sf.value.clone()),
                    "cvv" | "cvc" | "code" => card.code = Some(sf.value.clone()),
                    "type" | "brand" => card.brand = Some(sf.value.clone()),
                    "expiry" | "validfrom" if sf.id.eq_ignore_ascii_case("expiry") => {
                        let digits: String = sf.value.chars().filter(char::is_ascii_digit).collect();
                        if digits.len() == 6 {
                            card.exp_year = Some(digits[0..4].to_owned());
                            card.exp_month =
                                Some(digits[4..6].trim_start_matches('0').to_owned());
                        } else {
                            push_custom(&mut extra_fields, sf);
                        }
                    }
                    _ => push_custom(&mut extra_fields, sf),
                }
            }
            Some(ImportedCipher {
                id,
                item_type: 3,
                kind: kind_for_type(3).to_owned(),
                name: title,
                folder_id: folder_id.map(str::to_owned),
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
        // 004 = Identity
        "004" => {
            let mut ident = ImportedIdentity::default();
            for sf in &section_fields {
                match sf.id.to_ascii_lowercase().as_str() {
                    "firstname" | "first_name" => ident.first_name = Some(sf.value.clone()),
                    "initial" | "middlename" | "middle_name" => {
                        ident.middle_name = Some(sf.value.clone())
                    }
                    "lastname" | "last_name" => ident.last_name = Some(sf.value.clone()),
                    "company" => ident.company = Some(sf.value.clone()),
                    "email" => ident.email = Some(sf.value.clone()),
                    "defphone" | "phone" | "cellphone" | "homephone" if ident.phone.is_none() => {
                        ident.phone = Some(sf.value.clone())
                    }
                    "username" => ident.username = Some(sf.value.clone()),
                    "ssn" => ident.ssn = Some(sf.value.clone()),
                    "passport" | "passport_number" => {
                        ident.passport_number = Some(sf.value.clone())
                    }
                    "license" | "license_number" => ident.license_number = Some(sf.value.clone()),
                    "address" => ident.address1 = Some(sf.value.clone()),
                    "city" => ident.city = Some(sf.value.clone()),
                    "state" => ident.state = Some(sf.value.clone()),
                    "zip" | "postalcode" => ident.postal_code = Some(sf.value.clone()),
                    "country" => ident.country = Some(sf.value.clone()),
                    _ => push_custom(&mut extra_fields, sf),
                }
            }
            Some(ImportedCipher {
                id,
                item_type: 4,
                kind: kind_for_type(4).to_owned(),
                name: title,
                folder_id: folder_id.map(str::to_owned),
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
        // 114 = SSH Key
        "114" => {
            let mut ssh = ImportedSshKey::default();
            for sf in &section_fields {
                if sf.ssh_private.is_some() || sf.ssh_public.is_some() || sf.ssh_fingerprint.is_some()
                {
                    if ssh.private_key.is_none() {
                        ssh.private_key = sf.ssh_private.clone();
                    }
                    if ssh.public_key.is_none() {
                        ssh.public_key = sf.ssh_public.clone();
                    }
                    if ssh.key_fingerprint.is_none() {
                        ssh.key_fingerprint = sf.ssh_fingerprint.clone();
                    }
                    continue;
                }
                match sf.id.to_ascii_lowercase().as_str() {
                    "private_key" | "privatekey" => ssh.private_key = Some(sf.value.clone()),
                    "public_key" | "publickey" => ssh.public_key = Some(sf.value.clone()),
                    "fingerprint" | "key_fingerprint" => {
                        ssh.key_fingerprint = Some(sf.value.clone())
                    }
                    _ => push_custom(&mut extra_fields, sf),
                }
            }
            Some(ImportedCipher {
                id,
                item_type: 5,
                kind: kind_for_type(5).to_owned(),
                name: title,
                folder_id: folder_id.map(str::to_owned),
                favorite,
                notes,
                reprompt: 0,
                tags,
                login: None,
                secure_note: None,
                card: None,
                identity: None,
                ssh_key: Some(ssh),
                fields: extra_fields,
                is_duplicate: false,
            })
        }
        // 003 = Secure Note & all other categories (API Credential, Server, Database, License...)
        other => {
            if other != "003" && !tags.iter().any(|t| t == other) {
                if let Some(cat_tag) = category_tag_name(other) {
                    if !tags.iter().any(|t| t.eq_ignore_ascii_case(cat_tag)) {
                        tags.push(cat_tag.to_owned());
                    }
                }
            }
            for sf in &section_fields {
                push_custom(&mut extra_fields, sf);
            }
            Some(ImportedCipher {
                id,
                item_type: 2,
                kind: kind_for_type(2).to_owned(),
                name: title,
                folder_id: folder_id.map(str::to_owned),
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

fn category_tag_name(category_uuid: &str) -> Option<&'static str> {
    match category_uuid {
        "100" => Some("software-license"),
        "102" => Some("database"),
        "110" => Some("server"),
        "112" => Some("api-credential"),
        _ => None,
    }
}
