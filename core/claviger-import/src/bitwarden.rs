use crate::model::{
    deterministic_uuid, kind_for_type, non_empty_trimmed, push_capped_warning, ImportError,
    ImportWarning, ImportedCard, ImportedCipher, ImportedCustomField, ImportedFolder,
    ImportedIdentity, ImportedLogin, ImportedSecureNote, ImportedSshKey, ImportedUri,
    ZeroizingJson, MAX_IMPORT_ITEMS,
};
use crate::onepux::ParsedPayload;
use serde_json::Value;
use std::collections::HashMap;

pub fn parse_bitwarden_json(data: &[u8]) -> Result<ParsedPayload, ImportError> {
    let slice = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let root = ZeroizingJson(
        serde_json::from_slice(slice)
            .map_err(|e| ImportError::MalformedJson(format!("invalid Bitwarden JSON: {e}")))?,
    );

    if root.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(ImportError::EncryptedExportUnsupported);
    }

    let items = root
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ImportError::MalformedJson("Bitwarden JSON missing 'items' array".to_owned())
        })?;
    if items.len() > MAX_IMPORT_ITEMS {
        return Err(ImportError::TooManyItems);
    }

    let mut folders = Vec::new();
    let mut folder_id_map: HashMap<String, String> = HashMap::new();
    if let Some(raw_folders) = root.get("folders").and_then(Value::as_array) {
        if raw_folders.len() > MAX_IMPORT_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        for f in raw_folders {
            let Some(name) = non_empty_trimmed(f.get("name").and_then(Value::as_str)) else {
                continue;
            };
            let orig_id = non_empty_trimmed(f.get("id").and_then(Value::as_str))
                .unwrap_or_else(|| deterministic_uuid("claviger-import-bw-folder", &name));
            let stable_id = orig_id.clone();
            folder_id_map.insert(orig_id, stable_id.clone());
            folders.push(ImportedFolder {
                id: stable_id,
                name,
            });
        }
    }

    let mut ciphers = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_count = 0usize;

    for (idx, item) in items.iter().enumerate() {
        if ciphers.len() + skipped_count >= MAX_IMPORT_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        let Some(item_type_u64) = item.get("type").and_then(Value::as_u64) else {
            skipped_count += 1;
            push_capped_warning(
                &mut warnings,
                ImportWarning {
                    line: None,
                    code: "missing_item_type".to_owned(),
                    message: format!("skipped Bitwarden item at index {idx}: missing 'type'"),
                },
            );
            continue;
        };
        let item_type = match item_type_u64 {
            1..=5 => item_type_u64 as u8,
            other => {
                skipped_count += 1;
                push_capped_warning(
                    &mut warnings,
                    ImportWarning {
                        line: None,
                        code: "unsupported_item_type".to_owned(),
                        message: format!(
                            "skipped Bitwarden item at index {idx}: unsupported type {other}"
                        ),
                    },
                );
                continue;
            }
        };

        let name = non_empty_trimmed(item.get("name").and_then(Value::as_str))
            .unwrap_or_else(|| format!("Untitled Item {}", idx + 1));
        let id = non_empty_trimmed(item.get("id").and_then(Value::as_str)).unwrap_or_else(|| {
            deterministic_uuid("claviger-import-bw-item", &format!("{idx}:{name}"))
        });
        let folder_id = item
            .get("folderId")
            .and_then(Value::as_str)
            .and_then(|fid| folder_id_map.get(fid).cloned().or_else(|| non_empty_trimmed(Some(fid))));
        let favorite = item.get("favorite").and_then(Value::as_bool).unwrap_or(false);
        let notes = non_empty_trimmed(item.get("notes").and_then(Value::as_str));
        let reprompt = item
            .get("reprompt")
            .and_then(Value::as_u64)
            .map(|v| if v > 0 { 1u8 } else { 0u8 })
            .unwrap_or(0);

        let mut fields = Vec::new();
        if let Some(raw_fields) = item.get("fields").and_then(Value::as_array) {
            for rf in raw_fields {
                let fname = non_empty_trimmed(rf.get("name").and_then(Value::as_str))
                    .unwrap_or_else(|| "Custom field".to_owned());
                let fval = rf
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let ftype = rf
                    .get("type")
                    .and_then(Value::as_u64)
                    .map(|v| v.min(3) as u8)
                    .unwrap_or(0);
                let linked_id = rf.get("linkedId").and_then(Value::as_u64);
                fields.push(ImportedCustomField {
                    name: fname,
                    value: fval,
                    field_type: ftype,
                    linked_id,
                });
            }
        }

        let login = if item_type == 1 {
            let l = item.get("login").unwrap_or(&Value::Null);
            let uris = l
                .get("uris")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|u| {
                            let uri = non_empty_trimmed(u.get("uri").and_then(Value::as_str))?;
                            let match_rule = u
                                .get("match")
                                .and_then(Value::as_u64)
                                .and_then(|m| u8::try_from(m).ok());
                            Some(ImportedUri { uri, match_rule })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let fido2_credentials = l
                .get("fido2Credentials")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Some(ImportedLogin {
                username: non_empty_trimmed(l.get("username").and_then(Value::as_str)),
                password: l
                    .get("password")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                totp: non_empty_trimmed(l.get("totp").and_then(Value::as_str)),
                uris,
                fido2_credentials,
            })
        } else {
            None
        };

        let secure_note = if item_type == 2 {
            let note_type = item
                .get("secureNote")
                .and_then(|sn| sn.get("type"))
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(0);
            Some(ImportedSecureNote { note_type })
        } else {
            None
        };

        let card = if item_type == 3 {
            let c = item.get("card").unwrap_or(&Value::Null);
            Some(ImportedCard {
                cardholder_name: non_empty_trimmed(
                    c.get("cardholderName").and_then(Value::as_str),
                ),
                brand: non_empty_trimmed(c.get("brand").and_then(Value::as_str)),
                number: non_empty_trimmed(c.get("number").and_then(Value::as_str)),
                exp_month: non_empty_trimmed(c.get("expMonth").and_then(Value::as_str)),
                exp_year: non_empty_trimmed(c.get("expYear").and_then(Value::as_str)),
                code: non_empty_trimmed(c.get("code").and_then(Value::as_str)),
            })
        } else {
            None
        };

        let identity = if item_type == 4 {
            let i = item.get("identity").unwrap_or(&Value::Null);
            Some(ImportedIdentity {
                title: non_empty_trimmed(i.get("title").and_then(Value::as_str)),
                first_name: non_empty_trimmed(i.get("firstName").and_then(Value::as_str)),
                middle_name: non_empty_trimmed(i.get("middleName").and_then(Value::as_str)),
                last_name: non_empty_trimmed(i.get("lastName").and_then(Value::as_str)),
                address1: non_empty_trimmed(i.get("address1").and_then(Value::as_str)),
                address2: non_empty_trimmed(i.get("address2").and_then(Value::as_str)),
                address3: non_empty_trimmed(i.get("address3").and_then(Value::as_str)),
                city: non_empty_trimmed(i.get("city").and_then(Value::as_str)),
                state: non_empty_trimmed(i.get("state").and_then(Value::as_str)),
                postal_code: non_empty_trimmed(i.get("postalCode").and_then(Value::as_str)),
                country: non_empty_trimmed(i.get("country").and_then(Value::as_str)),
                company: non_empty_trimmed(i.get("company").and_then(Value::as_str)),
                email: non_empty_trimmed(i.get("email").and_then(Value::as_str)),
                phone: non_empty_trimmed(i.get("phone").and_then(Value::as_str)),
                ssn: non_empty_trimmed(i.get("ssn").and_then(Value::as_str)),
                username: non_empty_trimmed(i.get("username").and_then(Value::as_str)),
                passport_number: non_empty_trimmed(
                    i.get("passportNumber").and_then(Value::as_str),
                ),
                license_number: non_empty_trimmed(i.get("licenseNumber").and_then(Value::as_str)),
            })
        } else {
            None
        };

        let ssh_key = if item_type == 5 {
            let s = item.get("sshKey").unwrap_or(&Value::Null);
            Some(ImportedSshKey {
                private_key: non_empty_trimmed(s.get("privateKey").and_then(Value::as_str)),
                public_key: non_empty_trimmed(s.get("publicKey").and_then(Value::as_str)),
                key_fingerprint: non_empty_trimmed(
                    s.get("keyFingerprint").and_then(Value::as_str),
                ),
            })
        } else {
            None
        };

        ciphers.push(ImportedCipher {
            id,
            item_type,
            kind: kind_for_type(item_type).to_owned(),
            name,
            folder_id,
            favorite,
            notes,
            reprompt,
            tags: Vec::new(),
            login,
            secure_note,
            card,
            identity,
            ssh_key,
            fields,
            is_duplicate: false,
        });
    }

    Ok(ParsedPayload {
        folders,
        ciphers,
        skipped_count,
        warnings,
    })
}

pub fn parse_bitwarden_csv(data: &[u8]) -> Result<ParsedPayload, ImportError> {
    let slice = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(slice);

    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| ImportError::MalformedCsv(format!("failed to read CSV headers: {e}")))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let col = |name: &str| headers.iter().position(|h| h == name);
    let idx_folder = col("folder");
    let idx_favorite = col("favorite");
    let idx_type = col("type");
    let idx_name = col("name");
    let idx_notes = col("notes");
    let idx_fields = col("fields");
    let idx_reprompt = col("reprompt");
    let idx_uri = col("login_uri");
    let idx_user = col("login_username");
    let idx_pass = col("login_password");
    let idx_totp = col("login_totp");

    if idx_name.is_none() && idx_user.is_none() && idx_pass.is_none() {
        return Err(ImportError::MalformedCsv(
            "Bitwarden CSV missing required columns (name/login_username/login_password)"
                .to_owned(),
        ));
    }

    let mut folders = Vec::new();
    let mut folder_by_name: HashMap<String, String> = HashMap::new();
    let mut ciphers = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_count = 0usize;

    for (row_idx, record_res) in reader.records().enumerate() {
        let line_num = row_idx + 2;
        if ciphers.len() + skipped_count >= MAX_IMPORT_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        let record = match record_res {
            Ok(r) => r,
            Err(err) => {
                skipped_count += 1;
                push_capped_warning(
                    &mut warnings,
                    ImportWarning {
                        line: Some(line_num),
                        code: "malformed_csv_row".to_owned(),
                        message: format!("line {line_num}: skipped malformed CSV row ({err})"),
                    },
                );
                continue;
            }
        };

        let get = |idx: Option<usize>| idx.and_then(|i| record.get(i));
        let name = non_empty_trimmed(get(idx_name));
        let username = non_empty_trimmed(get(idx_user));
        let password = get(idx_pass).filter(|s| !s.is_empty()).map(str::to_owned);
        let notes = non_empty_trimmed(get(idx_notes));
        let raw_uri = non_empty_trimmed(get(idx_uri));

        if name.is_none() && username.is_none() && password.is_none() && notes.is_none() {
            skipped_count += 1;
            push_capped_warning(
                &mut warnings,
                ImportWarning {
                    line: Some(line_num),
                    code: "empty_row".to_owned(),
                    message: format!("line {line_num}: skipped empty row"),
                },
            );
            continue;
        }

        let item_type: u8 = match get(idx_type).map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("login") | Some("1") => 1,
            Some("note") | Some("securenote") | Some("2") => 2,
            Some("card") | Some("3") => 3,
            Some("identity") | Some("4") => 4,
            Some("sshkey") | Some("ssh_key") | Some("5") => 5,
            Some(other) => {
                push_capped_warning(
                    &mut warnings,
                    ImportWarning {
                        line: Some(line_num),
                        code: "unknown_csv_type".to_owned(),
                        message: format!(
                            "line {line_num}: unknown type '{other}', defaulting to login"
                        ),
                    },
                );
                1
            }
        };

        let folder_id = non_empty_trimmed(get(idx_folder)).map(|fname| {
            let key = fname.to_lowercase();
            if let Some(existing) = folder_by_name.get(&key) {
                existing.clone()
            } else {
                let id = deterministic_uuid("claviger-import-folder", &key);
                folders.push(ImportedFolder {
                    id: id.clone(),
                    name: fname,
                });
                folder_by_name.insert(key, id.clone());
                id
            }
        });

        let favorite = matches!(
            get(idx_favorite).map(|s| s.trim().to_ascii_lowercase()).as_deref(),
            Some("1") | Some("true") | Some("yes")
        );
        let reprompt = match get(idx_reprompt).map(str::trim) {
            Some("1") | Some("true") => 1,
            _ => 0,
        };

        let mut fields = Vec::new();
        if let Some(raw_fields) = non_empty_trimmed(get(idx_fields)) {
            for line in raw_fields.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    fields.push(ImportedCustomField {
                        name: k.trim().to_owned(),
                        value: v.trim().to_owned(),
                        field_type: 0,
                        linked_id: None,
                    });
                } else {
                    fields.push(ImportedCustomField {
                        name: "Field".to_owned(),
                        value: trimmed.to_owned(),
                        field_type: 0,
                        linked_id: None,
                    });
                }
            }
        }

        let uris: Vec<ImportedUri> = raw_uri
            .as_deref()
            .map(|u| {
                u.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|uri| ImportedUri {
                        uri: uri.to_owned(),
                        match_rule: None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let item_name = name
            .or_else(|| uris.first().map(|u| u.uri.clone()))
            .unwrap_or_else(|| format!("Imported Item {line_num}"));
        let id = deterministic_uuid(
            "claviger-import-bw-csv",
            &format!("{line_num}:{item_name}"),
        );

        let totp = non_empty_trimmed(get(idx_totp));

        ciphers.push(ImportedCipher {
            id,
            item_type,
            kind: kind_for_type(item_type).to_owned(),
            name: item_name,
            folder_id,
            favorite,
            notes,
            reprompt,
            tags: Vec::new(),
            login: if item_type == 1 {
                Some(ImportedLogin {
                    username,
                    password,
                    totp,
                    uris,
                    fido2_credentials: Vec::new(),
                })
            } else {
                None
            },
            secure_note: if item_type == 2 {
                Some(ImportedSecureNote { note_type: 0 })
            } else {
                None
            },
            card: if item_type == 3 {
                Some(ImportedCard::default())
            } else {
                None
            },
            identity: if item_type == 4 {
                Some(ImportedIdentity::default())
            } else {
                None
            },
            ssh_key: if item_type == 5 {
                Some(ImportedSshKey::default())
            } else {
                None
            },
            fields,
            is_duplicate: false,
        });
    }

    Ok(ParsedPayload {
        folders,
        ciphers,
        skipped_count,
        warnings,
    })
}
