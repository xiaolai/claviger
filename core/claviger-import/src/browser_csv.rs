use crate::model::{
    deterministic_uuid, kind_for_type, non_empty_trimmed, ImportError, ImportWarning,
    ImportedCipher, ImportedLogin, ImportedUri, MAX_IMPORT_ITEMS,
};
use crate::onepux::ParsedPayload;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserCsvFlavor {
    Chrome,
    Apple,
}

pub fn parse_browser_csv(
    data: &[u8],
    flavor: BrowserCsvFlavor,
) -> Result<ParsedPayload, ImportError> {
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

    let col = |candidates: &[&str]| -> Option<usize> {
        candidates
            .iter()
            .find_map(|cand| headers.iter().position(|h| h == cand))
    };

    let idx_name = match flavor {
        BrowserCsvFlavor::Chrome => col(&["name", "title"]),
        BrowserCsvFlavor::Apple => col(&["title", "name"]),
    };
    let idx_url = col(&["url", "website", "uri"]);
    let idx_user = col(&["username", "user", "login_username"]);
    let idx_pass = col(&["password", "pass", "login_password"]);
    let idx_notes = col(&["note", "notes"]);
    let idx_totp = col(&["otpauth", "totp", "otp"]);

    if idx_url.is_none() && idx_user.is_none() && idx_pass.is_none() {
        return Err(ImportError::MalformedCsv(
            "CSV missing expected columns (url/username/password)".to_owned(),
        ));
    }

    let mut ciphers = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_count = 0usize;

    for (row_idx, record_res) in reader.records().enumerate() {
        let line_num = row_idx + 2;
        if ciphers.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        let record = match record_res {
            Ok(r) => r,
            Err(err) => {
                skipped_count += 1;
                warnings.push(ImportWarning {
                    line: Some(line_num),
                    code: "malformed_csv_row".to_owned(),
                    message: format!("line {line_num}: skipped malformed CSV row ({err})"),
                });
                continue;
            }
        };

        let get = |idx: Option<usize>| idx.and_then(|i| record.get(i));
        let name = non_empty_trimmed(get(idx_name));
        let url = non_empty_trimmed(get(idx_url));
        let username = non_empty_trimmed(get(idx_user));
        let password = get(idx_pass).filter(|s| !s.is_empty()).map(str::to_owned);
        let notes = non_empty_trimmed(get(idx_notes));
        let totp = non_empty_trimmed(get(idx_totp));

        if name.is_none() && url.is_none() && username.is_none() && password.is_none() {
            skipped_count += 1;
            warnings.push(ImportWarning {
                line: Some(line_num),
                code: "empty_row".to_owned(),
                message: format!("line {line_num}: skipped empty row"),
            });
            continue;
        }

        if password.is_none() && totp.is_none() {
            warnings.push(ImportWarning {
                line: Some(line_num),
                code: "missing_password".to_owned(),
                message: format!("line {line_num}: login entry has no password or OTP seed"),
            });
        }

        let item_name = name
            .or_else(|| url.clone())
            .or_else(|| username.clone())
            .unwrap_or_else(|| format!("Imported Login {line_num}"));

        let ns = match flavor {
            BrowserCsvFlavor::Chrome => "claviger-import-chrome-csv",
            BrowserCsvFlavor::Apple => "claviger-import-apple-csv",
        };
        let id = deterministic_uuid(ns, &format!("{line_num}:{item_name}"));

        let uris = url
            .map(|u| {
                vec![ImportedUri {
                    uri: u,
                    match_rule: None,
                }]
            })
            .unwrap_or_default();

        ciphers.push(ImportedCipher {
            id,
            item_type: 1,
            kind: kind_for_type(1).to_owned(),
            name: item_name,
            folder_id: None,
            favorite: false,
            notes,
            reprompt: 0,
            tags: Vec::new(),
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
            fields: Vec::new(),
            is_duplicate: false,
        });
    }

    Ok(ParsedPayload {
        folders: Vec::new(),
        ciphers,
        skipped_count,
        warnings,
    })
}
