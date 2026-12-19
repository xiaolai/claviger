#![forbid(unsafe_code)]

//! Universal zero-network vault importer for Claviger.
//!
//! Supports:
//! - 1Password `.1pux` (ZIP archive containing `export.data` JSON)
//! - 1Password 7 `.1pif` (1Password Interchange Format)
//! - Bitwarden unencrypted JSON & Bitwarden CSV
//! - Chrome / Edge / Brave CSV (`name,url,username,password,note`)
//! - Apple Passwords CSV (`Title,URL,Username,Password,Notes,OTPAuth`)

pub mod bitwarden;
pub mod browser_csv;
pub mod model;
pub mod onepif;
pub mod onepux;
pub mod zip_reader;

pub use model::{
    normalize_uri_for_dedup, DuplicateKey, ImportCounts, ImportError, ImportFormat, ImportOptions,
    ImportPreview, ImportPreviewItem, ImportResult, ImportWarning, ImportedCard, ImportedCipher,
    ImportedCustomField, ImportedFolder, ImportedIdentity, ImportedLogin, ImportedSecureNote,
    ImportedSshKey, ImportedUri, MAX_DECOMPRESSED_BYTES, MAX_IMPORT_ITEMS, MAX_INPUT_BYTES,
    MAX_PREVIEW_SAMPLE_ITEMS,
};

use crate::bitwarden::{parse_bitwarden_csv, parse_bitwarden_json};
use crate::browser_csv::{parse_browser_csv, BrowserCsvFlavor};
use crate::onepif::{looks_like_1pif, parse_1pif};
use crate::onepux::parse_1pux;
use std::collections::HashSet;

/// Detects the concrete import format from raw file bytes.
pub fn detect_format(data: &[u8]) -> Result<ImportFormat, ImportError> {
    if data.is_empty() {
        return Err(ImportError::EmptyInput);
    }
    if data.len() > MAX_INPUT_BYTES {
        return Err(ImportError::InputTooLarge);
    }

    // ZIP local file header magic -> 1Password .1pux
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return Ok(ImportFormat::OnePux);
    }

    let trimmed = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    if looks_like_1pif(trimmed) {
        return Ok(ImportFormat::OnePif);
    }
    let first_non_ws = trimmed
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());

    if first_non_ws == Some(b'{') {
        return Ok(ImportFormat::BitwardenJson);
    }

    // Inspect CSV header row.
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(trimmed);
    let headers: Vec<String> = reader
        .headers()
        .map_err(|_| {
            ImportError::UnsupportedFormat("unable to detect format from input header".to_owned())
        })?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let has = |name: &str| headers.iter().any(|h| h == name);

    if has("login_username") || has("login_password") || (has("folder") && has("type") && has("name")) {
        return Ok(ImportFormat::BitwardenCsv);
    }
    if has("otpauth") || (has("title") && has("url") && has("username") && has("password")) {
        return Ok(ImportFormat::AppleCsv);
    }
    if has("name") && has("url") && has("username") && has("password") {
        return Ok(ImportFormat::ChromeCsv);
    }
    if has("url") && (has("username") || has("password")) {
        return Ok(ImportFormat::ChromeCsv);
    }

    Err(ImportError::UnsupportedFormat(
        "unrecognized file headers; specify --format explicitly".to_owned(),
    ))
}

/// Parses an import payload into Claviger's deterministic normalized folder/cipher JSON model.
pub fn parse_import(data: &[u8], options: &ImportOptions) -> Result<ImportResult, ImportError> {
    if data.is_empty() {
        return Err(ImportError::EmptyInput);
    }
    if data.len() > MAX_INPUT_BYTES {
        return Err(ImportError::InputTooLarge);
    }

    let resolved_format = match options.format {
        ImportFormat::Auto => detect_format(data)?,
        explicit => explicit,
    };

    let mut payload = match resolved_format {
        ImportFormat::Auto => unreachable!(),
        ImportFormat::OnePux => parse_1pux(data)?,
        ImportFormat::OnePif => parse_1pif(data)?,
        ImportFormat::BitwardenJson => parse_bitwarden_json(data)?,
        ImportFormat::BitwardenCsv => parse_bitwarden_csv(data)?,
        ImportFormat::ChromeCsv => parse_browser_csv(data, BrowserCsvFlavor::Chrome)?,
        ImportFormat::AppleCsv => parse_browser_csv(data, BrowserCsvFlavor::Apple)?,
    };

    let mut seen: HashSet<DuplicateKey> = options
        .existing_keys
        .iter()
        .map(|k| DuplicateKey::normalized(k.item_type, &k.name, &k.username, &k.uri))
        .collect();

    let mut counts = ImportCounts::default();
    let mut duplicate_count = 0usize;
    let mut sample_items = Vec::with_capacity(payload.ciphers.len().min(MAX_PREVIEW_SAMPLE_ITEMS));

    for cipher in &mut payload.ciphers {
        counts.record(cipher.item_type);
        let key = cipher.duplicate_key();
        if !seen.insert(key) {
            cipher.is_duplicate = true;
            duplicate_count += 1;
        }
        if sample_items.len() < MAX_PREVIEW_SAMPLE_ITEMS {
            sample_items.push(ImportPreviewItem {
                name: cipher.name.clone(),
                kind: cipher.kind.clone(),
                subtitle: cipher.preview_subtitle(),
                is_duplicate: cipher.is_duplicate,
            });
        }
    }

    let preview = ImportPreview {
        format: resolved_format.as_str().to_owned(),
        folder_count: payload.folders.len(),
        counts,
        duplicate_count,
        skipped_count: payload.skipped_count,
        warnings: payload.warnings,
        sample_items,
    };

    Ok(ImportResult {
        preview,
        folders: payload.folders,
        ciphers: payload.ciphers,
    })
}

/// Dry-run preview: returns counts, folder count, duplicates, and line-numbered warnings
/// without returning plaintext secret payloads.
pub fn preview_import(data: &[u8], options: &ImportOptions) -> Result<ImportPreview, ImportError> {
    let result = parse_import(data, options)?;
    Ok(result.preview)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut archive = Vec::new();
        let mut central_dir = Vec::new();

        for &(name, content, deflate) in entries {
            let local_offset = archive.len() as u32;
            let crc = crc32(content);
            let (method, payload): (u16, Vec<u8>) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(content).unwrap();
                (8, enc.finish().unwrap())
            } else {
                (0, content.to_vec())
            };

            let name_bytes = name.as_bytes();
            let comp_len = payload.len() as u32;
            let uncomp_len = content.len() as u32;

            // Local file header
            archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&method.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&crc.to_le_bytes());
            archive.extend_from_slice(&comp_len.to_le_bytes());
            archive.extend_from_slice(&uncomp_len.to_le_bytes());
            archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(name_bytes);
            archive.extend_from_slice(&payload);

            // Central directory header
            central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&method.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&crc.to_le_bytes());
            central_dir.extend_from_slice(&comp_len.to_le_bytes());
            central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
            central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = archive.len() as u32;
        let cd_size = central_dir.len() as u32;
        archive.extend_from_slice(&central_dir);

        // End of central directory
        archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        archive.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        archive.extend_from_slice(&cd_size.to_le_bytes());
        archive.extend_from_slice(&cd_offset.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());

        archive
    }

    #[test]
    fn parses_1pux_all_five_types_folders_totp_tags_and_ssh_key() {
        let export_data = serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "attrs": { "uuid": "v1", "name": "Engineering" },
                    "items": [
                        {
                            "uuid": "item-login-1",
                            "favIndex": 1,
                            "state": "active",
                            "categoryUuid": "001",
                            "overview": {
                                "title": "GitHub Synthetic",
                                "url": "https://github.com/login",
                                "urls": [{"url": "https://api.github.com"}],
                                "tags": ["dev", "code"]
                            },
                            "details": {
                                "loginFields": [
                                    {"designation": "username", "value": "octocat@example.invalid"},
                                    {"designation": "password", "value": "synthetic-pass-12345"}
                                ],
                                "notesPlain": "Recovery hint only",
                                "sections": [{
                                    "title": "Security",
                                    "fields": [
                                        {"id": "totp_1", "title": "One-Time Password", "value": {"totp": concat!("otpauth://totp/GitHub:octocat?", "secret", "=JBSWY3DPEHPK3PXP&issuer=GitHub")}},
                                        {"id": "api_tok", "title": "PAT", "value": {"concealed": "synth_pat_value"}}
                                    ]
                                }]
                            }
                        },
                        {
                            "uuid": "item-card-1",
                            "state": "active",
                            "categoryUuid": "002",
                            "overview": { "title": "Synthetic Corp Card" },
                            "details": {
                                "sections": [{
                                    "title": "",
                                    "fields": [
                                        {"id": "cardholder", "title": "Cardholder", "value": {"string": "Alex Example"}},
                                        {"id": "ccnum", "title": "Number", "value": {"creditCardNumber": "4111111111111111"}},
                                        {"id": "cvv", "title": "CVV", "value": {"concealed": "123"}},
                                        {"id": "type", "title": "Type", "value": {"creditCardType": "visa"}},
                                        {"id": "expiry", "title": "Expiry", "value": {"monthYear": 202908}}
                                    ]
                                }]
                            }
                        },
                        {
                            "uuid": "item-note-1",
                            "state": "active",
                            "categoryUuid": "003",
                            "overview": { "title": "Wifi Recovery", "tags": ["home"] },
                            "details": { "notesPlain": "Synthetic note body" }
                        },
                        {
                            "uuid": "item-ident-1",
                            "state": "active",
                            "categoryUuid": "004",
                            "overview": { "title": "Alex Identity" },
                            "details": {
                                "sections": [{
                                    "title": "Name",
                                    "fields": [
                                        {"id": "firstname", "title": "First", "value": {"string": "Alex"}},
                                        {"id": "lastname", "title": "Last", "value": {"string": "Example"}},
                                        {"id": "email", "title": "Email", "value": {"email": "alex@example.invalid"}}
                                    ]
                                }]
                            }
                        },
                        {
                            "uuid": "item-ssh-1",
                            "state": "active",
                            "categoryUuid": "114",
                            "overview": { "title": "Prod Deploy Key", "tags": ["infra"] },
                            "details": {
                                "sections": [{
                                    "title": "",
                                    "fields": [{
                                        "id": "private_key",
                                        "title": "private key",
                                        "value": {
                                            "sshKey": {
                                                "privateKey": "-----BEGIN SYNTHETIC KEY-----\nTEST\n-----END SYNTHETIC KEY-----",
                                                "metadata": {
                                                    "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISYNTHETICTESTKEY",
                                                    "fingerprint": "SHA256:syntheticfingerprint1234"
                                                }
                                            }
                                        }
                                    }]
                                }]
                            }
                        },
                        {
                            "uuid": "item-trashed-1",
                            "state": "trashed",
                            "categoryUuid": "001",
                            "overview": { "title": "Deleted Old Login" },
                            "details": {}
                        }
                    ]
                }]
            }]
        });

        let raw = serde_json::to_vec(&export_data).unwrap();
        let archive = build_zip(&[("export.data", &raw, true)]);

        let res = parse_import(&archive, &ImportOptions::default()).expect("parse 1pux");
        assert_eq!(res.preview.format, "1pux");
        assert_eq!(res.preview.folder_count, 1);
        assert_eq!(res.preview.counts.total, 5);
        assert_eq!(res.preview.counts.login, 1);
        assert_eq!(res.preview.counts.card, 1);
        assert_eq!(res.preview.counts.note, 1);
        assert_eq!(res.preview.counts.identity, 1);
        assert_eq!(res.preview.counts.ssh_key, 1);
        assert_eq!(res.preview.skipped_count, 1);
        assert_eq!(res.preview.warnings.len(), 1);
        assert_eq!(res.folders[0].name, "Engineering");

        let login = &res.ciphers[0];
        assert_eq!(login.item_type, 1);
        assert!(login.favorite);
        assert_eq!(login.tags, vec!["dev", "code"]);
        let l = login.login.as_ref().unwrap();
        assert_eq!(l.username.as_deref(), Some("octocat@example.invalid"));
        assert_eq!(l.uris.len(), 2);
        assert!(l.totp.as_deref().unwrap().starts_with("otpauth://totp/"));
        assert_eq!(login.fields.len(), 1);
        assert_eq!(login.fields[0].field_type, 1);

        let card = res.ciphers[1].card.as_ref().unwrap();
        assert_eq!(card.exp_year.as_deref(), Some("2029"));
        assert_eq!(card.exp_month.as_deref(), Some("8"));

        let ssh = &res.ciphers[4];
        assert_eq!(ssh.item_type, 5);
        assert_eq!(ssh.kind, "sshKey");
        let sk = ssh.ssh_key.as_ref().unwrap();
        assert!(sk.public_key.as_deref().unwrap().starts_with("ssh-ed25519"));
        assert_eq!(
            sk.key_fingerprint.as_deref(),
            Some("SHA256:syntheticfingerprint1234")
        );

        // Determinism check: parsing twice yields byte-identical JSON.
        let res2 = parse_import(&archive, &ImportOptions::default()).unwrap();
        assert_eq!(
            serde_json::to_string(&res).unwrap(),
            serde_json::to_string(&res2).unwrap()
        );
    }

    #[test]
    fn parses_bitwarden_json_and_rejects_encrypted_exports() {
        let encrypted = br#"{"encrypted": true, "items": []}"#;
        let err = parse_import(encrypted, &ImportOptions::default()).unwrap_err();
        assert_eq!(err, ImportError::EncryptedExportUnsupported);

        let unencrypted = serde_json::json!({
            "encrypted": false,
            "folders": [{"id": "f-work", "name": "Work"}],
            "items": [
                {
                    "id": "bw-1",
                    "type": 1,
                    "folderId": "f-work",
                    "name": "Example Portal",
                    "favorite": true,
                    "notes": "SSO enabled",
                    "fields": [{"name": "Tenant", "value": "acme", "type": 0}],
                    "login": {
                        "username": "alice@example.invalid",
                        "password": "synthetic-bw-password",
                        "totp": "JBSWY3DPEHPK3PXP",
                        "uris": [{"uri": "https://portal.example.invalid", "match": 0}],
                        "fido2Credentials": [{"credentialId": "cred-1", "rpId": "portal.example.invalid"}]
                    }
                },
                {
                    "id": "bw-2",
                    "type": 5,
                    "name": "Build SSH Key",
                    "sshKey": {
                        "privateKey": "SYNTHETIC_PRIV",
                        "publicKey": "ssh-ed25519 AAAAC3SYNTHETIC",
                        "keyFingerprint": "SHA256:bwfingerprint"
                    }
                }
            ]
        });
        let raw = serde_json::to_vec(&unencrypted).unwrap();
        let res = parse_import(&raw, &ImportOptions::default()).unwrap();
        assert_eq!(res.preview.format, "bitwarden-json");
        assert_eq!(res.preview.folder_count, 1);
        assert_eq!(res.preview.counts.login, 1);
        assert_eq!(res.preview.counts.ssh_key, 1);
        assert_eq!(
            res.ciphers[0].login.as_ref().unwrap().fido2_credentials.len(),
            1
        );
        assert_eq!(res.ciphers[0].fields[0].name, "Tenant");

        // Regression test (A-P1-7): zeroize() must clear fido2_credentials (including keyValue).
        let mut login = res.ciphers[0].login.clone().unwrap();
        zeroize::Zeroize::zeroize(&mut login);
        assert!(login.fido2_credentials.is_empty());
        assert!(login.password.is_none());

        // Regression test (A-P1-8): warnings are capped even with >MAX_IMPORT_WARNINGS skipped entries.
        let skipped_items: Vec<serde_json::Value> = (0..300)
            .map(|i| serde_json::json!({ "name": format!("bad-{i}") }))
            .collect();
        let noisy = serde_json::to_vec(&serde_json::json!({
            "encrypted": false,
            "items": skipped_items,
        }))
        .unwrap();
        let noisy_res = parse_import(&noisy, &ImportOptions::default()).unwrap();
        assert_eq!(noisy_res.preview.skipped_count, 300);
        assert_eq!(
            noisy_res.preview.warnings.len(),
            crate::model::MAX_IMPORT_WARNINGS
        );
    }

    #[test]
    fn parses_bitwarden_csv_chrome_csv_and_apple_csv_with_dedup_and_warnings() {
        let bw_csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work,1,login,GitLab,dev notes,\"Env: prod\nRegion: us\",0,\"https://gitlab.example.invalid,https://git.example.invalid\",dev@example.invalid,synthpass1,JBSWY3DPEHPK3PXP\n\
,,,,,,,,,,\n\
Personal,0,note,Recovery Codes,code-1234,,,,,\n";
        let bw_res = parse_import(bw_csv, &ImportOptions::default()).unwrap();
        assert_eq!(bw_res.preview.format, "bitwarden-csv");
        assert_eq!(bw_res.preview.folder_count, 2);
        assert_eq!(bw_res.preview.counts.login, 1);
        assert_eq!(bw_res.preview.counts.note, 1);
        assert_eq!(bw_res.preview.skipped_count, 1);
        assert_eq!(bw_res.preview.warnings[0].line, Some(3));
        assert_eq!(bw_res.ciphers[0].fields.len(), 2);
        assert_eq!(bw_res.ciphers[0].login.as_ref().unwrap().uris.len(), 2);

        let chrome_csv = b"\xEF\xBB\xBFname,url,username,password,note\n\
Example Mail,https://mail.example.invalid/,bob@example.invalid,synth-chrome-1,primary\n\
Example Mail,https://mail.example.invalid,bob@example.invalid,synth-chrome-2,duplicate\n\
NoPass Site,https://nopass.example.invalid,bob@example.invalid,,note only\n";
        let chrome_res = parse_import(chrome_csv, &ImportOptions::default()).unwrap();
        assert_eq!(chrome_res.preview.format, "chrome-csv");
        assert_eq!(chrome_res.preview.counts.login, 3);
        assert_eq!(chrome_res.preview.duplicate_count, 1);
        assert!(!chrome_res.ciphers[0].is_duplicate);
        assert!(chrome_res.ciphers[1].is_duplicate);
        assert!(chrome_res
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "missing_password" && w.line == Some(4)));

        let apple_csv = concat!(
            "Title,URL,Username,Password,Notes,OTPAuth\n",
            "iCloud Dev,https://dev.example.invalid,carol@example.invalid,synth-apple-1,team account,otpauth://totp/Dev:carol?",
            "secret",
            "=JBSWY3DPEHPK3PXP\n"
        )
        .as_bytes();
        let existing = vec![DuplicateKey::normalized(
            1,
            "iCloud Dev",
            "carol@example.invalid",
            "https://dev.example.invalid/",
        )];
        let apple_res = parse_import(
            apple_csv,
            &ImportOptions {
                format: ImportFormat::Auto,
                existing_keys: existing,
            },
        )
        .unwrap();
        assert_eq!(apple_res.preview.format, "apple-csv");
        assert_eq!(apple_res.preview.duplicate_count, 1);
        assert!(apple_res.ciphers[0].is_duplicate);
        assert!(apple_res.ciphers[0]
            .login
            .as_ref()
            .unwrap()
            .totp
            .as_deref()
            .unwrap()
            .starts_with("otpauth://totp/"));
    }

    #[test]
    fn rejects_malformed_zip_path_traversal_and_zip_bomb() {
        // Truncated ZIP
        let err = parse_import(
            b"PK\x03\x04truncated",
            &ImportOptions {
                format: ImportFormat::OnePux,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "malformed_archive");

        // Path traversal entry
        let evil_zip = build_zip(&[("../export.data", b"{}", false)]);
        let err = parse_import(&evil_zip, &ImportOptions::default()).unwrap_err();
        assert_eq!(err.code(), "malformed_archive");

        // Zip bomb: > 64 MiB of zeroes compresses to ~65 KiB with DEFLATE!
        let bomb_plain = vec![0u8; MAX_DECOMPRESSED_BYTES + 4096];
        let bomb_zip = build_zip(&[("export.data", &bomb_plain, true)]);
        assert!(bomb_zip.len() < 1024 * 1024, "compressed bomb should be small");
        let err = parse_import(&bomb_zip, &ImportOptions::default()).unwrap_err();
        assert_eq!(err, ImportError::ArchiveLimitExceeded);

        // Dry-run preview works cleanly on valid input
        let preview = preview_import(
            b"name,url,username,password,note\nSite,https://a.invalid,u,p,\n",
            &ImportOptions::default(),
        )
        .unwrap();
        assert_eq!(preview.format, "chrome-csv");
        assert_eq!(preview.counts.login, 1);
    }
}
