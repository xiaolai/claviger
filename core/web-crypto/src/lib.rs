use claviger_native_sdk::{
    claviger_import::{
        preview_import, ImportFormat, ImportOptions, MAX_INPUT_BYTES,
    },
    claviger_policy::{
        build_standard_cipher_put_payload, detail_layout, origin_match, quick_actions,
        DetailItemInput, QuickActionContext, QuickActionItemInput, StandardCipherPutOptions,
    },
    claviger_search::{LifecycleState, RawVaultItem, SearchIndex, SearchRequest},
    import_ffi::{extract_duplicate_keys_from_decrypted_items, prepare_import_batch},
    search_ffi::raw_vault_item_from_decrypted_json,
    VaultKey, create_local_vault_material, derive_local_vault_keys as native_derive_local_vault_keys,
    generate_passphrase, generate_password, hash_for_server, password_health, totp_at,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

fn read_json(value: &str) -> Result<Value, JsError> {
    serde_json::from_str(value).map_err(|_| JsError::new("Vault data is invalid."))
}

#[wasm_bindgen]
pub fn make_password(length: usize, uppercase: bool, lowercase: bool, digits: bool, symbols: bool) -> Result<String, JsError> {
    generate_password(length, uppercase, lowercase, digits, symbols)
        .map_err(|_| JsError::new("Choose a length of 8–128 and at least one character type."))
}

#[wasm_bindgen]
pub fn make_passphrase(words: u32) -> Result<String, JsError> {
    generate_passphrase(u64::from(words)).map_err(|_| JsError::new("Choose a word count of 4–12."))
}

#[wasm_bindgen]
pub fn server_password_hash(
    email: &str,
    password: String,
    kdf_json: &str,
) -> Result<String, JsError> {
    let password = Zeroizing::new(password);
    let kdf = read_json(kdf_json)?;
    hash_for_server(json!({"salt":email, "password":password.as_str(), "kdf":kdf}))
        .map_err(|_| JsError::new("Claviger could not derive the vault key."))
}

/// Derives Argon2id/PBKDF2 local vault keys and a fresh wrapped user key for a new `.claviger` vault.
#[wasm_bindgen]
pub fn create_local_vault_keys(
    password: String,
    salt_b64: Option<String>,
    kdf_json: Option<String>,
) -> Result<String, JsError> {
    let password = Zeroizing::new(password);
    let kdf_val = match kdf_json {
        Some(raw) if !raw.trim().is_empty() => Some(read_json(&raw)?),
        _ => None,
    };
    let result = create_local_vault_material(
        password.as_str(),
        salt_b64.as_deref(),
        kdf_val.as_ref(),
    )
    .map_err(|_| JsError::new("Claviger could not initialize the local vault keys."))?;
    Ok(result.to_string())
}

/// Derives envelope and master keys for an existing `.claviger` local vault file.
#[wasm_bindgen]
pub fn derive_local_vault_keys(
    password: String,
    salt_b64: &str,
    kdf_json: &str,
) -> Result<String, JsError> {
    let password = Zeroizing::new(password);
    let kdf_val = read_json(kdf_json)?;
    let result = native_derive_local_vault_keys(password.as_str(), salt_b64, &kdf_val)
        .map_err(|_| JsError::new("Claviger could not derive the local vault keys."))?;
    Ok(result.to_string())
}

/// Computes canonical cross-platform [`claviger_policy::DetailLayout`] JSON.
#[wasm_bindgen]
pub fn policy_detail_layout(item_json: &str) -> Result<String, JsError> {
    let input: DetailItemInput = serde_json::from_str(item_json)
        .map_err(|_| JsError::new("Invalid detail layout input."))?;
    let layout = detail_layout(&input);
    serde_json::to_string(&layout).map_err(|_| JsError::new("Failed to encode detail layout."))
}

/// Computes canonical cross-platform [`claviger_policy::QuickActionsPlan`] JSON.
#[wasm_bindgen]
pub fn policy_quick_actions(item_json: &str, context_json: &str) -> Result<String, JsError> {
    let item: Option<QuickActionItemInput> = if item_json.trim().is_empty() || item_json.trim() == "null" {
        None
    } else {
        Some(
            serde_json::from_str(item_json)
                .map_err(|_| JsError::new("Invalid quick actions item."))?,
        )
    };
    let ctx: QuickActionContext = if context_json.trim().is_empty() {
        QuickActionContext::default()
    } else {
        serde_json::from_str(context_json)
            .map_err(|_| JsError::new("Invalid quick actions context."))?
    };
    let plan = quick_actions(item.as_ref(), &ctx);
    serde_json::to_string(&plan).map_err(|_| JsError::new("Failed to encode quick actions."))
}

/// Evaluates anti-phishing curated-PSL origin matching against `saved_uris_json`.
#[wasm_bindgen]
pub fn policy_origin_match(
    saved_uris_json: &str,
    target_url: &str,
    match_mode: u8,
) -> Result<String, JsError> {
    let saved_uris: Vec<String> = serde_json::from_str(saved_uris_json)
        .map_err(|_| JsError::new("Invalid saved URIs JSON array."))?;
    let verdict = origin_match(&saved_uris, target_url, match_mode);
    serde_json::to_string(&verdict).map_err(|_| JsError::new("Failed to encode origin match."))
}

/// Builds a canonical Vaultwarden `PUT /api/ciphers/{id}` payload preserving
/// `encryptedFor` and `encryptedByKeyId`.
#[wasm_bindgen]
pub fn policy_build_cipher_put(
    base_json: &str,
    updates_json: &str,
    options_json: &str,
) -> Result<String, JsError> {
    let base: Value = serde_json::from_str(base_json)
        .map_err(|_| JsError::new("Invalid base cipher JSON."))?;
    let updates: Option<Value> = if updates_json.trim().is_empty() || updates_json.trim() == "null" {
        None
    } else {
        Some(
            serde_json::from_str(updates_json)
                .map_err(|_| JsError::new("Invalid cipher updates JSON."))?,
        )
    };
    let options: StandardCipherPutOptions = if options_json.trim().is_empty() {
        StandardCipherPutOptions::default()
    } else {
        serde_json::from_str(options_json)
            .map_err(|_| JsError::new("Invalid cipher PUT options JSON."))?
    };
    let payload = build_standard_cipher_put_payload(&base, updates.as_ref(), &options)
        .map_err(|err| JsError::new(err.as_code()))?;
    serde_json::to_string(&payload).map_err(|_| JsError::new("Failed to encode cipher PUT payload."))
}

#[wasm_bindgen]
pub struct OpenVault {
    items: Value,
    inactive: Value,
    folders: Value,
    key_settings: Value,
    key: VaultKey,
    attachment_sources: HashMap<String, AttachmentSource>,
    search_index: SearchIndex,
}

#[wasm_bindgen]
impl OpenVault {
    #[wasm_bindgen(constructor)]
    pub fn open(
        email: &str,
        password: String,
        kdf_json: &str,
        wrapped_key: &str,
        data: &str,
    ) -> Result<Self, JsError> {
        let password = Zeroizing::new(password);
        let response = read_json(data)?;
        let key_settings =
            json!({"salt":email,"kdf":read_json(kdf_json)?,"wrappedKey":wrapped_key});
        let key = unlock(&key_settings, password.as_str())?;
        let attachment_sources = attachment_sources(&response["ciphers"])?;
        let (items, inactive, folders) = project_vault(&key, response)?;
        let search_index = build_web_search_index(&items, &inactive, &folders);
        Ok(Self {
            items,
            inactive,
            folders,
            key_settings,
            key,
            attachment_sources,
            search_index,
        })
    }

    pub fn summaries(&self) -> String {
        let folder_map = build_folder_map(&self.folders);
        Value::Array(self.items.as_array().expect("validated").iter().map(|item| {
            let raw = raw_vault_item_from_decrypted_json(item, &folder_map, LifecycleState::Active);
            let doc = claviger_native_sdk::claviger_search::build_search_doc(&raw);
            let host = doc.uris.first().map(|u| u.as_str().to_owned()).unwrap_or_default();
            json!({
                "id": item["id"],
                "name": item["name"],
                "kind": item["kind"],
                "favorite": item["favorite"],
                "folderId": item["folderId"],
                "reprompt": doc.reprompt,
                "subtitle": doc.subtitle.as_str(),
                "host": host,
            })
        }).collect()).to_string()
    }

    /// Runs unified OmniSearch v2 over the unlocked RAM index (returns JSON `SearchResponse`).
    pub fn search(&mut self, request_json: &str) -> Result<String, JsError> {
        let req: SearchRequest = serde_json::from_str(request_json)
            .map_err(|_| JsError::new("Search request is invalid."))?;
        let resp = self.search_index.search(&req);
        serde_json::to_string(&resp).map_err(|_| JsError::new("Search response encoding failed."))
    }

    /// Records a search selection in the RAM-only session frecency store.
    pub fn record_search_use(&mut self, item_id: &str, query: &str, now_epoch_secs: f64) {
        let secs = if now_epoch_secs.is_finite() && now_epoch_secs >= 0.0 {
            now_epoch_secs as u64
        } else {
            0
        };
        self.search_index.record_selection(item_id, query, secs);
    }

    pub fn health(&self) -> String {
        password_health(self.items.as_array().expect("validated")).to_string()
    }

    pub fn inactive_summaries(&self) -> String {
        self.inactive.to_string()
    }

    pub fn folders(&self) -> String {
        self.folders.to_string()
    }

    pub fn prepare_lifecycle(
        &self,
        id: &str,
        state: &str,
        password: String,
    ) -> Result<LifecycleProof, JsError> {
        let password = Zeroizing::new(password);
        let personal = if state == "active" {
            self.item(id)?["organizationId"].is_null()
        } else {
            self.inactive
                .as_array()
                .ok_or_else(invalid)?
                .iter()
                .any(|item| item["id"] == id && item["state"] == state)
        };
        if !personal {
            return Err(invalid());
        }
        Ok(LifecycleProof {
            key: unlock(&self.key_settings, password.as_str())?,
        })
    }

    pub fn apply_lifecycle(&mut self, proof: &LifecycleProof, data: &str) -> Result<(), JsError> {
        let data = read_json(data)?;
        let attachment_sources = attachment_sources(&data["ciphers"])?;
        let (items, inactive, folders) = project_vault(&proof.key, data)?;
        self.set_projection(items, inactive, folders, attachment_sources);
        Ok(())
    }

    pub fn refresh(&mut self, data: &str) -> Result<(), JsError> {
        let data = read_json(data)?;
        let attachment_sources = attachment_sources(&data["ciphers"])?;
        let (items, inactive, folders) = project_vault(&self.key, data)?;
        self.set_projection(items, inactive, folders, attachment_sources);
        Ok(())
    }

    pub fn encrypt_create(&self, draft: String) -> Result<String, JsError> {
        let draft = Zeroizing::new(draft);
        let mut input = read_json(&draft)?;
        let result = self.key.encrypt_create(&input);
        clear_plaintext(&mut input);
        result.map(|value| value.to_string()).map_err(|_| invalid())
    }

    /// Zero-network dry-run import preview deduplicated against this unlocked vault's items.
    pub fn import_preview(&self, data: &[u8], format: &str) -> Result<String, JsError> {
        if data.is_empty() {
            return Err(JsError::new("empty_input"));
        }
        if data.len() > MAX_INPUT_BYTES {
            return Err(JsError::new("input_too_large"));
        }
        let fmt = ImportFormat::parse_str(format)
            .ok_or_else(|| JsError::new("unsupported_format"))?;
        let existing_keys = self
            .items
            .as_array()
            .map(|items| extract_duplicate_keys_from_decrypted_items(items))
            .unwrap_or_default();
        let preview = preview_import(
            data,
            &ImportOptions {
                format: fmt,
                existing_keys,
            },
        )
        .map_err(|err| JsError::new(err.code()))?;
        serde_json::to_string(&preview).map_err(|_| invalid())
    }

    /// Atomic Parse + Dedup + Folder-Map + Encrypt batch inside WASM memory.
    /// Plaintext imported secrets never cross the WASM boundary into JS heap.
    pub fn prepare_import(
        &self,
        data: &[u8],
        format: &str,
        skip_duplicates: bool,
    ) -> Result<String, JsError> {
        if data.is_empty() {
            return Err(JsError::new("empty_input"));
        }
        if data.len() > MAX_INPUT_BYTES {
            return Err(JsError::new("input_too_large"));
        }
        let fmt = ImportFormat::parse_str(format)
            .ok_or_else(|| JsError::new("unsupported_format"))?;
        let existing_keys = self
            .items
            .as_array()
            .map(|items| extract_duplicate_keys_from_decrypted_items(items))
            .unwrap_or_default();
        let mut existing_folders: Vec<(String, String)> = Vec::new();
        if let Some(folders) = self.folders.as_array() {
            for f in folders {
                if let (Some(id), Some(name)) = (f["id"].as_str(), f["name"].as_str()) {
                    existing_folders.push((id.to_owned(), name.to_owned()));
                }
            }
        }
        let batch = prepare_import_batch(
            data,
            fmt,
            skip_duplicates,
            existing_keys,
            &existing_folders,
            &self.key,
        )
        .map_err(JsError::new)?;
        serde_json::to_string(&batch).map_err(|_| invalid())
    }

    fn set_projection(
        &mut self,
        items: Value,
        inactive: Value,
        folders: Value,
        sources: HashMap<String, AttachmentSource>,
    ) {
        for item in self.items.as_array_mut().into_iter().flatten() {
            clear_item(item);
        }
        self.items = items;
        self.inactive = inactive;
        clear_plaintext(&mut self.folders);
        self.folders = folders;
        self.attachment_sources = sources;
        self.search_index = build_web_search_index(&self.items, &self.inactive, &self.folders);
    }

    pub fn fields(&self, id: &str) -> Result<String, JsError> {
        let item = self.item(id)?;
        format_item_fields(item, &self.attachment_sources)
            .map(|value| value.to_string())
            .map_err(|_| invalid())
    }

    pub fn prepare_attachment(
        &self, id: &str, attachment: &str, password: String,
    ) -> Result<PreparedAttachment, JsError> {
        let password = Zeroizing::new(password);
        let item = self.item(id)?;
        let candidates = item["attachments"].as_array().ok_or_else(invalid)?;
        let candidate = candidates.iter().find(|entry| entry["id"] == attachment).ok_or_else(invalid)?;
        let size = candidate["encryptedSize"].as_u64().ok_or_else(invalid)?;
        let source = self.attachment_sources.get(id).ok_or_else(invalid)?;
        let record = source.records.get(attachment).ok_or_else(invalid)?;
        if record["size"].as_str().and_then(|value| value.parse::<u64>().ok()) != Some(size) {
            return Err(invalid());
        }
        let key = if item["reprompt"] == Value::Bool(false) {
            self.key.clone()
        } else {
            unlock(&self.key_settings, password.as_str())?
        };
        let name = candidate["name"].as_str().ok_or_else(invalid)?.to_owned();
        let metadata = json!({"key":source.item_key,"attachmentKey":record["key"]});
        Ok(PreparedAttachment { key, metadata, record: record.clone(), expected_size: size as usize, name })
    }

    pub fn attachment_writable(&self, id: &str) -> bool {
        self.item(id).is_ok_and(|item| item["organizationId"].is_null())
            && self.attachment_sources.get(id).is_some_and(|source| source.editable)
    }

    pub fn check_attachment_revision(
        &self, id: &str, cipher_json: &str, removal_id: Option<String>,
    ) -> Result<(), JsError> {
        if !self.attachment_writable(id) { return Err(invalid()); }
        let cipher = read_json(cipher_json)?;
        let Some(fresh) = attachment_source(&cipher)? else { return Err(invalid()); };
        let original = self.attachment_sources.get(id).ok_or_else(invalid)?;
        if wire(&cipher, "id", "Id")?.as_str() != Some(id) || !fresh.editable
            || original.item_key != fresh.item_key
        {
            return Err(invalid());
        }
        if let Some(removal_id) = removal_id {
            let previous = original.records.get(&removal_id).ok_or_else(invalid)?;
            if fresh.records.get(&removal_id) != Some(previous) {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub fn confirm_attachment_write(&self, password: String) -> Result<AttachmentWriteProof, JsError> {
        let password = Zeroizing::new(password);
        unlock(&self.key_settings, password.as_str()).map(|key| AttachmentWriteProof { key })
    }

    pub fn reveal(&self, id: &str, field_id: &str, password: String) -> Result<String, JsError> {
        let password = Zeroizing::new(password);
        let item = self.item(id)?;
        self.verify(item, password.as_str())?;
        item["fields"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .find(|field| field["id"] == field_id)
            .and_then(|field| field["value"].as_str().map(str::to_owned))
            .ok_or_else(invalid)
    }

    pub fn code(&self, id: &str, timestamp: i64, password: String) -> Result<String, JsError> {
        let password = Zeroizing::new(password);
        let item = self.item(id)?;
        self.verify(item, password.as_str())?;
        let secret = item["totp"].as_str().ok_or_else(invalid)?;
        totp_at(secret, timestamp)
            .map(|value| value.to_string())
            .map_err(|_| invalid())
    }

    pub fn prepare_edit(
        &self,
        id: &str,
        ciphertext: &str,
        password: String,
    ) -> Result<PreparedEdit, JsError> {
        let password = Zeroizing::new(password);
        self.item(id)?;
        let key = unlock(&self.key_settings, password.as_str())?;
        let cipher = read_json(ciphertext)?;
        let mut item = project_edit(&key, &cipher, id)?;
        let notes = item["fields"].as_array().and_then(|fields| {
            fields
                .iter()
                .find(|field| field["id"] == "notes")
                .map(|field| &field["value"])
        });
        let draft = serde_json::to_string(&std::collections::BTreeMap::from([
            ("name", Some(&item["name"])),
            ("notes", notes),
            ("favorite", Some(&item["favorite"])),
            ("folderId", Some(&item["folderId"])),
        ]))
        .map_err(|_| invalid())?;
        clear_item(&mut item);
        Ok(PreparedEdit {
            key,
            cipher,
            id: id.to_owned(),
            draft,
            folders: self.folders.as_array().expect("validated").iter()
                .filter_map(|folder| folder["id"].as_str().map(str::to_owned))
                .collect(),
        })
    }

    pub fn apply_edit(&mut self, edit: &PreparedEdit, ciphertext: &str) -> Result<(), JsError> {
        let cipher = read_json(ciphertext)?;
        let updated = project_edit(&edit.key, &cipher, &edit.id)?;
        let attachments = attachment_source(&cipher).ok().flatten();
        let items = self.items.as_array_mut().ok_or_else(invalid)?;
        let item = items
            .iter_mut()
            .find(|item| item["id"] == edit.id)
            .ok_or_else(invalid)?;
        clear_item(item);
        *item = updated;
        if let Some(source) = attachments {
            self.attachment_sources.insert(edit.id.clone(), source);
        } else {
            self.attachment_sources.remove(&edit.id);
        }
        self.search_index = build_web_search_index(&self.items, &self.inactive, &self.folders);
        Ok(())
    }

    fn item(&self, id: &str) -> Result<&Value, JsError> {
        self.items
            .as_array()
            .expect("validated")
            .iter()
            .find(|item| item["id"] == id)
            .ok_or_else(invalid)
    }

    fn verify(&self, item: &Value, password: &str) -> Result<(), JsError> {
        if item["reprompt"] == Value::Bool(false) {
            return Ok(());
        }
        unlock(&self.key_settings, password).map(drop)
    }
}

#[wasm_bindgen]
pub struct LifecycleProof {
    key: VaultKey,
}

#[wasm_bindgen]
pub struct PreparedAttachment {
    key: VaultKey,
    metadata: Value,
    record: Value,
    expected_size: usize,
    name: String,
}

#[wasm_bindgen]
impl PreparedAttachment {
    pub fn filename(&self) -> String { self.name.clone() }

    pub fn expected_record(&self) -> String { self.record.to_string() }

    pub fn open(&self, encrypted: &[u8]) -> Result<Vec<u8>, JsError> {
        if encrypted.len() != self.expected_size {
            return Err(JsError::new("The attachment size changed."));
        }
        self.key.open_attachment(&self.metadata, encrypted)
            .map_err(|_| JsError::new("The attachment integrity check failed."))
    }
}

impl Drop for PreparedAttachment {
    fn drop(&mut self) { self.name.zeroize(); }
}

#[wasm_bindgen]
pub struct AttachmentWriteProof {
    key: VaultKey,
}

#[wasm_bindgen]
impl AttachmentWriteProof {
    pub fn seal_file(
        &self, cipher_json: &str, name: String, mut contents: Vec<u8>,
    ) -> Result<SealedWebAttachment, JsError> {
        let name = Zeroizing::new(name);
        let cipher = read_json(cipher_json);
        let sealed = cipher.and_then(|cipher| self.key.seal_attachment(&cipher, name.as_str(), &contents)
            .map_err(|_| JsError::new("The selected file could not be encrypted.")));
        contents.zeroize();
        sealed.map(|sealed| SealedWebAttachment { sealed })
    }

    pub fn seal_plan(&self, plan: &str) -> Result<String, JsError> {
        if plan.len() > 8192 { return Err(invalid()); }
        self.key.seal_operation_plan(plan).map_err(|_| invalid())
    }

    pub fn open_plan(&self, plan: &str) -> Result<String, JsError> {
        if plan.len() > 12_288 { return Err(invalid()); }
        self.key.open_operation_plan(plan).map_err(|_| invalid())
    }
}

#[wasm_bindgen]
pub struct SealedWebAttachment {
    sealed: claviger_native_sdk::SealedAttachment,
}

#[wasm_bindgen]
impl SealedWebAttachment {
    pub fn metadata(&self) -> String {
        json!({"fileName": self.sealed.encrypted_name, "key": self.sealed.wrapped_key}).to_string()
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.sealed.ciphertext.clone()
    }
}

struct AttachmentSource {
    item_key: Value,
    editable: bool,
    records: HashMap<String, Value>,
}

fn wire<'a>(object: &'a Value, key: &str, upper: &str) -> Result<&'a Value, JsError> {
    match (object.get(key), object.get(upper)) {
        (Some(_), Some(_)) => Err(invalid()),
        (Some(value), None) | (None, Some(value)) => Ok(value),
        (None, None) => Ok(&Value::Null),
    }
}

fn attachment_source(cipher: &Value) -> Result<Option<AttachmentSource>, JsError> {
    if !wire(cipher, "organizationId", "OrganizationId")?.is_null() {
        return Ok(None);
    }
    let editable = matches!(wire(cipher, "type", "Type")?.as_u64(), Some(1..=4))
        && wire(cipher, "edit", "Edit")?.as_bool() == Some(true)
        && wire(cipher, "viewPassword", "ViewPassword")?.as_bool() == Some(true)
        && wire(cipher, "archivedDate", "ArchivedDate")?.is_null()
        && wire(cipher, "deletedDate", "DeletedDate")?.is_null();
    let attachments = match wire(cipher, "attachments", "Attachments")? {
        Value::Null => &[][..],
        Value::Array(entries) => entries.as_slice(),
        _ => return Err(invalid()),
    };
    let mut records = HashMap::new();
    for attachment in attachments {
        let id = wire(attachment, "id", "Id")?.as_str().ok_or_else(invalid)?;
        let record = json!({
            "id":id,
            "size":wire(attachment, "size", "Size")?,
            "key":wire(attachment, "key", "Key")?,
            "fileName":wire(attachment, "fileName", "FileName")?,
        });
        if records.insert(id.to_owned(), record).is_some() {
            return Err(invalid());
        }
    }
    Ok(Some(AttachmentSource { item_key: wire(cipher, "key", "Key")?.clone(), editable, records }))
}

fn attachment_sources(ciphers: &Value) -> Result<HashMap<String, AttachmentSource>, JsError> {
    let mut sources = HashMap::new();
    for cipher in ciphers.as_array().ok_or_else(invalid)? {
        if let Some(source) = attachment_source(cipher).ok().flatten() {
            let id = wire(cipher, "id", "Id")?.as_str().ok_or_else(invalid)?;
            sources.insert(id.to_owned(), source);
        }
    }
    Ok(sources)
}

fn project_vault(key: &VaultKey, mut response: Value) -> Result<(Value, Value, Value), JsError> {
    let mut projection = key
        .decrypt(response["ciphers"].take(), response["folders"].take())
        .map_err(|_| JsError::new("Claviger could not decrypt this vault."))?;
    if !projection["items"].is_array() || !projection["inactive"].is_array() || !projection["folders"].is_array() {
        return Err(invalid());
    }
    let mut items = projection["items"].take();
    if let Some(list) = items.as_array_mut() {
        for item in list {
            strip_passkey_private_keys(item);
        }
    }
    Ok((items, projection["inactive"].take(), projection["folders"].take()))
}

#[wasm_bindgen]
pub struct PreparedEdit {
    key: VaultKey,
    cipher: Value,
    id: String,
    draft: String,
    folders: Vec<String>,
}

#[wasm_bindgen]
impl PreparedEdit {
    pub fn draft(&self) -> String {
        self.draft.clone()
    }

    pub fn encrypt(&self, change: String) -> Result<String, JsError> {
        let change = Zeroizing::new(change);
        let mut input = read_json(&change)?;
        match input["field"].as_str() {
            Some("favorite") if input["value"].is_boolean() => {
                return Ok(json!({"field":"favorite", "value":input["value"]}).to_string());
            }
            Some("moveFolder")
                if input["value"].as_str().is_some_and(|id| self.folders.iter().any(|folder| folder == id)) =>
            {
                return Ok(json!({"field":"moveFolder", "value":input["value"]}).to_string());
            }
            Some("removeFolder") if input.get("value").is_none() => {
                return Ok(json!({"field":"removeFolder"}).to_string());
            }
            _ => {}
        }
        let result = self.key.encrypt_edit(&self.cipher, &input);
        if let Value::String(value) = &mut input["value"] {
            value.zeroize();
        }
        result.map(|value| value.to_string()).map_err(|_| invalid())
    }
}

impl Drop for PreparedEdit {
    fn drop(&mut self) {
        self.draft.zeroize();
    }
}

fn project_edit(key: &VaultKey, cipher: &Value, id: &str) -> Result<Value, JsError> {
    let mut projection = key
        .decrypt(json!([cipher]), json!([]))
        .map_err(|_| invalid())?;
    let mut item = projection["items"]
        .as_array_mut()
        .and_then(Vec::pop)
        .ok_or_else(invalid)?;
    if item["id"] != id {
        return Err(invalid());
    }
    strip_passkey_private_keys(&mut item);
    Ok(item)
}

impl Drop for OpenVault {
    fn drop(&mut self) {
        self.search_index.clear_and_zeroize();
        clear_plaintext(&mut self.folders);
        for item in self.items.as_array_mut().into_iter().flatten() {
            clear_item(item);
        }
    }
}

fn build_folder_map(folders: &Value) -> HashMap<&str, &str> {
    let mut map = HashMap::new();
    if let Some(arr) = folders.as_array() {
        for f in arr {
            if let (Some(id), Some(name)) = (f["id"].as_str(), f["name"].as_str()) {
                map.insert(id, name);
            }
        }
    }
    map
}

fn build_web_search_index(items: &Value, inactive: &Value, folders: &Value) -> SearchIndex {
    let folder_map = build_folder_map(folders);
    let mut raw_items: Vec<RawVaultItem> = Vec::new();
    if let Some(active) = items.as_array() {
        for item in active {
            raw_items.push(raw_vault_item_from_decrypted_json(
                item,
                &folder_map,
                LifecycleState::Active,
            ));
        }
    }
    if let Some(inact) = inactive.as_array() {
        for entry in inact {
            let state = match entry["state"].as_str() {
                Some("archived") => LifecycleState::Archived,
                Some("trashed") | Some("deleted") => LifecycleState::Trashed,
                _ => continue,
            };
            let mut raw = raw_vault_item_from_decrypted_json(entry, &folder_map, state);
            if raw.id.is_empty() {
                continue;
            }
            // Inactive summaries are safe metadata only
            raw.reprompt = false;
            raw_items.push(raw);
        }
    }
    let mut index = SearchIndex::new();
    index.rebuild_raw(&raw_items);
    index
}

fn strip_passkey_private_keys(item: &mut Value) {
    let Some(passkeys) = item
        .as_object_mut()
        .and_then(|obj| obj.get_mut("fido2Credentials"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for pk in passkeys {
        if let Some(map) = pk.as_object_mut() {
            if let Some(mut secret) = map.remove("keyValue") {
                clear_plaintext(&mut secret);
            }
        }
    }
}

fn project_passkeys_metadata(item: &Value, protected: bool) -> Vec<Value> {
    item["fido2Credentials"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|pk| pk.is_object())
        .map(|pk| {
            if protected {
                json!({
                    "credentialId": Value::Null,
                    "rpId": Value::Null,
                    "rpName": Value::Null,
                    "userName": Value::Null,
                    "userDisplayName": Value::Null,
                    "creationDate": Value::Null,
                    "discoverable": Value::Null,
                })
            } else {
                json!({
                    "credentialId": pk.get("credentialId").cloned().unwrap_or(Value::Null),
                    "rpId": pk.get("rpId").cloned().unwrap_or(Value::Null),
                    "rpName": pk.get("rpName").cloned().unwrap_or(Value::Null),
                    "userName": pk.get("userName").cloned().unwrap_or(Value::Null),
                    "userDisplayName": pk.get("userDisplayName").cloned().unwrap_or(Value::Null),
                    "creationDate": pk.get("creationDate").cloned().unwrap_or(Value::Null),
                    "discoverable": pk.get("discoverable").cloned().unwrap_or(Value::Null),
                })
            }
        })
        .collect()
}

fn format_item_fields(
    item: &Value,
    attachment_sources: &HashMap<String, AttachmentSource>,
) -> Result<Value, &'static str> {
    let protected = item["reprompt"] != Value::Bool(false);
    let fields = item["fields"].as_array().ok_or("invalid")?;
    let fields: Vec<Value> = fields
        .iter()
        .map(|field| {
            let hidden = protected || field["secret"] != Value::Bool(false);
            json!({
                "id": field["id"],
                "label": field["label"],
                "hidden": hidden,
                "value": if hidden { Value::Null } else { field["value"].clone() }
            })
        })
        .collect();
    let attachments: Vec<Value> = item["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|attachment| {
            attachment["id"].as_str().is_some_and(|id| {
                attachment_sources
                    .get(item["id"].as_str().unwrap_or_default())
                    .is_some_and(|source| source.records.contains_key(id))
            })
        })
        .map(|attachment| {
            json!({
                "id": attachment["id"],
                "name": if protected { Value::Null } else { attachment["name"].clone() },
                "encryptedSize": attachment["encryptedSize"],
            })
        })
        .collect();
    let passkeys = project_passkeys_metadata(item, protected);
    Ok(json!({
        "fields": fields,
        "protected": protected,
        "hasTOTP": item["totp"].is_string(),
        "attachments": attachments,
        "passkeys": passkeys,
    }))
}

fn clear_item(item: &mut Value) {
    let Some(object) = item.as_object_mut() else {
        return;
    };
    if let Some(mut history) = object.remove("passwordHistory") {
        clear_plaintext(&mut history);
    }
    if let Some(mut passkeys) = object.remove("fido2Credentials") {
        clear_plaintext(&mut passkeys);
    }
    if let Some(Value::String(mut secret)) = object.remove("totp") {
        secret.zeroize();
    }
    if let Some(Value::Array(mut attachments)) = object.remove("attachments") {
        for attachment in &mut attachments {
            if let Some(Value::String(name)) = attachment.get_mut("name") {
                name.zeroize();
            }
        }
    }
    if let Some(Value::Array(fields)) = object.remove("fields") {
        for mut field in fields {
            if let Some(Value::String(mut value)) =
                field.as_object_mut().and_then(|f| f.remove("value"))
            {
                value.zeroize();
            }
        }
    }
}

fn unlock(settings: &Value, password: &str) -> Result<VaultKey, JsError> {
    let mut parameters = settings.clone();
    parameters["password"] = Value::String(password.to_owned());
    let opened = VaultKey::open(&parameters);
    if let Some(Value::String(mut value)) = parameters
        .as_object_mut()
        .and_then(|s| s.remove("password"))
    {
        value.zeroize();
    }
    opened.map_err(|_| JsError::new("The master password did not match."))
}

fn clear_plaintext(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(clear_plaintext),
        Value::Object(values) => values.values_mut().for_each(clear_plaintext),
        _ => {}
    }
}

fn invalid() -> JsError {
    JsError::new("This vault item is unavailable.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_decrypted_login(reprompt: bool) -> Value {
        json!({
            "id": "00112233-4455-4677-8899-aabbccddeeff",
            "name": "Example Login",
            "kind": "login",
            "reprompt": reprompt,
            "fields": [
                {"id": "username", "label": "Username", "value": "alice@example.test", "secret": false},
                {"id": "password", "label": "Password", "value": "super-secret", "secret": true}
            ],
            "totp": null,
            "attachments": [],
            "fido2Credentials": [
                {
                    "credentialId": "d548826e-79b4-db40-a3d8-11116f7e8349",
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": "PRIVATE_PKCS8_KEY_MATERIAL_DO_NOT_LEAK",
                    "rpId": "example.test",
                    "rpName": "Example",
                    "userHandle": "AQID",
                    "userName": "alice@example.test",
                    "userDisplayName": "Alice",
                    "counter": "0",
                    "discoverable": "true",
                    "creationDate": "2026-12-08T09:30:00.000Z"
                }
            ]
        })
    }

    #[test]
    fn strip_passkey_private_keys_removes_key_value_and_fields_exposes_secret_free_metadata() {
        let mut item = sample_decrypted_login(false);
        strip_passkey_private_keys(&mut item);
        assert!(item["fido2Credentials"][0].get("keyValue").is_none());
        assert!(!item.to_string().contains("PRIVATE_PKCS8_KEY_MATERIAL_DO_NOT_LEAK"));

        let out = format_item_fields(&item, &HashMap::new()).unwrap();
        assert_eq!(out["protected"], false);
        let passkeys = out["passkeys"].as_array().unwrap();
        assert_eq!(passkeys.len(), 1);
        assert_eq!(passkeys[0]["credentialId"], "d548826e-79b4-db40-a3d8-11116f7e8349");
        assert_eq!(passkeys[0]["rpId"], "example.test");
        assert_eq!(passkeys[0]["rpName"], "Example");
        assert_eq!(passkeys[0]["userName"], "alice@example.test");
        assert_eq!(passkeys[0]["userDisplayName"], "Alice");
        assert_eq!(passkeys[0]["creationDate"], "2026-12-08T09:30:00.000Z");
        assert_eq!(passkeys[0]["discoverable"], "true");
        assert!(passkeys[0].get("keyValue").is_none());
        assert!(!out.to_string().contains("keyValue"));
        assert!(!out.to_string().contains("PRIVATE_PKCS8_KEY_MATERIAL_DO_NOT_LEAK"));
    }

    #[test]
    fn fields_masks_passkey_metadata_under_reprompt_and_clear_item_removes_fido2_credentials() {
        let mut item = sample_decrypted_login(true);
        strip_passkey_private_keys(&mut item);

        let out = format_item_fields(&item, &HashMap::new()).unwrap();
        assert_eq!(out["protected"], true);
        let passkeys = out["passkeys"].as_array().unwrap();
        assert_eq!(passkeys.len(), 1);
        for key in [
            "credentialId",
            "rpId",
            "rpName",
            "userName",
            "userDisplayName",
            "creationDate",
            "discoverable",
        ] {
            assert!(passkeys[0][key].is_null(), "field {key} must be masked under reprompt");
        }
        let serialized = out.to_string();
        for secret_or_meta in [
            "example.test",
            "alice@example.test",
            "d548826e-79b4-db40-a3d8-11116f7e8349",
            "2026-12-08T09:30:00.000Z",
            "PRIVATE_PKCS8_KEY_MATERIAL_DO_NOT_LEAK",
            "keyValue",
        ] {
            assert!(!serialized.contains(secret_or_meta), "reprompt leaked {secret_or_meta}");
        }

        clear_item(&mut item);
        assert!(item.get("fido2Credentials").is_none());
    }
}
