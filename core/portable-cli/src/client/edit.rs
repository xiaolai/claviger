use super::{
    ConnectedVault, Endpoint, Failure, HashSet, StatusCode, Uuid, Value, VaultKey, Zeroize,
    Zeroizing, body, by_id, field, json, lifecycle::key_id,
};
use reqwest::{Method, RequestBuilder, Response};
use serde::Deserialize;
use zeroize::ZeroizeOnDrop;

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(
    tag = "field",
    content = "value",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum EditChange {
    Name(String),
    Notes(String),
    ChangePassword(String),
    ClearNotes,
    Favorite(bool),
    MoveFolder(String),
    RemoveFolder,
    Username(String),
    Website(String),
    Totp(String),
    CardField(String, String),
    IdentityField(String, String),
    SshKeyField(String, String),
}

struct Snapshot {
    revision: String,
    cipher: Value,
    metadata_edit: bool,
    edit_receipt: bool,
}

enum ReadOutcome {
    Ready(Snapshot),
    Unsupported,
}

pub(super) struct Access {
    endpoint: Endpoint,
    authorization: Zeroizing<String>,
    key: VaultKey,
    user_key_id: Option<String>,
    item: Uuid,
    folders: HashSet<Uuid>,
}

pub fn valid_revision(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn editable(cipher: &Value) -> Result<bool, Failure> {
    Ok(field(cipher, "organizationId")?.is_null()
        && field(cipher, "partialData")?.is_null()
        && field(cipher, "data")?.is_null()
        && field(cipher, "archivedDate")?.is_null()
        && field(cipher, "deletedDate")?.is_null()
        && field(cipher, "edit")? == &Value::Bool(true))
}

fn login_password(cipher: &Value) -> Result<&Value, Failure> {
    field(field(cipher, "login")?, "password")
}

fn has_editable_password(cipher: &Value) -> bool {
    field(cipher, "type").ok().and_then(Value::as_u64) == Some(1)
        && field(cipher, "viewPassword").ok().and_then(Value::as_bool) == Some(true)
        && login_password(cipher).ok().and_then(Value::as_str)
            .is_some_and(|value| value.starts_with("2."))
}

impl Endpoint {
    pub(super) async fn supports_password_changes(&self) -> bool {
        let request = self.common(self.client.get(self.url("/api/config")));
        let Ok(response) = request.send().await else { return false };
        if !response.status().is_success() {
            return false;
        }
        body(response).await.is_ok_and(|config| {
            field(&config, "featureStates")
                .is_ok_and(|states| states["claviger-password-change"] == Value::Bool(true))
        })
    }
}

impl Access {
    pub(super) fn new(
        endpoint: Endpoint,
        authorization: Zeroizing<String>,
        key: VaultKey,
        sync: &Value,
        records: &[Value],
        item: Uuid,
    ) -> Result<Self, Failure> {
        if !editable(by_id(records, item).ok_or(Failure::EditUnavailable)?)? {
            return Err(Failure::EditUnavailable);
        }
        Self::with_folders(
            endpoint,
            authorization,
            key,
            key_id(sync)?,
            field(sync, "folders")?,
            item,
        )
    }

    fn with_folders(
        endpoint: Endpoint,
        authorization: Zeroizing<String>,
        key: VaultKey,
        user_key_id: Option<String>,
        folders: &Value,
        item: Uuid,
    ) -> Result<Self, Failure> {
        let folders = folders.as_array().ok_or(Failure::Schema)?;
        let mut folder_ids = HashSet::with_capacity(folders.len());
        for folder in folders {
            let id = field(folder, "id")?.as_str().ok_or(Failure::Schema)?;
            let id = Uuid::parse_str(id).map_err(|_| Failure::Schema)?;
            if !folder_ids.insert(id) {
                return Err(Failure::Schema);
            }
        }
        Ok(Self {
            endpoint,
            authorization,
            key,
            user_key_id,
            item,
            folders: folder_ids,
        })
    }

    fn request(&self, method: Method) -> RequestBuilder {
        let route = format!("/api/ciphers/{}/claviger-edit-v1", self.item);
        let endpoint = &self.endpoint;
        endpoint
            .common(endpoint.client.request(method, endpoint.url(&route)))
            .bearer_auth(self.authorization.as_str())
    }

    async fn parse(&self, response: Response) -> Result<Snapshot, Failure> {
        let data = body(response).await?;
        let revision = field(&data, "revision")?
            .as_str()
            .filter(|value| valid_revision(value))
            .ok_or(Failure::Schema)?
            .to_owned();
        let key_id = field(&data, "userKeyId")?;
        if key_id.as_str() != self.user_key_id.as_deref()
            || (self.user_key_id.is_none() && !key_id.is_null())
        {
            return Err(Failure::Credentials);
        }
        let metadata_edit = field(&data, "metadataEdit")? == &Value::Bool(true);
        let edit_receipt = field(&data, "editReceipt")? == &Value::Bool(true);
        let cipher = field(&data, "cipher")?;
        let id = field(cipher, "id")?
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok());
        if id != Some(self.item) || !editable(cipher)? {
            return Err(Failure::EditUnavailable);
        }
        Ok(Snapshot {
            revision,
            cipher: cipher.clone(),
            metadata_edit,
            edit_receipt,
        })
    }

    async fn read_or_unsupported(&self) -> Result<ReadOutcome, Failure> {
        let response = self
            .request(Method::GET)
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        match response.status() {
            StatusCode::OK => self.parse(response).await.map(ReadOutcome::Ready),
            StatusCode::UNAUTHORIZED => Err(Failure::Credentials),
            StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_IMPLEMENTED => Ok(ReadOutcome::Unsupported),
            StatusCode::FORBIDDEN => Err(Failure::EditUnavailable),
            _ => Err(Failure::Network),
        }
    }

    async fn read(&self) -> Result<Snapshot, Failure> {
        match self.read_or_unsupported().await? {
            ReadOutcome::Ready(s) => Ok(s),
            ReadOutcome::Unsupported => Err(Failure::EditUnavailable),
        }
    }

    async fn can_change_password(&self, snapshot: &Snapshot) -> bool {
        snapshot.edit_receipt
            && has_editable_password(&snapshot.cipher)
            && self.endpoint.supports_password_changes().await
    }

    fn encrypt(&self, snapshot: &Snapshot, change: &EditChange) -> Result<Value, Failure> {
        let mut draft = match change {
            EditChange::Name(value) if !value.trim().is_empty() && value.len() <= 256 => {
                json!({"field": "name", "value": value})
            }
            EditChange::Notes(value) if !value.is_empty() && value.len() <= 8192 => {
                json!({"field": "notes", "value": value})
            }
            EditChange::ChangePassword(value) if !value.is_empty() && value.len() <= 4096 => {
                json!({"field": "changePassword", "value": value})
            }
            EditChange::ClearNotes => json!({"field": "clearNotes"}),
            EditChange::Favorite(value) if snapshot.metadata_edit => {
                return Ok(json!({"field": "favorite", "value": value}));
            }
            EditChange::RemoveFolder if snapshot.metadata_edit => {
                return Ok(json!({"field": "removeFolder"}));
            }
            EditChange::MoveFolder(value) if snapshot.metadata_edit => {
                let folder = Uuid::parse_str(value).map_err(|_| Failure::Input)?;
                if !self.folders.contains(&folder) {
                    return Err(Failure::Input);
                }
                return Ok(json!({"field": "moveFolder", "value": folder}));
            }
            EditChange::Favorite(_) | EditChange::MoveFolder(_) | EditChange::RemoveFolder => {
                return Err(Failure::EditUnavailable);
            }
            _ => return Err(Failure::Input),
        };
        let encrypted = self.key.encrypt_edit(&snapshot.cipher, &draft);
        if let Value::String(mut plaintext) = draft["value"].take() {
            plaintext.zeroize();
        }
        encrypted.map_err(|_| Failure::EditUnavailable)
    }

    async fn change(&self, revision: &str, change: &EditChange) -> Result<Value, Failure> {
        let snapshot = self.read().await?;
        if snapshot.revision != revision {
            return Err(Failure::EditConflict);
        }
        self.apply(snapshot, change, || true).await
    }

    async fn apply(
        &self,
        snapshot: Snapshot,
        change: &EditChange,
        allowed: impl Fn() -> bool,
    ) -> Result<Value, Failure> {
        let changing_password = matches!(change, EditChange::ChangePassword(_));
        if changing_password && !self.can_change_password(&snapshot).await {
            return Err(Failure::EditUnavailable);
        }
        let encrypted = self.encrypt(&snapshot, change)?;
        let revision = &snapshot.revision;
        let mut request =
            json!({"revision":revision, "encryptedByKeyId":self.user_key_id, "change":encrypted});
        if changing_password {
            request["operation"] = json!(Uuid::new_v4());
        }
        if !allowed() {
            return Err(Failure::EditUnavailable);
        }
        let submit = || self.request(Method::PATCH).json(&request).send();
        let mut response = submit().await;
        if changing_password
            && response.as_ref().map_or(true, |response| {
                matches!(response.status().as_u16(), 502 | 503 | 504)
            })
            && allowed()
        {
            response = submit().await;
        }
        if let Ok(response) = response {
            match response.status() {
                StatusCode::OK => {
                    if let Ok(saved) = self.parse(response).await {
                        if confirms(&saved, &snapshot, &encrypted) {
                            return Ok(json!({"id":self.item,"revision":saved.revision}));
                        }
                    }
                }
                StatusCode::CONFLICT => return Err(Failure::EditConflict),
                StatusCode::UNAUTHORIZED => return Err(Failure::Credentials),
                StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::NOT_IMPLEMENTED => return Err(Failure::EditUnavailable),
                _ => {}
            }
        }
        // Reconcile the returned ciphertext without beginning another operation.
        let saved = self.read().await.map_err(|_| Failure::EditUncertain)?;
        if !confirms(&saved, &snapshot, &encrypted) {
            return Err(Failure::EditUncertain);
        }
        Ok(json!({"id":self.item,"revision":saved.revision}))
    }
}

fn confirms(saved: &Snapshot, original: &Snapshot, encrypted: &Value) -> bool {
    if saved.revision == original.revision {
        return false;
    }
    let expected = &encrypted["value"];
    if encrypted["field"] == "changePassword" {
        return login_password(&saved.cipher).is_ok_and(|value| value == expected);
    }
    let (name, expected) = match encrypted["field"].as_str() {
        Some("name") => ("name", expected),
        Some("notes") => ("notes", expected),
        Some("clearNotes") => ("notes", &Value::Null),
        Some("favorite") => ("favorite", expected),
        Some("moveFolder") => ("folderId", expected),
        Some("removeFolder") => ("folderId", &Value::Null),
        _ => return false,
    };
    field(&saved.cipher, name).is_ok_and(|value| value == expected)
}

impl ConnectedVault {
    pub async fn edit_info(&self, proof: Option<&str>) -> Result<Value, Failure> {
        self.authorize_mutation(proof)?;
        let access = self.edit_access.as_ref().ok_or(Failure::EditUnavailable)?;
        let snapshot = access.read().await?;
        let password_change = access.can_change_password(&snapshot).await;
        Ok(json!({"id":access.item,"revision":snapshot.revision,
                  "metadataEdit":snapshot.metadata_edit,"passwordChange":password_change}))
    }

    pub async fn conditional_edit(
        &self,
        revision: &str,
        change: &EditChange,
        proof: Option<&str>,
    ) -> Result<Value, Failure> {
        self.authorize_mutation(proof)?;
        self.edit_access
            .as_ref()
            .ok_or(Failure::EditUnavailable)?
            .change(revision, change)
            .await
    }
}

#[cfg(feature = "desktop")]
impl ConnectedVault {
    fn desktop_edit_record(&self, index: usize) -> Option<(Uuid, &Value)> {
        let id = Uuid::parse_str(self.item_at(index).ok()?["id"].as_str()?).ok()?;
        let records = self.encrypted_records.as_ref()?.1.as_array()?;
        let record = by_id(records, id)?;
        editable(record).ok()?.then_some((id, record))
    }

    pub(crate) fn desktop_editable(&self, index: usize) -> bool {
        if self.local_context.is_some() {
            return self.item_at(index).is_ok();
        }
        self.desktop_session.is_some() && self.desktop_edit_record(index).is_some()
    }

    pub(crate) fn desktop_password_editable(&self, index: usize) -> bool {
        if self.local_context.is_some() {
            return self
                .item_at(index)
                .ok()
                .is_some_and(|item| item["kind"] == "login");
        }
        self.desktop_session.as_ref().is_some_and(|session| session.password_changes)
            && self.desktop_edit_record(index).is_some_and(|(_, item)| has_editable_password(item))
    }

    pub(crate) async fn change_desktop_edit(
        &self,
        index: usize,
        change: &EditChange,
        proof: &str,
    ) -> Result<Self, Failure> {
        if let Some(ctx) = self.local_context.as_ref() {
            self.authorize_mutation(Some(proof))?;
            let item_id = self
                .item_at(index)?
                .get("id")
                .and_then(Value::as_str)
                .ok_or(Failure::EditUnavailable)?;
            let (projection, verifier, next_ctx) =
                crate::local_vault::local_edit_item(ctx, item_id, change)?;
            return Ok(Self::from_local_parts(projection, verifier, next_ctx));
        }
        use std::sync::atomic::Ordering;

        let session = self
            .desktop_session
            .as_ref()
            .ok_or(Failure::EditUnavailable)?;
        let allowed = || !session.writes_revoked.load(Ordering::Acquire);
        let (id, original) = self
            .desktop_edit_record(index)
            .ok_or(Failure::EditUnavailable)?;
        if !allowed() {
            return Err(Failure::EditUnavailable);
        }
        self.authorize_mutation(Some(proof))?;
        let fresh = self.sync_desktop().await?;
        let (_, records, folders) = fresh.encrypted_records.as_ref().ok_or(Failure::Schema)?;
        let fresh_record = by_id(records.as_array().ok_or(Failure::Schema)?, id)
            .ok_or(Failure::EditConflict)?;
        if fresh_record != original {
            return Err(Failure::EditConflict);
        }

        let is_extended = matches!(
            change,
            EditChange::Username(_)
                | EditChange::Website(_)
                | EditChange::Totp(_)
                | EditChange::CardField(_, _)
                | EditChange::IdentityField(_, _)
                | EditChange::SshKeyField(_, _)
        );
        if is_extended {
            let mut updated_cipher = fresh_record.clone();
            let enc = |v: &str| -> Result<Value, Failure> {
                if v.is_empty() {
                    Ok(Value::Null)
                } else {
                    session
                        .vault_key
                        .encrypt_string(v)
                        .map(Value::String)
                        .map_err(|_| Failure::EditUnavailable)
                }
            };
            let obj = updated_cipher.as_object_mut().ok_or(Failure::Schema)?;
            match change {
                EditChange::Username(v) => {
                    let login = obj
                        .entry("login")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .ok_or(Failure::Schema)?;
                    login.insert("username".to_owned(), enc(v)?);
                }
                EditChange::Website(v) => {
                    let login = obj
                        .entry("login")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .ok_or(Failure::Schema)?;
                    let uris = if v.trim().is_empty() {
                        json!([])
                    } else {
                        json!([{ "uri": enc(v.trim())?, "match": Value::Null }])
                    };
                    login.insert("uris".to_owned(), uris);
                }
                EditChange::Totp(v) => {
                    let login = obj
                        .entry("login")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .ok_or(Failure::Schema)?;
                    login.insert("totp".to_owned(), enc(v.trim())?);
                }
                EditChange::CardField(k, v) => {
                    let card = obj
                        .entry("card")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .ok_or(Failure::Schema)?;
                    card.insert(k.clone(), enc(v)?);
                }
                EditChange::IdentityField(k, v) => {
                    let ident = obj
                        .entry("identity")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .ok_or(Failure::Schema)?;
                    ident.insert(k.clone(), enc(v)?);
                }
                EditChange::SshKeyField(k, v) => {
                    let ssh = obj
                        .entry("sshKey")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .ok_or(Failure::Schema)?;
                    ssh.insert(k.clone(), enc(v)?);
                }
                _ => unreachable!(),
            }
            if !allowed() {
                return Err(Failure::EditUnavailable);
            }
            let auth = session.tokens.lock().await.access.clone();
            let route = format!("/api/ciphers/{id}");
            let resp = session
                .endpoint
                .common(session.endpoint.client.put(session.endpoint.url(&route)))
                .bearer_auth(auth.as_str())
                .json(&updated_cipher)
                .send()
                .await
                .map_err(|_| Failure::EditUncertain)?;
            match resp.status() {
                StatusCode::OK => {}
                StatusCode::UNAUTHORIZED => return Err(Failure::Credentials),
                StatusCode::CONFLICT => return Err(Failure::EditConflict),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                    return Err(Failure::EditUnavailable);
                }
                _ => return Err(Failure::EditUncertain),
            }
            return self
                .sync_desktop()
                .await
                .map_err(|_| Failure::LifecycleSyncNeeded);
        }

        let access = Access::with_folders(
            session.endpoint.clone(),
            session.tokens.lock().await.access.clone(),
            session.vault_key.clone(),
            session.user_key_id.clone(),
            folders,
            id,
        )?;
        let snapshot = access.read().await?;
        for key in [
            "revisionDate",
            "name",
            "notes",
            "key",
            "folderId",
            "favorite",
        ] {
            if field(original, key)? != field(&snapshot.cipher, key)? {
                return Err(Failure::EditConflict);
            }
        }
        access.apply(snapshot, change, allowed).await?;
        self.sync_desktop()
            .await
            .map_err(|_| Failure::LifecycleSyncNeeded)
    }

    pub(crate) fn verify_mutation_proof(&self, proof: &str) -> bool {
        self.authorize_mutation(Some(proof)).is_ok()
    }

    pub(crate) async fn change_desktop_bulk_move_folder(
        &self,
        ids: &[String],
        folder_id: Option<&str>,
        proof: &str,
        allow_reprompt: bool,
    ) -> Result<(Self, crate::local_vault::BulkMoveResult), Failure> {
        use crate::local_vault::{BulkMoveFailure, BulkMoveResult};
        use claviger_native_sdk::claviger_policy::{
            StandardCipherPutOptions, StandardCipherPutStatusKind,
            build_standard_cipher_put_payload, classify_standard_cipher_put_status,
        };
        if let Some(ctx) = self.local_context.as_ref() {
            self.authorize_mutation(Some(proof))?;
            let (projection, verifier, next_ctx, result) =
                crate::local_vault::local_bulk_move_folder(ctx, ids, folder_id, allow_reprompt)?;
            return Ok((Self::from_local_parts(projection, verifier, next_ctx), result));
        }
        use std::sync::atomic::Ordering;

        let target_folder = match folder_id {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(Failure::Input);
                }
                Some(trimmed)
            }
        };

        let session = self
            .desktop_session
            .as_ref()
            .ok_or(Failure::EditUnavailable)?;
        let allowed = || !session.writes_revoked.load(Ordering::Acquire);
        if !allowed() {
            return Err(Failure::EditUnavailable);
        }
        self.authorize_mutation(Some(proof))?;

        let current = self.sync_desktop().await?;
        let (_, records, folders) = current.encrypted_records.as_ref().ok_or(Failure::Schema)?;
        let records_arr = records.as_array().ok_or(Failure::Schema)?;

        let change = match target_folder {
            Some(fid) => {
                let _parsed = Uuid::parse_str(fid).map_err(|_| Failure::Input)?;
                let folder_exists = current
                    .desktop_folders()
                    .iter()
                    .any(|f| f["id"].as_str() == Some(fid));
                let raw_folder_exists = folders.as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|f| field(f, "id").ok().and_then(Value::as_str) == Some(fid))
                });
                if !folder_exists || !raw_folder_exists {
                    return Err(Failure::Input);
                }
                EditChange::MoveFolder(fid.to_owned())
            }
            None => EditChange::RemoveFolder,
        };

        let is_cipher_reprompt = |cipher: &Value| -> bool {
            match field(cipher, "reprompt").ok() {
                Some(Value::Bool(b)) => *b,
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
                _ => false,
            }
        };
        let is_cipher_inactive_or_shared = |cipher: &Value| -> bool {
            let is_inactive = field(cipher, "archivedDate").is_ok_and(|v| !v.is_null() && v.as_str() != Some(""))
                || field(cipher, "deletedDate").is_ok_and(|v| !v.is_null() && v.as_str() != Some(""));
            let has_org = field(cipher, "organizationId").is_ok_and(|v| !v.is_null() && v.as_str() != Some(""));
            let has_col = field(cipher, "collectionIds")
                .ok()
                .and_then(Value::as_array)
                .is_some_and(|cols| !cols.is_empty());
            is_inactive || has_org || has_col
        };
        let folder_matches_target = |cipher: &Value| -> bool {
            let cur = field(cipher, "folderId")
                .ok()
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            cur == target_folder
        };

        let auth = session.tokens.lock().await.access.clone();
        let mut seen: HashSet<String> = HashSet::new();
        let mut moved_ids: Vec<String> = Vec::new();
        let mut skipped_ids: Vec<String> = Vec::new();
        let mut failed: Vec<BulkMoveFailure> = Vec::new();
        let mut auth_revoked = false;
        let mut use_standard_api = false;

        for raw_id in ids {
            let id = raw_id.trim();
            if !seen.insert(id.to_owned()) {
                continue;
            }
            if id.is_empty() {
                skipped_ids.push(raw_id.clone());
                continue;
            }
            let Ok(uuid) = Uuid::parse_str(id) else {
                skipped_ids.push(id.to_owned());
                continue;
            };
            let Some(original) = by_id(records_arr, uuid) else {
                skipped_ids.push(id.to_owned());
                continue;
            };

            if is_cipher_inactive_or_shared(original) {
                skipped_ids.push(id.to_owned());
                continue;
            }
            if !editable(original).unwrap_or(false) {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "edit_unavailable".to_owned(),
                });
                continue;
            }
            if folder_matches_target(original) {
                skipped_ids.push(id.to_owned());
                continue;
            }
            if is_cipher_reprompt(original) && !allow_reprompt {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "reprompt_required".to_owned(),
                });
                continue;
            }

            if auth_revoked || !allowed() {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: if auth_revoked {
                        "unauthorized".to_owned()
                    } else {
                        "edit_unavailable".to_owned()
                    },
                });
                continue;
            }

            let conditional_snapshot = if !use_standard_api {
                let access = match Access::with_folders(
                    session.endpoint.clone(),
                    auth.clone(),
                    session.vault_key.clone(),
                    session.user_key_id.clone(),
                    folders,
                    uuid,
                ) {
                    Ok(a) => a,
                    Err(_) => {
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "edit_unavailable".to_owned(),
                        });
                        continue;
                    }
                };
                match access.read_or_unsupported().await {
                    Ok(ReadOutcome::Ready(s)) => Some((access, s)),
                    Ok(ReadOutcome::Unsupported) => {
                        use_standard_api = true;
                        None
                    }
                    Err(Failure::Credentials) => {
                        auth_revoked = true;
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "unauthorized".to_owned(),
                        });
                        continue;
                    }
                    Err(Failure::EditUnavailable) => {
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "edit_unavailable".to_owned(),
                        });
                        continue;
                    }
                    Err(_) => {
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "network".to_owned(),
                        });
                        continue;
                    }
                }
            } else {
                None
            };

            if let Some((access, snapshot)) = conditional_snapshot {
                // Revalidate eligibility, ownership, and reprompt against the FRESH snapshot.
                if is_cipher_inactive_or_shared(&snapshot.cipher) {
                    skipped_ids.push(id.to_owned());
                    continue;
                }
                if !editable(&snapshot.cipher).unwrap_or(false) {
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "edit_unavailable".to_owned(),
                    });
                    continue;
                }
                if folder_matches_target(&snapshot.cipher) {
                    skipped_ids.push(id.to_owned());
                    continue;
                }
                if is_cipher_reprompt(&snapshot.cipher) && !allow_reprompt {
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "reprompt_required".to_owned(),
                    });
                    continue;
                }
                let mut conflict = false;
                for key in [
                    "revisionDate",
                    "name",
                    "notes",
                    "key",
                    "folderId",
                    "favorite",
                ] {
                    if field(original, key).ok() != field(&snapshot.cipher, key).ok() {
                        conflict = true;
                        break;
                    }
                }
                if conflict {
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "revision_conflict".to_owned(),
                    });
                    continue;
                }

                match access.apply(snapshot, &change, allowed).await {
                    Ok(_) => moved_ids.push(id.to_owned()),
                    Err(Failure::EditConflict) => failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "revision_conflict".to_owned(),
                    }),
                    Err(Failure::EditUnavailable) => failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "edit_unavailable".to_owned(),
                    }),
                    Err(Failure::Credentials) => {
                        auth_revoked = true;
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "unauthorized".to_owned(),
                        });
                    }
                    Err(Failure::EditUncertain) => failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "edit_uncertain".to_owned(),
                    }),
                    Err(_) => failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "network".to_owned(),
                    }),
                }
                continue;
            }

            // Standard Vaultwarden/Bitwarden fallback: GET /api/ciphers/{id} -> revalidate -> PUT /api/ciphers/{id}.
            let route = format!("/api/ciphers/{uuid}");
            let get_resp = session
                .endpoint
                .common(session.endpoint.client.get(session.endpoint.url(&route)))
                .bearer_auth(auth.as_str())
                .send()
                .await;
            let fresh_cipher = match get_resp {
                Ok(r) if r.status() == StatusCode::OK => match body(r).await {
                    Ok(v) => v,
                    Err(_) => {
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "invalid_item".to_owned(),
                        });
                        continue;
                    }
                },
                Ok(r) if r.status() == StatusCode::UNAUTHORIZED => {
                    auth_revoked = true;
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "unauthorized".to_owned(),
                    });
                    continue;
                }
                Ok(r) if matches!(r.status(), StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) => {
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "edit_unavailable".to_owned(),
                    });
                    continue;
                }
                _ => {
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: "network".to_owned(),
                    });
                    continue;
                }
            };

            if is_cipher_inactive_or_shared(&fresh_cipher) {
                skipped_ids.push(id.to_owned());
                continue;
            }
            if !editable(&fresh_cipher).unwrap_or(false) {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "edit_unavailable".to_owned(),
                });
                continue;
            }
            if folder_matches_target(&fresh_cipher) {
                skipped_ids.push(id.to_owned());
                continue;
            }
            if is_cipher_reprompt(&fresh_cipher) && !allow_reprompt {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "reprompt_required".to_owned(),
                });
                continue;
            }
            let fresh_id_ok = field(&fresh_cipher, "id")
                .ok()
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(id));
            if !fresh_id_ok {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "invalid_item".to_owned(),
                });
                continue;
            }
            // Fail closed when cached OR fetched revisionDate is absent/empty so we never send an unconditional PUT.
            let orig_rev = field(original, "revisionDate")
                .ok()
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let fresh_rev = field(&fresh_cipher, "revisionDate")
                .ok()
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if orig_rev.is_none() || fresh_rev.is_none() {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "missing_revision".to_owned(),
                });
                continue;
            }
            let mut conflict = false;
            for key in ["revisionDate", "name", "notes", "key", "folderId", "favorite"] {
                if field(original, key).ok() != field(&fresh_cipher, key).ok() {
                    conflict = true;
                    break;
                }
            }
            if conflict {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "revision_conflict".to_owned(),
                });
                continue;
            }

            let target_json = match target_folder {
                Some(fid) => Value::String(fid.to_owned()),
                None => Value::Null,
            };
            let put_opts = StandardCipherPutOptions {
                encrypted_for: Some(session.user_id.to_string()),
                encrypted_by_key_id: session.user_key_id.clone(),
                expected_cipher_id: Some(id.to_owned()),
                require_encrypted_for: true,
            };
            let payload = match build_standard_cipher_put_payload(
                &fresh_cipher,
                Some(&json!({ "folderId": target_json })),
                &put_opts,
            ) {
                Ok(p) => p,
                Err(err) => {
                    failed.push(BulkMoveFailure {
                        id: id.to_owned(),
                        code: err.as_code().to_owned(),
                    });
                    continue;
                }
            };
            if payload
                .get("lastKnownRevisionDate")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "missing_revision".to_owned(),
                });
                continue;
            }
            if !allowed() {
                failed.push(BulkMoveFailure {
                    id: id.to_owned(),
                    code: "edit_unavailable".to_owned(),
                });
                continue;
            }
            let confirms_standard_cipher = |saved: &Value| -> bool {
                let Some(obj) = saved.as_object() else {
                    return false;
                };
                let id_ok = obj
                    .get("id")
                    .or_else(|| obj.get("Id"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(id));
                if !id_ok {
                    return false;
                }
                let folder_val = obj.get("folderId").or_else(|| obj.get("FolderId"));
                match (folder_val, target_folder) {
                    (None | Some(Value::Null), None) => true,
                    (Some(Value::String(s)), None) => s.trim().is_empty(),
                    (Some(Value::String(s)), Some(target)) => {
                        s.trim().eq_ignore_ascii_case(target)
                    }
                    _ => false,
                }
            };
            let put_resp = session
                .endpoint
                .common(session.endpoint.client.put(session.endpoint.url(&route)))
                .bearer_auth(auth.as_str())
                .json(&payload)
                .send()
                .await;
            match put_resp {
                Ok(r) => {
                    let code = r.status().as_u16();
                    match classify_standard_cipher_put_status(code) {
                        StandardCipherPutStatusKind::Ok => {
                            let confirmed = body(r)
                                .await
                                .ok()
                                .is_some_and(|saved| confirms_standard_cipher(&saved));
                            if confirmed {
                                moved_ids.push(id.to_owned());
                            } else {
                                failed.push(BulkMoveFailure {
                                    id: id.to_owned(),
                                    code: "edit_uncertain".to_owned(),
                                });
                            }
                        }
                        StandardCipherPutStatusKind::Reauthenticate => {
                            auth_revoked = true;
                            failed.push(BulkMoveFailure {
                                id: id.to_owned(),
                                code: "unauthorized".to_owned(),
                            });
                        }
                        StandardCipherPutStatusKind::EditConflict => {
                            failed.push(BulkMoveFailure {
                                id: id.to_owned(),
                                code: "revision_conflict".to_owned(),
                            });
                        }
                        StandardCipherPutStatusKind::CreateRejected => {
                            failed.push(BulkMoveFailure {
                                id: id.to_owned(),
                                code: "create_rejected".to_owned(),
                            });
                        }
                        StandardCipherPutStatusKind::Network => {
                            if code == 403 || code == 404 {
                                failed.push(BulkMoveFailure {
                                    id: id.to_owned(),
                                    code: "edit_unavailable".to_owned(),
                                });
                            } else {
                                failed.push(BulkMoveFailure {
                                    id: id.to_owned(),
                                    code: "network".to_owned(),
                                });
                            }
                        }
                    }
                }
                Err(_) => {
                    // Reconcile uncertain write via GET without retrying the PUT.
                    let reconciled = session
                        .endpoint
                        .common(session.endpoint.client.get(session.endpoint.url(&route)))
                        .bearer_auth(auth.as_str())
                        .send()
                        .await
                        .ok()
                        .filter(|r| r.status() == StatusCode::OK);
                    let moved_now = match reconciled {
                        Some(r) => body(r)
                            .await
                            .ok()
                            .is_some_and(|saved| confirms_standard_cipher(&saved)),
                        None => false,
                    };
                    if moved_now {
                        moved_ids.push(id.to_owned());
                    } else {
                        failed.push(BulkMoveFailure {
                            id: id.to_owned(),
                            code: "edit_uncertain".to_owned(),
                        });
                    }
                }
            }
        }

        let mut result = BulkMoveResult {
            ok: failed.is_empty(),
            moved_count: moved_ids.len(),
            skipped_count: skipped_ids.len(),
            failed_count: failed.len(),
            moved_ids,
            skipped_ids,
            failed,
            needs_sync: false,
        };
        if result.moved_count > 0 {
            match current.sync_desktop().await {
                Ok(refreshed) => Ok((refreshed, result)),
                Err(_) => {
                    // Preserve confirmed partial/full move results instead of discarding them.
                    result.needs_sync = true;
                    Ok((current, result))
                }
            }
        } else {
            Ok((current, result))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_edit_uses_unambiguous_wire_fields() {
        let mut cipher = json!({"Type":1,"ViewPassword":true,"Login":{"Password":"2.fixture"}});
        assert!(has_editable_password(&cipher));
        cipher["Login"]["password"] = json!("2.other");
        assert!(!has_editable_password(&cipher));
        assert!(login_password(&cipher).is_err());
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn remote_bulk_move_fallback_validates_revision_response_and_needs_sync() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        let dir = std::env::temp_dir().join(format!("claviger-edit-fb-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("Seed.claviger");
        let pw = "EditFallbackMaster!2026";
        let _ = crate::local_vault::create_local_vault(&vault_path, pw, None).unwrap();
        let (seed_payload, salt_hex, kdf_json, vault_key) =
            crate::local_vault::test_open_envelope_parts(&vault_path, pw).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let user_id = Uuid::parse_str(seed_payload["profile"]["id"].as_str().unwrap()).unwrap();
        let email = seed_payload["profile"]["email"].as_str().unwrap().to_owned();
        let wrapped_key = seed_payload["profile"]["key"].as_str().unwrap().to_owned();
        let stamp = seed_payload["profile"]["securityStamp"].as_str().unwrap().to_owned();

        let folder_id = Uuid::new_v4().to_string();
        let id_ok = Uuid::new_v4().to_string();
        let id_missing_rev = Uuid::new_v4().to_string();
        let id_malformed = Uuid::new_v4().to_string();
        let enc_name = |label: &str| vault_key.encrypt_string(label).unwrap();
        let enc_folder = vault_key.encrypt_string("Target").unwrap();

        let cipher_ok = json!({
            "id": id_ok,
            "type": 1,
            "name": enc_name("Alpha"),
            "notes": null,
            "folderId": null,
            "favorite": false,
            "reprompt": 0,
            "edit": true,
            "viewPassword": true,
            "organizationId": null,
            "collectionIds": [],
            "revisionDate": "2026-12-20T00:00:00.000Z",
            "encryptedFor": user_id.to_string(),
            "login": { "username": null, "password": null, "uris": [] }
        });
        let cipher_missing_rev = json!({
            "id": id_missing_rev,
            "type": 1,
            "name": enc_name("NoRev"),
            "notes": null,
            "folderId": null,
            "favorite": false,
            "reprompt": 0,
            "edit": true,
            "viewPassword": true,
            "organizationId": null,
            "collectionIds": [],
            "revisionDate": "",
            "encryptedFor": user_id.to_string(),
            "login": { "username": null, "password": null, "uris": [] }
        });
        let cipher_malformed = json!({
            "id": id_malformed,
            "type": 1,
            "name": enc_name("Malformed"),
            "notes": null,
            "folderId": null,
            "favorite": false,
            "reprompt": 0,
            "edit": true,
            "viewPassword": true,
            "organizationId": null,
            "collectionIds": [],
            "revisionDate": "2026-12-20T00:00:00.000Z",
            "encryptedFor": user_id.to_string(),
            "login": { "username": null, "password": null, "uris": [] }
        });

        let sync_body = json!({
            "profile": {
                "id": user_id.to_string(),
                "email": email,
                "key": wrapped_key,
                "securityStamp": stamp,
                "organizations": []
            },
            "folders": [{ "id": folder_id, "name": enc_folder }],
            "collections": [],
            "ciphers": [cipher_ok, cipher_missing_rev, cipher_malformed],
            "policies": []
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = url::Url::parse(&format!("http://{addr}")).unwrap();

        let sync_hits = Arc::new(AtomicUsize::new(0));
        let put_ids = Arc::new(Mutex::new(Vec::<String>::new()));
        let saw_last_known = Arc::new(AtomicBool::new(false));
        let sync_hits_srv = sync_hits.clone();
        let put_ids_srv = put_ids.clone();
        let lk_srv = saw_last_known.clone();
        let sync_str = sync_body.to_string();
        let c_ok_str = cipher_ok.to_string();
        let c_mr_str = cipher_missing_rev.to_string();
        let c_mf_str = cipher_malformed.to_string();
        let id_ok_srv = id_ok.clone();
        let id_mr_srv = id_missing_rev.clone();
        let id_mf_srv = id_malformed.clone();

        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_flag = stop_srv.clone();
        let srv = std::thread::spawn(move || {
            for _ in 0..20 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let mut raw = Vec::<u8>::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(body_start) = header_end else { continue };
                let headers = String::from_utf8_lossy(&raw[..body_start]).to_string();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while raw.len() - body_start < content_len {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                let first = headers.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let (code, body_str) = if method == "GET" && path == "/api/sync" {
                    let n = sync_hits_srv.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        ("200 OK", sync_str.clone())
                    } else {
                        // Fail the post-move refresh to verify needs_sync=true preserves confirmed moved_ids.
                        ("500 Internal Server Error", "{}".to_string())
                    }
                } else if method == "GET" && path.ends_with("/edit") {
                    ("404 Not Found", "{}".to_string())
                } else if method == "GET" && path == format!("/api/ciphers/{id_ok_srv}") {
                    ("200 OK", c_ok_str.clone())
                } else if method == "GET" && path == format!("/api/ciphers/{id_mr_srv}") {
                    ("200 OK", c_mr_str.clone())
                } else if method == "GET" && path == format!("/api/ciphers/{id_mf_srv}") {
                    ("200 OK", c_mf_str.clone())
                } else if method == "PUT" {
                    let body_slice = &raw[body_start..(body_start + content_len).min(raw.len())];
                    let val: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                    let id_part = path.rsplit('/').next().unwrap_or("").to_owned();
                    put_ids_srv.lock().unwrap().push(id_part.clone());
                    if val
                        .get("lastKnownRevisionDate")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    {
                        lk_srv.store(true, Ordering::SeqCst);
                    }
                    if id_part == id_ok_srv {
                        let mut saved = val;
                        saved["revisionDate"] = json!("2026-12-26T01:00:00.000Z");
                        ("200 OK", saved.to_string())
                    } else {
                        // Malformed numeric folderId must NOT confirm the move.
                        let mut bad = val;
                        bad["folderId"] = json!(12345);
                        ("200 OK", bad.to_string())
                    }
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                    body_str.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let _ = rustls::crypto::ring::default_provider().install_default();
        let endpoint = Endpoint {
            origin: origin.clone(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        let key_settings = json!({
            "kdf": kdf_json,
            "salt": salt_hex,
            "wrappedKey": wrapped_key,
        });
        let (mut vault, vk) = ConnectedVault::open_with_key(
            key_settings,
            sync_body["ciphers"].clone(),
            sync_body["folders"].clone(),
            pw,
            &origin,
        )
        .unwrap();
        vault.desktop_session = Some(std::sync::Arc::new(crate::client::DesktopSession {
            endpoint,
            email,
            user_id,
            stamp,
            vault_key: vk,
            tokens: tokio::sync::Mutex::new(crate::client::Tokens {
                access: Zeroizing::new("tok".to_owned()),
                refresh: None,
            }),
            user_key_id: None,
            writes_revoked: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "attachment-write")]
            attachment_writes: false,
            password_changes: false,
        }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_next_vault, res) = rt
            .block_on(vault.change_desktop_bulk_move_folder(
                &[id_ok.clone(), id_missing_rev.clone(), id_malformed.clone()],
                Some(folder_id.as_str()),
                pw,
                false,
            ))
            .unwrap();
        stop_srv.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(addr);
        srv.join().unwrap();

        assert!(saw_last_known.load(Ordering::SeqCst), "PUT must carry lastKnownRevisionDate");
        let sent_puts = put_ids.lock().unwrap().clone();
        assert!(!sent_puts.contains(&id_missing_rev), "missing revisionDate must never send PUT");
        assert!(sent_puts.contains(&id_ok) && sent_puts.contains(&id_malformed));
        assert_eq!(res.moved_ids, vec![id_ok]);
        assert_eq!(res.moved_count, 1);
        assert_eq!(res.failed_count, 2);
        assert!(res.needs_sync, "failed post-move sync must report needs_sync=true");
        let fail_codes: Vec<(&str, &str)> = res
            .failed
            .iter()
            .map(|f| (f.id.as_str(), f.code.as_str()))
            .collect();
        assert_eq!(
            fail_codes,
            vec![
                (id_missing_rev.as_str(), "missing_revision"),
                (id_malformed.as_str(), "edit_uncertain"),
            ]
        );
    }
}
