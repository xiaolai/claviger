use super::{
    ConnectedVault, Endpoint, Failure, StatusCode, Uuid, Value, Zeroizing, body, by_id, field,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LifecycleAction {
    Archive,
    Unarchive,
    Trash,
    Restore,
    PermanentDelete,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Active,
    Archived,
    Trash,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    id: Uuid,
    revision: String,
    user_key_id: Option<String>,
    state: State,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Mutation<'a> {
    revision: &'a str,
    user_key_id: Option<&'a str>,
    action: LifecycleAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<Uuid>,
}

pub(super) struct Access {
    endpoint: Endpoint,
    authorization: Zeroizing<String>,
    item: Uuid,
    user_key_id: Option<String>,
    state: State,
    archived: bool,
}

fn timestamp_present(cipher: &Value, name: &str) -> Result<bool, Failure> {
    match field(cipher, name)? {
        Value::Null => Ok(false),
        Value::String(value) if !value.is_empty() => Ok(true),
        _ => Err(Failure::Schema),
    }
}

pub(super) fn key_id(sync: &Value) -> Result<Option<String>, Failure> {
    match field(field(sync, "userDecryption")?, "userKeyId")? {
        Value::Null => Ok(None),
        Value::String(key) if !key.is_empty() => Ok(Some(key.clone())),
        _ => Err(Failure::Schema),
    }
}

impl Access {
    pub(super) fn open(
        endpoint: Endpoint,
        authorization: Zeroizing<String>,
        sync: &Value,
        ciphers: &[Value],
        item: Uuid,
    ) -> Result<Self, Failure> {
        Self::from_records(endpoint, authorization, key_id(sync)?, ciphers, item)
    }

    fn from_records(
        endpoint: Endpoint,
        authorization: Zeroizing<String>,
        user_key_id: Option<String>,
        ciphers: &[Value],
        item: Uuid,
    ) -> Result<Self, Failure> {
        let cipher = by_id(ciphers, item).ok_or(Failure::LifecycleUnavailable)?;
        if !field(cipher, "organizationId")?.is_null()
            || field(cipher, "edit")? == &Value::Bool(false)
        {
            return Err(Failure::LifecycleUnavailable);
        }
        let archived = timestamp_present(cipher, "archivedDate")?;
        let state = if timestamp_present(cipher, "deletedDate")? {
            State::Trash
        } else if archived {
            State::Archived
        } else {
            State::Active
        };
        Ok(Self {
            endpoint,
            authorization,
            item,
            user_key_id,
            state,
            archived,
        })
    }

    fn result_state(&self, action: LifecycleAction) -> Result<State, Failure> {
        match (action, self.state) {
            (LifecycleAction::Archive, State::Active) => Ok(State::Archived),
            (LifecycleAction::Unarchive, State::Archived) => Ok(State::Active),
            (LifecycleAction::Trash, State::Active | State::Archived) => Ok(State::Trash),
            (LifecycleAction::Restore, State::Trash) if self.archived => Ok(State::Archived),
            (LifecycleAction::Restore, State::Trash) => Ok(State::Active),
            _ => Err(Failure::LifecycleConflict),
        }
    }

    fn request(&self, method: reqwest::Method) -> reqwest::RequestBuilder {
        let route = format!("/api/ciphers/{}/claviger-lifecycle-v1", self.item);
        let endpoint = &self.endpoint;
        endpoint
            .common(endpoint.client.request(method, endpoint.url(&route)))
            .bearer_auth(self.authorization.as_str())
    }

    async fn receipt(&self, response: reqwest::Response) -> Result<Receipt, Failure> {
        let receipt: Receipt =
            serde_json::from_value(body(response).await?).map_err(|_| Failure::Schema)?;
        if receipt.id != self.item
            || receipt.user_key_id != self.user_key_id
            || receipt.revision.len() != 64
            || !receipt
                .revision
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
        {
            return Err(Failure::Schema);
        }
        Ok(receipt)
    }

    async fn read(&self) -> Result<Receipt, Failure> {
        let response = self
            .request(reqwest::Method::GET)
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        match response.status() {
            StatusCode::OK => self.receipt(response).await,
            StatusCode::UNAUTHORIZED => Err(Failure::Credentials),
            StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_IMPLEMENTED => Err(Failure::LifecycleUnavailable),
            _ => Err(Failure::Network),
        }
    }

    async fn send(&self, mutation: &Mutation<'_>) -> Result<reqwest::Response, reqwest::Error> {
        self.request(reqwest::Method::PATCH)
            .json(mutation)
            .send()
            .await
    }

    async fn change(
        &self,
        action: LifecycleAction,
        allowed: impl Fn() -> bool,
    ) -> Result<&'static str, Failure> {
        let expected = self.result_state(action)?;
        let baseline = self.read().await?;
        if baseline.state != self.state {
            return Err(Failure::LifecycleConflict);
        }
        let mut mutation = Mutation {
            revision: &baseline.revision,
            user_key_id: self.user_key_id.as_deref(),
            action,
            operation: Some(Uuid::new_v4()),
        };
        if !allowed() {
            return Err(Failure::LifecycleUnavailable);
        }
        let mut response = self.send(&mutation).await;
        if response.is_err() && allowed() {
            // Retry the identical operation and original revision.
            response = self.send(&mutation).await;
        }
        if allowed()
            && response
                .as_ref()
                .is_ok_and(|answer| answer.status() == StatusCode::UNPROCESSABLE_ENTITY)
        {
            // The older endpoint rejects the operation field before applying the mutation.
            mutation.operation = None;
            response = self.send(&mutation).await;
        }
        let confirms = |result: Result<Receipt, Failure>| {
            result.is_ok_and(|item| item.revision != baseline.revision && item.state == expected)
        };
        if let Ok(response) = response {
            match response.status() {
                StatusCode::OK if confirms(self.receipt(response).await) => {
                    return Ok(state_name(expected));
                }
                StatusCode::CONFLICT => return Err(Failure::LifecycleConflict),
                StatusCode::UNAUTHORIZED => return Err(Failure::Credentials),
                _ => {}
            }
        }
        if confirms(self.read().await) {
            return Ok(state_name(expected));
        }
        Err(Failure::LifecycleUncertain)
    }
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Active => "active",
        State::Archived => "archived",
        State::Trash => "trash",
    }
}

impl ConnectedVault {
    pub async fn change_lifecycle(
        &self,
        action: LifecycleAction,
        proof: Option<&str>,
    ) -> Result<&'static str, Failure> {
        let access = self
            .lifecycle_access
            .as_ref()
            .ok_or(Failure::LifecycleUnavailable)?;
        self.authorize_mutation(proof)?;
        access.change(action, || true).await
    }

    pub(super) fn authorize_mutation(&self, proof: Option<&str>) -> Result<(), Failure> {
        let password = proof
            .filter(|value| !value.is_empty())
            .ok_or(Failure::Protected)?;
        if let Some(verifier) = self.local_verifier.as_ref() {
            return if verifier.verify_password(password) {
                Ok(())
            } else {
                Err(Failure::Protected)
            };
        }
        let mut parameters = self.key_settings.clone();
        parameters["password"] = Value::String(password.to_owned());
        Self::prove(&mut parameters)
            .map(drop)
            .map_err(|_| Failure::Protected)
    }
}

#[cfg(feature = "desktop")]
impl ConnectedVault {
    pub(super) fn desktop_lifecycle_item(&self, index: usize) -> Option<&Value> {
        let count = self.count();
        if index < count {
            self.items().ok()?.get(index)
        } else {
            self.projection["inactive"].as_array()?.get(index - count)
        }
    }

    pub(crate) fn desktop_lifecycle_count(&self) -> usize {
        self.count() + self.projection["inactive"].as_array().map_or(0, Vec::len)
    }

    pub(crate) fn desktop_lifecycle_title(&self, index: usize) -> Option<&str> {
        self.desktop_lifecycle_item(index)?["name"].as_str()
    }

    pub(crate) fn desktop_lifecycle_state(&self, index: usize) -> i32 {
        match self.desktop_lifecycle_item(index) {
            Some(_) if index < self.count() => 1,
            Some(item) if item["state"] == "archived" => 2,
            Some(item) if item["state"] == "trash" => 3,
            _ => 0,
        }
    }

    fn desktop_lifecycle_id(&self, index: usize) -> Option<Uuid> {
        let id = Uuid::parse_str(self.desktop_lifecycle_item(index)?["id"].as_str()?).ok()?;
        let records = self.encrypted_records.as_ref()?.1.as_array()?;
        let cipher = by_id(records, id)?;
        if !field(cipher, "organizationId").ok()?.is_null()
            || field(cipher, "edit").ok()? != &Value::Bool(true)
        {
            return None;
        }
        Some(id)
    }

    pub(crate) fn desktop_lifecycle_editable(&self, index: usize) -> bool {
        if self.local_context.is_some() {
            return self.desktop_lifecycle_item(index).is_some();
        }
        self.desktop_session.is_some() && self.desktop_lifecycle_id(index).is_some()
    }

    pub(crate) fn revoke_desktop_writes(&self) {
        use std::sync::atomic::Ordering;
        if let Some(session) = self.desktop_session.as_ref() {
            session.writes_revoked.store(true, Ordering::Release);
        }
    }

    pub(crate) async fn change_desktop_lifecycle(
        &self,
        index: usize,
        action: LifecycleAction,
        proof: &str,
    ) -> Result<Self, Failure> {
        if let Some(ctx) = self.local_context.as_ref() {
            self.authorize_mutation(Some(proof))?;
            let item_id = self
                .desktop_lifecycle_item(index)
                .and_then(|item| item["id"].as_str())
                .ok_or(Failure::LifecycleUnavailable)?;
            let (projection, verifier, next_ctx) =
                crate::local_vault::local_change_lifecycle(ctx, item_id, action)?;
            return Ok(Self::from_local_parts(projection, verifier, next_ctx));
        }
        use std::sync::atomic::Ordering;
        let session = self
            .desktop_session
            .as_ref()
            .ok_or(Failure::LifecycleUnavailable)?;
        let id = self
            .desktop_lifecycle_id(index)
            .ok_or(Failure::LifecycleUnavailable)?;
        let allowed = || !session.writes_revoked.load(Ordering::Acquire);
        if !allowed() {
            return Err(Failure::LifecycleUnavailable);
        }
        self.authorize_mutation(Some(proof))?;
        if matches!(action, LifecycleAction::PermanentDelete) {
            let route = format!("/api/ciphers/{id}");
            let auth = session.tokens.lock().await.access.clone();
            let resp = session
                .endpoint
                .common(
                    session
                        .endpoint
                        .client
                        .delete(session.endpoint.url(&route)),
                )
                .bearer_auth(auth.as_str())
                .send()
                .await
                .map_err(|_| Failure::LifecycleUncertain)?;
            match resp.status() {
                StatusCode::OK | StatusCode::NO_CONTENT => {}
                StatusCode::UNAUTHORIZED => return Err(Failure::Credentials),
                StatusCode::CONFLICT => return Err(Failure::LifecycleConflict),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                    return Err(Failure::LifecycleUnavailable);
                }
                _ => return Err(Failure::LifecycleUncertain),
            }
            return self
                .sync_desktop()
                .await
                .map_err(|_| Failure::LifecycleSyncNeeded);
        }
        let updated = self.sync_desktop().await?;
        let records = updated
            .encrypted_records
            .as_ref()
            .and_then(|record| record.1.as_array())
            .ok_or(Failure::LifecycleConflict)?;
        let fresh = by_id(records, id).ok_or(Failure::LifecycleConflict)?;
        if !field(fresh, "organizationId")?.is_null() || field(fresh, "edit")? != &Value::Bool(true)
        {
            return Err(Failure::LifecycleUnavailable);
        }
        let access = Access::from_records(
            session.endpoint.clone(),
            session.tokens.lock().await.access.clone(),
            session.user_key_id.clone(),
            records,
            id,
        )?;
        drop(updated);
        access.change(action, allowed).await?;
        self.sync_desktop()
            .await
            .map_err(|_| Failure::LifecycleSyncNeeded)
    }

    pub(crate) async fn empty_desktop_trash(&self, proof: &str) -> Result<(Self, usize), Failure> {
        self.authorize_mutation(Some(proof))?;
        if let Some(ctx) = self.local_context.as_ref() {
            let (projection, verifier, next_ctx, removed) =
                crate::local_vault::local_empty_trash(ctx)?;
            return Ok((Self::from_local_parts(projection, verifier, next_ctx), removed));
        }
        use std::sync::atomic::Ordering;
        let session = self
            .desktop_session
            .as_ref()
            .ok_or(Failure::LifecycleUnavailable)?;
        if session.writes_revoked.load(Ordering::Acquire) {
            return Err(Failure::LifecycleUnavailable);
        }
        let updated = self.sync_desktop().await?;
        let records = updated
            .encrypted_records
            .as_ref()
            .and_then(|record| record.1.as_array())
            .ok_or(Failure::LifecycleConflict)?;
        let mut trashed_ids = Vec::new();
        for cipher in records {
            if !field(cipher, "deletedDate")?.is_null()
                && field(cipher, "organizationId")?.is_null()
                && field(cipher, "edit")? == &Value::Bool(true)
            {
                if let Some(id) = field(cipher, "id")?.as_str().and_then(|s| Uuid::parse_str(s).ok()) {
                    trashed_ids.push(id);
                }
            }
        }
        drop(updated);
        let auth = session.tokens.lock().await.access.clone();
        let mut deleted = 0usize;
        for id in trashed_ids {
            if session.writes_revoked.load(Ordering::Acquire) {
                return Err(Failure::LifecycleUnavailable);
            }
            let route = format!("/api/ciphers/{id}");
            let resp = session
                .endpoint
                .common(
                    session
                        .endpoint
                        .client
                        .delete(session.endpoint.url(&route)),
                )
                .bearer_auth(auth.as_str())
                .send()
                .await
                .map_err(|_| Failure::LifecycleUncertain)?;
            match resp.status() {
                StatusCode::OK | StatusCode::NO_CONTENT => deleted += 1,
                StatusCode::UNAUTHORIZED => return Err(Failure::Credentials),
                _ => return Err(Failure::LifecycleUncertain),
            }
        }
        let synced = self
            .sync_desktop()
            .await
            .map_err(|_| Failure::LifecycleSyncNeeded)?;
        Ok((synced, deleted))
    }
}
