use super::{
    ConnectedVault, Endpoint, Failure, StatusCode, Uuid, Value, VaultKey, Zeroizing, body, json,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::Url;
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDraft {
    name: String,
    item: Item,
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    content = "fields",
    rename_all = "camelCase",
    deny_unknown_fields
)]
enum Item {
    Login {
        username: String,
        password: String,
        website: Option<String>,
    },
    SecureNote {
        notes: String,
    },
    Card(BTreeMap<String, String>),
    Identity(BTreeMap<String, String>),
    SshKey(BTreeMap<String, String>),
}

impl Drop for CreateDraft {
    fn drop(&mut self) {
        self.name.zeroize();
        match &mut self.item {
            Item::Login {
                username,
                password,
                website,
            } => {
                username.zeroize();
                password.zeroize();
                website.zeroize();
            }
            Item::SecureNote { notes } => notes.zeroize(),
            Item::Card(fields) | Item::Identity(fields) | Item::SshKey(fields) => {
                for text in fields.values_mut() {
                    text.zeroize();
                }
            }
        }
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Object(fields) => fields.values_mut().for_each(wipe),
        _ => {}
    }
}

impl CreateDraft {
    #[cfg(feature = "desktop")]
    pub(crate) fn from_desktop_fields(
        name: String,
        kind: i32,
        mut fields: BTreeMap<String, String>,
    ) -> Result<Self, Failure> {
        let item = match kind {
            1 if fields
                .keys()
                .all(|field| matches!(field.as_str(), "username" | "password" | "website")) =>
            {
                Item::Login {
                    username: fields.remove("username").unwrap_or_default(),
                    password: fields.remove("password").unwrap_or_default(),
                    website: fields
                        .remove("website")
                        .filter(|website| !website.is_empty()),
                }
            }
            2 if fields.keys().all(|field| field == "notes") => Item::SecureNote {
                notes: fields.remove("notes").unwrap_or_default(),
            },
            3 => Item::Card(fields),
            4 => Item::Identity(fields),
            5 => Item::SshKey(fields),
            _ => {
                for value in fields.values_mut() {
                    value.zeroize();
                }
                return Err(Failure::Input);
            }
        };
        Ok(Self { name, item })
    }

    fn encrypt(
        &self,
        key: &VaultKey,
        account: Uuid,
        key_id: Option<&str>,
    ) -> Result<Value, Failure> {
        if self.name.trim().is_empty() {
            return Err(Failure::Input);
        }
        let operation = Uuid::new_v4();
        let mut plain = match &self.item {
            Item::Login {
                username,
                password,
                website,
            } => {
                let checksum = website
                    .as_deref()
                    .map(|input| {
                        let parsed = Url::parse(input).map_err(|_| Failure::Input)?;
                        if !input
                            .get(..8)
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
                            || input.chars().any(|ch| ch.is_whitespace() || ch == '\\')
                            || parsed.host_str().is_none()
                            || !parsed.username().is_empty()
                            || parsed.password().is_some()
                            || parsed.fragment().is_some()
                            || parsed.port() == Some(0)
                        {
                            return Err(Failure::Input);
                        }
                        Ok(STANDARD.encode(digest(&SHA256, input.as_bytes())))
                    })
                    .transpose()?;
                json!({"login":{"username":username,"password":password,"website":website,"checksum":checksum},"notes":""})
            }
            Item::SecureNote { notes } => json!({"notes":notes}),
            Item::Card(fields) | Item::Identity(fields) => {
                let kind = if matches!(self.item, Item::Card(_)) {
                    "card"
                } else {
                    "identity"
                };
                json!({"personal":{"kind":kind,"fields":fields},"notes":""})
            }
            Item::SshKey(_) => return Err(Failure::CreateUnavailable),
        };
        plain["name"] = json!(self.name);
        plain["operation"] = json!(operation);
        let encrypted = key.encrypt_create(&plain);
        wipe(&mut plain);
        let mut encrypted = encrypted.map_err(|_| Failure::Input)?;
        let mut request = json!({
            "operation":operation, "encryptedFor":account, "encryptedByKeyId":key_id,
            "key":null, "name":encrypted["name"].take()
        });
        match self.item {
            Item::Login { .. } => {
                let login = &mut encrypted["login"];
                request["username"] = login["username"].take();
                request["password"] = login["password"].take();
                request["website"] = if login["website"].is_null() {
                    Value::Null
                } else {
                    json!({"uri":login["website"].take(),"uriChecksum":login["checksum"].take()})
                };
            }
            Item::SecureNote { .. } => {
                request["item"] =
                    json!({"type":"secureNote","fields":{"notes":encrypted["notes"].take()}});
            }
            Item::Card(_) | Item::Identity(_) => {
                let personal = &mut encrypted["personal"];
                request["item"] =
                    json!({"type":personal["kind"].take(),"fields":personal["fields"].take()});
            }
            Item::SshKey(_) => return Err(Failure::CreateUnavailable),
        }
        Ok(request)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    format: String,
    origin: String,
    request: Value,
}

const PLAN_FORMAT: &str = "org.claviger.cli.create.v1";

pub(super) struct Access {
    endpoint: Endpoint,
    authorization: Zeroizing<String>,
    key: VaultKey,
    account: Uuid,
    key_id: Option<String>,
}

impl Access {
    pub(super) fn new(
        endpoint: Endpoint,
        authorization: Zeroizing<String>,
        key: VaultKey,
        account: Uuid,
        key_id: Option<String>,
    ) -> Self {
        Self {
            endpoint,
            authorization,
            key,
            account,
            key_id,
        }
    }
}

struct Scope<'a> {
    endpoint: &'a Endpoint,
    key: &'a VaultKey,
    account: Uuid,
    key_id: Option<&'a str>,
}

impl Scope<'_> {
    fn prepare(&self, draft: &CreateDraft) -> Result<String, Failure> {
        let request = draft.encrypt(self.key, self.account, self.key_id)?;
        let plan = serde_json::to_string(&Plan {
            format: PLAN_FORMAT.to_owned(),
            origin: self.endpoint.origin.to_string(),
            request,
        })
        .map_err(|_| Failure::Schema)?;
        self.key
            .seal_operation_plan(&plan)
            .map_err(|_| Failure::CreatePlan)
    }

    fn open(&self, sealed: &str) -> Result<Value, Failure> {
        let plaintext = self
            .key
            .open_operation_plan(sealed)
            .map_err(|_| Failure::CreatePlan)?;
        let plan: Plan = serde_json::from_str(&plaintext).map_err(|_| Failure::CreatePlan)?;
        if plan.format != PLAN_FORMAT
            || plan.origin != self.endpoint.origin.as_str()
            || plan.request["encryptedFor"] != json!(self.account)
            || plan.request["encryptedByKeyId"] != json!(self.key_id)
        {
            return Err(Failure::CreatePlan);
        }
        Ok(plan.request)
    }
}

async fn submit(
    endpoint: &Endpoint,
    authorization: &str,
    request: &Value,
    allowed: impl FnOnce() -> bool,
) -> Result<Uuid, Failure> {
    if !allowed() {
        return Err(Failure::CreateUnavailable);
    }
    let response = endpoint
        .common(
            endpoint
                .client
                .post(endpoint.url("/api/ciphers/claviger-create-v1")),
        )
        .bearer_auth(authorization)
        .json(request)
        .send()
        .await
        .map_err(|_| Failure::CreateUncertain)?;
    match response.status() {
        StatusCode::OK => {
            let data = body(response).await.map_err(|_| Failure::CreateUncertain)?;
            let id = data["id"]
                .as_str()
                .and_then(|value| Uuid::parse_str(value).ok())
                .filter(|id| !id.is_nil())
                .ok_or(Failure::CreateUncertain)?;
            Ok(id)
        }
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => Err(Failure::CreateUnavailable),
        StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN => {
            Err(Failure::CreateConflict)
        }
        StatusCode::UNAUTHORIZED => Err(Failure::Credentials),
        _ => Err(Failure::CreateUncertain),
    }
}

impl Access {
    fn scope(&self) -> Scope<'_> {
        Scope {
            endpoint: &self.endpoint,
            key: &self.key,
            account: self.account,
            key_id: self.key_id.as_deref(),
        }
    }
}

impl ConnectedVault {
    pub fn prepare_create(
        &self,
        draft: &CreateDraft,
        proof: Option<&str>,
    ) -> Result<String, Failure> {
        self.authorize_mutation(proof)?;
        self.create_access
            .as_ref()
            .ok_or(Failure::CreateUnavailable)?
            .scope()
            .prepare(draft)
    }

    pub async fn submit_create(&self, sealed: &str, proof: Option<&str>) -> Result<Uuid, Failure> {
        self.authorize_mutation(proof)?;
        let access = self
            .create_access
            .as_ref()
            .ok_or(Failure::CreateUnavailable)?;
        let request = access.scope().open(sealed)?;
        submit(&access.endpoint, &access.authorization, &request, || true).await
    }
}

#[cfg(feature = "desktop")]
impl super::DesktopSession {
    fn create_scope(&self) -> Scope<'_> {
        Scope {
            endpoint: &self.endpoint,
            key: &self.vault_key,
            account: self.user_id,
            key_id: self.user_key_id.as_deref(),
        }
    }

    fn creation_allowed(&self) -> bool {
        !self
            .writes_revoked
            .load(std::sync::atomic::Ordering::Acquire)
    }

    async fn submit_create_request(&self, request: &Value) -> Result<Uuid, Failure> {
        let authorization = self.tokens.lock().await.access.clone();
        submit(&self.endpoint, &authorization, request, || {
            self.creation_allowed()
        })
        .await
    }
}

#[cfg(feature = "desktop")]
impl ConnectedVault {
    pub(crate) fn desktop_can_create(&self) -> bool {
        if self.local_context.is_some() {
            return true;
        }
        self.desktop_session
            .as_ref()
            .is_some_and(|session| session.creation_allowed())
    }

    pub(crate) fn prepare_desktop_create(
        &self,
        draft: &CreateDraft,
        proof: &str,
    ) -> Result<String, Failure> {
        if self.local_context.is_some() {
            self.authorize_mutation(Some(proof))?;
            if draft.name.trim().is_empty() {
                return Err(Failure::Input);
            }
            let (kind, fields) = match &draft.item {
                Item::Login { username, password, website } => {
                    let mut map = BTreeMap::new();
                    if !username.is_empty() { map.insert("username".to_owned(), username.clone()); }
                    if !password.is_empty() { map.insert("password".to_owned(), password.clone()); }
                    if let Some(w) = website { map.insert("website".to_owned(), w.clone()); }
                    (1, map)
                }
                Item::SecureNote { notes } => {
                    let mut map = BTreeMap::new();
                    if !notes.is_empty() { map.insert("notes".to_owned(), notes.clone()); }
                    (2, map)
                }
                Item::Card(m) => (3, m.clone()),
                Item::Identity(m) => (4, m.clone()),
                Item::SshKey(m) => (5, m.clone()),
            };
            let local_plan = json!({
                "format": "org.claviger.local.create.v1",
                "kind": kind,
                "name": draft.name,
                "fields": fields,
            });
            return serde_json::to_string(&local_plan).map_err(|_| Failure::Schema);
        }
        let session = self
            .desktop_session
            .as_ref()
            .filter(|session| session.creation_allowed())
            .ok_or(Failure::CreateUnavailable)?;
        self.authorize_mutation(Some(proof))?;
        if !session.creation_allowed() {
            return Err(Failure::CreateUnavailable);
        }
        if let Item::SshKey(fields) = &draft.item {
            let enc = |v: &str| -> Result<Value, Failure> {
                if v.is_empty() {
                    Ok(Value::Null)
                } else {
                    session
                        .vault_key
                        .encrypt_string(v)
                        .map(Value::String)
                        .map_err(|_| Failure::CreateUnavailable)
                }
            };
            let enc_name = session
                .vault_key
                .encrypt_string(draft.name.trim())
                .map_err(|_| Failure::CreateUnavailable)?;
            let payload = json!({
                "type": 5,
                "name": enc_name,
                "notes": Value::Null,
                "favorite": false,
                "reprompt": 0,
                "sshKey": {
                    "publicKey": enc(fields.get("publicKey").map(String::as_str).unwrap_or(""))?,
                    "privateKey": enc(fields.get("privateKey").map(String::as_str).unwrap_or(""))?,
                    "keyFingerprint": enc(fields.get("keyFingerprint").map(String::as_str).unwrap_or(""))?,
                }
            });
            let plan = serde_json::to_string(&json!({
                "format": "org.claviger.server.standard-create.v1",
                "origin": session.endpoint.origin.as_str(),
                "cipher": payload,
            }))
            .map_err(|_| Failure::Schema)?;
            return session
                .vault_key
                .seal_operation_plan(&plan)
                .map_err(|_| Failure::CreatePlan);
        }
        session.create_scope().prepare(draft)
    }

    pub(crate) async fn submit_desktop_create(
        &self,
        sealed: &str,
        proof: &str,
    ) -> Result<Uuid, Failure> {
        if let Some(ctx) = self.local_context.as_ref() {
            self.authorize_mutation(Some(proof))?;
            let plan: Value = serde_json::from_str(sealed).map_err(|_| Failure::CreatePlan)?;
            if plan.get("format").and_then(Value::as_str) != Some("org.claviger.local.create.v1") {
                return Err(Failure::CreatePlan);
            }
            let kind = plan.get("kind").and_then(Value::as_i64).ok_or(Failure::CreatePlan)? as i32;
            let name = plan.get("name").and_then(Value::as_str).ok_or(Failure::CreatePlan)?;
            let mut fields = BTreeMap::new();
            if let Some(obj) = plan.get("fields").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        fields.insert(k.clone(), s.to_owned());
                    }
                }
            }
            let (_, _, _, id) = crate::local_vault::local_create_item(ctx, kind, name, &fields)?;
            return Ok(id);
        }
        let session = self
            .desktop_session
            .as_ref()
            .filter(|session| session.creation_allowed())
            .ok_or(Failure::CreateUnavailable)?;
        self.authorize_mutation(Some(proof))?;
        if let Ok(plain) = session.vault_key.open_operation_plan(sealed) {
            if let Ok(plan) = serde_json::from_str::<Value>(&plain) {
                if plan.get("format").and_then(Value::as_str)
                    == Some("org.claviger.server.standard-create.v1")
                    && plan.get("origin").and_then(Value::as_str)
                        == Some(session.endpoint.origin.as_str())
                {
                    let cipher = plan.get("cipher").ok_or(Failure::CreatePlan)?;
                    let auth = session.tokens.lock().await.access.clone();
                    let resp = session
                        .endpoint
                        .common(
                            session
                                .endpoint
                                .client
                                .post(session.endpoint.url("/api/ciphers")),
                        )
                        .bearer_auth(auth.as_str())
                        .json(cipher)
                        .send()
                        .await
                        .map_err(|_| Failure::CreateUncertain)?;
                    return match resp.status() {
                        StatusCode::OK => {
                            let data = body(resp).await.map_err(|_| Failure::CreateUncertain)?;
                            data["id"]
                                .as_str()
                                .and_then(|v| Uuid::parse_str(v).ok())
                                .filter(|id| !id.is_nil())
                                .ok_or(Failure::CreateUncertain)
                        }
                        StatusCode::UNAUTHORIZED => Err(Failure::Credentials),
                        StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN => {
                            Err(Failure::CreateConflict)
                        }
                        _ => Err(Failure::CreateUncertain),
                    };
                }
            }
        }
        let request = session.create_scope().open(sealed)?;
        match session.submit_create_request(&request).await {
            Err(Failure::Credentials) if session.creation_allowed() => {
                self.sync_desktop().await?;
                session.submit_create_request(&request).await
            }
            result => result,
        }
    }
}
