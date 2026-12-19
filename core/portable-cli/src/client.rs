use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use claviger_native_sdk::{VaultKey, hash_for_server, totp_at};
use reqwest::{Client, Response, StatusCode, redirect::Policy};
use rustls::ClientConfig;
use rustls_platform_verifier::BuilderVerifierExt;
use serde_json::{Value, json};
#[cfg(feature = "desktop")]
use std::sync::Arc;
#[cfg(all(feature = "desktop", feature = "lifecycle"))]
use std::sync::atomic::AtomicBool;
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
    time::Duration,
};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};
#[cfg(feature = "attachment-write")]
mod attachment_write;
#[cfg(feature = "attachment-write")]
pub use attachment_write::{AttachmentDraft, MAX_ATTACHMENT_PLAN};
#[cfg(all(feature = "desktop", feature = "attachment-write"))]
pub(crate) use attachment_write::DesktopAttachmentDraft;
#[cfg(feature = "create")]
mod create;
#[cfg(feature = "create")]
pub use create::CreateDraft;
#[cfg(feature = "edit")]
mod edit;
#[cfg(feature = "edit")]
pub use edit::{EditChange, valid_revision};
#[cfg(feature = "lifecycle")]
mod lifecycle;
#[cfg(feature = "lifecycle")]
pub use lifecycle::LifecycleAction;

#[derive(Clone, Copy, Debug)]
pub enum Failure {
    Input,
    VaultNotFound,
    ImportInvalid,
    Credentials,
    AuthenticatorRequired,
    Network,
    Schema,
    Protected,
    Destination,
    #[cfg(feature = "lifecycle")]
    LifecycleUnavailable,
    #[cfg(feature = "lifecycle")]
    LifecycleConflict,
    #[cfg(feature = "lifecycle")]
    LifecycleUncertain,
    #[cfg(all(feature = "desktop", feature = "lifecycle"))]
    LifecycleSyncNeeded,
    #[cfg(feature = "edit")]
    EditUnavailable,
    #[cfg(feature = "edit")]
    EditConflict,
    #[cfg(feature = "edit")]
    EditUncertain,
    #[cfg(feature = "create")]
    CreatePlan,
    #[cfg(feature = "create")]
    CreateUnavailable,
    #[cfg(feature = "create")]
    CreateConflict,
    #[cfg(feature = "create")]
    CreateUncertain,
    #[cfg(feature = "attachment-write")]
    AttachmentPlan,
    #[cfg(feature = "attachment-write")]
    AttachmentSource,
    #[cfg(feature = "attachment-write")]
    AttachmentWriteUnavailable,
    #[cfg(feature = "attachment-write")]
    AttachmentWriteConflict,
    #[cfg(feature = "attachment-write")]
    AttachmentWriteUncertain,
}

pub fn origin(input: &str) -> Option<Url> {
    let value = input.trim();
    if value.chars().any(|ch| ch.is_whitespace() || ch == '\\') {
        return None;
    }
    let parsed = Url::parse(value).ok()?;
    (parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.host_str().is_some_and(|host| !host.ends_with('.'))
        && parsed.port() != Some(0)
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none())
    .then_some(parsed)
}

const MAX_REPLY: usize = 64 * 1024 * 1024;
const MAX_ATTACHMENT: usize = 16 * 1024 * 1024;

pub fn valid_attachment_id(id: &str) -> bool {
    id.len() == 20
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn attachment_url(server: &Url, item: Uuid, id: &str, raw: &str) -> Result<Url, Failure> {
    if !valid_attachment_id(id) || raw.len() > 4096 {
        return Err(Failure::Schema);
    }
    let expected = format!(
        "{}/attachments/{item}/{id}?token=",
        server.as_str().trim_end_matches('/')
    );
    let token = raw.strip_prefix(&expected).ok_or(Failure::Schema)?;
    if token.is_empty()
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(Failure::Schema);
    }
    Url::parse(raw).map_err(|_| Failure::Schema)
}

enum SignInScope {
    None,
    Item(Uuid),
    #[cfg(feature = "attachment-write")]
    AttachmentWrite(Option<Uuid>),
    #[cfg(feature = "lifecycle")]
    Lifecycle(Uuid),
    #[cfg(feature = "edit")]
    Edit(Uuid),
    #[cfg(feature = "create")]
    Create,
    #[cfg(feature = "desktop")]
    Desktop,
}

#[derive(Clone)]
pub struct Endpoint {
    origin: Url,
    client: Client,
}

impl Endpoint {
    pub fn new(origin: Url, fixture_anchor: Option<&[u8]>) -> Result<Self, Failure> {
        let config =
            ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .map_err(|_| Failure::Network)?;
        let tls = if let Some(_anchor) = fixture_anchor {
            #[cfg(feature = "fixture")]
            {
                use rustls::{RootCertStore, pki_types::CertificateDer};
                let mut trust = RootCertStore::empty();
                trust
                    .add(CertificateDer::from(_anchor.to_vec()))
                    .map_err(|_| Failure::Network)?;
                config.with_root_certificates(trust).with_no_client_auth()
            }
            #[cfg(not(feature = "fixture"))]
            {
                return Err(Failure::Network);
            }
        } else {
            config
                .with_platform_verifier()
                .map_err(|_| Failure::Network)?
                .with_no_client_auth()
        };
        let client = Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none())
            .no_proxy()
            .tls_backend_preconfigured(tls)
            .user_agent("Claviger portable CLI")
            .build()
            .map_err(|_| Failure::Network)?;
        Ok(Self { origin, client })
    }

    fn url(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url
    }

    fn common(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request
            .header("Accept", "application/json")
            .header("Bitwarden-Client-Name", "desktop")
            .header("Bitwarden-Client-Version", "2026.11.1")
            .header("Device-Type", "7")
    }

    pub async fn sign_in_for_attachment(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
        item: Option<Uuid>,
    ) -> Result<ConnectedVault, Failure> {
        let scope = item.map_or(SignInScope::None, SignInScope::Item);
        self.sign_in(email, password, otp, device, scope).await
    }

    #[cfg(feature = "attachment-write")]
    pub async fn sign_in_for_attachment_write(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
        item: Option<Uuid>,
    ) -> Result<ConnectedVault, Failure> {
        self.sign_in(
            email,
            password,
            otp,
            device,
            SignInScope::AttachmentWrite(item),
        )
        .await
    }

    #[cfg(feature = "lifecycle")]
    pub async fn sign_in_for_lifecycle(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
        item: Uuid,
    ) -> Result<ConnectedVault, Failure> {
        self.sign_in(email, password, otp, device, SignInScope::Lifecycle(item))
            .await
    }

    #[cfg(feature = "edit")]
    pub async fn sign_in_for_edit(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
        item: Uuid,
    ) -> Result<ConnectedVault, Failure> {
        self.sign_in(email, password, otp, device, SignInScope::Edit(item))
            .await
    }

    #[cfg(feature = "create")]
    pub async fn sign_in_for_create(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
    ) -> Result<ConnectedVault, Failure> {
        self.sign_in(email, password, otp, device, SignInScope::Create)
            .await
    }

    #[cfg(feature = "desktop")]
    pub async fn sign_in_desktop(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
    ) -> Result<ConnectedVault, Failure> {
        self.sign_in(email, password, otp, device, SignInScope::Desktop)
            .await
    }

    async fn sign_in(
        &self,
        email: &str,
        password: &str,
        otp: &str,
        device: Uuid,
        scope: SignInScope,
    ) -> Result<ConnectedVault, Failure> {
        if password.is_empty()
            || (!otp.is_empty()
                && (otp.len() != 6 || !otp.bytes().all(|digit| digit.is_ascii_digit())))
        {
            return Err(Failure::Credentials);
        }
        let prelogin = self
            .common(self.client.post(self.url("/identity/accounts/prelogin")))
            .json(&json!({"email":email}))
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let settings = read(prelogin).await?;
        let key_settings = json!({
            "type": field(&settings, "kdf")?,
            "iterations": field(&settings, "kdfIterations")?,
            "memory": field(&settings, "kdfMemory")?,
            "parallelism": field(&settings, "kdfParallelism")?,
        });
        let hash = Zeroizing::new(
            hash_for_server(json!({
                "salt":email, "password":password, "kdf":key_settings
            }))
            .map_err(|_| Failure::Credentials)?,
        );
        let identifier = device.to_string();
        let mut form = vec![
            ("grant_type", "password"),
            ("username", email),
            ("password", hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", "7"),
            ("deviceIdentifier", identifier.as_str()),
            ("deviceName", "Claviger portable CLI"),
        ];
        if !otp.is_empty() {
            form.extend([
                ("twoFactorProvider", "0"),
                ("twoFactorToken", otp),
                ("twoFactorRemember", "0"),
            ]);
        }
        let identity = self
            .common(self.client.post(self.url("/identity/connect/token")))
            .header("Auth-Email", URL_SAFE_NO_PAD.encode(email))
            .form(&form)
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let mut issued = if identity.status() == StatusCode::BAD_REQUEST && otp.is_empty() {
            let challenge = body(identity).await?;
            let providers = field(&challenge, "twoFactorProviders")?;
            return Err(
                if providers.as_array().is_some_and(|values| {
                    values
                        .iter()
                        .any(|value| value.as_u64() == Some(0) || value.as_str() == Some("0"))
                }) {
                    Failure::AuthenticatorRequired
                } else {
                    Failure::Credentials
                },
            );
        } else {
            read(identity).await?
        };
        let access = take_access(&mut issued)?;
        let data = read(self.request_sync(&access).await?).await?;
        let profile = SyncProfile::read(&data, email)?;
        if !field(&issued, "key")?.is_null() && field(&issued, "key")?.as_str() != Some(profile.key)
        {
            return Err(Failure::Schema);
        }
        let parameters = json!({"salt":email, "kdf":key_settings, "wrappedKey":profile.key});
        check_policies(&data)?;
        let records = sync_records(&data)?;
        let attachments = attachment_records(records, &scope)?;
        let folders = field(&data, "folders")?.clone();
        let (mut vault, key) = ConnectedVault::open_with_key(
            parameters,
            Value::Array(records.to_vec()),
            folders,
            password,
            &self.origin,
        )?;
        #[cfg(feature = "lifecycle")]
        if let SignInScope::Lifecycle(item) = scope {
            vault.lifecycle_access = Some(lifecycle::Access::open(
                self.clone(),
                access,
                &data,
                records,
                item,
            )?);
            return Ok(vault);
        }
        #[cfg(feature = "edit")]
        if let SignInScope::Edit(item) = scope {
            if by_id(vault.items()?, item).is_none() {
                return Err(Failure::EditUnavailable);
            }
            vault.edit_access = Some(edit::Access::new(
                self.clone(),
                access,
                key,
                &data,
                records,
                item,
            )?);
            return Ok(vault);
        }
        #[cfg(feature = "create")]
        if matches!(scope, SignInScope::Create) {
            vault.create_access = Some(create::Access::new(
                self.clone(),
                access,
                key,
                profile.user_id,
                lifecycle::key_id(&data)?,
            ));
            return Ok(vault);
        }
        #[cfg(feature = "attachment-write")]
        if let SignInScope::AttachmentWrite(item) = scope {
            let original = item
                .map(|id| {
                    by_id(records, id)
                        .cloned()
                        .ok_or(Failure::AttachmentWriteUnavailable)
                })
                .transpose()?;
            vault.attachment_writer = Some(attachment_write::Access::new(
                self.clone(),
                access,
                key,
                profile.user_id,
                lifecycle::key_id(&data)?,
                original,
            ));
            return Ok(vault);
        }
        #[cfg(feature = "desktop")]
        if matches!(scope, SignInScope::Desktop) {
            let refresh = take_refresh(&mut issued)?;
            let session = Arc::new(DesktopSession {
                endpoint: self.clone(),
                email: email.to_owned(),
                user_id: profile.user_id,
                stamp: profile.stamp.to_owned(),
                vault_key: key,
                tokens: tokio::sync::Mutex::new(Tokens { access, refresh }),
                #[cfg(feature = "lifecycle")]
                user_key_id: lifecycle::key_id(&data)?,
                #[cfg(feature = "lifecycle")]
                writes_revoked: AtomicBool::new(false),
                #[cfg(feature = "attachment-write")]
                attachment_writes: self.supports_attachment_writes().await,
                #[cfg(feature = "edit")]
                password_changes: self.supports_password_changes().await,
            });
            vault.desktop_session = Some(session);
            vault.desktop_attachments = attachments;
            return Ok(vault);
        }
        if !attachments.is_empty() {
            vault.attachment_access = Some(AttachmentAccess {
                endpoint: self.clone(),
                authorization: access,
                records: attachments,
                key,
            });
        }
        Ok(vault)
    }

    async fn request_sync(&self, access: &str) -> Result<Response, Failure> {
        self.common(self.client.get(self.url("/api/sync")))
            .bearer_auth(access)
            .send()
            .await
            .map_err(|_| Failure::Network)
    }
}

fn take_access(response: &mut Value) -> Result<Zeroizing<String>, Failure> {
    let Value::String(token) = response["access_token"].take() else {
        return Err(Failure::Schema);
    };
    let token = Zeroizing::new(token);
    if token.is_empty() || !token.bytes().all(|byte| (33..=126).contains(&byte)) {
        return Err(Failure::Schema);
    }
    Ok(token)
}

struct SyncProfile<'a> {
    key: &'a str,
    #[cfg(any(feature = "desktop", feature = "create", feature = "attachment-write"))]
    user_id: Uuid,
    #[cfg(feature = "desktop")]
    stamp: &'a str,
}

impl<'a> SyncProfile<'a> {
    fn read(data: &'a Value, email: &str) -> Result<Self, Failure> {
        let profile = field(data, "profile")?;
        let key = field(profile, "key")?.as_str().ok_or(Failure::Schema)?;
        let stamp = field(profile, "securityStamp")?
            .as_str()
            .ok_or(Failure::Schema)?;
        let user_id = Uuid::parse_str(field(profile, "id")?.as_str().ok_or(Failure::Schema)?)
            .map_err(|_| Failure::Schema)?;
        if !field(profile, "email")?
            .as_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(email))
            || stamp.is_empty()
        {
            return Err(Failure::Schema);
        }
        #[cfg(not(any(feature = "desktop", feature = "create", feature = "attachment-write")))]
        let _ = user_id;
        Ok(Self {
            key,
            #[cfg(any(feature = "desktop", feature = "create", feature = "attachment-write"))]
            user_id,
            #[cfg(feature = "desktop")]
            stamp,
        })
    }
}

fn check_policies(data: &Value) -> Result<(), Failure> {
    for name in ["policies", "policiesNew"] {
        let rules = field(data, name)?;
        if !rules.is_null() {
            for policy in rules.as_array().ok_or(Failure::Schema)? {
                if field(policy, "enabled")? != &Value::Bool(false) {
                    return Err(Failure::Schema);
                }
            }
        }
    }
    Ok(())
}

fn sync_records(data: &Value) -> Result<&[Value], Failure> {
    let records = field(data, "ciphers")?.as_array().ok_or(Failure::Schema)?;
    let mut ids = HashSet::new();
    for record in records {
        let id = Uuid::parse_str(field(record, "id")?.as_str().ok_or(Failure::Schema)?)
            .map_err(|_| Failure::Schema)?;
        if !ids.insert(id) {
            return Err(Failure::Schema);
        }
    }
    Ok(records)
}

fn attachment_records(records: &[Value], scope: &SignInScope) -> Result<Vec<Value>, Failure> {
    Ok(match scope {
        SignInScope::None => Vec::new(),
        #[cfg(feature = "lifecycle")]
        SignInScope::Lifecycle(_) => Vec::new(),
        #[cfg(feature = "edit")]
        SignInScope::Edit(_) => Vec::new(),
        #[cfg(feature = "create")]
        SignInScope::Create => Vec::new(),
        #[cfg(feature = "attachment-write")]
        SignInScope::AttachmentWrite(_) => Vec::new(),
        SignInScope::Item(id) => vec![by_id(records, *id).cloned().ok_or(Failure::Schema)?],
        #[cfg(feature = "desktop")]
        SignInScope::Desktop => records
            .iter()
            .filter(|cipher| {
                field(cipher, "organizationId").is_ok_and(Value::is_null)
                    && field(cipher, "attachments")
                        .ok()
                        .and_then(Value::as_array)
                        .is_some_and(|entries| !entries.is_empty())
            })
            .cloned()
            .collect(),
    })
}

#[cfg(feature = "desktop")]
fn take_refresh(response: &mut Value) -> Result<Option<Zeroizing<String>>, Failure> {
    match response["refresh_token"].take() {
        Value::Null => Ok(None),
        Value::String(token) => {
            let token = Zeroizing::new(token);
            if token.is_empty()
                || token.len() > 16_384
                || !token.bytes().all(|byte| (33..=126).contains(&byte))
            {
                return Err(Failure::Schema);
            }
            Ok(Some(token))
        }
        _ => Err(Failure::Schema),
    }
}

#[cfg(feature = "desktop")]
struct Tokens {
    access: Zeroizing<String>,
    refresh: Option<Zeroizing<String>>,
}

#[cfg(feature = "desktop")]
struct DesktopSession {
    endpoint: Endpoint,
    email: String,
    user_id: Uuid,
    stamp: String,
    vault_key: VaultKey,
    tokens: tokio::sync::Mutex<Tokens>,
    #[cfg(feature = "lifecycle")]
    user_key_id: Option<String>,
    #[cfg(feature = "lifecycle")]
    writes_revoked: AtomicBool,
    #[cfg(feature = "attachment-write")]
    attachment_writes: bool,
    #[cfg(feature = "edit")]
    password_changes: bool,
}

#[cfg(feature = "desktop")]
impl DesktopSession {
    async fn sync(&self) -> Result<Value, Failure> {
        let mut tokens = self.tokens.lock().await;
        let endpoint = &self.endpoint;
        let result = endpoint.request_sync(&tokens.access).await?;
        if result.status() != StatusCode::UNAUTHORIZED {
            return read(result).await;
        }
        let refresh = tokens.refresh.as_ref().ok_or(Failure::Credentials)?;
        let response = endpoint
            .common(
                endpoint
                    .client
                    .post(endpoint.url("/identity/connect/token")),
            )
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", "desktop"),
                ("refresh_token", refresh.as_str()),
            ])
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let mut response = read(response).await?;
        let access = take_access(&mut response)?;
        if let Some(refresh) = take_refresh(&mut response)? {
            tokens.refresh = Some(refresh);
        }
        tokens.access = access;
        read(endpoint.request_sync(&tokens.access).await?).await
    }
}

impl ConnectedVault {
    pub async fn download_attachment(
        &self,
        item: Uuid,
        id: &str,
        proof: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        if !valid_attachment_id(id) {
            return Err(Failure::Input);
        }
        let selected = by_id(self.items()?, item).ok_or(Failure::Schema)?;
        let projected = selected["attachments"]
            .as_array()
            .and_then(|entries| entries.iter().find(|entry| entry["id"] == id))
            .ok_or(Failure::Schema)?;
        let size = projected["encryptedSize"]
            .as_u64()
            .filter(|size| (1..=MAX_ATTACHMENT as u64).contains(size))
            .ok_or(Failure::Schema)? as usize;
        #[cfg(feature = "desktop")]
        let desktop_token;
        let (endpoint, authorization, records, key) = match self.attachment_access.as_ref() {
            Some(access) => (
                &access.endpoint,
                access.authorization.as_str(),
                access.records.as_slice(),
                &access.key,
            ),
            #[cfg(feature = "desktop")]
            None if let Some(session) = &self.desktop_session => {
                desktop_token = session.tokens.lock().await.access.clone();
                (
                    &session.endpoint,
                    desktop_token.as_str(),
                    self.desktop_attachments.as_slice(),
                    &session.vault_key,
                )
            }
            None => return Err(Failure::Network),
        };
        let cipher = by_id(records, item).ok_or(Failure::Schema)?;
        if !field(cipher, "organizationId")?.is_null() {
            return Err(Failure::Schema);
        }
        let entries = field(cipher, "attachments")?
            .as_array()
            .ok_or(Failure::Schema)?;
        let mut matches = entries
            .iter()
            .filter(|entry| field(entry, "id").ok().and_then(Value::as_str) == Some(id));
        let record = matches.next().ok_or(Failure::Schema)?;
        if matches.next().is_some()
            || field(record, "size")?
                .as_str()
                .and_then(|s| s.parse::<usize>().ok())
                != Some(size)
        {
            return Err(Failure::Schema);
        }
        self.authorize(selected, proof)?;
        let route = endpoint.url(&format!("/api/ciphers/{item}/attachment/{id}"));
        let response = endpoint
            .common(endpoint.client.get(route))
            .bearer_auth(authorization)
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let metadata: Value = serde_json::from_slice(&attachment_body(response, 8192).await?)
            .map_err(|_| Failure::Schema)?;
        for name in ["id", "fileName", "size", "key"] {
            if field(&metadata, name)? != field(record, name)? {
                return Err(Failure::Schema);
            }
        }
        let url = attachment_url(
            &endpoint.origin,
            item,
            id,
            field(&metadata, "url")?.as_str().ok_or(Failure::Schema)?,
        )?;
        let response = endpoint
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let contents = attachment_body(response, size).await?;
        if contents.len() != size {
            return Err(Failure::Schema);
        }
        let material = json!({"key":field(cipher,"key")?, "attachmentKey":field(record,"key")?});
        key.open_attachment(&material, &contents)
            .map(Zeroizing::new)
            .map_err(|_| Failure::Schema)
    }
}

pub fn available_destination(destination: &Path) -> Result<(), Failure> {
    match fs::symlink_metadata(destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(Failure::Destination),
    }
}

pub fn save_attachment(destination: &Path, contents: &[u8]) -> Result<(), Failure> {
    available_destination(destination)?;
    let directory = destination.parent().ok_or(Failure::Destination)?;
    let staged = directory.join(format!(".claviger-{}", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&staged).map_err(|_| Failure::Destination)?;
    let written = file.write_all(contents).and_then(|_| file.sync_all());
    drop(file);
    let result = written.and_then(|_| fs::hard_link(&staged, destination));
    let _ = fs::remove_file(&staged);
    result.map_err(|_| Failure::Destination)
}

fn by_id(records: &[Value], id: Uuid) -> Option<&Value> {
    records.iter().find(|record| {
        field(record, "id")
            .ok()
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
            == Some(id)
    })
}

async fn attachment_body(mut response: Response, limit: usize) -> Result<Vec<u8>, Failure> {
    if response.status() != StatusCode::OK {
        return Err(Failure::Network);
    }
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(Failure::Schema);
    }
    let mut bytes = Vec::new();
    while let Some(part) = response.chunk().await.map_err(|_| Failure::Network)? {
        if part.len() > limit - bytes.len() {
            return Err(Failure::Schema);
        }
        bytes.extend_from_slice(&part);
    }
    Ok(bytes)
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, Failure> {
    let capitalized = format!("{}{}", name[..1].to_ascii_uppercase(), &name[1..]);
    match (value.get(name), value.get(capitalized)) {
        (Some(_), Some(_)) => Err(Failure::Schema),
        (Some(value), None) | (None, Some(value)) => Ok(value),
        (None, None) => Ok(&Value::Null),
    }
}

async fn read(response: Response) -> Result<Value, Failure> {
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => {
            return Err(Failure::Credentials);
        }
        _ => return Err(Failure::Network),
    }
    body(response).await
}

async fn body(mut response: Response) -> Result<Value, Failure> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(part) = response.chunk().await.map_err(|_| Failure::Network)? {
        if bytes.len() + part.len() > MAX_REPLY {
            return Err(Failure::Schema);
        }
        bytes.extend_from_slice(&part);
    }
    serde_json::from_slice(&bytes).map_err(|_| Failure::Schema)
}

#[cfg(feature = "desktop")]
struct CachedSearchIndex {
    index: std::sync::Mutex<claviger_native_sdk::claviger_search::SearchIndex>,
    id_to_index: std::collections::HashMap<String, usize>,
}

#[cfg(feature = "desktop")]
impl Drop for CachedSearchIndex {
    fn drop(&mut self) {
        if let Ok(mut idx) = self.index.lock() {
            idx.clear_and_zeroize();
        }
    }
}

pub struct ConnectedVault {
    projection: Value,
    key_settings: Value,
    local_verifier: Option<crate::local_vault::LocalVaultVerifier>,
    #[allow(dead_code)]
    local_context: Option<crate::local_vault::LocalVaultContext>,
    attachment_access: Option<AttachmentAccess>,
    #[cfg(feature = "attachment-write")]
    attachment_writer: Option<attachment_write::Access>,
    #[cfg(feature = "lifecycle")]
    lifecycle_access: Option<lifecycle::Access>,
    #[cfg(feature = "edit")]
    edit_access: Option<edit::Access>,
    #[cfg(feature = "create")]
    create_access: Option<create::Access>,
    #[cfg(feature = "desktop")]
    pub(crate) encrypted_records: Option<(Url, Value, Value)>,
    #[cfg(feature = "desktop")]
    desktop_session: Option<Arc<DesktopSession>>,
    #[cfg(feature = "desktop")]
    desktop_attachments: Vec<Value>,
    #[cfg(feature = "desktop")]
    search_cache: std::sync::OnceLock<CachedSearchIndex>,
}

struct AttachmentAccess {
    endpoint: Endpoint,
    authorization: Zeroizing<String>,
    records: Vec<Value>,
    key: VaultKey,
}

impl ConnectedVault {
    #[cfg(feature = "desktop")]
    pub(crate) fn open(
        parameters: Value,
        ciphers: Value,
        folders: Value,
        password: &str,
        origin: &Url,
    ) -> Result<Self, Failure> {
        Self::open_with_key(parameters, ciphers, folders, password, origin).map(|(vault, _)| vault)
    }

    fn open_with_key(
        mut parameters: Value,
        ciphers: Value,
        folders: Value,
        password: &str,
        _origin: &Url,
    ) -> Result<(Self, VaultKey), Failure> {
        parameters["password"] = Value::String(password.to_owned());
        let key = Self::prove(&mut parameters).map_err(|_| Failure::Credentials)?;
        #[cfg(feature = "desktop")]
        let encrypted_records = Some((_origin.clone(), ciphers.clone(), folders.clone()));
        let projection = key.decrypt(ciphers, folders).map_err(|_| Failure::Schema)?;
        Ok((
            Self {
                projection,
                key_settings: parameters,
                local_verifier: None,
                local_context: None,
                attachment_access: None,
                #[cfg(feature = "attachment-write")]
                attachment_writer: None,
                #[cfg(feature = "lifecycle")]
                lifecycle_access: None,
                #[cfg(feature = "edit")]
                edit_access: None,
                #[cfg(feature = "create")]
                create_access: None,
                #[cfg(feature = "desktop")]
                encrypted_records,
                #[cfg(feature = "desktop")]
                desktop_session: None,
                #[cfg(feature = "desktop")]
                desktop_attachments: Vec::new(),
                #[cfg(feature = "desktop")]
                search_cache: std::sync::OnceLock::new(),
            },
            key,
        ))
    }

    pub(crate) fn from_local_parts(
        projection: Value,
        verifier: crate::local_vault::LocalVaultVerifier,
        context: crate::local_vault::LocalVaultContext,
    ) -> Self {
        Self {
            projection,
            key_settings: Value::Null,
            local_verifier: Some(verifier),
            local_context: Some(context),
            attachment_access: None,
            #[cfg(feature = "attachment-write")]
            attachment_writer: None,
            #[cfg(feature = "lifecycle")]
            lifecycle_access: None,
            #[cfg(feature = "edit")]
            edit_access: None,
            #[cfg(feature = "create")]
            create_access: None,
            #[cfg(feature = "desktop")]
            encrypted_records: None,
            #[cfg(feature = "desktop")]
            desktop_session: None,
            #[cfg(feature = "desktop")]
            desktop_attachments: Vec::new(),
            #[cfg(feature = "desktop")]
            search_cache: std::sync::OnceLock::new(),
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn key_settings(&self) -> &Value {
        &self.key_settings
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_folders(&self) -> &[Value] {
        self.projection["folders"]
            .as_array()
            .map_or(&[], Vec::as_slice)
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_matches_filter(&self, index: usize, filter: i32, folder: usize) -> bool {
        if filter == 0 {
            return true;
        }
        let Ok(item) = self.item_at(index) else {
            return false;
        };
        match filter {
            1 => item["favorite"] == Value::Bool(true),
            2 => item["folderId"].is_null(),
            3 => self
                .desktop_folders()
                .get(folder)
                .and_then(|folder| folder["id"].as_str())
                .is_some_and(|id| item["folderId"].as_str() == Some(id)),
            _ => false,
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_matches_type(&self, index: usize, kind: i32) -> bool {
        #[cfg(feature = "lifecycle")]
        let item = self.desktop_lifecycle_item(index);
        #[cfg(not(feature = "lifecycle"))]
        let item = self.item_at(index).ok();
        let Some(item) = item else { return false };
        match kind {
            0 => true,
            1 => item["kind"] == "login",
            2 => item["kind"] == "note",
            3 => item["kind"] == "card",
            4 => item["kind"] == "identity",
            5 => item["kind"] == "sshKey",
            _ => false,
        }
    }

    pub fn create_local(
        vault_path: &Path,
        password: &str,
        keyfile_path: Option<&Path>,
    ) -> Result<Self, Failure> {
        let (projection, verifier, context) =
            crate::local_vault::create_local_vault(vault_path, password, keyfile_path)?;
        Ok(Self::from_local_parts(projection, verifier, context))
    }

    pub fn open_local(
        vault_path: &Path,
        password: &str,
        keyfile_path: Option<&Path>,
    ) -> Result<Self, Failure> {
        let (projection, verifier, context) =
            crate::local_vault::open_local_vault(vault_path, password, keyfile_path)?;
        Ok(Self::from_local_parts(projection, verifier, context))
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_can_import(&self) -> bool {
        self.local_context.is_some() || self.desktop_session.is_some()
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_import_preview(
        &self,
        file_path: &Path,
        format: claviger_native_sdk::claviger_import::ImportFormat,
    ) -> Result<String, Failure> {
        let items = self.items()?;
        let preview =
            crate::local_vault::preview_import_file_against_items(file_path, format, items)?;
        serde_json::to_string(&preview).map_err(|_| Failure::Schema)
    }

    #[cfg(feature = "desktop")]
    pub(crate) async fn desktop_import_commit(
        &self,
        file_path: &Path,
        format: claviger_native_sdk::claviger_import::ImportFormat,
        skip_duplicates: bool,
    ) -> Result<(Self, String), Failure> {
        if let Some(ctx) = self.local_context.as_ref() {
            let (projection, verifier, next_ctx, summary) =
                crate::local_vault::import_file_with_context(ctx, file_path, format, skip_duplicates)?;
            let summary_json = serde_json::to_string(&summary).map_err(|_| Failure::Schema)?;
            return Ok((Self::from_local_parts(projection, verifier, next_ctx), summary_json));
        }
        let session = self.desktop_session.as_ref().ok_or(Failure::Protected)?;
        use claviger_native_sdk::{
            claviger_import::{ImportOptions, MAX_INPUT_BYTES, parse_import},
            import_ffi::{
                encrypt_imported_cipher_with_id, extract_duplicate_keys_from_decrypted_items,
            },
        };
        let meta = fs::metadata(file_path).map_err(|_| Failure::ImportInvalid)?;
        if !meta.is_file() || meta.len() as usize > MAX_INPUT_BYTES {
            return Err(Failure::ImportInvalid);
        }
        let mut raw = Zeroizing::new(Vec::with_capacity((meta.len() as usize).min(1024 * 1024)));
        use std::io::Read as _;
        fs::File::open(file_path)
            .map_err(|_| Failure::ImportInvalid)?
            .take((MAX_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| Failure::ImportInvalid)?;
        if raw.len() > MAX_INPUT_BYTES {
            return Err(Failure::ImportInvalid);
        }
        let existing_keys = self
            .items()
            .map(extract_duplicate_keys_from_decrypted_items)
            .unwrap_or_default();
        let parsed = parse_import(
            &raw,
            &ImportOptions {
                format,
                existing_keys,
            },
        )
        .map_err(|_| Failure::ImportInvalid)?;

        let mut folder_name_to_id: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for f in self.desktop_folders() {
            if let (Some(id), Some(name)) = (f["id"].as_str(), f["name"].as_str()) {
                folder_name_to_id.insert(name.trim().to_lowercase(), id.to_owned());
            }
        }
        let auth = session.tokens.lock().await.access.clone();
        let mut import_folder_id_map: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut folders_added = 0usize;
        for folder in &parsed.folders {
            let key = folder.name.trim().to_lowercase();
            if let Some(existing) = folder_name_to_id.get(&key) {
                import_folder_id_map.insert(folder.id.clone(), existing.clone());
            } else {
                let enc_name = session
                    .vault_key
                    .encrypt_string(&folder.name)
                    .map_err(|_| Failure::Schema)?;
                let resp = session
                    .endpoint
                    .common(
                        session
                            .endpoint
                            .client
                            .post(session.endpoint.url("/api/folders")),
                    )
                    .bearer_auth(auth.as_str())
                    .json(&json!({ "name": enc_name }))
                    .send()
                    .await
                    .map_err(|_| Failure::Network)?;
                let created = read(resp).await?;
                if let Some(new_id) = field(&created, "id")?.as_str() {
                    folder_name_to_id.insert(key, new_id.to_owned());
                    import_folder_id_map.insert(folder.id.clone(), new_id.to_owned());
                    folders_added += 1;
                }
            }
        }
        let mut imported_count = 0usize;
        let mut duplicates_skipped = 0usize;
        for cipher in &parsed.ciphers {
            if cipher.is_duplicate && skip_duplicates {
                duplicates_skipped += 1;
                continue;
            }
            let mapped_folder = cipher
                .folder_id
                .as_deref()
                .and_then(|fid| import_folder_id_map.get(fid).map(String::as_str));
            let enc_cipher = encrypt_imported_cipher_with_id(
                cipher,
                None,
                mapped_folder,
                Some(&session.vault_key),
            )
            .map_err(|_| Failure::Schema)?;
            let resp = session
                .endpoint
                .common(
                    session
                        .endpoint
                        .client
                        .post(session.endpoint.url("/api/ciphers")),
                )
                .bearer_auth(auth.as_str())
                .json(&enc_cipher)
                .send()
                .await
                .map_err(|_| Failure::Network)?;
            if !resp.status().is_success() {
                return Err(if resp.status() == StatusCode::UNAUTHORIZED {
                    Failure::Credentials
                } else {
                    Failure::Network
                });
            }
            imported_count += 1;
        }
        let synced = self.sync_desktop().await?;
        let summary_json = serde_json::to_string(&json!({
            "format": parsed.preview.format,
            "importedCount": imported_count,
            "duplicatesSkipped": duplicates_skipped,
            "foldersAdded": folders_added,
            "skippedCount": parsed.preview.skipped_count,
            "warnings": parsed.preview.warnings,
        }))
        .map_err(|_| Failure::Schema)?;
        Ok((synced, summary_json))
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_search_cached(&self, query: &str) -> Option<Vec<usize>> {
        let items = self.items().ok()?;
        let cached = self.search_cache.get_or_init(|| {
            let id_to_index: std::collections::HashMap<String, usize> = items
                .iter()
                .enumerate()
                .filter_map(|(idx, item)| Some((item["id"].as_str()?.to_owned(), idx)))
                .collect();
            let mut folder_map = std::collections::HashMap::new();
            for f in self.desktop_folders() {
                if let (Some(id), Some(name)) = (f["id"].as_str(), f["name"].as_str()) {
                    folder_map.insert(id, name);
                }
            }
            let raw_items: Vec<claviger_native_sdk::claviger_search::RawVaultItem> = items
                .iter()
                .map(|item| {
                    claviger_native_sdk::search_ffi::raw_vault_item_from_decrypted_json(
                        item,
                        &folder_map,
                        claviger_native_sdk::claviger_search::LifecycleState::Active,
                    )
                })
                .collect();
            let mut index = claviger_native_sdk::claviger_search::SearchIndex::new();
            index.rebuild_raw(&raw_items);
            CachedSearchIndex {
                index: std::sync::Mutex::new(index),
                id_to_index,
            }
        });
        let req = claviger_native_sdk::claviger_search::SearchRequest {
            query: query.to_owned(),
            limit: items.len().max(50),
            ..Default::default()
        };
        let mut guard = cached.index.lock().ok()?;
        let resp = guard.search(&req);
        Some(
            resp.hits
                .iter()
                .filter_map(|hit| cached.id_to_index.get(hit.id.as_str()).copied())
                .collect(),
        )
    }

    #[cfg(feature = "desktop")]
    pub(crate) async fn desktop_folder_create(
        &self,
        name: &str,
        proof: &str,
    ) -> Result<Self, Failure> {
        #[cfg(feature = "lifecycle")]
        self.authorize_mutation(Some(proof))?;
        #[cfg(not(feature = "lifecycle"))]
        let _ = proof;
        if let Some(ctx) = self.local_context.as_ref() {
            let (proj, ver, next, _) = crate::local_vault::local_folder_create(ctx, name)?;
            return Ok(Self::from_local_parts(proj, ver, next));
        }
        let session = self.desktop_session.as_ref().ok_or(Failure::Protected)?;
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(Failure::Input);
        }
        let enc_name = session
            .vault_key
            .encrypt_string(trimmed)
            .map_err(|_| Failure::Schema)?;
        let auth = session.tokens.lock().await.access.clone();
        let resp = session
            .endpoint
            .common(
                session
                    .endpoint
                    .client
                    .post(session.endpoint.url("/api/folders")),
            )
            .bearer_auth(auth.as_str())
            .json(&json!({ "name": enc_name }))
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let _ = read(resp).await?;
        self.sync_desktop().await
    }

    #[cfg(feature = "desktop")]
    pub(crate) async fn desktop_folder_rename(
        &self,
        folder_index: usize,
        name: &str,
        proof: &str,
    ) -> Result<Self, Failure> {
        #[cfg(feature = "lifecycle")]
        self.authorize_mutation(Some(proof))?;
        #[cfg(not(feature = "lifecycle"))]
        let _ = proof;
        let folder_id = self
            .desktop_folders()
            .get(folder_index)
            .and_then(|f| f["id"].as_str())
            .ok_or(Failure::Input)?
            .to_owned();
        if let Some(ctx) = self.local_context.as_ref() {
            let (proj, ver, next) =
                crate::local_vault::local_folder_rename(ctx, &folder_id, name)?;
            return Ok(Self::from_local_parts(proj, ver, next));
        }
        let session = self.desktop_session.as_ref().ok_or(Failure::Protected)?;
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(Failure::Input);
        }
        let enc_name = session
            .vault_key
            .encrypt_string(trimmed)
            .map_err(|_| Failure::Schema)?;
        let auth = session.tokens.lock().await.access.clone();
        let route = format!("/api/folders/{folder_id}");
        let resp = session
            .endpoint
            .common(session.endpoint.client.put(session.endpoint.url(&route)))
            .bearer_auth(auth.as_str())
            .json(&json!({ "name": enc_name }))
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let _ = read(resp).await?;
        self.sync_desktop().await
    }

    #[cfg(feature = "desktop")]
    pub(crate) async fn desktop_folder_delete(
        &self,
        folder_index: usize,
        proof: &str,
    ) -> Result<Self, Failure> {
        #[cfg(feature = "lifecycle")]
        self.authorize_mutation(Some(proof))?;
        #[cfg(not(feature = "lifecycle"))]
        let _ = proof;
        let folder_id = self
            .desktop_folders()
            .get(folder_index)
            .and_then(|f| f["id"].as_str())
            .ok_or(Failure::Input)?
            .to_owned();
        if let Some(ctx) = self.local_context.as_ref() {
            let (proj, ver, next) = crate::local_vault::local_folder_delete(ctx, &folder_id)?;
            return Ok(Self::from_local_parts(proj, ver, next));
        }
        let session = self.desktop_session.as_ref().ok_or(Failure::Protected)?;
        let auth = session.tokens.lock().await.access.clone();
        let route = format!("/api/folders/{folder_id}");
        let resp = session
            .endpoint
            .common(session.endpoint.client.delete(session.endpoint.url(&route)))
            .bearer_auth(auth.as_str())
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        if !resp.status().is_success() {
            return Err(if resp.status() == StatusCode::UNAUTHORIZED {
                Failure::Credentials
            } else {
                Failure::Network
            });
        }
        self.sync_desktop().await
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_export_vault(
        &self,
        format: i32,
        dest: &Path,
        password: &str,
    ) -> Result<(), Failure> {
        if password.is_empty() {
            return Err(Failure::Protected);
        }
        if let Some(verifier) = self.local_verifier.as_ref() {
            if !verifier.verify_password(password) {
                return Err(Failure::Protected);
            }
        } else {
            let mut parameters = self.key_settings.clone();
            parameters["password"] = Value::String(password.to_owned());
            Self::prove(&mut parameters)
                .map(drop)
                .map_err(|_| Failure::Protected)?;
        }
        match format {
            1 => crate::local_vault::export_encrypted_claviger(
                self.local_context.as_ref(),
                &self.projection,
                password,
                dest,
            ),
            2 => crate::local_vault::export_decrypted_json(&self.projection, dest),
            _ => Err(Failure::Input),
        }
    }

    fn prove(parameters: &mut Value) -> Result<VaultKey, &'static str> {
        let proof = VaultKey::open(parameters);
        if let Some(Value::String(mut secret)) = parameters
            .as_object_mut()
            .and_then(|object| object.remove("password"))
        {
            secret.zeroize();
        }
        proof
    }
    pub fn list(&self) -> Result<Value, Failure> {
        let items = self.items()?;
        Ok(Value::Array(
            items
                .iter()
                .map(|item| {
                    json!({
                        "id":item["id"], "name":item["name"], "type":item["kind"]
                    })
                })
                .collect(),
        ))
    }

    pub fn search(&self, query: &str) -> Result<Value, Failure> {
        let items = self.items()?;
        let mut folder_map = std::collections::HashMap::new();
        if let Some(folders) = self.projection["folders"].as_array() {
            for f in folders {
                if let (Some(id), Some(name)) = (f["id"].as_str(), f["name"].as_str()) {
                    folder_map.insert(id, name);
                }
            }
        }
        let mut raw_items = Vec::with_capacity(items.len());
        for item in items {
            raw_items.push(
                claviger_native_sdk::search_ffi::raw_vault_item_from_decrypted_json(
                    item,
                    &folder_map,
                    claviger_native_sdk::claviger_search::LifecycleState::Active,
                ),
            );
        }
        let mut index = claviger_native_sdk::claviger_search::SearchIndex::new();
        index.rebuild_raw(&raw_items);
        let req = claviger_native_sdk::claviger_search::SearchRequest {
            query: query.to_owned(),
            limit: 50,
            ..Default::default()
        };
        let resp = index.search(&req);
        let hits: Vec<Value> = resp
            .hits
            .iter()
            .filter_map(|hit| {
                let item = items
                    .iter()
                    .find(|i| i["id"].as_str() == Some(hit.id.as_str()))?;
                Some(json!({
                    "id": hit.id,
                    "name": item["name"],
                    "type": item["kind"],
                    "score": hit.score,
                    "matchReason": hit.match_reason.as_ref().map(|r| json!({
                        "field": r.field,
                        "snippet": r.snippet,
                        "redacted": r.redacted,
                    })),
                }))
            })
            .collect();
        index.clear_and_zeroize();
        Ok(json!({
            "hits": hits,
            "buckets": resp.buckets,
            "didYouMean": resp.did_you_mean,
        }))
    }

    pub fn health(&self) -> Result<Value, Failure> {
        Ok(claviger_native_sdk::password_health(self.items()?))
    }

    /// Loads all personal non-reprompt SSH keys (`kind == "sshKey"`) from the unlocked vault
    /// into zeroizing [`SshSigningKey`] instances for `claviger-cli ssh-agent`.
    pub fn ssh_signing_keys(
        &self,
    ) -> Result<Vec<claviger_native_sdk::claviger_ssh_agent::SshSigningKey>, Failure> {
        let mut keys = Vec::new();
        for item in self.items()? {
            if item["kind"] != "sshKey" || item["reprompt"] != Value::Bool(false) {
                continue;
            }
            let Some(priv_pem) = item["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|f| f["id"] == "privateKey")
                .and_then(|f| f["value"].as_str())
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            if let Ok(mut parsed) =
                claviger_native_sdk::claviger_ssh_agent::parse_openssh_private_key(priv_pem)
            {
                if parsed.comment.is_empty() {
                    if let Some(name) = item["name"].as_str() {
                        parsed.comment = name.to_owned();
                    }
                }
                keys.push(parsed);
            }
        }
        Ok(keys)
    }

    pub fn health_watchtower(&self, now_epoch_secs: i64) -> Result<Value, Failure> {
        Ok(claviger_native_sdk::watchtower_audit(
            self.items()?,
            now_epoch_secs,
        ))
    }

    /// Opt-in HIBP k-anonymity breach check (`--check-breaches`).
    /// Computes SHA-1 locally and transmits ONLY the 5-char uppercase prefix to
    /// `https://api.pwnedpasswords.com/range/<PREFIX>` with `Add-Padding: true`.
    pub async fn check_hibp_breaches(&self) -> Result<Vec<Value>, Failure> {
        use std::collections::HashMap;
        let items = self.items()?;
        let mut by_prefix: HashMap<String, Vec<(&str, &str, String)>> = HashMap::new();
        for item in items {
            if item["kind"] != "login"
                || item["reprompt"] != false
                || !item["organizationId"].is_null()
                || !(item["collectionIds"].is_null()
                    || item["collectionIds"].as_array().is_some_and(Vec::is_empty))
            {
                continue;
            }
            let (Some(id), Some(name)) = (item["id"].as_str(), item["name"].as_str()) else {
                continue;
            };
            let Some(pw) = item["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|f| f["id"] == "password")
                .and_then(|f| f["value"].as_str())
                .filter(|p| !p.is_empty())
            else {
                continue;
            };
            let (prefix, suffix) = claviger_native_sdk::hibp_sha1_prefix_suffix(pw);
            by_prefix.entry(prefix).or_default().push((id, name, suffix));
        }

        if by_prefix.is_empty() {
            return Ok(Vec::new());
        }

        let tls = ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Network)?
        .with_platform_verifier()
        .map_err(|_| Failure::Network)?;
        let http = Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .user_agent("claviger-cli")
            .build()
            .map_err(|_| Failure::Network)?;

        let mut breached = Vec::new();
        for (prefix, entries) in by_prefix {
            let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
            let resp = http
                .get(&url)
                .header("Add-Padding", "true")
                .send()
                .await
                .map_err(|_| Failure::Network)?;
            if !resp.status().is_success() {
                return Err(Failure::Network);
            }
            let body = resp.text().await.map_err(|_| Failure::Network)?;
            for (id, name, suffix) in entries {
                if let Some(count) = claviger_native_sdk::hibp_match_range_response(&suffix, &body) {
                    breached.push(json!({
                        "id": id,
                        "name": name,
                        "breachCount": count,
                    }));
                }
            }
        }
        Ok(breached)
    }

    pub fn attachments(&self, id: Uuid) -> Result<Value, Failure> {
        let item = by_id(self.items()?, id).ok_or(Failure::Schema)?;
        let protected = item["reprompt"] != Value::Bool(false);
        let entries = item["attachments"].as_array().ok_or(Failure::Schema)?;
        Ok(Value::Array(
            entries
                .iter()
                .map(|attachment| {
                    json!({
                        "id":attachment["id"],
                        "name":if protected { Value::Null } else { attachment["name"].clone() },
                        "encryptedSize":attachment["encryptedSize"],
                    })
                })
                .collect(),
        ))
    }

    pub fn totp(&self, id: Uuid, timestamp: i64) -> Result<Value, Failure> {
        self.totp_with_proof(id, timestamp, None)
    }

    pub fn totp_with_proof(
        &self,
        id: Uuid,
        timestamp: i64,
        proof: Option<&str>,
    ) -> Result<Value, Failure> {
        let item = by_id(self.items()?, id).ok_or(Failure::Schema)?;
        self.authorize(item, proof)?;
        totp_at(item["totp"].as_str().ok_or(Failure::Schema)?, timestamp)
            .map_err(|_| Failure::Schema)
    }

    pub fn get_item(
        &self,
        query: &str,
        field_name: Option<&str>,
        timestamp: i64,
        proof: Option<&str>,
    ) -> Result<Zeroizing<String>, Failure> {
        let item = find_item(self.items()?, query)?;
        self.authorize(item, proof)?;
        match field_name {
            Some(name) => extract_item_field(item, name, timestamp),
            None => Ok(Zeroizing::new(project_item_json(item, timestamp)?.to_string())),
        }
    }

    pub fn read_secret(
        &self,
        reference: &str,
        timestamp: i64,
        proof: Option<&str>,
    ) -> Result<Zeroizing<String>, Failure> {
        let parsed = parse_secret_ref(reference).ok_or(Failure::Input)?;
        self.get_item(&parsed.item, Some(&parsed.field), timestamp, proof)
    }

    pub(crate) fn items(&self) -> Result<&[Value], Failure> {
        self.projection["items"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or(Failure::Schema)
    }

    fn authorize(&self, item: &Value, password: Option<&str>) -> Result<(), Failure> {
        if item["reprompt"] == Value::Bool(false) {
            return Ok(());
        }
        let password = password.ok_or(Failure::Protected)?;
        if let Some(ref verifier) = self.local_verifier {
            return if verifier.verify_password(password) {
                Ok(())
            } else {
                Err(Failure::Protected)
            };
        }
        let mut input = self.key_settings.clone();
        input["password"] = Value::String(password.to_owned());
        Self::prove(&mut input)
            .map(drop)
            .map_err(|_| Failure::Protected)
    }
}

#[cfg(feature = "desktop")]
impl ConnectedVault {
    pub async fn sync_desktop(&self) -> Result<Self, Failure> {
        if let Some(ctx) = self.local_context.as_ref() {
            let (projection, verifier, next_ctx) = crate::local_vault::reload_local_vault(ctx)?;
            return Ok(Self::from_local_parts(projection, verifier, next_ctx));
        }
        let session = self.desktop_session.as_ref().ok_or(Failure::Input)?;
        let data = session.sync().await?;
        let profile = SyncProfile::read(&data, &session.email).map_err(|_| Failure::Credentials)?;
        if profile.user_id != session.user_id
            || profile.stamp != session.stamp
            || Some(profile.key) != self.key_settings["wrappedKey"].as_str()
        {
            return Err(Failure::Credentials);
        }
        #[cfg(feature = "lifecycle")]
        if lifecycle::key_id(&data)? != session.user_key_id {
            return Err(Failure::Credentials);
        }
        check_policies(&data).map_err(|_| Failure::Credentials)?;
        let records = sync_records(&data)?;
        let attachments = attachment_records(records, &SignInScope::Desktop)?;
        let ciphers = Value::Array(records.to_vec());
        let folders = field(&data, "folders")?.clone();
        let projection = session
            .vault_key
            .decrypt(ciphers.clone(), folders.clone())
            .map_err(|_| Failure::Schema)?;
        Ok(Self {
            projection,
            key_settings: self.key_settings.clone(),
            local_verifier: None,
            local_context: None,
            attachment_access: None,
            #[cfg(feature = "attachment-write")]
            attachment_writer: None,
            #[cfg(feature = "lifecycle")]
            lifecycle_access: None,
            #[cfg(feature = "edit")]
            edit_access: None,
            #[cfg(feature = "create")]
            create_access: None,
            encrypted_records: Some((session.endpoint.origin.clone(), ciphers, folders)),
            desktop_session: Some(session.clone()),
            desktop_attachments: attachments,
            search_cache: std::sync::OnceLock::new(),
        })
    }

    pub fn count(&self) -> usize {
        self.items().map(<[Value]>::len).unwrap_or(0)
    }

    pub fn title(&self, index: usize) -> Result<&str, Failure> {
        self.item_at(index)?["name"].as_str().ok_or(Failure::Schema)
    }

    pub fn describe(&self, index: usize, password: Option<&str>) -> Result<String, Failure> {
        let item = self.item_at(index)?;
        let show_values = match password {
            None => false,
            Some(password) => {
                self.authorize(item, Some(password))?;
                true
            }
        };
        let protected = item["reprompt"] != Value::Bool(false);
        let items = item["fields"].as_array().ok_or(Failure::Schema)?;
        let mut text = String::new();
        #[cfg(all(feature = "desktop", feature = "edit"))]
        {
            let folder_name = item["folderId"].as_str().and_then(|id| {
                self.desktop_folders()
                    .iter()
                    .find(|folder| folder["id"].as_str() == Some(id))
                    .and_then(|folder| folder["name"].as_str())
            });
            text.push_str("Folder: ");
            text.push_str(folder_name.unwrap_or("No folder"));
            text.push_str(if item["favorite"] == Value::Bool(true) {
                "\r\nFavorite: Yes\r\n\r\n"
            } else {
                "\r\nFavorite: No\r\n\r\n"
            });
        }
        for field in items {
            let label = field["label"].as_str().ok_or(Failure::Schema)?;
            let value = if show_values || (!protected && field["secret"] == Value::Bool(false)) {
                field["value"].as_str().ok_or(Failure::Schema)?
            } else if protected {
                "Master password required"
            } else {
                "Hidden"
            };
            text.push_str(label);
            text.push_str(": ");
            text.push_str(value);
            text.push_str("\r\n");
        }
        if text.is_empty() {
            text.push_str("No details available.");
        }
        Ok(text)
    }

    pub fn desktop_totp(
        &self,
        index: usize,
        timestamp: i64,
        password: &str,
    ) -> Result<String, Failure> {
        let item = self.item_at(index)?;
        self.authorize(item, Some(password))?;
        let code = totp_at(item["totp"].as_str().ok_or(Failure::Schema)?, timestamp)
            .map_err(|_| Failure::Schema)?;
        Ok(code["code"].as_str().ok_or(Failure::Schema)?.to_owned())
    }

    pub(crate) fn desktop_attachments(&self, index: usize) -> Result<&[Value], Failure> {
        let item = self.item_at(index)?;
        if self.desktop_session.is_none() {
            return Ok(&[]);
        }
        item["attachments"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or(Failure::Schema)
    }

    pub(crate) fn desktop_attachment_name(
        &self,
        index: usize,
        attachment: usize,
    ) -> Result<String, Failure> {
        let record = self
            .desktop_attachments(index)?
            .get(attachment)
            .ok_or(Failure::Input)?;
        if self.item_at(index)?["reprompt"] != Value::Bool(false) {
            return Ok(format!("Protected attachment {}", attachment + 1));
        }
        Ok(record["name"].as_str().ok_or(Failure::Schema)?.to_owned())
    }

    pub(crate) async fn desktop_download(
        &self,
        index: usize,
        attachment: usize,
        proof: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let record = self
            .desktop_attachments(index)?
            .get(attachment)
            .ok_or(Failure::Input)?;
        let id = record["id"].as_str().ok_or(Failure::Schema)?;
        let item = self.item_at(index)?["id"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(Failure::Schema)?;
        self.download_attachment(item, id, proof).await
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_item_at(&self, index: usize) -> Result<&Value, Failure> {
        self.item_at(index)
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_authorize_item(
        &self,
        item: &Value,
        password: Option<&str>,
    ) -> Result<(), Failure> {
        self.authorize(item, password)
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_primary_uri(&self, index: usize) -> Option<String> {
        let item = self.item_at(index).ok()?;
        if let Some(uris) = item["credentialURIs"].as_array() {
            for entry in uris {
                if let Some(u) = entry["uri"].as_str().map(str::trim)
                    && !u.is_empty()
                {
                    return Some(u.to_owned());
                }
            }
        }
        if let Some(fields) = item["fields"].as_array() {
            for entry in fields {
                if entry["id"]
                    .as_str()
                    .is_some_and(|id| id == "uri-0" || id.starts_with("uri-"))
                    && let Some(u) = entry["value"].as_str().map(str::trim)
                    && !u.is_empty()
                {
                    return Some(u.to_owned());
                }
            }
        }
        None
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn desktop_add_local_passkey(
        &self,
        item_id: &str,
        record: &crate::local_vault::PasskeyRecordPlain,
    ) -> Result<Self, Failure> {
        let ctx = self.local_context.as_ref().ok_or(Failure::Protected)?;
        let (proj, ver, next) = crate::local_vault::local_add_passkey(ctx, item_id, record)?;
        Ok(Self::from_local_parts(proj, ver, next))
    }

    fn item_at(&self, index: usize) -> Result<&Value, Failure> {
        self.items()?.get(index).ok_or(Failure::Schema)
    }
}

impl Drop for ConnectedVault {
    fn drop(&mut self) {
        for item in self.projection["items"]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            if let Some(object) = item.as_object_mut() {
                if let Some(Value::String(mut secret)) = object.remove("totp") {
                    zeroize::Zeroize::zeroize(&mut secret);
                }
                if let Some(Value::Array(fields)) = object.remove("fields") {
                    for mut field in fields {
                        if let Some(Value::String(mut value)) =
                            field.as_object_mut().and_then(|f| f.remove("value"))
                        {
                            zeroize::Zeroize::zeroize(&mut value);
                        }
                    }
                }
                if let Some(Value::Array(mut attachments)) = object.remove("attachments") {
                    for attachment in &mut attachments {
                        if let Some(Value::String(name)) = attachment.get_mut("name") {
                            name.zeroize();
                        }
                    }
                }
                if let Some(Value::Array(history)) = object.remove("passwordHistory") {
                    for mut entry in history {
                        if let Some(Value::String(mut pw)) =
                            entry.as_object_mut().and_then(|e| e.remove("password"))
                        {
                            zeroize::Zeroize::zeroize(&mut pw);
                        }
                    }
                }
                if let Some(Value::Array(passkeys)) = object.remove("fido2Credentials") {
                    for mut pk in passkeys {
                        if let Some(pk_obj) = pk.as_object_mut() {
                            for secret_key in ["keyValue", "userHandle"] {
                                if let Some(Value::String(mut secret)) = pk_obj.remove(secret_key) {
                                    zeroize::Zeroize::zeroize(&mut secret);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    pub item: String,
    pub field: String,
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let value = u8::from_str_radix(hex, 16).ok()?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn parse_secret_ref(input: &str) -> Option<SecretRef> {
    let rest = input.strip_prefix("claviger://")?;
    let (raw_item, raw_field) = rest.split_once('/')?;
    if raw_item.is_empty() || raw_field.is_empty() || raw_field.contains('/') {
        return None;
    }
    let item = percent_decode(raw_item)?;
    let field = percent_decode(raw_field)?;
    if item.trim().is_empty() || field.trim().is_empty() {
        return None;
    }
    Some(SecretRef { item, field })
}

pub fn find_item<'a>(items: &'a [Value], query: &str) -> Result<&'a Value, Failure> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(Failure::Input);
    }
    if let Ok(id) = Uuid::parse_str(trimmed)
        && let Some(item) = by_id(items, id)
    {
        return Ok(item);
    }
    let mut exact = items
        .iter()
        .filter(|item| item["name"].as_str() == Some(trimmed));
    if let Some(first) = exact.next() {
        if exact.next().is_some() {
            return Err(Failure::Schema);
        }
        return Ok(first);
    }
    let mut insensitive = items.iter().filter(|item| {
        item["name"]
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(trimmed))
    });
    let first = insensitive.next().ok_or(Failure::Schema)?;
    if insensitive.next().is_some() {
        return Err(Failure::Schema);
    }
    Ok(first)
}

pub fn project_passkey_summaries(item: &Value) -> Vec<Value> {
    let Some(creds) = item["fido2Credentials"].as_array() else {
        return Vec::new();
    };
    creds
        .iter()
        .filter_map(|pk| {
            let obj = pk.as_object()?;
            let mut summary = serde_json::Map::new();
            for key in [
                "credentialId",
                "rpId",
                "rpName",
                "userName",
                "userDisplayName",
                "discoverable",
                "creationDate",
            ] {
                if let Some(value) = obj.get(key)
                    && !value.is_null()
                {
                    summary.insert(key.to_owned(), value.clone());
                }
            }
            if summary.is_empty() {
                None
            } else {
                Some(Value::Object(summary))
            }
        })
        .collect()
}

pub fn extract_item_field(
    item: &Value,
    field_name: &str,
    timestamp: i64,
) -> Result<Zeroizing<String>, Failure> {
    let target = field_name.trim();
    if target.is_empty() {
        return Err(Failure::Input);
    }
    if target.eq_ignore_ascii_case("passkeys") {
        let summaries = project_passkey_summaries(item);
        let encoded = serde_json::to_string(&summaries).map_err(|_| Failure::Schema)?;
        return Ok(Zeroizing::new(encoded));
    }
    if target.eq_ignore_ascii_case("totp") {
        let seed = item["totp"].as_str().ok_or(Failure::Schema)?;
        let code = totp_at(seed, timestamp).map_err(|_| Failure::Schema)?;
        return Ok(Zeroizing::new(
            code["code"].as_str().ok_or(Failure::Schema)?.to_owned(),
        ));
    }
    let fields = item["fields"].as_array().ok_or(Failure::Schema)?;
    if target.eq_ignore_ascii_case("uri")
        && let Some(found) = fields.iter().find(|entry| {
            entry["id"]
                .as_str()
                .is_some_and(|id| id == "uri-0" || id.starts_with("uri-"))
        })
    {
        return Ok(Zeroizing::new(
            found["value"].as_str().ok_or(Failure::Schema)?.to_owned(),
        ));
    }
    if let Some(found) = fields.iter().find(|entry| {
        entry["id"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(target))
    }) {
        return Ok(Zeroizing::new(
            found["value"].as_str().ok_or(Failure::Schema)?.to_owned(),
        ));
    }
    if let Some(found) = fields.iter().find(|entry| {
        entry["label"]
            .as_str()
            .is_some_and(|label| label.eq_ignore_ascii_case(target))
    }) {
        return Ok(Zeroizing::new(
            found["value"].as_str().ok_or(Failure::Schema)?.to_owned(),
        ));
    }
    Err(Failure::Schema)
}

pub fn project_item_json(item: &Value, timestamp: i64) -> Result<Value, Failure> {
    let fields = item["fields"].as_array().ok_or(Failure::Schema)?;
    let mut map = serde_json::Map::new();
    for entry in fields {
        let id = entry["id"].as_str().ok_or(Failure::Schema)?;
        let value = entry["value"].as_str().ok_or(Failure::Schema)?;
        let key = if id == "uri-0" && !map.contains_key("uri") {
            "uri"
        } else if id.starts_with("field-") {
            let label = entry["label"].as_str().unwrap_or(id);
            if matches!(label, "id" | "name" | "username" | "password" | "totp" | "notes" | "uris" | "uri") {
                id
            } else {
                label
            }
        } else {
            id
        };
        map.insert(key.to_owned(), Value::String(value.to_owned()));
    }
    if let Some(seed) = item["totp"].as_str().filter(|s| !s.is_empty())
        && let Ok(code) = totp_at(seed, timestamp)
        && let Some(value) = code["code"].as_str()
    {
        map.insert("totp".to_owned(), Value::String(value.to_owned()));
    }
    let passkeys = project_passkey_summaries(item);
    let mut root = json!({
        "id": item["id"],
        "name": item["name"],
        "type": item["kind"],
        "fields": Value::Object(map),
    });
    if !passkeys.is_empty() {
        root["passkeys"] = Value::Array(passkeys);
    }
    Ok(root)
}

pub fn parse_env_file(contents: &str) -> Result<Vec<(String, String)>, Failure> {
    let mut entries = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let (key, raw_value) = line.split_once('=').ok_or(Failure::Input)?;
        let key = key.trim();
        if key.is_empty() {
            return Err(Failure::Input);
        }
        let value = raw_value.trim();
        let unquoted = if (value.starts_with('"') && value.ends_with('"') && value.len() >= 2)
            || (value.starts_with('\'') && value.ends_with('\'') && value.len() >= 2)
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        entries.push((key.to_owned(), unquoted.to_owned()));
    }
    Ok(entries)
}

pub fn resolve_env_entries<F>(
    entries: Vec<(String, String)>,
    mut resolver: F,
) -> Result<Vec<(String, Zeroizing<String>)>, Failure>
where
    F: FnMut(&SecretRef) -> Result<Zeroizing<String>, Failure>,
{
    let mut resolved = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        if let Some(secret_ref) = parse_secret_ref(&value) {
            let secret = resolver(&secret_ref)?;
            resolved.push((key, secret));
        } else {
            resolved.push((key, Zeroizing::new(value)));
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_items() -> Vec<Value> {
        vec![
            json!({
                "id": "11111111-1111-4111-8111-111111111111",
                "name": "GitHub",
                "kind": "login",
                "reprompt": false,
                "fields": [
                    {"id": "username", "label": "Username", "value": "octocat", "secret": false},
                    {"id": "password", "label": "Password", "value": "s3cr3t-gh", "secret": true},
                    {"id": "uri-0", "label": "Website", "value": "https://github.com", "secret": false},
                    {"id": "notes", "label": "Notes", "value": "personal account", "secret": true},
                    {"id": "field-0", "label": "API Token", "value": "ghp_12345", "secret": true}
                ]
            }),
            json!({
                "id": "22222222-2222-4222-8222-222222222222",
                "name": "Prod DB",
                "kind": "login",
                "reprompt": false,
                "fields": [
                    {"id": "username", "label": "Username", "value": "postgres", "secret": false},
                    {"id": "password", "label": "Password", "value": "db-pass-99", "secret": true}
                ]
            }),
        ]
    }

    #[test]
    fn parse_secret_ref_valid_and_invalid() {
        assert_eq!(
            parse_secret_ref("claviger://GitHub/password"),
            Some(SecretRef {
                item: "GitHub".to_owned(),
                field: "password".to_owned(),
            })
        );
        assert_eq!(
            parse_secret_ref("claviger://Prod%20DB/username"),
            Some(SecretRef {
                item: "Prod DB".to_owned(),
                field: "username".to_owned(),
            })
        );
        assert_eq!(
            parse_secret_ref("claviger://11111111-1111-4111-8111-111111111111/notes"),
            Some(SecretRef {
                item: "11111111-1111-4111-8111-111111111111".to_owned(),
                field: "notes".to_owned(),
            })
        );
        assert_eq!(parse_secret_ref("op://GitHub/password"), None);
        assert_eq!(parse_secret_ref("claviger://GitHub"), None);
        assert_eq!(parse_secret_ref("claviger://GitHub/"), None);
        assert_eq!(parse_secret_ref("claviger:///password"), None);
        assert_eq!(parse_secret_ref("claviger://GitHub/a/b"), None);
    }

    #[test]
    fn find_item_by_uuid_and_name_case_insensitive() {
        let items = sample_items();
        let by_uuid = find_item(&items, "11111111-1111-4111-8111-111111111111").unwrap();
        assert_eq!(by_uuid["name"], "GitHub");

        let by_exact = find_item(&items, "GitHub").unwrap();
        assert_eq!(by_exact["id"], "11111111-1111-4111-8111-111111111111");

        let by_ci = find_item(&items, "github").unwrap();
        assert_eq!(by_ci["id"], "11111111-1111-4111-8111-111111111111");

        assert!(find_item(&items, "nonexistent").is_err());
    }

    #[test]
    fn extract_fields_and_project_json() {
        let items = sample_items();
        let gh = find_item(&items, "github").unwrap();
        assert_eq!(
            extract_item_field(gh, "username", 0).unwrap().as_str(),
            "octocat"
        );
        assert_eq!(
            extract_item_field(gh, "PASSWORD", 0).unwrap().as_str(),
            "s3cr3t-gh"
        );
        assert_eq!(
            extract_item_field(gh, "uri", 0).unwrap().as_str(),
            "https://github.com"
        );
        assert_eq!(
            extract_item_field(gh, "notes", 0).unwrap().as_str(),
            "personal account"
        );
        assert_eq!(
            extract_item_field(gh, "api token", 0).unwrap().as_str(),
            "ghp_12345"
        );
        let projected = project_item_json(gh, 0).unwrap();
        assert_eq!(projected["name"], "GitHub");
        assert_eq!(projected["fields"]["username"], "octocat");
        assert_eq!(projected["fields"]["uri"], "https://github.com");
        assert_eq!(projected["fields"]["API Token"], "ghp_12345");
    }

    #[test]
    fn run_env_file_and_substitution() {
        let items = sample_items();
        let env_text = r#"
            # comment line
            PLAIN_VAR=hello
            export GH_PASS="claviger://github/password"
            DB_USER='claviger://Prod%20DB/username'
        "#;
        let parsed = parse_env_file(env_text).unwrap();
        let resolved = resolve_env_entries(parsed, |secret_ref| {
            let item = find_item(&items, &secret_ref.item)?;
            extract_item_field(item, &secret_ref.field, 0)
        })
        .unwrap();

        assert_eq!(resolved.len(), 3);
        assert_eq!(resolved[0].0, "PLAIN_VAR");
        assert_eq!(resolved[0].1.as_str(), "hello");
        assert_eq!(resolved[1].0, "GH_PASS");
        assert_eq!(resolved[1].1.as_str(), "s3cr3t-gh");
        assert_eq!(resolved[2].0, "DB_USER");
        assert_eq!(resolved[2].1.as_str(), "postgres");
    }

    #[test]
    fn passkey_summaries_are_secret_free_in_cli_projection_and_field_extract() {
        let item_with_passkey = json!({
            "id": "33333333-3333-4333-8333-333333333333",
            "name": "GitHub Passkey",
            "kind": "login",
            "fields": [
                {"id": "username", "label": "Username", "value": "octocat", "secret": false},
                {"id": "uri-0", "label": "Website", "value": "https://github.com", "secret": false}
            ],
            "fido2Credentials": [
                {
                    "credentialId": "cred-abc-123",
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": "SUPER_SECRET_PKCS8_PRIVATE_KEY_DO_NOT_LEAK",
                    "rpId": "github.com",
                    "rpName": "GitHub",
                    "userHandle": "SECRET_USER_HANDLE_BYTES",
                    "userName": "octocat",
                    "userDisplayName": "The Octocat",
                    "counter": "0",
                    "discoverable": "true",
                    "creationDate": "2026-12-19T05:00:00.000Z"
                }
            ]
        });

        let summaries = project_passkey_summaries(&item_with_passkey);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0]["credentialId"], "cred-abc-123");
        assert_eq!(summaries[0]["rpId"], "github.com");
        assert_eq!(summaries[0]["rpName"], "GitHub");
        assert_eq!(summaries[0]["userName"], "octocat");
        assert_eq!(summaries[0]["userDisplayName"], "The Octocat");
        assert_eq!(summaries[0]["discoverable"], "true");
        assert_eq!(summaries[0]["creationDate"], "2026-12-19T05:00:00.000Z");

        let projected = project_item_json(&item_with_passkey, 0).unwrap();
        let projected_str = projected.to_string();
        assert!(!projected_str.contains("keyValue"));
        assert!(!projected_str.contains("userHandle"));
        assert!(!projected_str.contains("SUPER_SECRET_PKCS8_PRIVATE_KEY_DO_NOT_LEAK"));
        assert!(!projected_str.contains("SECRET_USER_HANDLE_BYTES"));
        assert_eq!(projected["passkeys"].as_array().unwrap().len(), 1);
        assert_eq!(projected["passkeys"][0]["rpId"], "github.com");

        let field_out = extract_item_field(&item_with_passkey, "passkeys", 0).unwrap();
        assert!(!field_out.contains("keyValue"));
        assert!(!field_out.contains("userHandle"));
        assert!(!field_out.contains("SUPER_SECRET_PKCS8_PRIVATE_KEY_DO_NOT_LEAK"));
        assert!(!field_out.contains("SECRET_USER_HANDLE_BYTES"));
        let parsed: Value = serde_json::from_str(field_out.as_str()).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 1);
        assert_eq!(parsed[0]["credentialId"], "cred-abc-123");

        // Item without passkeys omits "passkeys" key from project_item_json.
        let items = sample_items();
        let gh = find_item(&items, "github").unwrap();
        let projected_no_pk = project_item_json(gh, 0).unwrap();
        assert!(projected_no_pk.get("passkeys").is_none());
    }
}
