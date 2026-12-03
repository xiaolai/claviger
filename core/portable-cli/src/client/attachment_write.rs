use std::{fs, io::Read, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::multipart::{Form, Part};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use super::{
    ConnectedVault, Endpoint, Failure, MAX_ATTACHMENT, StatusCode, Uuid, Value, VaultKey,
    Zeroizing, attachment_body, field, valid_attachment_id, valid_revision,
};

const FORMAT: &str = "org.claviger.cli.attachment.v1";
pub const MAX_ATTACHMENT_PLAN: u64 = 32 * 1024 * 1024;
const MAX_SNAPSHOT: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum AttachmentDraft<'a> {
    Upload(&'a Path),
    Remove(&'a str),
}

#[cfg(feature = "desktop")]
pub(crate) enum DesktopAttachmentDraft<'a> {
    Upload(&'a Path),
    Remove(usize),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    revision: String,
    encrypted_by_key_id: Option<String>,
    operation: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields, rename_all = "camelCase")]
enum Change {
    Upload {
        name: String,
        key: String,
        ciphertext: String,
    },
    Remove {
        id: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    format: String,
    origin: String,
    account: Uuid,
    item: Uuid,
    request: Request,
    change: Change,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadMetadata<'a> {
    request: &'a Request,
    file_name: &'a str,
    key: &'a str,
    sha256: String,
}

pub(super) struct Access {
    endpoint: Endpoint,
    authorization: Zeroizing<String>,
    key: VaultKey,
    account: Uuid,
    key_id: Option<String>,
    original: Option<Value>,
}

impl Access {
    pub(super) fn new(
        endpoint: Endpoint,
        authorization: Zeroizing<String>,
        key: VaultKey,
        account: Uuid,
        key_id: Option<String>,
        original: Option<Value>,
    ) -> Self {
        Self {
            endpoint,
            authorization,
            key,
            account,
            key_id,
            original,
        }
    }

    fn route(item: Uuid) -> String {
        format!("/api/ciphers/{item}/claviger-attachments-v1")
    }

    async fn prepare(&self, item: Uuid, draft: AttachmentDraft<'_>) -> Result<String, Failure> {
        let original = self
            .original
            .as_ref()
            .ok_or(Failure::AttachmentWriteUnavailable)?;
        if !eligible(original, item)? {
            return Err(Failure::AttachmentWriteUnavailable);
        }
        let response = self
            .endpoint
            .common(
                self.endpoint
                    .client
                    .get(self.endpoint.url(&Self::route(item))),
            )
            .bearer_auth(self.authorization.as_str())
            .send()
            .await
            .map_err(|_| Failure::Network)?;
        let snapshot = reply(response).await?;
        let current = field(&snapshot, "cipher")?;
        let revision = self.check_snapshot(&snapshot, current, item)?;
        if field(current, "key")? != field(original, "key")? {
            return Err(Failure::AttachmentWriteConflict);
        }
        let change = match draft {
            AttachmentDraft::Upload(path) => {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or(Failure::AttachmentSource)?;
                let contents = source_file(path)?;
                let sealed = self
                    .key
                    .seal_attachment(current, name, &contents)
                    .map_err(|_| Failure::AttachmentSource)?;
                Change::Upload {
                    name: sealed.encrypted_name,
                    key: sealed.wrapped_key,
                    ciphertext: STANDARD.encode(sealed.ciphertext),
                }
            }
            AttachmentDraft::Remove(id) => {
                if !valid_attachment_id(id) || find_attachment(current, id)?.is_none() {
                    return Err(Failure::AttachmentWriteUnavailable);
                }
                Change::Remove { id: id.to_owned() }
            }
        };
        let plan = Plan {
            format: FORMAT.to_owned(),
            origin: self.endpoint.origin.to_string(),
            account: self.account,
            item,
            request: Request {
                revision: revision.to_owned(),
                encrypted_by_key_id: self.key_id.clone(),
                operation: Uuid::new_v4(),
            },
            change,
        };
        let serialized = serde_json::to_string(&plan).map_err(|_| Failure::AttachmentPlan)?;
        let sealed = self
            .key
            .seal_operation_plan(&serialized)
            .map_err(|_| Failure::AttachmentPlan)?;
        if sealed.len() as u64 > MAX_ATTACHMENT_PLAN {
            return Err(Failure::AttachmentPlan);
        }
        Ok(sealed)
    }

    fn open_plan(&self, sealed: &str) -> Result<Plan, Failure> {
        if sealed.is_empty() || sealed.len() as u64 > MAX_ATTACHMENT_PLAN {
            return Err(Failure::AttachmentPlan);
        }
        let serialized = self
            .key
            .open_operation_plan(sealed)
            .map_err(|_| Failure::AttachmentPlan)?;
        let plan: Plan = serde_json::from_str(&serialized).map_err(|_| Failure::AttachmentPlan)?;
        if plan.format != FORMAT
            || plan.origin != self.endpoint.origin.as_str()
            || plan.account != self.account
            || plan.request.encrypted_by_key_id != self.key_id
            || !valid_revision(&plan.request.revision)
            || plan.request.operation.get_version_num() != 4
            || plan.item.is_nil()
        {
            return Err(Failure::AttachmentPlan);
        }
        Ok(plan)
    }

    async fn submit(
        &self,
        sealed: &str,
        expected_item: Option<Uuid>,
        allowed: impl Fn() -> bool,
    ) -> Result<String, Failure> {
        let plan = self.open_plan(sealed)?;
        if expected_item.is_some_and(|item| plan.item != item) {
            return Err(Failure::AttachmentPlan);
        }
        let path = Self::route(plan.item);
        let (request, uploaded_size) = match &plan.change {
            Change::Upload {
                name,
                key,
                ciphertext,
            } => {
                let bytes = STANDARD
                    .decode(ciphertext)
                    .map_err(|_| Failure::AttachmentPlan)?;
                let size = bytes.len();
                if !(65..=MAX_ATTACHMENT).contains(&size) || bytes[0] != 2 {
                    return Err(Failure::AttachmentPlan);
                }
                let sha256 = digest(&SHA256, &bytes)
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let metadata = serde_json::to_string(&UploadMetadata {
                    request: &plan.request,
                    file_name: name,
                    key,
                    sha256,
                })
                .map_err(|_| Failure::AttachmentPlan)?;
                let data = Part::bytes(bytes)
                    .file_name("sealed.bin")
                    .mime_str("application/octet-stream")
                    .map_err(|_| Failure::AttachmentPlan)?;
                let form = Form::new().text("metadata", metadata).part("data", data);
                (
                    self.endpoint
                        .client
                        .post(self.endpoint.url(&path))
                        .multipart(form),
                    Some(size),
                )
            }
            Change::Remove { id } => {
                if !valid_attachment_id(id) {
                    return Err(Failure::AttachmentPlan);
                }
                (
                    self.endpoint
                        .client
                        .delete(self.endpoint.url(&format!("{path}/{id}")))
                        .json(&plan.request),
                    None,
                )
            }
        };
        if !allowed() {
            return Err(Failure::AttachmentWriteUnavailable);
        }
        let response = self
            .endpoint
            .common(request)
            .bearer_auth(self.authorization.as_str())
            .send()
            .await
            .map_err(|_| Failure::AttachmentWriteUncertain)?;
        let snapshot = reply(response).await?;
        self.confirm(&snapshot, &plan, uploaded_size)
            .map_err(|_| Failure::AttachmentWriteUncertain)
    }

    fn check_snapshot<'a>(
        &self,
        snapshot: &'a Value,
        cipher: &Value,
        item: Uuid,
    ) -> Result<&'a str, Failure> {
        if !eligible(cipher, item)?
            || field(snapshot, "userKeyId")?.as_str() != self.key_id.as_deref()
            || !field(snapshot, "userKeyId")?.is_null() && self.key_id.is_none()
        {
            return Err(Failure::AttachmentWriteConflict);
        }
        field(snapshot, "revision")?
            .as_str()
            .filter(|rev| valid_revision(rev))
            .ok_or(Failure::Schema)
    }

    fn confirm(
        &self,
        snapshot: &Value,
        plan: &Plan,
        uploaded_size: Option<usize>,
    ) -> Result<String, Failure> {
        let cipher = field(snapshot, "cipher")?;
        let revision = self.check_snapshot(snapshot, cipher, plan.item)?;
        let id = field(snapshot, "attachmentId")?
            .as_str()
            .filter(|id| valid_attachment_id(id))
            .ok_or(Failure::Schema)?;
        let record = find_attachment(cipher, id)?;
        let acknowledged = match (&plan.change, record) {
            (Change::Upload { name, key, .. }, Some(record)) => {
                field(record, "fileName")?.as_str() == Some(name)
                    && field(record, "key")?.as_str() == Some(key)
                    && field(record, "size")?
                        .as_str()
                        .and_then(|size| size.parse().ok())
                        == uploaded_size
            }
            (Change::Remove { id: expected }, None) => id == expected,
            _ => false,
        };
        if revision == plan.request.revision || !acknowledged {
            return Err(Failure::Schema);
        }
        Ok(id.to_owned())
    }
}

async fn reply(response: reqwest::Response) -> Result<Value, Failure> {
    match response.status() {
        StatusCode::OK => {
            let bytes = attachment_body(response, MAX_SNAPSHOT)
                .await
                .map_err(|_| Failure::AttachmentWriteUncertain)?;
            serde_json::from_slice(&bytes).map_err(|_| Failure::AttachmentWriteUncertain)
        }
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED => {
            Err(Failure::AttachmentWriteUnavailable)
        }
        StatusCode::BAD_REQUEST
        | StatusCode::CONFLICT
        | StatusCode::FORBIDDEN
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNPROCESSABLE_ENTITY => Err(Failure::AttachmentWriteConflict),
        StatusCode::UNAUTHORIZED => Err(Failure::Credentials),
        _ => Err(Failure::AttachmentWriteUncertain),
    }
}

fn eligible(cipher: &Value, item: Uuid) -> Result<bool, Failure> {
    Ok(!item.is_nil()
        && field(cipher, "id")?
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            == Some(item)
        && matches!(field(cipher, "type")?.as_u64(), Some(1..=4))
        && field(cipher, "edit")?.as_bool() == Some(true)
        && field(cipher, "viewPassword")?.as_bool() == Some(true)
        && field(cipher, "organizationId")?.is_null()
        && field(cipher, "archivedDate")?.is_null()
        && field(cipher, "deletedDate")?.is_null())
}

fn find_attachment<'a>(cipher: &'a Value, id: &str) -> Result<Option<&'a Value>, Failure> {
    let entries = field(cipher, "attachments")?
        .as_array()
        .ok_or(Failure::Schema)?;
    let mut found = None;
    for entry in entries {
        let candidate = field(entry, "id")?
            .as_str()
            .filter(|id| valid_attachment_id(id))
            .ok_or(Failure::Schema)?;
        if candidate == id && found.replace(entry).is_some() {
            return Err(Failure::Schema);
        }
    }
    Ok(found)
}

fn source_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Failure::AttachmentSource)?;
    if !metadata.is_file() || metadata.len() > MAX_ATTACHMENT as u64 {
        return Err(Failure::AttachmentSource);
    }
    let file = fs::File::open(path).map_err(|_| Failure::AttachmentSource)?;
    if !file
        .metadata()
        .map_err(|_| Failure::AttachmentSource)?
        .is_file()
    {
        return Err(Failure::AttachmentSource);
    }
    let mut contents = Zeroizing::new(Vec::new());
    file.take(MAX_ATTACHMENT as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(|_| Failure::AttachmentSource)?;
    if contents.len() > MAX_ATTACHMENT {
        return Err(Failure::AttachmentSource);
    }
    Ok(contents)
}

impl ConnectedVault {
    pub async fn prepare_attachment(
        &self,
        item: Uuid,
        draft: AttachmentDraft<'_>,
        proof: Option<&str>,
    ) -> Result<String, Failure> {
        self.authorize_mutation(proof)?;
        self.attachment_writer
            .as_ref()
            .ok_or(Failure::AttachmentWriteUnavailable)?
            .prepare(item, draft)
            .await
    }

    pub async fn submit_attachment(
        &self,
        sealed: &str,
        proof: Option<&str>,
    ) -> Result<String, Failure> {
        self.authorize_mutation(proof)?;
        self.attachment_writer
            .as_ref()
            .ok_or(Failure::AttachmentWriteUnavailable)?
            .submit(sealed, None, || true)
            .await
    }
}

#[cfg(feature = "desktop")]
impl Endpoint {
    pub(super) async fn supports_attachment_writes(&self) -> bool {
        let request = self.common(self.client.get(self.url("/api/config")));
        let Ok(response) = request.send().await else { return false };
        let Ok(bytes) = attachment_body(response, 128 * 1024).await else { return false };
        let Ok(config) = serde_json::from_slice::<Value>(&bytes) else { return false };
        field(&config, "featureStates").ok()
            .and_then(|flags| flags.get("claviger-attachment-write"))
            .and_then(Value::as_bool) == Some(true)
    }
}

#[cfg(feature = "desktop")]
impl ConnectedVault {
    fn desktop_attachment_record(&self, index: usize) -> Option<(Uuid, &Value)> {
        let id = Uuid::parse_str(self.item_at(index).ok()?["id"].as_str()?).ok()?;
        let record = super::by_id(self.encrypted_records.as_ref()?.1.as_array()?, id)?;
        eligible(record, id).ok()?.then_some((id, record))
    }

    pub(crate) fn desktop_attachment_writable(&self, index: usize) -> bool {
        use std::sync::atomic::Ordering;

        self.desktop_session.as_ref().is_some_and(|session| {
            session.attachment_writes && !session.writes_revoked.load(Ordering::Acquire)
        }) && self.desktop_attachment_record(index).is_some()
    }

    pub(crate) fn desktop_attachment_scope(&self, index: usize) -> Option<String> {
        let session = self.desktop_session.as_ref()?;
        let (item, _) = self.desktop_attachment_record(index)?;
        Some(crate::snapshot::identifier(
            &session.endpoint.origin, &format!("attachment:{}:{item}", session.user_id),
        ))
    }

    async fn desktop_attachment_access(
        &self,
        index: usize,
        proof: &str,
    ) -> Result<(Uuid, Access), Failure> {
        if !self.desktop_attachment_writable(index) {
            return Err(Failure::AttachmentWriteUnavailable);
        }
        let session = self.desktop_session.as_ref().ok_or(Failure::AttachmentWriteUnavailable)?;
        let (id, original) = self.desktop_attachment_record(index)
            .ok_or(Failure::AttachmentWriteUnavailable)?;
        self.authorize_mutation(Some(proof))?;
        let fresh = self.sync_desktop().await?;
        let records = fresh.encrypted_records.as_ref().and_then(|(_, records, _)| records.as_array())
            .ok_or(Failure::Schema)?;
        let current = super::by_id(records, id).ok_or(Failure::AttachmentWriteUnavailable)?;
        if !eligible(current, id)? {
            return Err(Failure::AttachmentWriteUnavailable);
        }
        if field(current, "key")? != field(original, "key")? {
            return Err(Failure::AttachmentWriteConflict);
        }
        let access = Access::new(
            session.endpoint.clone(),
            session.tokens.lock().await.access.clone(),
            session.vault_key.clone(),
            session.user_id,
            session.user_key_id.clone(),
            Some(current.clone()),
        );
        Ok((id, access))
    }

    pub(crate) async fn desktop_prepare_attachment(
        &self,
        index: usize,
        source: DesktopAttachmentDraft<'_>,
        proof: &str,
    ) -> Result<String, Failure> {
        let draft = match source {
            DesktopAttachmentDraft::Upload(path) => AttachmentDraft::Upload(path),
            DesktopAttachmentDraft::Remove(attachment) => {
                let record = self.desktop_attachments(index)?.get(attachment).ok_or(Failure::Input)?;
                AttachmentDraft::Remove(record["id"].as_str().ok_or(Failure::Schema)?)
            }
        };
        let (id, access) = self.desktop_attachment_access(index, proof).await?;
        let plan = access.prepare(id, draft).await?;
        if !self.desktop_attachment_writable(index) {
            return Err(Failure::AttachmentWriteUnavailable);
        }
        Ok(plan)
    }

    pub(crate) async fn desktop_submit_attachment(
        &self,
        index: usize,
        sealed: &str,
        proof: &str,
    ) -> Result<String, Failure> {
        let (id, access) = self.desktop_attachment_access(index, proof).await?;
        access.submit(sealed, Some(id), || self.desktop_attachment_writable(index)).await
    }
}
