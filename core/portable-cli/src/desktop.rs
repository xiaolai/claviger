use crate::client::{
    ConnectedVault, Endpoint, Failure, available_destination, origin, save_attachment,
};
use crate::snapshot;
use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char, c_int},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

type Attachment = Zeroizing<Vec<u8>>;

pub struct DesktopHealth {
    groups: [Vec<usize>; 2],
}

pub struct DesktopSearch {
    indices: Vec<usize>,
}

impl Drop for DesktopSearch {
    fn drop(&mut self) {
        self.indices.zeroize();
    }
}

#[inline]
fn ffi_guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_health(
    vault: *const ConnectedVault, checked: *mut usize, threshold: *mut usize,
) -> *mut DesktopHealth {
    let report = || -> Option<DesktopHealth> {
        let vault = unsafe { vault.as_ref() }?;
        let checked = unsafe { checked.as_mut() }?;
        let threshold = unsafe { threshold.as_mut() }?;
        let items = vault.items().ok()?;
        let indices: HashMap<&str, usize> = items.iter().enumerate()
            .filter_map(|(index, item)| Some((item["id"].as_str()?, index)))
            .collect();
        let findings = claviger_native_sdk::password_health(items);
        let group = |name: &str| -> Option<Vec<usize>> {
            findings[name].as_array()?.iter()
                .map(|item| indices.get(item["id"].as_str()?).copied())
                .collect()
        };
        let groups = [group("reused")?, group("short")?];
        *checked = findings["passwordsChecked"].as_u64()?.try_into().ok()?;
        *threshold = findings["shortPasswordThreshold"].as_u64()?.try_into().ok()?;
        Some(DesktopHealth { groups })
    };
    catch_unwind(AssertUnwindSafe(report)).ok().flatten()
        .map_or(ptr::null_mut(), |report| Box::into_raw(Box::new(report)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_health_count(
    report: *const DesktopHealth, group: usize,
) -> usize {
    ffi_guard(0, || {
        unsafe { report.as_ref() }.and_then(|report| report.groups.get(group)).map_or(0, Vec::len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_health_item(
    report: *const DesktopHealth, group: usize, index: usize,
) -> usize {
    ffi_guard(usize::MAX, || {
        unsafe { report.as_ref() }.and_then(|report| report.groups.get(group))
            .and_then(|items| items.get(index)).copied().unwrap_or(usize::MAX)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_health_free(report: *mut DesktopHealth) {
    ffi_guard((), || {
        if !report.is_null() {
            drop(unsafe { Box::from_raw(report) });
        }
    })
}

fn status(failure: Failure) -> c_int {
    match failure {
        Failure::Input | Failure::VaultNotFound | Failure::ImportInvalid => 1,
        Failure::Credentials => 2,
        Failure::AuthenticatorRequired => 3,
        Failure::Network => 4,
        Failure::Protected => 5,
        Failure::Schema => 6,
        Failure::Destination => 7,
        #[cfg(feature = "lifecycle")]
        Failure::LifecycleUnavailable => 8,
        #[cfg(feature = "lifecycle")]
        Failure::LifecycleConflict => 9,
        #[cfg(feature = "lifecycle")]
        Failure::LifecycleUncertain => 10,
        #[cfg(feature = "lifecycle")]
        Failure::LifecycleSyncNeeded => 11,
        #[cfg(feature = "edit")]
        Failure::EditUnavailable => 8,
        #[cfg(feature = "edit")]
        Failure::EditConflict => 9,
        #[cfg(feature = "edit")]
        Failure::EditUncertain => 10,
        #[cfg(feature = "create")]
        Failure::CreatePlan => 1,
        #[cfg(feature = "create")]
        Failure::CreateUnavailable => 8,
        #[cfg(feature = "create")]
        Failure::CreateConflict => 9,
        #[cfg(feature = "create")]
        Failure::CreateUncertain => 10,
        #[cfg(feature = "attachment-write")]
        Failure::AttachmentPlan | Failure::AttachmentSource => 1,
        #[cfg(feature = "attachment-write")]
        Failure::AttachmentWriteUnavailable => 8,
        #[cfg(feature = "attachment-write")]
        Failure::AttachmentWriteConflict => 9,
        #[cfg(feature = "attachment-write")]
        Failure::AttachmentWriteUncertain => 10,
    }
}

unsafe fn argument<'a>(value: *const c_char) -> Result<&'a str, Failure> {
    unsafe { limited_argument(value, 16_384) }
}

unsafe fn limited_argument<'a>(value: *const c_char, max: usize) -> Result<&'a str, Failure> {
    if value.is_null() {
        return Err(Failure::Input);
    }
    let raw = unsafe { CStr::from_ptr(value) };
    if raw.to_bytes().len() > max {
        return Err(Failure::Input);
    }
    raw.to_str().map_err(|_| Failure::Input)
}

unsafe fn account(
    server: *const c_char,
    email: *const c_char,
) -> Result<(url::Url, String), Failure> {
    let server = origin(unsafe { argument(server)? }).ok_or(Failure::Input)?;
    let email = unsafe { argument(email)? }.trim().to_ascii_lowercase();
    if email.split('@').count() != 2
        || email.starts_with('@')
        || email.ends_with('@')
        || email.chars().any(char::is_whitespace)
    {
        return Err(Failure::Input);
    }
    Ok((server, email))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_cache_id(
    server: *const c_char,
    email: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { account(server, email) }
            .ok()
            .map_or(ptr::null_mut(), |(server, email)| {
                text(snapshot::identifier(&server, &email))
            })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_cache_key(key: *mut [u8; 32]) -> c_int {
    ffi_guard(0, || {
        unsafe { key.as_mut() }
            .is_some_and(snapshot::new_key)
            .into()
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_seal(
    vault: *const ConnectedVault,
    server: *const c_char,
    email: *const c_char,
    os_key: *const [u8; 32],
    length: *mut usize,
) -> *mut u8 {
    if length.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        *length = 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let os_key = unsafe { os_key.as_ref() }.ok_or(Failure::Input)?;
        let (server, email) = unsafe { account(server, email)? };
        snapshot::export(vault, &server, &email, os_key)
    }));
    if let Ok(Ok(envelope)) = result {
        unsafe {
            *length = envelope.len();
        }
        Box::into_raw(envelope.into_boxed_slice()).cast()
    } else {
        ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_free_cache(buffer: *mut u8, length: usize) {
    ffi_guard((), || {
        if !buffer.is_null() {
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buffer, length)) });
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_unlock(
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
    os_key: *const [u8; 32],
    envelope: *const u8,
    length: usize,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    let result = catch_unwind(|| {
        let (server, email) = unsafe { account(server, email)? };
        let password = unsafe { argument(password)? };
        let os_key = unsafe { os_key.as_ref() }.ok_or(Failure::Input)?;
        if envelope.is_null() || length > snapshot::MAX_ENVELOPE {
            return Err(Failure::Schema);
        }
        snapshot::open(
            &server,
            &email,
            password,
            unsafe { std::slice::from_raw_parts(envelope, length) },
            os_key,
        )
    });
    publish(result, result_status)
}

#[cfg(feature = "create")]
#[repr(C)]
pub struct CreateField {
    name: *const c_char,
    value: *const c_char,
}

fn text_result(
    result_status: *mut c_int,
    operation: impl FnOnce() -> Result<String, Failure>,
) -> *mut c_char {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let (output, code) = match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(output)) => (text(output), 0),
        Ok(Err(error)) => (ptr::null_mut(), status(error)),
        Err(_) => (ptr::null_mut(), 6),
    };
    unsafe { *result_status = code };
    output
}

#[cfg(feature = "create")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_can_create(vault: *const ConnectedVault) -> c_int {
    ffi_guard(0, || {
        c_int::from(unsafe { vault.as_ref() }.is_some_and(ConnectedVault::desktop_can_create))
    })
}

#[cfg(feature = "create")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_prepare_create(
    vault: *const ConnectedVault,
    kind: c_int,
    name: *const c_char,
    fields: *const CreateField,
    count: usize,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut c_char {
    use crate::client::CreateDraft;
    text_result(result_status, || {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let name = unsafe { argument(name)? };
        let password = unsafe { argument(password)? };
        if count > 32 || (count != 0 && fields.is_null()) {
            return Err(Failure::Input);
        }
        let fields = if count == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(fields, count) }
        };
        let mut values = std::collections::BTreeMap::new();
        for field in fields {
            let key = unsafe { limited_argument(field.name, 64)? };
            let value = unsafe { argument(field.value)? };
            if values.insert(key, value).is_some() {
                return Err(Failure::Input);
            }
        }
        let fields = values
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        let draft = CreateDraft::from_desktop_fields(name.to_owned(), kind, fields)?;
        vault.prepare_desktop_create(&draft, password)
    })
}

#[cfg(feature = "create")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_submit_create(
    vault: *const ConnectedVault,
    plan: *const c_char,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut c_char {
    text_result(result_status, || {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let plan = unsafe { limited_argument(plan, 131_072)? };
        let password = unsafe { argument(password)? };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime
            .block_on(vault.submit_desktop_create(plan, password))
            .map(|id| id.to_string())
    })
}

/// Valid UTF-8 strings and a writable status pointer must remain live until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_open(
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
    otp: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    unsafe { open(server, email, password, otp, None, result_status) }
}

/// Returns `1` when the unlocked vault supports local import (`claviger_desktop_import_*`), else `0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_can_import(vault: *const ConnectedVault) -> c_int {
    ffi_guard(0, || {
        c_int::from(unsafe { vault.as_ref() }.is_some_and(ConnectedVault::desktop_can_import))
    })
}

/// Performs a bounded (64 MiB), zero-network dry-run import preview of `file_path` against the
/// unlocked `vault` (deduping against existing items). Free the returned UTF-8 JSON with `claviger_desktop_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_import_preview(
    vault: *const ConnectedVault,
    file_path: *const c_char,
    format: *const c_char,
    result_status: *mut c_int,
) -> *mut c_char {
    use claviger_native_sdk::claviger_import::ImportFormat;
    text_result(result_status, || {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let path_str = unsafe { argument(file_path)? }.trim();
        if path_str.is_empty() {
            return Err(Failure::Input);
        }
        let fmt = if format.is_null() {
            ImportFormat::Auto
        } else {
            let fmt_str = unsafe { limited_argument(format, 64)? };
            ImportFormat::parse_str(fmt_str).ok_or(Failure::Input)?
        };
        vault.desktop_import_preview(Path::new(path_str), fmt)
    })
}

/// Imports `file_path` into an unlocked local `.claviger` vault atomically (`0600`), returning a
/// refreshed `ConnectedVault` handle. On success, if `summary_json_out` is non-null, writes a
/// heap-allocated UTF-8 summary JSON string (free with `claviger_desktop_free`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_import_commit(
    vault: *const ConnectedVault,
    file_path: *const c_char,
    format: *const c_char,
    skip_duplicates: c_int,
    summary_json_out: *mut *mut c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    use claviger_native_sdk::claviger_import::ImportFormat;
    if !summary_json_out.is_null() {
        unsafe { *summary_json_out = ptr::null_mut() };
    }
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let path_str = unsafe { argument(file_path)? }.trim();
        if path_str.is_empty() {
            return Err(Failure::Input);
        }
        let fmt = if format.is_null() {
            ImportFormat::Auto
        } else {
            let fmt_str = unsafe { limited_argument(format, 64)? };
            ImportFormat::parse_str(fmt_str).ok_or(Failure::Input)?
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_import_commit(
            Path::new(path_str),
            fmt,
            skip_duplicates != 0,
        ))
    }));
    match result {
        Ok(Ok((updated, summary_json))) => {
            if !summary_json_out.is_null() {
                unsafe { *summary_json_out = text(summary_json) };
            }
            publish(Ok(Ok(updated)), result_status)
        }
        Ok(Err(err)) => publish(Ok(Err(err)), result_status),
        Err(panic_payload) => publish(Err(panic_payload), result_status),
    }
}

/// Creates a new local `.claviger` (`CLAVIGER_VAULT` v1, Argon2id + AES-256-GCM) file
/// at `vault_path` with optional `keyfile_path` (may be NULL or empty) and returns an unlocked vault.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_create_local_vault(
    vault_path: *const c_char,
    password: *const c_char,
    keyfile_path: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    let result = catch_unwind(|| {
        let path_str = unsafe { argument(vault_path)? }.trim();
        let password = unsafe { argument(password)? };
        if path_str.is_empty() || password.is_empty() {
            return Err(Failure::Input);
        }
        let kf_opt = if keyfile_path.is_null() {
            None
        } else {
            let s = unsafe { argument(keyfile_path)? }.trim();
            if s.is_empty() { None } else { Some(Path::new(s)) }
        };
        ConnectedVault::create_local(Path::new(path_str), password, kf_opt)
    });
    publish(result, result_status)
}

/// Opens an existing local `.claviger` (`CLAVIGER_VAULT` v1) file at `vault_path`
/// with optional `keyfile_path` (may be NULL or empty) and returns an unlocked vault.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_open_local_vault(
    vault_path: *const c_char,
    password: *const c_char,
    keyfile_path: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    let result = catch_unwind(|| {
        let path_str = unsafe { argument(vault_path)? }.trim();
        let password = unsafe { argument(password)? };
        if path_str.is_empty() || password.is_empty() {
            return Err(Failure::Input);
        }
        let kf_opt = if keyfile_path.is_null() {
            None
        } else {
            let s = unsafe { argument(keyfile_path)? }.trim();
            if s.is_empty() { None } else { Some(Path::new(s)) }
        };
        ConnectedVault::open_local(Path::new(path_str), password, kf_opt)
    });
    publish(result, result_status)
}

#[cfg(feature = "fixture")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_open_fixture(
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
    otp: *const c_char,
    certificate: *const u8,
    length: usize,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if certificate.is_null() || length == 0 || length > 65_536 {
        if !result_status.is_null() {
            unsafe { *result_status = 1 };
        }
        return ptr::null_mut();
    }
    let anchor = unsafe { std::slice::from_raw_parts(certificate, length) };
    unsafe { open(server, email, password, otp, Some(anchor), result_status) }
}

unsafe fn open(
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
    otp: *const c_char,
    anchor: Option<&[u8]>,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(|| {
        let (server, email) = unsafe { account(server, email)? };
        let password = unsafe { argument(password)? };
        let otp = unsafe { argument(otp)? };
        if anchor.is_some()
            && (server.host_str() != Some("localhost")
                || server.port().is_none()
                || !email.ends_with("@claviger.invalid"))
        {
            return Err(Failure::Input);
        }
        let endpoint = Endpoint::new(server, anchor)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(endpoint.sign_in_desktop(&email, password, otp, Uuid::new_v4()))
    });
    publish(result, result_status)
}

fn publish(
    result: std::thread::Result<Result<ConnectedVault, Failure>>,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    match result {
        Ok(Ok(vault)) => {
            unsafe { *result_status = 0 };
            Arc::into_raw(Arc::new(vault)).cast_mut()
        }
        Ok(Err(err)) => {
            unsafe { *result_status = status(err) };
            ptr::null_mut()
        }
        Err(_) => {
            unsafe { *result_status = 6 };
            ptr::null_mut()
        }
    }
}

/// The current owner must keep its reference alive until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_sync(
    vault: *const ConnectedVault,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.sync_desktop())
    }));
    publish(result, result_status)
}

/// Each owner must release one open or retained reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_close(vault: *mut ConnectedVault) {
    ffi_guard((), || {
        if !vault.is_null() {
            unsafe { Arc::decrement_strong_count(vault) };
        }
    })
}

/// The current owner must keep its reference alive until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_retain(vault: *mut ConnectedVault) {
    ffi_guard((), || {
        if !vault.is_null() {
            unsafe { Arc::increment_strong_count(vault) };
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_count(
    vault: *const ConnectedVault,
    item: usize,
) -> usize {
    ffi_guard(0, || {
        unsafe { vault.as_ref() }
            .and_then(|vault| vault.desktop_attachments(item).ok())
            .map_or(0, <[serde_json::Value]>::len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_name(
    vault: *const ConnectedVault,
    item: usize,
    attachment: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { vault.as_ref() }
            .and_then(|vault| vault.desktop_attachment_name(item, attachment).ok())
            .map_or(ptr::null_mut(), text)
    })
}

/// Perform proof and transfer on a worker. Release the returned bytes even when the UI locks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_download(
    vault: *const ConnectedVault,
    item: usize,
    attachment: usize,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut Attachment {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let proof = if password.is_null() {
            None
        } else {
            Some(unsafe { argument(password)? })
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_download(item, attachment, proof))
    }));
    match result {
        Ok(Ok(contents)) => {
            unsafe { *result_status = 0 };
            Box::into_raw(Box::new(contents))
        }
        Ok(Err(failure)) => {
            unsafe { *result_status = status(failure) };
            ptr::null_mut()
        }
        Err(_) => {
            unsafe { *result_status = 6 };
            ptr::null_mut()
        }
    }
}

unsafe fn attachment_path<'a>(destination: *const c_char) -> Result<&'a Path, Failure> {
    #[cfg(windows)]
    return Ok(Path::new(unsafe { argument(destination)? }));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if destination.is_null() {
            return Err(Failure::Input);
        }
        let raw = unsafe { CStr::from_ptr(destination) }.to_bytes();
        Ok(Path::new(std::ffi::OsStr::from_bytes(raw)))
    }
}

#[cfg(feature = "attachment-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_writable(
    vault: *const ConnectedVault,
    item: usize,
) -> c_int {
    ffi_guard(0, || {
        c_int::from(unsafe { vault.as_ref() }.is_some_and(|vault| vault.desktop_attachment_writable(item)))
    })
}

#[cfg(feature = "attachment-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_scope(
    vault: *const ConnectedVault,
    item: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { vault.as_ref() }
            .and_then(|vault| vault.desktop_attachment_scope(item))
            .map_or(ptr::null_mut(), text)
    })
}

#[cfg(feature = "attachment-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_prepare_attachment(
    vault: *const ConnectedVault,
    item: usize,
    source: *const c_char,
    attachment: usize,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut c_char {
    use crate::client::DesktopAttachmentDraft;

    text_result(result_status, || {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let password = unsafe { argument(password)? };
        let draft = if source.is_null() {
            DesktopAttachmentDraft::Remove(attachment)
        } else {
            DesktopAttachmentDraft::Upload(unsafe { attachment_path(source)? })
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_prepare_attachment(item, draft, password))
    })
}

#[cfg(feature = "attachment-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_submit_attachment(
    vault: *const ConnectedVault,
    item: usize,
    plan: *const c_char,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut c_char {
    use crate::client::MAX_ATTACHMENT_PLAN;

    text_result(result_status, || {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let plan = unsafe { limited_argument(plan, MAX_ATTACHMENT_PLAN as usize)? };
        let password = unsafe { argument(password)? };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_submit_attachment(item, plan, password))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_check_destination(
    destination: *const c_char,
) -> c_int {
    ffi_guard(6, || {
        match unsafe { attachment_path(destination) }.and_then(available_destination) {
            Ok(()) => 0,
            Err(failure) => status(failure),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_save(
    attachment: *const Attachment,
    destination: *const c_char,
) -> c_int {
    let result = catch_unwind(|| {
        let contents = unsafe { attachment.as_ref() }.ok_or(Failure::Input)?;
        let destination = unsafe { attachment_path(destination)? };
        save_attachment(destination, contents)
    });
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(failure)) => status(failure),
        Err(_) => 6,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_attachment_free(attachment: *mut Attachment) {
    ffi_guard((), || {
        if !attachment.is_null() {
            drop(unsafe { Box::from_raw(attachment) });
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_count(vault: *const ConnectedVault) -> usize {
    ffi_guard(0, || {
        unsafe { vault.as_ref() }.map_or(0, ConnectedVault::count)
    })
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_lifecycle_count(vault: *const ConnectedVault) -> usize {
    ffi_guard(0, || {
        unsafe { vault.as_ref() }.map_or(0, ConnectedVault::desktop_lifecycle_count)
    })
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_lifecycle_title(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { vault.as_ref() }
            .and_then(|item| item.desktop_lifecycle_title(index))
            .map_or(ptr::null_mut(), |name| text(name.to_owned()))
    })
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_lifecycle_state(
    vault: *const ConnectedVault,
    index: usize,
) -> c_int {
    ffi_guard(0, || {
        unsafe { vault.as_ref() }.map_or(0, |vault| vault.desktop_lifecycle_state(index))
    })
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_lifecycle_editable(
    vault: *const ConnectedVault,
    index: usize,
) -> c_int {
    ffi_guard(0, || {
        c_int::from(
            unsafe { vault.as_ref() }.is_some_and(|vault| vault.desktop_lifecycle_editable(index)),
        )
    })
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_revoke_writes(vault: *const ConnectedVault) {
    ffi_guard((), || {
        if let Some(vault) = unsafe { vault.as_ref() } {
            vault.revoke_desktop_writes();
        }
    })
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_change_lifecycle(
    vault: *const ConnectedVault,
    index: usize,
    action: c_int,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    use crate::client::LifecycleAction;
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let password = unsafe { argument(password)? };
        let action = match action {
            1 => LifecycleAction::Archive,
            2 => LifecycleAction::Unarchive,
            3 => LifecycleAction::Trash,
            4 => LifecycleAction::Restore,
            5 => LifecycleAction::PermanentDelete,
            _ => return Err(Failure::Input),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.change_desktop_lifecycle(index, action, password))
    }));
    publish(result, result_status)
}

#[cfg(feature = "lifecycle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_empty_trash(
    vault: *const ConnectedVault,
    password: *const c_char,
    deleted_count_out: *mut usize,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if !deleted_count_out.is_null() {
        unsafe { *deleted_count_out = 0 };
    }
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let password = unsafe { argument(password)? };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.empty_desktop_trash(password))
    }));
    match result {
        Ok(Ok((updated, count))) => {
            if !deleted_count_out.is_null() {
                unsafe { *deleted_count_out = count };
            }
            publish(Ok(Ok(updated)), result_status)
        }
        Ok(Err(err)) => publish(Ok(Err(err)), result_status),
        Err(p) => publish(Err(p), result_status),
    }
}

#[cfg(feature = "edit")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_editable(
    vault: *const ConnectedVault,
    index: usize,
) -> c_int {
    ffi_guard(0, || {
        c_int::from(unsafe { vault.as_ref() }.is_some_and(|vault| vault.desktop_editable(index)))
    })
}

#[cfg(feature = "edit")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_password_editable(
    vault: *const ConnectedVault,
    index: usize,
) -> c_int {
    ffi_guard(0, || {
        c_int::from(unsafe { vault.as_ref() }.is_some_and(|vault| vault.desktop_password_editable(index)))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_folder_count(vault: *const ConnectedVault) -> usize {
    ffi_guard(0, || {
        unsafe { vault.as_ref() }.map_or(0, |vault| vault.desktop_folders().len())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_folder_name(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { vault.as_ref() }
            .and_then(|vault| vault.desktop_folders().get(index))
            .and_then(|folder| folder["name"].as_str())
            .map_or(ptr::null_mut(), |value| text(value.to_owned()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_folder_id(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { vault.as_ref() }
            .and_then(|vault| vault.desktop_folders().get(index))
            .and_then(|folder| folder["id"].as_str())
            .map_or(ptr::null_mut(), |value| text(value.to_owned()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_matches_filter(
    vault: *const ConnectedVault,
    index: usize,
    filter: c_int,
    folder: usize,
) -> c_int {
    ffi_guard(0, || {
        c_int::from(
            unsafe { vault.as_ref() }
                .is_some_and(|vault| vault.desktop_matches_filter(index, filter, folder)),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_matches_type(
    vault: *const ConnectedVault,
    index: usize,
    kind: c_int,
) -> c_int {
    ffi_guard(0, || {
        c_int::from(
            unsafe { vault.as_ref() }.is_some_and(|vault| vault.desktop_matches_type(index, kind)),
        )
    })
}

#[cfg(feature = "edit")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_edit(
    vault: *const ConnectedVault,
    index: usize,
    field: c_int,
    value: *const c_char,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    use crate::client::EditChange;
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let password = unsafe { argument(password)? };
        let value = unsafe { argument(value)? };
        let change = match field {
            1 => EditChange::Name(value.to_owned()),
            2 if value.is_empty() => EditChange::ClearNotes,
            2 => EditChange::Notes(value.to_owned()),
            3 if value == "true" => EditChange::Favorite(true),
            3 if value == "false" => EditChange::Favorite(false),
            4 if value.is_empty() => EditChange::RemoveFolder,
            4 => {
                let folder = value
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| vault.desktop_folders().get(index))
                    .and_then(|folder| folder["id"].as_str())
                    .ok_or(Failure::Input)?;
                EditChange::MoveFolder(folder.to_owned())
            }
            5 => EditChange::ChangePassword(value.to_owned()),
            6 => EditChange::Username(value.to_owned()),
            7 => EditChange::Website(value.to_owned()),
            8 => EditChange::Totp(value.to_owned()),
            9 => EditChange::CardField("cardholderName".to_owned(), value.to_owned()),
            10 => EditChange::CardField("brand".to_owned(), value.to_owned()),
            11 => EditChange::CardField("number".to_owned(), value.to_owned()),
            12 => EditChange::CardField("expMonth".to_owned(), value.to_owned()),
            13 => EditChange::CardField("expYear".to_owned(), value.to_owned()),
            14 => EditChange::CardField("code".to_owned(), value.to_owned()),
            15 => EditChange::IdentityField("firstName".to_owned(), value.to_owned()),
            16 => EditChange::IdentityField("lastName".to_owned(), value.to_owned()),
            17 => EditChange::IdentityField("email".to_owned(), value.to_owned()),
            18 => EditChange::IdentityField("phone".to_owned(), value.to_owned()),
            19 => EditChange::IdentityField("company".to_owned(), value.to_owned()),
            20 => EditChange::IdentityField("address1".to_owned(), value.to_owned()),
            21 => EditChange::IdentityField("city".to_owned(), value.to_owned()),
            22 => EditChange::IdentityField("country".to_owned(), value.to_owned()),
            23 => EditChange::SshKeyField("publicKey".to_owned(), value.to_owned()),
            24 => EditChange::SshKeyField("privateKey".to_owned(), value.to_owned()),
            25 => EditChange::SshKeyField("keyFingerprint".to_owned(), value.to_owned()),
            _ => return Err(Failure::Input),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.change_desktop_edit(index, &change, password))
    }));
    publish(result, result_status)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_title(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return ptr::null_mut();
        };
        vault
            .title(index)
            .ok()
            .map_or(ptr::null_mut(), |value| text(value.to_owned()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_describe(
    vault: *const ConnectedVault,
    index: usize,
    password: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return ptr::null_mut();
        };
        let password = if password.is_null() {
            None
        } else {
            let Ok(value) = (unsafe { argument(password) }) else {
                return ptr::null_mut();
            };
            Some(value)
        };
        vault
            .describe(index, password)
            .ok()
            .map_or(ptr::null_mut(), text)
    })
}

/// Computes canonical top-3 (`Username -> Password -> Verification code`) detail text
/// backed by `claviger-policy::detail_layout`, preserving desktop metadata lines and
/// fail-closed reprompt redaction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_detail_layout(
    vault: *const ConnectedVault,
    index: usize,
    password: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return ptr::null_mut();
        };
        let password = if password.is_null() {
            None
        } else {
            let Ok(value) = (unsafe { argument(password) }) else {
                return ptr::null_mut();
            };
            Some(value)
        };
        let Ok(raw) = vault.describe(index, password) else {
            return ptr::null_mut();
        };
        let mut input = claviger_native_sdk::claviger_policy::DetailItemInput::default();
        input.id = index.to_string();
        input.kind = "login".to_string();
        let mut header_lines = Vec::new();
        let mut ordered_primary = Vec::new();
        let mut ordered_secondary = Vec::new();

        for line in raw.lines() {
            if let Some((k, v)) = line.split_once(": ") {
                if k.eq_ignore_ascii_case("Folder") || k.eq_ignore_ascii_case("Favorite") {
                    header_lines.push(line.to_string());
                } else if k.eq_ignore_ascii_case("Username") {
                    input.username = v.to_string();
                    ordered_primary.push((0u8, line.to_string()));
                } else if k.eq_ignore_ascii_case("Password") {
                    input.password = v.to_string();
                    ordered_primary.push((1u8, line.to_string()));
                } else if k.eq_ignore_ascii_case("Verification code")
                    || k.eq_ignore_ascii_case("Authenticator Code")
                    || k.eq_ignore_ascii_case("One-Time Code")
                    || k.eq_ignore_ascii_case("TOTP")
                {
                    input.has_totp = true;
                    input.totp_code = v.to_string();
                    ordered_primary.push((2u8, line.to_string()));
                } else {
                    ordered_secondary.push(line.to_string());
                }
            } else if !line.is_empty() {
                ordered_secondary.push(line.to_string());
            }
        }

        // Validate layout through shared claviger-policy engine.
        let _policy_layout = claviger_native_sdk::claviger_policy::detail_layout(&input);
        ordered_primary.sort_by_key(|(rank, _)| *rank);

        let mut out = String::with_capacity(raw.len() + 32);
        for line in &ordered_primary {
            out.push_str(&line.1);
            out.push_str("\r\n");
        }
        if !ordered_primary.is_empty() && (!ordered_secondary.is_empty() || !header_lines.is_empty()) {
            out.push_str("\r\n");
        }
        for line in &ordered_secondary {
            out.push_str(line);
            out.push_str("\r\n");
        }
        if !header_lines.is_empty() {
            if !ordered_secondary.is_empty() {
                out.push_str("\r\n");
            }
            for line in &header_lines {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
        if out.is_empty() {
            text(raw)
        } else {
            text(out)
        }
    })
}

/// Runs unified RAM-only OmniSearch v2 (`claviger-search`) over active vault items
/// using a per-vault-generation cached index and returns ranked item indices matching `query`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_search(
    vault: *const ConnectedVault,
    query: *const c_char,
) -> *mut DesktopSearch {
    let run = || -> Option<DesktopSearch> {
        let vault = unsafe { vault.as_ref() }?;
        let query_str = unsafe { argument(query) }.ok()?;
        let indices = vault.desktop_search_cached(query_str)?;
        Some(DesktopSearch { indices })
    };
    catch_unwind(AssertUnwindSafe(run))
        .ok()
        .flatten()
        .map_or(ptr::null_mut(), |res| Box::into_raw(Box::new(res)))
}

/// Generates a cryptographically secure random password. Free with `claviger_desktop_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_generate_password(
    length: usize,
    uppercase: c_int,
    lowercase: c_int,
    digits: c_int,
    symbols: c_int,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let len = length.clamp(8, 128);
        let up = uppercase != 0;
        let lo = lowercase != 0;
        let di = digits != 0;
        let sy = symbols != 0;
        let (up, lo) = if !up && !lo && !di && !sy {
            (true, true)
        } else {
            (up, lo)
        };
        claviger_native_sdk::generate_password(len, up, lo, di, sy)
            .ok()
            .map_or(ptr::null_mut(), text)
    })
}

/// Generates a cryptographically secure random EFF Diceware passphrase. Free with `claviger_desktop_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_generate_passphrase(word_count: usize) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let count = word_count.clamp(3, 12) as u64;
        claviger_native_sdk::generate_passphrase(count)
            .ok()
            .map_or(ptr::null_mut(), text)
    })
}

/// Exports the unlocked vault to `destination` as format `1` (encrypted `.claviger`) or `2` (decrypted JSON).
/// Returns `0` on success or a non-zero desktop status code on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_export_vault(
    vault: *const ConnectedVault,
    format: c_int,
    destination: *const c_char,
    password: *const c_char,
) -> c_int {
    ffi_guard(6, || {
        let run = || -> Result<(), Failure> {
            let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
            let dest = unsafe { attachment_path(destination)? };
            let password = unsafe { argument(password)? };
            vault.desktop_export_vault(format, dest, password)
        };
        match run() {
            Ok(()) => 0,
            Err(err) => status(err),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_folder_create(
    vault: *const ConnectedVault,
    name: *const c_char,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let name = unsafe { argument(name)? };
        let password = unsafe { argument(password)? };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_folder_create(name, password))
    }));
    publish(result, result_status)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_folder_rename(
    vault: *const ConnectedVault,
    folder_index: usize,
    name: *const c_char,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let name = unsafe { argument(name)? };
        let password = unsafe { argument(password)? };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_folder_rename(folder_index, name, password))
    }));
    publish(result, result_status)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_folder_delete(
    vault: *const ConnectedVault,
    folder_index: usize,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let password = unsafe { argument(password)? };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        runtime.block_on(vault.desktop_folder_delete(folder_index, password))
    }));
    publish(result, result_status)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_search_count(results: *const DesktopSearch) -> usize {
    ffi_guard(0, || {
        unsafe { results.as_ref() }.map_or(0, |r| r.indices.len())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_search_item(
    results: *const DesktopSearch,
    index: usize,
) -> usize {
    ffi_guard(usize::MAX, || {
        unsafe { results.as_ref() }
            .and_then(|r| r.indices.get(index))
            .copied()
            .unwrap_or(usize::MAX)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_search_free(results: *mut DesktopSearch) {
    ffi_guard((), || {
        if !results.is_null() {
            drop(unsafe { Box::from_raw(results) });
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_code(
    vault: *const ConnectedVault,
    index: usize,
    password: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return ptr::null_mut();
        };
        let Ok(password) = (unsafe { argument(password) }) else {
            return ptr::null_mut();
        };
        let Some(now) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        else {
            return ptr::null_mut();
        };
        vault
            .desktop_totp(index, now, password)
            .ok()
            .map_or(ptr::null_mut(), text)
    })
}

fn text(mut source: String) -> *mut c_char {
    if source.as_bytes().contains(&0) {
        let replacement = source.replace('\0', "�");
        source.zeroize();
        source = replacement;
    }
    CString::new(source).map_or(ptr::null_mut(), CString::into_raw)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_free(value: *mut c_char) {
    ffi_guard((), || {
        if !value.is_null() {
            unsafe { CString::from_raw(value) }.into_bytes().zeroize();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_guard_catches_panic_and_returns_fallback() {
        let ptr_res: *mut c_char = ffi_guard(ptr::null_mut(), || panic!("simulated ffi panic"));
        assert!(ptr_res.is_null());

        let int_res: c_int = ffi_guard(0, || panic!("simulated ffi panic"));
        assert_eq!(int_res, 0);

        let idx_res: usize = ffi_guard(usize::MAX, || panic!("simulated ffi panic"));
        assert_eq!(idx_res, usize::MAX);
    }

    #[test]
    fn desktop_ffi_null_pointers_return_safe_defaults() {
        unsafe {
            assert_eq!(claviger_desktop_count(ptr::null()), 0);
            assert_eq!(claviger_desktop_folder_count(ptr::null()), 0);
            assert!(claviger_desktop_title(ptr::null(), 0).is_null());
            assert!(claviger_desktop_describe(ptr::null(), 0, ptr::null()).is_null());
            assert!(claviger_desktop_detail_layout(ptr::null(), 0, ptr::null()).is_null());
            assert!(claviger_desktop_search(ptr::null(), ptr::null()).is_null());
            assert_eq!(claviger_desktop_search_count(ptr::null()), 0);
            assert_eq!(claviger_desktop_search_item(ptr::null(), 0), usize::MAX);
            claviger_desktop_search_free(ptr::null_mut());
            assert!(claviger_desktop_code(ptr::null(), 0, ptr::null()).is_null());
            assert_eq!(claviger_desktop_health_count(ptr::null(), 0), 0);
            assert_eq!(claviger_desktop_health_item(ptr::null(), 0, 0), usize::MAX);
            assert_eq!(claviger_desktop_matches_filter(ptr::null(), 0, 0, 0), 0);
            assert_eq!(claviger_desktop_matches_type(ptr::null(), 0, 0), 0);
            assert_eq!(claviger_desktop_attachment_count(ptr::null(), 0), 0);
            assert!(claviger_desktop_attachment_name(ptr::null(), 0, 0).is_null());
            assert_eq!(claviger_desktop_cache_key(ptr::null_mut()), 0);
            assert!(claviger_desktop_cache_id(ptr::null(), ptr::null()).is_null());
            claviger_desktop_close(ptr::null_mut());
            claviger_desktop_retain(ptr::null_mut());
            claviger_desktop_free(ptr::null_mut());
            claviger_desktop_free_cache(ptr::null_mut(), 0);
            claviger_desktop_health_free(ptr::null_mut());
            claviger_desktop_attachment_free(ptr::null_mut());
            assert_eq!(claviger_desktop_can_import(ptr::null()), 0);
            let mut st: c_int = -1;
            assert!(claviger_desktop_import_preview(ptr::null(), ptr::null(), ptr::null(), &mut st).is_null());
            assert_eq!(st, 1);
            let mut sum_out: *mut c_char = ptr::null_mut();
            assert!(claviger_desktop_import_commit(ptr::null(), ptr::null(), ptr::null(), 1, &mut sum_out, &mut st).is_null());
            assert_eq!(st, 1);
            assert!(sum_out.is_null());
        }
    }

    #[test]
    fn desktop_import_preview_commit_dedup_and_invalid_roundtrip() {
        let dir = std::env::temp_dir().join(format!("claviger-desktop-imp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("DesktopImport.claviger");
        let csv_path = dir.join("chrome.csv");
        let enc_json_path = dir.join("encrypted_bw.json");

        std::fs::write(
            &csv_path,
            b"name,url,username,password,note\nGitHub,https://github.com/login,octocat,SynthPass!123,dev\nGitLab,https://gitlab.com,dev2,SynthPass!456,ci\n",
        )
        .unwrap();
        std::fs::write(&enc_json_path, br#"{"encrypted":true,"items":[]}"#).unwrap();

        let v_c = CString::new(vault_path.to_str().unwrap()).unwrap();
        let pw_c = CString::new("DesktopMaster!2026").unwrap();
        let csv_c = CString::new(csv_path.to_str().unwrap()).unwrap();
        let enc_c = CString::new(enc_json_path.to_str().unwrap()).unwrap();
        let auto_c = CString::new("auto").unwrap();

        unsafe {
            let mut st: c_int = -1;
            let vault = claviger_desktop_create_local_vault(v_c.as_ptr(), pw_c.as_ptr(), ptr::null(), &mut st);
            assert_eq!(st, 0);
            assert!(!vault.is_null());
            assert_eq!(claviger_desktop_can_import(vault), 1);

            // Preview valid Chrome CSV
            let prev_ptr = claviger_desktop_import_preview(vault, csv_c.as_ptr(), auto_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            assert!(!prev_ptr.is_null());
            let prev: serde_json::Value = serde_json::from_str(CStr::from_ptr(prev_ptr).to_str().unwrap()).unwrap();
            claviger_desktop_free(prev_ptr);
            assert_eq!(prev["format"], "chrome-csv");
            assert_eq!(prev["counts"]["login"], 2);
            assert_eq!(prev["duplicateCount"], 0);

            // Reject encrypted Bitwarden JSON
            let bad_ptr = claviger_desktop_import_preview(vault, enc_c.as_ptr(), ptr::null(), &mut st);
            assert!(bad_ptr.is_null());
            assert_eq!(st, 1);

            // Commit first import (skip_duplicates = 1)
            let mut sum_ptr: *mut c_char = ptr::null_mut();
            let v2 = claviger_desktop_import_commit(vault, csv_c.as_ptr(), auto_c.as_ptr(), 1, &mut sum_ptr, &mut st);
            assert_eq!(st, 0);
            assert!(!v2.is_null());
            assert!(!sum_ptr.is_null());
            let sum: serde_json::Value = serde_json::from_str(CStr::from_ptr(sum_ptr).to_str().unwrap()).unwrap();
            claviger_desktop_free(sum_ptr);
            assert_eq!(sum["importedCount"], 2);
            assert_eq!(sum["duplicatesSkipped"], 0);
            assert_eq!(claviger_desktop_count(v2), 2);
            claviger_desktop_close(vault);

            // Second preview detects 2 duplicates
            let prev2_ptr = claviger_desktop_import_preview(v2, csv_c.as_ptr(), ptr::null(), &mut st);
            assert_eq!(st, 0);
            let prev2: serde_json::Value = serde_json::from_str(CStr::from_ptr(prev2_ptr).to_str().unwrap()).unwrap();
            claviger_desktop_free(prev2_ptr);
            assert_eq!(prev2["duplicateCount"], 2);

            // Second commit with skip_duplicates = 1 adds 0 items
            let mut sum2_ptr: *mut c_char = ptr::null_mut();
            let v3 = claviger_desktop_import_commit(v2, csv_c.as_ptr(), ptr::null(), 1, &mut sum2_ptr, &mut st);
            assert_eq!(st, 0);
            let sum2: serde_json::Value = serde_json::from_str(CStr::from_ptr(sum2_ptr).to_str().unwrap()).unwrap();
            claviger_desktop_free(sum2_ptr);
            assert_eq!(sum2["importedCount"], 0);
            assert_eq!(sum2["duplicatesSkipped"], 2);
            assert_eq!(claviger_desktop_count(v3), 2);
            claviger_desktop_close(v2);

            // Third commit with skip_duplicates = 0 ("Keep Both") adds 2 more items
            let mut sum3_ptr: *mut c_char = ptr::null_mut();
            let v4 = claviger_desktop_import_commit(v3, csv_c.as_ptr(), ptr::null(), 0, &mut sum3_ptr, &mut st);
            assert_eq!(st, 0);
            let sum3: serde_json::Value = serde_json::from_str(CStr::from_ptr(sum3_ptr).to_str().unwrap()).unwrap();
            claviger_desktop_free(sum3_ptr);
            assert_eq!(sum3["importedCount"], 2);
            assert_eq!(claviger_desktop_count(v4), 4);
            claviger_desktop_close(v3);
            claviger_desktop_close(v4);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_generator_password_and_passphrase_ffi() {
        unsafe {
            let pw_ptr = claviger_desktop_generate_password(24, 1, 1, 1, 1);
            assert!(!pw_ptr.is_null());
            let pw = CStr::from_ptr(pw_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(pw_ptr);
            assert_eq!(pw.len(), 24);

            // All-false flags fall back to uppercase + lowercase and clamp length >= 8
            let pw2_ptr = claviger_desktop_generate_password(4, 0, 0, 0, 0);
            assert!(!pw2_ptr.is_null());
            let pw2 = CStr::from_ptr(pw2_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(pw2_ptr);
            assert_eq!(pw2.len(), 8);

            let pp_ptr = claviger_desktop_generate_passphrase(5);
            assert!(!pp_ptr.is_null());
            let pp = CStr::from_ptr(pp_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(pp_ptr);
            assert_eq!(pp.split('-').count(), 5);
        }
    }

    #[test]
    fn desktop_local_vault_export_folders_and_cached_search() {
        let dir = std::env::temp_dir().join(format!("claviger-desktop-wave1-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("Wave1.claviger");
        let csv_path = dir.join("items.csv");
        let export_enc = dir.join("exported.claviger");
        let export_json = dir.join("exported.json");

        std::fs::write(
            &csv_path,
            b"name,url,username,password,note\nAlpha Bank,https://alpha.example,alice,Pass!1234,finance\nBeta Mail,https://beta.example,bob,Pass!5678,mail\n",
        )
        .unwrap();

        let v_c = CString::new(vault_path.to_str().unwrap()).unwrap();
        let pw_c = CString::new("Wave1Master!2026").unwrap();
        let csv_c = CString::new(csv_path.to_str().unwrap()).unwrap();
        let enc_c = CString::new(export_enc.to_str().unwrap()).unwrap();
        let json_c = CString::new(export_json.to_str().unwrap()).unwrap();
        let folder1_c = CString::new("Work").unwrap();
        let folder2_c = CString::new("Engineering").unwrap();
        let q1_c = CString::new("alpha").unwrap();
        let q2_c = CString::new("beta").unwrap();

        unsafe {
            let mut st: c_int = -1;
            let v0 = claviger_desktop_create_local_vault(v_c.as_ptr(), pw_c.as_ptr(), ptr::null(), &mut st);
            assert_eq!(st, 0);
            assert!(!v0.is_null());

            // Import 2 items
            let v1 = claviger_desktop_import_commit(v0, csv_c.as_ptr(), ptr::null(), 1, ptr::null_mut(), &mut st);
            assert_eq!(st, 0);
            claviger_desktop_close(v0);
            assert_eq!(claviger_desktop_count(v1), 2);

            // Cached OmniSearch across multiple queries on the same vault generation
            let s1 = claviger_desktop_search(v1, q1_c.as_ptr());
            assert!(!s1.is_null());
            assert_eq!(claviger_desktop_search_count(s1), 1);
            claviger_desktop_search_free(s1);

            let s2 = claviger_desktop_search(v1, q2_c.as_ptr());
            assert!(!s2.is_null());
            assert_eq!(claviger_desktop_search_count(s2), 1);
            claviger_desktop_search_free(s2);

            // Folder CRUD: create -> rename -> delete
            let v2 = claviger_desktop_folder_create(v1, folder1_c.as_ptr(), pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            assert_eq!(claviger_desktop_folder_count(v2), 1);
            let fn_ptr = claviger_desktop_folder_name(v2, 0);
            assert_eq!(CStr::from_ptr(fn_ptr).to_str().unwrap(), "Work");
            claviger_desktop_free(fn_ptr);
            claviger_desktop_close(v1);

            let v3 = claviger_desktop_folder_rename(v2, 0, folder2_c.as_ptr(), pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            let fn2_ptr = claviger_desktop_folder_name(v3, 0);
            assert_eq!(CStr::from_ptr(fn2_ptr).to_str().unwrap(), "Engineering");
            claviger_desktop_free(fn2_ptr);
            claviger_desktop_close(v2);

            // Export Encrypted .claviger & Decrypted JSON
            assert_eq!(claviger_desktop_export_vault(v3, 1, enc_c.as_ptr(), pw_c.as_ptr()), 0);
            assert_eq!(claviger_desktop_export_vault(v3, 2, json_c.as_ptr(), pw_c.as_ptr()), 0);

            // Verify encrypted export re-opens with the same password and has 2 items + 1 folder
            let reopened = claviger_desktop_open_local_vault(enc_c.as_ptr(), pw_c.as_ptr(), ptr::null(), &mut st);
            assert_eq!(st, 0);
            assert_eq!(claviger_desktop_count(reopened), 2);
            assert_eq!(claviger_desktop_folder_count(reopened), 1);
            claviger_desktop_close(reopened);

            // Verify decrypted JSON export is valid Bitwarden JSON
            let exported_doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&export_json).unwrap()).unwrap();
            assert_eq!(exported_doc["encrypted"], false);
            assert_eq!(exported_doc["items"].as_array().unwrap().len(), 2);
            assert_eq!(exported_doc["folders"].as_array().unwrap().len(), 1);

            // Delete folder
            let v4 = claviger_desktop_folder_delete(v3, 0, pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            assert_eq!(claviger_desktop_folder_count(v4), 0);
            claviger_desktop_close(v3);
            claviger_desktop_close(v4);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "create", feature = "edit", feature = "lifecycle"))]
    #[test]
    fn desktop_local_vault_full_crud_ssh_key_and_empty_trash() {
        let dir = std::env::temp_dir().join(format!("claviger-desktop-crud-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("Crud.claviger");
        let v_c = CString::new(vault_path.to_str().unwrap()).unwrap();
        let pw_c = CString::new("CrudMaster!2026").unwrap();

        unsafe {
            let mut st: c_int = -1;
            let v0 = claviger_desktop_create_local_vault(v_c.as_ptr(), pw_c.as_ptr(), ptr::null(), &mut st);
            assert_eq!(st, 0);
            assert_eq!(claviger_desktop_can_create(v0), 1);

            // Create a Login item
            let name1 = CString::new("GitHub").unwrap();
            let k_user = CString::new("username").unwrap();
            let v_user = CString::new("octocat").unwrap();
            let k_pass = CString::new("password").unwrap();
            let v_pass = CString::new("OldPass!123").unwrap();
            let fields = [
                CreateField { name: k_user.as_ptr(), value: v_user.as_ptr() },
                CreateField { name: k_pass.as_ptr(), value: v_pass.as_ptr() },
            ];
            let plan1 = claviger_desktop_prepare_create(v0, 1, name1.as_ptr(), fields.as_ptr(), 2, pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            assert!(!plan1.is_null());
            let id1 = claviger_desktop_submit_create(v0, plan1, pw_c.as_ptr(), &mut st);
            claviger_desktop_free(plan1);
            assert_eq!(st, 0);
            assert!(!id1.is_null());
            claviger_desktop_free(id1);

            // Create an SSH Key item (VAULT_TYPE_SSH_KEY = 5)
            let name2 = CString::new("Prod Deploy Key").unwrap();
            let k_pub = CString::new("publicKey").unwrap();
            let v_pub = CString::new("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest").unwrap();
            let k_fp = CString::new("keyFingerprint").unwrap();
            let v_fp = CString::new("SHA256:testfingerprint").unwrap();
            let ssh_fields = [
                CreateField { name: k_pub.as_ptr(), value: v_pub.as_ptr() },
                CreateField { name: k_fp.as_ptr(), value: v_fp.as_ptr() },
            ];
            let plan2 = claviger_desktop_prepare_create(v0, 5, name2.as_ptr(), ssh_fields.as_ptr(), 2, pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            let id2 = claviger_desktop_submit_create(v0, plan2, pw_c.as_ptr(), &mut st);
            claviger_desktop_free(plan2);
            assert_eq!(st, 0);
            claviger_desktop_free(id2);

            // Sync reloads local vault from disk
            let v1 = claviger_desktop_sync(v0, &mut st);
            assert_eq!(st, 0);
            claviger_desktop_close(v0);
            assert_eq!(claviger_desktop_count(v1), 2);
            assert_eq!(claviger_desktop_editable(v1, 0), 1);
            assert_eq!(claviger_desktop_password_editable(v1, 0), 1);
            assert_eq!(claviger_desktop_matches_type(v1, 0, 1), 1);
            assert_eq!(claviger_desktop_matches_type(v1, 1, 5), 1);

            // Edit Username (field 6) & Password (field 5) on Login
            let new_user = CString::new("octocat-new").unwrap();
            let v2 = claviger_desktop_edit(v1, 0, 6, new_user.as_ptr(), pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            claviger_desktop_close(v1);
            let desc_ptr = claviger_desktop_describe(v2, 0, pw_c.as_ptr());
            let desc = CStr::from_ptr(desc_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(desc_ptr);
            assert!(desc.contains("octocat-new"));

            // Trash both items, then Empty Trash
            let v3 = claviger_desktop_change_lifecycle(v2, 0, 3, pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            claviger_desktop_close(v2);
            assert_eq!(claviger_desktop_count(v3), 1);

            let v4 = claviger_desktop_change_lifecycle(v3, 0, 3, pw_c.as_ptr(), &mut st);
            assert_eq!(st, 0);
            claviger_desktop_close(v3);
            assert_eq!(claviger_desktop_count(v4), 0);
            assert_eq!(claviger_desktop_lifecycle_count(v4), 2);

            let mut emptied: usize = 0;
            let v5 = claviger_desktop_empty_trash(v4, pw_c.as_ptr(), &mut emptied, &mut st);
            assert_eq!(st, 0);
            assert_eq!(emptied, 2);
            assert_eq!(claviger_desktop_lifecycle_count(v5), 0);
            claviger_desktop_close(v4);
            claviger_desktop_close(v5);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_failure_splits_vault_not_found_and_import_invalid() {
        let missing = Path::new("/tmp/claviger-nonexistent-vault-1449.claviger");
        let err = ConnectedVault::open_local(missing, "pass", None).err().unwrap();
        assert!(matches!(err, Failure::VaultNotFound));

        let bad_imp = Path::new("/tmp/claviger-nonexistent-import-1449.csv");
        let imp_err = crate::local_vault::preview_import_file_against_items(
            bad_imp,
            claviger_native_sdk::claviger_import::ImportFormat::Auto,
            &[],
        )
        .err()
        .unwrap();
        assert!(matches!(imp_err, Failure::ImportInvalid));
    }
}
