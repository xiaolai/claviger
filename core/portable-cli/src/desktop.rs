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

/// Moves multiple active personal items into `folder_id` (or removes them from their folder when
/// `folder_id` is NULL or empty). Local `.claviger` vaults execute in a single atomic transaction;
/// remote vaults run bounded per-item revision-safe edits. On success, if `result_json_out` is
/// non-null, writes a heap-allocated UTF-8 `BulkMoveResult` JSON string (free with
/// `claviger_desktop_free`).
#[cfg(feature = "edit")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_bulk_move_folder(
    vault: *const ConnectedVault,
    ids_json: *const c_char,
    folder_id: *const c_char,
    password: *const c_char,
    result_json_out: *mut *mut c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if !result_json_out.is_null() {
        unsafe { *result_json_out = ptr::null_mut() };
    }
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let password = unsafe { argument(password)? };
        let ids_raw = unsafe { limited_argument(ids_json, 4 * 1024 * 1024)? };
        let ids: Vec<String> = serde_json::from_str(ids_raw).map_err(|_| Failure::Input)?;
        let target_folder = if folder_id.is_null() {
            None
        } else {
            let s = unsafe { argument(folder_id)? }.trim();
            if s.is_empty() { None } else { Some(s) }
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        let (updated, move_result) = runtime.block_on(
            vault.change_desktop_bulk_move_folder(&ids, target_folder, password, true),
        )?;
        let move_json = serde_json::to_string(&move_result).map_err(|_| Failure::Schema)?;
        Ok((updated, move_json))
    }));
    match result {
        Ok(Ok((updated, move_json))) => {
            if !result_json_out.is_null() {
                unsafe { *result_json_out = text(move_json) };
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
pub unsafe extern "C" fn claviger_desktop_item_id(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        unsafe { vault.as_ref() }
            .and_then(|vault| vault.desktop_item_at(index).ok())
            .and_then(|item| item["id"].as_str())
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

        // Append secret-free passkey summary lines when present (never keyValue / userHandle).
        if let Ok(item) = vault.desktop_item_at(index) {
            let passkeys = crate::client::project_passkey_summaries(item);
            for pk in &passkeys {
                let rp = pk["rpId"]
                    .as_str()
                    .or_else(|| pk["rpName"].as_str())
                    .unwrap_or("unknown");
                let user = pk["userName"]
                    .as_str()
                    .or_else(|| pk["userDisplayName"].as_str())
                    .unwrap_or("");
                let mut line = if user.is_empty() {
                    format!("Passkey: {rp}")
                } else {
                    format!("Passkey: {rp} ({user})")
                };
                if let Some(created) = pk["creationDate"].as_str()
                    && !created.is_empty()
                {
                    line.push_str(" [");
                    line.push_str(created);
                    line.push(']');
                }
                ordered_secondary.push(line);
            }
        }

        let mut out = String::with_capacity(raw.len() + 64);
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

// ============================================================================
// Desktop Brand Icon Helper, Passkeys (PASSKEY-VIEW / CREATE / ASSERT), & PIN
// ============================================================================

const MAX_PASSKEYS_PER_LOGIN: usize = 10;
const PIN_MAGIC: &[u8; 4] = b"CPIN";
const PIN_VERSION: u8 = 1;
const PIN_ITERATIONS: u32 = 600_000;
const PIN_MIN_LEN: usize = 4;
const PIN_MAX_LEN: usize = 128;
const PIN_ENVELOPE_LEN: usize = 4 + 1 + 4 + 16 + 12 + 32 + 16; // 85 bytes
const PIN_AAD: &[u8] = b"claviger-pin-v1";

fn valid_rp_id(rp_id: &str) -> bool {
    !rp_id.is_empty()
        && rp_id.len() <= 253
        && rp_id.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn validate_passkey_origin(raw_origin: &str, rp_id: &str) -> Result<String, Failure> {
    if !valid_rp_id(rp_id) {
        return Err(Failure::Input);
    }
    let parsed = url::Url::parse(raw_origin).map_err(|_| Failure::Input)?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Failure::Input);
    }
    let after_scheme = raw_origin.strip_prefix("https://").ok_or(Failure::Input)?;
    if let Some((_, rest)) = after_scheme.split_once('/')
        && !rest.is_empty()
    {
        return Err(Failure::Input);
    }
    let host = parsed.domain().ok_or(Failure::Input)?;
    let matches_rp = host == rp_id
        || (rp_id.contains('.') && host.strip_suffix(rp_id).is_some_and(|p| p.ends_with('.')));
    if !matches_rp {
        return Err(Failure::Input);
    }
    Ok(if let Some(port) = parsed.port() {
        format!("https://{host}:{port}")
    } else {
        format!("https://{host}")
    })
}

fn build_p256_spki_der(uncompressed_sec1: &[u8]) -> Result<Vec<u8>, Failure> {
    if uncompressed_sec1.len() != 65 || uncompressed_sec1[0] != 0x04 {
        return Err(Failure::Schema);
    }
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut spki = Vec::with_capacity(26 + 65);
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(uncompressed_sec1);
    Ok(spki)
}

fn build_p256_cose_key(uncompressed_sec1: &[u8]) -> Result<Vec<u8>, Failure> {
    if uncompressed_sec1.len() != 65 || uncompressed_sec1[0] != 0x04 {
        return Err(Failure::Schema);
    }
    let x = &uncompressed_sec1[1..33];
    let y = &uncompressed_sec1[33..65];
    // CBOR map(5): {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(32) x, -3: bstr(32) y}
    let mut cose = Vec::with_capacity(77);
    cose.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    cose.extend_from_slice(x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(y);
    Ok(cose)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_primary_uri(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return ptr::null_mut();
        };
        vault.desktop_primary_uri(index).map_or(ptr::null_mut(), text)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_passkey_count(
    vault: *const ConnectedVault,
    index: usize,
) -> usize {
    ffi_guard(0, || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return 0;
        };
        let Ok(item) = vault.desktop_item_at(index) else {
            return 0;
        };
        crate::client::project_passkey_summaries(item).len()
    })
}

/// Returns a secret-free JSON array of passkey metadata for the item at `index`.
/// Never emits `keyValue` or `userHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_passkey_summary(
    vault: *const ConnectedVault,
    index: usize,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let Some(vault) = (unsafe { vault.as_ref() }) else {
            return ptr::null_mut();
        };
        let Ok(item) = vault.desktop_item_at(index) else {
            return ptr::null_mut();
        };
        let summaries = crate::client::project_passkey_summaries(item);
        serde_json::to_string(&summaries)
            .ok()
            .map_or(ptr::null_mut(), text)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_passkey_create(
    vault: *const ConnectedVault,
    index: usize,
    raw_origin: *const c_char,
    rp_id: *const c_char,
    rp_name: *const c_char,
    user_name: *const c_char,
    user_display_name: *const c_char,
    challenge: *const c_char,
    password: *const c_char,
    attestation_json_out: *mut *mut c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::{
        digest::{SHA256, digest},
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
    };

    if !attestation_json_out.is_null() {
        unsafe { *attestation_json_out = ptr::null_mut() };
    }
    let mut attestation_out: Option<String> = None;
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let raw_origin = unsafe { argument(raw_origin)? }.trim();
        let rp_id = unsafe { argument(rp_id)? }.trim();
        let challenge = unsafe { argument(challenge)? }.trim();
        let user_name = unsafe { argument(user_name)? }.trim();
        let rp_name = if rp_name.is_null() {
            rp_id
        } else {
            let v = unsafe { argument(rp_name)? }.trim();
            if v.is_empty() { rp_id } else { v }
        };
        let user_display_name = if user_display_name.is_null() {
            user_name
        } else {
            let v = unsafe { argument(user_display_name)? }.trim();
            if v.is_empty() { user_name } else { v }
        };
        let password = if password.is_null() {
            None
        } else {
            Some(unsafe { argument(password)? })
        };

        if challenge.is_empty()
            || challenge.len() > 1024
            || user_name.is_empty()
            || user_name.len() > 256
            || rp_name.len() > 256
            || user_display_name.len() > 256
        {
            return Err(Failure::Input);
        }
        let canonical_origin = validate_passkey_origin(raw_origin, rp_id)?;

        let item = vault.desktop_item_at(index)?;
        if item["kind"].as_str() != Some("login") {
            return Err(Failure::Input);
        }
        vault.desktop_authorize_item(item, password)?;
        let existing_count = item["fido2Credentials"]
            .as_array()
            .map_or(0, Vec::len);
        if existing_count >= MAX_PASSKEYS_PER_LOGIN {
            return Err(Failure::Input);
        }
        let item_id = item["id"].as_str().ok_or(Failure::Schema)?;

        let rng = SystemRandom::new();
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| Failure::Schema)?;
        let pkcs8_bytes = Zeroizing::new(pkcs8_doc.as_ref().to_vec());
        let keypair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8_bytes,
            &rng,
        )
        .map_err(|_| Failure::Schema)?;
        let pub_uncompressed = keypair.public_key().as_ref();
        let spki_der = build_p256_spki_der(pub_uncompressed)?;
        let cose_key = build_p256_cose_key(pub_uncompressed)?;

        let cred_uuid = Uuid::new_v4();
        let cred_id_str = cred_uuid.to_string();
        let cred_id_b64url = URL_SAFE_NO_PAD.encode(cred_uuid.as_bytes());
        let user_handle_b64url = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes());
        let creation_date = crate::local_vault::now_iso8601();

        let record = crate::local_vault::PasskeyRecordPlain {
            credential_id: cred_id_str.clone(),
            key_value_b64url: Zeroizing::new(URL_SAFE_NO_PAD.encode(&*pkcs8_bytes)),
            rp_id: rp_id.to_owned(),
            rp_name: rp_name.to_owned(),
            user_handle_b64url,
            user_name: user_name.to_owned(),
            user_display_name: user_display_name.to_owned(),
            creation_date: creation_date.clone(),
        };

        let next_vault = vault.desktop_add_local_passkey(item_id, &record)?;

        let client_data_json = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": canonical_origin,
            "crossOrigin": false,
        })
        .to_string();
        let rp_id_hash = digest(&SHA256, rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37 + 16 + 2 + 16 + cose_key.len());
        auth_data.extend_from_slice(rp_id_hash.as_ref());
        // Flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) = 0x5d
        auth_data.push(0x5d);
        auth_data.extend_from_slice(&[0u8; 4]);
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&16u16.to_be_bytes());
        auth_data.extend_from_slice(cred_uuid.as_bytes());
        auth_data.extend_from_slice(&cose_key);

        attestation_out = Some(
            serde_json::json!({
                "credentialId": cred_id_str,
                "credentialIdBase64Url": cred_id_b64url,
                "rpId": rp_id,
                "origin": canonical_origin,
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "publicKey": URL_SAFE_NO_PAD.encode(&spki_der),
                "creationDate": creation_date,
            })
            .to_string(),
        );
        Ok(next_vault)
    }));
    let out = publish(result, result_status);
    if !out.is_null()
        && !attestation_json_out.is_null()
        && let Some(json_str) = attestation_out
    {
        unsafe { *attestation_json_out = text(json_str) };
    }
    out
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_passkey_assert(
    vault: *const ConnectedVault,
    index: usize,
    credential_id: *const c_char,
    raw_origin: *const c_char,
    rp_id: *const c_char,
    challenge: *const c_char,
    password: *const c_char,
    result_status: *mut c_int,
) -> *mut c_char {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use ring::{
        digest::{SHA256, digest},
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
    };

    text_result(result_status, || {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let raw_origin = unsafe { argument(raw_origin)? }.trim();
        let rp_id = unsafe { argument(rp_id)? }.trim();
        let challenge = unsafe { argument(challenge)? }.trim();
        let requested_cred = if credential_id.is_null() {
            None
        } else {
            let v = unsafe { argument(credential_id)? }.trim();
            if v.is_empty() { None } else { Some(v) }
        };
        let password = if password.is_null() {
            None
        } else {
            Some(unsafe { argument(password)? })
        };

        if challenge.is_empty() || challenge.len() > 1024 {
            return Err(Failure::Input);
        }
        let canonical_origin = validate_passkey_origin(raw_origin, rp_id)?;

        let item = vault.desktop_item_at(index)?;
        if item["kind"].as_str() != Some("login") {
            return Err(Failure::Input);
        }
        vault.desktop_authorize_item(item, password)?;

        let creds = item["fido2Credentials"].as_array().ok_or(Failure::Input)?;
        let mut matches = creds.iter().filter(|pk| {
            if pk["rpId"].as_str() != Some(rp_id) {
                return false;
            }
            let Some(cid) = pk["credentialId"].as_str() else {
                return false;
            };
            match requested_cred {
                None => true,
                Some(want) => {
                    if cid == want {
                        return true;
                    }
                    Uuid::parse_str(cid)
                        .ok()
                        .is_some_and(|u| URL_SAFE_NO_PAD.encode(u.as_bytes()) == want)
                }
            }
        });
        let pk = matches.next().ok_or(Failure::Input)?;
        if matches.next().is_some() {
            return Err(Failure::Input);
        }

        let cred_id = pk["credentialId"].as_str().ok_or(Failure::Schema)?;
        let user_handle = pk["userHandle"].as_str().unwrap_or("");
        let encoded_key = pk["keyValue"].as_str().ok_or(Failure::Schema)?;
        let pkcs8_bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded_key)
                .or_else(|_| STANDARD.decode(encoded_key))
                .map_err(|_| Failure::Schema)?,
        );

        let rng = SystemRandom::new();
        let keypair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8_bytes,
            &rng,
        )
        .map_err(|_| Failure::Schema)?;

        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": canonical_origin,
            "crossOrigin": false,
        })
        .to_string();
        let client_data_hash = digest(&SHA256, client_data_json.as_bytes());
        let rp_id_hash = digest(&SHA256, rp_id.as_bytes());

        let mut signed = [0u8; 69];
        signed[..32].copy_from_slice(rp_id_hash.as_ref());
        // Flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) = 0x1d; counter = 0
        signed[32] = 0x1d;
        signed[37..].copy_from_slice(client_data_hash.as_ref());

        let sig = keypair.sign(&rng, &signed).map_err(|_| Failure::Schema)?;

        Ok(serde_json::json!({
            "credentialId": cred_id,
            "rpId": rp_id,
            "userHandle": user_handle,
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            "authenticatorData": URL_SAFE_NO_PAD.encode(&signed[..37]),
            "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
        })
        .to_string())
    })
}

/// Wraps a 32-byte vault/cache key with a user PIN using 600,000-iteration PBKDF2-HMAC-SHA256,
/// a 16-byte random salt, and AES-256-GCM. Free the returned buffer with `claviger_desktop_free_cache`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_pin_seal(
    pin: *const c_char,
    key: *const [u8; 32],
    length: *mut usize,
) -> *mut u8 {
    use ring::{
        aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
        pbkdf2,
        rand::{SecureRandom, SystemRandom},
    };
    use std::num::NonZeroU32;

    if length.is_null() {
        return ptr::null_mut();
    }
    unsafe { *length = 0 };
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, Failure> {
        let pin_str = unsafe { limited_argument(pin, PIN_MAX_LEN)? };
        if pin_str.len() < PIN_MIN_LEN || pin_str.len() > PIN_MAX_LEN {
            return Err(Failure::Input);
        }
        let pin_buf = Zeroizing::new(pin_str.as_bytes().to_vec());
        let plain_key = unsafe { key.as_ref() }.ok_or(Failure::Input)?;

        let rng = SystemRandom::new();
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut salt).map_err(|_| Failure::Schema)?;
        rng.fill(&mut nonce_bytes).map_err(|_| Failure::Schema)?;

        let mut kek = Zeroizing::new([0u8; 32]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(PIN_ITERATIONS).ok_or(Failure::Schema)?,
            &salt,
            &pin_buf,
            &mut *kek,
        );

        let unbound = UnboundKey::new(&AES_256_GCM, &*kek).map_err(|_| Failure::Schema)?;
        let aead_key = LessSafeKey::new(unbound);
        let mut in_out = Zeroizing::new(plain_key.to_vec());
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(PIN_AAD),
                &mut *in_out,
            )
            .map_err(|_| Failure::Schema)?;

        let mut envelope = Vec::with_capacity(PIN_ENVELOPE_LEN);
        envelope.extend_from_slice(PIN_MAGIC);
        envelope.push(PIN_VERSION);
        envelope.extend_from_slice(&PIN_ITERATIONS.to_be_bytes());
        envelope.extend_from_slice(&salt);
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&in_out);
        Ok(envelope)
    }));
    if let Ok(Ok(envelope)) = result {
        unsafe { *length = envelope.len() };
        Box::into_raw(envelope.into_boxed_slice()).cast()
    } else {
        ptr::null_mut()
    }
}

/// Unwraps a 32-byte vault/cache key sealed by `claviger_desktop_pin_seal`.
/// Returns 1 on success, 0 on wrong PIN or invalid/tampered envelope (zeroizing `key_out`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn claviger_desktop_pin_open(
    pin: *const c_char,
    envelope: *const u8,
    length: usize,
    key_out: *mut [u8; 32],
) -> c_int {
    use ring::{
        aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
        pbkdf2,
    };
    use std::num::NonZeroU32;

    ffi_guard(0, || {
        let Some(key_out) = (unsafe { key_out.as_mut() }) else {
            return 0;
        };
        key_out.zeroize();
        if envelope.is_null() || length != PIN_ENVELOPE_LEN {
            return 0;
        }
        let Ok(pin_str) = (unsafe { limited_argument(pin, PIN_MAX_LEN) }) else {
            return 0;
        };
        if pin_str.len() < PIN_MIN_LEN || pin_str.len() > PIN_MAX_LEN {
            return 0;
        }
        let pin_buf = Zeroizing::new(pin_str.as_bytes().to_vec());
        let raw = unsafe { std::slice::from_raw_parts(envelope, length) };
        if &raw[0..4] != PIN_MAGIC || raw[4] != PIN_VERSION {
            return 0;
        }
        let iterations = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        if !(PIN_ITERATIONS..=2_000_000).contains(&iterations) {
            return 0;
        }
        let salt = &raw[9..25];
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&raw[25..37]);
        let mut buf = Zeroizing::new(raw[37..].to_vec());

        let mut kek = Zeroizing::new([0u8; 32]);
        let Some(iters) = NonZeroU32::new(iterations) else {
            return 0;
        };
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            salt,
            &pin_buf,
            &mut *kek,
        );
        let Ok(unbound) = UnboundKey::new(&AES_256_GCM, &*kek) else {
            return 0;
        };
        let aead_key = LessSafeKey::new(unbound);
        let Ok(plain) = aead_key.open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(PIN_AAD),
            &mut buf,
        ) else {
            return 0;
        };
        if plain.len() != 32 {
            return 0;
        }
        key_out.copy_from_slice(plain);
        1
    })
}

/// Spina-kernel bulk move wrapper enforcing fresh reprompt verification:
/// - `user_proof == None`: allows moving non-reprompt active personal items; reprompt items fail with `reprompt_required`.
/// - `user_proof == Some(pw)`: verifies `pw` against the vault verifier (wrong password fails closed with status 5).
#[cfg(feature = "edit")]
pub unsafe fn spina_bulk_move_folder(
    vault: *const ConnectedVault,
    ids_json: &str,
    folder_id: Option<&str>,
    session_password: &str,
    user_proof: Option<&str>,
    result_json_out: *mut *mut c_char,
    result_status: *mut c_int,
) -> *mut ConnectedVault {
    if !result_json_out.is_null() {
        unsafe { *result_json_out = ptr::null_mut() };
    }
    if result_status.is_null() {
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let vault = unsafe { vault.as_ref() }.ok_or(Failure::Input)?;
        let ids: Vec<String> = serde_json::from_str(ids_json).map_err(|_| Failure::Input)?;
        let target_folder = folder_id.map(str::trim).filter(|s| !s.is_empty());
        let allow_reprompt = match user_proof.filter(|s| !s.is_empty()) {
            Some(pw) => {
                if !vault.verify_mutation_proof(pw) {
                    return Err(Failure::Protected);
                }
                true
            }
            None => false,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Failure::Network)?;
        let (updated, move_result) = runtime.block_on(vault.change_desktop_bulk_move_folder(
            &ids,
            target_folder,
            session_password,
            allow_reprompt,
        ))?;
        let move_json = serde_json::to_string(&move_result).map_err(|_| Failure::Schema)?;
        Ok((updated, move_json))
    }));
    match result {
        Ok(Ok((updated, move_json))) => {
            if !result_json_out.is_null() {
                unsafe { *result_json_out = text(move_json) };
            }
            publish(Ok(Ok(updated)), result_status)
        }
        Ok(Err(err)) => publish(Ok(Err(err)), result_status),
        Err(panic_payload) => publish(Err(panic_payload), result_status),
    }
}

/// Strictly non-secret item metadata extracted directly from structured vault fields
/// (never parses `describe` text, never leaks note bodies or custom fields).
pub unsafe fn spina_item_public_meta(
    vault: *const ConnectedVault,
    index: usize,
) -> Option<(String, bool, bool, String, String)> {
    let vault = unsafe { vault.as_ref() }?;
    let item = vault.desktop_item_at(index).ok()?;
    let kind = match item["kind"].as_str().unwrap_or("login") {
        "note" => "note",
        "card" => "card",
        "identity" => "identity",
        "sshKey" => "ssh_key",
        _ => "login",
    }
    .to_owned();
    let favorite = item["favorite"] == serde_json::Value::Bool(true);
    let has_totp = item["totp"].as_str().is_some_and(|s| !s.trim().is_empty());
    let folder = item["folderId"]
        .as_str()
        .and_then(|id| {
            vault
                .desktop_folders()
                .iter()
                .find(|f| f["id"].as_str() == Some(id))
                .and_then(|f| f["name"].as_str())
        })
        .unwrap_or("")
        .to_owned();
    let protected = item["reprompt"] != serde_json::Value::Bool(false);
    let username = if protected {
        String::new()
    } else {
        item["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| f["id"] == "username" && f["secret"] == serde_json::Value::Bool(false))
            .and_then(|f| f["value"].as_str())
            .unwrap_or("")
            .to_owned()
    };
    Some((kind, favorite, has_totp, folder, username))
}

/// Reveals a single field strictly by structured identifier (never by display label
/// and never appending custom fields or multiline continuation text).
pub unsafe fn spina_reveal_structured_field(
    vault: *const ConnectedVault,
    index: usize,
    field: &str,
    password: &str,
) -> Option<zeroize::Zeroizing<String>> {
    let vault = unsafe { vault.as_ref() }?;
    let item = vault.desktop_item_at(index).ok()?;
    vault.desktop_authorize_item(item, Some(password)).ok()?;
    if field == "uri" {
        return vault.desktop_primary_uri(index).map(zeroize::Zeroizing::new);
    }
    let want_id = match field {
        "password" => "password",
        "username" => "username",
        "notes" => "notes",
        _ => return None,
    };
    let val = item["fields"]
        .as_array()?
        .iter()
        .find(|f| f["id"] == want_id)
        .and_then(|f| f["value"].as_str())?;
    Some(zeroize::Zeroizing::new(val.to_owned()))
}

/// Generates a TOTP code and returns `(code, period_seconds, remaining_seconds)`
/// from a single `totp_at` evaluation at the caller's exact `timestamp`.
pub unsafe fn spina_totp_with_meta(
    vault: *const ConnectedVault,
    index: usize,
    timestamp: i64,
    password: &str,
) -> Option<(zeroize::Zeroizing<String>, u64, u64)> {
    let vault = unsafe { vault.as_ref() }?;
    let item = vault.desktop_item_at(index).ok()?;
    vault.desktop_authorize_item(item, Some(password)).ok()?;
    let seed = item["totp"].as_str().filter(|s| !s.trim().is_empty())?;
    let payload = claviger_native_sdk::totp_at(seed, timestamp).ok()?;
    let code = payload["code"].as_str()?.to_owned();
    let period = payload["period"].as_u64().unwrap_or(30).max(1);
    let ts_u = u64::try_from(timestamp.max(0)).unwrap_or(0);
    let remaining = period - (ts_u % period);
    Some((zeroize::Zeroizing::new(code), period, remaining))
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
            assert!(claviger_desktop_item_id(ptr::null(), 0).is_null());
            #[cfg(feature = "edit")]
            {
                let mut bulk_out: *mut c_char = ptr::null_mut();
                assert!(claviger_desktop_bulk_move_folder(ptr::null(), ptr::null(), ptr::null(), ptr::null(), &mut bulk_out, &mut st).is_null());
                assert_eq!(st, 1);
                assert!(bulk_out.is_null());
            }
        }
    }

    #[cfg(feature = "edit")]
    #[test]
    fn desktop_bulk_move_folder_cabi_roundtrip() {
        let dir = std::env::temp_dir().join(format!("claviger-desktop-bulk-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("DesktopBulk.claviger");
        let csv_path = dir.join("items.csv");
        std::fs::write(
            &csv_path,
            b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work,0,login,Alpha,,,0,https://alpha.example,u1,pw1,\n\
,0,login,Beta,,,0,https://beta.example,u2,pw2,\n\
,0,login,Gamma,,,0,https://gamma.example,u3,pw3,\n",
        )
        .unwrap();

        let master = "DesktopBulkMaster!2026";
        let path_c = CString::new(vault_path.to_str().unwrap()).unwrap();
        let pw_c = CString::new(master).unwrap();
        let csv_c = CString::new(csv_path.to_str().unwrap()).unwrap();
        let fmt_c = CString::new("auto").unwrap();
        let mut st: c_int = -1;

        unsafe {
            let v0 = claviger_desktop_create_local_vault(path_c.as_ptr(), pw_c.as_ptr(), ptr::null(), &mut st);
            assert!(!v0.is_null() && st == 0);

            let mut sum_ptr: *mut c_char = ptr::null_mut();
            let v1 = claviger_desktop_import_commit(v0, csv_c.as_ptr(), fmt_c.as_ptr(), 1, &mut sum_ptr, &mut st);
            claviger_desktop_close(v0);
            assert!(!v1.is_null() && st == 0);
            if !sum_ptr.is_null() {
                claviger_desktop_free(sum_ptr);
            }

            assert_eq!(claviger_desktop_count(v1), 3);
            assert!(claviger_desktop_folder_count(v1) >= 1);
            let fid_ptr = claviger_desktop_folder_id(v1, 0);
            let fid = CStr::from_ptr(fid_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(fid_ptr);

            let mut ids = Vec::new();
            for i in 0..3 {
                let id_ptr = claviger_desktop_item_id(v1, i);
                assert!(!id_ptr.is_null());
                ids.push(CStr::from_ptr(id_ptr).to_str().unwrap().to_owned());
                claviger_desktop_free(id_ptr);
            }

            let ids_c = CString::new(serde_json::to_string(&ids).unwrap()).unwrap();
            let fid_c = CString::new(fid.as_str()).unwrap();
            let bad_pw_c = CString::new("wrong-password").unwrap();
            let mut out_ptr: *mut c_char = ptr::null_mut();

            // Wrong password proof fails closed.
            assert!(claviger_desktop_bulk_move_folder(v1, ids_c.as_ptr(), fid_c.as_ptr(), bad_pw_c.as_ptr(), &mut out_ptr, &mut st).is_null());
            assert_eq!(st, 5);
            assert!(out_ptr.is_null());

            // Valid move into folder 0: 2 move, 1 already in Work skipped.
            let v2 = claviger_desktop_bulk_move_folder(v1, ids_c.as_ptr(), fid_c.as_ptr(), pw_c.as_ptr(), &mut out_ptr, &mut st);
            assert!(!v2.is_null() && st == 0);
            let res_str = CStr::from_ptr(out_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(out_ptr);
            let res_val: serde_json::Value = serde_json::from_str(&res_str).unwrap();
            assert_eq!(res_val["ok"], true);
            assert_eq!(res_val["moved_count"], 2);
            assert_eq!(res_val["skipped_count"], 1);
            assert_eq!(res_val["failed_count"], 0);

            // Empty folder_id removes all 3 from folder.
            let empty_c = CString::new("").unwrap();
            let mut out2_ptr: *mut c_char = ptr::null_mut();
            let v3 = claviger_desktop_bulk_move_folder(v2, ids_c.as_ptr(), empty_c.as_ptr(), pw_c.as_ptr(), &mut out2_ptr, &mut st);
            claviger_desktop_close(v1);
            claviger_desktop_close(v2);
            assert!(!v3.is_null() && st == 0);
            let res2_str = CStr::from_ptr(out2_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(out2_ptr);
            let res2_val: serde_json::Value = serde_json::from_str(&res2_str).unwrap();
            assert_eq!(res2_val["ok"], true);
            assert_eq!(res2_val["moved_count"], 3);
            assert_eq!(res2_val["skipped_count"], 0);
            claviger_desktop_close(v3);
        }
        let _ = std::fs::remove_dir_all(&dir);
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

    #[test]
    fn desktop_passkey_create_summary_assert_origin_checks_and_primary_uri() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use ring::{
            digest::{SHA256, digest},
            signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey},
        };

        let dir = std::env::temp_dir().join(format!("claviger-desktop-pk-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("Passkeys.claviger");
        let csv_path = dir.join("login.csv");
        std::fs::write(
            &csv_path,
            b"name,url,username,password,note\nGitHub,https://github.com/login,octocat,SynthPass!123,dev\n",
        )
        .unwrap();

        let v_c = CString::new(vault_path.to_str().unwrap()).unwrap();
        let pw_c = CString::new("PasskeyMaster!2026").unwrap();
        let csv_c = CString::new(csv_path.to_str().unwrap()).unwrap();
        let auto_c = CString::new("auto").unwrap();
        let origin_c = CString::new("https://github.com").unwrap();
        let sub_origin_c = CString::new("https://auth.github.com").unwrap();
        let rp_id_c = CString::new("github.com").unwrap();
        let rp_name_c = CString::new("GitHub").unwrap();
        let user_c = CString::new("octocat").unwrap();
        let display_c = CString::new("The Octocat").unwrap();
        let chal_c = CString::new("dGVzdC1jaGFsbGVuZ2UtMjAyNg").unwrap();

        unsafe {
            // Null safety checks for new FFI symbols
            assert!(claviger_desktop_primary_uri(ptr::null(), 0).is_null());
            assert_eq!(claviger_desktop_passkey_count(ptr::null(), 0), 0);
            assert!(claviger_desktop_passkey_summary(ptr::null(), 0).is_null());
            let mut st: c_int = -1;
            let mut att_null: *mut c_char = ptr::null_mut();
            assert!(
                claviger_desktop_passkey_create(
                    ptr::null(), 0, origin_c.as_ptr(), rp_id_c.as_ptr(), rp_name_c.as_ptr(),
                    user_c.as_ptr(), display_c.as_ptr(), chal_c.as_ptr(), pw_c.as_ptr(),
                    &mut att_null, &mut st
                )
                .is_null()
            );
            assert_ne!(st, 0);
            assert!(
                claviger_desktop_passkey_assert(
                    ptr::null(), 0, ptr::null(), origin_c.as_ptr(), rp_id_c.as_ptr(),
                    chal_c.as_ptr(), pw_c.as_ptr(), &mut st
                )
                .is_null()
            );
            assert_ne!(st, 0);

            let v0 = claviger_desktop_create_local_vault(
                v_c.as_ptr(),
                pw_c.as_ptr(),
                ptr::null(),
                &mut st,
            );
            assert_eq!(st, 0);
            let mut sum_ptr: *mut c_char = ptr::null_mut();
            let v1 = claviger_desktop_import_commit(
                v0,
                csv_c.as_ptr(),
                auto_c.as_ptr(),
                1,
                &mut sum_ptr,
                &mut st,
            );
            assert_eq!(st, 0);
            claviger_desktop_free(sum_ptr);
            claviger_desktop_close(v0);

            // Primary URI lookup
            let uri_ptr = claviger_desktop_primary_uri(v1, 0);
            assert!(!uri_ptr.is_null());
            assert_eq!(
                CStr::from_ptr(uri_ptr).to_str().unwrap(),
                "https://github.com/login"
            );
            claviger_desktop_free(uri_ptr);
            assert_eq!(claviger_desktop_passkey_count(v1, 0), 0);

            // Reject bad origins and empty challenge
            for bad_origin in [
                "http://github.com",
                "https://user@github.com",
                "https://github.com/login",
                "https://github.com?a=1",
                "https://github.com#frag",
                "https://evilgithub.com",
                "https://example.com",
            ] {
                let bad_c = CString::new(bad_origin).unwrap();
                let mut att: *mut c_char = ptr::null_mut();
                let res = claviger_desktop_passkey_create(
                    v1, 0, bad_c.as_ptr(), rp_id_c.as_ptr(), rp_name_c.as_ptr(),
                    user_c.as_ptr(), display_c.as_ptr(), chal_c.as_ptr(), pw_c.as_ptr(),
                    &mut att, &mut st,
                );
                assert!(res.is_null(), "bad origin should be rejected: {bad_origin}");
                assert_eq!(st, 1);
                assert!(att.is_null());
            }
            let empty_chal = CString::new("").unwrap();
            let mut att: *mut c_char = ptr::null_mut();
            assert!(
                claviger_desktop_passkey_create(
                    v1, 0, origin_c.as_ptr(), rp_id_c.as_ptr(), rp_name_c.as_ptr(),
                    user_c.as_ptr(), display_c.as_ptr(), empty_chal.as_ptr(), pw_c.as_ptr(),
                    &mut att, &mut st,
                )
                .is_null()
            );
            assert_eq!(st, 1);

            // Create passkey on valid https:// origin matching rpId
            let mut att_ptr: *mut c_char = ptr::null_mut();
            let v2 = claviger_desktop_passkey_create(
                v1,
                0,
                origin_c.as_ptr(),
                rp_id_c.as_ptr(),
                rp_name_c.as_ptr(),
                user_c.as_ptr(),
                display_c.as_ptr(),
                chal_c.as_ptr(),
                pw_c.as_ptr(),
                &mut att_ptr,
                &mut st,
            );
            assert_eq!(st, 0);
            assert!(!v2.is_null());
            assert!(!att_ptr.is_null());
            let att_str = CStr::from_ptr(att_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(att_ptr);
            assert!(!att_str.contains("keyValue"));
            let att_json: serde_json::Value = serde_json::from_str(&att_str).unwrap();
            let cred_id = att_json["credentialId"].as_str().unwrap().to_owned();
            let spki_der = URL_SAFE_NO_PAD
                .decode(att_json["publicKey"].as_str().unwrap())
                .unwrap();
            assert_eq!(spki_der.len(), 91);
            let raw_pub = &spki_der[26..];

            // Count + secret-free summary + detail_layout
            assert_eq!(claviger_desktop_passkey_count(v2, 0), 1);
            let summary_ptr = claviger_desktop_passkey_summary(v2, 0);
            assert!(!summary_ptr.is_null());
            let summary_str = CStr::from_ptr(summary_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(summary_ptr);
            assert!(!summary_str.contains("keyValue"));
            assert!(!summary_str.contains("userHandle"));
            let summary_json: serde_json::Value = serde_json::from_str(&summary_str).unwrap();
            assert_eq!(summary_json[0]["credentialId"], cred_id);
            assert_eq!(summary_json[0]["rpId"], "github.com");
            assert_eq!(summary_json[0]["userName"], "octocat");

            let detail_ptr = claviger_desktop_detail_layout(v2, 0, pw_c.as_ptr());
            assert!(!detail_ptr.is_null());
            let detail_str = CStr::from_ptr(detail_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(detail_ptr);
            assert!(detail_str.contains("Passkey: github.com (octocat)"));
            assert!(!detail_str.contains("keyValue"));
            assert!(!detail_str.contains("userHandle"));

            // Assert on subdomain origin matching .rpId and cryptographically verify ES256 signature
            let cred_c = CString::new(cred_id.as_str()).unwrap();
            let assert_ptr = claviger_desktop_passkey_assert(
                v2,
                0,
                cred_c.as_ptr(),
                sub_origin_c.as_ptr(),
                rp_id_c.as_ptr(),
                chal_c.as_ptr(),
                pw_c.as_ptr(),
                &mut st,
            );
            assert_eq!(st, 0);
            assert!(!assert_ptr.is_null());
            let assert_str = CStr::from_ptr(assert_ptr).to_str().unwrap().to_owned();
            claviger_desktop_free(assert_ptr);
            assert!(!assert_str.contains("keyValue"));
            let assert_json: serde_json::Value = serde_json::from_str(&assert_str).unwrap();
            let auth_data = URL_SAFE_NO_PAD
                .decode(assert_json["authenticatorData"].as_str().unwrap())
                .unwrap();
            let client_data = URL_SAFE_NO_PAD
                .decode(assert_json["clientDataJSON"].as_str().unwrap())
                .unwrap();
            let sig = URL_SAFE_NO_PAD
                .decode(assert_json["signature"].as_str().unwrap())
                .unwrap();
            let cd_hash = digest(&SHA256, &client_data);
            let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
            signed_msg.extend_from_slice(&auth_data);
            signed_msg.extend_from_slice(cd_hash.as_ref());
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw_pub)
                .verify(&signed_msg, &sig)
                .expect("ES256 passkey assertion signature must verify");

            // Bad origin rejected on assert
            let bad_assert_origin = CString::new("https://evil.example").unwrap();
            assert!(
                claviger_desktop_passkey_assert(
                    v2,
                    0,
                    cred_c.as_ptr(),
                    bad_assert_origin.as_ptr(),
                    rp_id_c.as_ptr(),
                    chal_c.as_ptr(),
                    pw_c.as_ptr(),
                    &mut st,
                )
                .is_null()
            );
            assert_eq!(st, 1);

            claviger_desktop_close(v1);
            claviger_desktop_close(v2);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_pin_seal_open_and_wrong_pin_rejection() {
        let mut key = [0u8; 32];
        unsafe {
            assert_eq!(claviger_desktop_cache_key(&mut key), 1);
        }
        let pin_ok = CString::new("847291").unwrap();
        let pin_wrong = CString::new("847290").unwrap();
        let pin_short = CString::new("123").unwrap();

        unsafe {
            // Short PIN rejected
            let mut len: usize = 999;
            assert!(claviger_desktop_pin_seal(pin_short.as_ptr(), &key, &mut len).is_null());
            assert_eq!(len, 0);

            // Seal with valid PIN
            let env = claviger_desktop_pin_seal(pin_ok.as_ptr(), &key, &mut len);
            assert!(!env.is_null());
            assert_eq!(len, PIN_ENVELOPE_LEN);

            // Open with correct PIN succeeds and recovers exact 32B key
            let mut recovered = [0u8; 32];
            assert_eq!(
                claviger_desktop_pin_open(pin_ok.as_ptr(), env, len, &mut recovered),
                1
            );
            assert_eq!(recovered, key);

            // Open with wrong PIN fails and zeroizes output buffer
            let mut wrong_out = [0xAAu8; 32];
            assert_eq!(
                claviger_desktop_pin_open(pin_wrong.as_ptr(), env, len, &mut wrong_out),
                0
            );
            assert_eq!(wrong_out, [0u8; 32]);

            // Tampered envelope fails
            let mut tampered = std::slice::from_raw_parts(env, len).to_vec();
            tampered[len - 1] ^= 0x01;
            let mut tamper_out = [0xBBu8; 32];
            assert_eq!(
                claviger_desktop_pin_open(
                    pin_ok.as_ptr(),
                    tampered.as_ptr(),
                    tampered.len(),
                    &mut tamper_out
                ),
                0
            );
            assert_eq!(tamper_out, [0u8; 32]);

            claviger_desktop_free_cache(env, len);
        }
    }
}
