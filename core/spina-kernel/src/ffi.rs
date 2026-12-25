//! Fixed 7-symbol `cabi-bytes v1` FFI boundary for `spina_kernel`.
//! All panics are caught here, handles are tracked in a ref-counted registry so
//! `spina_kernel_close` cannot cause a use-after-free during an active call,
//! and every secret-bearing JSON Value and `SpinaBuf` is zeroed before free.

use crate::KernelState;
use serde_json::Value;
use std::{
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use zeroize::{Zeroize, Zeroizing};

pub const SPINA_KERNEL_ABI_VERSION: u32 = 1;

pub const ERR_OK: i32 = 0;
pub const ERR_BAD_ARG: i32 = 1;
pub const ERR_INTERNAL: i32 = 2;
pub const ERR_COMMAND: i32 = 3;

#[repr(C)]
pub struct SpinaBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl SpinaBuf {
    const EMPTY: Self = Self {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
}

/// Opaque handle token (nonzero monotonic registry ID cast to `*mut SpinaKernelHandle`).
pub struct SpinaKernelHandle {
    _opaque: [u8; 0],
}

type HandleMap = HashMap<usize, Arc<Mutex<KernelState>>>;

fn handle_registry() -> &'static Mutex<HandleMap> {
    static REGISTRY: OnceLock<Mutex<HandleMap>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn next_handle_id() -> usize {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
    let mut id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    }
    id
}

fn lookup_handle(handle: *mut SpinaKernelHandle) -> Option<Arc<Mutex<KernelState>>> {
    let id = handle as usize;
    if id == 0 {
        return None;
    }
    let reg = handle_registry().lock().ok()?;
    reg.get(&id).cloned()
}

pub fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items.iter_mut() {
                zeroize_json_value(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

fn write_json_buf(out_buf: *mut SpinaBuf, value: &mut Value) -> i32 {
    if out_buf.is_null() {
        zeroize_json_value(value);
        return ERR_BAD_ARG;
    }
    let res = serde_json::to_vec(value);
    zeroize_json_value(value);
    let mut boxed = match res {
        Ok(b) => b,
        Err(_) => return ERR_INTERNAL,
    };
    let ptr = boxed.as_mut_ptr();
    let len = boxed.len();
    let cap = boxed.capacity();
    std::mem::forget(boxed);
    unsafe {
        *out_buf = SpinaBuf { ptr, len, cap };
    }
    ERR_OK
}

fn copy_input_zeroizing(ptr: *const u8, len: usize) -> Result<Zeroizing<Vec<u8>>, i32> {
    if len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    if ptr.is_null() || len > 16 * 1024 * 1024 {
        return Err(ERR_BAD_ARG);
    }
    let slice = unsafe { slice::from_raw_parts(ptr, len) };
    Ok(Zeroizing::new(slice.to_vec()))
}

#[unsafe(no_mangle)]
pub extern "C" fn spina_kernel_abi_version() -> u32 {
    SPINA_KERNEL_ABI_VERSION
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_kernel_open(
    cfg_ptr: *const u8,
    cfg_len: usize,
    out_handle: *mut *mut SpinaKernelHandle,
    out_buf: *mut SpinaBuf,
) -> i32 {
    if !out_buf.is_null() {
        unsafe { *out_buf = SpinaBuf::EMPTY };
    }
    if out_handle.is_null() || out_buf.is_null() {
        return ERR_BAD_ARG;
    }
    unsafe { *out_handle = ptr::null_mut() };
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = match copy_input_zeroizing(cfg_ptr, cfg_len) {
            Ok(b) => b,
            Err(code) => return code,
        };
        let state = match KernelState::open(&cfg) {
            Ok(s) => s,
            Err(msg) => {
                let mut err = serde_json::json!({ "ok": false, "error": msg });
                let _ = write_json_buf(out_buf, &mut err);
                return ERR_COMMAND;
            }
        };
        let mut snap = state.snapshot_json();
        let code = write_json_buf(out_buf, &mut snap);
        if code != ERR_OK {
            return code;
        }
        let id = next_handle_id();
        let Ok(mut reg) = handle_registry().lock() else {
            return ERR_INTERNAL;
        };
        reg.insert(id, Arc::new(Mutex::new(state)));
        unsafe { *out_handle = id as *mut SpinaKernelHandle };
        ERR_OK
    }))
    .unwrap_or(ERR_INTERNAL)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_kernel_dispatch(
    handle: *mut SpinaKernelHandle,
    cmd_ptr: *const u8,
    cmd_len: usize,
    out_buf: *mut SpinaBuf,
) -> i32 {
    if !out_buf.is_null() {
        unsafe { *out_buf = SpinaBuf::EMPTY };
    }
    if handle.is_null() || out_buf.is_null() {
        return ERR_BAD_ARG;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let cmd = match copy_input_zeroizing(cmd_ptr, cmd_len) {
            Ok(b) => b,
            Err(code) => return code,
        };
        let Some(arc) = lookup_handle(handle) else {
            return ERR_BAD_ARG;
        };
        let mut guard = match arc.lock() {
            Ok(g) => g,
            Err(_) => return ERR_INTERNAL,
        };
        match guard.dispatch_json(&cmd) {
            Ok(mut resp) => write_json_buf(out_buf, &mut resp),
            Err((code, msg)) => {
                let mut err = serde_json::json!({ "ok": false, "code": code, "error": msg });
                let _ = write_json_buf(out_buf, &mut err);
                ERR_COMMAND
            }
        }
    }))
    .unwrap_or(ERR_INTERNAL)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_kernel_snapshot(
    handle: *mut SpinaKernelHandle,
    out_buf: *mut SpinaBuf,
) -> i32 {
    if !out_buf.is_null() {
        unsafe { *out_buf = SpinaBuf::EMPTY };
    }
    if handle.is_null() || out_buf.is_null() {
        return ERR_BAD_ARG;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(arc) = lookup_handle(handle) else {
            return ERR_BAD_ARG;
        };
        let guard = match arc.lock() {
            Ok(g) => g,
            Err(_) => return ERR_INTERNAL,
        };
        let mut snap = guard.snapshot_json();
        write_json_buf(out_buf, &mut snap)
    }))
    .unwrap_or(ERR_INTERNAL)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_kernel_poll_effects(
    handle: *mut SpinaKernelHandle,
    max_items: u32,
    out_buf: *mut SpinaBuf,
) -> i32 {
    if !out_buf.is_null() {
        unsafe { *out_buf = SpinaBuf::EMPTY };
    }
    if handle.is_null() || out_buf.is_null() {
        return ERR_BAD_ARG;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(arc) = lookup_handle(handle) else {
            return ERR_BAD_ARG;
        };
        let mut guard = match arc.lock() {
            Ok(g) => g,
            Err(_) => return ERR_INTERNAL,
        };
        let items = guard.poll_effects(max_items as usize);
        let mut payload = serde_json::json!({ "effects": items });
        write_json_buf(out_buf, &mut payload)
    }))
    .unwrap_or(ERR_INTERNAL)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_kernel_close(handle: *mut SpinaKernelHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let id = handle as usize;
        if id != 0 {
            if let Ok(mut reg) = handle_registry().lock() {
                drop(reg.remove(&id));
            }
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_buf_free(buf: SpinaBuf) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buf.ptr.is_null() && buf.cap > 0 && buf.len <= buf.cap {
            let mut vec = unsafe { Vec::from_raw_parts(buf.ptr, buf.len, buf.cap) };
            vec.zeroize();
            drop(vec);
        }
    }));
}
