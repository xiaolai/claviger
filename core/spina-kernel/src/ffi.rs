//! Fixed 7-symbol `cabi-bytes v1` FFI boundary for `spina_kernel`.
//! All panics are caught here and every freed `SpinaBuf` is zeroed before deallocation.

use crate::KernelState;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    sync::Mutex,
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

pub struct SpinaKernelHandle {
    inner: Mutex<KernelState>,
}

fn write_json_buf(out_buf: *mut SpinaBuf, value: &serde_json::Value) -> i32 {
    if out_buf.is_null() {
        return ERR_BAD_ARG;
    }
    let bytes = match serde_json::to_vec(value) {
        Ok(b) => b,
        Err(_) => return ERR_INTERNAL,
    };
    let mut boxed = bytes;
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
                let _ = write_json_buf(out_buf, &serde_json::json!({ "ok": false, "error": msg }));
                return ERR_COMMAND;
            }
        };
        let snap = state.snapshot_json();
        let handle = Box::into_raw(Box::new(SpinaKernelHandle {
            inner: Mutex::new(state),
        }));
        let code = write_json_buf(out_buf, &snap);
        if code != ERR_OK {
            unsafe { drop(Box::from_raw(handle)) };
            return code;
        }
        unsafe { *out_handle = handle };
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
        let h = unsafe { &*handle };
        let mut guard = match h.inner.lock() {
            Ok(g) => g,
            Err(_) => return ERR_INTERNAL,
        };
        match guard.dispatch_json(&cmd) {
            Ok(resp) => write_json_buf(out_buf, &resp),
            Err((code, msg)) => {
                let _ = write_json_buf(
                    out_buf,
                    &serde_json::json!({ "ok": false, "code": code, "error": msg }),
                );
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
        let h = unsafe { &*handle };
        let guard = match h.inner.lock() {
            Ok(g) => g,
            Err(_) => return ERR_INTERNAL,
        };
        write_json_buf(out_buf, &guard.snapshot_json())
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
        let h = unsafe { &*handle };
        let mut guard = match h.inner.lock() {
            Ok(g) => g,
            Err(_) => return ERR_INTERNAL,
        };
        let items = guard.poll_effects(max_items as usize);
        write_json_buf(out_buf, &serde_json::json!({ "effects": items }))
    }))
    .unwrap_or(ERR_INTERNAL)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn spina_kernel_close(handle: *mut SpinaKernelHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            unsafe { drop(Box::from_raw(handle)) };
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
