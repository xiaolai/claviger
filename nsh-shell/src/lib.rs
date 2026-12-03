use dispatch2::DispatchQueue;
use nsh_core::access::Capabilities;
use nsh_platform_macos::{
    App, AppOptions, AppView, Root,
    objc2::{MainThreadMarker, rc::Retained},
};
use std::{
    ffi::c_void,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

mod ui;

const ACTION: &str = "claviger.action";
const STATE: &str = "claviger.state";
const FOCUS: &str = "claviger.focus";
type Callback = extern "C" fn(*mut c_void, *const u8, usize);

struct ShellHandle {
    view: Rc<AppView>,
    alive: Arc<AtomicBool>,
}

// The Swift host calls each entry point on the AppKit main thread. The callback
// receives borrowed bytes on that thread and may use them only during the call.
#[unsafe(no_mangle)]
extern "C" fn claviger_nsh_create(callback: Callback, context: *mut c_void) -> *mut c_void {
    let Some(main) = MainThreadMarker::new() else {
        return std::ptr::null_mut();
    };
    let view = AppView::new(
        main,
        AppOptions {
            size: (995, 625),
            ..Default::default()
        },
    );
    view.set_fps_monitor(false);
    let alive = Arc::new(AtomicBool::new(true));
    let callback_alive = alive.clone();
    let context = context as usize;
    view.host().handle(ACTION, move |call| {
        let Ok(bytes) = serde_json::to_vec(call.data()) else {
            return;
        };
        let alive = callback_alive.clone();
        DispatchQueue::main().exec_async(move || {
            if alive.load(Ordering::Relaxed) {
                callback(context as *mut c_void, bytes.as_ptr(), bytes.len());
            }
        });
    });
    let mut grants = Capabilities::default();
    grants.host.push(ACTION.into());
    let root = Root::of::<ui::Shell>().capabilities(grants);
    view.load(App::Rust(root));
    Box::into_raw(Box::new(ShellHandle { view, alive })).cast()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn claviger_nsh_view(shell: *mut c_void) -> *const c_void {
    let Some(shell) = (unsafe { shell.cast::<ShellHandle>().as_ref() }) else {
        return std::ptr::null();
    };
    Retained::as_ptr(&shell.view.view()).cast()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn claviger_nsh_update(shell: *mut c_void, state: *const u8, len: usize) -> bool {
    let Some(shell) = (unsafe { shell.cast::<ShellHandle>().as_ref() }) else {
        return false;
    };
    if state.is_null() || len == 0 {
        return false;
    }
    let bytes = unsafe { std::slice::from_raw_parts(state, len) };
    serde_json::from_slice(bytes)
        .is_ok_and(|snapshot| shell.view.host().send(STATE, snapshot).is_ok())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn claviger_nsh_focus_search(shell: *mut c_void) {
    if let Some(shell) = unsafe { shell.cast::<ShellHandle>().as_ref() } {
        let _ = shell.view.host().send(FOCUS, serde_json::Value::Null);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn claviger_nsh_destroy(shell: *mut c_void) {
    if !shell.is_null() {
        let shell = unsafe { Box::from_raw(shell.cast::<ShellHandle>()) };
        shell.alive.store(false, Ordering::Relaxed);
        shell.view.stop();
    }
}
