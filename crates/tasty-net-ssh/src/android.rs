//! The one Android OS call of this crate: the NDK's `android_getnetworkblockedreason`, which
//! gives the reason Android blocked a socket and clears it (docs/design/mobile.md "직접 LAN
//! 연결", docs/design/crates.md "unsafe 규칙"). The function came with API 37 and this crate is
//! built for API 29, so it is not linked: it is looked up once while the process runs, and
//! where it is not there no reason is read.
//!
//! This is the only module of the crate that allows `unsafe` (the crate root denies it).
#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::OnceLock;

/// `int32_t android_getnetworkblockedreason(int sockfd)` (NDK r30
/// `sysroot/usr/include/android/multinetwork.h`, `__INTRODUCED_IN(37)`): the socket's block
/// reason (`enum NetworkBlockedReason`), or a negative POSIX error.
type BlockedReasonFn = unsafe extern "C" fn(c_int) -> i32;

/// The symbol's name, NUL-terminated.
const SYMBOL: &std::ffi::CStr = c"android_getnetworkblockedreason";
/// The NDK library that defines it (the API 37 stub of the NDK puts it in `libandroid.so`).
const LIBRARY: &std::ffi::CStr = c"libandroid.so";

/// The function, looked up once in `libandroid.so` (an NDK library apps may open): the library
/// is opened for it with `dlopen(RTLD_NOW)` and its handle is held for the process (never
/// closed), so the library stays loaded while the pointer is used.
fn blocked_reason_fn() -> Option<BlockedReasonFn> {
    static FOUND: OnceLock<Option<BlockedReasonFn>> = OnceLock::new();
    *FOUND.get_or_init(|| {
        // SAFETY: `LIBRARY` is a NUL-terminated string that lives for the program, and
        // `RTLD_NOW` is a valid mode; `dlopen` only reads the name.
        let library = unsafe { libc::dlopen(LIBRARY.as_ptr(), libc::RTLD_NOW) };
        if library.is_null() {
            return None;
        }
        // SAFETY: `library` is a handle `dlopen` returned, and it is never passed to `dlclose`;
        // `SYMBOL` is a NUL-terminated string that lives for the program, and `dlsym` only
        // reads it.
        let symbol = unsafe { libc::dlsym(library, SYMBOL.as_ptr()) };
        if symbol.is_null() {
            return None;
        }
        // SAFETY: the symbol is the NDK function declared above, with that C signature. It
        // stays valid for the process: it is in `libandroid.so`, whose handle above is held
        // and never closed, so the library is not unloaded. A function pointer and a data
        // pointer have the same size on Android's targets.
        Some(unsafe { std::mem::transmute::<*mut c_void, BlockedReasonFn>(symbol) })
    })
}

/// The block reason Android recorded for the socket of `fd` (and clears), or `None` when this
/// Android has no `android_getnetworkblockedreason` (before API 37).
pub(crate) fn network_blocked_reason(fd: &OwnedFd) -> Option<i32> {
    let read = blocked_reason_fn()?;
    // SAFETY: `fd` is an open descriptor this crate owns for the whole call, and the function
    // only reads and clears the reason recorded for that socket.
    Some(unsafe { read(fd.as_raw_fd()) })
}
