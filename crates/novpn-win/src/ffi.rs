//! Minimal hand written Win32 and WinDivert bindings.
//!
//! Win32 functions are imported with `raw-dylib` (no import libraries
//! needed). WinDivert.dll is LGPL: it is never linked, only loaded at run
//! time with `LoadLibraryExW` from the directory of no_vpn.exe, so users can
//! replace it with their own build.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;

use crate::addr::WinDivertAddress;
use crate::errors::WinError;

pub type HANDLE = *mut c_void;
pub type HMODULE = *mut c_void;
pub type BOOL = i32;
pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 258;
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;

#[repr(C)]
pub struct OVERLAPPED {
    pub Internal: usize,
    pub InternalHigh: usize,
    pub Offset: u32,
    pub OffsetHigh: u32,
    pub hEvent: HANDLE,
}

pub type CtrlHandler = unsafe extern "system" fn(u32) -> BOOL;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    pub fn GetLastError() -> u32;
    pub fn LoadLibraryExW(name: *const u16, file: HANDLE, flags: u32) -> HMODULE;
    pub fn GetProcAddress(m: HMODULE, name: *const u8) -> *mut c_void;
    pub fn FreeLibrary(m: HMODULE) -> BOOL;
    pub fn GetModuleFileNameW(m: HMODULE, buf: *mut u16, size: u32) -> u32;
    pub fn CreateMutexW(attr: *const c_void, owner: BOOL, name: *const u16) -> HANDLE;
    pub fn ReleaseMutex(h: HANDLE) -> BOOL;
    pub fn WaitForSingleObject(h: HANDLE, ms: u32) -> u32;
    pub fn CloseHandle(h: HANDLE) -> BOOL;
    pub fn CreateEventW(attr: *const c_void, manual: BOOL, initial: BOOL, name: *const u16) -> HANDLE;
    pub fn GetOverlappedResult(h: HANDLE, ov: *mut OVERLAPPED, n: *mut u32, wait: BOOL) -> BOOL;
    pub fn CancelIoEx(h: HANDLE, ov: *mut OVERLAPPED) -> BOOL;
    pub fn SetConsoleCtrlHandler(handler: Option<CtrlHandler>, add: BOOL) -> BOOL;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn SetConsoleOutputCP(cp: u32) -> BOOL;
    pub fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> BOOL;
    fn GetTokenInformation(token: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> BOOL;
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

/// The process token is elevated (running as administrator).
pub fn is_elevated() -> bool {
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret = 0u32;
        let ok = GetTokenInformation(tok, TOKEN_ELEVATION_CLASS, (&mut elevated as *mut u32).cast(), 4, &mut ret);
        CloseHandle(tok);
        ok != 0 && elevated != 0
    }
}

/// Directory containing the running executable.
pub fn exe_dir() -> std::path::PathBuf {
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let p = std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    p.parent().map(|d| d.to_path_buf()).unwrap_or_default()
}

type FnOpen = unsafe extern "C" fn(*const u8, i32, i16, u64) -> HANDLE;
type FnRecvEx = unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, u64, *mut WinDivertAddress, *mut u32, *mut OVERLAPPED) -> BOOL;
type FnSend = unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const WinDivertAddress) -> BOOL;
type FnShutdown = unsafe extern "C" fn(HANDLE, i32) -> BOOL;
type FnClose = unsafe extern "C" fn(HANDLE) -> BOOL;
type FnSetParam = unsafe extern "C" fn(HANDLE, i32, u64) -> BOOL;
type FnGetParam = unsafe extern "C" fn(HANDLE, i32, *mut u64) -> BOOL;
type FnCompile = unsafe extern "C" fn(*const u8, i32, *mut u8, u32, *mut *const u8, *mut u32) -> BOOL;

/// Function table of a dynamically loaded WinDivert.dll.
pub struct WinDivertLib {
    module: HMODULE,
    pub open: FnOpen,
    pub recv_ex: FnRecvEx,
    pub send: FnSend,
    pub shutdown: FnShutdown,
    pub close: FnClose,
    pub set_param: FnSetParam,
    pub get_param: FnGetParam,
    pub compile: FnCompile,
}

unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

impl WinDivertLib {
    /// Load WinDivert.dll by full path.
    pub fn load(path: &std::path::Path) -> Result<WinDivertLib, WinError> {
        let ps = path.to_string_lossy().into_owned();
        let w = wide(&ps);
        let module = unsafe { LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
        if module.is_null() {
            return Err(WinError::Load { path: ps, code: last_error() });
        }
        let sym = |name: &str| -> Result<*mut c_void, WinError> {
            let n: Vec<u8> = name.bytes().chain(std::iter::once(0)).collect();
            let p = unsafe { GetProcAddress(module, n.as_ptr()) };
            if p.is_null() { Err(WinError::Load { path: ps.clone(), code: crate::errors::ERROR_PROC_NOT_FOUND }) } else { Ok(p) }
        };
        let r = (|| {
            // SAFETY: signatures match windivert.h of WinDivert 2.2.
            unsafe {
                Ok(WinDivertLib {
                    module,
                    open: std::mem::transmute::<*mut c_void, FnOpen>(sym("WinDivertOpen")?),
                    recv_ex: std::mem::transmute::<*mut c_void, FnRecvEx>(sym("WinDivertRecvEx")?),
                    send: std::mem::transmute::<*mut c_void, FnSend>(sym("WinDivertSend")?),
                    shutdown: std::mem::transmute::<*mut c_void, FnShutdown>(sym("WinDivertShutdown")?),
                    close: std::mem::transmute::<*mut c_void, FnClose>(sym("WinDivertClose")?),
                    set_param: std::mem::transmute::<*mut c_void, FnSetParam>(sym("WinDivertSetParam")?),
                    get_param: std::mem::transmute::<*mut c_void, FnGetParam>(sym("WinDivertGetParam")?),
                    compile: std::mem::transmute::<*mut c_void, FnCompile>(sym("WinDivertHelperCompileFilter")?),
                })
            }
        })();
        if r.is_err() {
            unsafe { FreeLibrary(module) };
        }
        r
    }
}

impl Drop for WinDivertLib {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.module) };
    }
}
