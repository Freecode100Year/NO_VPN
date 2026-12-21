//! A WinDivert handle at the network layer with batched overlapped receive.

use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::addr::WinDivertAddress;
use crate::errors::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_DATA, WinError};
use crate::ffi::*;
use crate::run::{PacketIo, Recv};

pub const BULK_MAX: usize = 128;
/// 3*64K, enough for 128 full size packets.
pub const PACKET_BUF_SIZE: usize = 196_608;
const POLL_MS: u32 = 50;
const LAYER_NETWORK: i32 = 0;
const PARAM_QUEUE_LENGTH: i32 = 0;
const PARAM_QUEUE_TIME: i32 = 1;
const PARAM_QUEUE_SIZE: i32 = 2;
const PARAM_VERSION_MAJOR: i32 = 3;
const PARAM_VERSION_MINOR: i32 = 4;
const SHUTDOWN_BOTH: i32 = 3;

/// Same name as winws/winws2 use: the driver start inside WinDivert.dll is
/// racy, sharing the name serializes us with zapret instances too.
const OPEN_MUTEX: &str = "Global\\winws_windivert_mutex";

pub struct Divert {
    lib: WinDivertLib,
    handle: HANDLE,
    event: HANDLE,
    ov: Box<OVERLAPPED>,
    pending: bool,
    buf: Vec<u8>,
    addrs: Vec<WinDivertAddress>,
    recv_len: u32,
    addr_len: u32,
    batch_len: usize,
    batch_count: usize,
    quit: &'static AtomicBool,
}

// The handle is used from one thread; sends from the same thread while a
// receive is pending are supported by WinDivert.
unsafe impl Send for Divert {}

/// Check a filter with WinDivertHelperCompileFilter (does not need the driver).
pub fn check_filter(lib: &WinDivertLib, filter: &str) -> Result<(), WinError> {
    let f: Vec<u8> = filter.bytes().chain(std::iter::once(0)).collect();
    let mut err: *const u8 = std::ptr::null();
    let mut pos: u32 = 0;
    let ok = unsafe { (lib.compile)(f.as_ptr(), LAYER_NETWORK, null_mut(), 0, &mut err, &mut pos) };
    if ok != 0 {
        return Ok(());
    }
    let msg = if err.is_null() {
        "未知错误".to_string()
    } else {
        unsafe { std::ffi::CStr::from_ptr(err.cast()) }.to_string_lossy().into_owned()
    };
    Err(WinError::Filter { msg, pos })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueParams {
    pub length: Option<u64>,
    pub time_ms: Option<u64>,
    pub size: Option<u64>,
}

impl Divert {
    /// Load `WinDivert.dll` from `dll_dir` and open a network layer handle.
    pub fn open(dll_dir: &Path, filter: &str, priority: i16, queue: QueueParams, quit: &'static AtomicBool) -> Result<Divert, WinError> {
        if !is_elevated() {
            return Err(WinError::NotAdmin);
        }
        let lib = WinDivertLib::load(&dll_dir.join("WinDivert.dll"))?;
        check_filter(&lib, filter)?;
        let f: Vec<u8> = filter.bytes().chain(std::iter::once(0)).collect();
        let (handle, code) = unsafe {
            let name = wide(OPEN_MUTEX);
            let m = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            if !m.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
                WaitForSingleObject(m, INFINITE);
            }
            let h = (lib.open)(f.as_ptr(), LAYER_NETWORK, priority, 0);
            let code = GetLastError();
            if !m.is_null() {
                ReleaseMutex(m);
                CloseHandle(m);
            }
            (h, code)
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(WinError::Open { code });
        }
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if event.is_null() {
            let code = last_error();
            unsafe { (lib.close)(handle) };
            return Err(WinError::Io { what: "CreateEvent", code });
        }
        for (p, v) in [(PARAM_QUEUE_LENGTH, queue.length), (PARAM_QUEUE_TIME, queue.time_ms), (PARAM_QUEUE_SIZE, queue.size)] {
            if let Some(v) = v {
                if unsafe { (lib.set_param)(handle, p, v) } == 0 {
                    let code = last_error();
                    unsafe {
                        (lib.close)(handle);
                        CloseHandle(event);
                    }
                    return Err(WinError::Io { what: "WinDivertSetParam", code });
                }
            }
        }
        Ok(Divert {
            lib,
            handle,
            event,
            ov: Box::new(OVERLAPPED { Internal: 0, InternalHigh: 0, Offset: 0, OffsetHigh: 0, hEvent: null_mut() }),
            pending: false,
            buf: vec![0; PACKET_BUF_SIZE],
            addrs: vec![WinDivertAddress::default(); BULK_MAX],
            recv_len: 0,
            addr_len: 0,
            batch_len: 0,
            batch_count: 0,
            quit,
        })
    }

    /// Driver version (major, minor).
    pub fn version(&self) -> (u64, u64) {
        let (mut a, mut b) = (0u64, 0u64);
        unsafe {
            (self.lib.get_param)(self.handle, PARAM_VERSION_MAJOR, &mut a);
            (self.lib.get_param)(self.handle, PARAM_VERSION_MINOR, &mut b);
        }
        (a, b)
    }

    fn start_recv(&mut self) -> Result<Option<Recv>, WinError> {
        *self.ov = OVERLAPPED { Internal: 0, InternalHigh: 0, Offset: 0, OffsetHigh: 0, hEvent: self.event };
        self.addr_len = (BULK_MAX * std::mem::size_of::<WinDivertAddress>()) as u32;
        self.recv_len = 0;
        let ok = unsafe {
            (self.lib.recv_ex)(
                self.handle,
                self.buf.as_mut_ptr().cast(),
                self.buf.len() as u32,
                &mut self.recv_len,
                0,
                self.addrs.as_mut_ptr(),
                &mut self.addr_len,
                &mut *self.ov,
            )
        };
        if ok != 0 {
            self.finish(self.recv_len as usize);
            return Ok(Some(Recv::Batch));
        }
        match last_error() {
            ERROR_IO_PENDING => {
                self.pending = true;
                Ok(None)
            }
            ERROR_INSUFFICIENT_BUFFER => Ok(Some(Recv::TooLarge)),
            ERROR_NO_DATA => Err(WinError::Other("WinDivert 句柄已关闭".into())),
            code => Err(WinError::Io { what: "WinDivertRecvEx", code }),
        }
    }

    fn finish(&mut self, len: usize) {
        self.batch_len = len;
        self.batch_count = self.addr_len as usize / std::mem::size_of::<WinDivertAddress>();
    }

    fn cancel(&mut self) {
        if self.pending {
            let mut n = 0u32;
            unsafe {
                CancelIoEx(self.handle, &mut *self.ov);
                GetOverlappedResult(self.handle, &mut *self.ov, &mut n, 1);
            }
            self.pending = false;
        }
    }
}

impl PacketIo for Divert {
    fn recv(&mut self) -> Result<Recv, WinError> {
        if !self.pending {
            if let Some(r) = self.start_recv()? {
                return Ok(r);
            }
        }
        // pending: wait up to POLL_MS so Ctrl-C and timers keep working
        match unsafe { WaitForSingleObject(self.event, POLL_MS) } {
            WAIT_TIMEOUT => {
                if self.quit.load(Ordering::Relaxed) {
                    self.cancel();
                }
                Ok(Recv::Idle)
            }
            WAIT_OBJECT_0 => {
                self.pending = false;
                let mut n = 0u32;
                if unsafe { GetOverlappedResult(self.handle, &mut *self.ov, &mut n, 0) } == 0 {
                    let code = last_error();
                    if code == ERROR_INSUFFICIENT_BUFFER {
                        return Ok(Recv::TooLarge);
                    }
                    return Err(WinError::Io { what: "WinDivertRecvEx", code });
                }
                self.finish(n as usize);
                Ok(Recv::Batch)
            }
            _ => Err(WinError::Io { what: "WaitForSingleObject", code: last_error() }),
        }
    }

    fn batch(&self) -> (&[u8], &[WinDivertAddress]) {
        (&self.buf[..self.batch_len], &self.addrs[..self.batch_count])
    }

    fn send(&self, data: &[u8], addr: &WinDivertAddress) -> Result<(), u32> {
        let ok = unsafe { (self.lib.send)(self.handle, data.as_ptr().cast(), data.len() as u32, null_mut(), addr) };
        if ok != 0 { Ok(()) } else { Err(last_error()) }
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        self.cancel();
        unsafe {
            (self.lib.shutdown)(self.handle, SHUTDOWN_BOTH);
            (self.lib.close)(self.handle);
            CloseHandle(self.event);
        }
    }
}

static CTRL_QUIT: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn ctrl_handler(_ty: u32) -> BOOL {
    CTRL_QUIT.store(true, Ordering::SeqCst);
    1
}

/// Install a Ctrl-C / Ctrl-Break / console close handler. Returns the quit flag.
pub fn install_ctrl_handler() -> &'static AtomicBool {
    unsafe {
        SetConsoleCtrlHandler(Some(ctrl_handler), 1);
    }
    &CTRL_QUIT
}

/// Prevent two NO_VPN instances with the same filter (like winws2 --wf-dup-check).
pub struct InstanceLock(HANDLE);

impl InstanceLock {
    pub fn acquire(filter: &str) -> Result<InstanceLock, WinError> {
        // FNV-1a
        let mut h: u32 = 0x811c_9dc5;
        for b in filter.bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        let name = wide(&format!("Global\\no_vpn_filter_{h:08x}"));
        let m = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        let err = last_error();
        // A mutex created by the service (LocalSystem) cannot be opened by an
        // administrator: ERROR_ACCESS_DENIED also means "already running".
        if (!m.is_null() && err == ERROR_ALREADY_EXISTS) || (m.is_null() && err == ERROR_ACCESS_DENIED) {
            if !m.is_null() {
                unsafe { CloseHandle(m) };
            }
            return Err(WinError::Other("已有一个使用相同过滤器的 NO_VPN 在运行（可能是已安装的服务）。如需同时运行，请加 --wf-dup-check=0".into()));
        }
        if m.is_null() {
            return Err(WinError::Io { what: "CreateMutex", code: err });
        }
        Ok(InstanceLock(m))
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Make the console print UTF-8 (Chinese messages).
pub fn console_utf8() {
    unsafe {
        SetConsoleOutputCP(65001);
    }
}

/// When started by double click (or by UAC elevation) the console closes on
/// exit and the error message is lost: wait for Enter if we own the console.
pub fn pause_if_own_console() {
    use std::io::IsTerminal;
    // 输出被重定向（脚本、隐藏窗口）时没人能看到提示，不要等待
    if !std::io::stderr().is_terminal() || !std::io::stdin().is_terminal() {
        return;
    }
    let mut list = [0u32; 4];
    let n = unsafe { GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32) };
    if n == 1 {
        eprintln!("按回车键退出……");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }
}
