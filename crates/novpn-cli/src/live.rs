//! Windows side of `--auto`: run a strategy in a background thread and fetch
//! sites with WinHTTP (system TLS, certificates verified, no proxy).

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use novpn_core::replay::Engine;
use novpn_win::divert::{Divert, QueueParams};
use novpn_win::ffi::{exe_dir, last_error, wide};
use novpn_win::run::{Hooks, run};
use novpn_win::service::{self, SvcState};

use crate::auto::{Fail, Lab, Probe};
use crate::config;

type HINTERNET = *mut c_void;

#[link(name = "winhttp", kind = "raw-dylib")]
unsafe extern "system" {
    fn WinHttpOpen(agent: *const u16, access: u32, proxy: *const u16, bypass: *const u16, flags: u32) -> HINTERNET;
    fn WinHttpSetTimeouts(h: HINTERNET, resolve: i32, connect: i32, send: i32, recv: i32) -> i32;
    fn WinHttpSetOption(h: HINTERNET, option: u32, buf: *const c_void, len: u32) -> i32;
    fn WinHttpConnect(s: HINTERNET, host: *const u16, port: u16, reserved: u32) -> HINTERNET;
    fn WinHttpOpenRequest(c: HINTERNET, verb: *const u16, path: *const u16, version: *const u16, referrer: *const u16, accept: *const *const u16, flags: u32) -> HINTERNET;
    fn WinHttpSendRequest(r: HINTERNET, headers: *const u16, hlen: u32, opt: *const c_void, olen: u32, total: u32, ctx: usize) -> i32;
    fn WinHttpReceiveResponse(r: HINTERNET, reserved: *mut c_void) -> i32;
    fn WinHttpReadData(r: HINTERNET, buf: *mut c_void, len: u32, read: *mut u32) -> i32;
    fn WinHttpCloseHandle(h: HINTERNET) -> i32;
}

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
const WINHTTP_DISABLE_REDIRECTS: u32 = 2;
/// Some DPI devices let the handshake through and stall the download after
/// about 16 KB, so more than that is read when the page is long enough.
const READ_ENOUGH: usize = 64 * 1024;
const TOTAL_LIMIT: Duration = Duration::from_secs(10);

struct H(HINTERNET);
impl Drop for H {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn fail() -> Fail {
    match last_error() {
        12002 => Fail::Timeout,
        12007 => Fail::Dns,
        12029 => Fail::Connect,
        12030 | 12152 => Fail::Reset,
        12037 | 12038 | 12044 | 12045 | 12057 | 12157 | 12169 | 12170 | 12175 | 12179 => Fail::Cert,
        c => Fail::Other(c),
    }
}

fn check(h: HINTERNET) -> Result<H, Fail> {
    if h.is_null() { Err(fail()) } else { Ok(H(h)) }
}

/// GET https://host/ on a new connection. Any HTTP status counts: a verified
/// TLS connection means the real server answered.
fn fetch(host: &str) -> Probe {
    let t0 = Instant::now();
    let agent = wide("Mozilla/5.0");
    let (whost, verb, path) = (wide(host), wide("GET"), wide("/"));
    unsafe {
        let s = check(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0))?;
        WinHttpSetTimeouts(s.0, 5000, 5000, 5000, 6000);
        let c = check(WinHttpConnect(s.0, whost.as_ptr(), 443, 0))?;
        let r = check(WinHttpOpenRequest(c.0, verb.as_ptr(), path.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE))?;
        let off = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(r.0, WINHTTP_OPTION_DISABLE_FEATURE, (&off as *const u32).cast(), 4);
        if WinHttpSendRequest(r.0, null(), 0, null(), 0, 0, 0) == 0 || WinHttpReceiveResponse(r.0, null_mut()) == 0 {
            return Err(fail());
        }
        let mut buf = vec![0u8; 16 * 1024];
        let mut got = 0;
        while got < READ_ENOUGH {
            let mut n = 0u32;
            if WinHttpReadData(r.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) == 0 {
                return Err(fail());
            }
            if n == 0 {
                break;
            }
            got += n as usize;
            if t0.elapsed() > TOTAL_LIMIT {
                return Err(Fail::Timeout);
            }
        }
    }
    Ok(t0.elapsed().as_millis() as u32)
}

/// Stops the strategy under test. Only one search runs per process.
static STOP: AtomicBool = AtomicBool::new(false);

pub struct Live {
    engine: Option<JoinHandle<Result<(), String>>>,
    cancel: &'static AtomicBool,
}

impl Live {
    pub fn new(cancel: &'static AtomicBool) -> Result<Live, String> {
        if service::query("no_vpn") == Ok(SvcState::Running) {
            return Err("NO_VPN 服务正在运行，会影响测试结果。请先卸载服务（或执行 sc stop no_vpn），再进行自动优选".into());
        }
        Ok(Live { engine: None, cancel })
    }

    fn stop(&mut self) -> Result<(), String> {
        match self.engine.take() {
            None => Ok(()),
            Some(h) => {
                STOP.store(true, Ordering::SeqCst);
                h.join().unwrap_or_else(|_| Err("工作线程异常退出".into()))
            }
        }
    }
}

impl Lab for Live {
    fn apply(&mut self, conf: Option<&str>) -> Result<(), String> {
        self.stop()?;
        let Some(conf) = conf else { return Ok(()) };
        let mut cfg = config::parse(&config::split_config(conf)?)?;
        cfg.seed_for_live();
        let filter = cfg.wf.build()?;
        STOP.store(false, Ordering::SeqCst);
        // opened here, so the strategy is active before the first probe
        let mut divert = Divert::open(&exe_dir(), &filter, cfg.wf.priority, QueueParams { length: None, time_ms: None, size: None }, &STOP).map_err(|e| e.to_string())?;
        self.engine = Some(std::thread::spawn(move || {
            let mut engine = Engine::new(cfg.strategy, cfg.engine);
            let t0 = Instant::now();
            let now = move || t0.elapsed().as_millis() as u64;
            run(&mut divert, &mut engine, &STOP, Hooks { now_ms: &now, event: &mut |_| {}, log: &mut |_| {}, stats: None }).map(|_| ()).map_err(|e| e.to_string())
        }));
        Ok(())
    }

    fn probe(&mut self, sites: &[String]) -> Vec<Probe> {
        std::thread::scope(|s| {
            let hs: Vec<_> = sites.iter().map(|h| s.spawn(move || fetch(h))).collect();
            hs.into_iter().map(|h| h.join().unwrap_or(Err(Fail::Other(0)))).collect()
        })
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
