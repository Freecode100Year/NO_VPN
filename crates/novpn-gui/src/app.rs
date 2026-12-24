//! The main window: preset list, argument editor, start/stop, service
//! install, live counters and a log view.

use std::cell::RefCell;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use novpn_cli::auto::{self, Outcome};
use novpn_cli::config::{self, Config};
use novpn_cli::live::Live;
use novpn_core::replay::{Engine, Event};
use novpn_win::divert::{Divert, InstanceLock, QueueParams};
use novpn_win::ffi::{exe_dir, is_elevated, wide};
use novpn_win::run::{Hooks, Stats, run};
use novpn_win::service::{self, SvcState};

use crate::presets::PRESETS;
use crate::update::{CURRENT, REPO_URL, Release, is_newer};
use crate::updater;
use crate::win32::*;

const SERVICE: &str = "no_vpn";
const SAVED: &str = "no_vpn_gui.conf";
const SERVICE_CONF: &str = "no_vpn.conf";
const SITES: &str = "no_vpn_gui.sites";
const LOG_MAX: i32 = 400_000;

const ID_PRESET: usize = 101;
const ID_LOAD: usize = 102;
const ID_CONFIG: usize = 103;
const ID_START: usize = 104;
const ID_STOP: usize = 105;
const ID_CHECK: usize = 106;
const ID_VERBOSE: usize = 107;
const ID_INSTALL: usize = 108;
const ID_UNINSTALL: usize = 109;
const ID_FOLDER: usize = 110;
const ID_CLEAR: usize = 111;
const ID_UPDATE: usize = 112;
const ID_LINK: usize = 113;
const ID_SITES: usize = 114;
const ID_AUTO: usize = 115;
const ID_STATUS: usize = 116;

static QUIT: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
struct Shared {
    logs: Mutex<Vec<String>>,
    stats: Mutex<Option<Stats>>,
}

impl Shared {
    fn log(&self, s: &str) {
        self.logs.lock().unwrap().push(s.to_string());
    }
}

#[derive(Default)]
struct Controls {
    lbl_preset: HWND,
    preset: HWND,
    load: HWND,
    lbl_sites: HWND,
    sites: HWND,
    auto: HWND,
    lbl_config: HWND,
    config: HWND,
    start: HWND,
    stop: HWND,
    check: HWND,
    verbose: HWND,
    install: HWND,
    uninstall: HWND,
    folder: HWND,
    status: HWND,
    svc: HWND,
    lbl_log: HWND,
    clear: HWND,
    log: HWND,
    link: HWND,
    version: HWND,
    update: HWND,
}

enum UpdResult {
    Checked(Result<Release, String>),
    Downloaded(Release, Result<PathBuf, String>),
}

struct App {
    hwnd: HWND,
    dpi: u32,
    font: isize,
    c: Controls,
    worker: Option<JoinHandle<Result<Stats, String>>>,
    /// 正在进行的自动优选。
    auto: Option<JoinHandle<Result<Outcome, String>>>,
    /// 优选出的配置（策略名、配置、结果），等 App 借用结束再询问是否载入。
    ask_auto: Option<(String, String, String)>,
    shared: Arc<Shared>,
    ticks: u32,
    svc_state: Option<SvcState>,
    upd: Option<JoinHandle<UpdResult>>,
    /// 发现新版本后，等 App 借用结束再弹出询问框。
    ask_update: Option<Release>,
    /// 用户在检查时点了按钮（手动检查才提示“已是最新”）。
    upd_manual: bool,
}

/// A message box to show once the App borrow has ended.
type Popup = Option<(String, u32)>;

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn hinst() -> isize {
    unsafe { GetModuleHandleW(null()) }
}

fn set_text(h: HWND, s: &str) {
    let w = wide(s);
    unsafe { SetWindowTextW(h, w.as_ptr()) };
}

fn get_text(h: HWND) -> String {
    let n = unsafe { GetWindowTextLengthW(h) };
    let mut buf = vec![0u16; n as usize + 1];
    let got = unsafe { GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..got.max(0) as usize])
}

fn to_crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn message_box(hwnd: HWND, text: &str, flags: u32) -> i32 {
    let t = wide(text);
    let title = wide("NO_VPN");
    unsafe { MessageBoxW(hwnd, t.as_ptr(), title.as_ptr(), flags) }
}

fn enable(h: HWND, on: bool) {
    unsafe { EnableWindow(h, i32::from(on)) };
}

fn saved_path() -> PathBuf {
    exe_dir().join(SAVED)
}

impl App {
    fn scale(&self, v: i32) -> i32 {
        v * self.dpi as i32 / 96
    }

    fn make_font(dpi: u32) -> isize {
        let face = wide("Microsoft YaHei UI");
        let h = -(10 * dpi as i32 / 72);
        unsafe { CreateFontW(h, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, face.as_ptr()) }
    }

    fn child(&self, class: &str, text: &str, style: u32, ex: u32, id: usize) -> HWND {
        let c = wide(class);
        let t = wide(text);
        let h = unsafe { CreateWindowExW(ex, c.as_ptr(), t.as_ptr(), WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, self.hwnd, id as isize, hinst(), null_mut()) };
        unsafe { SendMessageW(h, WM_SETFONT, self.font as usize, 1) };
        h
    }

    fn create(hwnd: HWND) -> App {
        let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        let mut a = App { hwnd, dpi, font: Self::make_font(dpi), c: Controls::default(), worker: None, auto: None, ask_auto: None, shared: Arc::default(), ticks: 0, svc_state: None, upd: None, ask_update: None, upd_manual: false };
        let btn = WS_TABSTOP;
        let multi = WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_NOHIDESEL;
        a.c.lbl_preset = a.child("STATIC", "预设：", SS_CENTERIMAGE, 0, 0);
        a.c.preset = a.child("COMBOBOX", "", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0, ID_PRESET);
        a.c.load = a.child("BUTTON", "载入预设", btn, 0, ID_LOAD);
        a.c.lbl_sites = a.child("STATIC", "测试网站：", SS_CENTERIMAGE, 0, 0);
        a.c.sites = a.child("EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, ID_SITES);
        a.c.auto = a.child("BUTTON", "自动优选", btn, 0, ID_AUTO);
        a.c.lbl_config = a.child("STATIC", "参数：与命令行或配置文件的写法相同，# 开头的行是注释。相对路径以程序所在目录为准。", SS_CENTERIMAGE | SS_ENDELLIPSIS, 0, 0);
        a.c.config = a.child("EDIT", "", multi | WS_HSCROLL | ES_AUTOHSCROLL | ES_WANTRETURN, WS_EX_CLIENTEDGE, ID_CONFIG);
        a.c.start = a.child("BUTTON", "启动", btn, 0, ID_START);
        a.c.stop = a.child("BUTTON", "停止", btn, 0, ID_STOP);
        a.c.check = a.child("BUTTON", "检查参数", btn, 0, ID_CHECK);
        a.c.verbose = a.child("BUTTON", "详细日志", btn | BS_AUTOCHECKBOX, 0, ID_VERBOSE);
        a.c.install = a.child("BUTTON", "安装为服务", btn, 0, ID_INSTALL);
        a.c.uninstall = a.child("BUTTON", "卸载服务", btn, 0, ID_UNINSTALL);
        a.c.folder = a.child("BUTTON", "打开程序目录", btn, 0, ID_FOLDER);
        a.c.status = a.child("STATIC", "未运行", SS_CENTERIMAGE | SS_ENDELLIPSIS, 0, ID_STATUS);
        a.c.svc = a.child("STATIC", "", SS_CENTERIMAGE | SS_ENDELLIPSIS, 0, 0);
        a.c.lbl_log = a.child("STATIC", "日志：", SS_CENTERIMAGE, 0, 0);
        a.c.clear = a.child("BUTTON", "清空日志", btn, 0, ID_CLEAR);
        a.c.log = a.child("EDIT", "", multi | ES_READONLY, WS_EX_CLIENTEDGE, 0);
        a.c.link = a.child("SysLink", &format!("项目地址：<a href=\"{REPO_URL}\">{REPO_URL}</a>"), WS_TABSTOP, 0, ID_LINK);
        a.c.version = a.child("STATIC", &format!("当前版本 {CURRENT}"), SS_CENTERIMAGE | SS_RIGHT, 0, 0);
        a.c.update = a.child("BUTTON", "更新", btn, 0, ID_UPDATE);
        unsafe {
            SendMessageW(a.c.config, EM_SETLIMITTEXT, 0, 0);
            SendMessageW(a.c.log, EM_SETLIMITTEXT, 0, 0);
        }
        for p in PRESETS {
            let w = wide(p.name);
            unsafe { SendMessageW(a.c.preset, CB_ADDSTRING, 0, w.as_ptr() as isize) };
        }
        unsafe { SendMessageW(a.c.preset, CB_SETCURSEL, 0, 0) };
        let text = std::fs::read_to_string(saved_path()).unwrap_or_else(|_| PRESETS[0].text.to_string());
        set_text(a.c.config, &to_crlf(&text));
        let sites = std::fs::read_to_string(exe_dir().join(SITES)).unwrap_or_default();
        set_text(a.c.sites, if sites.trim().is_empty() { auto::DEFAULT_SITES } else { sites.trim() });
        unsafe { SetWindowPos(hwnd, 0, 0, 0, a.scale(980), a.scale(740), SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE) };
        a.layout();
        a.set_running(false);
        a.refresh_service();
        a.append_log(&format!("NO_VPN {} 图形界面。程序目录：{}", env!("CARGO_PKG_VERSION"), exe_dir().display()));
        if !is_elevated() {
            a.append_log("警告：没有管理员权限，无法启动。请右键“以管理员身份运行”。");
        }
        updater::cleanup(&exe_dir());
        unsafe { SetTimer(hwnd, 1, 200, 0) };
        a
    }

    fn layout(&self) {
        let mut r = RECT::default();
        unsafe { GetClientRect(self.hwnd, &mut r) };
        let s = |v| self.scale(v);
        let (w, hgt) = (r.right, r.bottom);
        let m = s(10);
        let row = s(30);
        let bw = s(112);
        let gap = s(8);
        let mv = |h: HWND, x: i32, y: i32, cw: i32, ch: i32| unsafe {
            MoveWindow(h, x, y, cw.max(0), ch.max(0), 1);
        };
        let mut y = m;
        mv(self.c.lbl_preset, m, y, s(56), row);
        mv(self.c.preset, m + s(56), y + s(2), (w - 2 * m - s(56) - bw - gap).min(s(420)), s(300));
        let px = m + s(56) + (w - 2 * m - s(56) - bw - gap).min(s(420)) + gap;
        mv(self.c.load, px, y, bw, row);
        y += row + s(6);
        mv(self.c.lbl_sites, m, y, s(76), row);
        mv(self.c.sites, m + s(76), y + s(2), w - 2 * m - s(76) - bw - gap, s(26));
        mv(self.c.auto, w - m - bw, y, bw, row);
        y += row + s(6);
        mv(self.c.lbl_config, m, y, w - 2 * m, s(24));
        y += s(26);
        let fixed = y + gap + row + s(6) + s(26) + s(4) + row + s(4) + gap + row + m;
        let flex = (hgt - fixed).max(s(120));
        let cfg_h = flex * 45 / 100;
        mv(self.c.config, m, y, w - 2 * m, cfg_h);
        y += cfg_h + gap;
        let mut x = m;
        for h in [self.c.start, self.c.stop, self.c.check] {
            mv(h, x, y, bw, row);
            x += bw + gap;
        }
        mv(self.c.verbose, x + s(4), y, s(110), row);
        let mut rx = w - m;
        for h in [self.c.folder, self.c.uninstall, self.c.install] {
            rx -= bw;
            mv(h, rx, y, bw, row);
            rx -= gap;
        }
        y += row + s(6);
        mv(self.c.status, m, y, (w - 2 * m) * 62 / 100, s(26));
        mv(self.c.svc, m + (w - 2 * m) * 62 / 100, y, (w - 2 * m) * 38 / 100, s(26));
        y += s(26) + s(4);
        mv(self.c.lbl_log, m, y, s(80), row);
        mv(self.c.clear, w - m - bw, y, bw, row);
        y += row + s(4);
        let foot = hgt - m - row;
        mv(self.c.log, m, y, w - 2 * m, foot - gap - y);
        mv(self.c.update, w - m - bw, foot, bw, row);
        mv(self.c.version, w - m - bw - gap - s(160), foot, s(160), row);
        mv(self.c.link, m, foot + (row - s(20)) / 2, w - 2 * m - bw - gap - s(170), s(22));
    }

    fn dpi_changed(&mut self, dpi: u32, suggested: &RECT) {
        self.dpi = dpi.max(96);
        let old = self.font;
        self.font = Self::make_font(self.dpi);
        let c = &self.c;
        for h in [c.lbl_preset, c.preset, c.load, c.lbl_sites, c.sites, c.auto, c.lbl_config, c.config, c.start, c.stop, c.check, c.verbose, c.install, c.uninstall, c.folder, c.status, c.svc, c.lbl_log, c.clear, c.log, c.link, c.version, c.update] {
            unsafe { SendMessageW(h, WM_SETFONT, self.font as usize, 1) };
        }
        unsafe {
            DeleteObject(old);
            SetWindowPos(self.hwnd, 0, suggested.left, suggested.top, suggested.right - suggested.left, suggested.bottom - suggested.top, SWP_NOZORDER | SWP_NOACTIVATE);
        }
        self.layout();
    }

    fn append_log(&self, s: &str) {
        let h = self.c.log;
        let mut n = unsafe { GetWindowTextLengthW(h) };
        unsafe {
            if n > LOG_MAX {
                SendMessageW(h, EM_SETSEL, 0, (LOG_MAX / 2) as isize);
                let empty = wide("");
                SendMessageW(h, EM_REPLACESEL, 0, empty.as_ptr() as isize);
                n = GetWindowTextLengthW(h);
            }
            SendMessageW(h, EM_SETSEL, n as usize, n as isize);
            let t = wide(&format!("{}\r\n", to_crlf(s)));
            SendMessageW(h, EM_REPLACESEL, 0, t.as_ptr() as isize);
            SendMessageW(h, EM_SCROLLCARET, 0, 0);
        }
    }

    fn config_text(&self) -> String {
        get_text(self.c.config).replace("\r\n", "\n")
    }

    fn save_text(&self) {
        let _ = std::fs::write(saved_path(), self.config_text());
    }

    fn parse(&self, verbose: bool) -> Result<(Config, String), String> {
        let mut args = config::expand_args(config::split_config(&self.config_text())?)?;
        if verbose {
            args.push("--debug=1".into());
        }
        let cfg = config::parse(&args)?;
        if cfg.service.install.is_some() || cfg.service.uninstall.is_some() || cfg.service.run {
            return Err("请用界面上的“安装为服务 / 卸载服务”按钮，不要在参数里写 --install-service".into());
        }
        if cfg.auto.is_some() {
            return Err("请用界面上的“自动优选”按钮，不要在参数里写 --auto".into());
        }
        if cfg.replay.input.is_some() {
            return Err("界面不支持 --replay-pcap，请使用命令行版本 no_vpn.exe".into());
        }
        let filter = cfg.wf.build()?;
        Ok((cfg, filter))
    }

    fn verbose(&self) -> bool {
        unsafe { SendMessageW(self.c.verbose, BM_GETCHECK, 0, 0) == 1 }
    }

    fn running(&self) -> bool {
        self.worker.is_some() || self.auto.is_some()
    }

    fn set_running(&self, on: bool) {
        enable(self.c.start, !on);
        enable(self.c.stop, on);
        enable(self.c.check, !on);
        enable(self.c.load, !on);
        enable(self.c.auto, !on);
        enable(self.c.verbose, !on);
        unsafe { SendMessageW(self.c.config, EM_SETREADONLY, usize::from(on), 0) };
    }

    fn start(&mut self) -> Popup {
        if self.running() {
            return None;
        }
        self.save_text();
        let (cfg, filter) = match self.parse(self.verbose()) {
            Ok(x) => x,
            Err(e) => {
                self.append_log(&format!("参数错误：{e}"));
                return Some((format!("参数错误：\n{e}"), MB_ICONERROR));
            }
        };
        for n in &cfg.notices {
            self.append_log(&format!("提示：{n}"));
        }
        if cfg.debug != config::DebugTarget::Off {
            self.append_log(&format!("WinDivert 过滤器：{filter}"));
        }
        QUIT.store(false, Ordering::SeqCst);
        *self.shared.stats.lock().unwrap() = None;
        let sh = self.shared.clone();
        self.append_log("正在启动……");
        self.worker = Some(std::thread::spawn(move || worker(cfg, filter, &sh)));
        self.set_running(true);
        set_text(self.c.status, "正在启动……");
        None
    }

    /// 逐个测试内置策略。
    fn start_auto(&mut self) -> Popup {
        if self.running() {
            return None;
        }
        let text = get_text(self.c.sites);
        let sites = match auto::parse_sites(&text) {
            Ok(s) => s,
            Err(e) => return Some((e, MB_ICONERROR)),
        };
        let _ = std::fs::write(exe_dir().join(SITES), text.trim());
        QUIT.store(false, Ordering::SeqCst);
        *self.shared.stats.lock().unwrap() = None;
        let sh = self.shared.clone();
        self.auto = Some(std::thread::spawn(move || {
            let mut lab = Live::new(&QUIT)?;
            auto::search(&mut lab, &sites, auto::DEFAULT_ROUNDS, &mut |l| sh.log(l))
        }));
        self.set_running(true);
        set_text(self.c.status, "正在自动优选，通常需要几分钟。点“停止”可取消");
        None
    }

    fn auto_finished(&mut self, r: Result<Outcome, String>) -> Popup {
        self.set_running(false);
        let (status, popup) = match r {
            Ok(Outcome::NotNeeded) => ("自动优选完成：不需要策略", Some(("这些网站不使用策略也能正常打开，不需要 NO_VPN。\n如果有打不开的网站，请把它填到“测试网站”里再试。".to_string(), MB_ICONINFORMATION))),
            Ok(Outcome::NothingWorks) => ("自动优选完成：没有找到有效的策略", Some(("内置策略都不能稳定打开受阻的网站。\n原因可能是 IP 被封锁或 DNS 结果被篡改，这些情况改变报文没有作用。".to_string(), MB_ICONINFORMATION))),
            Ok(Outcome::Found { name, conf, summary }) => {
                self.append_log(&format!("自动优选选出：{name}\n{summary}"));
                self.ask_auto = Some((name.to_string(), conf, summary));
                ("自动优选完成", None)
            }
            Err(_) if QUIT.load(Ordering::SeqCst) => ("自动优选已取消", None),
            Err(e) => {
                self.append_log(&format!("自动优选失败：{e}"));
                ("自动优选失败，详见日志", Some((format!("自动优选失败：\n{e}"), MB_ICONERROR)))
            }
        };
        self.append_log(status);
        set_text(self.c.status, status);
        popup
    }

    /// “停止”按钮。自动优选要等当前一轮网络请求结束，不在界面线程里等待。
    fn stop_clicked(&mut self) {
        if self.auto.is_some() {
            QUIT.store(true, Ordering::SeqCst);
            enable(self.c.stop, false);
            set_text(self.c.status, "正在取消自动优选……");
        } else {
            self.stop();
        }
    }

    fn stop(&mut self) {
        if let Some(h) = self.auto.take() {
            QUIT.store(true, Ordering::SeqCst);
            let r = h.join().unwrap_or_else(|_| Err("工作线程异常退出".into()));
            self.drain_logs();
            self.auto_finished(r);
            self.ask_auto = None;
        }
        if let Some(w) = self.worker.take() {
            QUIT.store(true, Ordering::SeqCst);
            let r = w.join().unwrap_or_else(|_| Err("工作线程异常退出".into()));
            self.drain_logs();
            self.finished(r);
        }
    }

    fn finished(&mut self, r: Result<Stats, String>) -> Popup {
        self.set_running(false);
        match r {
            Ok(st) => {
                let t = format!("已停止。{}", stats_text(&st));
                self.append_log(&t);
                set_text(self.c.status, &t);
                None
            }
            Err(e) => {
                self.append_log(&format!("错误：{e}"));
                set_text(self.c.status, "启动失败，详见日志");
                Some((e, MB_ICONERROR))
            }
        }
    }

    fn drain_logs(&self) {
        let lines: Vec<String> = std::mem::take(&mut *self.shared.logs.lock().unwrap());
        if !lines.is_empty() {
            self.append_log(&lines.join("\n"));
        }
    }

    fn timer(&mut self) -> Popup {
        self.drain_logs();
        let mut popup = None;
        if self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            let w = self.worker.take().unwrap();
            let r = w.join().unwrap_or_else(|_| Err("工作线程异常退出".into()));
            self.drain_logs();
            popup = self.finished(r);
        } else if self.auto.as_ref().is_some_and(|h| h.is_finished()) {
            let r = self.auto.take().unwrap().join().unwrap_or_else(|_| Err("工作线程异常退出".into()));
            self.drain_logs();
            popup = self.auto_finished(r);
        } else if self.running() {
            if let Some(st) = *self.shared.stats.lock().unwrap() {
                set_text(self.c.status, &format!("运行中 · {}", stats_text(&st)));
            }
        }
        if self.upd.as_ref().is_some_and(|h| h.is_finished()) {
            let r = self.upd.take().unwrap().join();
            if let Ok(r) = r {
                if let Some(p) = self.update_result(r) {
                    popup = Some(p);
                }
            } else {
                self.update_idle();
            }
        }
        self.ticks += 1;
        if self.ticks % 5 == 0 {
            self.refresh_service();
        }
        popup
    }

    fn update_idle(&self) {
        set_text(self.c.update, "更新");
        enable(self.c.update, true);
    }

    /// 后台检查最新发布。`manual` = 用户点了按钮（自动检查时不提示“已是最新”）。
    fn check_update(&mut self, manual: bool) {
        if self.upd.is_some() {
            return;
        }
        self.upd_manual = manual;
        set_text(self.c.update, "正在检查…");
        enable(self.c.update, false);
        self.upd = Some(std::thread::spawn(|| UpdResult::Checked(updater::check())));
    }

    fn begin_download(&mut self, rel: Release) {
        if self.upd.is_some() {
            return;
        }
        set_text(self.c.update, "正在下载…");
        enable(self.c.update, false);
        let sh = self.shared.clone();
        self.upd = Some(std::thread::spawn(move || {
            let r = updater::download(&rel, &|s| sh.log(s));
            UpdResult::Downloaded(rel, r)
        }));
    }

    fn update_result(&mut self, r: UpdResult) -> Option<(String, u32)> {
        self.update_idle();
        match r {
            UpdResult::Checked(Err(e)) => {
                self.append_log(&format!("检查更新失败：{e}"));
                self.upd_manual.then(|| (format!("检查更新失败：\n{e}"), MB_ICONERROR))
            }
            UpdResult::Checked(Ok(rel)) => {
                if is_newer(&rel.tag, CURRENT) {
                    self.append_log(&format!("发现新版本 {}（当前 {CURRENT}）", rel.tag));
                    set_text(self.c.update, &format!("更新到 {}", rel.tag));
                    self.ask_update = Some(rel);
                    None
                } else {
                    self.append_log(&format!("已是最新版本（当前 {CURRENT}，最新发布 {}）", rel.tag));
                    self.upd_manual.then(|| (format!("已是最新版本。\n当前 {CURRENT}，最新发布 {}。", rel.tag), MB_ICONINFORMATION))
                }
            }
            UpdResult::Downloaded(_, Err(e)) => {
                self.append_log(&format!("更新失败：{e}"));
                Some((format!("更新失败：\n{e}"), MB_ICONERROR))
            }
            UpdResult::Downloaded(rel, Ok(dir)) => self.apply_update(&rel, &dir),
        }
    }

    /// 停止引擎，替换文件，重启服务，打开新版界面并关闭自己。
    fn apply_update(&mut self, rel: &Release, dir: &std::path::Path) -> Option<(String, u32)> {
        self.stop();
        let sh = self.shared.clone();
        let n = match updater::install_files(dir, &exe_dir(), &|s| sh.log(s)) {
            Ok(n) => n,
            Err(e) => {
                self.drain_logs();
                self.append_log(&format!("更新失败：{e}"));
                return Some((format!("更新失败：\n{e}\n\n已替换的文件会在下次启动时恢复为新版本，也可以到发布页手动下载：\n{}", rel.page()), MB_ICONERROR));
            }
        };
        self.drain_logs();
        let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(dir));
        if n == 0 {
            return Some(("文件已经是最新的，无需替换。".into(), MB_ICONINFORMATION));
        }
        if service::query(SERVICE) == Ok(SvcState::Running) {
            match service::restart(SERVICE) {
                Ok(()) => self.append_log("服务已重启，正在使用新版本。"),
                Err(e) => self.append_log(&format!("重启服务失败：{e}。请在“卸载服务”后重新安装")),
            }
        }
        self.save_text();
        match std::process::Command::new(exe_dir().join("no_vpn_gui.exe")).spawn() {
            Ok(_) => {
                unsafe { PostMessageW(self.hwnd, WM_CLOSE, 0, 0) };
                None
            }
            Err(e) => Some((format!("已更新到 {}，但无法自动重新打开界面（{e}）。请手动启动 no_vpn_gui.exe。", rel.tag), MB_ICONINFORMATION)),
        }
    }

    fn open_url(&self, url: &str) {
        let op = wide("open");
        let u = wide(url);
        unsafe { ShellExecuteW(self.hwnd, op.as_ptr(), u.as_ptr(), null(), null(), SW_SHOWNORMAL) };
    }

    fn refresh_service(&mut self) {
        let st = service::query(SERVICE).ok();
        if st == self.svc_state && self.ticks > 0 {
            return;
        }
        self.svc_state = st;
        let t = match st {
            Some(SvcState::NotInstalled) => "服务：未安装",
            Some(SvcState::Running) => "服务：运行中（开机自启）",
            Some(SvcState::Stopped) => "服务：已安装，未运行",
            Some(SvcState::Starting) => "服务：正在启动",
            Some(SvcState::Stopping) => "服务：正在停止",
            Some(SvcState::Other(_)) | None => "服务：状态未知",
        };
        set_text(self.c.svc, t);
        let installed = !matches!(st, Some(SvcState::NotInstalled));
        enable(self.c.install, !installed);
        enable(self.c.uninstall, installed);
    }

    fn check(&mut self) {
        self.save_text();
        match self.parse(false) {
            Ok((cfg, filter)) => {
                for n in &cfg.notices {
                    self.append_log(&format!("提示：{n}"));
                }
                self.append_log(&format!("{}WinDivert 过滤器：{filter}\n参数检查通过。", config::summary(&cfg)));
            }
            Err(e) => self.append_log(&format!("参数错误：{e}")),
        }
    }

    fn load_preset(&mut self) {
        let i = unsafe { SendMessageW(self.c.preset, CB_GETCURSEL, 0, 0) };
        if let Some(p) = usize::try_from(i).ok().and_then(|i| PRESETS.get(i)) {
            set_text(self.c.config, &to_crlf(p.text));
            self.append_log(&format!("已载入预设：{}", p.name));
        }
    }

    fn install(&mut self) -> Popup {
        let cli = exe_dir().join("no_vpn.exe");
        if !cli.exists() {
            return Some((format!("找不到 {}。\n服务运行的是命令行版本，请把 no_vpn.exe 放在同一目录。", cli.display()), MB_ICONERROR));
        }
        if let Err(e) = self.parse(false) {
            return Some((format!("参数错误：\n{e}"), MB_ICONERROR));
        }
        let conf = exe_dir().join(SERVICE_CONF);
        let q = format!(
            "当前参数将保存到\n{}\n并安装为开机自动运行的 Windows 服务“{SERVICE}”。\n服务会一直工作，直到在这里卸载。{}\n\n继续吗？",
            conf.display(),
            if self.running() { "\n界面中正在运行的实例会先停止。" } else { "" }
        );
        if message_box(self.hwnd, &q, MB_YESNO | MB_ICONQUESTION) != IDYES {
            return None;
        }
        self.stop();
        self.save_text();
        if let Err(e) = std::fs::write(&conf, self.config_text()) {
            return Some((format!("无法写入 {}：{e}", conf.display()), MB_ICONERROR));
        }
        let args = vec![format!("--workdir={}", exe_dir().display()), format!("@{}", conf.display())];
        let r = service::install(SERVICE, &cli, &args);
        self.refresh_service();
        match r {
            Ok(()) => {
                self.append_log(&format!("服务已安装并启动。服务日志：{}", exe_dir().join(format!("{SERVICE}-service.log")).display()));
                None
            }
            Err(e) => {
                self.append_log(&format!("安装服务失败：{e}"));
                Some((format!("安装服务失败：\n{e}"), MB_ICONERROR))
            }
        }
    }

    fn uninstall(&mut self) -> Popup {
        if message_box(self.hwnd, &format!("停止并删除服务“{SERVICE}”吗？"), MB_YESNO | MB_ICONQUESTION) != IDYES {
            return None;
        }
        let r = service::uninstall(SERVICE);
        self.refresh_service();
        match r {
            Ok(()) => {
                self.append_log("服务已停止并删除。");
                None
            }
            Err(e) => Some((format!("卸载服务失败：\n{e}"), MB_ICONERROR)),
        }
    }

    fn command(&mut self, id: usize, code: u32) -> Popup {
        if code != BN_CLICKED {
            return None;
        }
        match id {
            ID_START => return self.start(),
            ID_STOP => self.stop_clicked(),
            ID_AUTO => return self.start_auto(),
            ID_CHECK => self.check(),
            ID_LOAD => self.load_preset(),
            ID_INSTALL => return self.install(),
            ID_UNINSTALL => return self.uninstall(),
            ID_CLEAR => set_text(self.c.log, ""),
            ID_UPDATE => self.check_update(true),
            ID_FOLDER => {
                let op = wide("open");
                let dir = wide(&exe_dir().to_string_lossy());
                unsafe { ShellExecuteW(self.hwnd, op.as_ptr(), dir.as_ptr(), null(), null(), SW_SHOWNORMAL) };
            }
            _ => {}
        }
        None
    }
}

fn stats_text(st: &Stats) -> String {
    format!("捕获 {} 个包，生成 {} 个，替换/丢弃 {} 个，发送失败 {} 次", st.captured, st.generated, st.dropped, st.send_errors)
}

fn worker(mut cfg: Config, filter: String, sh: &Shared) -> Result<Stats, String> {
    cfg.seed_for_live();
    let _lock = if cfg.dup_check { Some(InstanceLock::acquire(&filter).map_err(|e| e.to_string())?) } else { None };
    let queue = QueueParams { length: cfg.queue.0, time_ms: cfg.queue.1, size: cfg.queue.2 };
    let mut divert = Divert::open(&exe_dir(), &filter, cfg.wf.priority, queue, &QUIT).map_err(|e| e.to_string())?;
    let (ma, mi) = divert.version();
    sh.log(&format!("WinDivert 驱动 {ma}.{mi} 已打开，开始工作。"));
    let mut engine = Engine::new(cfg.strategy, cfg.engine);
    let t0 = Instant::now();
    let now = move || t0.elapsed().as_millis() as u64;
    let mut event = |e: &Event| match e {
        Event::AutoHostAdded { profile, file, host } => {
            sh.log(&format!("自动列表：profile {} 添加 {host} → {file}", profile + 1));
            let r = std::fs::OpenOptions::new().create(true).append(true).open(file).and_then(|mut f| std::io::Write::write_all(&mut f, format!("{host}\n").as_bytes()));
            if let Err(err) = r {
                sh.log(&format!("写入自动列表 {file} 失败：{err}"));
            }
        }
    };
    let mut stats = |st: &Stats| *sh.stats.lock().unwrap() = Some(*st);
    run(&mut divert, &mut engine, &QUIT, Hooks { now_ms: &now, event: &mut event, log: &mut |s| sh.log(s), stats: Some(&mut stats) }).map_err(|e| e.to_string())
}

fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok().and_then(|mut a| a.as_mut().map(f)))
}

fn show(hwnd: HWND, p: Popup) {
    if let Some((text, flags)) = p {
        message_box(hwnd, &text, MB_OK | flags);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            let app = App::create(hwnd);
            APP.with(|a| *a.borrow_mut() = Some(app));
            0
        }
        WM_SIZE => {
            with_app(|a| a.layout());
            0
        }
        WM_GETMINMAXINFO => {
            let dpi = with_app(|a| a.dpi).unwrap_or(96) as i32;
            let mm = unsafe { &mut *(l as *mut MINMAXINFO) };
            mm.ptMinTrackSize = POINT { x: 760 * dpi / 96, y: 560 * dpi / 96 };
            0
        }
        WM_DPICHANGED => {
            let r = unsafe { *(l as *const RECT) };
            with_app(|a| a.dpi_changed((w & 0xffff) as u32, &r));
            0
        }
        WM_COMMAND => {
            let p = with_app(|a| a.command(w & 0xffff, (w >> 16) as u32)).flatten();
            show(hwnd, p);
            0
        }
        WM_TIMER => {
            let p = with_app(|a| a.timer()).flatten();
            show(hwnd, p);
            if let Some((name, conf, summary)) = with_app(|a| a.ask_auto.take()).flatten() {
                let q = format!("找到有效的策略：{name}\n\n{summary}\n\n载入到参数框并启动吗？参数框里现在的内容会被替换。");
                if message_box(hwnd, &q, MB_YESNO | MB_ICONQUESTION) == IDYES {
                    let p = with_app(|a| {
                        set_text(a.c.config, &to_crlf(&conf));
                        a.start()
                    })
                    .flatten();
                    show(hwnd, p);
                }
            }
            if let Some(rel) = with_app(|a| a.ask_update.take()).flatten() {
                let q = format!(
                    "发现新版本 {}（当前 {CURRENT}）。\n\n「是 / Yes」：下载并自动更新。会先停止界面里正在运行的实例，替换程序文件，重启已安装的服务，然后重新打开界面。\n「否 / No」：打开发布页查看更新内容。\n「取消 / Cancel」：暂不更新。",
                    rel.tag
                );
                match message_box(hwnd, &q, MB_YESNOCANCEL | MB_ICONQUESTION) {
                    IDYES => {
                        with_app(|a| a.begin_download(rel));
                    }
                    IDNO => {
                        with_app(|a| a.open_url(&rel.page()));
                    }
                    _ => {}
                }
            }
            0
        }
        WM_NOTIFY => {
            let n = unsafe { &*(l as *const NMHDR) };
            if n.idFrom == ID_LINK && (n.code == NM_CLICK || n.code == NM_RETURN) {
                with_app(|a| a.open_url(REPO_URL));
            }
            0
        }
        WM_CLOSE => {
            with_app(|a| {
                // 进程退出会关闭 WinDivert 句柄，不必等优选的网络请求结束
                if a.auto.take().is_some() {
                    QUIT.store(true, Ordering::SeqCst);
                }
                a.stop();
                a.save_text();
            });
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            APP.with(|a| {
                if let Ok(mut a) = a.try_borrow_mut() {
                    if let Some(app) = a.take() {
                        unsafe { DeleteObject(app.font) };
                    }
                }
            });
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, w, l) },
    }
}

pub fn main() {
    // relative paths in the arguments (hostlists, autohostlist) live next to the program
    let _ = std::env::set_current_dir(exe_dir());
    let icc = INITCOMMONCONTROLSEX { dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32, dwICC: ICC_LINK_CLASS | ICC_STANDARD_CLASSES };
    unsafe { InitCommonControlsEx(&icc) };
    let class = wide("NO_VPN_GUI");
    let title = wide("NO_VPN");
    unsafe {
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst(),
            hIcon: LoadIconW(0, IDI_APPLICATION as *const u16),
            hCursor: LoadCursorW(0, IDC_ARROW as *const u16),
            hbrBackground: COLOR_BTNFACE + 1,
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
            hIconSm: 0,
        };
        RegisterClassExW(&wc);
        let hwnd = CreateWindowExW(0, class.as_ptr(), title.as_ptr(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, 980, 740, 0, 0, hinst(), null_mut());
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &mut msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}
