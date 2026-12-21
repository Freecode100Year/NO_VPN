//! 更新的 Windows 部分：WinHTTP 下载、SHA-256 校验、tar.exe 解压、替换文件。

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::ptr::null;

use novpn_win::ffi::wide;
use sha2::{Digest, Sha256};

use crate::update::{CURRENT, REPO, Release, hex, parse_release};

type HINTERNET = *mut c_void;

#[link(name = "winhttp", kind = "raw-dylib")]
unsafe extern "system" {
    fn WinHttpOpen(agent: *const u16, access: u32, proxy: *const u16, bypass: *const u16, flags: u32) -> HINTERNET;
    fn WinHttpSetTimeouts(h: HINTERNET, resolve: i32, connect: i32, send: i32, recv: i32) -> i32;
    fn WinHttpConnect(s: HINTERNET, host: *const u16, port: u16, reserved: u32) -> HINTERNET;
    fn WinHttpOpenRequest(c: HINTERNET, verb: *const u16, path: *const u16, version: *const u16, referrer: *const u16, accept: *const *const u16, flags: u32) -> HINTERNET;
    fn WinHttpSendRequest(r: HINTERNET, headers: *const u16, hlen: u32, opt: *const c_void, olen: u32, total: u32, ctx: usize) -> i32;
    fn WinHttpReceiveResponse(r: HINTERNET, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(r: HINTERNET, level: u32, name: *const u16, buf: *mut c_void, len: *mut u32, index: *mut u32) -> i32;
    fn WinHttpReadData(r: HINTERNET, buf: *mut c_void, len: u32, read: *mut u32) -> i32;
    fn WinHttpCloseHandle(h: HINTERNET) -> i32;
}

const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_DOWNLOAD: usize = 64 << 20;

struct H(HINTERNET);
impl Drop for H {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn last() -> u32 {
    novpn_win::ffi::last_error()
}

/// HTTPS GET，自动跟随重定向，使用系统代理设置。
pub fn https_get(url: &str, accept: &str) -> Result<Vec<u8>, String> {
    let rest = url.strip_prefix("https://").ok_or("只支持 https 地址")?;
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
    let agent = wide(&format!("NO_VPN-updater/{CURRENT}"));
    let s = H(unsafe { WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0) });
    if s.0.is_null() {
        return Err(format!("WinHttpOpen 失败（错误码 {}）", last()));
    }
    unsafe { WinHttpSetTimeouts(s.0, 10_000, 10_000, 15_000, 30_000) };
    let whost = wide(host);
    let c = H(unsafe { WinHttpConnect(s.0, whost.as_ptr(), 443, 0) });
    if c.0.is_null() {
        return Err(format!("无法连接 {host}（错误码 {}）", last()));
    }
    let verb = wide("GET");
    let wpath = wide(&path);
    let r = H(unsafe { WinHttpOpenRequest(c.0, verb.as_ptr(), wpath.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE) });
    if r.0.is_null() {
        return Err(format!("WinHttpOpenRequest 失败（错误码 {}）", last()));
    }
    let headers = wide(&format!("Accept: {accept}\r\n"));
    if unsafe { WinHttpSendRequest(r.0, headers.as_ptr(), u32::MAX, null(), 0, 0, 0) } == 0 || unsafe { WinHttpReceiveResponse(r.0, std::ptr::null_mut()) } == 0 {
        return Err(format!("无法访问 {host}（错误码 {}）。请检查网络，或稍后再试", last()));
    }
    let mut status = 0u32;
    let mut len = 4u32;
    unsafe { WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null(), (&mut status as *mut u32).cast(), &mut len, std::ptr::null_mut()) };
    let mut body = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut n = 0u32;
        if unsafe { WinHttpReadData(r.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) } == 0 {
            return Err(format!("下载中断（错误码 {}）", last()));
        }
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n as usize]);
        if body.len() > MAX_DOWNLOAD {
            return Err("下载内容过大".into());
        }
    }
    if status != 200 {
        return Err(match status {
            404 => "仓库还没有发布任何版本".into(),
            403 | 429 => "GitHub 暂时拒绝了请求（访问频率限制），请稍后再试".into(),
            _ => format!("服务器返回 HTTP {status}"),
        });
    }
    Ok(body)
}

/// 查询最新发布。
pub fn check() -> Result<Release, String> {
    let body = https_get(&format!("https://api.github.com/repos/{REPO}/releases/latest"), "application/vnd.github+json")?;
    let text = String::from_utf8_lossy(&body);
    parse_release(&text).ok_or_else(|| "最新发布里没有 Windows 压缩包".to_string())
}

/// 下载并解压到临时目录，返回解压后的程序目录。
pub fn download(rel: &Release, log: &dyn Fn(&str)) -> Result<PathBuf, String> {
    log(&format!("正在下载 {} ……", rel.zip_url));
    let zip = https_get(&rel.zip_url, "application/octet-stream")?;
    let sum = hex(&Sha256::digest(&zip));
    match &rel.digest {
        Some(d) if d.strip_prefix("sha256:") != Some(sum.as_str()) => return Err(format!("校验失败：下载文件的 SHA-256 是 {sum}，发布页记录的是 {d}。已放弃更新")),
        Some(_) => log(&format!("已下载 {} 字节，SHA-256 校验通过", zip.len())),
        None => log(&format!("已下载 {} 字节（该发布没有提供校验值），SHA-256 {sum}", zip.len())),
    }
    let dir = std::env::temp_dir().join(format!("no_vpn_update_{}", rel.tag.trim_start_matches('v')));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建临时目录：{e}"))?;
    let zpath = dir.join("package.zip");
    std::fs::write(&zpath, &zip).map_err(|e| format!("无法保存下载文件：{e}"))?;
    let tar = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from).join(r"System32\tar.exe");
    let st = std::process::Command::new(&tar).arg("-xf").arg(&zpath).arg("-C").arg(&dir).creation_flags(CREATE_NO_WINDOW).status().map_err(|e| format!("无法运行 {}：{e}", tar.display()))?;
    if !st.success() {
        return Err("解压失败".into());
    }
    let _ = std::fs::remove_file(&zpath);
    // 压缩包里有一层 NO_VPN-x.y.z-windows-x64 目录
    let root = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.join("no_vpn_gui.exe").is_file())
        .or_else(|| dir.join("no_vpn_gui.exe").is_file().then(|| dir.clone()))
        .ok_or("压缩包里没有 no_vpn_gui.exe")?;
    Ok(root)
}

fn files(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                files(&p, base, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.to_path_buf());
            }
        }
    }
}

/// 用新文件替换 `dest` 里的同名文件。正在运行的 exe/dll 不能覆盖但可以改名，
/// 所以旧文件先改名为 *.old（下次启动时删除），再复制新文件。内容相同的文件不动。
pub fn install_files(src: &Path, dest: &Path, log: &dyn Fn(&str)) -> Result<usize, String> {
    let mut list = Vec::new();
    files(src, src, &mut list);
    let mut changed = 0;
    let mut olds = Vec::new();
    for rel in list {
        let from = src.join(&rel);
        let to = dest.join(&rel);
        let new = std::fs::read(&from).map_err(|e| format!("无法读取 {}：{e}", from.display()))?;
        if std::fs::read(&to).is_ok_and(|old| old == new) {
            continue;
        }
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("无法创建 {}：{e}", parent.display()))?;
        }
        if to.exists() {
            let old = old_name(&to);
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&to, &old).map_err(|e| format!("无法替换 {}：{e}", to.display()))?;
            olds.push(old.to_string_lossy().into_owned());
            // 每改名一个就记一次，中途失败也能在下次启动时清理
            let _ = std::fs::write(dest.join(PENDING), olds.join("\n"));
        }
        std::fs::write(&to, &new).map_err(|e| format!("无法写入 {}：{e}", to.display()))?;
        log(&format!("已更新 {}", rel.display()));
        changed += 1;
    }
    Ok(changed)
}

fn old_name(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".old");
    PathBuf::from(s)
}

const PENDING: &str = "no_vpn_update.pending";

/// 删除上次更新改名留下的 *.old 文件（启动时调用）。只删除记录在案的文件。
pub fn cleanup(dir: &Path) {
    let list = dir.join(PENDING);
    let Ok(text) = std::fs::read_to_string(&list) else { return };
    let mut left = Vec::new();
    for l in text.lines().filter(|l| l.ends_with(".old")) {
        if std::fs::remove_file(l).is_err() && Path::new(l).exists() {
            left.push(l);
        }
    }
    if left.is_empty() {
        let _ = std::fs::remove_file(&list);
    } else {
        let _ = std::fs::write(&list, left.join("\n"));
    }
}
