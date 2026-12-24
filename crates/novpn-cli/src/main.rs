//! no_vpn: packet level DPI desync for Windows (WinDivert based).

use novpn_cli::{config, pcap};

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::process::ExitCode;

use config::{Config, DebugTarget};
use novpn_core::replay::{Engine, Event};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO_URL: &str = "https://github.com/Freecode100Year/NO_VPN";

const HELP: &str = r#"NO_VPN —— Windows 报文级 DPI 对抗工具（基于 WinDivert，参数兼容 winws2）

用法：
  no_vpn [选项...]
  no_vpn @配置文件 [选项...]  从文件读取选项（可与命令行选项混用）

常用示例：
  no_vpn --wf-tcp-out=80,443 --wf-udp-out=443 ^
    --filter-tcp=80,443 --payload=tls_client_hello,http_req ^
    --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1,midsld ^
    --new --filter-udp=443 --filter-l7=quic --payload=quic_initial ^
    --lua-desync=fake:blob=fake_default_quic:repeats=6

通用：
  --help                    显示本帮助
  --version                 显示版本
  --auto[=网站,网站...]     自动优选：依次测试内置策略，找出能打开这些网站的一种，写入配置文件
                            （只测试 HTTPS；测试期间会短暂影响本机其它 HTTPS 连接）
  --auto-out=文件           自动优选结果的保存位置，默认 no_vpn_auto.conf（已存在则覆盖）
  --auto-rounds=N           每种策略测试几轮（1-10，默认 2）
  --dry-run                 只检查参数，不启动捕获
  --install-service[=服务名]  把本次的其余参数安装为开机自启的 Windows 服务（默认名 no_vpn）
                            并立即启动；日志写到 no_vpn.exe 同目录的 服务名-service.log
  --uninstall-service[=服务名]  停止并删除服务
  --debug=0|1|@文件         调试日志（1 = 输出到终端）
  --comment=任意文本        注释，被忽略
  --ctrack-timeouts=S:E:F[:U]  连接跟踪超时（秒），默认 60:300:60:60
  --ctrack-disable[=0|1]    关闭连接跟踪（范围过滤、自动列表、重组都依赖它）
  --reasm-disable[=tls_client_hello]  关闭 TLS ClientHello 重组
  --reasm-timeout=毫秒      等待 ClientHello 后续分段的最长时间，默认 1000
  --blob=名字:[+偏移]@文件|0xHEX  定义数据块，供动作通过 blob=名字 引用
                            内置：fake_default_tls fake_default_http fake_default_quic
  --hostlist-auto-debug=文件  （接受但目前不写入）

WinDivert 过滤器（决定哪些包进入用户态）：
  --wf-tcp-out=端口列表     出站 TCP 目的端口，如 80,443 或 1000-2000，~ 表示取反
  --wf-tcp-in=端口列表      入站 TCP 源端口
  --wf-udp-out=端口列表     出站 UDP 目的端口
  --wf-udp-in=端口列表      入站 UDP 源端口
  --wf-l3=ipv4|ipv6         只捕获 IPv4 或 IPv6
  --wf-tcp-empty=0|1        是否捕获无负载的 TCP ACK（默认 0，开启会显著增加 CPU 占用）
  --wf-iface=索引[.子索引]  只捕获指定网卡
  --wf-icmp-in/out=类型[:代码]  --wf-ipp-in/out=协议号
  --wf-raw=过滤器|@文件     完整的原始过滤器，替代以上全部
  --wf-raw-part=过滤器|@文件  以 OR 方式追加的部分过滤器，可多次
  --wf-raw-filter=过滤器|@文件 以 AND 方式追加的过滤器
  --wf-filter-lan=0|1       排除局域网地址（默认 1）
  --wf-filter-loopback=0|1  排除回环（默认 1）
  --wf-priority=N           WinDivert 优先级 -30000..30000
  --wf-dup-check=0|1        禁止相同过滤器重复运行（默认 1）
  --wf-save=文件            把生成的过滤器写入文件后退出
  --wf-queue-length=N --wf-queue-time=毫秒 --wf-queue-size=字节   WinDivert 队列参数

策略（profile，按顺序匹配，第一个匹配的生效）：
  --new[=名字]              开始新的 profile
  --name=名字  --skip  --template[=名字]  --import=模板名
  --filter-l3=ipv4|ipv6     --filter-tcp=端口列表|*   --filter-udp=端口列表|*
  --filter-l7=协议列表      http tls quic dtls unknown
  --ipset=文件  --ipset-ip=列表  --ipset-exclude=文件  --ipset-exclude-ip=列表
  --hostlist=文件  --hostlist-domains=列表  --hostlist-exclude=文件  --hostlist-exclude-domains=列表
  --hostlist-auto=文件      自动发现被封锁的域名并写入文件
  --hostlist-auto-fail-threshold=N (3)  --hostlist-auto-fail-time=秒 (60)
  --hostlist-auto-retrans-threshold=N (3)  --hostlist-auto-retrans-maxseq=N (32768)
  --hostlist-auto-retrans-reset=0|1 (1)  --hostlist-auto-incoming-maxseq=N (4096)
  --hostlist-auto-udp-out=N (4)  --hostlist-auto-udp-in=N (1)
  --payload=类型列表        之后的动作只处理这些负载：tls_client_hello http_req quic_initial
                            known unknown all ...，~ 取反
  --out-range=范围 --in-range=范围   之后的动作的包范围，如 -d10、n2-n5、x、a
  --lua-desync=动作[:参数=值...]     添加动作（名字沿用 zapret-antidpi.lua）

动作：pass drop send pktmod rst fake syndata multisplit multidisorder fakedsplit
      fakeddisorder hostfakesplit tcpseg wsize wssize http_hostcase http_domcase
      http_methodeol http_unixeol
位置标记：数字（可为负）、host endhost sld midsld endsld method extlen sniext、N%

离线验证（任何系统可用，不需要 WinDivert）：
  --replay-pcap=文件        把 pcap 中的包送入引擎
  --replay-out=文件         输出处理结果（pcap，LINKTYPE_RAW）
  --replay-local=CIDR列表   本机地址（判断方向），默认按私有地址判断

需要：管理员权限；WinDivert 2.2.x 的 WinDivert.dll 与 WinDivert64.sys 放在 no_vpn.exe 同目录。
项目地址与新版本下载：https://github.com/Freecode100Year/NO_VPN
"#;

/// Debug lines go to the --debug target; info lines go to the console, or in
/// service mode (no console) to the service log file.
struct Logger {
    debug_stderr: bool,
    debug_file: Option<File>,
    info_file: Option<File>,
}

impl Logger {
    fn new(t: &DebugTarget) -> Result<Logger, String> {
        let debug_file = match t {
            DebugTarget::File(p) => Some(open_append(p)?),
            _ => None,
        };
        Ok(Logger { debug_stderr: *t == DebugTarget::Stderr, debug_file, info_file: None })
    }
    /// Service mode: info lines (and --debug=1 lines) go to `path`.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn redirect_info(&mut self, path: &std::path::Path) -> Result<(), String> {
        self.info_file = Some(open_append(path)?);
        Ok(())
    }
    fn line(&mut self, s: &str) {
        if let Some(f) = &mut self.debug_file {
            let _ = writeln!(f, "{s}");
        } else if self.debug_stderr {
            match &mut self.info_file {
                Some(f) => {
                    let _ = writeln!(f, "{s}");
                }
                None => eprintln!("{s}"),
            }
        }
    }
    fn info(&mut self, s: &str) {
        match &mut self.info_file {
            Some(f) => {
                let _ = writeln!(f, "{} {s}", timestamp());
            }
            None => eprintln!("{s}"),
        }
    }
}

fn open_append(p: &std::path::Path) -> Result<File, String> {
    OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("无法打开日志文件 {}：{e}", p.display()))
}

/// UTC "YYYY-MM-DD HH:MM:SS" without a date library.
fn timestamp() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = ((t / 86400) as i64, t % 86400);
    // civil from days (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", rem / 3600, rem / 60 % 60, rem % 60)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn append_line(path: &str, host: &str) -> std::io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{host}")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn handle_event(e: &Event, log: &mut Logger) {
    match e {
        Event::AutoHostAdded { profile, file, host } => {
            log.info(&format!("自动列表：profile {} 添加 {host} → {file}", profile + 1));
            if let Err(err) = append_line(file, host) {
                log.info(&format!("写入自动列表 {file} 失败：{err}"));
            }
        }
    }
}


fn run_replay(cfg: Config, log: &mut Logger) -> Result<(), String> {
    let input = cfg.replay.input.clone().unwrap();
    let data = std::fs::read(&input).map_err(|e| format!("无法读取 {}：{e}", input.display()))?;
    let pkts = pcap::read_pcap(&data)?;
    let dir = pcap::Direction::new(&cfg.replay.local)?;
    let mut writer = match &cfg.replay.output {
        Some(p) => Some(pcap::PcapWriter::new(std::io::BufWriter::new(File::create(p).map_err(|e| format!("无法创建 {}：{e}", p.display()))?)).map_err(|e| e.to_string())?),
        None => None,
    };
    let mut engine = Engine::new(cfg.strategy, cfg.engine);
    let mut werr = None;
    let st = pcap::replay(
        &mut engine,
        &pkts,
        &dir,
        |ts, d, _| {
            if let Some(w) = writer.as_mut() {
                if let Err(e) = w.write(ts, d) {
                    werr.get_or_insert(e);
                }
            }
        },
        |l| log.line(l),
    );
    if let Some(e) = werr {
        return Err(format!("写入 pcap 失败：{e}"));
    }
    println!("输入 {} 个包 → 输出 {} 个（原样 {}，生成/修改 {}，丢弃或暂存 {}）", st.input, st.output, st.reinjected, st.generated, st.swallowed);
    Ok(())
}

#[cfg(windows)]
fn run_capture(mut cfg: Config, filter: String, log: Logger, quit: &'static std::sync::atomic::AtomicBool) -> Result<(), String> {
    cfg.seed_for_live();
    use std::cell::RefCell;

    use novpn_win::divert::{Divert, InstanceLock, QueueParams};
    use novpn_win::ffi::exe_dir;
    use novpn_win::run::{Hooks, run};

    let log = RefCell::new(log);
    let _lock = if cfg.dup_check { Some(InstanceLock::acquire(&filter).map_err(|e| e.to_string())?) } else { None };
    let queue = QueueParams { length: cfg.queue.0, time_ms: cfg.queue.1, size: cfg.queue.2 };
    let mut divert = Divert::open(&exe_dir(), &filter, cfg.wf.priority, queue, quit).map_err(|e| e.to_string())?;
    let (ma, mi) = divert.version();
    let how = if cfg.service.run { "服务停止时退出" } else { "按 Ctrl+C 退出" };
    log.borrow_mut().info(&format!("WinDivert 驱动 {ma}.{mi} 已打开，开始工作。{how}。"));
    let mut engine = Engine::new(cfg.strategy, cfg.engine);
    let t0 = std::time::Instant::now();
    let now = move || t0.elapsed().as_millis() as u64;
    let st = run(&mut divert, &mut engine, quit, Hooks { now_ms: &now, event: &mut |e| handle_event(e, &mut log.borrow_mut()), log: &mut |s| log.borrow_mut().line(s), stats: None })
        .map_err(|e| e.to_string())?;
    log.borrow_mut().info(&format!("已退出。捕获 {} 个包，生成 {} 个，替换/丢弃 {} 个，发送失败 {} 次。", st.captured, st.generated, st.dropped, st.send_errors));
    Ok(())
}

#[cfg(windows)]
fn run_auto(a: &config::AutoOpts) -> Result<(), String> {
    use novpn_cli::auto::{Outcome, search};
    let cancel = novpn_win::divert::install_ctrl_handler();
    let mut lab = novpn_cli::live::Live::new(cancel)?;
    match search(&mut lab, &a.sites, a.rounds, &mut |l| println!("{l}"))? {
        Outcome::NotNeeded => println!("这些网站不使用策略也能正常打开，不需要 NO_VPN。没有生成配置文件。"),
        Outcome::NothingWorks => return Err("内置策略都不能稳定打开受阻的网站。原因可能是 IP 被封锁或 DNS 结果被篡改，这些情况改变报文没有作用".into()),
        Outcome::Found { name, conf, summary } => {
            std::fs::write(&a.out, conf).map_err(|e| format!("无法写入 {}：{e}", a.out.display()))?;
            println!("\n选出的策略：{name}\n{summary}\n已保存到 {0}。启动：no_vpn @{0}", a.out.display());
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn run_auto(_a: &config::AutoOpts) -> Result<(), String> {
    Err("--auto 需要实际收发报文，只能在 Windows 上使用。".into())
}

#[cfg(windows)]
fn service_log_path(name: &str) -> std::path::PathBuf {
    novpn_win::ffi::exe_dir().join(format!("{name}-service.log"))
}

#[cfg(windows)]
fn run_service(cfg: Config, filter: String, mut log: Logger) -> Result<(), String> {
    let name = cfg.service.name.clone().unwrap_or_else(|| "no_vpn".into());
    let svc_name = name.clone();
    log.redirect_info(&service_log_path(&name))?;
    let body: novpn_win::service::ServiceBody = Box::new(move |quit| {
        log.info(&format!("NO_VPN {VERSION} 以服务 {name} 启动，工作目录 {}", std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default()));
        let mut errlog = Logger { debug_stderr: false, debug_file: None, info_file: open_append(&service_log_path(&name)).ok() };
        let r = run_capture(cfg, filter, log, quit);
        if let Err(e) = &r {
            errlog.info(&format!("错误：{e}"));
        }
        r
    });
    novpn_win::service::run_as_service(&svc_name, body)
}

/// Arguments for the service command line: the user's own arguments without
/// --install-service, run from the current directory so relative paths still work.
#[cfg_attr(not(windows), allow(dead_code))]
fn service_args(raw: &[String]) -> Result<Vec<String>, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("无法获取当前目录：{e}"))?;
    let mut out = vec![format!("--workdir={}", cwd.display())];
    out.extend(raw.iter().filter(|a| !a.starts_with("--install-service") && !a.starts_with("--workdir=")).cloned());
    Ok(out)
}

#[cfg(windows)]
fn install_service(name: &str, raw: &[String]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径：{e}"))?;
    novpn_win::service::install(name, &exe, &service_args(raw)?).map_err(|e| e.to_string())?;
    println!("服务 {name} 已安装并启动，开机自动运行。");
    println!("日志：{}", service_log_path(name).display());
    println!("卸载：no_vpn --uninstall-service{}", if name == "no_vpn" { String::new() } else { format!("={name}") });
    Ok(())
}

#[cfg(windows)]
fn uninstall_service(name: &str) -> Result<(), String> {
    novpn_win::service::uninstall(name).map_err(|e| e.to_string())?;
    println!("服务 {name} 已停止并删除。");
    Ok(())
}

#[cfg(not(windows))]
fn run_capture(_cfg: Config, _filter: String, _log: Logger, _quit: &'static std::sync::atomic::AtomicBool) -> Result<(), String> {
    Err("NO_VPN 只能在 Windows 上捕获流量。在其它系统上可以使用 --dry-run、--wf-save 或 --replay-pcap。".into())
}

#[cfg(not(windows))]
fn install_service(_name: &str, _raw: &[String]) -> Result<(), String> {
    Err("Windows 服务只能在 Windows 上安装和运行。".into())
}

#[cfg(not(windows))]
fn uninstall_service(_name: &str) -> Result<(), String> {
    install_service("", &[])
}

fn real_main() -> Result<(), String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    // the working directory must be set before @config files are read
    if let Some(dir) = raw.iter().find_map(|a| a.strip_prefix("--workdir=")) {
        std::env::set_current_dir(dir).map_err(|e| format!("--workdir：无法进入 {dir}：{e}"))?;
    }
    let args = config::expand_args(raw.clone())?;
    let cfg = config::parse(&args)?;
    if cfg.help || args.is_empty() {
        print!("{HELP}");
        return Ok(());
    }
    if cfg.version {
        println!("NO_VPN {VERSION}\n项目地址：{REPO_URL}\n下载新版本：{REPO_URL}/releases");
        return Ok(());
    }
    if let Some(name) = &cfg.service.uninstall {
        return uninstall_service(name);
    }
    let mut log = Logger::new(&cfg.debug)?;
    for n in &cfg.notices {
        log.info(&format!("提示：{n}"));
    }
    if cfg.auto.is_none() && cfg.strategy.profiles.iter().all(|p| p.instances.is_empty()) {
        log.info("提示：没有任何 --lua-desync 动作，所有流量将原样放行");
    }
    if cfg.replay.input.is_some() {
        return run_replay(cfg, &mut log);
    }
    if let Some(a) = &cfg.auto {
        return run_auto(a);
    }
    let filter = cfg.wf.build()?;
    log.line(&format!("WinDivert 过滤器：\n{filter}"));
    if let Some(p) = &cfg.wf_save {
        std::fs::write(p, &filter).map_err(|e| format!("无法写入 {}：{e}", p.display()))?;
        eprintln!("过滤器已保存到 {}", p.display());
        return Ok(());
    }
    if cfg.dry_run {
        print!("{}", config::summary(&cfg));
        println!("参数检查通过。");
        return Ok(());
    }
    if let Some(name) = cfg.service.install.clone() {
        return install_service(&name, &raw);
    }
    #[cfg(windows)]
    {
        if cfg.service.run {
            return run_service(cfg, filter, log);
        }
        let quit = novpn_win::divert::install_ctrl_handler();
        run_capture(cfg, filter, log, quit)
    }
    #[cfg(not(windows))]
    {
        static NEVER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        run_capture(cfg, filter, log, &NEVER)
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    novpn_win::divert::console_utf8();
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("错误：{e}");
            #[cfg(windows)]
            novpn_win::divert::pause_if_own_console();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_args_keep_user_args() {
        let raw: Vec<String> = ["--install-service=x", "@cfg.conf", "--workdir=old", "--wf-tcp-out=443"].iter().map(|s| s.to_string()).collect();
        let a = service_args(&raw).unwrap();
        assert!(a[0].starts_with("--workdir="));
        assert_eq!(&a[1..], ["@cfg.conf", "--wf-tcp-out=443"]);
    }

    #[test]
    fn timestamp_format() {
        let t = timestamp();
        assert_eq!(t.len(), 20);
        assert!(t.starts_with("20") && t.ends_with('Z'));
    }
}
