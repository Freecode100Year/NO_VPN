//! no_vpn: packet level DPI desync for Windows (WinDivert based).

mod config;
mod pcap;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::process::ExitCode;

use config::{Config, DebugTarget};
use novpn_core::replay::{Engine, Event};

const VERSION: &str = env!("CARGO_PKG_VERSION");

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
  --dry-run                 只检查参数，不启动捕获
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
"#;

struct Logger {
    target: DebugTarget,
    file: Option<File>,
}

impl Logger {
    fn new(t: &DebugTarget) -> Result<Logger, String> {
        let file = match t {
            DebugTarget::File(p) => Some(OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("无法打开日志文件 {}：{e}", p.display()))?),
            _ => None,
        };
        Ok(Logger { target: t.clone(), file })
    }
    fn line(&mut self, s: &str) {
        match (&self.target, &mut self.file) {
            (DebugTarget::Stderr, _) => eprintln!("{s}"),
            (DebugTarget::File(_), Some(f)) => {
                let _ = writeln!(f, "{s}");
            }
            _ => {}
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn append_line(path: &str, host: &str) -> std::io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{host}")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn handle_event(e: &Event, log: &mut dyn FnMut(&str)) {
    match e {
        Event::AutoHostAdded { profile, file, host } => {
            eprintln!("自动列表：profile {} 添加 {host} → {file}", profile + 1);
            if let Err(err) = append_line(file, host) {
                log(&format!("写入自动列表 {file} 失败：{err}"));
                eprintln!("写入自动列表 {file} 失败：{err}");
            }
        }
    }
}

fn summary(cfg: &Config) -> String {
    let mut s = String::new();
    for p in &cfg.strategy.profiles {
        s.push_str(&format!("profile {}: {} 个动作", p.display_name(), p.instances.len()));
        if p.autohostlist.is_some() {
            s.push_str("，自动列表");
        }
        if !p.hostlist.is_empty() {
            s.push_str(&format!("，hostlist {} 条", p.hostlist.len()));
        }
        for i in &p.instances {
            s.push_str(&format!("\n    {}", i.spec));
        }
        s.push('\n');
    }
    s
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
fn run_capture(cfg: Config, filter: String, log: &mut Logger) -> Result<(), String> {
    use novpn_win::divert::{Divert, InstanceLock, QueueParams, install_ctrl_handler};
    use novpn_win::ffi::exe_dir;
    use novpn_win::run::{Hooks, run};

    let quit = install_ctrl_handler();
    let _lock = if cfg.dup_check { Some(InstanceLock::acquire(&filter).map_err(|e| e.to_string())?) } else { None };
    let queue = QueueParams { length: cfg.queue.0, time_ms: cfg.queue.1, size: cfg.queue.2 };
    let mut divert = Divert::open(&exe_dir(), &filter, cfg.wf.priority, queue, quit).map_err(|e| e.to_string())?;
    let (ma, mi) = divert.version();
    eprintln!("WinDivert 驱动 {ma}.{mi} 已打开，开始工作。按 Ctrl+C 退出。");
    let mut engine = Engine::new(cfg.strategy, cfg.engine);
    let t0 = std::time::Instant::now();
    let now = move || t0.elapsed().as_millis() as u64;
    let mut logf = |s: &str| log.line(s);
    let mut ev_log: Vec<String> = Vec::new();
    let st = run(&mut divert, &mut engine, quit, Hooks { now_ms: &now, event: &mut |e| handle_event(e, &mut |s| ev_log.push(s.to_string())), log: &mut logf }).map_err(|e| e.to_string())?;
    for l in ev_log {
        log.line(&l);
    }
    eprintln!("已退出。捕获 {} 个包，生成 {} 个，替换/丢弃 {} 个，发送失败 {} 次。", st.captured, st.generated, st.dropped, st.send_errors);
    Ok(())
}

#[cfg(not(windows))]
fn run_capture(_cfg: Config, _filter: String, _log: &mut Logger) -> Result<(), String> {
    Err("NO_VPN 只能在 Windows 上捕获流量。在其它系统上可以使用 --dry-run、--wf-save 或 --replay-pcap。".into())
}

fn real_main() -> Result<(), String> {
    let args = config::expand_args(std::env::args().skip(1).collect())?;
    let cfg = config::parse(&args)?;
    if cfg.help || args.is_empty() {
        print!("{HELP}");
        return Ok(());
    }
    if cfg.version {
        println!("NO_VPN {VERSION}");
        return Ok(());
    }
    for n in &cfg.notices {
        eprintln!("提示：{n}");
    }
    if cfg.strategy.profiles.iter().all(|p| p.instances.is_empty()) {
        eprintln!("提示：没有任何 --lua-desync 动作，所有流量将原样放行");
    }
    let mut log = Logger::new(&cfg.debug)?;
    if cfg.replay.input.is_some() {
        return run_replay(cfg, &mut log);
    }
    let filter = cfg.wf.build()?;
    log.line(&format!("WinDivert 过滤器：\n{filter}"));
    if let Some(p) = &cfg.wf_save {
        std::fs::write(p, &filter).map_err(|e| format!("无法写入 {}：{e}", p.display()))?;
        eprintln!("过滤器已保存到 {}", p.display());
        return Ok(());
    }
    if cfg.dry_run {
        print!("{}", summary(&cfg));
        println!("参数检查通过。");
        return Ok(());
    }
    run_capture(cfg, filter, &mut log)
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
