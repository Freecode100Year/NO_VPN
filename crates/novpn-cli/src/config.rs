//! Command line / config file parsing, compatible with winws2 options.
//!
//! Options are order sensitive like in winws2: `--new` starts a profile,
//! `--payload`, `--in-range`, `--out-range` apply to the following
//! `--lua-desync` actions of the current profile.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::auto;

use novpn_core::blob::{BlobSource, parse_blob_arg};
use novpn_core::conntrack::Timeouts;
use novpn_core::filter::range::Range;
use novpn_core::filter::{PayloadSet, ProtoSet};
use novpn_core::replay::EngineConfig;
use novpn_core::strategy::{AutoHostlist, Instance, L3Filter, Profile, Strategy, parse_desync};
use novpn_win::filter::WfOpts;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// No value.
    Flag,
    /// `--opt=value` or `--opt value`.
    Required,
    /// Only `--opt=value`, value may be absent.
    Optional,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scope {
    Global,
    Profile,
}

struct Opt {
    name: &'static str,
    kind: Kind,
    scope: Scope,
}

macro_rules! opts {
    ($($name:literal $kind:ident $scope:ident),* $(,)?) => {
        &[$(Opt { name: $name, kind: Kind::$kind, scope: Scope::$scope }),*]
    };
}

const OPTIONS: &[Opt] = opts![
    "auto" Optional Global, "auto-out" Required Global, "auto-rounds" Required Global,
    "help" Flag Global, "h" Flag Global, "version" Flag Global, "dry-run" Flag Global, "comment" Optional Global,
    "debug" Optional Global, "ctrack-timeouts" Required Global, "ctrack-disable" Optional Global,
    "reasm-disable" Optional Global, "reasm-timeout" Required Global, "blob" Required Global,
    "hostlist-auto-debug" Required Global, "lua-init" Required Global, "lua-gc" Required Global, "writable" Optional Global,
    "intercept" Required Global, "seed" Required Global,
    "wf-iface" Required Global, "wf-l3" Required Global, "wf-tcp-in" Required Global, "wf-tcp-out" Required Global,
    "wf-udp-in" Required Global, "wf-udp-out" Required Global, "wf-tcp-empty" Optional Global,
    "wf-icmp-in" Required Global, "wf-icmp-out" Required Global, "wf-ipp-in" Required Global, "wf-ipp-out" Required Global,
    "wf-raw" Required Global, "wf-raw-part" Required Global, "wf-raw-filter" Required Global,
    "wf-filter-lan" Required Global, "wf-filter-loopback" Required Global, "wf-priority" Required Global,
    "wf-dup-check" Optional Global, "wf-save" Required Global,
    "wf-queue-length" Required Global, "wf-queue-time" Required Global, "wf-queue-size" Required Global,
    "replay-pcap" Required Global, "replay-out" Required Global, "replay-local" Required Global,
    "install-service" Optional Global, "uninstall-service" Optional Global, "service" Flag Global, "service-name" Required Global,
    "workdir" Required Global,
    "new" Optional Profile, "skip" Flag Profile, "name" Required Profile, "template" Optional Profile,
    "import" Required Profile, "cookie" Optional Profile,
    "filter-l3" Required Profile, "filter-tcp" Required Profile, "filter-udp" Required Profile, "filter-l7" Required Profile,
    "filter-icmp" Required Profile, "filter-ipp" Required Profile,
    "ipset" Required Profile, "ipset-ip" Required Profile, "ipset-exclude" Required Profile, "ipset-exclude-ip" Required Profile,
    "hostlist" Required Profile, "hostlist-domains" Required Profile, "hostlist-exclude" Required Profile,
    "hostlist-exclude-domains" Required Profile, "hostlist-auto" Required Profile,
    "hostlist-auto-fail-threshold" Required Profile, "hostlist-auto-fail-time" Required Profile,
    "hostlist-auto-retrans-threshold" Required Profile, "hostlist-auto-retrans-maxseq" Required Profile,
    "hostlist-auto-retrans-reset" Optional Profile, "hostlist-auto-incoming-maxseq" Required Profile,
    "hostlist-auto-udp-out" Required Profile, "hostlist-auto-udp-in" Required Profile,
    "payload" Required Profile, "in-range" Required Profile, "out-range" Required Profile, "lua-desync" Required Profile,
];

/// winws2 options that NO_VPN deliberately does not implement, with the reason.
const UNSUPPORTED: &[(&str, &str)] = &[
    ("ssid-filter", "按 WiFi 名称启用"),
    ("ssid-filter-neg", "按 WiFi 名称启用"),
    ("nlm-filter", "按网络位置启用"),
    ("nlm-filter-neg", "按网络位置启用"),
    ("nlm-list", "按网络位置启用"),
    ("filter-ssid", "按 WiFi 名称过滤"),
    ("filter-ssid-neg", "按 WiFi 名称过滤"),
    ("applist", "按进程过滤"),
    ("filter-applist", "按进程过滤"),
    ("filter-applist-neg", "按进程过滤"),
    ("filter-app-status", "按进程过滤"),
    ("server", "服务器模式"),
    ("interpreter", "Lua 解释器模式"),
    ("lua-mods", "Lua 解释器模式"),
    ("daemon", "后台运行（请用计划任务或服务包装器）"),
    ("payload-disable", "关闭协议识别"),
    ("ipcache-lifetime", "IP 缓存"),
    ("ipcache-hostname", "IP→域名缓存"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebugTarget {
    Off,
    Stderr,
    File(PathBuf),
}

#[derive(Debug, Clone, Default)]
pub struct Replay {
    pub input: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub local: Vec<String>,
}

pub struct Config {
    pub strategy: Strategy,
    pub engine: EngineConfig,
    /// `--seed` was given. Live capture otherwise seeds from system entropy, so
    /// randomized fakes (rnd, rndsni, random connection ids) differ every run.
    pub seed_given: bool,
    pub wf: WfOpts,
    pub wf_save: Option<PathBuf>,
    pub dup_check: bool,
    pub queue: (Option<u64>, Option<u64>, Option<u64>),
    pub debug: DebugTarget,
    pub autohost_debug: Option<PathBuf>,
    pub dry_run: bool,
    pub help: bool,
    pub version: bool,
    pub replay: Replay,
    pub service: ServiceOpts,
    /// `--auto`: search for a working strategy instead of running one.
    pub auto: Option<AutoOpts>,
    pub notices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoOpts {
    pub sites: Vec<String>,
    pub out: PathBuf,
    pub rounds: u32,
}

#[derive(Default)]
pub struct ServiceOpts {
    /// Running under the service control manager.
    pub run: bool,
    pub name: Option<String>,
    pub install: Option<String>,
    pub uninstall: Option<String>,
}

fn service_name(v: Option<&str>) -> Result<String, String> {
    let n = v.unwrap_or("no_vpn");
    if n.is_empty() || n.len() > 200 || n.contains(['/', '\\']) {
        return Err(format!("无效的服务名 '{n}'"));
    }
    Ok(n.to_string())
}

/// Split a config file into arguments: whitespace separated, "double" or 'single'
/// quotes group, lines starting with # are comments.
pub fn split_config(text: &str) -> Result<Vec<String>, String> {
    // 记事本等编辑器保存的 UTF-8 文件可能带 BOM
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        let mut cur = String::new();
        let mut have = false;
        let mut quote: Option<char> = None;
        for c in t.chars() {
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), c) => cur.push(c),
                (None, '"' | '\'') => {
                    quote = Some(c);
                    have = true;
                }
                (None, c) if c.is_whitespace() => {
                    if have || !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                        have = false;
                    }
                }
                (None, c) => cur.push(c),
            }
        }
        if quote.is_some() {
            return Err(format!("配置文件中引号未闭合：{line}"));
        }
        if have || !cur.is_empty() {
            out.push(cur);
        }
    }
    Ok(out)
}

/// Expand `@file` / `$file` arguments in place. winws2 only allows a config
/// file as the only argument; NO_VPN also accepts it mixed with other options.
pub fn expand_args(args: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in args {
        match a.strip_prefix('@').or_else(|| a.strip_prefix('$')) {
            Some(f) if !f.is_empty() => {
                let text = std::fs::read_to_string(f).map_err(|e| format!("无法读取配置文件 '{f}'：{e}"))?;
                for x in split_config(&text)? {
                    if x.starts_with('@') || x.starts_with('$') {
                        return Err(format!("配置文件 '{f}' 中不能再引用配置文件（{x}）"));
                    }
                    out.push(x);
                }
            }
            _ => out.push(a),
        }
    }
    Ok(out)
}

fn tokenize(args: &[String]) -> Result<Vec<(String, Option<String>)>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let body = a.strip_prefix("--").or_else(|| a.strip_prefix('-').filter(|s| *s == "h")).ok_or_else(|| format!("无法识别的参数 '{a}'（选项以 -- 开头）"))?;
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (body, None),
        };
        if let Some((_, what)) = UNSUPPORTED.iter().find(|(n, _)| *n == name) {
            return Err(format!("--{name}：NO_VPN 不支持该 winws2 选项（{what}）"));
        }
        let opt = OPTIONS.iter().find(|o| o.name == name).ok_or_else(|| format!("未知选项 --{name}"))?;
        let val = match opt.kind {
            Kind::Flag => {
                if inline.is_some() {
                    return Err(format!("--{name} 不接受参数值"));
                }
                None
            }
            Kind::Optional => inline,
            Kind::Required => match inline {
                Some(v) => Some(v),
                None => {
                    i += 1;
                    Some(args.get(i).cloned().ok_or_else(|| format!("--{name} 需要参数值"))?)
                }
            },
        };
        out.push((name.to_string(), val));
        i += 1;
    }
    Ok(out)
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
/// Limit for unpacked lists, so a damaged or hostile file cannot fill the memory.
const MAX_UNPACKED: u64 = 256 << 20;

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(data).take(MAX_UNPACKED + 1).read_to_end(&mut out).map_err(|e| format!("gzip 数据损坏（{e}）"))?;
    if out.len() as u64 > MAX_UNPACKED {
        return Err(format!("解压后超过 {} MB", MAX_UNPACKED >> 20));
    }
    Ok(out)
}

fn read_text(path: &str, what: &str) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("{what}：无法读取 '{path}'：{e}"))?;
    let data = if data.starts_with(&GZIP_MAGIC) { gunzip(&data).map_err(|e| format!("{what}：无法解压 '{path}'：{e}"))? } else { data };
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn bool01(name: &str, v: Option<&str>, default_if_absent: bool) -> Result<bool, String> {
    match v {
        None => Ok(default_if_absent),
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(x) => Err(format!("--{name}：需要 0 或 1，得到 '{x}'")),
    }
}

fn num<T: std::str::FromStr>(name: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("--{name}：无效的数字 '{v}'"))
}

struct ProfileState {
    p: Profile,
    l3: Option<(bool, bool)>,
    payload: PayloadSet,
    in_range: Range,
    out_range: Range,
    skip: bool,
    template: bool,
    /// Options seen, replayed by `--import`.
    ops: Vec<(String, Option<String>)>,
}

impl ProfileState {
    fn new(index: usize, name: Option<String>) -> ProfileState {
        ProfileState {
            p: Profile { index, name, ..Profile::default() },
            l3: None,
            payload: PayloadSet::ALL,
            in_range: Range::NEVER,
            out_range: Range::ALWAYS,
            skip: false,
            template: false,
            ops: Vec::new(),
        }
    }

    fn finish(mut self) -> Profile {
        self.p.l3 = match self.l3 {
            Some((true, false)) => L3Filter::V4,
            Some((false, true)) => L3Filter::V6,
            _ => L3Filter::Both,
        };
        if !self.p.tcp.is_empty() || !self.p.udp.is_empty() {
            self.p.tcp.deny_if_empty();
            self.p.udp.deny_if_empty();
        }
        self.p
    }
}

fn apply_profile_opt(st: &mut ProfileState, name: &str, val: Option<&str>, strategy: &Strategy, templates: &HashMap<String, Vec<(String, Option<String>)>>) -> Result<(), String> {
    let v = val.unwrap_or("");
    let p = &mut st.p;
    fn auto<'a>(p: &'a mut Profile, name: &str) -> Result<&'a mut AutoHostlist, String> {
        p.autohostlist.as_mut().ok_or_else(|| format!("--{name} 必须写在本 profile 的 --hostlist-auto 之后"))
    }
    match name {
        "name" => p.name = Some(v.to_string()),
        "cookie" => {}
        "import" => {
            let ops = templates.get(v).ok_or_else(|| format!("--import：找不到模板 '{v}'"))?.clone();
            for (n, val) in &ops {
                apply_profile_opt(st, n, val.as_deref(), strategy, templates)?;
            }
            return Ok(());
        }
        "filter-l3" => {
            let (mut a, mut b) = st.l3.unwrap_or((false, false));
            for x in v.split(',') {
                match x {
                    "ipv4" => a = true,
                    "ipv6" => b = true,
                    _ => return Err(format!("--filter-l3：无效值 '{x}'（ipv4、ipv6）")),
                }
            }
            st.l3 = Some((a, b));
        }
        "filter-tcp" => {
            if v != "*" {
                p.tcp.parse_add(v).map_err(|e| format!("--filter-tcp：{e}"))?
            } else {
                p.tcp.parse_add("1-65535")?
            }
        }
        "filter-udp" => {
            if v != "*" {
                p.udp.parse_add(v).map_err(|e| format!("--filter-udp：{e}"))?
            } else {
                p.udp.parse_add("1-65535")?
            }
        }
        "filter-l7" => p.l7 = Some(ProtoSet::parse(v).map_err(|e| format!("--filter-l7：{e}"))?),
        "filter-icmp" | "filter-ipp" => return Err(format!("--{name}：NO_VPN 只处理 TCP 和 UDP")),
        "ipset" => p.ipset.add_text(&read_text(v, "--ipset")?).map_err(|e| format!("--ipset {v}：{e}"))?,
        "ipset-ip" => p.ipset.add_csv(v).map_err(|e| format!("--ipset-ip：{e}"))?,
        "ipset-exclude" => p.ipset_exclude.add_text(&read_text(v, "--ipset-exclude")?).map_err(|e| format!("--ipset-exclude {v}：{e}"))?,
        "ipset-exclude-ip" => p.ipset_exclude.add_csv(v).map_err(|e| format!("--ipset-exclude-ip：{e}"))?,
        "hostlist" => p.hostlist.add_text(&read_text(v, "--hostlist")?),
        "hostlist-domains" => p.hostlist.add_csv(v),
        "hostlist-exclude" => p.hostlist_exclude.add_text(&read_text(v, "--hostlist-exclude")?),
        "hostlist-exclude-domains" => p.hostlist_exclude.add_csv(v),
        "hostlist-auto" => {
            if p.autohostlist.is_some() {
                return Err("每个 profile 只能有一个 --hostlist-auto".into());
            }
            if Path::new(v).exists() {
                // new names are appended as text, which would damage a gzip file
                if std::fs::read(v).is_ok_and(|d| d.starts_with(&GZIP_MAGIC)) {
                    return Err(format!("--hostlist-auto：'{v}' 是 gzip 文件，自动列表需要追加写入，请先解压"));
                }
                p.auto_hosts.add_text(&read_text(v, "--hostlist-auto")?);
            }
            p.autohostlist = Some(AutoHostlist { file: v.to_string(), ..AutoHostlist::default() });
        }
        "hostlist-auto-fail-threshold" => {
            let n: u32 = num(name, v)?;
            if !(1..=20).contains(&n) {
                return Err("--hostlist-auto-fail-threshold 范围是 1..20".into());
            }
            auto(p, name)?.fail_threshold = n;
        }
        "hostlist-auto-fail-time" => {
            let n: u64 = num(name, v)?;
            if n < 1 {
                return Err("--hostlist-auto-fail-time 不能小于 1".into());
            }
            auto(p, name)?.fail_time = n;
        }
        "hostlist-auto-retrans-threshold" => {
            let n: u32 = num(name, v)?;
            if !(2..=10).contains(&n) {
                return Err("--hostlist-auto-retrans-threshold 范围是 2..10".into());
            }
            auto(p, name)?.retrans_threshold = n;
        }
        "hostlist-auto-retrans-maxseq" => auto(p, name)?.retrans_maxseq = num(name, v)?,
        "hostlist-auto-retrans-reset" => auto(p, name)?.retrans_reset = bool01(name, val, true)?,
        "hostlist-auto-incoming-maxseq" => auto(p, name)?.incoming_maxseq = num(name, v)?,
        "hostlist-auto-udp-out" => auto(p, name)?.udp_out = num(name, v)?,
        "hostlist-auto-udp-in" => auto(p, name)?.udp_in = num(name, v)?,
        "payload" => st.payload = PayloadSet::parse(v).map_err(|e| format!("--payload：{e}"))?,
        "in-range" => st.in_range = Range::parse(v).map_err(|e| format!("--in-range：{e}"))?,
        "out-range" => st.out_range = Range::parse(v).map_err(|e| format!("--out-range：{e}"))?,
        "lua-desync" => {
            let action = parse_desync(v, &strategy.blobs)?;
            // rstguard only ever looks at incoming resets, which carry no payload:
            // it ignores --payload, and without an explicit --in-range (which
            // would leave it never running) it watches the whole connection.
            let guard = action.name() == "rstguard";
            let in_range = if guard && st.in_range == Range::NEVER { Range::ALWAYS } else { st.in_range };
            let payload = if guard { PayloadSet::ALL } else { st.payload };
            p.instances.push(Instance { action, spec: v.to_string(), payload, in_range, out_range: st.out_range });
        }
        _ => unreachable!("profile option {name}"),
    }
    if name != "name" {
        st.ops.push((name.to_string(), val.map(str::to_string)));
    }
    Ok(())
}

fn load_blob(arg: &str) -> Result<(String, Vec<u8>), String> {
    let (name, src) = parse_blob_arg(arg)?;
    let data = match src {
        BlobSource::Hex(d) => d,
        BlobSource::File { path, offset } => {
            let d = std::fs::read(&path).map_err(|e| format!("--blob={arg}：无法读取 '{path}'：{e}"))?;
            let o = usize::try_from(offset).unwrap_or(usize::MAX);
            if o >= d.len() {
                return Err(format!("--blob={arg}：偏移 {offset} 超出文件长度 {}", d.len()));
            }
            d[o..].to_vec()
        }
    };
    if data.is_empty() {
        return Err(format!("--blob={arg}：内容为空"));
    }
    Ok((name, data))
}

fn load_filter_text(v: &str) -> Result<String, String> {
    match v.strip_prefix('@') {
        Some(f) => read_text(f, "WinDivert 过滤器文件"),
        None => Ok(v.to_string()),
    }
}

/// Human readable list of profiles and their actions.
pub fn summary(cfg: &Config) -> String {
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

/// Parse arguments (already expanded from a config file).
pub fn parse(args: &[String]) -> Result<Config, String> {
    let toks = tokenize(args)?;
    let mut cfg = Config {
        strategy: Strategy::default(),
        engine: EngineConfig::default(),
        seed_given: false,
        wf: WfOpts::default(),
        wf_save: None,
        dup_check: true,
        queue: (None, None, None),
        debug: DebugTarget::Off,
        autohost_debug: None,
        dry_run: false,
        help: false,
        version: false,
        replay: Replay::default(),
        service: ServiceOpts::default(),
        auto: None,
        notices: Vec::new(),
    };
    // blobs first: actions validate blob references while parsing
    for (n, v) in &toks {
        if n == "blob" {
            let (name, data) = load_blob(v.as_deref().unwrap_or(""))?;
            cfg.strategy.blobs.insert(&name, data);
        }
    }
    let mut templates: HashMap<String, Vec<(String, Option<String>)>> = HashMap::new();
    let mut profiles: Vec<Profile> = Vec::new();
    let mut st = ProfileState::new(1, None);
    let mut lua_init_noticed = false;
    let mut auto_out: Option<PathBuf> = None;
    let mut auto_rounds: Option<u32> = None;

    let close = |st: ProfileState, profiles: &mut Vec<Profile>, templates: &mut HashMap<String, Vec<(String, Option<String>)>>| -> Result<(), String> {
        if st.skip {
            return Ok(());
        }
        if st.template {
            let name = st.p.name.clone().ok_or("--template 需要名字（--template=名字 或 --name）")?;
            if templates.insert(name.clone(), st.ops).is_some() {
                return Err(format!("模板 '{name}' 重复定义"));
            }
            return Ok(());
        }
        profiles.push(st.finish());
        Ok(())
    };

    for (n, v) in &toks {
        let val = v.as_deref();
        let s = val.unwrap_or("");
        let opt = OPTIONS.iter().find(|o| o.name == n.as_str()).unwrap();
        if opt.scope == Scope::Profile {
            match n.as_str() {
                "new" => {
                    let old = std::mem::replace(&mut st, ProfileState::new(0, val.map(str::to_string)));
                    close(old, &mut profiles, &mut templates)?;
                    st.p.index = profiles.len() + 1;
                }
                "skip" => st.skip = true,
                "template" => {
                    st.template = true;
                    if let Some(name) = val {
                        st.p.name = Some(name.to_string());
                    }
                }
                _ => apply_profile_opt(&mut st, n, val, &cfg.strategy, &templates)?,
            }
            continue;
        }
        match n.as_str() {
            "auto" => cfg.auto = Some(AutoOpts { sites: auto::parse_sites(val.unwrap_or(auto::DEFAULT_SITES))?, out: "no_vpn_auto.conf".into(), rounds: auto::DEFAULT_ROUNDS }),
            "auto-out" => auto_out = Some(PathBuf::from(s)),
            "auto-rounds" => {
                auto_rounds = Some(num(n, s)?);
                if !matches!(auto_rounds, Some(1..=10)) {
                    return Err("--auto-rounds 范围是 1..10".into());
                }
            }
            "help" | "h" => cfg.help = true,
            "version" => cfg.version = true,
            "dry-run" => cfg.dry_run = true,
            "service" => cfg.service.run = true,
            "service-name" => cfg.service.name = Some(service_name(Some(s))?),
            "install-service" => cfg.service.install = Some(service_name(val)?),
            "uninstall-service" => cfg.service.uninstall = Some(service_name(val)?),
            // handled before argument expansion (see main)
            "workdir" => {}
            "comment" | "blob" => {}
            "debug" => {
                cfg.debug = match val {
                    None | Some("1") => DebugTarget::Stderr,
                    Some("0") => DebugTarget::Off,
                    Some(x) if x.starts_with('@') => DebugTarget::File(PathBuf::from(&x[1..])),
                    Some("syslog") => return Err("--debug=syslog 在 Windows 上不可用，请用 --debug=1 或 --debug=@文件".into()),
                    Some(x) => return Err(format!("--debug：无效值 '{x}'")),
                };
                cfg.engine.debug = cfg.debug != DebugTarget::Off;
            }
            "ctrack-timeouts" => cfg.engine.timeouts = Timeouts::parse(s)?,
            "ctrack-disable" => cfg.engine.ctrack = !bool01(n, val, true)?,
            "reasm-disable" => match val {
                None => {
                    cfg.engine.reasm = false;
                    cfg.engine.reasm_quic = false;
                }
                Some(list) => {
                    for t in list.split(',') {
                        match t {
                            "tls_client_hello" => cfg.engine.reasm = false,
                            "quic_initial" => cfg.engine.reasm_quic = false,
                            _ => return Err(format!("--reasm-disable：无效值 '{t}'（tls_client_hello、quic_initial）")),
                        }
                    }
                }
            },
            "reasm-timeout" => cfg.engine.reasm_timeout_ms = num(n, s)?,
            "seed" => {
                cfg.engine.seed = num(n, s)?;
                cfg.seed_given = true;
            }
            "hostlist-auto-debug" => cfg.autohost_debug = Some(PathBuf::from(s)),
            "lua-init" | "lua-gc" | "writable" => {
                if !lua_init_noticed {
                    cfg.notices.push("NO_VPN 不运行 Lua：zapret-antidpi 的动作已内置，--lua-init / --lua-gc / --writable 被忽略".into());
                    lua_init_noticed = true;
                }
            }
            "intercept" => {
                if !bool01(n, val, true)? {
                    return Err("--intercept=0 不支持：NO_VPN 没有 Lua 初始化脚本可运行".into());
                }
            }
            "wf-iface" => cfg.wf.iface = Some(WfOpts::parse_iface(s)?),
            "wf-l3" => cfg.wf.add_l3(s)?,
            "wf-tcp-in" => cfg.wf.tcp_in = Some(s.to_string()),
            "wf-tcp-out" => cfg.wf.tcp_out = Some(s.to_string()),
            "wf-udp-in" => cfg.wf.udp_in = Some(s.to_string()),
            "wf-udp-out" => cfg.wf.udp_out = Some(s.to_string()),
            "wf-tcp-empty" => cfg.wf.tcp_empty = bool01(n, val, true)?,
            "wf-icmp-in" => cfg.wf.icmp_in = Some(s.to_string()),
            "wf-icmp-out" => cfg.wf.icmp_out = Some(s.to_string()),
            "wf-ipp-in" => cfg.wf.ipp_in = Some(s.to_string()),
            "wf-ipp-out" => cfg.wf.ipp_out = Some(s.to_string()),
            "wf-raw" => cfg.wf.raw = Some(load_filter_text(s)?),
            "wf-raw-part" => cfg.wf.raw_parts.push(load_filter_text(s)?),
            "wf-raw-filter" => cfg.wf.raw_filter = Some(load_filter_text(s)?),
            "wf-filter-lan" => cfg.wf.filter_lan = bool01(n, val, true)?,
            "wf-filter-loopback" => cfg.wf.filter_loopback = bool01(n, val, true)?,
            "wf-priority" => {
                let p: i32 = num(n, s)?;
                if !(-30000..=30000).contains(&p) {
                    return Err("--wf-priority 范围是 -30000..30000".into());
                }
                cfg.wf.priority = p as i16;
            }
            "wf-dup-check" => cfg.dup_check = bool01(n, val, true)?,
            "wf-save" => cfg.wf_save = Some(PathBuf::from(s)),
            "wf-queue-length" => cfg.queue.0 = Some(num(n, s)?),
            "wf-queue-time" => cfg.queue.1 = Some(num(n, s)?),
            "wf-queue-size" => cfg.queue.2 = Some(num(n, s)?),
            "replay-pcap" => cfg.replay.input = Some(PathBuf::from(s)),
            "replay-out" => cfg.replay.output = Some(PathBuf::from(s)),
            "replay-local" => cfg.replay.local.extend(s.split(',').map(str::to_string)),
            _ => unreachable!("global option {n}"),
        }
    }
    close(st, &mut profiles, &mut templates)?;
    for (i, p) in profiles.iter_mut().enumerate() {
        p.index = i + 1;
    }
    cfg.strategy.profiles = profiles;
    match &mut cfg.auto {
        Some(a) => {
            if cfg.strategy.profiles.iter().any(|p| !p.instances.is_empty()) {
                return Err("--auto 会自己选择策略，不能同时写 --lua-desync".into());
            }
            a.out = auto_out.unwrap_or_else(|| a.out.clone());
            a.rounds = auto_rounds.unwrap_or(a.rounds);
        }
        None if auto_out.is_some() || auto_rounds.is_some() => return Err("--auto-out 和 --auto-rounds 要和 --auto 一起使用".into()),
        None => {}
    }
    Ok(cfg)
}

impl Config {
    /// Before live capture: without `--seed`, seed the engine from system
    /// entropy. `--replay-pcap` keeps the fixed default so runs are reproducible.
    pub fn seed_for_live(&mut self) {
        if !self.seed_given {
            self.engine.seed = entropy_seed();
        }
    }
}

/// 64 bits from the OS (std's per-process hash keys) mixed with the clock.
fn entropy_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    h.write_u128(t);
    h.write_u32(std::process::id());
    h.finish() | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_with_bom() {
        assert_eq!(split_config("\u{feff}--wf-tcp-out=443\n--new").unwrap(), ["--wf-tcp-out=443", "--new"]);
    }

    fn a(s: &str) -> Vec<String> {
        split_config(s).unwrap()
    }

    #[test]
    fn rstguard_watches_incoming_by_default() {
        let c = parse(&a("--wf-tcp-out=443 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls --lua-desync=rstguard --in-range=-s1 --lua-desync=rstguard:ttl_delta=4")).unwrap();
        let i = &c.strategy.profiles[0].instances;
        assert_eq!(i[1].payload, PayloadSet::ALL, "resets carry no payload");
        assert_eq!(i[0].in_range, Range::NEVER);
        assert_eq!(i[1].in_range, Range::ALWAYS);
        assert_ne!(i[2].in_range, Range::ALWAYS, "an explicit --in-range is kept");
    }

    #[test]
    fn live_seed_is_random_unless_given() {
        let mut c = parse(&a("--wf-tcp-out=443")).unwrap();
        let fixed = c.engine.seed;
        c.seed_for_live();
        assert_ne!(c.engine.seed, fixed);
        let mut c = parse(&a("--wf-tcp-out=443 --seed=42")).unwrap();
        c.seed_for_live();
        assert_eq!(c.engine.seed, 42);
    }

    #[test]
    fn gzip_lists() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("novpn-list-{}.gz", std::process::id()));
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"example.com\nexample.org\n").unwrap();
        let gz = e.finish().unwrap();
        std::fs::write(&path, &gz).unwrap();
        let args = |o: &str| vec![format!("--{o}={}", path.display())];
        assert_eq!(parse(&args("hostlist")).unwrap().strategy.profiles[0].hostlist.len(), 2);
        assert!(parse(&args("hostlist-auto")).err().unwrap().contains("gzip"));
        std::fs::write(&path, &gz[..gz.len() - 12]).unwrap();
        assert!(parse(&args("hostlist")).err().unwrap().contains("解压"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn auto_options() {
        let c = parse(&a("--auto=a.com,b.com --auto-out=x.conf --auto-rounds=4")).unwrap();
        assert_eq!(c.auto, Some(AutoOpts { sites: vec!["a.com".into(), "b.com".into()], out: "x.conf".into(), rounds: 4 }));
        assert!(!parse(&a("--auto")).unwrap().auto.unwrap().sites.is_empty());
        for bad in ["--auto=x", "--auto-rounds=2", "--auto --auto-rounds=0", "--auto --lua-desync=pass"] {
            assert!(parse(&a(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn config_split() {
        assert_eq!(a("--a=1 \"--b=x y\"\n# c\n  --d 'e f'"), vec!["--a=1", "--b=x y", "--d", "e f"]);
        assert!(split_config("\"x").is_err());
    }

    #[test]
    fn profiles_and_instances() {
        let c = parse(&a(
            "--wf-tcp-out=80,443 --wf-udp-out=443 --debug=1 --blob=b1:0x0102 \
             --filter-tcp=443 --hostlist-domains=example.com --payload=tls_client_hello --lua-desync=fake:blob=b1 \
             --out-range=-d10 --lua-desync=multisplit:pos=midsld \
             --new=quic --filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=fake_default_quic:repeats=6",
        ))
        .unwrap();
        let s = &c.strategy;
        assert_eq!(s.profiles.len(), 2);
        let p1 = &s.profiles[0];
        assert_eq!(p1.instances.len(), 2);
        assert!(p1.instances[0].out_range == Range::ALWAYS);
        assert!(p1.instances[1].out_range != Range::ALWAYS);
        assert!(p1.instances[1].payload.matches(novpn_core::proto::L7Payload::TlsClientHello));
        assert!(!p1.instances[1].payload.matches(novpn_core::proto::L7Payload::HttpReq));
        // tcp set, udp unset -> udp denied
        assert!(!p1.udp.matches(443));
        assert!(p1.tcp.matches(443) && !p1.tcp.matches(80));
        let p2 = &s.profiles[1];
        assert_eq!(p2.name.as_deref(), Some("quic"));
        assert_eq!(p2.index, 2);
        assert!(p2.instances[0].payload.matches(novpn_core::proto::L7Payload::HttpReq)); // reset to all
        assert!(c.engine.debug);
        assert!(c.wf.build().unwrap().contains("udp.DstPort == 443"));
    }

    #[test]
    fn templates_skip_and_errors() {
        let c = parse(&a("--wf-tcp-out=443 --template=t --filter-tcp=443 --lua-desync=multisplit:pos=1 \
             --new --skip --lua-desync=pass \
             --new --import=t --name=x"))
        .unwrap();
        assert_eq!(c.strategy.profiles.len(), 1);
        assert_eq!(c.strategy.profiles[0].instances.len(), 1);
        assert_eq!(c.strategy.profiles[0].name.as_deref(), Some("x"));
        assert!(parse(&a("--nope")).is_err());
        assert!(parse(&a("--ssid-filter=x")).err().unwrap().contains("不支持"));
        assert!(parse(&a("--lua-desync=fake:blob=missing")).is_err());
        assert!(parse(&a("--hostlist-auto-fail-threshold=2")).is_err());
        assert!(parse(&a("--wf-tcp-out")).is_err());
        let c = parse(&a("--lua-init=@zapret-lib.lua --wf-tcp-out 443 --lua-desync=multidisorder:pos=1,midsld")).unwrap();
        assert_eq!(c.notices.len(), 1);
        assert_eq!(c.wf.tcp_out.as_deref(), Some("443"));
    }
}
