//! `--auto`: find a strategy that works on this network.
//!
//! First every site is fetched without any strategy, then once per candidate
//! with the engine running it. The search is independent of the platform (and
//! unit tested); real probing and capturing live in `live`.

use std::fmt;

/// Tested when the user names no site. The last one is rarely blocked and shows
/// whether a strategy breaks ordinary sites.
pub const DEFAULT_SITES: &str = "www.youtube.com,www.google.com,discord.com,www.microsoft.com";
pub const DEFAULT_ROUNDS: u32 = 2;
const MAX_SITES: usize = 16;
/// How many of the best candidates are measured again before choosing.
const FINALISTS: usize = 3;

pub struct Candidate {
    pub name: &'static str,
    /// `--lua-desync` actions for the TLS ClientHello.
    pub actions: &'static [&'static str],
}

/// Ordered from gentle to aggressive: with equal results the first one wins.
pub const CANDIDATES: &[Candidate] = &[
    Candidate { name: "拆分：域名中间", actions: &["multisplit:pos=1,midsld"] },
    Candidate { name: "拆分：SNI 扩展处", actions: &["multisplit:pos=sniext+1"] },
    Candidate { name: "乱序：域名中间", actions: &["multidisorder:pos=1,midsld"] },
    Candidate { name: "拆分 + 序号重叠", actions: &["multisplit:pos=2:seqovl=336:seqovl_pattern=fake_default_tls"] },
    Candidate { name: "伪造主机名（MD5）", actions: &["hostfakesplit:tcp_md5"] },
    Candidate { name: "夹带伪造段（MD5）", actions: &["fakedsplit:pos=midsld:tcp_md5"] },
    Candidate { name: "伪造包（MD5）+ 拆分", actions: &["fake:blob=fake_default_tls:tcp_md5:repeats=2", "multisplit:pos=1,midsld"] },
    Candidate { name: "伪造包（错误校验和）+ 乱序", actions: &["fake:blob=fake_default_tls:badsum:repeats=3", "multidisorder:pos=1,midsld"] },
    Candidate { name: "伪造包（错误序号）+ 乱序", actions: &["fake:blob=fake_default_tls:tcp_seq=-10000:tcp_ack=-66000:repeats=2", "multidisorder:pos=1,midsld"] },
    Candidate { name: "伪造包（自动 TTL）+ 拆分", actions: &["fake:blob=fake_default_tls:ip_autottl=-1,3-20:ip6_autottl=-1,3-20:repeats=2", "multisplit:pos=1,midsld"] },
    Candidate { name: "克隆指纹（MD5）+ 拆分", actions: &["fake:clone:tls_mod=rndsni:tcp_md5:repeats=2", "multisplit:pos=1,midsld"] },
    Candidate { name: "克隆指纹（MD5）+ 乱序 + 拦截 RST", actions: &["fake:clone:tls_mod=rndsni:tcp_md5:repeats=4", "multidisorder:pos=1,midsld", "rstguard"] },
];

impl Candidate {
    /// The configuration used while testing: only what is measured.
    pub fn test_conf(&self) -> String {
        let mut s = String::from("--wf-tcp-out=443\n");
        self.tls_profile(&mut s);
        s
    }

    fn tls_profile(&self, s: &mut String) {
        s.push_str("--name=https\n--filter-tcp=443\n--payload=tls_client_hello\n");
        for a in self.actions {
            s.push_str(&format!("--lua-desync={a}\n"));
        }
    }

    /// The configuration handed to the user.
    pub fn final_conf(&self, summary: &str) -> String {
        let mut s = format!("# 由“自动优选”生成。策略：{}\n", self.name);
        for l in summary.lines() {
            s.push_str(&format!("# {l}\n"));
        }
        s.push_str("--wf-tcp-out=80,443\n--wf-udp-out=443\n\n# HTTPS：已在本机网络实测\n");
        self.tls_profile(&mut s);
        s.push_str("\n# HTTP 与 QUIC（HTTP/3）：通用设置，自动优选没有测试这两项\n");
        s.push_str("--new=http\n--filter-tcp=80\n--payload=http_req\n--lua-desync=multisplit:pos=method+2,midsld\n");
        s.push_str("--new=quic\n--filter-udp=443\n--filter-l7=quic\n--payload=quic_initial\n--lua-desync=fake:blob=fake_default_quic:repeats=6\n");
        s
    }
}

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    Dns,
    Connect,
    Timeout,
    Reset,
    /// Wrong certificate: somebody else answered (block page, DNS poisoning).
    Cert,
    Other(u32),
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fail::Dns => f.write_str("域名解析失败"),
            Fail::Connect => f.write_str("无法建立连接"),
            Fail::Timeout => f.write_str("超时"),
            Fail::Reset => f.write_str("连接被中断"),
            Fail::Cert => f.write_str("证书或 TLS 错误"),
            Fail::Other(c) => write!(f, "错误码 {c}"),
        }
    }
}

/// Milliseconds until the page was read.
pub type Probe = Result<u32, Fail>;

/// What the search needs from the outside world.
pub trait Lab {
    /// Stop the running strategy and start this one (None = no strategy).
    fn apply(&mut self, conf: Option<&str>) -> Result<(), String>;
    /// Fetch every site once over a new connection, in the order given.
    fn probe(&mut self, sites: &[String]) -> Vec<Probe>;
    fn cancelled(&self) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Everything opens without a strategy.
    NotNeeded,
    /// No candidate made a blocked site open reliably.
    NothingWorks,
    Found { name: &'static str, conf: String, summary: String },
}

/// "https://Example.com/x, b.org" -> ["example.com", "b.org"]
pub fn parse_sites(list: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for item in list.split(|c: char| c == ',' || c == '，' || c == ';' || c.is_whitespace()).filter(|s| !s.is_empty()) {
        let s = item.strip_prefix("https://").or_else(|| item.strip_prefix("http://")).unwrap_or(item);
        let host = s.split('/').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
        let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let last_alpha = host.rsplit('.').next().is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()));
        if host.len() > 253 || !host.contains('.') || !last_alpha || !host.split('.').all(label_ok) {
            return Err(format!("无效的测试网站 '{item}'（应为域名，如 www.example.com）"));
        }
        if !out.contains(&host) {
            out.push(host);
        }
    }
    if out.is_empty() {
        return Err("没有填写测试网站".into());
    }
    if out.len() > MAX_SITES {
        return Err(format!("测试网站最多 {MAX_SITES} 个"));
    }
    Ok(out)
}

/// Results of one setup, per site.
#[derive(Debug, Clone, Default)]
struct Score {
    runs: u32,
    ok: Vec<u32>,
    ms: Vec<Vec<u32>>,
    last_fail: Vec<Option<Fail>>,
}

impl Score {
    fn new(n: usize) -> Score {
        Score { runs: 0, ok: vec![0; n], ms: vec![Vec::new(); n], last_fail: vec![None; n] }
    }
    fn add(&mut self, r: Vec<Probe>) {
        self.runs += 1;
        for (i, p) in r.into_iter().enumerate() {
            match p {
                Ok(ms) => {
                    self.ok[i] += 1;
                    self.ms[i].push(ms);
                }
                Err(f) => self.last_fail[i] = Some(f),
            }
        }
    }
    fn full(&self, i: usize) -> bool {
        self.runs > 0 && self.ok[i] == self.runs
    }
    fn all_full(&self) -> bool {
        (0..self.ok.len()).all(|i| self.full(i))
    }
    fn total(&self) -> u32 {
        self.ok.iter().sum()
    }
    /// Sites that did not open reliably before and do now; None if a site that
    /// worked before got worse.
    fn fixed(&self, base: &Score) -> Option<usize> {
        let n = self.ok.len();
        if (0..n).any(|i| base.full(i) && !self.full(i)) {
            return None;
        }
        Some((0..n).filter(|&i| !base.full(i) && self.full(i)).count())
    }
    fn describe(&self, sites: &[String]) -> String {
        let one = |i: usize| {
            let mut ms = self.ms[i].clone();
            ms.sort_unstable();
            let mut s = format!("{} {}/{}", sites[i], self.ok[i], self.runs);
            if let Some(m) = ms.get(ms.len() / 2) {
                s.push_str(&format!(" {m}ms"));
            }
            if let (false, Some(f)) = (self.full(i), &self.last_fail[i]) {
                s.push_str(&format!(" {f}"));
            }
            s
        };
        (0..sites.len()).map(one).collect::<Vec<_>>().join("；")
    }
}

fn measure(lab: &mut dyn Lab, sites: &[String], rounds: u32, sc: &mut Score) -> Result<(), String> {
    for _ in 0..rounds {
        if lab.cancelled() {
            return Err("已取消".into());
        }
        sc.add(lab.probe(sites));
        // nothing opened: more rounds would only cost time
        if sc.total() == 0 {
            break;
        }
    }
    if lab.cancelled() { Err("已取消".into()) } else { Ok(()) }
}

/// Run the whole search. The strategy is always stopped at the end.
pub fn search(lab: &mut dyn Lab, sites: &[String], rounds: u32, log: &mut dyn FnMut(&str)) -> Result<Outcome, String> {
    let r = search_inner(lab, sites, rounds.max(1), log);
    let stopped = lab.apply(None);
    let r = r?;
    stopped?;
    Ok(r)
}

fn search_inner(lab: &mut dyn Lab, sites: &[String], rounds: u32, log: &mut dyn FnMut(&str)) -> Result<Outcome, String> {
    log("自动优选：先测试不使用任何策略时的情况……");
    lab.apply(None)?;
    let mut base = Score::new(sites.len());
    measure(lab, sites, rounds, &mut base)?;
    log(&format!("不使用策略：{}", base.describe(sites)));

    // names that never resolve cannot be helped by changing packets
    let keep: Vec<usize> = (0..sites.len()).filter(|&i| base.ok[i] > 0 || base.last_fail[i] != Some(Fail::Dns)).collect();
    for (i, s) in sites.iter().enumerate() {
        if !keep.contains(&i) {
            log(&format!("跳过 {s}：域名解析失败，这是 DNS 问题，策略无法解决。请更换 DNS 或开启加密 DNS"));
        }
    }
    if keep.is_empty() {
        return Err("所有测试网站都无法解析域名。请检查网络连接和 DNS 设置".into());
    }
    let sites: Vec<String> = keep.iter().map(|&i| sites[i].clone()).collect();
    let base = Score {
        runs: base.runs,
        ok: keep.iter().map(|&i| base.ok[i]).collect(),
        ms: keep.iter().map(|&i| base.ms[i].clone()).collect(),
        last_fail: keep.iter().map(|&i| base.last_fail[i].clone()).collect(),
    };
    if base.all_full() {
        return Ok(Outcome::NotNeeded);
    }

    let mut good: Vec<(usize, usize, Score)> = Vec::new();
    let mut perfect = 0;
    for (n, c) in CANDIDATES.iter().enumerate() {
        lab.apply(Some(&c.test_conf()))?;
        let mut sc = Score::new(sites.len());
        measure(lab, &sites, rounds, &mut sc)?;
        log(&format!("[{}/{}] {}：{}", n + 1, CANDIDATES.len(), c.name, sc.describe(&sites)));
        if let Some(f) = sc.fixed(&base).filter(|&f| f > 0) {
            perfect += usize::from(sc.all_full());
            good.push((n, f, sc));
        }
        if perfect >= FINALISTS {
            log("已有足够多的策略能打开全部网站，不再测试其余策略");
            break;
        }
    }
    // stable sort: equal results keep the gentle-first order
    good.sort_by_key(|(_, f, sc)| std::cmp::Reverse((*f, sc.total())));
    good.truncate(FINALISTS);

    let mut best: Option<(usize, usize, Score)> = None;
    for (n, _, mut sc) in good {
        let c = &CANDIDATES[n];
        lab.apply(Some(&c.test_conf()))?;
        measure(lab, &sites, rounds.max(3), &mut sc)?;
        log(&format!("复测 {}：{}", c.name, sc.describe(&sites)));
        let Some(f) = sc.fixed(&base).filter(|&f| f > 0) else { continue };
        let done = sc.all_full();
        if best.as_ref().is_none_or(|(_, bf, bs)| (f, sc.total()) > (*bf, bs.total())) {
            best = Some((n, f, sc));
        }
        if done {
            break;
        }
    }
    Ok(match best {
        None => Outcome::NothingWorks,
        Some((n, _, sc)) => {
            let c = &CANDIDATES[n];
            let summary = format!("不使用策略：{}\n使用后：{}", base.describe(&sites), sc.describe(&sites));
            Outcome::Found { name: c.name, conf: c.final_conf(&summary), summary }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    /// Decides from (configuration, site, number of probes so far).
    struct Fake<F: FnMut(Option<&str>, &str, u32) -> Probe> {
        f: F,
        conf: Option<String>,
        n: u32,
        cancel_after: u32,
    }

    impl<F: FnMut(Option<&str>, &str, u32) -> Probe> Lab for Fake<F> {
        fn apply(&mut self, conf: Option<&str>) -> Result<(), String> {
            self.conf = conf.map(str::to_string);
            Ok(())
        }
        fn probe(&mut self, sites: &[String]) -> Vec<Probe> {
            self.n += 1;
            sites.iter().map(|s| (self.f)(self.conf.as_deref(), s, self.n)).collect()
        }
        fn cancelled(&self) -> bool {
            self.n >= self.cancel_after
        }
    }

    fn run(f: impl FnMut(Option<&str>, &str, u32) -> Probe) -> Result<Outcome, String> {
        let mut lab = Fake { f, conf: None, n: 0, cancel_after: u32::MAX };
        let r = search(&mut lab, &parse_sites("bad.com,good.com").unwrap(), 2, &mut |_| {});
        assert!(lab.conf.is_none(), "strategy must be stopped at the end");
        r
    }

    fn found(r: Result<Outcome, String>) -> &'static str {
        match r.unwrap() {
            Outcome::Found { name, .. } => name,
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn sites() {
        assert_eq!(parse_sites(" https://Example.com/a?b , b.org，b.org\nc.net.").unwrap(), ["example.com", "b.org", "c.net"]);
        for bad in ["", " , ", "localhost", "a..b", "1.2.3.4", "a b!.com", "ex.com:8443"] {
            assert!(parse_sites(bad).is_err(), "{bad}");
        }
        parse_sites(DEFAULT_SITES).unwrap();
    }

    #[test]
    fn every_candidate_parses() {
        for c in CANDIDATES {
            for t in [c.test_conf(), c.final_conf("一\n二")] {
                let cfg = config::parse(&config::split_config(&t).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                assert_eq!(cfg.strategy.profiles[0].instances.len(), c.actions.len());
                cfg.wf.build().unwrap();
            }
        }
    }

    #[test]
    fn open_network_needs_nothing() {
        assert_eq!(run(|_, _, _| Ok(10)), Ok(Outcome::NotNeeded));
    }

    #[test]
    fn picks_first_working_candidate() {
        let r = run(|c, s, _| if s == "good.com" || c.is_some_and(|c| c.contains("multidisorder")) { Ok(10) } else { Err(Fail::Reset) });
        assert_eq!(found(r), "乱序：域名中间");
    }

    #[test]
    fn rejects_candidates_that_break_other_sites() {
        // disorder opens bad.com but breaks good.com, unless a fake is sent too
        let r = run(|c, s, _| {
            let c = c.unwrap_or("");
            let (dis, fake) = (c.contains("multidisorder"), c.contains("=fake:"));
            if (s == "good.com") != dis || (dis && fake) { Ok(10) } else { Err(Fail::Timeout) }
        });
        assert_eq!(found(r), "伪造包（错误校验和）+ 乱序");
    }

    #[test]
    fn unstable_candidate_loses_the_retest() {
        // the first candidate works at first and fails later
        let mut first = 0;
        let r = run(move |c, s, _| match c {
            _ if s == "good.com" => Ok(10),
            None => Err(Fail::Reset),
            Some(c) if c.contains("multisplit:pos=1,midsld") && !c.contains("=fake:") => {
                first += 1;
                if first <= 2 { Ok(10) } else { Err(Fail::Reset) }
            }
            Some(_) => Ok(20),
        });
        assert_eq!(found(r), "拆分：SNI 扩展处");
    }

    #[test]
    fn nothing_works_dns_and_cancel() {
        assert_eq!(run(|_, s, _| if s == "good.com" { Ok(1) } else { Err(Fail::Timeout) }), Ok(Outcome::NothingWorks));
        // a name that does not resolve is left out
        assert_eq!(run(|_, s, _| if s == "good.com" { Ok(1) } else { Err(Fail::Dns) }), Ok(Outcome::NotNeeded));
        assert!(run(|_, _, _| Err(Fail::Dns)).unwrap_err().contains("DNS"));
        let mut lab = Fake { f: |_: Option<&str>, _: &str, _| Err(Fail::Reset), conf: None, n: 0, cancel_after: 3 };
        assert_eq!(search(&mut lab, &["a.com".into()], 2, &mut |_| {}), Err("已取消".into()));
    }
}
