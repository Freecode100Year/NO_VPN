//! Standard option sets (zapret2): direction, payload, fooling, ipid, ipfrag,
//! reconstruct, rawsend. Parsed once when the strategy is built.

use super::args::Args;
use crate::blob::{BlobStore, parse_hex};
use crate::filter::PayloadSet;
use crate::packet::{IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_HOPOPTS, IPPROTO_ROUTING, TH_ACK, TH_CWR, TH_ECE, TH_FIN, TH_PUSH, TH_RST, TH_SYN, TH_URG};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    In,
    Out,
    Any,
}

impl Dir {
    pub fn parse(a: &Args, def: Dir) -> Result<Dir, String> {
        match a.get("dir") {
            None => Ok(def),
            Some("in") => Ok(Dir::In),
            Some("out") => Ok(Dir::Out),
            Some("any") => Ok(Dir::Any),
            Some(x) => Err(format!("bad dir '{x}' (in|out|any)")),
        }
    }
    pub fn check(self, outgoing: bool) -> bool {
        match self {
            Dir::Any => true,
            Dir::Out => outgoing,
            Dir::In => !outgoing,
        }
    }
}

pub fn payload_arg(a: &Args, def: PayloadSet) -> Result<PayloadSet, String> {
    a.get("payload").map_or(Ok(def), PayloadSet::parse)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoTtl {
    pub delta: i32,
    pub min: u8,
    pub max: u8,
}

impl AutoTtl {
    /// `delta,min-max`, e.g. `-1,3-20`.
    pub fn parse(s: &str) -> Result<AutoTtl, String> {
        let bad = || format!("bad autottl '{s}' (expected delta,min-max)");
        let (d, mm) = s.split_once(',').ok_or_else(bad)?;
        let (mi, ma) = mm.split_once('-').ok_or_else(bad)?;
        let delta: i32 = d.parse().map_err(|_| bad())?;
        let min: u8 = mi.parse().map_err(|_| bad())?;
        let max: u8 = ma.parse().map_err(|_| bad())?;
        if min > max {
            return Err(bad());
        }
        Ok(AutoTtl { delta, min, max })
    }

    /// zapret2 autottl(): guess hop count from the incoming TTL and derive the fake TTL.
    pub fn eval(&self, incoming_ttl: u8) -> Option<u8> {
        let t = i32::from(incoming_ttl);
        let orig = if t > 223 {
            255
        } else if t <= 128 && t > 96 {
            128
        } else if t <= 64 && t > 32 {
            64
        } else {
            return None;
        };
        let hops = orig - t;
        let d = hops + self.delta;
        let fake = d.clamp(i32::from(self.min), i32::from(self.max));
        if self.delta < 0 && fake >= hops || self.delta >= 0 && fake < hops {
            return None;
        }
        Some(fake as u8)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ip6Ext {
    pub kind: u8,
    pub data: Option<Vec<u8>>,
    /// Inserted at the front of the chain (hop-by-hop) instead of the end.
    pub front: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fooling {
    pub ip_ttl: Option<u8>,
    pub ip6_ttl: Option<u8>,
    pub ip_autottl: Option<AutoTtl>,
    pub ip6_autottl: Option<AutoTtl>,
    pub ip6_ext: Vec<Ip6Ext>,
    pub tcp_seq: Option<i64>,
    pub tcp_ack: Option<i64>,
    pub tcp_ts: Option<i64>,
    /// Some(None) = random 16 bytes.
    pub tcp_md5: Option<Option<Vec<u8>>>,
    pub tcp_flags_set: u8,
    pub tcp_flags_unset: u8,
    pub tcp_ts_up: bool,
    pub tcp_nop_del: bool,
}

pub fn parse_tcp_flags(s: &str) -> Result<u8, String> {
    let mut f = 0u8;
    for n in s.split(',').filter(|x| !x.is_empty()) {
        f |= match n.to_ascii_uppercase().as_str() {
            "FIN" => TH_FIN,
            "SYN" => TH_SYN,
            "RST" => TH_RST,
            "PUSH" | "PSH" => TH_PUSH,
            "ACK" => TH_ACK,
            "URG" => TH_URG,
            "ECE" => TH_ECE,
            "CWR" => TH_CWR,
            _ => return Err(format!("bad tcp flag '{n}'")),
        };
    }
    Ok(f)
}

fn opt_hex(a: &Args, k: &str, need_mod: usize, base: usize) -> Result<Option<Option<Vec<u8>>>, String> {
    match a.get(k) {
        None => Ok(None),
        Some("") => Ok(Some(None)),
        Some(v) => {
            let b = parse_hex(v).map_err(|e| format!("{k}: {e}"))?;
            if b.len() < base || (b.len() - base) % need_mod != 0 {
                return Err(format!("{k}: data length must be {base}+N*{need_mod}"));
            }
            Ok(Some(Some(b)))
        }
    }
}

impl Fooling {
    pub fn parse(a: &Args, blobs: &BlobStore) -> Result<Fooling, String> {
        let ttl = |k: &str| -> Result<Option<u8>, String> { Ok(a.int_range(k, blobs, 0, 255)?.map(|v| v as u8)) };
        let mut f = Fooling {
            ip_ttl: ttl("ip_ttl")?,
            ip6_ttl: ttl("ip6_ttl")?,
            ip_autottl: a.get("ip_autottl").map(AutoTtl::parse).transpose()?,
            ip6_autottl: a.get("ip6_autottl").map(AutoTtl::parse).transpose()?,
            tcp_seq: a.int("tcp_seq", blobs)?,
            tcp_ack: a.int("tcp_ack", blobs)?,
            tcp_ts: a.int("tcp_ts", blobs)?,
            tcp_flags_set: a.get("tcp_flags_set").map_or(Ok(0), parse_tcp_flags)?,
            tcp_flags_unset: a.get("tcp_flags_unset").map_or(Ok(0), parse_tcp_flags)?,
            tcp_ts_up: a.has("tcp_ts_up"),
            tcp_nop_del: a.has("tcp_nop_del"),
            ..Fooling::default()
        };
        for k in ["tcp_seq", "tcp_ack", "tcp_ts"] {
            if a.get(k) == Some("") {
                return Err(format!("{k} requires an increment value"));
            }
        }
        f.tcp_md5 = match a.get("tcp_md5") {
            None => None,
            Some("") => Some(None),
            Some(v) => {
                let b = parse_hex(v).map_err(|e| format!("tcp_md5: {e}"))?;
                if b.len() != 16 {
                    return Err("tcp_md5: data must be 16 bytes".into());
                }
                Some(Some(b))
            }
        };
        for (k, kind, front) in [
            ("ip6_hopbyhop", IPPROTO_HOPOPTS, true),
            ("ip6_hopbyhop2", IPPROTO_HOPOPTS, true),
            ("ip6_destopt", IPPROTO_DSTOPTS, false),
            ("ip6_routing", IPPROTO_ROUTING, false),
            ("ip6_destopt2", IPPROTO_DSTOPTS, false),
        ] {
            if let Some(d) = opt_hex(a, k, 8, 6)? {
                f.ip6_ext.push(Ip6Ext { kind, data: d, front });
            }
        }
        if let Some(d) = opt_hex(a, "ip6_ah", 4, 6)? {
            f.ip6_ext.push(Ip6Ext { kind: IPPROTO_AH, data: d, front: false });
        }
        Ok(f)
    }

    /// Fooling used on original segments by faked* splitters: only tcp_ts_up.
    pub fn orig_only(&self) -> Fooling {
        Fooling { tcp_ts_up: self.tcp_ts_up, ..Fooling::default() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpIdMode {
    Seq,
    Rnd,
    Zero,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpIdOpts {
    pub mode: Option<IpIdMode>,
    pub conn: bool,
}

impl IpIdOpts {
    pub fn parse(a: &Args) -> Result<IpIdOpts, String> {
        let mode = match a.get("ip_id") {
            None => None,
            Some("seq") => Some(IpIdMode::Seq),
            Some("rnd") => Some(IpIdMode::Rnd),
            Some("zero") => Some(IpIdMode::Zero),
            Some("none") => Some(IpIdMode::None),
            Some(x) => return Err(format!("bad ip_id '{x}' (seq|rnd|zero|none)")),
        };
        Ok(IpIdOpts { mode, conn: a.has("ip_id_conn") })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpFragOpts {
    pub pos_tcp: usize,
    pub pos_udp: usize,
    pub pos_other: usize,
    pub disorder: bool,
    pub next: Option<u8>,
}

impl IpFragOpts {
    pub fn parse(a: &Args, blobs: &BlobStore) -> Result<Option<IpFragOpts>, String> {
        match a.get("ipfrag") {
            None => return Ok(None),
            Some("") | Some("ipfrag2") => {}
            Some(x) => return Err(format!("ipfrag: only the built-in 'ipfrag2' fragmenter is supported, got '{x}'")),
        }
        let pos = |k: &str, def: usize| -> Result<usize, String> {
            let v = a.int_range(k, blobs, 8, 0xfff8)?.map_or(def, |v| v as usize);
            if v % 8 != 0 {
                return Err(format!("{k} must be a multiple of 8"));
            }
            Ok(v)
        };
        Ok(Some(IpFragOpts {
            pos_tcp: pos("ipfrag_pos_tcp", 32)?,
            pos_udp: pos("ipfrag_pos_udp", 8)?,
            pos_other: pos("ipfrag_pos", 32)?,
            disorder: a.has("ipfrag_disorder"),
            next: a.int_range("ipfrag_next", blobs, 0, 255)?.map(|v| v as u8),
        }))
    }
}

/// Everything needed to emit generated packets (zapret2 desync_opts).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SendOpts {
    pub fooling: Fooling,
    pub ipid: IpIdOpts,
    pub ipfrag: Option<IpFragOpts>,
    pub badsum: bool,
    pub keepsum: bool,
    pub repeats: u32,
}

impl SendOpts {
    pub fn parse(a: &Args, blobs: &BlobStore) -> Result<SendOpts, String> {
        Ok(SendOpts {
            fooling: Fooling::parse(a, blobs)?,
            ipid: IpIdOpts::parse(a)?,
            ipfrag: IpFragOpts::parse(a, blobs)?,
            badsum: a.has("badsum"),
            keepsum: a.has("keepsum"),
            repeats: a.int_range("repeats", blobs, 1, 1000)?.map_or(1, |v| v as u32),
        })
    }

    /// Options for original segments in fakedsplit-like functions:
    /// only tcp_ts_up fooling, no badsum, no repeats, no ipfrag; ip_id kept.
    pub fn orig(&self) -> SendOpts {
        SendOpts { fooling: self.fooling.orig_only(), ipid: self.ipid, ipfrag: None, badsum: false, keepsum: false, repeats: 1 }
    }

    /// Options for fakes in fakedsplit-like functions: no ipfrag.
    pub fn fake_noipfrag(&self) -> SendOpts {
        SendOpts { ipfrag: None, ..self.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autottl() {
        let a = AutoTtl::parse("-1,3-20").unwrap();
        // server 64 initial, 54 seen -> 10 hops -> fake 9
        assert_eq!(a.eval(54), Some(9));
        // 128 - 120 = 8 hops -> 7
        assert_eq!(a.eval(120), Some(7));
        // too close: 2 hops -> 1 -> clamped to 3 which is >= hops -> fail
        assert_eq!(a.eval(62), None);
        // unknown initial ttl range
        assert_eq!(a.eval(200), None);
        let p = AutoTtl::parse("2,1-64").unwrap();
        assert_eq!(p.eval(250), Some(7));
        assert!(AutoTtl::parse("1,9-3").is_err());
        assert!(AutoTtl::parse("x").is_err());
    }

    #[test]
    fn fooling_parse() {
        let b = BlobStore::default();
        let a = Args::parse("ip_ttl=5:tcp_md5:tcp_seq=-10000:tcp_flags_unset=ack:ip6_hopbyhop:ip_autottl=-2,3-20").unwrap();
        let f = Fooling::parse(&a, &b).unwrap();
        assert_eq!(f.ip_ttl, Some(5));
        assert_eq!(f.tcp_md5, Some(None));
        assert_eq!(f.tcp_seq, Some(-10000));
        assert_eq!(f.tcp_flags_unset, TH_ACK);
        assert_eq!(f.ip6_ext.len(), 1);
        assert!(f.ip_autottl.is_some());
        assert!(Fooling::parse(&Args::parse("tcp_seq").unwrap(), &b).is_err());
        assert!(Fooling::parse(&Args::parse("tcp_md5=00").unwrap(), &b).is_err());
        assert!(Fooling::parse(&Args::parse("ip6_destopt=0x0000").unwrap(), &b).is_err());
        assert!(Fooling::parse(&Args::parse("ip_ttl=300").unwrap(), &b).is_err());
    }

    #[test]
    fn sendopts_parse() {
        let b = BlobStore::default();
        let s = SendOpts::parse(&Args::parse("badsum:repeats=3:ipfrag:ipfrag_pos_tcp=16:ip_id=rnd").unwrap(), &b).unwrap();
        assert!(s.badsum);
        assert_eq!(s.repeats, 3);
        assert_eq!(s.ipfrag.unwrap().pos_tcp, 16);
        assert_eq!(s.ipid.mode, Some(IpIdMode::Rnd));
        assert!(SendOpts::parse(&Args::parse("ipfrag=custom").unwrap(), &b).is_err());
        assert!(SendOpts::parse(&Args::parse("ipfrag:ipfrag_pos_udp=12").unwrap(), &b).is_err());
        let o = s.orig();
        assert!(!o.badsum && o.repeats == 1 && o.ipfrag.is_none());
    }
}
