//! TCP segmentation family: multisplit, multidisorder, fakedsplit,
//! fakeddisorder, hostfakesplit, tcpseg. All offsets are 0-based.

use super::{blob_arg, cutoff_opposite, require_tcp};
use crate::blob::BlobStore;
use crate::filter::PayloadSet;
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};
use crate::strategy::markers::{self, PosMarker};
use crate::strategy::opts::{Dir, SendOpts, payload_arg};
use crate::strategy::send::{pattern, send_payload_segmented};

const SPLIT_ARGS: &[&str] = &["pos", "seqovl", "seqovl_pattern", "blob", "optional", "nodrop"];

/// Shared configuration of the splitters.
#[derive(Debug)]
struct Common {
    dir: Dir,
    payload: PayloadSet,
    /// None = use the packet / reassembly; Some(None) = optional blob missing.
    blob: Option<Option<Vec<u8>>>,
    seqovl_pattern: Vec<u8>,
    nodrop: bool,
    opts: SendOpts,
}

impl Common {
    fn new(a: &Args, blobs: &BlobStore) -> Result<Common, String> {
        let seqovl_pattern = match blob_arg(a, "seqovl_pattern", blobs)? {
            Some(Some(p)) if !p.is_empty() => p,
            _ => vec![0],
        };
        Ok(Common {
            dir: Dir::parse(a, Dir::Out)?,
            payload: payload_arg(a, PayloadSet::KNOWN)?,
            blob: blob_arg(a, "blob", blobs)?,
            seqovl_pattern,
            nodrop: a.has("nodrop"),
            opts: SendOpts::parse(a, blobs)?,
        })
    }

    /// Prologue shared by all splitters. Returns the data to work on, or None to skip.
    fn begin(&self, d: &mut Dissect) -> Option<Vec<u8>> {
        if !require_tcp(d) {
            return None;
        }
        cutoff_opposite(d, self.dir);
        let data = match &self.blob {
            Some(None) => return None,
            Some(Some(b)) => b.clone(),
            None => d.data().to_vec(),
        };
        (!data.is_empty() && self.dir.check(d.outgoing) && self.payload.matches(d.l7payload)).then_some(data)
    }

    fn drop_verdict(&self) -> Verdict {
        if self.nodrop { Verdict::Pass } else { Verdict::Drop }
    }

    /// Epilogue for non-first replay pieces.
    fn rest(&self, d: &mut Dissect) -> Verdict {
        if d.replay_drop() { self.drop_verdict() } else { Verdict::Pass }
    }

    fn seqovl_prefix(&self, n: usize) -> Vec<u8> {
        pattern(&self.seqovl_pattern, 0, n)
    }
}

fn pos_arg(a: &Args, def: &str) -> Result<Vec<PosMarker>, String> {
    let v = PosMarker::parse_list(a.get("pos").unwrap_or(def))?;
    if v.is_empty() {
        return Err("pos: empty marker list".into());
    }
    Ok(v)
}

enum SeqOvl {
    None,
    Num(usize),
    Marker(PosMarker),
}

fn seqovl_num(a: &Args, blobs: &BlobStore) -> Result<SeqOvl, String> {
    Ok(match a.int_range("seqovl", blobs, 0, 65535)? {
        Some(v) if v > 0 => SeqOvl::Num(v as usize),
        _ => SeqOvl::None,
    })
}

fn seqovl_marker(a: &Args, blobs: &BlobStore) -> Result<SeqOvl, String> {
    match a.get("seqovl") {
        None => Ok(SeqOvl::None),
        Some(v) if v.starts_with('#') => Ok(SeqOvl::Marker(PosMarker::abs(blobs.resolve_number(v)? as i32))),
        Some(v) => Ok(SeqOvl::Marker(PosMarker::parse(v)?)),
    }
}

impl std::fmt::Debug for SeqOvl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeqOvl::None => f.write_str("none"),
            SeqOvl::Num(n) => write!(f, "{n}"),
            SeqOvl::Marker(m) => write!(f, "{m:?}"),
        }
    }
}

/// multisplit / multidisorder.
#[derive(Debug)]
pub struct MultiSplit {
    c: Common,
    pos: Vec<PosMarker>,
    seqovl: SeqOvl,
    disorder: bool,
}

impl MultiSplit {
    pub fn new(a: &Args, blobs: &BlobStore, disorder: bool) -> Result<MultiSplit, String> {
        let name = if disorder { "multidisorder" } else { "multisplit" };
        a.check_known(name, &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, SPLIT_ARGS])?;
        Ok(MultiSplit {
            c: Common::new(a, blobs)?,
            pos: pos_arg(a, "2")?,
            seqovl: if disorder { seqovl_marker(a, blobs)? } else { seqovl_num(a, blobs)? },
            disorder,
        })
    }

    fn send_split(&self, d: &mut Dissect, data: &[u8], pos: &[usize]) -> bool {
        for i in 0..=pos.len() {
            let start = if i == 0 { 0 } else { pos[i - 1] };
            let end = pos.get(i).copied().unwrap_or(data.len());
            let mut part = data[start..end].to_vec();
            let mut ovl = 0;
            if i == 0 {
                if let SeqOvl::Num(n) = self.seqovl {
                    ovl = n;
                    let mut p = self.c.seqovl_prefix(n);
                    p.extend_from_slice(&part);
                    part = p;
                }
            }
            d.dlog(|| format!("multisplit: part {} {}-{} len={} seqovl={}", i + 1, start, end - 1, part.len(), ovl));
            if !send_payload_segmented(d, &part, start as i64 - ovl as i64, &self.c.opts) {
                return false;
            }
        }
        true
    }

    fn send_disorder(&self, d: &mut Dissect, data: &[u8], pos: &[usize]) -> bool {
        let seqovl = match self.seqovl {
            SeqOvl::Marker(m) => {
                let r = markers::resolve(data, d.l7payload, &m);
                if r.is_none() {
                    d.dlog(|| "multidisorder: seqovl cancelled, marker not resolved".into());
                }
                r
            }
            _ => None,
        };
        for i in (0..=pos.len()).rev() {
            let start = if i == 0 { 0 } else { pos[i - 1] };
            let end = pos.get(i).copied().unwrap_or(data.len());
            let mut part = data[start..end].to_vec();
            let mut ovl = 0;
            if i == 1 {
                if let Some(s) = seqovl.filter(|&s| s > 0) {
                    if s >= pos[0] {
                        d.dlog(|| format!("multidisorder: seqovl cancelled, {s} is not less than the first split pos {}", pos[0]));
                    } else {
                        ovl = s;
                        let mut p = self.c.seqovl_prefix(s);
                        p.extend_from_slice(&part);
                        part = p;
                    }
                }
            }
            d.dlog(|| format!("multidisorder: part {} {}-{} len={} seqovl={}", i + 1, start, end - 1, part.len(), ovl));
            if !send_payload_segmented(d, &part, start as i64 - ovl as i64, &self.c.opts) {
                return false;
            }
        }
        true
    }
}

impl DesyncAction for MultiSplit {
    fn name(&self) -> &'static str {
        if self.disorder { "multidisorder" } else { "multisplit" }
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        let Some(data) = self.c.begin(d) else { return Verdict::Pass };
        if d.replay_first() {
            let mut pos = markers::resolve_multi(&data, d.l7payload, &self.pos);
            pos.retain(|&p| p != 0);
            if pos.is_empty() {
                d.dlog(|| format!("{}: no valid split positions", self.name()));
            } else {
                let ok = if self.disorder { self.send_disorder(d, &data, &pos) } else { self.send_split(d, &data, &pos) };
                if !ok {
                    return Verdict::Pass;
                }
                d.replay_drop_set();
                return self.c.drop_verdict();
            }
        } else {
            d.dlog(|| format!("{}: not acting on further replay pieces", self.name()));
        }
        self.c.rest(d)
    }
}

/// fakedsplit / fakeddisorder.
#[derive(Debug)]
pub struct FakedSplit {
    c: Common,
    pos: PosMarker,
    seqovl: SeqOvl,
    fake_pattern: Vec<u8>,
    nofake: [bool; 4],
    disorder: bool,
}

impl FakedSplit {
    pub fn new(a: &Args, blobs: &BlobStore, disorder: bool) -> Result<FakedSplit, String> {
        let name = if disorder { "fakeddisorder" } else { "fakedsplit" };
        a.check_known(name, &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, SPLIT_ARGS, &["pattern", "nofake1", "nofake2", "nofake3", "nofake4"]])?;
        let pos = pos_arg(a, "2")?;
        if pos.len() != 1 {
            return Err(format!("{name}: pos must be a single marker"));
        }
        let fake_pattern = match blob_arg(a, "pattern", blobs)? {
            Some(Some(p)) if !p.is_empty() => p,
            _ => vec![0],
        };
        Ok(FakedSplit {
            c: Common::new(a, blobs)?,
            pos: pos[0],
            seqovl: if disorder { seqovl_marker(a, blobs)? } else { seqovl_num(a, blobs)? },
            fake_pattern,
            nofake: [a.has("nofake1"), a.has("nofake2"), a.has("nofake3"), a.has("nofake4")],
            disorder,
        })
    }

    fn run(&self, d: &mut Dissect, data: &[u8], p: usize) -> bool {
        let orig = self.c.opts.orig();
        let fakeo = self.c.opts.fake_noipfrag();
        let fake1 = pattern(&self.fake_pattern, 0, p);
        let fake2 = pattern(&self.fake_pattern, p, data.len() - p);
        if !self.disorder {
            let mut part1 = data[..p].to_vec();
            let mut ovl = 0;
            if let SeqOvl::Num(n) = self.seqovl {
                ovl = n;
                let mut x = self.c.seqovl_prefix(n);
                x.extend_from_slice(&part1);
                part1 = x;
            }
            let steps: [(bool, &[u8], i64, &SendOpts); 6] = [
                (!self.nofake[0], &fake1, 0, &fakeo),
                (true, &part1, -(ovl as i64), &orig),
                (!self.nofake[1], &fake1, 0, &fakeo),
                (!self.nofake[2], &fake2, p as i64, &fakeo),
                (true, &data[p..], p as i64, &orig),
                (!self.nofake[3], &fake2, p as i64, &fakeo),
            ];
            for (on, pl, seq, o) in steps {
                if on && !send_payload_segmented(d, pl, seq, o) {
                    return false;
                }
            }
        } else {
            let mut part2 = data[p..].to_vec();
            let mut ovl = 0;
            if let SeqOvl::Marker(m) = self.seqovl {
                match markers::resolve(data, d.l7payload, &m) {
                    Some(s) if s >= p => d.dlog(|| format!("fakeddisorder: seqovl cancelled, {s} is not less than the split pos {p}")),
                    Some(s) => {
                        ovl = s;
                        let mut x = self.c.seqovl_prefix(s);
                        x.extend_from_slice(&part2);
                        part2 = x;
                    }
                    None => d.dlog(|| "fakeddisorder: seqovl cancelled, marker not resolved".into()),
                }
            }
            let steps: [(bool, &[u8], i64, &SendOpts); 6] = [
                (!self.nofake[0], &fake2, p as i64, &fakeo),
                (true, &part2, p as i64 - ovl as i64, &orig),
                (!self.nofake[1], &fake2, p as i64, &fakeo),
                (!self.nofake[2], &fake1, 0, &fakeo),
                (true, &data[..p], 0, &orig),
                (!self.nofake[3], &fake1, 0, &fakeo),
            ];
            for (on, pl, seq, o) in steps {
                if on && !send_payload_segmented(d, pl, seq, o) {
                    return false;
                }
            }
        }
        true
    }
}

impl DesyncAction for FakedSplit {
    fn name(&self) -> &'static str {
        if self.disorder { "fakeddisorder" } else { "fakedsplit" }
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        let Some(data) = self.c.begin(d) else { return Verdict::Pass };
        if d.replay_first() {
            match markers::resolve(&data, d.l7payload, &self.pos) {
                None => d.dlog(|| format!("{}: cannot resolve pos", self.name())),
                Some(0) => d.dlog(|| format!("{}: split pos resolved to 0, cannot split", self.name())),
                Some(p) => {
                    if !self.run(d, &data, p) {
                        return Verdict::Pass;
                    }
                    d.replay_drop_set();
                    return self.c.drop_verdict();
                }
            }
        } else {
            d.dlog(|| format!("{}: not acting on further replay pieces", self.name()));
        }
        self.c.rest(d)
    }
}

/// zapret2 genhost(len, template).
pub fn genhost(rng: &mut crate::rng::Rng, len: usize, template: Option<&str>) -> Vec<u8> {
    match template.filter(|t| !t.is_empty()) {
        Some(t) => {
            let t = t.as_bytes();
            if len <= t.len() {
                t[t.len() - len..].to_vec()
            } else if len == t.len() + 1 {
                let mut v = vec![b'.'];
                v.extend_from_slice(t);
                v
            } else {
                let mut v = vec![rng.az()];
                v.extend((0..len - t.len() - 2).map(|_| rng.az09()));
                v.push(b'.');
                v.extend_from_slice(t);
                v
            }
        }
        None => {
            if len >= 7 {
                const TLDS: [&[u8]; 6] = [b"com", b"org", b"net", b"edu", b"gov", b"biz"];
                let tld = TLDS[rng.below(6) as usize];
                let mut v = vec![rng.az()];
                v.extend((0..len - tld.len() - 2).map(|_| rng.az09()));
                v.push(b'.');
                v.extend_from_slice(tld);
                v
            } else if len == 0 {
                Vec::new()
            } else {
                let mut v = vec![rng.az()];
                v.extend((0..len - 1).map(|_| rng.az09()));
                v
            }
        }
    }
}

/// Split around the hostname and interleave fake hostnames.
#[derive(Debug)]
pub struct HostFakeSplit {
    c: Common,
    host_template: Option<String>,
    midhost: Option<PosMarker>,
    disorder_after: Option<PosMarker>,
    nofake: [bool; 2],
}

impl HostFakeSplit {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<HostFakeSplit, String> {
        a.check_known(
            "hostfakesplit",
            &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, &["host", "midhost", "disorder_after", "nofake1", "nofake2", "blob", "optional", "nodrop"]],
        )?;
        Ok(HostFakeSplit {
            c: Common::new(a, blobs)?,
            host_template: a.get("host").map(str::to_string),
            midhost: a.get("midhost").map(PosMarker::parse).transpose()?,
            disorder_after: a.get("disorder_after").map(|v| PosMarker::parse(if v.is_empty() { "-1" } else { v })).transpose()?,
            nofake: [a.has("nofake1"), a.has("nofake2")],
        })
    }

    fn run(&self, d: &mut Dissect, data: &[u8], h0: usize, h1: usize) -> bool {
        let orig = self.c.opts.orig();
        let fakeo = self.c.opts.fake_noipfrag();
        if !send_payload_segmented(d, &data[..h0], 0, &orig) {
            return false;
        }
        let fakehost = genhost(d.rng, h1 - h0 + 1, self.host_template.as_deref());
        if !self.nofake[0] && !send_payload_segmented(d, &fakehost, h0 as i64, &fakeo) {
            return false;
        }
        let mid = self.midhost.and_then(|m| markers::resolve(data, d.l7payload, &m)).filter(|&m| m > h0 && m <= h1);
        match mid {
            Some(m) => {
                if !send_payload_segmented(d, &data[h0..m], h0 as i64, &orig) || !send_payload_segmented(d, &data[m..=h1], m as i64, &orig) {
                    return false;
                }
            }
            None => {
                if !send_payload_segmented(d, &data[h0..=h1], h0 as i64, &orig) {
                    return false;
                }
            }
        }
        if !self.nofake[1] && !send_payload_segmented(d, &fakehost, h0 as i64, &fakeo) {
            return false;
        }
        let da = self.disorder_after.and_then(|m| markers::resolve(data, d.l7payload, &m)).filter(|&x| x > h1 + 1);
        match da {
            Some(x) => {
                send_payload_segmented(d, &data[x..], x as i64, &orig) && send_payload_segmented(d, &data[h1 + 1..x], (h1 + 1) as i64, &orig)
            }
            None => send_payload_segmented(d, &data[h1 + 1..], (h1 + 1) as i64, &orig),
        }
    }
}

impl DesyncAction for HostFakeSplit {
    fn name(&self) -> &'static str {
        "hostfakesplit"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        let Some(data) = self.c.begin(d) else { return Verdict::Pass };
        if d.replay_first() {
            let host = markers::resolve(&data, d.l7payload, &PosMarker { marker: markers::Marker::Host, pos: 0 });
            let endh = markers::resolve(&data, d.l7payload, &PosMarker { marker: markers::Marker::EndHost, pos: -1 });
            match (host, endh) {
                (Some(h0), Some(h1)) if h0 <= h1 => {
                    if !self.run(d, &data, h0, h1) {
                        return Verdict::Pass;
                    }
                    d.replay_drop_set();
                    return self.c.drop_verdict();
                }
                _ => d.dlog(|| "hostfakesplit: host range not found".into()),
            }
        } else {
            d.dlog(|| "hostfakesplit: not acting on further replay pieces".into());
        }
        self.c.rest(d)
    }
}

/// Send one part of the payload with optional seqovl. No verdict.
#[derive(Debug)]
pub struct TcpSeg {
    c: Common,
    pos: [PosMarker; 2],
    seqovl: SeqOvl,
}

impl TcpSeg {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<TcpSeg, String> {
        a.check_known("tcpseg", &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, &["pos", "seqovl", "seqovl_pattern", "blob", "optional"]])?;
        let p = PosMarker::parse_list(a.get("pos").ok_or("tcpseg: no pos specified")?)?;
        if p.len() != 2 {
            return Err("tcpseg: pos requires exactly 2 markers".into());
        }
        Ok(TcpSeg { c: Common::new(a, blobs)?, pos: [p[0], p[1]], seqovl: seqovl_num(a, blobs)? })
    }
}

impl DesyncAction for TcpSeg {
    fn name(&self) -> &'static str {
        "tcpseg"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        let Some(data) = self.c.begin(d) else { return Verdict::Pass };
        if d.replay_first() {
            match markers::resolve_range(&data, d.l7payload, &self.pos) {
                Some((a, b)) => {
                    let mut part = data[a..=b].to_vec();
                    let mut ovl = 0;
                    if let SeqOvl::Num(n) = self.seqovl {
                        ovl = n;
                        let mut x = self.c.seqovl_prefix(n);
                        x.extend_from_slice(&part);
                        part = x;
                    }
                    d.dlog(|| format!("tcpseg: sending {a}-{b} len={} seqovl={ovl}", part.len()));
                    send_payload_segmented(d, &part, a as i64 - ovl as i64, &self.c.opts);
                }
                None => d.dlog(|| "tcpseg: range cannot be resolved".into()),
            }
        }
        Verdict::Pass
    }
}
