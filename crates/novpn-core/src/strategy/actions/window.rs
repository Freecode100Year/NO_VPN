//! TCP window size / scale rewriting: wsize (SYN,ACK) and wssize (flow direction).

use super::cutoff_opposite;
use crate::blob::BlobStore;
use crate::filter::PayloadSet;
use crate::packet::{Packet, TCP_KIND_SCALE};
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};
use crate::strategy::opts::Dir;

#[derive(Debug, Clone, Copy)]
struct Rewrite {
    wsize: Option<u16>,
    scale: Option<u8>,
}

impl Rewrite {
    fn parse(a: &Args, blobs: &BlobStore) -> Result<Rewrite, String> {
        Ok(Rewrite {
            wsize: a.int_range("wsize", blobs, 0, 65535)?.map(|v| v as u16),
            scale: a.int_range("scale", blobs, 0, 14)?.map(|v| v as u8),
        })
    }

    /// zapret2 wsize_rewrite. Returns true if the packet changed.
    fn apply(&self, d: &mut Dissect, p: &mut Packet) -> bool {
        let Some(t) = p.tcp_mut() else { return false };
        let mut changed = false;
        if let Some(w) = self.wsize {
            t.win = w;
            changed = true;
        }
        if let Some(s) = self.scale {
            if let Some(i) = t.find_option(TCP_KIND_SCALE).filter(|&i| t.options[i].data.len() == 1) {
                let old = t.options[i].data[0];
                if s < old {
                    t.options[i].data[0] = s;
                    changed = true;
                } else if s > old {
                    d.dlog(|| "wsize: not increasing scale factor".into());
                }
            }
        }
        changed
    }
}

/// Rewrite window in SYN,ACK packets (server side technique).
#[derive(Debug)]
pub struct WSize {
    rw: Rewrite,
}

impl WSize {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<WSize, String> {
        a.check_known("wsize", &[&["wsize", "scale"]])?;
        Ok(WSize { rw: Rewrite::parse(a, blobs)? })
    }
}

impl DesyncAction for WSize {
    fn name(&self) -> &'static str {
        "wsize"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        match d.pkt.tcp() {
            Some(t) if t.is_synack() => {
                let mut p = d.pkt.clone();
                if self.rw.apply(d, &mut p) {
                    d.pkt = p;
                    return Verdict::Modify;
                }
            }
            _ => d.cutoff_self(),
        }
        Verdict::Pass
    }
}

/// Rewrite window of every packet in the direction until a data packet / listed payload.
#[derive(Debug)]
pub struct WsSize {
    dir: Dir,
    rw: Rewrite,
    forced_cutoff: Option<PayloadSet>,
}

impl WsSize {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<WsSize, String> {
        a.check_known("wssize", &[DIR, &["wsize", "scale", "forced_cutoff"]])?;
        Ok(WsSize { dir: Dir::parse(a, Dir::Out)?, rw: Rewrite::parse(a, blobs)?, forced_cutoff: a.get("forced_cutoff").map(PayloadSet::parse_lenient) })
    }
}

impl DesyncAction for WsSize {
    fn name(&self) -> &'static str {
        "wssize"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if d.pkt.tcp().is_none() {
            d.cutoff_self();
            return Verdict::Pass;
        }
        let mut v = Verdict::Pass;
        cutoff_opposite(d, self.dir);
        if self.dir.check(d.outgoing) {
            let mut p = d.pkt.clone();
            if self.rw.apply(d, &mut p) {
                d.pkt = p;
                v = Verdict::Modify;
            }
            if !d.pkt.payload.is_empty() && self.forced_cutoff.is_none_or(|f| f.matches(d.l7payload)) {
                d.dlog(|| "wssize: forced cutoff".into());
                d.cutoff_self();
            }
        }
        v
    }
}
