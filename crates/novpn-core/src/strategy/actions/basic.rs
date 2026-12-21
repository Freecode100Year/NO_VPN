use super::{cutoff_opposite, require_tcp};
use crate::blob::BlobStore;
use crate::filter::PayloadSet;
use crate::packet::{TH_ACK, TH_RST};
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};
use crate::strategy::opts::{Dir, Fooling, IpIdMode, IpIdOpts, SendOpts, payload_arg};
use crate::strategy::send::{apply_fooling, apply_ip_id, send_ipfrag};

#[derive(Debug)]
pub struct Pass;

impl Pass {
    pub fn new(a: &Args) -> Result<Pass, String> {
        a.check_known("pass", &[])?;
        Ok(Pass)
    }
}

impl DesyncAction for Pass {
    fn name(&self) -> &'static str {
        "pass"
    }
    fn apply(&self, _d: &mut Dissect) -> Verdict {
        Verdict::Pass
    }
}

/// Drop the current packet.
#[derive(Debug)]
pub struct DropAct {
    dir: Dir,
    payload: PayloadSet,
}

impl DropAct {
    pub fn new(a: &Args) -> Result<DropAct, String> {
        a.check_known("drop", &[DIR, PAYLOAD])?;
        Ok(DropAct { dir: Dir::parse(a, Dir::Any)?, payload: payload_arg(a, PayloadSet::ALL)? })
    }
}

impl DesyncAction for DropAct {
    fn name(&self) -> &'static str {
        "drop"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        cutoff_opposite(d, self.dir);
        if self.dir.check(d.outgoing) && self.payload.matches(d.l7payload) {
            return Verdict::Drop;
        }
        Verdict::Pass
    }
}

/// Send a (fooled) duplicate of the current packet (nfqws1 --dup).
#[derive(Debug)]
pub struct Send {
    dir: Dir,
    opts: SendOpts,
}

impl Send {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<Send, String> {
        a.check_known("send", &[DIR, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND])?;
        Ok(Send { dir: Dir::parse(a, Dir::Any)?, opts: SendOpts::parse(a, blobs)? })
    }
}

impl DesyncAction for Send {
    fn name(&self) -> &'static str {
        "send"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        cutoff_opposite(d, self.dir);
        if self.dir.check(d.outgoing) {
            let mut p = d.pkt.clone();
            apply_fooling(d, &mut p, &self.opts.fooling);
            apply_ip_id(d, &mut p, &self.opts.ipid, IpIdMode::None);
            send_ipfrag(d, &p, &self.opts);
        }
        Verdict::Pass
    }
}

/// Apply fooling to the current packet itself (nfqws1 --orig).
#[derive(Debug)]
pub struct PktMod {
    dir: Dir,
    fooling: Fooling,
    ipid: IpIdOpts,
}

impl PktMod {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<PktMod, String> {
        a.check_known("pktmod", &[DIR, FOOLING, IPID])?;
        Ok(PktMod { dir: Dir::parse(a, Dir::Any)?, fooling: Fooling::parse(a, blobs)?, ipid: IpIdOpts::parse(a)? })
    }
}

impl DesyncAction for PktMod {
    fn name(&self) -> &'static str {
        "pktmod"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        cutoff_opposite(d, self.dir);
        if self.dir.check(d.outgoing) {
            let mut p = d.pkt.clone();
            apply_fooling(d, &mut p, &self.fooling);
            apply_ip_id(d, &mut p, &self.ipid, IpIdMode::None);
            d.pkt = p;
            return Verdict::Modify;
        }
        Verdict::Pass
    }
}

/// Send an empty RST / RST,ACK segment.
#[derive(Debug)]
pub struct Rst {
    dir: Dir,
    payload: PayloadSet,
    rstack: bool,
    opts: SendOpts,
}

impl Rst {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<Rst, String> {
        a.check_known("rst", &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, &["rstack"]])?;
        Ok(Rst {
            dir: Dir::parse(a, Dir::Out)?,
            payload: payload_arg(a, PayloadSet::KNOWN)?,
            rstack: a.has("rstack"),
            opts: SendOpts::parse(a, blobs)?,
        })
    }
}

impl DesyncAction for Rst {
    fn name(&self) -> &'static str {
        "rst"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if !require_tcp(d) {
            return Verdict::Pass;
        }
        cutoff_opposite(d, self.dir);
        if self.dir.check(d.outgoing) && self.payload.matches(d.l7payload) && d.replay_first() {
            let mut p = d.pkt.clone();
            p.payload.clear();
            if let Some(t) = p.tcp_mut() {
                t.flags = TH_RST | if self.rstack { TH_ACK } else { 0 };
            }
            apply_fooling(d, &mut p, &self.opts.fooling);
            apply_ip_id(d, &mut p, &self.opts.ipid, IpIdMode::None);
            send_ipfrag(d, &p, &self.opts);
        }
        Verdict::Pass
    }
}
