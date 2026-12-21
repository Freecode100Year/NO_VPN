//! The per-packet working context handed to every desync action.

use std::collections::{HashMap, HashSet};

use crate::blob::BlobStore;
use crate::packet::Packet;
use crate::proto::{L7Payload, L7Proto};
use crate::rng::Rng;

/// Default MSS for generated segments when the handshake MSS is unknown (zapret2 DEFAULT_MSS).
pub const DEFAULT_MSS: usize = 1220;

/// Three-way verdict. Aggregation: DROP > MODIFY > PASS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Verdict {
    #[default]
    Pass,
    Modify,
    Drop,
}

impl Verdict {
    /// 日志里显示的中文名称。
    pub fn zh(self) -> &'static str {
        match self {
            Verdict::Pass => "放行原包",
            Verdict::Modify => "修改原包",
            Verdict::Drop => "丢弃原包（已用生成的报文代替）",
        }
    }

    pub fn merge(self, other: Verdict) -> Verdict {
        self.max(other)
    }
}

/// A generated packet to be injected, in emission order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emit {
    pub data: Vec<u8>,
    pub outgoing: bool,
}

/// Replay of a reassembled multi-packet payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayInfo {
    /// 1-based piece index.
    pub piece: usize,
    pub count: usize,
}

impl ReplayInfo {
    pub fn is_last(&self) -> bool {
        self.piece == self.count
    }
}

/// Per-flow state visible to actions (zapret2 `desync.track` + `lua_state`).
#[derive(Debug, Clone, Default)]
pub struct TrackState {
    /// TTL / hop limit of the last packet received from the server.
    pub incoming_ttl: Option<u8>,
    /// autottl result per action instance (None = could not be determined).
    pub autottl_cache: HashMap<usize, Option<u8>>,
    /// Instances that sent a reassembled payload and must drop further replay pieces.
    pub replay_drop: HashSet<usize>,
    /// `ip_id_conn` sequence.
    pub ip_id: Option<u16>,
}

/// Cutoff request issued by an action (zapret2 instance_cutoff).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CutoffReq {
    pub outgoing: bool,
    pub incoming: bool,
}

pub struct Dissect<'a> {
    /// The packet being processed. Actions modify it in place and return MODIFY.
    pub pkt: Packet,
    pub outgoing: bool,
    pub l7payload: L7Payload,
    pub l7proto: L7Proto,
    pub hostname: Option<String>,
    /// Complete reassembled payload when this packet is part of a reassembly.
    pub reasm: Option<&'a [u8]>,
    pub replay: Option<ReplayInfo>,
    pub tcp_mss: usize,
    pub track: Option<&'a mut TrackState>,
    pub blobs: &'a BlobStore,
    pub rng: &'a mut Rng,
    /// Index of the action instance currently executing.
    pub instance: usize,
    /// Per-packet `ip_id=seq` counter.
    pub ip_id: Option<u16>,
    pub emitted: Vec<Emit>,
    pub cutoff: CutoffReq,
    pub debug: bool,
    pub log: Vec<String>,
}

impl<'a> Dissect<'a> {
    pub fn new(pkt: Packet, outgoing: bool, l7payload: L7Payload, blobs: &'a BlobStore, rng: &'a mut Rng) -> Dissect<'a> {
        Dissect {
            pkt,
            outgoing,
            l7payload,
            l7proto: L7Proto::Unknown,
            hostname: None,
            reasm: None,
            replay: None,
            tcp_mss: DEFAULT_MSS,
            track: None,
            blobs,
            rng,
            instance: 0,
            ip_id: None,
            emitted: Vec::new(),
            cutoff: CutoffReq::default(),
            debug: false,
            log: Vec::new(),
        }
    }

    /// Payload actions operate on: reassembly if present, otherwise the packet payload.
    pub fn data(&self) -> &[u8] {
        self.reasm.unwrap_or(&self.pkt.payload)
    }

    pub fn dlog(&mut self, f: impl FnOnce() -> String) {
        if self.debug {
            self.log.push(f());
        }
    }

    /// zapret2 replay_first: not a replay, or its first piece.
    pub fn replay_first(&self) -> bool {
        self.replay.is_none_or(|r| r.piece == 1)
    }

    /// zapret2 replay_drop_set(true).
    pub fn replay_drop_set(&mut self) {
        if self.replay.is_some() {
            let i = self.instance;
            if let Some(t) = self.track.as_deref_mut() {
                t.replay_drop.insert(i);
            }
        }
    }

    /// zapret2 replay_drop: true if this replay piece must be dropped.
    pub fn replay_drop(&mut self) -> bool {
        let i = self.instance;
        let replay = self.replay;
        let Some(t) = self.track.as_deref_mut() else { return false };
        let drop = replay.is_some() && t.replay_drop.contains(&i);
        if replay.is_none_or(|r| r.is_last()) {
            t.replay_drop.remove(&i);
        }
        drop
    }

    pub fn cutoff_self(&mut self) {
        if self.outgoing {
            self.cutoff.outgoing = true;
        } else {
            self.cutoff.incoming = true;
        }
    }

    pub fn emit(&mut self, data: Vec<u8>, outgoing: bool) {
        self.emitted.push(Emit { data, outgoing });
    }
}
