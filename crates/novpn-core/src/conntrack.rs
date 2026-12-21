//! User-space connection tracking (WinDivert has none).
//!
//! TCP entries are created by SYN (or SYN,ACK seen first), UDP entries by
//! the first datagram. Per direction we keep packet / data packet / byte
//! counters and relative sequence numbers, exactly like zapret2 conntrack.c,
//! so `--in-range` / `--out-range` behave the same.
//!
//! Note: with `--wf-tcp-empty=0` (default) empty ACKs are never captured,
//! so the `n` counter only counts packets that reached us.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::filter::range::Counters;
use crate::packet::{IPPROTO_TCP, IPPROTO_UDP, Packet, TH_FIN, TH_RST};
use crate::proto::L7Proto;
use crate::strategy::TrackState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub a: (IpAddr, u16),
    pub b: (IpAddr, u16),
}

impl FlowKey {
    /// Key oriented src -> dst of the packet.
    pub fn of(p: &Packet) -> Option<FlowKey> {
        let (sp, dp) = p.ports()?;
        let (s, d) = p.addrs();
        Some(FlowKey { proto: p.proto(), a: (s, sp), b: (d, dp) })
    }
    pub fn reversed(&self) -> FlowKey {
        FlowKey { proto: self.proto, a: self.b, b: self.a }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Syn,
    Established,
    Fin,
}

/// Position tracking of one direction (zapret2 t_ctrack_position).
#[derive(Debug, Clone, Copy, Default)]
pub struct Side {
    pub pcounter: u64,
    pub pdcounter: u64,
    pub pbcounter: u64,
    pub pos: u32,
    pub uppos: u32,
    pub uppos_prev: u32,
    pub seq_last: u32,
    pub seq0: u32,
    pub winsize: u16,
    pub mss: Option<u16>,
    pub scale: u8,
    pub rseq_over_2g: bool,
}

impl Side {
    pub fn counters(&self) -> Counters {
        Counters {
            n: self.pcounter,
            d: self.pdcounter,
            b: self.pbcounter,
            s: self.seq_last.wrapping_sub(self.seq0),
            p: self.pos.wrapping_sub(self.seq0),
            seq_overflow: self.rseq_over_2g,
        }
    }
    /// zapret2 is_retransmission: the last packet did not advance the upper position.
    pub fn is_retransmission(&self) -> bool {
        self.uppos_prev.wrapping_sub(self.pos) & 0x8000_0000 == 0
    }
}

/// Reassembly in progress (TLS ClientHello split over several segments).
#[derive(Debug, Clone)]
pub struct Reasm {
    pub data: Vec<u8>,
    pub need: usize,
    pub next_seq: u32,
    pub started_ms: u64,
    pub pieces: Vec<HeldPacket>,
    /// QUIC Initial CRYPTO stream reassembly (None = TLS over TCP).
    pub quic: Option<crate::proto::quic::CryptoAsm>,
}

/// A packet withheld from the network until reassembly completes.
#[derive(Debug, Clone)]
pub struct HeldPacket {
    pub raw: Vec<u8>,
    pub pkt: Packet,
    pub outbound: bool,
    pub counters: Counters,
    pub ifidx: u32,
    pub subifidx: u32,
}

/// Auto hostlist failure detection state of a flow.
#[derive(Debug, Clone, Copy, Default)]
pub struct AutoCheck {
    /// Host is neither included nor excluded: watch the connection.
    pub active: bool,
    pub finalized: bool,
    pub retrans: u32,
    pub retrans_stopped: bool,
}

#[derive(Debug, Clone)]
pub struct Flow {
    /// Key oriented client -> server.
    pub key: FlowKey,
    /// The client (SYN sender / first UDP sender) is on this machine.
    pub client_is_local: bool,
    pub state: State,
    pub client: Side,
    pub server: Side,
    pub t_start_ms: u64,
    pub t_last_ms: u64,
    pub l7proto: L7Proto,
    pub hostname: Option<String>,
    /// Selected profile index (into Strategy::profiles), None = empty profile.
    pub profile: Option<usize>,
    pub profile_selected: bool,
    pub track: TrackState,
    /// Per instance cutoff bits: bit0 = outgoing, bit1 = incoming.
    pub inst_cutoff: Vec<u8>,
    /// All instances cut off for direction: [outgoing, incoming].
    pub all_cutoff: [bool; 2],
    pub reasm: Option<Reasm>,
    pub reasm_done: bool,
    pub auto: AutoCheck,
}

impl Flow {
    fn new(key: FlowKey, client_is_local: bool, now: u64) -> Flow {
        Flow {
            key,
            client_is_local,
            state: State::Syn,
            client: Side::default(),
            server: Side::default(),
            t_start_ms: now,
            t_last_ms: now,
            l7proto: L7Proto::Unknown,
            hostname: None,
            profile: None,
            profile_selected: false,
            track: TrackState::default(),
            inst_cutoff: Vec::new(),
            all_cutoff: [false; 2],
            reasm: None,
            reasm_done: false,
            auto: AutoCheck::default(),
        }
    }

    /// Counters of the side that sent the current packet.
    pub fn sender(&self, from_server: bool) -> &Side {
        if from_server { &self.server } else { &self.client }
    }

    /// MSS for generated segments: the minimum of both ends if known.
    pub fn tcp_mss(&self) -> Option<usize> {
        match (self.client.mss, self.server.mss) {
            (Some(a), Some(b)) => Some(usize::from(a.min(b))),
            _ => None,
        }
    }

    pub fn server_addr(&self) -> IpAddr {
        self.key.b.0
    }
    pub fn server_port(&self) -> u16 {
        self.key.b.1
    }

    fn reinit(&mut self, now: u64) {
        let key = self.key;
        let local = self.client_is_local;
        *self = Flow::new(key, local, now);
    }

    fn apply_pos(&mut self, from_server: bool, p: &Packet) {
        let Some(t) = p.tcp() else { return };
        let syn_stage = self.state == State::Syn;
        let (direct, reverse) = if from_server { (&mut self.server, &mut self.client) } else { (&mut self.client, &mut self.server) };
        direct.winsize = t.win;
        if syn_stage {
            if let Some(s) = t.scale() {
                direct.scale = s.min(14);
            }
            direct.mss = t.mss();
        }
        let plen = p.payload.len() as u32;
        direct.seq_last = t.seq;
        direct.pos = t.seq.wrapping_add(plen);
        reverse.seq_last = t.ack;
        reverse.pos = t.ack;
        if syn_stage {
            direct.uppos = direct.pos;
            direct.uppos_prev = direct.pos;
        } else if plen > 0 {
            direct.uppos_prev = direct.uppos;
            if direct.pos.wrapping_sub(direct.uppos) & 0x8000_0000 == 0 {
                direct.uppos = direct.pos;
            }
        }
        if direct.seq_last.wrapping_sub(direct.seq0) & 0x8000_0000 != 0 {
            direct.rseq_over_2g = true;
        }
        if reverse.seq_last.wrapping_sub(reverse.seq0) & 0x8000_0000 != 0 {
            reverse.rseq_over_2g = true;
        }
    }

    /// zapret2 ConntrackFeedPacket.
    fn feed(&mut self, from_server: bool, p: &Packet, now: u64) {
        if let Some(t) = p.tcp() {
            if t.is_syn() {
                if self.state != State::Syn {
                    self.reinit(now);
                }
                self.client.seq0 = t.seq;
            } else if t.is_synack() {
                let seq0 = t.ack.wrapping_sub(1);
                if self.state != State::Syn && self.client.seq0 != seq0 {
                    self.reinit(now);
                }
                if self.client.seq0 == 0 {
                    self.client.seq0 = seq0;
                }
                self.server.seq0 = t.seq;
            } else if t.flags & (TH_FIN | TH_RST) != 0 {
                self.state = State::Fin;
            } else if self.state == State::Syn {
                self.state = State::Established;
                if !from_server && self.server.seq0 == 0 {
                    self.server.seq0 = t.ack.wrapping_sub(1);
                }
            }
            self.apply_pos(from_server, p);
        }
        let s = if from_server { &mut self.server } else { &mut self.client };
        s.pcounter += 1;
        s.pdcounter += u64::from(!p.payload.is_empty());
        s.pbcounter += p.payload.len() as u64;
        self.t_last_ms = now;
    }
}

/// Conntrack timeouts in seconds: SYN, ESTABLISHED, FIN, UDP (zapret2 defaults 60:300:60:60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub syn: u64,
    pub est: u64,
    pub fin: u64,
    pub udp: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts { syn: 60, est: 300, fin: 60, udp: 60 }
    }
}

impl Timeouts {
    /// `S:E:F[:U]`
    pub fn parse(s: &str) -> Result<Timeouts, String> {
        let v: Vec<u64> = s.split(':').map(|x| x.parse::<u64>().map_err(|_| format!("bad ctrack timeouts '{s}'"))).collect::<Result<_, _>>()?;
        match v.as_slice() {
            [a, b, c] => Ok(Timeouts { syn: *a, est: *b, fin: *c, udp: 60 }),
            [a, b, c, d] => Ok(Timeouts { syn: *a, est: *b, fin: *c, udp: *d }),
            _ => Err(format!("bad ctrack timeouts '{s}' (expected S:E:F[:U])")),
        }
    }
}

#[derive(Debug, Default)]
pub struct FlowTable {
    map: HashMap<FlowKey, Flow>,
    pub timeouts: Timeouts,
    pub max_flows: usize,
}

impl FlowTable {
    pub fn new(timeouts: Timeouts) -> FlowTable {
        FlowTable { map: HashMap::new(), timeouts, max_flows: 200_000 }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Feed a packet. Returns (flow key, packet is from server) if tracked.
    pub fn feed(&mut self, p: &Packet, outbound: bool, now: u64) -> Option<(FlowKey, bool)> {
        let k = FlowKey::of(p)?;
        if let Some(f) = self.map.get_mut(&k) {
            f.feed(false, p, now);
            return Some((k, false));
        }
        let r = k.reversed();
        if let Some(f) = self.map.get_mut(&r) {
            f.feed(true, p, now);
            return Some((r, true));
        }
        let (create, from_server) = match p.proto() {
            IPPROTO_TCP => {
                let t = p.tcp()?;
                if t.is_syn() {
                    (true, false)
                } else if t.is_synack() {
                    (true, true)
                } else {
                    (false, false)
                }
            }
            IPPROTO_UDP => (true, false),
            _ => (false, false),
        };
        if !create {
            return None;
        }
        if self.map.len() >= self.max_flows {
            self.gc(now);
            if self.map.len() >= self.max_flows {
                return None;
            }
        }
        let key = if from_server { r } else { k };
        // client is local if the client->server packet is outbound
        let client_is_local = outbound != from_server;
        let mut f = Flow::new(key, client_is_local, now);
        f.feed(from_server, p, now);
        self.map.insert(key, f);
        Some((key, from_server))
    }

    pub fn get(&self, k: &FlowKey) -> Option<&Flow> {
        self.map.get(k)
    }
    pub fn get_mut(&mut self, k: &FlowKey) -> Option<&mut Flow> {
        self.map.get_mut(k)
    }

    fn expired(&self, f: &Flow, now: u64) -> bool {
        let t = if f.key.proto == IPPROTO_UDP {
            self.timeouts.udp
        } else {
            match f.state {
                State::Syn => self.timeouts.syn,
                State::Established => self.timeouts.est,
                State::Fin => self.timeouts.fin,
            }
        };
        now.saturating_sub(f.t_last_ms) > t * 1000
    }

    /// Remove expired flows. Returns flows that still had held packets (must be flushed by caller).
    pub fn gc(&mut self, now: u64) -> Vec<Flow> {
        let dead: Vec<FlowKey> = self.map.iter().filter(|(_, f)| self.expired(f, now)).map(|(k, _)| *k).collect();
        let mut out = Vec::new();
        for k in dead {
            if let Some(f) = self.map.remove(&k) {
                if f.reasm.is_some() {
                    out.push(f);
                }
            }
        }
        out
    }

    pub fn keys_with_reasm(&self) -> Vec<FlowKey> {
        self.map.iter().filter(|(_, f)| f.reasm.is_some()).map(|(k, _)| *k).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testpkt::{tcp4, udp4};
    use crate::packet::{TH_ACK, TH_PUSH, TH_SYN, TcpOpt, TCP_KIND_MSS};

    fn reply(mut p: Packet) -> Packet {
        crate::packet::reverse(&mut p);
        p
    }

    #[test]
    fn tcp_handshake_and_counters() {
        let mut ft = FlowTable::new(Timeouts::default());
        let mut syn = tcp4(b"", TH_SYN, 1000, 0);
        syn.tcp_mut().unwrap().options.push(TcpOpt { kind: TCP_KIND_MSS, data: 1460u16.to_be_bytes().to_vec() });
        let (k, rev) = ft.feed(&syn, true, 0).unwrap();
        assert!(!rev);
        let mut sa = reply(tcp4(b"", TH_SYN | TH_ACK, 1001, 5000));
        sa.tcp_mut().unwrap().options.push(TcpOpt { kind: TCP_KIND_MSS, data: 1400u16.to_be_bytes().to_vec() });
        let (k2, rev) = ft.feed(&sa, false, 1).unwrap();
        assert_eq!(k, k2);
        assert!(rev);
        let data = tcp4(&[0u8; 500], TH_ACK | TH_PUSH, 1001, 5001);
        ft.feed(&data, true, 2).unwrap();
        let f = ft.get(&k).unwrap();
        assert!(f.client_is_local);
        assert_eq!(f.state, State::Established);
        assert_eq!(f.tcp_mss(), Some(1400));
        let c = f.client.counters();
        assert_eq!((c.n, c.d, c.b, c.s, c.p), (2, 1, 500, 1, 501));
        // retransmission of the same segment
        ft.feed(&data, true, 3).unwrap();
        assert!(ft.get(&k).unwrap().client.is_retransmission());
        let next = tcp4(&[0u8; 10], TH_ACK, 1501, 5001);
        ft.feed(&next, true, 4).unwrap();
        assert!(!ft.get(&k).unwrap().client.is_retransmission());
    }

    #[test]
    fn mid_stream_tcp_not_tracked() {
        let mut ft = FlowTable::new(Timeouts::default());
        assert!(ft.feed(&tcp4(b"x", TH_ACK, 1, 1), true, 0).is_none());
        assert!(ft.is_empty());
    }

    #[test]
    fn udp_and_gc() {
        let mut ft = FlowTable::new(Timeouts::parse("60:300:60:10").unwrap());
        let (k, _) = ft.feed(&udp4(b"q"), true, 0).unwrap();
        assert!(ft.get(&k).unwrap().client_is_local);
        assert!(ft.feed(&reply(udp4(b"r")), false, 100).unwrap().1);
        assert_eq!(ft.get(&k).unwrap().server.pcounter, 1);
        ft.gc(5_000);
        assert_eq!(ft.len(), 1);
        ft.gc(20_000);
        assert_eq!(ft.len(), 0);
        assert!(Timeouts::parse("1:2").is_err());
    }
}
