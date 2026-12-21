//! The packet engine: given captured packets and metadata, decide what to
//! inject. Pure: time comes from `Meta::now_ms`, randomness from a seeded
//! RNG, files are reported as events for the caller to persist.
//!
//! Pipeline per packet: parse -> conntrack -> payload detection ->
//! (TLS ClientHello reassembly) -> hostname / profile selection ->
//! auto hostlist failure detection -> action instances -> output.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::conntrack::{AutoCheck, FlowKey, FlowTable, HeldPacket, Reasm, Timeouts};
use crate::filter::range::Counters;
use crate::packet::{BuildOpts, IPPROTO_TCP, IPPROTO_UDP, L3, L4, Packet, TH_RST};
use crate::proto::{self, L7Payload, L7Proto, http, tls};
use crate::rng::Rng;
use crate::strategy::dissect::DEFAULT_MSS;
use crate::strategy::{Dissect, L3Filter, Profile, ReplayInfo, Strategy, Verdict};

/// Metadata of a captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Meta {
    pub outbound: bool,
    pub now_ms: u64,
    /// Interface (WinDivert IfIdx / SubIfIdx). Copied to generated packets.
    pub ifidx: u32,
    pub subifidx: u32,
}

/// What to put on the wire, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Re-inject the packet that was passed to `process` unchanged.
    Reinject,
    /// Inject these bytes.
    Send { data: Vec<u8>, outbound: bool, ifidx: u32, subifidx: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A host must be appended to an auto hostlist file.
    AutoHostAdded { profile: usize, file: String, host: String },
}

#[derive(Debug, Default)]
pub struct Output {
    pub out: Vec<Out>,
    pub events: Vec<Event>,
    pub log: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub ctrack: bool,
    pub reasm: bool,
    /// Reassemble QUIC ClientHellos spread over several Initial datagrams.
    pub reasm_quic: bool,
    pub timeouts: Timeouts,
    pub debug: bool,
    /// Give up waiting for the rest of a split ClientHello after this long.
    pub reasm_timeout_ms: u64,
    pub reasm_max: usize,
    pub seed: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig { ctrack: true, reasm: true, reasm_quic: true, timeouts: Timeouts::default(), debug: false, reasm_timeout_ms: 1000, reasm_max: 16384 + 5, seed: 0x5eed }
    }
}

/// Facts used for profile selection.
struct MatchFacts<'a> {
    v6: bool,
    proto: u8,
    port: u16,
    ip: IpAddr,
    hostname: Option<&'a str>,
    l7proto: L7Proto,
}

/// Where the original packet of a run comes from.
enum Orig<'a> {
    Current,
    Held(&'a [u8]),
}

pub struct Engine {
    pub strategy: Strategy,
    pub cfg: EngineConfig,
    flows: FlowTable,
    rng: Rng,
    /// Auto hostlist fail counters: (profile, host) -> (count, expires_ms).
    fails: HashMap<(usize, String), (u32, u64)>,
    /// Flows with packets held for reassembly (avoids scanning all flows on every tick).
    held: std::collections::HashSet<FlowKey>,
    last_gc_ms: u64,
}

/// Hostname of a client packet; for QUIC the reassembled data is the bare ClientHello handshake.
fn host_of(l7: L7Payload, reasm: Option<&[u8]>, payload: &[u8]) -> Option<String> {
    match (l7, reasm) {
        (L7Payload::QuicInitial, Some(ch)) => tls::extract_host_from_handshake(ch, false).filter(|h| !h.is_empty()),
        _ => proto::extract_host(l7, reasm.unwrap_or(payload)),
    }
}

fn hostlist_ok(p: &Profile, host: &str) -> bool {
    if p.hostlist_exclude.matches(host) {
        return false;
    }
    if p.hostlist.is_empty() && p.auto_hosts.is_empty() && p.autohostlist.is_none() {
        return true;
    }
    p.hostlist.matches(host) || p.auto_hosts.matches(host)
}

fn select_profile(s: &Strategy, m: &MatchFacts) -> Option<usize> {
    for (i, p) in s.profiles.iter().enumerate() {
        if p.skip {
            continue;
        }
        match p.l3 {
            L3Filter::V4 if m.v6 => continue,
            L3Filter::V6 if !m.v6 => continue,
            _ => {}
        }
        if let Some(l7) = &p.l7 {
            if !l7.matches(m.l7proto) {
                continue;
            }
        }
        let port_ok = match m.proto {
            IPPROTO_TCP => p.tcp.matches(m.port),
            IPPROTO_UDP => p.udp.matches(m.port),
            _ => false,
        };
        if !port_ok {
            continue;
        }
        let lists = p.has_hostlists();
        if p.autohostlist.is_none() && m.hostname.is_none() && lists {
            continue;
        }
        if !p.ipset.is_empty() && !p.ipset.contains(m.ip) {
            continue;
        }
        if p.ipset_exclude.contains(m.ip) {
            continue;
        }
        if p.autohostlist.is_some() && m.hostname.is_some() {
            return Some(i);
        }
        if !lists {
            return Some(i);
        }
        if let Some(h) = m.hostname {
            if hostlist_ok(p, h) {
                return Some(i);
            }
        }
    }
    None
}

/// Strategy applies to this host in this profile (auto hostlist profiles only act on listed hosts).
fn profile_acts(p: &Profile, host: Option<&str>) -> bool {
    if p.autohostlist.is_none() {
        return true;
    }
    host.is_some_and(|h| hostlist_ok(p, h))
}

impl Engine {
    pub fn new(strategy: Strategy, cfg: EngineConfig) -> Engine {
        let rng = Rng::new(cfg.seed);
        let flows = FlowTable::new(cfg.timeouts);
        Engine { strategy, cfg, flows, rng, fails: HashMap::new(), held: Default::default(), last_gc_ms: 0 }
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Process one captured packet.
    pub fn process(&mut self, raw: &[u8], meta: Meta) -> Output {
        let mut o = Output::default();
        let pkt = match Packet::parse(raw) {
            Ok(p) if !matches!(p.l4, L4::Other) => p,
            _ => {
                o.out.push(Out::Reinject);
                return o;
            }
        };
        let l7 = if pkt.tcp().is_some() { proto::detect_tcp(&pkt.payload) } else { proto::detect_udp(&pkt.payload) };
        let tracked = if self.cfg.ctrack { self.flows.feed(&pkt, meta.outbound, meta.now_ms) } else { None };
        match tracked {
            Some((key, from_server)) => {
                self.process_tracked(raw, pkt, meta, key, from_server, l7, &mut o);
                if self.flows.get(&key).is_some_and(|f| f.reasm.is_some()) {
                    self.held.insert(key);
                } else {
                    self.held.remove(&key);
                }
            }
            None => self.run(None, false, Orig::Current, pkt, meta, l7, None, None, None, &mut o),
        }
        o
    }

    /// Periodic housekeeping: flush stale reassemblies, expire flows.
    pub fn tick(&mut self, now_ms: u64) -> Output {
        let mut o = Output::default();
        let keys: Vec<FlowKey> = self.held.iter().copied().collect();
        for k in keys {
            let stale = self.flows.get(&k).and_then(|f| f.reasm.as_ref()).is_some_and(|r| now_ms.saturating_sub(r.started_ms) > self.cfg.reasm_timeout_ms);
            if stale {
                let r = self.flows.get_mut(&k).and_then(|f| f.reasm.take());
                if let Some(r) = r {
                    self.dlog(&mut o, || "reasm: timeout, releasing held packets".into());
                    self.finish_reasm(Some(k), r, false, now_ms, &mut o);
                }
                self.held.remove(&k);
            } else if self.flows.get(&k).is_none_or(|f| f.reasm.is_none()) {
                self.held.remove(&k);
            }
        }
        // expiring flows needs a full scan: at most once per second
        if now_ms.saturating_sub(self.last_gc_ms) < 1000 {
            return o;
        }
        self.last_gc_ms = now_ms;
        // fails counters expire too
        self.fails.retain(|_, (_, exp)| *exp >= now_ms);
        for f in self.flows.gc(now_ms) {
            self.held.remove(&f.key);
            if let Some(r) = f.reasm {
                self.finish_reasm(None, r, false, now_ms, &mut o);
            }
        }
        o
    }

    fn dlog(&self, o: &mut Output, f: impl FnOnce() -> String) {
        if self.cfg.debug {
            o.log.push(f());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_tracked(&mut self, raw: &[u8], pkt: Packet, meta: Meta, key: FlowKey, from_server: bool, l7: L7Payload, o: &mut Output) {
        let reasm_cfg = (self.cfg.reasm, self.cfg.reasm_max, self.cfg.reasm_quic);
        let flow = self.flows.get_mut(&key).expect("flow just fed");
        let counters = flow.sender(from_server).counters();
        // continue a QUIC reassembly
        if !from_server && flow.reasm.as_ref().is_some_and(|r| r.quic.is_some()) {
            let r = flow.reasm.as_mut().unwrap();
            let asm = r.quic.as_mut().unwrap();
            if r.pieces.len() < 8 && l7 == L7Payload::QuicInitial && asm.add_datagram(&pkt.payload) {
                let ch = asm.client_hello();
                r.pieces.push(HeldPacket { raw: raw.to_vec(), pkt, outbound: meta.outbound, counters, ifidx: meta.ifidx, subifidx: meta.subifidx });
                if let Some(ch) = ch {
                    let mut r = flow.reasm.take().unwrap();
                    r.data = ch;
                    self.dlog(o, || format!("reasm: QUIC ClientHello complete, {} bytes in {} datagrams", r.data.len(), r.pieces.len()));
                    self.finish_reasm(Some(key), r, true, meta.now_ms, o);
                }
                return;
            }
            let r = flow.reasm.take().unwrap();
            self.dlog(o, || "reasm: QUIC CRYPTO stream incomplete, releasing held datagrams".into());
            self.finish_reasm(Some(key), r, false, meta.now_ms, o);
        }
        let flow = self.flows.get_mut(&key).expect("flow");
        // continue a TCP reassembly
        if !from_server && flow.reasm.is_some() && !pkt.payload.is_empty() {
            let seq = pkt.tcp().map_or(0, |t| t.seq);
            let r = flow.reasm.as_mut().unwrap();
            if seq == r.next_seq && r.pieces.len() < 64 && r.data.len() + pkt.payload.len() <= reasm_cfg.1 + 1500 {
                r.data.extend_from_slice(&pkt.payload);
                r.next_seq = seq.wrapping_add(pkt.payload.len() as u32);
                r.pieces.push(HeldPacket { raw: raw.to_vec(), pkt, outbound: meta.outbound, counters, ifidx: meta.ifidx, subifidx: meta.subifidx });
                if r.data.len() >= r.need {
                    let r = flow.reasm.take().unwrap();
                    flow.reasm_done = true;
                    self.dlog(o, || format!("reasm: complete, {} bytes in {} pieces", r.data.len(), r.pieces.len()));
                    self.finish_reasm(Some(key), r, true, meta.now_ms, o);
                }
                return;
            }
            let r = flow.reasm.take().unwrap();
            flow.reasm_done = true;
            self.dlog(o, || "reasm: sequence mismatch, releasing held packets".into());
            self.finish_reasm(Some(key), r, false, meta.now_ms, o);
        }
        // start a reassembly
        let flow = self.flows.get_mut(&key).expect("flow");
        if !from_server && reasm_cfg.0 && !flow.reasm_done && l7 == L7Payload::TlsClientHello {
            if let Some(t) = pkt.tcp() {
                let need = tls::record_len(&pkt.payload);
                if pkt.payload.len() < need && need <= reasm_cfg.1 {
                    let next_seq = t.seq.wrapping_add(pkt.payload.len() as u32);
                    flow.reasm = Some(Reasm {
                        data: pkt.payload.clone(),
                        need,
                        next_seq,
                        started_ms: meta.now_ms,
                        pieces: vec![HeldPacket { raw: raw.to_vec(), pkt, outbound: meta.outbound, counters, ifidx: meta.ifidx, subifidx: meta.subifidx }],
                        quic: None,
                    });
                    self.dlog(o, || format!("reasm: TLS ClientHello needs {need} bytes, holding first segment"));
                    return;
                }
            }
        }
        if !from_server && reasm_cfg.2 && !flow.reasm_done && l7 == L7Payload::QuicInitial && pkt.udp().is_some() {
            flow.reasm_done = true;
            let mut asm = crate::proto::quic::CryptoAsm::default();
            if asm.add_datagram(&pkt.payload) && asm.client_hello().is_none() {
                flow.reasm = Some(Reasm {
                    data: Vec::new(),
                    need: 0,
                    next_seq: 0,
                    started_ms: meta.now_ms,
                    pieces: vec![HeldPacket { raw: raw.to_vec(), pkt, outbound: meta.outbound, counters, ifidx: meta.ifidx, subifidx: meta.subifidx }],
                    quic: Some(asm),
                });
                self.dlog(o, || "reasm: QUIC ClientHello spans several Initial datagrams, holding".into());
                return;
            }
        }
        self.run(Some(key), from_server, Orig::Current, pkt, meta, l7, None, None, Some(counters), o);
    }

    fn finish_reasm(&mut self, key: Option<FlowKey>, r: Reasm, complete: bool, now: u64, o: &mut Output) {
        let n = r.pieces.len();
        let data = r.data;
        let quic = r.quic.is_some();
        for (i, h) in r.pieces.into_iter().enumerate() {
            let meta = Meta { outbound: h.outbound, now_ms: now, ifidx: h.ifidx, subifidx: h.subifidx };
            let l7 = match (complete, quic) {
                (true, false) => L7Payload::TlsClientHello,
                (true, true) => L7Payload::QuicInitial,
                (false, false) => proto::detect_tcp(&h.pkt.payload),
                (false, true) => proto::detect_udp(&h.pkt.payload),
            };
            let (reasm, replay) = if complete { (Some(data.as_slice()), Some(ReplayInfo { piece: i + 1, count: n })) } else { (None, None) };
            let key = key.filter(|k| self.flows.get(k).is_some());
            // Captured outbound packets may carry offloaded (not yet computed)
            // checksums; held packets are re-sent as generated ones, so rebuild them.
            let bytes = h.pkt.build(&BuildOpts::default()).unwrap_or(h.raw);
            self.run(key, false, Orig::Held(&bytes), h.pkt, meta, l7, reasm, replay, Some(h.counters), o);
        }
    }

    /// Profile bookkeeping and auto hostlist detection; returns the profile to apply.
    #[allow(clippy::too_many_arguments)]
    fn flow_update(&mut self, key: FlowKey, from_server: bool, pkt: &Packet, l7: L7Payload, host: Option<String>, meta: Meta, o: &mut Output) -> Option<usize> {
        let flow = self.flows.get_mut(&key)?;
        let mut reselect = !flow.profile_selected;
        if flow.l7proto == L7Proto::Unknown {
            if let Some(p) = proto::proto_of(l7) {
                flow.l7proto = p;
                reselect = true;
            }
        }
        if flow.hostname.is_none() && host.is_some() {
            flow.hostname = host;
            reselect = true;
        }
        if from_server && flow.track.incoming_ttl.is_none() {
            flow.track.incoming_ttl = Some(pkt.ttl());
        }
        if reselect {
            let facts = MatchFacts {
                v6: matches!(pkt.l3, L3::V6(_)),
                proto: key.proto,
                port: flow.server_port(),
                ip: flow.server_addr(),
                hostname: flow.hostname.as_deref(),
                l7proto: flow.l7proto,
            };
            let np = select_profile(&self.strategy, &facts);
            if np != flow.profile || !flow.profile_selected {
                if flow.profile_selected && self.cfg.debug {
                    o.log.push(format!("profile change {:?} -> {:?}", flow.profile, np));
                }
                flow.profile = np;
                flow.inst_cutoff.clear();
                flow.all_cutoff = [false; 2];
                flow.auto = AutoCheck::default();
                if let (Some(pi), Some(h)) = (np, flow.hostname.as_deref()) {
                    let p = &self.strategy.profiles[pi];
                    if p.autohostlist.is_some() {
                        let listed = p.hostlist.matches(h) || p.auto_hosts.matches(h);
                        let excluded = p.hostlist_exclude.matches(h);
                        flow.auto.active = !listed && !excluded;
                    }
                }
            }
            flow.profile_selected = true;
        }
        let pi = flow.profile?;
        if flow.auto.active && !flow.auto.finalized {
            self.autohost_detect(key, pi, from_server, pkt, l7, meta, o);
        }
        Some(pi)
    }

    #[allow(clippy::too_many_arguments)]
    fn autohost_detect(&mut self, key: FlowKey, pi: usize, from_server: bool, pkt: &Packet, l7: L7Payload, meta: Meta, o: &mut Output) {
        let Some(ah) = self.strategy.profiles[pi].autohostlist.clone() else { return };
        let flow = self.flows.get_mut(&key).unwrap();
        let Some(host) = flow.hostname.clone() else { return };
        enum R {
            None,
            Fail,
            Success,
        }
        let mut res = R::None;
        let mut rst_to_client: Option<Packet> = None;
        if let Some(t) = pkt.tcp() {
            if from_server {
                let rseq = flow.server.seq_last.wrapping_sub(flow.server.seq0);
                if rseq != 0 {
                    if rseq <= ah.incoming_maxseq {
                        let fail = t.flags & TH_RST != 0 || (!pkt.payload.is_empty() && l7 == L7Payload::HttpReply && http::reply_looks_like_dpi_redirect(&pkt.payload, &host));
                        if fail {
                            res = R::Fail;
                            flow.auto.finalized = true;
                        }
                    } else {
                        res = R::Success;
                        flow.auto.finalized = true;
                    }
                }
            } else if t.flags & crate::packet::TH_SYN == 0 && !pkt.payload.is_empty() && !flow.auto.retrans_stopped {
                let mut count = true;
                if flow.state != crate::conntrack::State::Syn {
                    let rel = flow.client.seq_last.wrapping_sub(flow.client.seq0);
                    if rel > ah.retrans_maxseq {
                        flow.auto.finalized = true;
                        flow.auto.retrans_stopped = true;
                        res = R::Success;
                        count = false;
                    } else if !flow.client.is_retransmission() {
                        count = false;
                    }
                }
                if count {
                    flow.auto.retrans += 1;
                    if flow.auto.retrans >= ah.retrans_threshold {
                        flow.auto.retrans_stopped = true;
                        flow.auto.finalized = true;
                        res = R::Fail;
                        if ah.retrans_reset {
                            let mut r = pkt.clone();
                            crate::packet::reverse(&mut r);
                            if let L3::V4(h) = &mut r.l3 {
                                h.id = 0;
                                h.options.clear();
                            }
                            if let Some(rt) = r.tcp_mut() {
                                rt.options.clear();
                                rt.flags = TH_RST;
                                rt.win = flow.server.winsize;
                            }
                            r.payload.clear();
                            rst_to_client = Some(r);
                        }
                    }
                }
            }
        } else if pkt.udp().is_some() {
            if flow.server.pcounter > u64::from(ah.udp_in) {
                res = R::Success;
                flow.auto.finalized = true;
            } else if flow.client.pcounter >= u64::from(ah.udp_out) {
                res = R::Fail;
                flow.auto.finalized = true;
            }
        }
        if let Some(r) = rst_to_client {
            if let Ok(b) = r.build(&BuildOpts::default()) {
                self.dlog(o, || format!("autohostlist: {host}: sending RST to retransmitter"));
                o.out.push(Out::Send { data: b, outbound: false, ifidx: meta.ifidx, subifidx: meta.subifidx });
            }
        }
        match res {
            R::None => {}
            R::Success => {
                if self.fails.remove(&(pi, host.clone())).is_some() {
                    self.dlog(o, || format!("autohostlist: {host}: fail counter reset, website is working"));
                }
            }
            R::Fail => self.autohost_failed(pi, &host, &ah, meta.now_ms, o),
        }
    }

    fn autohost_failed(&mut self, pi: usize, host: &str, ah: &crate::strategy::AutoHostlist, now: u64, o: &mut Output) {
        let e = self.fails.entry((pi, host.to_string())).or_insert((0, now + ah.fail_time * 1000));
        if now > e.1 {
            *e = (0, now + ah.fail_time * 1000);
        }
        e.0 += 1;
        let count = e.0;
        self.dlog(o, || format!("autohostlist: {host}: fail counter {count}/{}", ah.fail_threshold));
        if count >= ah.fail_threshold {
            self.fails.remove(&(pi, host.to_string()));
            let p = &mut self.strategy.profiles[pi];
            if !p.hostlist.matches(host) && !p.auto_hosts.matches(host) && !p.hostlist_exclude.matches(host) {
                p.auto_hosts.add_line(host);
                o.events.push(Event::AutoHostAdded { profile: pi, file: ah.file.clone(), host: host.to_string() });
            }
        }
    }

    /// Run the action instances of the selected profile on one packet.
    #[allow(clippy::too_many_arguments)]
    fn run(
        &mut self,
        key: Option<FlowKey>,
        from_server: bool,
        orig: Orig,
        pkt: Packet,
        meta: Meta,
        l7: L7Payload,
        reasm: Option<&[u8]>,
        replay: Option<ReplayInfo>,
        counters: Option<Counters>,
        o: &mut Output,
    ) {
        let emit_orig = |o: &mut Output| match orig {
            Orig::Current => o.out.push(Out::Reinject),
            Orig::Held(b) => o.out.push(Out::Send { data: b.to_vec(), outbound: meta.outbound, ifidx: meta.ifidx, subifidx: meta.subifidx }),
        };
        let host = if from_server { None } else { host_of(l7, reasm, &pkt.payload) };
        let pi = match key {
            Some(k) => self.flow_update(k, from_server, &pkt, l7, host, meta, o),
            None => {
                let (src, dst) = pkt.addrs();
                let (sp, dp) = pkt.ports().unwrap_or((0, 0));
                let facts = MatchFacts {
                    v6: pkt.is_v6(),
                    proto: pkt.proto(),
                    port: if meta.outbound { dp } else { sp },
                    ip: if meta.outbound { dst } else { src },
                    hostname: host.as_deref(),
                    l7proto: proto::proto_of(l7).unwrap_or_default(),
                };
                select_profile(&self.strategy, &facts)
            }
        };
        let Some(pi) = pi else {
            emit_orig(o);
            return;
        };
        let outgoing = meta.outbound;
        let dir = usize::from(!outgoing);
        let debug = self.cfg.debug;
        let strategy = &self.strategy;
        let profile = &strategy.profiles[pi];
        let mut flow = key.and_then(|k| self.flows.get_mut(&k));
        let hostname = flow.as_ref().and_then(|f| f.hostname.clone()).or_else(|| if from_server { None } else { host_of(l7, reasm, &pkt.payload) });
        if profile.instances.is_empty() || !profile_acts(profile, hostname.as_deref()) {
            emit_orig(o);
            return;
        }
        if let Some(f) = flow.as_deref_mut() {
            if f.all_cutoff[dir] {
                emit_orig(o);
                return;
            }
            if f.inst_cutoff.len() < profile.instances.len() {
                f.inst_cutoff.resize(profile.instances.len(), 0);
            }
        }
        let cut_bit = if outgoing { 1u8 } else { 2u8 };
        let c = counters.as_ref();
        // cutoff / unwanted payload pre-check (zapret2 lua cutoff)
        let mut cutoff_all = true;
        let mut unwanted = true;
        for (i, inst) in profile.instances.iter().enumerate() {
            let range = if outgoing { &inst.out_range } else { &inst.in_range };
            unwanted &= !inst.payload.matches(l7);
            let inst_cut = flow.as_ref().is_some_and(|f| f.inst_cutoff[i] & cut_bit != 0);
            if !(inst_cut || range.is_cutoff(c)) {
                cutoff_all = false;
            }
        }
        if cutoff_all {
            if let Some(f) = flow.as_deref_mut() {
                f.all_cutoff[dir] = true;
            }
            if debug {
                o.log.push(format!("profile {}: all instances cut off ({})", profile.display_name(), if outgoing { "out" } else { "in" }));
            }
            emit_orig(o);
            return;
        }
        if unwanted {
            emit_orig(o);
            return;
        }
        let tcp_mss = flow.as_ref().and_then(|f| f.tcp_mss()).unwrap_or(DEFAULT_MSS);
        let l7proto = flow.as_ref().map_or(proto::proto_of(l7).unwrap_or_default(), |f| f.l7proto);
        let (track, inst_cutoff) = match flow {
            Some(f) => (Some(&mut f.track), Some(&mut f.inst_cutoff)),
            None => (None, None),
        };
        let mut d = Dissect::new(pkt, outgoing, l7, &strategy.blobs, &mut self.rng);
        d.reasm = reasm;
        d.replay = replay;
        d.tcp_mss = tcp_mss;
        d.track = track;
        d.hostname = hostname;
        d.l7proto = l7proto;
        d.debug = debug;
        let mut verdict = Verdict::Pass;
        let mut inst_cutoff = inst_cutoff;
        for (i, inst) in profile.instances.iter().enumerate() {
            if inst_cutoff.as_ref().is_some_and(|ic| ic[i] & cut_bit != 0) {
                continue;
            }
            let range = if outgoing { &inst.out_range } else { &inst.in_range };
            if !range.contains(c) || !inst.payload.matches(l7) {
                continue;
            }
            d.instance = i;
            d.cutoff = Default::default();
            let v = inst.action.apply(&mut d);
            if debug {
                d.log.push(format!("profile {} '{}': {:?}", profile.display_name(), inst.spec, v));
            }
            verdict = verdict.merge(v);
            if let Some(ic) = inst_cutoff.as_deref_mut() {
                if d.cutoff.outgoing {
                    ic[i] |= 1;
                }
                if d.cutoff.incoming {
                    ic[i] |= 2;
                }
            }
        }
        o.log.append(&mut d.log);
        for e in d.emitted.drain(..) {
            o.out.push(Out::Send { data: e.data, outbound: e.outgoing, ifidx: meta.ifidx, subifidx: meta.subifidx });
        }
        match verdict {
            Verdict::Pass => emit_orig(o),
            Verdict::Modify => match d.pkt.build(&BuildOpts::default()) {
                Ok(b) => o.out.push(Out::Send { data: b, outbound: outgoing, ifidx: meta.ifidx, subifidx: meta.subifidx }),
                Err(e) => {
                    o.log.push(format!("modify failed ({e}), passing original"));
                    emit_orig(o);
                }
            },
            Verdict::Drop => {}
        }
    }
}

/// Run a fresh engine over a packet list (testing / offline replay helper).
pub fn replay_all(strategy: Strategy, cfg: EngineConfig, packets: &[(Vec<u8>, Meta)]) -> Vec<Vec<Out>> {
    let mut e = Engine::new(strategy, cfg);
    packets.iter().map(|(raw, m)| e.process(raw, *m).out).collect()
}

#[cfg(test)]
mod tests;
