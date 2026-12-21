//! The capture loop, generic over the packet I/O so it can be tested
//! without WinDivert.

use std::sync::atomic::{AtomicBool, Ordering};

use novpn_core::replay::{Engine, Event, Meta, Out};

use crate::addr::{WinDivertAddress, split_batch};
use crate::errors::{ERROR_HOST_UNREACHABLE, WinError};

pub enum Recv {
    /// A batch is available through `PacketIo::batch`.
    Batch,
    /// Nothing arrived within the poll interval.
    Idle,
    /// A packet did not fit the buffer and was skipped.
    TooLarge,
}

pub trait PacketIo {
    fn recv(&mut self) -> Result<Recv, WinError>;
    fn batch(&self) -> (&[u8], &[WinDivertAddress]);
    fn send(&self, data: &[u8], addr: &WinDivertAddress) -> Result<(), u32>;
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub captured: u64,
    pub impostor: u64,
    pub reinjected: u64,
    pub generated: u64,
    /// Captured packets not re-injected as they were (dropped, modified or replaced).
    pub dropped: u64,
    pub send_errors: u64,
}

pub struct Hooks<'a> {
    pub now_ms: &'a dyn Fn() -> u64,
    pub event: &'a mut dyn FnMut(&Event),
    pub log: &'a mut dyn FnMut(&str),
    /// Called about every 100 ms with the running totals.
    pub stats: Option<&'a mut dyn FnMut(&Stats)>,
}

const TICK_MS: u64 = 100;

fn emit<I: PacketIo>(io: &I, out: &[Out], raw: Option<(&[u8], &WinDivertAddress)>, fallback: &WinDivertAddress, st: &mut Stats, log: &mut dyn FnMut(&str)) {
    for o in out {
        let r = match o {
            Out::Reinject => match raw {
                Some((data, a)) => {
                    st.reinjected += 1;
                    io.send(data, a)
                }
                None => continue,
            },
            Out::Send { data, outbound, ifidx, subifidx } => {
                st.generated += 1;
                let base = raw.map_or(fallback, |(_, a)| a);
                io.send(data, &base.for_generated(data, *outbound, *ifidx, *subifidx))
            }
        };
        if let Err(code) = r {
            st.send_errors += 1;
            if code == ERROR_HOST_UNREACHABLE {
                log("WinDivertSend: 主机不可达（ERROR_HOST_UNREACHABLE），可能是与其它 WinDivert 程序冲突");
            } else {
                log(&format!("WinDivertSend 失败，Win32 错误码 {code}"));
            }
        }
    }
}

/// Run until `quit` is set or an unrecoverable error happens.
pub fn run<I: PacketIo>(io: &mut I, engine: &mut Engine, quit: &AtomicBool, hooks: Hooks) -> Result<Stats, WinError> {
    let Hooks { now_ms, event, log, mut stats } = hooks;
    let mut st = Stats::default();
    let mut last_tick = now_ms();
    let mut last_addr = WinDivertAddress::default();
    let tick = |engine: &mut Engine, io: &I, st: &mut Stats, last: &WinDivertAddress, log: &mut dyn FnMut(&str), event: &mut dyn FnMut(&Event), last_tick: &mut u64| {
        let now = now_ms();
        if now.saturating_sub(*last_tick) >= TICK_MS {
            *last_tick = now;
            let o = engine.tick(now);
            for l in &o.log {
                log(l);
            }
            for e in &o.events {
                event(e);
            }
            emit(io, &o.out, None, last, st, log);
        }
    };
    while !quit.load(Ordering::Relaxed) {
        match io.recv()? {
            Recv::Idle => {}
            Recv::TooLarge => log("WinDivert: 跳过过大的数据包"),
            Recv::Batch => {
                let (buf, addrs) = io.batch();
                for (raw, addr) in split_batch(buf, addrs) {
                    st.captured += 1;
                    last_addr = *addr;
                    if addr.impostor() {
                        st.impostor += 1;
                        st.reinjected += 1;
                        if io.send(raw, addr).is_err() {
                            st.send_errors += 1;
                        }
                        continue;
                    }
                    let meta = Meta { outbound: addr.outbound(), now_ms: now_ms(), ifidx: addr.if_idx(), subifidx: addr.sub_if_idx() };
                    let o = engine.process(raw, meta);
                    for l in &o.log {
                        log(l);
                    }
                    for e in &o.events {
                        event(e);
                    }
                    // original replaced by generated packets, modified or dropped
                    st.dropped += u64::from(!o.out.contains(&Out::Reinject));
                    emit(io, &o.out, Some((raw, addr)), addr, &mut st, log);
                }
            }
        }
        let before = last_tick;
        tick(engine, io, &mut st, &last_addr, log, event, &mut last_tick);
        if last_tick != before {
            if let Some(f) = stats.as_mut() {
                f(&st);
            }
        }
    }
    // release held packets before exit
    let o = engine.tick(u64::MAX / 2);
    emit(io, &o.out, None, &last_addr, &mut st, log);
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use novpn_core::replay::EngineConfig;
    use novpn_core::strategy::{Instance, Profile, Strategy, parse_desync};
    use std::cell::RefCell;

    struct Mock {
        batches: Vec<(Vec<u8>, Vec<WinDivertAddress>)>,
        cur: (Vec<u8>, Vec<WinDivertAddress>),
        sent: RefCell<Vec<(Vec<u8>, WinDivertAddress)>>,
        quit: &'static AtomicBool,
    }

    impl PacketIo for Mock {
        fn recv(&mut self) -> Result<Recv, WinError> {
            if self.batches.is_empty() {
                self.quit.store(true, Ordering::Relaxed);
                return Ok(Recv::Idle);
            }
            self.cur = self.batches.remove(0);
            Ok(Recv::Batch)
        }
        fn batch(&self) -> (&[u8], &[WinDivertAddress]) {
            (&self.cur.0, &self.cur.1)
        }
        fn send(&self, data: &[u8], addr: &WinDivertAddress) -> Result<(), u32> {
            self.sent.borrow_mut().push((data.to_vec(), *addr));
            Ok(())
        }
    }

    /// IPv4/TCP packet 192.168.1.10:50000 -> 1.2.3.4:443 with payload, valid checksums.
    fn tcp_packet(payload: &[u8], flags: u8) -> Vec<u8> {
        let tl = 40 + payload.len();
        let mut p = vec![0x45, 0, (tl >> 8) as u8, tl as u8, 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 168, 1, 10, 1, 2, 3, 4];
        p.extend_from_slice(&[0xc3, 0x50, 0x01, 0xbb, 0, 0, 0x03, 0xe8, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        let mut pk = novpn_core::packet::Packet::parse(&p).unwrap();
        pk.payload = payload.to_vec();
        pk.build(&Default::default()).unwrap()
    }

    #[test]
    fn loop_reinjects_and_generates() {
        static QUIT: AtomicBool = AtomicBool::new(false);
        let mut s = Strategy::default();
        let mut p = Profile::default();
        p.tcp.parse_add("443").unwrap();
        p.instances.push(Instance {
            action: parse_desync("multisplit:pos=2:payload=all", &s.blobs).unwrap(),
            spec: "multisplit".into(),
            payload: novpn_core::filter::PayloadSet::ALL,
            in_range: novpn_core::filter::range::Range::NEVER,
            out_range: novpn_core::filter::range::Range::ALWAYS,
        });
        s.profiles.push(p);
        let mut e = Engine::new(s, EngineConfig { ctrack: false, ..EngineConfig::default() });
        let mut out = WinDivertAddress::default();
        out.set_outbound(true);
        out.set_if(9, 1);
        let mut imp = out;
        imp.set_impostor(true);
        let a = tcp_packet(b"hello", 0x18);
        let b = tcp_packet(b"", 0x10);
        let mut buf = a.clone();
        buf.extend_from_slice(&b);
        buf.extend_from_slice(&a);
        let mut m = Mock { batches: vec![(buf, vec![out, out, imp])], cur: Default::default(), sent: RefCell::new(vec![]), quit: &QUIT };
        let mut logs = Vec::new();
        let mut events = Vec::new();
        let st = run(&mut m, &mut e, &QUIT, Hooks { now_ms: &|| 0, event: &mut |ev| events.push(ev.clone()), log: &mut |l| logs.push(l.to_string()), stats: None }).unwrap();
        let sent = m.sent.borrow();
        // "hello" split in 2 generated segments + empty ack reinjected + impostor reinjected
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[0].1.if_idx(), 9);
        assert!(sent[0].1.outbound());
        assert_eq!(sent[2].0, b);
        assert_eq!(sent[3].0, a);
        assert_eq!(st.captured, 3);
        assert_eq!(st.impostor, 1);
        assert_eq!(st.generated, 2);
        assert_eq!(st.dropped, 1);
    }
}
