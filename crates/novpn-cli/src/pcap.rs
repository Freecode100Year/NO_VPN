//! Offline replay of a pcap file through the engine (`--replay-pcap`).
//! Lets strategies be checked on any OS without WinDivert.

use std::io::Write;
use std::net::IpAddr;

use novpn_core::filter::ipset::{IpSet, is_lan};
use novpn_core::packet::Packet;
use novpn_core::replay::{Engine, Meta, Out};

#[derive(Debug)]
pub struct PcapPacket {
    pub ts_us: u64,
    pub data: Vec<u8>,
}

/// Read a classic pcap file, returning raw IP packets.
pub fn read_pcap(buf: &[u8]) -> Result<Vec<PcapPacket>, String> {
    if buf.len() < 24 {
        return Err("pcap 文件太短".into());
    }
    let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let (le, nano) = match magic {
        0xa1b2_c3d4 => (true, false),
        0xd4c3_b2a1 => (false, false),
        0xa1b2_3c4d => (true, true),
        0x4d3c_b2a1 => (false, true),
        0x0a0d_0d0a => return Err("不支持 pcapng 格式，请用 `editcap -F pcap` 转换为 pcap".into()),
        _ => return Err("不是 pcap 文件".into()),
    };
    let u32at = |o: usize| -> u32 {
        let b: [u8; 4] = buf[o..o + 4].try_into().unwrap();
        if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
    };
    let linktype = u32at(20) & 0x0fff_ffff;
    let mut out = Vec::new();
    let mut off = 24;
    while off + 16 <= buf.len() {
        let sec = u64::from(u32at(off));
        let frac = u64::from(u32at(off + 4));
        let incl = u32at(off + 8) as usize;
        off += 16;
        if off + incl > buf.len() {
            break;
        }
        let frame = &buf[off..off + incl];
        off += incl;
        let ip = match linktype {
            // DLT_RAW variants
            101 | 12 | 14 => Some(frame),
            // Ethernet, with optional 802.1Q tags
            1 => {
                let mut o = 12;
                loop {
                    if frame.len() < o + 2 {
                        break None;
                    }
                    let et = u16::from_be_bytes([frame[o], frame[o + 1]]);
                    match et {
                        0x8100 | 0x88a8 => o += 4,
                        0x0800 | 0x86dd => break Some(&frame[o + 2..]),
                        _ => break None,
                    }
                }
            }
            // Linux cooked v1 / v2
            113 => frame.get(16..),
            276 => frame.get(20..),
            // BSD loopback
            0 | 108 => frame.get(4..),
            _ => return Err(format!("不支持的 pcap 链路类型 {linktype}")),
        };
        let Some(ip) = ip else { continue };
        if ip.is_empty() || !(ip[0] >> 4 == 4 || ip[0] >> 4 == 6) {
            continue;
        }
        let ts_us = sec * 1_000_000 + if nano { frac / 1000 } else { frac };
        out.push(PcapPacket { ts_us, data: ip.to_vec() });
    }
    Ok(out)
}

pub struct PcapWriter<W: Write> {
    w: W,
}

impl<W: Write> PcapWriter<W> {
    pub fn new(mut w: W) -> std::io::Result<Self> {
        let mut h = Vec::with_capacity(24);
        h.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&4u16.to_le_bytes());
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&65535u32.to_le_bytes());
        h.extend_from_slice(&101u32.to_le_bytes());
        w.write_all(&h)?;
        Ok(PcapWriter { w })
    }
    pub fn write(&mut self, ts_us: u64, data: &[u8]) -> std::io::Result<()> {
        let mut h = Vec::with_capacity(16);
        h.extend_from_slice(&((ts_us / 1_000_000) as u32).to_le_bytes());
        h.extend_from_slice(&((ts_us % 1_000_000) as u32).to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        self.w.write_all(&h)?;
        self.w.write_all(data)
    }
}

/// Decide packet direction: source is a local address -> outbound.
pub struct Direction {
    local: IpSet,
}

impl Direction {
    pub fn new(local: &[String]) -> Result<Direction, String> {
        let mut s = IpSet::default();
        for l in local {
            s.add_item(l).map_err(|e| format!("--replay-local：{e}"))?;
        }
        Ok(Direction { local: s })
    }
    pub fn outbound(&self, src: IpAddr, dst: IpAddr) -> bool {
        if !self.local.is_empty() {
            return self.local.contains(src);
        }
        is_lan(src) || !is_lan(dst) && src.is_loopback()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReplayStats {
    pub input: usize,
    pub output: usize,
    pub reinjected: usize,
    pub generated: usize,
    pub swallowed: usize,
}

/// Replay packets; every resulting packet is passed to `sink`.
pub fn replay(engine: &mut Engine, pkts: &[PcapPacket], dir: &Direction, mut sink: impl FnMut(u64, &[u8], bool), mut log: impl FnMut(&str)) -> ReplayStats {
    let mut st = ReplayStats::default();
    let t0 = pkts.first().map_or(0, |p| p.ts_us);
    let mut last_tick = 0u64;
    for p in pkts {
        let now = (p.ts_us.saturating_sub(t0)) / 1000;
        if now >= last_tick + 100 {
            last_tick = now;
            let o = engine.tick(now);
            o.log.iter().for_each(|l| log(l));
            for x in o.out {
                if let Out::Send { data, outbound, .. } = x {
                    st.output += 1;
                    st.generated += 1;
                    sink(p.ts_us, &data, outbound);
                }
            }
        }
        st.input += 1;
        let outbound = match Packet::parse(&p.data) {
            Ok(pk) => {
                let (s, d) = pk.addrs();
                dir.outbound(s, d)
            }
            Err(_) => true,
        };
        let o = engine.process(&p.data, Meta { outbound, now_ms: now, ifidx: 1, subifidx: 0 });
        o.log.iter().for_each(|l| log(l));
        for e in &o.events {
            log(&format!("event: {e:?}"));
        }
        if o.out.is_empty() {
            st.swallowed += 1;
        }
        for x in o.out {
            st.output += 1;
            match x {
                Out::Reinject => {
                    st.reinjected += 1;
                    sink(p.ts_us, &p.data, outbound);
                }
                Out::Send { data, outbound, .. } => {
                    st.generated += 1;
                    sink(p.ts_us, &data, outbound);
                }
            }
        }
    }
    let o = engine.tick(u64::MAX / 2);
    for x in o.out {
        if let Out::Send { data, outbound, .. } = x {
            st.output += 1;
            st.generated += 1;
            sink(pkts.last().map_or(0, |p| p.ts_us), &data, outbound);
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_direction() {
        let mut buf = Vec::new();
        {
            let mut w = PcapWriter::new(&mut buf).unwrap();
            let mut ip = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 0, 2, 8, 8, 8, 8];
            w.write(1_500_000, &ip).unwrap();
            ip[0] = 0x00; // not ip: skipped on read
            w.write(1_600_000, &ip).unwrap();
        }
        let p = read_pcap(&buf).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].ts_us, 1_500_000);
        let d = Direction::new(&[]).unwrap();
        assert!(d.outbound("192.168.0.2".parse().unwrap(), "8.8.8.8".parse().unwrap()));
        assert!(!d.outbound("8.8.8.8".parse().unwrap(), "192.168.0.2".parse().unwrap()));
        let d = Direction::new(&["100.64.0.0/10".into()]).unwrap();
        assert!(d.outbound("100.64.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()));
        assert!(read_pcap(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap_err().contains("pcapng"));
    }
}
