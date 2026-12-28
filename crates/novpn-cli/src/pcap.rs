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

/// The IP packet inside a captured frame. Ok(None) = not IP.
fn ip_payload(linktype: u32, frame: &[u8]) -> Result<Option<&[u8]>, String> {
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
                match u16::from_be_bytes([frame[o], frame[o + 1]]) {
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
    Ok(ip.filter(|ip| matches!(ip.first().map(|b| b >> 4), Some(4 | 6))))
}

fn u16_at(b: &[u8], o: usize, le: bool) -> u16 {
    let x = [b[o], b[o + 1]];
    if le { u16::from_le_bytes(x) } else { u16::from_be_bytes(x) }
}

fn u32_at(b: &[u8], o: usize, le: bool) -> u32 {
    let x = [b[o], b[o + 1], b[o + 2], b[o + 3]];
    if le { u32::from_le_bytes(x) } else { u32::from_be_bytes(x) }
}

struct Interface {
    linktype: u32,
    snaplen: usize,
    /// Timestamp units per second.
    units: u64,
}

/// if_tsresol from the options of an interface block (default: microseconds).
fn ts_units(mut opts: &[u8], le: bool) -> u64 {
    while opts.len() >= 4 {
        let (code, len) = (u16_at(opts, 0, le), usize::from(u16_at(opts, 2, le)));
        if code == 0 {
            break;
        }
        let Some(v) = opts.get(4..4 + len) else { break };
        if code == 9 && len == 1 {
            let e = u32::from(v[0] & 0x7f);
            return if v[0] & 0x80 != 0 { 2u64.checked_pow(e) } else { 10u64.checked_pow(e) }.unwrap_or(1_000_000);
        }
        opts = opts.get(4 + len.next_multiple_of(4)..).unwrap_or(&[]);
    }
    1_000_000
}

/// pcapng: section, interface, enhanced and simple packet blocks; others are skipped.
/// A file cut off in the middle yields the packets before the cut.
fn read_pcapng(buf: &[u8]) -> Result<Vec<PcapPacket>, String> {
    let mut out: Vec<PcapPacket> = Vec::new();
    let mut ifs: Vec<Interface> = Vec::new();
    let mut le = true;
    let mut off = 0;
    while off + 12 <= buf.len() {
        // the section header type reads the same in both byte orders
        let section = buf[off..off + 4] == [0x0a, 0x0d, 0x0d, 0x0a];
        if section {
            le = match buf[off + 8..off + 12] {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => return Err("pcapng 文件损坏：无效的字节序标记".into()),
            };
            ifs.clear();
        }
        let len = u32_at(buf, off + 4, le) as usize;
        if len < 12 || !len.is_multiple_of(4) {
            return Err("pcapng 文件损坏：无效的块长度".into());
        }
        if len > buf.len() - off {
            break;
        }
        let body = &buf[off + 8..off + len - 4];
        let kind = if section { 0 } else { u32_at(buf, off, le) };
        off += len;
        let (ifid, ts, frame) = match kind {
            1 if body.len() >= 8 => {
                ifs.push(Interface { linktype: u32::from(u16_at(body, 0, le)), snaplen: u32_at(body, 4, le) as usize, units: ts_units(&body[8..], le) });
                continue;
            }
            6 if body.len() >= 20 => {
                let ts = u64::from(u32_at(body, 4, le)) << 32 | u64::from(u32_at(body, 8, le));
                (u32_at(body, 0, le) as usize, Some(ts), body[20..].get(..u32_at(body, 12, le) as usize))
            }
            // no timestamp, the captured length follows from the snap length
            3 if body.len() >= 4 => {
                let mut n = (u32_at(body, 0, le) as usize).min(body.len() - 4);
                if let Some(i) = ifs.first().filter(|i| i.snaplen > 0) {
                    n = n.min(i.snaplen);
                }
                (0, None, body[4..].get(..n))
            }
            _ => continue,
        };
        let (Some(i), Some(frame)) = (ifs.get(ifid), frame) else {
            return Err("pcapng 文件损坏：数据包块无效".into());
        };
        if let Some(ip) = ip_payload(i.linktype, frame)? {
            let ts_us = match ts {
                Some(t) => (u128::from(t) * 1_000_000 / u128::from(i.units)) as u64,
                None => out.last().map_or(0, |p| p.ts_us),
            };
            out.push(PcapPacket { ts_us, data: ip.to_vec() });
        }
    }
    Ok(out)
}

/// Read a pcap or pcapng file, returning raw IP packets.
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
        0x0a0d_0d0a => return read_pcapng(buf),
        _ => return Err("不是 pcap 或 pcapng 文件".into()),
    };
    let u32at = |o: usize| u32_at(buf, o, le);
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
        let Some(ip) = ip_payload(linktype, frame)? else { continue };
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
            log(&format!("事件：{e:?}"));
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
    }

    fn block(kind: u32, body: &[u8], le: bool) -> Vec<u8> {
        let w = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let mut b = body.to_vec();
        b.resize(body.len().next_multiple_of(4), 0);
        let len = w(b.len() as u32 + 12);
        [&w(kind)[..], &len, &b, &len].concat()
    }

    #[test]
    fn pcapng() {
        let ip = [0x45, 0, 0, 21, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 0, 2, 8, 8, 8, 8, 7];
        for le in [true, false] {
            let w = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
            let h = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
            let shb = block(0x0a0d_0d0a, &[&w(0x1a2b_3c4d)[..], &h(1), &h(0), &[0xff; 8]].concat(), le);
            // interface 0: raw IP, nanoseconds; interface 1: Ethernet, microseconds
            let raw = block(1, &[&h(101)[..], &h(0), &w(0), &h(9), &h(1), &[9, 0, 0, 0], &h(0), &h(0)].concat(), le);
            let eth = block(1, &[&h(1)[..], &h(0), &w(0)].concat(), le);
            let epb = |id: u32, ts: u64, d: &[u8]| block(6, &[&w(id)[..], &w((ts >> 32) as u32), &w(ts as u32), &w(d.len() as u32), &w(d.len() as u32), d].concat(), le);
            let frame = [&[0u8; 12][..], &[0x08, 0x00], &ip].concat();
            let arp = [&[0u8; 12][..], &[0x08, 0x06], &ip].concat();
            let spb = block(3, &[&w(21)[..], &ip].concat(), le);
            let file = [shb, raw, eth, epb(0, 5_000_000_000_000, &ip), epb(1, 5_000_001_000, &frame), epb(1, 5_000_002_000, &arp), block(5, &[0; 12], le), spb].concat();
            let p = read_pcap(&file).unwrap();
            assert_eq!(p.iter().map(|p| p.ts_us).collect::<Vec<_>>(), [5_000_000_000, 5_000_001_000, 5_000_001_000]);
            assert!(p.iter().all(|p| p.data == ip));
            // cut in the last block: the packets before it are kept
            assert_eq!(read_pcap(&file[..file.len() - 5]).unwrap().len(), 2);
            for cut in 0..file.len() {
                let _ = read_pcap(&file[..cut]);
            }
        }
        assert!(read_pcap(&[[0x0a, 0x0d, 0x0d, 0x0a].as_slice(), &[0; 24]].concat()).unwrap_err().contains("损坏"));
    }
}
