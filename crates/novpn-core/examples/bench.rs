//! Engine throughput benchmark: `cargo run --release -p novpn-core --example bench`
use std::net::Ipv4Addr;
use std::time::Instant;

use novpn_core::filter::PayloadSet;
use novpn_core::filter::range::Range;
use novpn_core::packet::{BuildOpts, Ipv4Hdr, L3, L4, Packet, TcpHdr, TH_ACK, TH_SYN};
use novpn_core::replay::{Engine, EngineConfig, Meta};
use novpn_core::strategy::{Instance, Profile, Strategy, parse_desync};

const CH: &[u8] = include_bytes!("../testdata/tls_clienthello_www_google_com.bin");

fn pkt(flow: u32, payload: &[u8], flags: u8, seq: u32, ack: u32, out: bool) -> Vec<u8> {
    let (a, b) = (Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::from(0x5db8_0000 + flow));
    let (sp, dp) = (10000 + (flow % 50000) as u16, 443);
    let (src, dst, sport, dport) = if out { (a, b, sp, dp) } else { (b, a, dp, sp) };
    let p = Packet {
        l3: L3::V4(Ipv4Hdr { tos: 0, id: 1, frag: 0x4000, ttl: 64, proto: 6, src: src.octets(), dst: dst.octets(), options: vec![] }),
        l4: L4::Tcp(TcpHdr { sport, dport, seq, ack, flags, x2: 0, win: 65535, urp: 0, checksum: 0, options: vec![] }),
        payload: payload.to_vec(),
    };
    p.build(&BuildOpts::default()).unwrap()
}

fn main() {
    let mut s = Strategy::default();
    let mut p = Profile::default();
    p.tcp.parse_add("443").unwrap();
    for spec in ["fake:blob=fake_default_tls:badsum", "multisplit:pos=1,midsld"] {
        p.instances.push(Instance { action: parse_desync(spec, &s.blobs).unwrap(), spec: spec.into(), payload: PayloadSet::ALL, in_range: Range::NEVER, out_range: Range::parse("-d2").unwrap() });
    }
    s.profiles.push(p);
    let mut e = Engine::new(s, EngineConfig::default());
    let flows = 20_000u32;
    let data = vec![0u8; 1400];
    let mut packets = Vec::new();
    for f in 0..flows {
        packets.push((pkt(f, b"", TH_SYN, 1000, 0, true), true));
        packets.push((pkt(f, b"", TH_SYN | TH_ACK, 5000, 1001, false), false));
        packets.push((pkt(f, CH, TH_ACK, 1001, 5001, true), true));
    }
    let mut bulk = Vec::new();
    for i in 0..50u32 {
        for f in (0..flows).step_by(4) {
            bulk.push((pkt(f, &data, TH_ACK, 5001 + i * 1400, 1001 + CH.len() as u32, false), false));
        }
    }
    let t = Instant::now();
    let mut outs = 0usize;
    for (i, (b, o)) in packets.iter().enumerate() {
        outs += e.process(b, Meta { outbound: *o, now_ms: i as u64 / 100, ifidx: 1, subifidx: 0 }).out.len();
    }
    let d1 = t.elapsed();
    let t = Instant::now();
    for (i, (b, o)) in bulk.iter().enumerate() {
        outs += e.process(b, Meta { outbound: *o, now_ms: 1000 + i as u64 / 100, ifidx: 1, subifidx: 0 }).out.len();
        if i % 1000 == 0 {
            e.tick(1000 + i as u64 / 100);
        }
    }
    let d2 = t.elapsed();
    println!("handshake+ClientHello: {} pkts in {:?} ({:.0} kpps)", packets.len(), d1, packets.len() as f64 / d1.as_secs_f64() / 1e3);
    println!("bulk inbound data:     {} pkts in {:?} ({:.0} kpps, {:.1} Gbit/s)", bulk.len(), d2, bulk.len() as f64 / d2.as_secs_f64() / 1e3, bulk.len() as f64 * 1440.0 * 8.0 / d2.as_secs_f64() / 1e9);
    println!("flows {}, outputs {}", e.flow_count(), outs);
}
