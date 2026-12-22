use super::*;
use crate::filter::range::Range;
use crate::filter::{PayloadSet, PortFilter};
use crate::packet::testpkt::tcp4;
use crate::packet::{L4, TCP_KIND_MSS, TH_ACK, TH_PUSH, TH_SYN, TcpOpt, reverse};
use crate::strategy::{AutoHostlist, Instance, Profile, parse_desync};

const KYBER: &[u8] = include_bytes!("../../testdata/tls_clienthello_vk_com_kyber.bin");
const GOOGLE: &[u8] = include_bytes!("../../testdata/tls_clienthello_www_google_com.bin");

fn inst(spec: &str, blobs: &crate::blob::BlobStore) -> Instance {
    Instance { action: parse_desync(spec, blobs).unwrap(), spec: spec.into(), payload: PayloadSet::ALL, in_range: Range::NEVER, out_range: Range::ALWAYS }
}

fn strategy(specs: &[&str]) -> Strategy {
    let mut s = Strategy::default();
    let mut p = Profile::default();
    p.tcp.parse_add("443").unwrap();
    for sp in specs {
        p.instances.push(inst(sp, &s.blobs));
    }
    s.profiles.push(p);
    s
}

fn out(m: bool, t: u64) -> Meta {
    Meta { outbound: m, now_ms: t, ifidx: 7, subifidx: 0 }
}

fn raw(p: &Packet) -> Vec<u8> {
    p.build(&BuildOpts::default()).unwrap()
}

fn handshake(e: &mut Engine, mss: u16) {
    handshake_x(e, mss, true);
}

fn handshake_x(e: &mut Engine, mss: u16, check: bool) {
    let mut syn = tcp4(b"", TH_SYN, 999, 0);
    syn.tcp_mut().unwrap().options.push(TcpOpt { kind: TCP_KIND_MSS, data: mss.to_be_bytes().to_vec() });
    let o = e.process(&raw(&syn), out(true, 0)).out;
    assert!(!check || o == vec![Out::Reinject]);
    let mut sa = tcp4(b"", TH_SYN | TH_ACK, 1000, 5000);
    reverse(&mut sa);
    sa.tcp_mut().unwrap().options.push(TcpOpt { kind: TCP_KIND_MSS, data: mss.to_be_bytes().to_vec() });
    if let L3::V4(h) = &mut sa.l3 {
        h.ttl = 52;
    }
    let o = e.process(&raw(&sa), out(false, 1)).out;
    assert!(!check || o == vec![Out::Reinject]);
}

fn sends(o: &[Out]) -> Vec<Packet> {
    o.iter()
        .map(|x| match x {
            Out::Send { data, .. } => Packet::parse(data).unwrap(),
            Out::Reinject => panic!("unexpected reinject"),
        })
        .collect()
}

#[test]
fn non_matching_traffic_passes() {
    let mut e = Engine::new(strategy(&["multisplit:pos=1"]), EngineConfig::default());
    let mut p = tcp4(GOOGLE, TH_ACK, 1, 1);
    p.tcp_mut().unwrap().dport = 8443;
    assert_eq!(e.process(&raw(&p), out(true, 0)).out, vec![Out::Reinject]);
    assert_eq!(e.process(&[0x45, 0, 0], out(true, 0)).out, vec![Out::Reinject]);
}

#[test]
fn untracked_split() {
    let mut e = Engine::new(strategy(&["multisplit:pos=1"]), EngineConfig::default());
    let o = e.process(&raw(&tcp4(GOOGLE, TH_ACK | TH_PUSH, 1000, 1)), out(true, 0)).out;
    let p = sends(&o);
    assert_eq!(p.len(), 2);
    assert_eq!(p[0].payload.len(), 1);
    assert!(matches!(o[0], Out::Send { ifidx: 7, outbound: true, .. }));
}

#[test]
fn kyber_clienthello_reassembled_then_split() {
    let mut e = Engine::new(strategy(&["fake:blob=fake_default_tls:ip_autottl=-1,3-20", "multisplit:pos=midsld"]), EngineConfig::default());
    handshake(&mut e, 1460);
    let seg1 = tcp4(&KYBER[..1000], TH_ACK, 1000, 5001);
    let seg2 = tcp4(&KYBER[1000..], TH_ACK | TH_PUSH, 2000, 5001);
    // first segment is held
    assert!(e.process(&raw(&seg1), out(true, 2)).out.is_empty());
    let o = e.process(&raw(&seg2), out(true, 3)).out;
    let p = sends(&o);
    // fake first with autottl (64-52=12 hops -> 11), then the split reassembly
    assert_eq!(p[0].ttl(), 11);
    assert_eq!(p[0].payload, crate::blob::FAKE_DEFAULT_TLS);
    let real: Vec<&Packet> = p[1..].iter().collect();
    let mut joined = Vec::new();
    for x in &real {
        joined.extend_from_slice(&x.payload);
    }
    assert_eq!(joined, KYBER);
    let mid = KYBER.windows(6).position(|w| w == b"vk.com").unwrap() + 1;
    assert_eq!(real[0].payload.len(), mid);
    assert_eq!(real[0].tcp().unwrap().seq, 1000);
    // all real segments fit the MSS
    assert!(real.iter().all(|x| x.payload.len() <= 1460));
    assert_eq!(e.flows.get(&FlowKey::of(&seg1).unwrap()).unwrap().hostname.as_deref(), Some("vk.com"));
}

#[test]
fn reasm_timeout_releases_packets() {
    let mut e = Engine::new(strategy(&["multisplit:pos=1"]), EngineConfig::default());
    handshake(&mut e, 1460);
    let seg1 = tcp4(&KYBER[..1000], TH_ACK, 1000, 5001);
    let r1 = raw(&seg1);
    assert!(e.process(&r1, out(true, 2)).out.is_empty());
    assert!(e.tick(500).out.is_empty());
    let o = e.tick(2000).out;
    // released and processed as a normal (partial) ClientHello: multisplit splits it
    let p = sends(&o);
    assert_eq!(p.len(), 2);
    assert_eq!(p[0].payload.len() + p[1].payload.len(), 1000);
}

#[test]
fn reasm_out_of_order_flushes() {
    let mut e = Engine::new(strategy(&["pass"]), EngineConfig::default());
    handshake(&mut e, 1460);
    let seg1 = tcp4(&KYBER[..1000], TH_ACK, 1000, 5001);
    assert!(e.process(&raw(&seg1), out(true, 2)).out.is_empty());
    let wrong = tcp4(&KYBER[1100..], TH_ACK, 2100, 5001);
    let o = e.process(&raw(&wrong), out(true, 3)).out;
    assert_eq!(o.len(), 2);
    assert!(matches!(&o[0], Out::Send { data, .. } if data == &raw(&seg1)));
    assert_eq!(o[1], Out::Reinject);
}

#[test]
fn out_range_limits_and_cutoff() {
    let mut s = strategy(&[]);
    let blobs = s.blobs.clone();
    let mut i = inst("fake:blob=fake_default_tls:payload=all", &blobs);
    i.out_range = Range::parse("-d1").unwrap();
    s.profiles[0].instances.push(i);
    let mut e = Engine::new(s, EngineConfig::default());
    handshake_x(&mut e, 1460, false);
    let p1 = tcp4(b"abc", TH_ACK, 1000, 5001);
    let o = e.process(&raw(&p1), out(true, 2)).out;
    assert_eq!(o.len(), 2); // fake + original
    let p2 = tcp4(b"def", TH_ACK, 1003, 5001);
    let o = e.process(&raw(&p2), out(true, 3)).out;
    assert_eq!(o, vec![Out::Reinject]);
    assert!(e.flows.get(&FlowKey::of(&p1).unwrap()).unwrap().all_cutoff[0]);
}

#[test]
fn hostlist_profiles_and_jump() {
    let mut s = Strategy::default();
    let blobs = s.blobs.clone();
    let mut p1 = Profile { index: 1, ..Profile::default() };
    p1.tcp.parse_add("443").unwrap();
    p1.hostlist.add_csv("google.com");
    p1.instances.push(inst("multisplit:pos=1", &blobs));
    let mut p2 = Profile { index: 2, ..Profile::default() };
    p2.tcp = PortFilter::default();
    p2.tcp.parse_add("443").unwrap();
    p2.instances.push(inst("drop:payload=tls_client_hello", &blobs));
    s.profiles.push(p1);
    s.profiles.push(p2);
    let mut e = Engine::new(s, EngineConfig::default());
    handshake(&mut e, 1460);
    // google -> profile 1 split
    let o = e.process(&raw(&tcp4(GOOGLE, TH_ACK, 1000, 5001)), out(true, 2)).out;
    assert_eq!(sends(&o).len(), 2);
    // other host on a new connection -> profile 2 drop
    let mut e2 = {
        let mut s = Strategy::default();
        let b = s.blobs.clone();
        let mut p1 = Profile::default();
        p1.tcp.parse_add("443").unwrap();
        p1.hostlist.add_csv("example.org");
        p1.instances.push(inst("multisplit:pos=1", &b));
        let mut p2 = Profile::default();
        p2.tcp.parse_add("443").unwrap();
        p2.instances.push(inst("drop:payload=tls_client_hello", &b));
        s.profiles.push(p1);
        s.profiles.push(p2);
        Engine::new(s, EngineConfig::default())
    };
    handshake(&mut e2, 1460);
    assert!(e2.process(&raw(&tcp4(GOOGLE, TH_ACK, 1000, 5001)), out(true, 2)).out.is_empty());
}

#[test]
fn autohostlist_adds_after_rst_failures() {
    let mut s = Strategy::default();
    let blobs = s.blobs.clone();
    let mut p = Profile::default();
    p.tcp.parse_add("443").unwrap();
    p.autohostlist = Some(AutoHostlist { file: "auto.txt".into(), fail_threshold: 2, ..AutoHostlist::default() });
    p.instances.push(inst("multisplit:pos=1", &blobs));
    s.profiles.push(p);
    let mut e = Engine::new(s, EngineConfig::default());
    let mut events = Vec::new();
    for round in 0..2u16 {
        let mut syn = tcp4(b"", TH_SYN, 999, 0);
        syn.tcp_mut().unwrap().sport = 40000 + round;
        e.process(&raw(&syn), out(true, 0));
        let mut sa = tcp4(b"", TH_SYN | TH_ACK, 1000, 5000);
        sa.tcp_mut().unwrap().sport = 40000 + round;
        reverse(&mut sa);
        e.process(&raw(&sa), out(false, 1));
        let mut ch = tcp4(GOOGLE, TH_ACK, 1000, 5001);
        ch.tcp_mut().unwrap().sport = 40000 + round;
        // not yet listed: no strategy applied
        assert_eq!(e.process(&raw(&ch), out(true, 2)).out, vec![Out::Reinject]);
        let mut rst = tcp4(b"", TH_RST | TH_ACK, 1000 + GOOGLE.len() as u32, 5001);
        rst.tcp_mut().unwrap().sport = 40000 + round;
        reverse(&mut rst);
        events.extend(e.process(&raw(&rst), out(false, 3)).events);
    }
    assert_eq!(events, vec![Event::AutoHostAdded { profile: 0, file: "auto.txt".into(), host: "www.google.com".into() }]);
    // third connection: strategy now applies
    let mut syn = tcp4(b"", TH_SYN, 999, 0);
    syn.tcp_mut().unwrap().sport = 41000;
    e.process(&raw(&syn), out(true, 10));
    let mut ch = tcp4(GOOGLE, TH_ACK, 1000, 5001);
    ch.tcp_mut().unwrap().sport = 41000;
    assert_eq!(sends(&e.process(&raw(&ch), out(true, 11)).out).len(), 2);
}

#[test]
fn autohostlist_retrans_sends_rst_to_client() {
    let mut s = Strategy::default();
    let blobs = s.blobs.clone();
    let mut p = Profile::default();
    p.tcp.parse_add("443").unwrap();
    p.autohostlist = Some(AutoHostlist { file: "a".into(), fail_threshold: 1, retrans_threshold: 2, ..AutoHostlist::default() });
    p.instances.push(inst("pass", &blobs));
    s.profiles.push(p);
    let mut e = Engine::new(s, EngineConfig::default());
    handshake(&mut e, 1460);
    let ch = raw(&tcp4(GOOGLE, TH_ACK, 1000, 5001));
    e.process(&ch, out(true, 2));
    let o = e.process(&ch, out(true, 3));
    assert!(o.events.is_empty());
    let o = e.process(&ch, out(true, 4));
    assert_eq!(o.events.len(), 1);
    let rst = o.out.iter().find_map(|x| match x {
        Out::Send { data, outbound: false, .. } => Some(Packet::parse(data).unwrap()),
        _ => None,
    });
    let rst = rst.expect("rst to client");
    assert_eq!(rst.tcp().unwrap().flags, TH_RST);
    assert_eq!(rst.tcp().unwrap().dport, 50000);
}

#[test]
fn modify_verdict_rebuilds_packet() {
    let mut e = Engine::new(strategy(&["pktmod:ip_ttl=3"]), EngineConfig::default());
    let o = e.process(&raw(&tcp4(b"x", TH_ACK, 1, 1)), out(true, 0)).out;
    let p = sends(&o);
    assert_eq!(p[0].ttl(), 3);
    assert!(crate::packet::l4_checksum_ok(match &o[0] {
        Out::Send { data, .. } => data,
        _ => unreachable!(),
    }));
}

#[test]
fn replay_all_helper() {
    let pk = vec![(raw(&tcp4(GOOGLE, TH_ACK, 1, 1)), out(true, 0))];
    let r = replay_all(strategy(&["multidisorder:pos=2"]), EngineConfig::default(), &pk);
    assert_eq!(r[0].len(), 2);
}

fn udp_quic(payload: &[u8]) -> Packet {
    let mut p = crate::packet::testpkt::udp4(payload);
    if let L4::Udp(u) = &mut p.l4 {
        u.dport = 443;
    }
    p
}

fn quic_strategy() -> Strategy {
    let mut s = Strategy::default();
    let blobs = s.blobs.clone();
    let mut p = Profile::default();
    p.udp.parse_add("443").unwrap();
    p.hostlist.add_csv("vk.com,google.com");
    p.instances.push(inst("fake:blob=fake_default_quic:repeats=2", &blobs));
    s.profiles.push(p);
    s
}

#[test]
fn quic_single_initial_matches_hostlist() {
    let init = include_bytes!("../../testdata/quic_initial_www_google_com.bin");
    let mut e = Engine::new(quic_strategy(), EngineConfig::default());
    let o = e.process(&raw(&udp_quic(init)), out(true, 0)).out;
    // 2 fakes + original
    assert_eq!(o.len(), 3);
    assert_eq!(o[2], Out::Reinject);
    let k = FlowKey::of(&udp_quic(init)).unwrap();
    assert_eq!(e.flows.get(&k).unwrap().hostname.as_deref(), Some("www.google.com"));
}

#[test]
fn quic_kyber_initial_reassembled_across_datagrams() {
    use crate::proto::quic::{crypto_frame, encrypt_initial};
    let rec = include_bytes!("../../testdata/tls_clienthello_vk_com_kyber.bin");
    let hs = &rec[5..];
    let dcid = [9u8; 8];
    // out of order inside the stream, as Chrome does
    let d1 = encrypt_initial(&dcid, 0, &crypto_frame(900, &hs[900..]));
    let d2 = encrypt_initial(&dcid, 1, &crypto_frame(0, &hs[..900]));
    let mut e = Engine::new(quic_strategy(), EngineConfig::default());
    let p1 = raw(&udp_quic(&d1));
    let p2 = raw(&udp_quic(&d2));
    assert!(e.process(&p1, out(true, 0)).out.is_empty());
    let o = e.process(&p2, out(true, 1)).out;
    let k = FlowKey::of(&udp_quic(&d1)).unwrap();
    assert_eq!(e.flows.get(&k).unwrap().hostname.as_deref(), Some("vk.com"));
    // fakes before the first held datagram, then both originals in order
    assert_eq!(o.len(), 4);
    assert!(matches!(&o[2], Out::Send { data, .. } if *data == p1));
    assert!(matches!(&o[3], Out::Send { data, .. } if *data == p2));
    // a later Initial (e.g. ACK only) is not held again
    assert!(!e.process(&p1, out(true, 2)).out.is_empty());
}

#[test]
fn quic_incomplete_released_on_timeout() {
    use crate::proto::quic::{crypto_frame, encrypt_initial};
    let rec = include_bytes!("../../testdata/tls_clienthello_vk_com_kyber.bin");
    let d1 = encrypt_initial(&[7u8; 8], 0, &crypto_frame(0, &rec[5..905]));
    let mut e = Engine::new(quic_strategy(), EngineConfig::default());
    let p1 = raw(&udp_quic(&d1));
    assert!(e.process(&p1, out(true, 0)).out.is_empty());
    let o = e.tick(5000).out;
    assert!(o.iter().any(|x| matches!(x, Out::Send { data, .. } if *data == p1)));
}

#[test]
fn held_packets_get_valid_checksums() {
    let mut e = Engine::new(strategy(&["pass"]), EngineConfig::default());
    handshake(&mut e, 1460);
    let mut b1 = raw(&tcp4(&KYBER[..1000], TH_ACK, 1000, 5001));
    // simulate checksum offload: TCP checksum not filled in yet
    b1[36] = 0;
    b1[37] = 0;
    assert!(e.process(&b1, out(true, 2)).out.is_empty());
    let o = e.process(&raw(&tcp4(&KYBER[1000..], TH_ACK, 2000, 5001)), out(true, 3)).out;
    let Out::Send { data, .. } = &o[0] else { panic!() };
    assert!(crate::packet::l4_checksum_ok(data));
}

fn quic_strategy_with(spec: &str) -> Strategy {
    let mut s = Strategy::default();
    let blobs = s.blobs.clone();
    let mut p = Profile::default();
    p.udp.parse_add("443").unwrap();
    p.instances.push(inst(spec, &blobs));
    s.profiles.push(p);
    s
}

/// Decrypt every generated datagram of `o` and return (dcid, ClientHello host, ClientHello).
fn decrypt_fakes(o: &[Out], real: &[u8]) -> (Vec<Vec<u8>>, Option<String>, Vec<u8>) {
    let mut asm = crate::proto::quic::CryptoAsm::default();
    let mut dcids = Vec::new();
    for p in sends(o) {
        if p.payload == real {
            continue;
        }
        assert_eq!(p.payload.len(), real.len().clamp(crate::proto::quic::INITIAL_DATAGRAM, 1452), "fakes match the real datagram size");
        assert!(crate::proto::quic::is_initial(&p.payload));
        dcids.push(crate::proto::quic::dcid(&p.payload).unwrap().to_vec());
        assert!(asm.add_datagram(&p.payload));
    }
    let ch = asm.client_hello().unwrap();
    (dcids, tls::extract_host_from_handshake(&ch, false), ch)
}

#[test]
fn quic_fake_from_tls_blob_is_a_protected_initial() {
    let init = include_bytes!("../../testdata/quic_initial_www_google_com.bin");
    let mut e = Engine::new(quic_strategy_with("fake:blob=fake_default_tls:tls_mod=rnd,sni=fake.example.org"), EngineConfig::default());
    let o = e.process(&raw(&udp_quic(init)), out(true, 0)).out;
    assert_eq!(o.last(), Some(&Out::Reinject));
    let (dcids, host, _) = decrypt_fakes(&o[..o.len() - 1], init);
    assert_eq!(host.as_deref(), Some("fake.example.org"));
    let real_dcid = crate::proto::quic::dcid(init).unwrap();
    assert!(dcids.iter().all(|d| d.as_slice() != real_dcid && d.len() == real_dcid.len()));
}

#[test]
fn quic_captured_initial_blob_is_sent_as_is() {
    // zapret2 style: the blob already is a QUIC Initial, it must not be wrapped again
    let init = include_bytes!("../../testdata/quic_initial_www_google_com.bin");
    let mut e = Engine::new(quic_strategy_with("fake:blob=fake_default_quic"), EngineConfig::default());
    let o = e.process(&raw(&udp_quic(init)), out(true, 0)).out;
    let p = sends(&o[..o.len() - 1]);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].payload, crate::blob::fake_default_quic());
}

#[test]
fn quic_clone_keeps_the_real_client_hello_but_the_name() {
    use crate::proto::quic::{crypto_frame, encrypt_initial};
    let hs = &KYBER[5..];
    let d1 = encrypt_initial(&[9u8; 8], 0, &crypto_frame(0, &hs[..900]));
    let d2 = encrypt_initial(&[9u8; 8], 1, &crypto_frame(900, &hs[900..]));
    let mut e = Engine::new(quic_strategy_with("fake:clone:tls_mod=sni=ya.ru"), EngineConfig::default());
    assert!(e.process(&raw(&udp_quic(&d1)), out(true, 0)).out.is_empty());
    let o = e.process(&raw(&udp_quic(&d2)), out(true, 1)).out;
    // fakes, then the two held originals
    let n = o.len() - 2;
    let (_, host, ch) = decrypt_fakes(&o[..n], &d1);
    assert_eq!(host.as_deref(), Some("ya.ru"));
    // same ClientHello apart from the 6-byte name ("vk.com" -> "ya.ru" is one byte shorter)
    assert_eq!(ch.len() + 1, hs.len());
    assert_eq!(ch[4..38], hs[4..38], "random and the rest of the hello are the real ones");
}

#[test]
fn tcp_clone_sends_the_real_hello_with_another_name() {
    let mut e = Engine::new(strategy(&["fake:clone:tls_mod=sni=www.example.com:tcp_md5"]), EngineConfig::default());
    handshake(&mut e, 1460);
    let o = e.process(&raw(&tcp4(GOOGLE, TH_ACK | TH_PUSH, 1000, 5001)), out(true, 2)).out;
    assert_eq!(o.last(), Some(&Out::Reinject));
    let fake: Vec<u8> = sends(&o[..o.len() - 1]).iter().flat_map(|p| p.payload.clone()).collect();
    assert_eq!(tls::extract_host(&fake, false).as_deref(), Some("www.example.com"));
    let delta = "www.example.com".len() as isize - "www.google.com".len() as isize;
    assert_eq!(fake.len() as isize, GOOGLE.len() as isize + delta);
    // record type and version, then client version and random: the real ones
    assert_eq!(fake[..3], GOOGLE[..3]);
    assert_eq!(fake[9..43], GOOGLE[9..43]);
}

#[test]
fn clone_needs_a_name_change() {
    let b = crate::blob::BlobStore::default();
    assert!(parse_desync("fake:clone", &b).is_err());
    assert!(parse_desync("fake:clone:tls_mod=rnd", &b).is_err());
    assert!(parse_desync("fake:clone:blob=fake_default_tls:tls_mod=rndsni", &b).is_err());
    assert!(parse_desync("fake:clone:tls_mod=rndsni", &b).is_ok());
    assert!(parse_desync("tls_client_hello_clone", &b).unwrap_err().contains("fake:clone"));
}

#[test]
fn rstguard_drops_resets_from_another_distance() {
    let mut s = strategy(&["rstguard"]);
    s.profiles[0].instances[0].in_range = Range::ALWAYS;
    let mut e = Engine::new(s, EngineConfig::default());
    handshake(&mut e, 1460); // SYN,ACK arrives with TTL 52
    let rst = |ttl: u8| {
        let mut p = tcp4(b"", crate::packet::TH_RST | TH_ACK, 5001, 1001);
        reverse(&mut p);
        if let L3::V4(h) = &mut p.l3 {
            h.ttl = ttl;
        }
        raw(&p)
    };
    assert!(e.process(&rst(61), out(false, 2)).out.is_empty(), "a reset 9 hops off is injected: dropped");
    assert_eq!(e.process(&rst(50), out(false, 3)).out, vec![Out::Reinject], "2 hops off is within ttl_delta=2");
    assert_eq!(e.process(&rst(52), out(false, 4)).out, vec![Out::Reinject]);
}
