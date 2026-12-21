use crate::blob::BlobStore;
use crate::packet::testpkt::{tcp4, udp4};
use crate::packet::{Packet, TCP_KIND_SCALE, TH_ACK, TH_PUSH, TH_RST, TH_SYN, TcpOpt};
use crate::proto::{self, L7Payload};
use crate::rng::Rng;
use crate::strategy::dissect::{Dissect, ReplayInfo, TrackState, Verdict};
use crate::strategy::parse_desync;

const GOOGLE: &[u8] = include_bytes!("../../../testdata/tls_clienthello_www_google_com.bin");
const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n";

struct Out {
    v: Verdict,
    pkts: Vec<Packet>,
    pkt: Packet,
}

fn run_with(spec: &str, pkt: Packet, setup: impl FnOnce(&mut Dissect)) -> Out {
    let blobs = BlobStore::default();
    let act = parse_desync(spec, &blobs).unwrap();
    let mut rng = Rng::new(3);
    let l7 = if pkt.tcp().is_some() { proto::detect_tcp(&pkt.payload) } else { proto::detect_udp(&pkt.payload) };
    let mut d = Dissect::new(pkt, true, l7, &blobs, &mut rng);
    setup(&mut d);
    let v = act.apply(&mut d);
    let pkts = d.emitted.iter().map(|e| Packet::parse(&e.data).unwrap()).collect();
    Out { v, pkts, pkt: d.pkt }
}

fn run(spec: &str, pkt: Packet) -> Out {
    run_with(spec, pkt, |_| {})
}

fn seq_len(p: &Packet) -> (u32, usize) {
    (p.tcp().unwrap().seq, p.payload.len())
}

#[test]
fn multisplit_basic() {
    let o = run("multisplit:pos=1,midsld", tcp4(GOOGLE, TH_ACK | TH_PUSH, 1000, 1));
    assert_eq!(o.v, Verdict::Drop);
    let mid = GOOGLE.windows(14).position(|w| w == b"www.google.com").unwrap() + 4 + 3;
    let s: Vec<(u32, usize)> = o.pkts.iter().map(seq_len).collect();
    assert_eq!(s, vec![(1000, 1), (1001, mid - 1), (1000 + mid as u32, GOOGLE.len() - mid)]);
    let mut joined = Vec::new();
    for p in &o.pkts {
        joined.extend_from_slice(&p.payload);
    }
    assert_eq!(joined, GOOGLE);
}

#[test]
fn multisplit_seqovl_and_nodrop() {
    let o = run("multisplit:pos=10:seqovl=5:seqovl_pattern=0xAB:nodrop", tcp4(GOOGLE, TH_ACK, 1000, 1));
    assert_eq!(o.v, Verdict::Pass);
    assert_eq!(seq_len(&o.pkts[0]), (995, 15));
    assert_eq!(&o.pkts[0].payload[..5], &[0xab; 5]);
    assert_eq!(&o.pkts[0].payload[5..], &GOOGLE[..10]);
}

#[test]
fn multisplit_ignores_unknown_payload_by_default() {
    let o = run("multisplit:pos=2", tcp4(b"random bytes here", TH_ACK, 1, 1));
    assert_eq!(o.v, Verdict::Pass);
    assert!(o.pkts.is_empty());
    let o = run("multisplit:pos=2:payload=all", tcp4(b"random bytes here", TH_ACK, 1, 1));
    assert_eq!(o.v, Verdict::Drop);
    assert_eq!(o.pkts.len(), 2);
}

#[test]
fn multidisorder_order_and_seqovl() {
    let o = run("multidisorder:pos=5,10:seqovl=3", tcp4(GOOGLE, TH_ACK, 1000, 1));
    assert_eq!(o.v, Verdict::Drop);
    let s: Vec<(u32, usize)> = o.pkts.iter().map(seq_len).collect();
    // reverse order; part 2 ([5,10)) gets 3 bytes of overlap: seq 1005-3
    assert_eq!(s, vec![(1010, GOOGLE.len() - 10), (1002, 8), (1000, 5)]);
    // seqovl not less than first pos -> cancelled
    let o = run("multidisorder:pos=5,10:seqovl=5", tcp4(GOOGLE, TH_ACK, 1000, 1));
    assert_eq!(seq_len(&o.pkts[1]), (1005, 5));
}

#[test]
fn fakedsplit_sequence() {
    let o = run("fakedsplit:pos=7:tcp_md5:badsum:pattern=0x11", tcp4(GOOGLE, TH_ACK, 1000, 1));
    assert_eq!(o.v, Verdict::Drop);
    assert_eq!(o.pkts.len(), 6);
    let s: Vec<(u32, usize)> = o.pkts.iter().map(seq_len).collect();
    let rest = GOOGLE.len() - 7;
    assert_eq!(s, vec![(1000, 7), (1000, 7), (1000, 7), (1007, rest), (1007, rest), (1007, rest)]);
    // fakes carry pattern and md5, originals real data and no md5
    assert!(o.pkts[0].payload.iter().all(|&b| b == 0x11));
    assert!(o.pkts[0].tcp().unwrap().find_option(crate::packet::TCP_KIND_MD5).is_some());
    assert_eq!(o.pkts[1].payload, &GOOGLE[..7]);
    assert!(o.pkts[1].tcp().unwrap().options.is_empty());
    assert_eq!(o.pkts[4].payload, &GOOGLE[7..]);
}

#[test]
fn fakeddisorder_sequence() {
    let o = run("fakeddisorder:pos=7:nofake2:nofake4:seqovl=3", tcp4(GOOGLE, TH_ACK, 1000, 1));
    let s: Vec<(u32, usize)> = o.pkts.iter().map(seq_len).collect();
    let rest = GOOGLE.len() - 7;
    assert_eq!(s, vec![(1007, rest), (1004, rest + 3), (1000, 7), (1000, 7)]);
}

#[test]
fn hostfakesplit_sequence() {
    let o = run("hostfakesplit:host=example.net:midhost=midsld", tcp4(HTTP, TH_ACK, 1000, 1));
    assert_eq!(o.v, Verdict::Drop);
    let host = HTTP.windows(15).position(|w| w == b"www.example.com").unwrap();
    let s: Vec<(u32, usize)> = o.pkts.iter().map(seq_len).collect();
    let mid = host + 7;
    assert_eq!(
        s,
        vec![
            (1000, host),
            (1000 + host as u32, 15),
            (1000 + host as u32, mid - host),
            (1000 + mid as u32, host + 15 - mid),
            (1000 + host as u32, 15),
            (1000 + host as u32 + 15, HTTP.len() - host - 15),
        ]
    );
    let fake = &o.pkts[1].payload;
    assert!(fake.ends_with(b".example.net"));
    assert_eq!(fake, &o.pkts[4].payload);
}

#[test]
fn tcpseg_range() {
    let o = run("tcpseg:pos=0,-1:seqovl=10", tcp4(GOOGLE, TH_ACK, 1000, 1));
    assert_eq!(o.v, Verdict::Pass);
    assert_eq!(seq_len(&o.pkts[0]), (990, GOOGLE.len() + 10));
}

#[test]
fn fake_with_tls_mod_and_ttl() {
    let o = run("fake:blob=fake_default_tls:ip_ttl=3:tls_mod=rnd,dupsid,sni=foo.bar:repeats=2", tcp4(GOOGLE, TH_ACK, 1000, 1));
    assert_eq!(o.v, Verdict::Pass);
    assert_eq!(o.pkts.len(), 2);
    assert_eq!(o.pkts[0].ttl(), 3);
    assert_eq!(o.pkts[0].tcp().unwrap().seq, 1000);
    assert_eq!(proto::tls::extract_host(&o.pkts[0].payload, false).as_deref(), Some("foo.bar"));
    // missing blob is a build error unless optional
    let blobs = BlobStore::default();
    assert!(parse_desync("fake:blob=nope", &blobs).is_err());
    assert!(parse_desync("fake:blob=nope:optional", &blobs).is_ok());
    assert!(parse_desync("fake", &blobs).is_err());
    assert!(parse_desync("fake:blob=fake_default_http:tls_mod=rnd", &blobs).is_err());
}

#[test]
fn fake_udp_quic() {
    let quic = include_bytes!("../../../testdata/quic_initial_www_google_com.bin");
    let o = run("fake:blob=fake_default_quic:repeats=3", udp4(quic));
    assert_eq!(o.pkts.len(), 3);
    assert_eq!(o.pkts[0].payload.len(), 620);
}

#[test]
fn replay_semantics() {
    // first piece: whole reassembly is split and sent; later pieces dropped
    let full = GOOGLE.to_vec();
    let mut track = TrackState::default();
    let blobs = BlobStore::default();
    let act = parse_desync("multisplit:pos=1", &blobs).unwrap();
    let mut rng = Rng::new(1);
    let p1 = tcp4(&GOOGLE[..300], TH_ACK, 1000, 1);
    let v1 = {
        let mut d = Dissect::new(p1, true, L7Payload::TlsClientHello, &blobs, &mut rng);
        d.reasm = Some(&full);
        d.replay = Some(ReplayInfo { piece: 1, count: 2 });
        d.track = Some(&mut track);
        let v = act.apply(&mut d);
        assert_eq!(d.emitted.len(), 2);
        assert_eq!(Packet::parse(&d.emitted[1].data).unwrap().payload.len(), GOOGLE.len() - 1);
        v
    };
    assert_eq!(v1, Verdict::Drop);
    let p2 = tcp4(&GOOGLE[300..], TH_ACK, 1300, 1);
    let mut d = Dissect::new(p2, true, L7Payload::TlsClientHello, &blobs, &mut rng);
    d.reasm = Some(&full);
    d.replay = Some(ReplayInfo { piece: 2, count: 2 });
    d.track = Some(&mut track);
    assert_eq!(act.apply(&mut d), Verdict::Drop);
    assert!(d.emitted.is_empty());
    drop(d);
    assert!(track.replay_drop.is_empty());
}

#[test]
fn drop_pktmod_rst() {
    assert_eq!(run("drop", tcp4(b"", TH_ACK, 1, 1)).v, Verdict::Drop);
    assert_eq!(run("drop:payload=http_req", tcp4(b"", TH_ACK, 1, 1)).v, Verdict::Pass);
    let o = run("pktmod:ip_ttl=7:tcp_seq=5", tcp4(b"x", TH_ACK, 1, 1));
    assert_eq!(o.v, Verdict::Modify);
    assert_eq!(o.pkt.ttl(), 7);
    assert_eq!(o.pkt.tcp().unwrap().seq, 6);
    let o = run("rst:rstack:payload=all", tcp4(GOOGLE, TH_ACK, 1, 1));
    assert_eq!(o.pkts.len(), 1);
    assert_eq!(o.pkts[0].tcp().unwrap().flags, TH_RST | TH_ACK);
    assert!(o.pkts[0].payload.is_empty());
}

#[test]
fn syndata_on_syn_only() {
    let o = run("syndata:blob=0x0102", tcp4(b"", TH_SYN, 1, 0));
    assert_eq!(o.v, Verdict::Drop);
    assert_eq!(o.pkts[0].payload, vec![1, 2]);
    let o = run("syndata", tcp4(b"", TH_ACK, 1, 0));
    assert_eq!(o.v, Verdict::Pass);
    assert!(o.pkts.is_empty());
}

#[test]
fn wssize_until_data() {
    let mut syn = tcp4(b"", TH_SYN, 1, 0);
    syn.tcp_mut().unwrap().options.push(TcpOpt { kind: TCP_KIND_SCALE, data: vec![8] });
    let o = run("wssize:wsize=1:scale=6", syn);
    assert_eq!(o.v, Verdict::Modify);
    assert_eq!(o.pkt.tcp().unwrap().win, 1);
    assert_eq!(o.pkt.tcp().unwrap().scale(), Some(6));
    let blobs = BlobStore::default();
    let act = parse_desync("wssize:wsize=1", &blobs).unwrap();
    let mut rng = Rng::new(0);
    let mut d = Dissect::new(tcp4(GOOGLE, TH_ACK, 1, 1), true, L7Payload::TlsClientHello, &blobs, &mut rng);
    act.apply(&mut d);
    assert!(d.cutoff.outgoing);
}

#[test]
fn http_tampering() {
    let o = run("http_hostcase:spell=hoSt", tcp4(HTTP, TH_ACK, 1, 1));
    assert_eq!(o.v, Verdict::Modify);
    assert!(o.pkt.payload.windows(5).any(|w| w == b"hoSt:"));
    let o = run("http_domcase", tcp4(HTTP, TH_ACK, 1, 1));
    assert!(o.pkt.payload.windows(15).any(|w| w == b"WwW.ExAmPlE.CoM"));
    let o = run("http_methodeol", tcp4(HTTP, TH_ACK, 1, 1));
    assert!(o.pkt.payload.starts_with(b"\r\nGET /"));
    assert_eq!(o.pkt.payload.len(), HTTP.len());
    assert!(o.pkt.payload.windows(17).any(|w| w == b"User-Agent: curl/"));
    let o = run("http_unixeol", tcp4(HTTP, TH_ACK, 1, 1));
    assert_eq!(o.v, Verdict::Modify);
    assert_eq!(o.pkt.payload.len(), HTTP.len());
    assert!(!o.pkt.payload[..o.pkt.payload.len() - 4].windows(2).any(|w| w == b"\r\n"));
}

#[test]
fn unknown_and_unsupported_actions() {
    let blobs = BlobStore::default();
    assert!(parse_desync("nope", &blobs).unwrap_err().contains("unknown action"));
    assert!(parse_desync("luaexec:code=x", &blobs).unwrap_err().contains("not implemented"));
    assert!(parse_desync("multisplit:poss=1", &blobs).unwrap_err().contains("unknown argument"));
    assert!(parse_desync("fakedsplit:pos=1,2", &blobs).is_err());
}

#[test]
fn autottl_fake_uses_track() {
    let mut track = TrackState { incoming_ttl: Some(116), ..TrackState::default() };
    let blobs = BlobStore::default();
    let act = parse_desync("fake:blob=fake_default_tls:ip_autottl=-1,3-20", &blobs).unwrap();
    let mut rng = Rng::new(0);
    let mut d = Dissect::new(tcp4(GOOGLE, TH_ACK, 1, 1), true, L7Payload::TlsClientHello, &blobs, &mut rng);
    d.track = Some(&mut track);
    act.apply(&mut d);
    // 128 - 116 = 12 hops, delta -1 -> 11
    assert_eq!(Packet::parse(&d.emitted[0].data).unwrap().ttl(), 11);
    // without incoming ttl the ttl stays unchanged
    let o = run_with("fake:blob=fake_default_tls:ip_autottl=-1,3-20", tcp4(GOOGLE, TH_ACK, 1, 1), |_| {});
    assert_eq!(o.pkts[0].ttl(), 128);
}
