//! Header fooling and packet emission helpers (zapret2 apply_fooling,
//! apply_ip_id, rawsend_dissect_ipfrag, rawsend_dissect_segmented,
//! rawsend_payload_segmented).

use super::dissect::Dissect;
use super::opts::{Fooling, IpIdMode, IpIdOpts, SendOpts};
use crate::packet::{BuildOpts, Ipv6ExtHdr, L3, L4, Packet, TCP_KIND_MD5, TCP_KIND_NOOP, TCP_KIND_TS, TcpOpt};

fn autottl(d: &mut Dissect, at: &super::opts::AutoTtl) -> Option<u8> {
    let inst = d.instance;
    let track = d.track.as_deref_mut()?;
    let incoming = track.incoming_ttl?;
    if let Some(Some(v)) = track.autottl_cache.get(&inst) {
        return Some(*v);
    }
    let v = at.eval(incoming);
    if v.is_some() {
        track.autottl_cache.insert(inst, v);
    }
    v
}

/// Apply L3/L4 header modifications to `pkt`.
pub fn apply_fooling(d: &mut Dissect, pkt: &mut Packet, f: &Fooling) {
    if let L4::Tcp(t) = &mut pkt.l4 {
        if let Some(v) = f.tcp_seq {
            t.seq = t.seq.wrapping_add(v as u32);
        }
        if let Some(v) = f.tcp_ack {
            t.ack = t.ack.wrapping_add(v as u32);
        }
        t.flags &= !f.tcp_flags_unset;
        t.flags |= f.tcp_flags_set;
        if f.tcp_nop_del {
            t.options.retain(|o| o.kind != TCP_KIND_NOOP);
        }
        if let Some(v) = f.tcp_ts {
            if let Some(i) = t.find_option(TCP_KIND_TS).filter(|&i| t.options[i].data.len() == 8) {
                let o = &mut t.options[i].data;
                let ts = u32::from_be_bytes([o[0], o[1], o[2], o[3]]).wrapping_add(v as u32);
                o[..4].copy_from_slice(&ts.to_be_bytes());
            }
        }
        if let Some(md5) = &f.tcp_md5 {
            if t.find_option(TCP_KIND_MD5).is_none() {
                let data = md5.clone().unwrap_or_else(|| d.rng.bytes(16));
                t.options.push(TcpOpt { kind: TCP_KIND_MD5, data });
            }
        }
        if f.tcp_ts_up {
            if let Some(i) = t.find_option(TCP_KIND_TS).filter(|&i| i > 0) {
                let o = t.options.remove(i);
                t.options.insert(0, o);
            }
        }
    }
    let ttl_v4 = f.ip_autottl.as_ref().and_then(|a| autottl(d, a)).or(f.ip_ttl);
    let ttl_v6 = f.ip6_autottl.as_ref().and_then(|a| autottl(d, a)).or(f.ip6_ttl);
    match &mut pkt.l3 {
        L3::V4(h) => {
            if let Some(t) = ttl_v4 {
                h.ttl = t;
            }
        }
        L3::V6(h) => {
            let mut front = 0;
            for e in &f.ip6_ext {
                let data = match &e.data {
                    Some(x) => x.clone(),
                    None if e.kind == crate::packet::IPPROTO_AH => {
                        let mut v = vec![0, 0];
                        v.extend(d.rng.bytes(4));
                        v
                    }
                    None => vec![0; 6],
                };
                let hdr = Ipv6ExtHdr { kind: e.kind, data };
                if e.front {
                    h.exthdrs.insert(front, hdr);
                    front += 1;
                } else {
                    h.exthdrs.push(hdr);
                }
            }
            if let Some(t) = ttl_v6 {
                h.hlim = t;
            }
        }
    }
}

/// Apply the ip_id policy (IPv4 only).
pub fn apply_ip_id(d: &mut Dissect, pkt: &mut Packet, o: &IpIdOpts, def: IpIdMode) {
    let L3::V4(h) = &mut pkt.l3 else { return };
    match o.mode.unwrap_or(def) {
        IpIdMode::Seq => {
            if o.conn && d.track.is_some() {
                let t = d.track.as_deref_mut().unwrap();
                h.id = t.ip_id.unwrap_or(h.id);
                t.ip_id = Some(h.id.wrapping_add(1));
            } else {
                h.id = d.ip_id.unwrap_or(h.id);
                d.ip_id = Some(h.id.wrapping_add(1));
            }
        }
        IpIdMode::Zero => h.id = 0,
        IpIdMode::Rnd => h.id = d.rng.range(1, 0xffff) as u16,
        IpIdMode::None => {}
    }
}

/// Serialise and emit one packet, optionally as two IP fragments. Returns false on build failure.
pub fn send_ipfrag(d: &mut Dissect, pkt: &Packet, o: &SendOpts) -> bool {
    let bo = BuildOpts { badsum_xor: o.badsum.then(|| d.rng.range(1, 0xffff) as u16), keepsum: o.keepsum };
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(2);
    let mut fragmented = false;
    if let Some(fr) = &o.ipfrag {
        let pos = match pkt.l4 {
            L4::Tcp(_) => fr.pos_tcp,
            L4::Udp(_) => fr.pos_udp,
            L4::Other => fr.pos_other,
        };
        let ident = d.rng.next_u64() as u32;
        match pkt.build_ipfrag2(&bo, pos, ident, fr.next) {
            Ok(Some([a, b])) => {
                if fr.disorder {
                    out.push(b);
                    out.push(a);
                } else {
                    out.push(a);
                    out.push(b);
                }
                fragmented = true;
            }
            Ok(None) => d.dlog(|| "ipfrag: position exceeds packet length, sending unfragmented".into()),
            Err(e) => {
                d.dlog(|| format!("ipfrag: {e}"));
                return false;
            }
        }
    }
    if !fragmented {
        match pkt.build(&bo) {
            Ok(b) => out.push(b),
            Err(e) => {
                d.dlog(|| format!("build failed: {e}"));
                return false;
            }
        }
    }
    let outgoing = d.outgoing;
    for _ in 0..o.repeats.max(1) {
        for b in &out {
            d.emit(b.clone(), outgoing);
        }
    }
    true
}

/// Apply fooling to a copy, split by MSS and emit (rawsend_dissect_segmented).
pub fn send_segmented(d: &mut Dissect, pkt: &Packet, o: &SendOpts) -> bool {
    let mut p = pkt.clone();
    apply_fooling(d, &mut p, &o.fooling);
    if matches!(p.l4, L4::Tcp(_)) {
        let extra = p.extra_len();
        if extra >= d.tcp_mss {
            return false;
        }
        let max_data = d.tcp_mss - extra;
        if p.payload.len() > max_data {
            let payload = std::mem::take(&mut p.payload);
            for chunk in payload.chunks(max_data) {
                p.payload = chunk.to_vec();
                apply_ip_id(d, &mut p, &o.ipid, IpIdMode::Seq);
                if !send_ipfrag(d, &p, o) {
                    return false;
                }
                if let L4::Tcp(t) = &mut p.l4 {
                    t.seq = t.seq.wrapping_add(chunk.len() as u32);
                }
            }
            return true;
        }
    }
    apply_ip_id(d, &mut p, &o.ipid, IpIdMode::Seq);
    send_ipfrag(d, &p, o)
}

/// Send `payload` using the current packet's headers with seq shifted by `seq_off`.
pub fn send_payload_segmented(d: &mut Dissect, payload: &[u8], seq_off: i64, o: &SendOpts) -> bool {
    let mut p = d.pkt.clone();
    p.payload = payload.to_vec();
    if let L4::Tcp(t) = &mut p.l4 {
        t.seq = t.seq.wrapping_add(seq_off as u32);
    }
    send_segmented(d, &p, o)
}

/// zapret2 pattern(pat, offset, len): `len` bytes of `pat` repeated, starting at 0-based `offset`.
pub fn pattern(pat: &[u8], offset: usize, len: usize) -> Vec<u8> {
    if pat.is_empty() {
        return vec![0; len];
    }
    (0..len).map(|i| pat[(offset + i) % pat.len()]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::BlobStore;
    use crate::packet::testpkt::tcp4;
    use crate::packet::{TH_ACK, TH_PUSH};
    use crate::proto::L7Payload;
    use crate::rng::Rng;
    use crate::strategy::args::Args;
    use crate::strategy::dissect::TrackState;

    #[test]
    fn pattern_offsets() {
        assert_eq!(pattern(b"abc", 0, 5), b"abcab");
        assert_eq!(pattern(b"abc", 2, 4), b"cabc");
        assert_eq!(pattern(b"", 0, 2), vec![0, 0]);
    }

    #[test]
    fn segmentation_by_mss() {
        let blobs = BlobStore::default();
        let mut rng = Rng::new(1);
        let mut d = Dissect::new(tcp4(&[1u8; 3000], TH_ACK | TH_PUSH, 1000, 1), true, L7Payload::Unknown, &blobs, &mut rng);
        d.tcp_mss = 1000;
        let o = SendOpts::default();
        let pl = d.pkt.payload.clone();
        assert!(send_payload_segmented(&mut d, &pl, 0, &o));
        assert_eq!(d.emitted.len(), 3);
        let seqs: Vec<u32> = d.emitted.iter().map(|e| Packet::parse(&e.data).unwrap().tcp().unwrap().seq).collect();
        assert_eq!(seqs, vec![1000, 2000, 3000]);
        // ip_id=seq increments per segment
        let ids: Vec<u16> = d.emitted.iter().map(|e| u16::from_be_bytes([e.data[4], e.data[5]])).collect();
        assert_eq!(ids, vec![0x1234, 0x1235, 0x1236]);
    }

    #[test]
    fn fooling_applies() {
        let blobs = BlobStore::default();
        let mut rng = Rng::new(1);
        let mut track = TrackState { incoming_ttl: Some(54), ..TrackState::default() };
        let mut d = Dissect::new(tcp4(b"x", TH_ACK | TH_PUSH, 1000, 5), true, L7Payload::Unknown, &blobs, &mut rng);
        d.track = Some(&mut track);
        let a = Args::parse("ip_autottl=-1,3-20:tcp_md5:tcp_seq=-100:tcp_flags_unset=ack").unwrap();
        let f = Fooling::parse(&a, &blobs).unwrap();
        let mut p = d.pkt.clone();
        apply_fooling(&mut d, &mut p, &f);
        assert_eq!(p.ttl(), 9);
        let t = p.tcp().unwrap();
        assert_eq!(t.seq, 900);
        assert_eq!(t.flags & TH_ACK, 0);
        assert_eq!(t.options.last().unwrap().kind, TCP_KIND_MD5);
        assert_eq!(track.autottl_cache.get(&0), Some(&Some(9)));
    }

    #[test]
    fn repeats_and_ipfrag() {
        let blobs = BlobStore::default();
        let mut rng = Rng::new(1);
        let mut d = Dissect::new(tcp4(&[0u8; 100], TH_ACK, 1, 1), true, L7Payload::Unknown, &blobs, &mut rng);
        let o = SendOpts::parse(&Args::parse("repeats=2:ipfrag:ipfrag_disorder").unwrap(), &blobs).unwrap();
        let p = d.pkt.clone();
        assert!(send_ipfrag(&mut d, &p, &o));
        assert_eq!(d.emitted.len(), 4);
        // disorder: second fragment (offset != 0) first
        let first = Packet::parse(&d.emitted[0].data).unwrap();
        if let L3::V4(h) = first.l3 {
            assert_ne!(h.frag & crate::packet::IP_OFFMASK, 0);
        }
    }
}
