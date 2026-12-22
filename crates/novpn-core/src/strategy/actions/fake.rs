use super::{blob_arg, cutoff_opposite};
use crate::blob::BlobStore;
use crate::filter::PayloadSet;
use crate::proto::L7Payload;
use crate::proto::quic;
use crate::proto::tls::{self, TlsMod};
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};
use crate::strategy::opts::{Dir, SendOpts, payload_arg};
use crate::strategy::send::{apply_fooling, send_ipfrag, send_payload_segmented};

/// Where the fake ClientHello comes from.
#[derive(Debug)]
enum FakeSrc {
    Blob(Vec<u8>),
    /// NO_VPN extension `clone`: the connection's own ClientHello, changed by
    /// tls_mod, so the fake has the browser's exact fingerprint (zapret2's
    /// tls_client_hello_clone, done inside the action).
    Clone,
    /// `optional` blob that is not defined: the action does nothing.
    Off,
}

/// Direct fake: send a separate packet (group) with fake payload. No verdict.
///
/// For a QUIC Initial, a fake that is a TLS ClientHello is sent as real,
/// protected QUIC Initial datagrams (fresh random connection ids, the
/// connection's QUIC version), so a DPI that decrypts Initials reads it.
#[derive(Debug)]
pub struct Fake {
    dir: Dir,
    payload: PayloadSet,
    src: FakeSrc,
    tls_mod: Option<TlsMod>,
    opts: SendOpts,
}

impl Fake {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<Fake, String> {
        a.check_known("fake", &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, &["blob", "optional", "tls_mod", "clone"]])?;
        let tls_mod = a.get("tls_mod").map(TlsMod::parse).transpose()?;
        let src = if a.has("clone") {
            if a.get("blob").is_some() {
                return Err("fake：clone 用连接自己的 ClientHello 做伪造包，不能再指定 blob".into());
            }
            if !tls_mod.as_ref().is_some_and(|m| m.rndsni || m.sni.is_some()) {
                return Err("fake：clone 必须配合 tls_mod=sni=域名 或 tls_mod=rndsni，否则伪造包和真实的一模一样".into());
            }
            FakeSrc::Clone
        } else {
            match blob_arg(a, "blob", blobs)?.ok_or("fake：必须指定 blob 参数（或用 clone）")? {
                Some(b) => FakeSrc::Blob(b),
                None => FakeSrc::Off,
            }
        };
        if let (Some(m), FakeSrc::Blob(b)) = (&tls_mod, &src) {
            if !m.is_empty() && !tls::is_client_hello(b, false) {
                return Err("fake：使用 tls_mod 时，blob 必须是有效的 TLS ClientHello".into());
            }
        }
        Ok(Fake { dir: Dir::parse(a, Dir::Out)?, payload: payload_arg(a, PayloadSet::KNOWN)?, src, tls_mod, opts: SendOpts::parse(a, blobs)? })
    }
}

/// The connection's real ClientHello as a complete TLS record, if this packet
/// (or its reassembly) carries one. QUIC gives a bare handshake message, which
/// is wrapped in a record header so tls_mod can work on it.
fn real_client_hello(d: &Dissect) -> Option<Vec<u8>> {
    if d.pkt.tcp().is_some() {
        let data = d.data();
        return tls::is_client_hello(data, false).then(|| data[..tls::record_len(data)].to_vec());
    }
    if d.l7payload != L7Payload::QuicInitial {
        return None;
    }
    let hs = match d.reasm {
        Some(r) => r.to_vec(),
        None => {
            let mut a = quic::CryptoAsm::default();
            a.add_datagram(&d.pkt.payload);
            a.client_hello()?
        }
    };
    Some(tls::wrap_handshake(&hs))
}

/// Protect a fake ClientHello record as client Initial datagrams shaped like
/// the real one: same QUIC version, connection id lengths and datagram size,
/// fresh random ids.
fn quic_fake_datagrams(d: &mut Dissect, record: &[u8]) -> Option<Vec<Vec<u8>>> {
    let real = &d.pkt.payload;
    let ver = quic::version(real);
    let (dl, sl) = quic::cid_lens(real).unwrap_or((8, 0));
    let dcid = d.rng.bytes(dl.max(8));
    let scid = d.rng.bytes(sl);
    quic::build_initials(ver, &dcid, &scid, record.get(5..)?, real.len())
}

impl DesyncAction for Fake {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        cutoff_opposite(d, self.dir);
        if matches!(self.src, FakeSrc::Off) {
            return Verdict::Pass;
        }
        if !((d.pkt.tcp().is_some() || d.pkt.udp().is_some()) && self.dir.check(d.outgoing) && self.payload.matches(d.l7payload)) {
            return Verdict::Pass;
        }
        if !d.replay_first() {
            d.dlog(|| "fake：重组后的其余分段不再处理".into());
            return Verdict::Pass;
        }
        let real = real_client_hello(d);
        let mut fake = match &self.src {
            FakeSrc::Blob(b) => b.clone(),
            FakeSrc::Clone => match &real {
                Some(r) => r.clone(),
                None => {
                    d.dlog(|| "fake：本报文不含完整的 ClientHello（比如握手后面只带 ACK 的 Initial），clone 无从复制，跳过".into());
                    return Verdict::Pass;
                }
            },
            FakeSrc::Off => unreachable!(),
        };
        if let Some(m) = self.tls_mod.as_ref().filter(|m| !m.is_empty()) {
            match tls::apply_mod(m, &fake, real.as_deref(), d.rng) {
                Ok(t) => fake = t,
                Err(e) => {
                    if matches!(self.src, FakeSrc::Clone) {
                        d.dlog(|| format!("fake：clone 的 tls_mod 失败（{e}），不发送"));
                        return Verdict::Pass;
                    }
                    d.dlog(|| format!("fake：tls_mod 失败：{e}"));
                }
            }
        }
        if d.l7payload == L7Payload::QuicInitial && d.pkt.udp().is_some() && tls::is_client_hello(&fake, false) {
            match quic_fake_datagrams(d, &fake) {
                Some(dgs) => {
                    d.dlog(|| format!("fake：把 {} 字节的伪造 ClientHello 加密成 {} 个 QUIC Initial 数据报", fake.len() - 5, dgs.len()));
                    for dg in dgs {
                        send_payload_segmented(d, &dg, 0, &self.opts);
                    }
                    return Verdict::Pass;
                }
                None => d.dlog(|| "fake：不认识这个 QUIC 版本，无法加密伪造的 Initial，按原样发送".into()),
            }
        }
        d.dlog(|| format!("fake：发送 {} 字节的伪造数据", fake.len()));
        send_payload_segmented(d, &fake, 0, &self.opts);
        Verdict::Pass
    }
}

/// Put a payload into the TCP SYN and send it instead of the original.
#[derive(Debug)]
pub struct SynData {
    blob: Vec<u8>,
    tls_mod: Option<TlsMod>,
    opts: SendOpts,
}

impl SynData {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<SynData, String> {
        a.check_known("syndata", &[FOOLING, IPFRAG, RECONSTRUCT, RAWSEND, &["blob", "tls_mod", "optional"]])?;
        let blob = match blob_arg(a, "blob", blobs)? {
            Some(Some(b)) => b,
            _ => vec![0u8; 16],
        };
        Ok(SynData { blob, tls_mod: a.get("tls_mod").map(TlsMod::parse).transpose()?, opts: SendOpts::parse(a, blobs)? })
    }
}

impl DesyncAction for SynData {
    fn name(&self) -> &'static str {
        "syndata"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        let Some(t) = d.pkt.tcp() else {
            d.cutoff_self();
            return Verdict::Pass;
        };
        if !t.is_syn() {
            d.cutoff_self();
            return Verdict::Pass;
        }
        let mut p = d.pkt.clone();
        p.payload = self.blob.clone();
        apply_fooling(d, &mut p, &self.opts.fooling);
        if let Some(m) = self.tls_mod.as_ref().filter(|m| !m.is_empty()) {
            match tls::apply_mod(m, &p.payload, None, d.rng) {
                Ok(x) => p.payload = x,
                Err(e) => d.dlog(|| format!("syndata：tls_mod 失败：{e}")),
            }
        }
        if send_ipfrag(d, &p, &self.opts) { Verdict::Drop } else { Verdict::Pass }
    }
}
