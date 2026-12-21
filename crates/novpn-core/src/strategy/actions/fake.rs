use super::{blob_arg, cutoff_opposite};
use crate::blob::BlobStore;
use crate::filter::PayloadSet;
use crate::proto::tls::{self, TlsMod};
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};
use crate::strategy::opts::{Dir, SendOpts, payload_arg};
use crate::strategy::send::{apply_fooling, send_ipfrag, send_payload_segmented};

/// Direct fake: send a separate packet (group) with fake payload. No verdict.
#[derive(Debug)]
pub struct Fake {
    dir: Dir,
    payload: PayloadSet,
    /// None = optional blob missing: action disabled.
    blob: Option<Vec<u8>>,
    tls_mod: Option<TlsMod>,
    opts: SendOpts,
}

impl Fake {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<Fake, String> {
        a.check_known("fake", &[DIR, PAYLOAD, FOOLING, IPID, IPFRAG, RECONSTRUCT, RAWSEND, &["blob", "optional", "tls_mod"]])?;
        let blob = blob_arg(a, "blob", blobs)?.ok_or("fake: 'blob' argument required")?;
        let tls_mod = a.get("tls_mod").map(TlsMod::parse).transpose()?;
        if let (Some(m), Some(b)) = (&tls_mod, &blob) {
            if !m.is_empty() && !tls::is_client_hello(b, false) {
                return Err("fake: tls_mod requires the blob to be a valid TLS ClientHello".into());
            }
        }
        Ok(Fake { dir: Dir::parse(a, Dir::Out)?, payload: payload_arg(a, PayloadSet::KNOWN)?, blob, tls_mod, opts: SendOpts::parse(a, blobs)? })
    }
}

impl DesyncAction for Fake {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        cutoff_opposite(d, self.dir);
        let Some(blob) = &self.blob else { return Verdict::Pass };
        if (d.pkt.tcp().is_some() || d.pkt.udp().is_some()) && self.dir.check(d.outgoing) && self.payload.matches(d.l7payload) {
            if d.replay_first() {
                let mut fake = blob.clone();
                if let Some(m) = self.tls_mod.as_ref().filter(|m| !m.is_empty()) {
                    let real = if d.pkt.tcp().is_some() { Some(d.data().to_vec()) } else { d.reasm.map(<[u8]>::to_vec) };
                    if let Some(real) = real {
                        match tls::apply_mod(m, &fake, Some(&real), d.rng) {
                            Ok(t) => fake = t,
                            Err(e) => d.dlog(|| format!("fake: tls_mod failed: {e}")),
                        }
                    }
                }
                d.dlog(|| format!("fake: sending {} bytes", fake.len()));
                send_payload_segmented(d, &fake, 0, &self.opts);
            } else {
                d.dlog(|| "fake: not acting on further replay pieces".into());
            }
        }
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
                Err(e) => d.dlog(|| format!("syndata: tls_mod failed: {e}")),
            }
        }
        if send_ipfrag(d, &p, &self.opts) { Verdict::Drop } else { Verdict::Pass }
    }
}
