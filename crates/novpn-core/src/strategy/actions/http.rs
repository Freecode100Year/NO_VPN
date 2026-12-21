//! HTTP request tampering: hostcase, domcase, methodeol, unixeol.

use super::{cutoff_opposite, require_tcp};
use crate::proto::{L7Payload, http};
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};
use crate::strategy::opts::Dir;

fn prologue(d: &mut Dissect, dir: Dir) -> bool {
    if !require_tcp(d) {
        return false;
    }
    cutoff_opposite(d, dir);
    d.l7payload == L7Payload::HttpReq && dir.check(d.outgoing)
}

/// Header positions: (name start, name end, value start, line end without CRLF).
fn find_header(p: &[u8], name: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let mut i = p.iter().position(|&c| c == b'\n')? + 1;
    while i < p.len() {
        let line_end = p[i..].iter().position(|&c| c == b'\n').map_or(p.len(), |x| i + x);
        let mut le = line_end;
        if le > i && p[le - 1] == b'\r' {
            le -= 1;
        }
        if le == i {
            break; // end of headers
        }
        if let Some(c) = p[i..le].iter().position(|&c| c == b':') {
            if p[i..i + c].eq_ignore_ascii_case(name) {
                let mut vs = i + c + 1;
                while vs < le && (p[vs] == b' ' || p[vs] == b'\t') {
                    vs += 1;
                }
                return Some((i, i + c, vs, le));
            }
        }
        i = line_end + 1;
    }
    None
}

#[derive(Debug)]
pub struct HostCase {
    dir: Dir,
    spell: Vec<u8>,
}

impl HostCase {
    pub fn new(a: &Args) -> Result<HostCase, String> {
        a.check_known("http_hostcase", &[DIR, &["spell"]])?;
        let spell = a.get("spell").unwrap_or("host").as_bytes().to_vec();
        if spell.len() != 4 {
            return Err("http_hostcase: spell must be exactly 4 characters".into());
        }
        Ok(HostCase { dir: Dir::parse(a, Dir::Out)?, spell })
    }
}

impl DesyncAction for HostCase {
    fn name(&self) -> &'static str {
        "http_hostcase"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if !prologue(d, self.dir) {
            return Verdict::Pass;
        }
        match find_header(&d.pkt.payload, b"host") {
            Some((s, _, _, _)) => {
                d.pkt.payload[s..s + 4].copy_from_slice(&self.spell);
                Verdict::Modify
            }
            None => Verdict::Pass,
        }
    }
}

#[derive(Debug)]
pub struct DomCase {
    dir: Dir,
}

impl DomCase {
    pub fn new(a: &Args) -> Result<DomCase, String> {
        a.check_known("http_domcase", &[DIR])?;
        Ok(DomCase { dir: Dir::parse(a, Dir::Out)? })
    }
}

impl DesyncAction for DomCase {
    fn name(&self) -> &'static str {
        "http_domcase"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if !prologue(d, self.dir) {
            return Verdict::Pass;
        }
        let Some((o, l)) = http::host_location(&d.pkt.payload) else { return Verdict::Pass };
        for (i, c) in d.pkt.payload[o..o + l].iter_mut().enumerate() {
            *c = if i % 2 == 1 { c.to_ascii_lowercase() } else { c.to_ascii_uppercase() };
        }
        Verdict::Modify
    }
}

#[derive(Debug)]
pub struct MethodEol {
    dir: Dir,
}

impl MethodEol {
    pub fn new(a: &Args) -> Result<MethodEol, String> {
        a.check_known("http_methodeol", &[DIR])?;
        Ok(MethodEol { dir: Dir::parse(a, Dir::Out)? })
    }
}

impl DesyncAction for MethodEol {
    fn name(&self) -> &'static str {
        "http_methodeol"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if !prologue(d, self.dir) {
            return Verdict::Pass;
        }
        let Some((_, _, vs, le)) = find_header(&d.pkt.payload, b"user-agent") else { return Verdict::Pass };
        if le - vs < 2 {
            return Verdict::Pass;
        }
        let p = &d.pkt.payload;
        let mut n = Vec::with_capacity(p.len());
        n.extend_from_slice(b"\r\n");
        n.extend_from_slice(&p[..le - 2]);
        n.extend_from_slice(&p[le..]);
        d.pkt.payload = n;
        Verdict::Modify
    }
}

#[derive(Debug)]
pub struct UnixEol {
    dir: Dir,
}

impl UnixEol {
    pub fn new(a: &Args) -> Result<UnixEol, String> {
        a.check_known("http_unixeol", &[DIR])?;
        Ok(UnixEol { dir: Dir::parse(a, Dir::Out)? })
    }
}

impl DesyncAction for UnixEol {
    fn name(&self) -> &'static str {
        "http_unixeol"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if !prologue(d, self.dir) {
            return Verdict::Pass;
        }
        let p = d.pkt.payload.clone();
        let Some((_, _, _, ua_end)) = find_header(&p, b"user-agent") else { return Verdict::Pass };
        let Some(hdr_end) = p.windows(4).position(|w| w == b"\r\n\r\n").map(|x| x + 4) else { return Verdict::Pass };
        let mut out = Vec::with_capacity(p.len());
        let mut i = 0;
        let mut removed = 0;
        let mut ua_insert = None;
        while i < hdr_end {
            if i == ua_end {
                ua_insert = Some(out.len());
            }
            if p[i] == b'\r' && p.get(i + 1) == Some(&b'\n') {
                removed += 1;
                i += 1;
                continue;
            }
            out.push(p[i]);
            i += 1;
        }
        let Some(at) = ua_insert else { return Verdict::Pass };
        out.splice(at..at, std::iter::repeat_n(b' ', removed));
        out.extend_from_slice(&p[hdr_end..]);
        if out.len() != p.len() {
            return Verdict::Pass;
        }
        d.pkt.payload = out;
        Verdict::Modify
    }
}
