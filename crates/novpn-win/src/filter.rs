//! WinDivert filter string construction (`--wf-*` options).
//!
//! Produces the same filter text as winws2 (zapret2 nfqws.c wf_make_filter),
//! so filters are interchangeable and behave identically. Pure code: tested
//! on any platform.

use novpn_core::filter::PortItem;

const PROLOG: &str = "!impostor";
const TCP_NOT_EMPTY: &str = "(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0)";
const TCP_ALWAYS: &str = "(tcp.Syn or tcp.Rst or tcp.Fin)";
/// `HTTP/1.? 30(2|7)` replies, needed for auto hostlist redirect detection.
const HTTP_REDIRECT: &str = "tcp.PayloadLength>=12 and tcp.Payload32[0]==0x48545450 and tcp.Payload16[2]==0x2F31 and tcp.Payload[6]==0x2E and tcp.Payload16[4]==0x2033 and tcp.Payload[10]==0x30 and (tcp.Payload[11]==0x32 or tcp.Payload[11]==0x37)";

const NO_LAN_V4_DST: &str = "((ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255))";
const NO_LAN_V4_SRC: &str = "((ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and (ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and (ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and (ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255))";
const NO_LAN_V6_DST: &str = "((ipv6.DstAddr < 2001::0 or ipv6.DstAddr >= 2001:1::0) and (ipv6.DstAddr < fc00::0 or ipv6.DstAddr >= fe00::0) and (ipv6.DstAddr < fe80::0 or ipv6.DstAddr >= fec0::0) and (ipv6.DstAddr < ff00::0 or ipv6.DstAddr >= ffff::0))";
const NO_LAN_V6_SRC: &str = "((ipv6.SrcAddr < 2001::0 or ipv6.SrcAddr >= 2001:1::0) and (ipv6.SrcAddr < fc00::0 or ipv6.SrcAddr >= fe00::0) and (ipv6.SrcAddr < fe80::0 or ipv6.SrcAddr >= fec0::0) and (ipv6.SrcAddr < ff00::0 or ipv6.SrcAddr >= ffff::0))";

/// Maximum filter length accepted by WinDivert (WINDIVERT_FILTER_MAXLEN is 256 tokens;
/// text is limited by winws2 to 64K, keep the same).
pub const FILTER_MAX: usize = 65536;

/// `--wf-*` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfOpts {
    pub ipv4: bool,
    pub ipv6: bool,
    l3_set: bool,
    /// Also capture empty TCP ACKs (`--wf-tcp-empty`). Off by default: it costs a lot of CPU.
    pub tcp_empty: bool,
    pub tcp_in: Option<String>,
    pub tcp_out: Option<String>,
    pub udp_in: Option<String>,
    pub udp_out: Option<String>,
    pub icmp_in: Option<String>,
    pub icmp_out: Option<String>,
    pub ipp_in: Option<String>,
    pub ipp_out: Option<String>,
    /// `--wf-raw`: complete filter, everything else is ignored.
    pub raw: Option<String>,
    /// `--wf-raw-part`: OR'ed with the port filters.
    pub raw_parts: Vec<String>,
    /// `--wf-raw-filter`: AND'ed with everything.
    pub raw_filter: Option<String>,
    pub filter_lan: bool,
    pub filter_loopback: bool,
    pub iface: Option<(u32, u32)>,
    pub priority: i16,
}

impl Default for WfOpts {
    fn default() -> Self {
        WfOpts {
            ipv4: true,
            ipv6: true,
            l3_set: false,
            tcp_empty: false,
            tcp_in: None,
            tcp_out: None,
            udp_in: None,
            udp_out: None,
            icmp_in: None,
            icmp_out: None,
            ipp_in: None,
            ipp_out: None,
            raw: None,
            raw_parts: Vec::new(),
            raw_filter: None,
            filter_lan: true,
            filter_loopback: true,
            iface: None,
            priority: 0,
        }
    }
}

/// Port list -> WinDivert expression, e.g. `80,443,1000-2000` with field `tcp.DstPort`.
pub fn make_pf(list: &str, l4: &str, field: &str) -> Result<String, String> {
    let mut out = String::from("(");
    for (n, item) in list.split(',').enumerate() {
        let pf = PortItem::parse(item.trim())?;
        let s = if pf.from == pf.to {
            format!("({l4}.{field} {} {})", if pf.neg { "!=" } else { "==" }, pf.from)
        } else {
            format!(
                "({l4}.{field} {} {} {} {l4}.{field} {} {})",
                if pf.neg { "<" } else { ">=" },
                pf.from,
                if pf.neg { "or" } else { "and" },
                if pf.neg { ">" } else { "<=" },
                pf.to
            )
        };
        if n > 0 {
            out.push_str(" or ");
        }
        out.push_str(&s);
    }
    out.push(')');
    Ok(out)
}

fn split_items(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').map(str::trim)
}

/// ICMP filter: `type`, `type:code`, `*` (any), `-` (skip).
pub fn make_icf(list: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for item in split_items(list) {
        match item {
            "*" => parts.push("icmp or icmpv6".to_string()),
            "-" => {}
            _ => {
                let bad = || format!("bad icmp filter '{item}'");
                let (t, c) = match item.split_once(':') {
                    Some((t, c)) => (t, Some(c)),
                    None => (item, None),
                };
                let t: u8 = t.parse().map_err(|_| bad())?;
                match c {
                    Some(c) => {
                        let c: u8 = c.parse().map_err(|_| bad())?;
                        parts.push(format!("icmp.Type=={t} and icmp.Code=={c} or icmpv6.Type=={t} and icmpv6.Code=={c}"));
                    }
                    None => parts.push(format!("icmp.Type=={t} or icmpv6.Type=={t}")),
                }
            }
        }
    }
    if parts.is_empty() {
        return Err(format!("icmp filter '{list}' selects nothing"));
    }
    Ok(format!("({})", parts.join(" or ")))
}

/// IP protocol filter: `proto`, `*`, `-`.
/// WinDivert cannot walk IPv6 extension headers: the first next header is matched.
pub fn make_ipf(list: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for item in split_items(list) {
        match item {
            "*" => parts.push("ip or ipv6".to_string()),
            "-" => {}
            _ => {
                let p: u8 = item.parse().map_err(|_| format!("bad ip protocol filter '{item}'"))?;
                parts.push(format!("ip.Protocol=={p} or ipv6.NextHdr=={p}"));
            }
        }
    }
    if parts.is_empty() {
        return Err(format!("ip protocol filter '{list}' selects nothing"));
    }
    Ok(format!("({})", parts.join(" or ")))
}

impl WfOpts {
    /// `--wf-l3=ipv4[,ipv6]`. The first use replaces the default (both), later uses add.
    pub fn add_l3(&mut self, s: &str) -> Result<(), String> {
        if !self.l3_set {
            self.ipv4 = false;
            self.ipv6 = false;
            self.l3_set = true;
        }
        for p in split_items(s) {
            match p {
                "ipv4" => self.ipv4 = true,
                "ipv6" => self.ipv6 = true,
                _ => return Err(format!("bad --wf-l3 value '{p}' (ipv4, ipv6)")),
            }
        }
        Ok(())
    }

    pub fn parse_iface(s: &str) -> Result<(u32, u32), String> {
        let bad = || format!("bad --wf-iface '{s}' (expected IfIdx[.SubIfIdx])");
        let (a, b) = s.split_once('.').unwrap_or((s, "0"));
        Ok((a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?))
    }

    fn has_selectors(&self) -> bool {
        self.tcp_in.is_some()
            || self.tcp_out.is_some()
            || self.udp_in.is_some()
            || self.udp_out.is_some()
            || self.icmp_in.is_some()
            || self.icmp_out.is_some()
            || self.ipp_in.is_some()
            || self.ipp_out.is_some()
            || !self.raw_parts.is_empty()
    }

    /// Build the final WinDivert filter string.
    pub fn build(&self) -> Result<String, String> {
        if let Some(r) = &self.raw {
            return Ok(r.clone());
        }
        if !self.has_selectors() {
            return Err("WinDivert 过滤器为空：请至少指定 --wf-tcp-out / --wf-udp-out 等端口过滤，或 --wf-raw-part".into());
        }
        if !self.ipv4 && !self.ipv6 {
            return Err("--wf-l3 至少需要 ipv4 或 ipv6".into());
        }
        let opt = |o: &Option<String>, l4: &str, f: &str| -> Result<Option<String>, String> { o.as_deref().map(|s| make_pf(s, l4, f)).transpose() };
        let tcp_src_out = opt(&self.tcp_out, "tcp", "SrcPort")?;
        let tcp_dst_out = opt(&self.tcp_out, "tcp", "DstPort")?;
        let tcp_src_in = opt(&self.tcp_in, "tcp", "SrcPort")?;
        let tcp_dst_in = opt(&self.tcp_in, "tcp", "DstPort")?;
        let udp_src_in = opt(&self.udp_in, "udp", "SrcPort")?;
        let udp_dst_out = opt(&self.udp_out, "udp", "DstPort")?;
        let icf_in = self.icmp_in.as_deref().map(make_icf).transpose()?;
        let icf_out = self.icmp_out.as_deref().map(make_icf).transpose()?;
        let ipf_in = self.ipp_in.as_deref().map(make_ipf).transpose()?;
        let ipf_out = self.ipp_out.as_deref().map(make_ipf).transpose()?;
        let have_tcp = tcp_src_in.is_some() || tcp_dst_out.is_some();

        let mut wf = String::from(PROLOG);
        if self.filter_loopback {
            wf.push_str("\nand !loopback");
        }
        if let Some((i, s)) = self.iface {
            wf.push_str(&format!("\nand ifIdx={i} and subIfIdx={s}"));
        }
        if self.ipv4 ^ self.ipv6 {
            wf.push_str(if self.ipv4 { "\nand ip" } else { "\nand ipv6" });
        }
        if have_tcp && !self.tcp_empty {
            wf.push_str("\nand ");
            wf.push_str(TCP_NOT_EMPTY);
        }
        if let Some(r) = self.raw_filter.as_deref().filter(|s| !s.is_empty()) {
            wf.push_str(&format!("\nand\n(\n{r}\n)"));
        }
        wf.push_str("\nand\n(\n false");
        if have_tcp {
            wf.push_str(" or\n ");
            wf.push_str(HTTP_REDIRECT);
        }
        for p in &self.raw_parts {
            wf.push_str(&format!(" or\n (\n{p}\n )"));
        }
        if let (Some(d), Some(s)) = (&tcp_dst_out, &tcp_src_out) {
            wf.push_str(&format!(" or\n outbound and {d}"));
            // always capture the opposite SYN,FIN,RST for conntrack
            wf.push_str(&format!(" or\n inbound and {TCP_ALWAYS} and {s}"));
        }
        if let (Some(s), Some(d)) = (&tcp_src_in, &tcp_dst_in) {
            wf.push_str(&format!(" or\n inbound and {s}"));
            wf.push_str(&format!(" or\n outbound and {TCP_ALWAYS} and {d}"));
        }
        if let Some(u) = &udp_dst_out {
            wf.push_str(&format!(" or\n outbound and {u}"));
        }
        if let Some(u) = &udp_src_in {
            wf.push_str(&format!(" or\n inbound and {u}"));
        }
        for (dir, f) in [("inbound", &icf_in), ("outbound", &icf_out), ("inbound", &ipf_in), ("outbound", &ipf_out)] {
            if let Some(f) = f {
                wf.push_str(&format!(" or\n {dir} and {f}"));
            }
        }
        wf.push_str("\n)");
        if self.filter_lan {
            let (dst, src) = match (self.ipv4, self.ipv6) {
                (true, true) => (format!("({NO_LAN_V4_DST} or {NO_LAN_V6_DST})"), format!("({NO_LAN_V4_SRC} or {NO_LAN_V6_SRC})")),
                (true, false) => (NO_LAN_V4_DST.to_string(), NO_LAN_V4_SRC.to_string()),
                _ => (NO_LAN_V6_DST.to_string(), NO_LAN_V6_SRC.to_string()),
            };
            wf.push_str(&format!("\nand\n(\n outbound and {dst}\n or\n inbound and {src}\n)\n"));
        }
        if wf.len() >= FILTER_MAX {
            return Err(format!("WinDivert 过滤器过长（{} 字节）", wf.len()));
        }
        Ok(wf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_filters() {
        assert_eq!(make_pf("80,443", "tcp", "DstPort").unwrap(), "((tcp.DstPort == 80) or (tcp.DstPort == 443))");
        assert_eq!(make_pf("1000-2000", "udp", "SrcPort").unwrap(), "((udp.SrcPort >= 1000 and udp.SrcPort <= 2000))");
        assert_eq!(make_pf("~1-1023", "tcp", "DstPort").unwrap(), "((tcp.DstPort < 1 or tcp.DstPort > 1023))");
        assert!(make_pf("x", "tcp", "DstPort").is_err());
    }

    #[test]
    fn icmp_ipp() {
        assert_eq!(make_icf("8,3:4").unwrap(), "(icmp.Type==8 or icmpv6.Type==8 or icmp.Type==3 and icmp.Code==4 or icmpv6.Type==3 and icmpv6.Code==4)");
        assert_eq!(make_icf("*").unwrap(), "(icmp or icmpv6)");
        assert!(make_icf("-").is_err());
        assert_eq!(make_ipf("47").unwrap(), "(ip.Protocol==47 or ipv6.NextHdr==47)");
    }

    /// Byte-exact comparison with what winws2 builds for
    /// `--wf-tcp-out=80,443 --wf-udp-out=443`.
    #[test]
    fn same_as_winws2() {
        let w = WfOpts { tcp_out: Some("80,443".into()), udp_out: Some("443".into()), ..WfOpts::default() };
        let f = w.build().unwrap();
        let expect = format!(
            "!impostor\nand !loopback\nand {TCP_NOT_EMPTY}\nand\n(\n false or\n {HTTP_REDIRECT} or\n outbound and ((tcp.DstPort == 80) or (tcp.DstPort == 443)) or\n inbound and {TCP_ALWAYS} and ((tcp.SrcPort == 80) or (tcp.SrcPort == 443)) or\n outbound and ((udp.DstPort == 443))\n)\nand\n(\n outbound and ({NO_LAN_V4_DST} or {NO_LAN_V6_DST})\n or\n inbound and ({NO_LAN_V4_SRC} or {NO_LAN_V6_SRC})\n)\n"
        );
        assert_eq!(f, expect);
    }

    #[test]
    fn options() {
        let mut w = WfOpts { udp_out: Some("443".into()), filter_lan: false, filter_loopback: false, iface: Some((5, 0)), ..WfOpts::default() };
        w.add_l3("ipv6").unwrap();
        w.raw_filter = Some("!ipv6.DstAddr==::1".into());
        let f = w.build().unwrap();
        assert!(f.starts_with("!impostor\nand ifIdx=5 and subIfIdx=0\nand ipv6\nand\n(\n!ipv6.DstAddr==::1\n)\nand\n(\n false or\n outbound"));
        assert!(!f.contains("HTTP") && !f.contains("PayloadLength>0"));
        assert!(WfOpts::default().build().is_err());
        assert_eq!(WfOpts::parse_iface("7").unwrap(), (7, 0));
        let w = WfOpts { tcp_out: Some("443".into()), tcp_empty: true, raw_parts: vec!["udp.DstPort==53".into()], ..WfOpts::default() };
        let f = w.build().unwrap();
        assert!(!f.contains(TCP_NOT_EMPTY));
        assert!(f.contains(" or\n (\nudp.DstPort==53\n )"));
        let w = WfOpts { raw: Some("true".into()), ..WfOpts::default() };
        assert_eq!(w.build().unwrap(), "true");
    }
}
