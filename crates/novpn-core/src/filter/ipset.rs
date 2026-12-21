//! IPv4/IPv6 address and subnet sets (`--ipset`, `--ipset-ip`).

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    addr: u128,
    prefix: u8,
    v6: bool,
}

#[derive(Debug, Clone, Default)]
pub struct IpSet {
    items: Vec<Cidr>,
}

fn to_u128(ip: IpAddr) -> (u128, bool) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), false),
        IpAddr::V6(a) => (u128::from(a), true),
    }
}

fn mask(prefix: u8, v6: bool) -> u128 {
    let bits = if v6 { 128 } else { 32 };
    if prefix == 0 {
        return 0;
    }
    let all: u128 = if v6 { u128::MAX } else { u128::from(u32::MAX) };
    all & !((1u128 << (bits - u32::from(prefix))) - 1).min(all)
}

impl IpSet {
    pub fn add_item(&mut self, s: &str) -> Result<(), String> {
        let s = s.trim();
        if s.is_empty() || s.starts_with('#') {
            return Ok(());
        }
        let (a, p) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
        let ip: IpAddr = a.parse().map_err(|_| format!("bad ip address '{s}'"))?;
        let (addr, v6) = to_u128(ip);
        let max = if v6 { 128 } else { 32 };
        let prefix = match p {
            Some(p) => p.parse::<u8>().ok().filter(|&x| x <= max).ok_or_else(|| format!("bad prefix '{s}'"))?,
            None => max,
        };
        self.items.push(Cidr { addr: addr & mask(prefix, v6), prefix, v6 });
        Ok(())
    }

    pub fn add_text(&mut self, text: &str) -> Result<(), String> {
        for l in text.lines() {
            self.add_item(l)?;
        }
        Ok(())
    }

    pub fn add_csv(&mut self, csv: &str) -> Result<(), String> {
        for l in csv.split(',') {
            self.add_item(l)?;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (a, v6) = to_u128(ip);
        self.items.iter().any(|c| c.v6 == v6 && a & mask(c.prefix, v6) == c.addr)
    }
}

/// Non-global addresses (the WinDivert constructor's `--wf-filter-lan`).
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || a.is_loopback(),
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        let mut s = IpSet::default();
        s.add_text("10.0.0.0/8\n# c\n1.2.3.4\n2001:db8::/32\n").unwrap();
        assert!(s.contains("10.9.8.7".parse().unwrap()));
        assert!(s.contains("1.2.3.4".parse().unwrap()));
        assert!(!s.contains("1.2.3.5".parse().unwrap()));
        assert!(s.contains("2001:db8::1".parse().unwrap()));
        assert!(!s.contains("2001:db9::1".parse().unwrap()));
        assert!(s.add_item("1.2.3.4/33").is_err());
        let mut z = IpSet::default();
        z.add_item("0.0.0.0/0").unwrap();
        assert!(z.contains("8.8.8.8".parse().unwrap()));
        assert!(!z.contains("::1".parse().unwrap()));
    }

    #[test]
    fn lan() {
        assert!(is_lan("192.168.1.1".parse().unwrap()));
        assert!(!is_lan("8.8.8.8".parse().unwrap()));
        assert!(is_lan("fe80::1".parse().unwrap()));
        assert!(!is_lan("2a00::1".parse().unwrap()));
    }
}
