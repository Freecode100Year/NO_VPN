//! Conntrack counter ranges: `--in-range` / `--out-range`
//! Syntax (zapret2): `mX-mY`, `mX<mY`, `-mY`, `<mY`, `mX-`, `a`, `x`.
//! Counters: a=always x=never n=packets d=data packets b=bytes
//! s=relative seq (start) p=relative seq (end).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterPos {
    pub mode: u8,
    pub pos: u32,
}

impl CounterPos {
    pub const ALWAYS: CounterPos = CounterPos { mode: b'a', pos: 0 };
    pub const NEVER: CounterPos = CounterPos { mode: b'x', pos: 0 };

    pub fn parse(s: &str) -> Result<CounterPos, String> {
        let b = s.as_bytes();
        let mode = *b.first().ok_or("empty counter position")?;
        if !b"ndspbxa".contains(&mode) {
            return Err(format!("bad counter mode in '{s}' (allowed n d s p b a x)"));
        }
        if mode == b'x' || mode == b'a' {
            return Ok(CounterPos { mode, pos: 0 });
        }
        let pos = s[1..].parse::<u32>().map_err(|_| format!("bad counter value in '{s}'"))?;
        Ok(CounterPos { mode, pos })
    }
}

impl fmt::Display for CounterPos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mode == b'a' || self.mode == b'x' {
            write!(f, "{}", self.mode as char)
        } else {
            write!(f, "{}{}", self.mode as char, self.pos)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub from: CounterPos,
    pub to: CounterPos,
    /// `<` (exclusive upper bound) instead of `-`.
    pub upper_cutoff: bool,
}

/// Counter values of one direction of a flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub n: u64,
    pub d: u64,
    pub b: u64,
    /// Relative seq of the start of the packet (TCP only).
    pub s: u32,
    /// Relative seq after the packet (TCP only).
    pub p: u32,
    /// Relative seq exceeded 2 GB: s/p unusable.
    pub seq_overflow: bool,
}

impl Counters {
    fn get(&self, mode: u8) -> u64 {
        match mode {
            b'n' => self.n,
            b'd' => self.d,
            b'b' => self.b,
            b's' => u64::from(self.s),
            b'p' => u64::from(self.p),
            _ => 0,
        }
    }
    fn overflow(&self, mode: u8) -> bool {
        (mode == b's' || mode == b'p') && self.seq_overflow
    }
}

impl Range {
    pub const ALWAYS: Range = Range { from: CounterPos::ALWAYS, to: CounterPos::ALWAYS, upper_cutoff: false };
    pub const NEVER: Range = Range { from: CounterPos::NEVER, to: CounterPos::NEVER, upper_cutoff: false };

    pub fn parse(s: &str) -> Result<Range, String> {
        let err = || format!("bad range '{s}'");
        if s.is_empty() {
            return Err(err());
        }
        let mut r = Range { from: CounterPos::ALWAYS, to: CounterPos::ALWAYS, upper_cutoff: false };
        let rest;
        if let Some(x) = s.strip_prefix('-') {
            rest = x;
        } else if let Some(x) = s.strip_prefix('<') {
            r.upper_cutoff = true;
            rest = x;
        } else {
            let sep = s.find(['-', '<']);
            let head = &s[..sep.unwrap_or(s.len())];
            r.from = CounterPos::parse(head)?;
            if r.from.mode == b'x' {
                r.to = r.from;
                return Ok(r);
            }
            match sep {
                Some(i) => {
                    r.upper_cutoff = s.as_bytes()[i] == b'<';
                    rest = &s[i + 1..];
                }
                None if r.from.mode == b'a' => return Ok(r),
                None => return Err(err()),
            }
        }
        if !rest.is_empty() {
            r.to = CounterPos::parse(rest)?;
        }
        Ok(r)
    }

    fn check_from(&self, c: Option<&Counters>) -> bool {
        if self.from.mode == b'x' || c.is_some_and(|c| c.overflow(self.from.mode)) {
            return false;
        }
        if self.from.mode == b'a' {
            return true;
        }
        c.is_some_and(|c| c.get(self.from.mode) >= u64::from(self.from.pos))
    }

    fn check_to(&self, c: Option<&Counters>) -> bool {
        if self.to.mode == b'x' || c.is_some_and(|c| c.overflow(self.to.mode)) {
            return false;
        }
        if self.to.mode == b'a' {
            return true;
        }
        c.is_some_and(|c| {
            let v = c.get(self.to.mode);
            let to = u64::from(self.to.pos);
            v < to || (!self.upper_cutoff && v == to)
        })
    }

    /// Current position is inside the range. `None` = flow not tracked.
    pub fn contains(&self, c: Option<&Counters>) -> bool {
        self.check_from(c) && self.check_to(c)
    }

    /// Upper bound passed: the instance will never act again in this direction.
    pub fn is_cutoff(&self, c: Option<&Counters>) -> bool {
        let to = self.check_to(c);
        if c.is_some() { !to } else { !to || !self.check_from(c) }
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.from.mode == b'x' {
            return f.write_str("x");
        }
        if self.from.mode == b'a' && self.to.mode == b'a' {
            return f.write_str("a");
        }
        write!(f, "{}{}{}", self.from, if self.upper_cutoff { '<' } else { '-' }, self.to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(n: u64, d: u64) -> Counters {
        Counters { n, d, b: 0, s: 0, p: 0, seq_overflow: false }
    }

    #[test]
    fn parse_forms() {
        assert_eq!(Range::parse("a").unwrap(), Range::ALWAYS);
        assert_eq!(Range::parse("x").unwrap().from.mode, b'x');
        let r = Range::parse("n2-d10").unwrap();
        assert_eq!((r.from, r.to, r.upper_cutoff), (CounterPos { mode: b'n', pos: 2 }, CounterPos { mode: b'd', pos: 10 }, false));
        let r = Range::parse("-d3").unwrap();
        assert_eq!(r.from, CounterPos::ALWAYS);
        assert_eq!(r.to, CounterPos { mode: b'd', pos: 3 });
        let r = Range::parse("<s5000").unwrap();
        assert!(r.upper_cutoff);
        let r = Range::parse("n3-").unwrap();
        assert_eq!(r.to, CounterPos::ALWAYS);
        let r = Range::parse("d1<p5000").unwrap();
        assert!(r.upper_cutoff && r.to.mode == b'p');
        assert!(Range::parse("n3").is_err());
        assert!(Range::parse("q1-n2").is_err());
        assert!(Range::parse("").is_err());
        assert_eq!(Range::parse("d1<p5000").unwrap().to_string(), "d1<p5000");
    }

    #[test]
    fn evaluation() {
        let r = Range::parse("n2-n4").unwrap();
        assert!(!r.contains(Some(&c(1, 0))));
        assert!(r.contains(Some(&c(2, 0))));
        assert!(r.contains(Some(&c(4, 0))));
        assert!(!r.contains(Some(&c(5, 0))));
        assert!(r.is_cutoff(Some(&c(5, 0))));
        let r = Range::parse("n2<n4").unwrap();
        assert!(!r.contains(Some(&c(4, 0))));
        // untracked flows only satisfy 'a'
        assert!(!r.contains(None));
        assert!(Range::ALWAYS.contains(None));
        assert!(!Range::NEVER.contains(Some(&c(1, 1))));
        assert!(Range::NEVER.is_cutoff(Some(&c(1, 1))));
    }

    #[test]
    fn seq_overflow_disables_s() {
        let r = Range::parse("-s100").unwrap();
        let mut k = c(1, 1);
        k.seq_overflow = true;
        assert!(!r.contains(Some(&k)));
    }
}
