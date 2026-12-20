#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
pub mod seed;
pub mod userop;

use core::fmt::{self, Write};

pub const PAIRS: usize = 30;
pub const MAX_TX: usize = 510;
pub const MAX_CHUNK: usize = 240;
pub const INVALID: u16 = 0x6a80;
pub const LENGTH: u16 = 0x6a87;
pub const ORDER: u16 = 0x6a86;

/// Only a complete, contiguous message of at most N bytes may reach its parser (an LSTX by default; a
/// user operation with N = `userop::MAX_OP`).
pub struct Reception<const N: usize = MAX_TX> {
    data: [u8; N],
    used: usize,
    next: u8,
}
impl<const N: usize> Default for Reception<N> {
    fn default() -> Self {
        Self {
            data: [0; N],
            used: 0,
            next: 0,
        }
    }
}
impl<const N: usize> Reception<N> {
    pub fn clear(&mut self) {
        self.data.fill(0);
        self.used = 0;
        self.next = 0;
    }
    pub fn push(&mut self, index: u8, flag: u8, bytes: &[u8]) -> Result<Option<&[u8]>, u16> {
        if index == 0 {
            self.clear();
        }
        if index != self.next
            || index == 255
            || !matches!(flag, 0 | 128)
            || (index == 254 && flag != 0)
        {
            self.clear();
            return Err(ORDER);
        }
        let end = self.used.checked_add(bytes.len());
        let Some(end) =
            end.filter(|n| *n <= N && bytes.len() <= 255 && !(flag != 0 && bytes.is_empty()))
        else {
            self.clear();
            return Err(LENGTH);
        };
        self.data
            .get_mut(self.used..end)
            .ok_or(LENGTH)?
            .copy_from_slice(bytes);
        self.used = end;
        if flag != 0 {
            self.next = index.checked_add(1).ok_or(ORDER)?;
            return Ok(None);
        }
        self.next = 0;
        Ok(self.data.get(..end))
    }
}

/// A NUL-terminated ASCII string. NBGL borrows the backing storage through review.
#[repr(transparent)]
pub struct Text<const N: usize>(pub [u8; N]);
impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let at = self.0.iter().position(|v| *v == 0).ok_or(fmt::Error)?;
        let end = at
            .checked_add(s.len())
            .filter(|v| *v < N)
            .ok_or(fmt::Error)?;
        self.0
            .get_mut(at..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        Ok(())
    }
}
pub struct Fields {
    pub labels: [Text<16>; PAIRS],
    pub values: [Text<44>; PAIRS],
}
impl Fields {
    pub const fn empty() -> Self {
        Self {
            labels: [const { Text([0; 16]) }; PAIRS],
            values: [const { Text([0; 44]) }; PAIRS],
        }
    }
    pub fn clear(&mut self) {
        for t in &mut self.labels {
            t.0.fill(0)
        }
        for t in &mut self.values {
            t.0.fill(0)
        }
    }
    pub fn parse(&mut self, raw: &[u8]) -> Result<u8, u16> {
        self.clear();
        // A transaction that is refused part-way leaves none of its text in the screen buffers.
        self.format_transaction(raw).map_err(|_| {
            self.clear();
            INVALID
        })
    }
    fn format_transaction(&mut self, raw: &[u8]) -> Result<u8, fmt::Error> {
        let (head, memo) = raw.split_at_checked(55).ok_or(fmt::Error)?;
        if head[0] != 1
            || raw.len() > MAX_TX
            || usize::from(u16::from_be_bytes([head[53], head[54]])) != memo.len()
        {
            return Err(fmt::Error);
        }
        let number = |at: usize| -> Result<u64, fmt::Error> {
            Ok(u64::from_be_bytes(
                head.get(at..)
                    .and_then(|b| b.first_chunk())
                    .copied()
                    .ok_or(fmt::Error)?,
            ))
        };
        for (t, label) in self
            .labels
            .iter_mut()
            .zip(["Amount", "To", "Max fees", "Chain ID", "Nonce"])
        {
            t.write_str(label)?;
        }
        amount(&mut self.values[0], number(37)?)?;
        self.values[1].write_str("0x")?;
        for byte in &head[17..37] {
            write!(self.values[1], "{byte:02x}")?;
        }
        amount(&mut self.values[2], number(45)?)?;
        write!(self.values[3], "{}", number(1)?)?;
        write!(self.values[4], "{}", number(9)?)?;
        if memo.starts_with(b" ")
            || memo.ends_with(b" ")
            || memo.windows(2).any(|s| s == b"  ")
            || !memo.iter().all(|v| (32..=126).contains(v))
        {
            return Err(fmt::Error);
        }
        let mut rest = memo;
        let mut count = 5;
        while !rest.is_empty() {
            let page = self.values.get_mut(count).ok_or(fmt::Error)?;
            for line in 0..3 {
                if rest.is_empty() {
                    break;
                }
                let mut n = rest.len().min(11);
                while n > 0 && (rest.get(n - 1) == Some(&32) || rest.get(n) == Some(&32)) {
                    n -= 1
                }
                if n == 0 {
                    return Err(fmt::Error);
                }
                let (s, next) = rest.split_at_checked(n).ok_or(fmt::Error)?;
                if line > 0 {
                    page.write_char('\n')?;
                }
                page.write_str(core::str::from_utf8(s).map_err(|_| fmt::Error)?)?;
                rest = next;
            }
            count += 1;
        }
        for (i, label) in self.labels[5..count].iter_mut().enumerate() {
            if count == 6 {
                label.write_str("Memo")?
            } else {
                write!(label, "Memo ({}/{})", i + 1, count - 5)?
            }
        }
        u8::try_from(count).map_err(|_| fmt::Error)
    }
}
fn amount(t: &mut Text<44>, n: u64) -> fmt::Result {
    let mut f = n % 1_000_000_000;
    write!(t, "{}", n / 1_000_000_000)?;
    if f != 0 {
        let mut width = 9;
        while f.is_multiple_of(10) {
            f /= 10;
            width -= 1
        }
        write!(t, ".{f:0width$}")?;
    }
    t.write_str(" LSX")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_display() {
        let mut t = [0xff; 55];
        t[0] = 1;
        t[53..].fill(0);
        let mut f = Fields::empty();
        assert_eq!(f.parse(&t), Ok(5));
        assert!(f.values[0].0.starts_with(b"18446744073.709551615 LSX\0"));
        assert!(f.values[1]
            .0
            .starts_with(b"0xffffffffffffffffffffffffffffffffffffffff\0"));
        for l in 0..55 {
            assert!(f.parse(&t[..l]).is_err());
        }
        for m in [
            " a",
            "a ",
            "a  b",
            "a b c d e f g",
            "one\0two",
            "hi\n",
            "\u{7f}",
        ] {
            t[54] = m.len() as u8;
            assert!(f.parse(&[&t[..], m.as_bytes()].concat()).is_err());
        }
        for n in 1..=455 {
            t[53..].copy_from_slice(&(n as u16).to_be_bytes());
            let data = [&t[..], &[b'W'; 455][..n]].concat();
            let pages = f.parse(&data).unwrap();
            let shown: Vec<u8> = f.values[5..pages as usize]
                .iter()
                .flat_map(|x| x.0)
                .filter(|v| *v != 0 && *v != 10)
                .collect();
            assert_eq!(shown, data[55..]);
        }
    }
    #[test]
    fn reassembly() {
        let mut r: Reception = Reception::default();
        assert_eq!(r.push(0, 128, &[1; 255]), Ok(None));
        assert_eq!(r.push(2, 0, &[2]), Err(ORDER));
        assert_eq!(r.push(1, 0, &[]), Err(ORDER));
        assert_eq!(r.push(0, 128, &[]), Err(LENGTH));
        assert_eq!(r.push(0, 128, &[1; 255]), Ok(None));
        assert_eq!(r.push(1, 128, &[2; 255]), Ok(None));
        assert_eq!(r.push(2, 0, &[2]), Err(LENGTH));
        assert_eq!(r.push(0, 0, &[1]), Ok(Some(&[1][..])));
    }
}
