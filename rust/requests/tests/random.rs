//! Randomised tests of the transaction parser and of the chunk reassembly. No dependency: a fixed xorshift
//! generator, so a failure repeats. `LSF_CASES` sets the number of cases of each test (default 200,000).
//!
//! Parser: on any input it returns without panicking; what it accepts is a transaction by the rules written
//! again here, independently; and the screens it fills give the transaction back, byte for byte (two
//! different transactions never show the same screens). What it refuses leaves no text behind.
//! Reassembly: on any sequence of chunks it behaves as a model that keeps the bytes in a `Vec`.

use leansphincs_requests::{Fields, Reception, INVALID, LENGTH, MAX_TX, ORDER, PAIRS};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

fn cases() -> usize {
    std::env::var("LSF_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000)
}

fn text(field: &[u8]) -> &str {
    let end = field
        .iter()
        .position(|b| *b == 0)
        .expect("a field without its NUL");
    assert!(
        field[end..].iter().all(|b| *b == 0),
        "bytes after a field's NUL"
    );
    std::str::from_utf8(&field[..end]).expect("a field that is not text")
}

/// The amount shown, back to its integer: digits, an optional fraction of 1 to 9 digits without a
/// trailing zero, " LSX".
fn amount_back(s: &str) -> u64 {
    let s = s.strip_suffix(" LSX").expect("no unit");
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    assert!(!whole.is_empty() && whole.bytes().all(|b| b.is_ascii_digit()));
    assert!(whole == "0" || !whole.starts_with('0'));
    assert!(frac.len() <= 9 && frac.bytes().all(|b| b.is_ascii_digit()) && !frac.ends_with('0'));
    assert_eq!(s.contains('.'), !frac.is_empty());
    let mut f = frac.to_string();
    while f.len() < 9 {
        f.push('0');
    }
    whole.parse::<u64>().unwrap() * 1_000_000_000 + f.parse::<u64>().unwrap()
}

/// The transaction the screens show, built from the screens alone.
fn from_screens(f: &Fields, n: usize) -> Vec<u8> {
    assert!((5..=PAIRS).contains(&n));
    let label = |i: usize| text(&f.labels[i].0);
    let value = |i: usize| text(&f.values[i].0);
    assert_eq!(
        [label(0), label(1), label(2), label(3), label(4)],
        ["Amount", "To", "Max fees", "Chain ID", "Nonce"]
    );
    let to = value(1).strip_prefix("0x").expect("no 0x");
    assert_eq!(to.len(), 40);
    let mut tx = vec![1u8];
    for i in [3, 4] {
        let v = value(i);
        assert!(v == "0" || !v.starts_with('0'));
        tx.extend(v.parse::<u64>().unwrap().to_be_bytes());
    }
    for i in 0..20 {
        tx.push(u8::from_str_radix(&to[2 * i..2 * i + 2], 16).unwrap());
    }
    assert_eq!(to, to.to_lowercase());
    tx.extend(amount_back(value(0)).to_be_bytes());
    tx.extend(amount_back(value(2)).to_be_bytes());
    let mut memo = Vec::new();
    for i in 5..n {
        let want = if n == 6 {
            "Memo".to_string()
        } else {
            format!("Memo ({}/{})", i - 4, n - 5)
        };
        assert_eq!(label(i), want);
        let page = value(i);
        let lines: Vec<&str> = page.split('\n').collect();
        assert!((1..=3).contains(&lines.len()));
        for line in lines {
            // A line that began or ended with a space would not show it.
            assert!((1..=11).contains(&line.len()));
            assert!(!line.starts_with(' ') && !line.ends_with(' '));
            assert!(line.bytes().all(|b| (32..=126).contains(&b)));
            memo.extend(line.bytes());
        }
    }
    for i in n..PAIRS {
        assert!(f.labels[i].0.iter().all(|b| *b == 0) && f.values[i].0.iter().all(|b| *b == 0));
    }
    tx.extend((memo.len() as u16).to_be_bytes());
    tx.extend(memo);
    tx
}

/// The format's rules (doc/TRANSACTION.md), without the paging: what the parser accepts must pass them.
fn well_formed(raw: &[u8]) -> bool {
    if raw.len() < 55 || raw.len() > MAX_TX || raw[0] != 1 {
        return false;
    }
    let memo = &raw[55..];
    usize::from(u16::from_be_bytes([raw[53], raw[54]])) == memo.len()
        && memo.iter().all(|b| (32..=126).contains(b))
        && memo.first() != Some(&b' ')
        && memo.last() != Some(&b' ')
        && !memo.windows(2).any(|w| w == b"  ")
}

fn check(f: &mut Fields, raw: &[u8]) -> bool {
    match f.parse(raw) {
        Ok(n) => {
            assert!(well_formed(raw), "accepted: {raw:02x?}");
            assert_eq!(from_screens(f, usize::from(n)), raw);
            true
        }
        Err(e) => {
            assert_eq!(e, INVALID);
            assert!(
                f.labels.iter().all(|t| t.0.iter().all(|b| *b == 0))
                    && f.values.iter().all(|t| t.0.iter().all(|b| *b == 0)),
                "a refused transaction left text"
            );
            false
        }
    }
}

fn valid(r: &mut Rng) -> Vec<u8> {
    let mut tx = vec![1u8];
    for _ in 0..52 {
        // Small and large numbers, zero bytes often: every width of the amounts.
        tx.push(if r.below(3) == 0 { 0 } else { r.byte() });
    }
    let len = match r.below(4) {
        0 => 0,
        1 => r.below(12),
        2 => r.below(120),
        _ => r.below(456),
    };
    let mut memo = Vec::new();
    while memo.len() < len {
        let longest = if r.below(8) == 0 { 30 } else { 9 };
        let word = 1 + r.below(longest);
        for _ in 0..word {
            memo.push(33 + (r.byte() % 94));
        }
        memo.push(b' ');
    }
    memo.truncate(len);
    while memo.last() == Some(&b' ') {
        memo.pop();
    }
    tx.extend((memo.len() as u16).to_be_bytes());
    tx.extend(memo);
    tx
}

#[test]
fn parser_random_bytes() {
    let mut r = Rng(0x0123_4567_89AB_CDEF);
    let mut f = Fields::empty();
    for _ in 0..cases() {
        let len = match r.below(4) {
            0 => r.below(60),
            1 => 55 + r.below(40),
            _ => r.below(MAX_TX + 40),
        };
        let mut raw: Vec<u8> = (0..len).map(|_| r.byte()).collect();
        if len > 0 && r.below(2) == 0 {
            raw[0] = 1;
        }
        if len >= 55 && r.below(2) == 0 {
            raw[53..55].copy_from_slice(&((len - 55) as u16).to_be_bytes());
            for b in &mut raw[55..] {
                *b = 32 + *b % 95;
            }
        }
        check(&mut f, &raw);
    }
}

#[test]
fn parser_valid_and_mutated() {
    let mut r = Rng(0xFEED_FACE_CAFE_BEEF);
    let mut f = Fields::empty();
    let (mut accepted, mut refused_mutants) = (0usize, 0usize);
    for _ in 0..cases() {
        let tx = valid(&mut r);
        assert!(well_formed(&tx));
        // A well-formed transaction is refused only for a memo that cannot be paged (the rule of
        // doc/TRANSACTION.md): count the others.
        if check(&mut f, &tx) {
            accepted += 1;
        }
        let mut m = tx.clone();
        match r.below(6) {
            0 => {
                let at = r.below(m.len());
                m[at] ^= 1 << r.below(8);
            }
            1 => {
                let at = r.below(m.len());
                m[at] = r.byte();
            }
            2 => m.truncate(r.below(m.len())),
            3 => m.push(r.byte()),
            4 => {
                let at = r.below(m.len() + 1);
                m.insert(at, r.byte());
            }
            _ => {
                let at = r.below(m.len());
                m.remove(at);
            }
        }
        if !check(&mut f, &m) {
            refused_mutants += 1;
        }
    }
    println!("accepted {accepted}, mutants refused {refused_mutants}");
    assert!(accepted > cases() / 2 && refused_mutants > cases() / 4);
}

#[test]
fn memo_every_length_and_space_position() {
    // Every memo length; then a space at every position of a 40-byte memo, and two.
    let mut f = Fields::empty();
    let mut head = vec![1u8];
    head.extend([0x5a; 52]);
    for len in 0..=MAX_TX - 55 {
        let mut tx = head.clone();
        tx.extend((len as u16).to_be_bytes());
        tx.extend(std::iter::repeat_n(b'x', len));
        assert!(check(&mut f, &tx), "length {len}");
        tx.push(b'x');
        assert!(!check(&mut f, &tx));
    }
    for a in 0..40 {
        for b in a..40 {
            let mut memo = [b'm'; 40];
            memo[a] = b' ';
            memo[b] = b' ';
            let mut tx = head.clone();
            tx.extend(40u16.to_be_bytes());
            tx.extend(memo);
            let ok = check(&mut f, &tx);
            if a == 0 || b == 39 || b == a + 1 {
                assert!(!ok, "spaces at {a} and {b}");
            }
        }
    }
}

/// The reassembly, written again with a `Vec`.
#[derive(Default)]
struct Model {
    data: Vec<u8>,
    next: u8,
}
impl Model {
    fn push(&mut self, index: u8, flag: u8, bytes: &[u8]) -> Result<Option<Vec<u8>>, u16> {
        if index == 0 {
            *self = Model::default();
        }
        if index != self.next || index == 255 || (flag != 0 && flag != 128) || (index == 254 && flag != 0) {
            *self = Model::default();
            return Err(ORDER);
        }
        if self.data.len() + bytes.len() > MAX_TX || (flag != 0 && bytes.is_empty()) {
            *self = Model::default();
            return Err(LENGTH);
        }
        self.data.extend(bytes);
        if flag != 0 {
            self.next = index + 1;
            return Ok(None);
        }
        self.next = 0;
        Ok(Some(std::mem::take(&mut self.data)))
    }
}

#[test]
fn reassembly_random_sequences() {
    let mut r = Rng(0x0DDB_A11C_0FFE_E000);
    let mut real: Reception = Reception::default();
    let mut model = Model::default();
    let (mut complete, mut refused) = (0usize, 0usize);
    let mut expect = 0u8;
    for _ in 0..cases() * 4 {
        // Mostly the chunk that is expected next, sometimes anything.
        let index = match r.below(10) {
            0 => r.byte(),
            1 => 0,
            _ => expect,
        };
        let flag = match r.below(12) {
            0 => r.byte(),
            1..=4 => 0,
            _ => 128,
        };
        let len = match r.below(8) {
            0 => 0,
            1 => 255,
            2 => r.below(256),
            _ => r.below(4),
        };
        let bytes: Vec<u8> = (0..len).map(|_| r.byte()).collect();
        let want = model.push(index, flag, &bytes);
        let got = real.push(index, flag, &bytes).map(|o| o.map(<[u8]>::to_vec));
        assert_eq!(got, want, "index {index} flag {flag} len {len}");
        expect = match &got {
            Ok(None) => index + 1,
            Ok(Some(_)) => {
                complete += 1;
                0
            }
            Err(_) => {
                refused += 1;
                0
            }
        };
    }
    println!("complete {complete}, refused {refused}");
    assert!(complete > 1000 && refused > 1000);
}
