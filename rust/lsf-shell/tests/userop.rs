//! The user-operation parser against vectors worked out independently (rust/tests/gen_userop_vectors.py and
//! userop_ref.py, the latter checked against lean-account's contracts), and on random and mutated input.

use lsf_shell::userop::{keccak256, MAX_OP};
use lsf_shell::{Fields, INVALID, PAIRS};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).expect("a field without its NUL");
    assert!(field[end..].iter().all(|b| *b == 0));
    String::from_utf8(field[..end].to_vec()).unwrap()
}

fn screens(f: &Fields, n: usize) -> String {
    assert!(n <= PAIRS);
    for i in n..PAIRS {
        assert!(f.labels[i].0.iter().all(|b| *b == 0) && f.values[i].0.iter().all(|b| *b == 0));
    }
    (0..n).map(|i| format!("{}={}", text(&f.labels[i].0), text(&f.values[i].0))).collect::<Vec<_>>().join("|")
}

fn blank(f: &Fields) -> bool {
    f.labels.iter().all(|t| t.0.iter().all(|b| *b == 0)) && f.values.iter().all(|t| t.0.iter().all(|b| *b == 0))
}

#[test]
fn keccak_known_answers() {
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(keccak256(&[])), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    assert_eq!(hex(keccak256(&[b"ab", b"c"])), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    // 135, 136 and 137 bytes: around one block.
    let long = [0x61u8; 137];
    assert_eq!(hex(keccak256(&[&long[..135]])), "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446");
    assert_eq!(hex(keccak256(&[&long[..136]])), "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e");
    assert_eq!(hex(keccak256(&[&long[..100], &long[100..]])), "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39");
}

#[test]
fn vectors() {
    let mut f = Fields::empty();
    let (mut accepted, mut refused) = (0, 0);
    for (i, line) in include_str!("userop_vectors.txt").lines().enumerate() {
        // The vectors alternate the two kinds of account; the generator writes the "Signed by" line to match.
        let hybrid = i % 2 == 0;
        let mut parts = line.splitn(3, ' ');
        let raw = unhex(parts.next().unwrap());
        let second = parts.next().unwrap();
        let rest = parts.next().unwrap();
        if second == "REFUSED" {
            assert_eq!(f.user_op(&raw, hybrid), Err(INVALID), "accepted: {rest}");
            assert!(blank(&f), "a refused operation left text: {rest}");
            refused += 1;
        } else {
            let (n, hash) = f.user_op(&raw, hybrid).unwrap_or_else(|_| panic!("refused: {rest}"));
            assert_eq!(hash.to_vec(), unhex(second), "{rest}");
            assert_eq!(screens(&f, usize::from(n)), rest);
            accepted += 1;
        }
    }
    assert!(accepted >= 160 && refused >= 40);
}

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
}

/// Every single-bit change and many random changes of accepted operations: refused, or other screens, or the
/// same screens for a change in a part the screens do not show in full (initCode, the paymaster's data, the
/// priority fee), and then always another hash.
#[test]
fn mutated_operations() {
    let mut r = Rng(0x5EED_0F0B_5E55_ED01);
    let (mut f, mut g) = (Fields::empty(), Fields::empty());
    let (mut same_screens, mut other, mut refused) = (0usize, 0usize, 0usize);
    for line in include_str!("userop_vectors.txt").lines().filter(|l| !l.contains(" REFUSED ")).step_by(4) {
        let raw = unhex(line.split(' ').next().unwrap());
        let hybrid = true;
        let (n, hash) = f.user_op(&raw, hybrid).unwrap();
        let shown = screens(&f, usize::from(n));
        // The same operation for the other kind of account: the same hash, another "Signed by".
        let (k, h) = g.user_op(&raw, false).unwrap();
        assert!(h == hash && k == n && screens(&g, usize::from(k)) != shown);
        for bit in 0..raw.len() * 8 {
            let mut m = raw.clone();
            m[bit / 8] ^= 1 << (bit % 8);
            match g.user_op(&m, true) {
                Err(e) => {
                    assert_eq!(e, INVALID);
                    assert!(blank(&g));
                    refused += 1;
                }
                Ok((k, h)) => {
                    assert_ne!(h, hash, "two operations, one hash");
                    if screens(&g, usize::from(k)) == shown {
                        same_screens += 1;
                    } else {
                        other += 1;
                    }
                }
            }
        }
        for _ in 0..200 {
            let mut m = raw.clone();
            match r.below(4) {
                0 => m.truncate(r.below(m.len())),
                1 => m.push(r.next() as u8),
                2 => {
                    let at = r.below(m.len());
                    m.remove(at);
                }
                _ => {
                    let at = r.below(m.len() + 1);
                    m.insert(at, r.next() as u8);
                }
            }
            if let Ok((_, h)) = g.user_op(&m, true) {
                assert_ne!(h, hash);
            }
        }
    }
    println!("refused {refused}, other screens {other}, same screens {same_screens}");
    assert!(refused > other && other > 0);
}

#[test]
fn random_bytes() {
    let mut r = Rng(0xABCD_EF01_2345_6789);
    let mut f = Fields::empty();
    for _ in 0..200_000 {
        let len = r.below(MAX_OP + 64);
        let mut raw: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
        if len > 0 && r.below(2) == 0 {
            raw[0] = 1;
        }
        let hybrid = r.below(2) == 0;
        if f.user_op(&raw, hybrid).is_err() {
            assert!(blank(&f));
        }
    }
}
