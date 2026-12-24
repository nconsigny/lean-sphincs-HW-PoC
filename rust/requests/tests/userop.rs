//! The user-operation parser against vectors worked out independently (rust/tests/gen_userop_vectors.py and
//! userop_ref.py, the latter checked against lean-account's contracts), and on random and mutated input.

use leansphincs_requests::userop::{keccak256, Keys, MAX_OP};
use leansphincs_requests::{Fields, INVALID, PAIRS};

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

/// The keys the app is given here (rust/tests/gen_userop_vectors.py has the same): an ECDSA owner address
/// and a leanSPHINCS public key; an account of both, or of leanSPHINCS alone.
const OWNER: [u8; 20] = [
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1,
    0xB2, 0xB3,
];
fn public_key() -> [u8; 40] {
    core::array::from_fn(|i| 0x10 + i as u8)
}
fn request(f: &mut Fields, raw: &[u8], hybrid: bool) -> Result<(u8, [u8; 40]), u16> {
    let pk = public_key();
    f.request(raw, &Keys { owner: hybrid.then_some(&OWNER), device_owner: &OWNER, public_key: &pk })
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
            assert_eq!(request(&mut f, &raw, hybrid), Err(INVALID), "accepted: {rest}");
            assert!(blank(&f), "a refused operation left text: {rest}");
            refused += 1;
        } else {
            let (n, hash) = request(&mut f, &raw, hybrid).unwrap_or_else(|_| panic!("refused: {rest}"));
            // A 32-byte digest is signed with eight zero bytes after it; a frame transaction's hash has 40 bytes.
            let mut want = unhex(second);
            want.resize(40, 0);
            assert_eq!(hash.to_vec(), want, "{rest}");
            assert_eq!(screens(&f, usize::from(n)), rest);
            accepted += 1;
        }
    }
    assert!(accepted >= 220 && refused >= 60);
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
    let lines = include_str!("userop_vectors.txt").lines().enumerate();
    for (i, line) in lines.filter(|(_, l)| !l.contains(" REFUSED ")).step_by(4) {
        let raw = unhex(line.split(' ').next().unwrap());
        // A frame transaction holds the proofs of its account's signers: it is read for the kind of account
        // its line was made for. Every other request can be read for either kind.
        let hybrid = raw[0] != 6 || i % 2 == 0;
        let (n, hash) = request(&mut f, &raw, hybrid).unwrap();
        let shown = screens(&f, usize::from(n));
        if raw[0] != 6 {
            // The same request for the other kind of account: another "Signed by", and the same digest, but
            // for an installation, which is of the account of the keys: other keys, another account.
            let (k, h) = request(&mut g, &raw, false).unwrap();
            assert!(k == n && screens(&g, usize::from(k)) != shown);
            assert_eq!(h == hash, raw[0] != 2);
        }
        for bit in 0..raw.len() * 8 {
            let mut m = raw.clone();
            m[bit / 8] ^= 1 << (bit % 8);
            match request(&mut g, &m, hybrid) {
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
            if let Ok((_, h)) = request(&mut g, &m, hybrid) {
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
        if request(&mut f, &raw, hybrid).is_err() {
            assert!(blank(&f));
        }
    }
}
