//! Fixed SLIP-0010 path for leanSPHINCS:160-v1 and legacy path helpers for stand.

/// m/44'/1272979177'/0'/0'/0'. Only account 0 and index 0 are supported.
/// The scheme number is the CRC-32 of the ASCII name leanSPHINCS.
pub const PR90_PATH: [u32; 5] = [
    0x8000_002C,
    0xCBE0_1EE9,
    0x8000_0000,
    0x8000_0000,
    0x8000_0000,
];

// Only the historical stand target computes a parameter index.
const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const ROT: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

pub(crate) const fn keccak_f(mut a: [u64; 25]) -> [u64; 25] {
    let mut round = 0;
    while round < 24 {
        let mut c = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            x += 1;
        }
        x = 0;
        while x < 5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            let mut y = 0;
            while y < 5 {
                a[x + 5 * y] ^= d;
                y += 1;
            }
            x += 1;
        }
        let mut b = [0u64; 25];
        x = 0;
        while x < 5 {
            let mut y = 0;
            while y < 5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
                y += 1;
            }
            x += 1;
        }
        x = 0;
        while x < 5 {
            let mut y = 0;
            while y < 5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
                y += 1;
            }
            x += 1;
        }
        a[0] ^= RC[round];
        round += 1;
    }
    a
}

/// Keccak-256 (the padding 0x01) of at most 135 bytes: one block. `len` bytes of `data` are hashed.
pub const fn keccak256_one_block(data: &[u8; 135], len: usize) -> [u8; 32] {
    assert!(len <= 135);
    let mut block = [0u8; 136];
    let mut i = 0;
    while i < len {
        block[i] = data[i];
        i += 1;
    }
    block[len] ^= 0x01;
    block[135] ^= 0x80;
    let mut a = [0u64; 25];
    i = 0;
    while i < 17 {
        let mut w = 0u64;
        let mut j = 0;
        while j < 8 {
            w |= (block[8 * i + j] as u64) << (8 * j);
            j += 1;
        }
        a[i] = w;
        i += 1;
    }
    let a = keccak_f(a);
    let mut out = [0u8; 32];
    i = 0;
    while i < 32 {
        out[i] = (a[i / 8] >> (8 * (i % 8))) as u8;
        i += 1;
    }
    out
}

const fn put_dec(buf: &mut [u8; 40], mut at: usize, v: u32) -> usize {
    // one to three decimal digits, no leading zero
    assert!(v < 1000);
    if v >= 100 {
        buf[at] = b'0' + (v / 100) as u8;
        at += 1;
    }
    if v >= 10 {
        buf[at] = b'0' + ((v / 10) % 10) as u8;
        at += 1;
    }
    buf[at] = b'0' + (v % 10) as u8;
    at + 1
}

const fn put_str(buf: &mut [u8; 40], mut at: usize, s: &[u8]) -> usize {
    let mut i = 0;
    while i < s.len() {
        buf[at] = s[i];
        at += 1;
        i += 1;
    }
    at
}

/// The 40-byte context string of a parameter set, "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" for the set of
/// lean-sphincs commit 898685d. A parameter set whose string is not exactly 40 bytes does not compile.
pub const fn context(
    n: u32,
    [h0, h1, htop]: [u32; 3],
    k: u32,
    a: u32,
    w: u32,
    v: u32,
    t: u32,
) -> [u8; 40] {
    let mut b = [0u8; 40];
    let mut at = put_str(&mut b, 0, b"leanSPHINCS:n");
    at = put_dec(&mut b, at, n);
    at = put_str(&mut b, at, b":h");
    at = put_dec(&mut b, at, h0);
    at = put_str(&mut b, at, b".");
    at = put_dec(&mut b, at, h1);
    at = put_str(&mut b, at, b".");
    at = put_dec(&mut b, at, htop);
    at = put_str(&mut b, at, b":k");
    at = put_dec(&mut b, at, k);
    at = put_str(&mut b, at, b"a");
    at = put_dec(&mut b, at, a);
    at = put_str(&mut b, at, b"w");
    at = put_dec(&mut b, at, w);
    at = put_str(&mut b, at, b"v");
    at = put_dec(&mut b, at, v);
    at = put_str(&mut b, at, b"T");
    at = put_dec(&mut b, at, t);
    assert!(at == 40);
    b
}

/// s = BE32(Keccak-256("leanSPHINCS path" || BE32(scheme_id) || context)[0..4)) AND 0x7FFFFFFF.
pub const fn param_index(scheme_id: u32, context: &[u8; 40]) -> u32 {
    let mut d = [0u8; 135];
    let tag = b"leanSPHINCS path";
    let mut i = 0;
    while i < 16 {
        d[i] = tag[i];
        i += 1;
    }
    d[16] = (scheme_id >> 24) as u8;
    d[17] = (scheme_id >> 16) as u8;
    d[18] = (scheme_id >> 8) as u8;
    d[19] = scheme_id as u8;
    i = 0;
    while i < 40 {
        d[20 + i] = context[i];
        i += 1;
    }
    let h = keccak256_one_block(&d, 60);
    (((h[0] as u32) << 24) | ((h[1] as u32) << 16) | ((h[2] as u32) << 8) | (h[3] as u32))
        & 0x7FFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn keccak256_known_answers() {
        // Keccak-256 of the empty string and of "abc" (the well-known values).
        let d = [0u8; 135];
        assert_eq!(
            hex(&keccak256_one_block(&d, 0)),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        let mut d = [0u8; 135];
        d[..3].copy_from_slice(b"abc");
        assert_eq!(
            hex(&keccak256_one_block(&d, 3)),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn context_and_index_of_this_parameter_set() {
        let c = context(18, [5, 5, 18], 16, 10, 16, 36, 340);
        assert_eq!(&c, b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T340");
        assert_eq!(param_index(0x898685D6, &c), 0x149E_422D);
        assert_eq!(param_index(0x898685D6, &c), 345_915_949);
    }

    #[test]
    fn pr90_fixed_hardened_path() {
        let expected = [44u32, 1_272_979_177, 0, 0, 0].map(|i| i | (1 << 31));
        assert_eq!(PR90_PATH, expected);
    }

    #[test]
    fn another_target_sum_is_another_index() {
        let c = context(18, [5, 5, 18], 16, 10, 16, 36, 330);
        assert_eq!(&c, b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T330");
        assert_eq!(param_index(0x898685D6, &c), 0x60B2_F641);
    }
}
