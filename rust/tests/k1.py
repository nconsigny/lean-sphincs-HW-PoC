"""secp256k1 in the few lines the tests need: a public key's address, and the signer of an ECDSA signature."""

from Crypto.Hash import keccak

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    lam = (3 * a[0] * a[0] * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def mul(k, point):
    out = None
    while k:
        if k & 1:
            out = add(out, point)
        point = add(point, point)
        k >>= 1
    return out


def address(point):
    data = point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
    return keccak.new(digest_bits=256, data=data).digest()[12:]


def recover(h, sig):
    """The address that signed the 32-byte h with r || s || v (s in the lower half, v 27 or 28)."""
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    assert v in (27, 28) and 0 < r < N and 0 < s <= N // 2, "r, s in range, s in the lower half, v 27 or 28"
    y = pow((pow(r, 3, P) + 7) % P, (P + 1) // 4, P)
    if y % 2 != v - 27:
        y = P - y
    z = int.from_bytes(h, "big")
    return address(add(mul(s * pow(r, -1, N) % N, (r, y)), mul(-z * pow(r, -1, N) % N, G)))


def sign(d, h):
    """A signature of the 32-byte h by the private key d, as r || s || v (s in the lower half). The nonce is
    derived from d and h: enough for a test key."""
    z = int.from_bytes(h, "big")
    k = int.from_bytes(keccak.new(digest_bits=256, data=d.to_bytes(32, "big") + h).digest(), "big") % N or 1
    point = mul(k, G)
    r = point[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    odd = point[1] & 1
    if s > N // 2:
        s, odd = N - s, odd ^ 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + odd])
