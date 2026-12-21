"""A user operation of a lean-account signed in Speculos by both keys, checked independently: the ECDSA key's
address against this script's own derivation, the hash against tests/userop_ref.py, the ECDSA signature by
recovering its signer, the leanSPHINCS signature with the upstream reference. Writes the fixture that
lean-account's contracts are then run on (HYBRID_FIXTURE). Only public emulator phrases."""

import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path

from Crypto.Hash import keccak
from transport import Dev

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/signer"))
import ref_pr90 as ref
import userop_ref as U

ref.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
ref.shake256 = lambda data, n: hashlib.shake_256(data).digest(n)

# secp256k1, in the few lines this test needs.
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
    return U.k(point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[12:]


def recover(h, sig):
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    assert v in (27, 28) and 0 < r < N and 0 < s <= N // 2, "r, s in range, s in the lower half, v 27 or 28"
    y = pow((pow(r, 3, P) + 7) % P, (P + 1) // 4, P)
    if y % 2 != v - 27:
        y = P - y
    z = int.from_bytes(h, "big")
    return address(add(mul(s * pow(r, -1, N) % N, (r, y)), mul(-z * pow(r, -1, N) % N, G)))


def derive(master, seed, path):
    m = hmac.digest(master, seed, "sha512")
    for index in path:
        m = hmac.digest(m[32:], b"\0" + m[:32] + (index | 2**31).to_bytes(4, "big"), "sha512")
    return m[:32]


seed = bytes.fromhex(os.environ.get(
    "TEST_BIP39",
    "b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564"))
PATH = (44, 1272979177, 0, 0, 0)
expected_pk, _ = ref.keygen(derive(b"leanSPHINCS seed", seed, PATH), 10)
d_k1 = int.from_bytes(derive(b"leanSPHINCS k1 seed", seed, PATH), "big")
assert 0 < d_k1 < N
owner = address(mul(d_k1, G))

d = Dev()
SIG = ref.SIG


def call(ins, *args, sw=0x9000, **kw):
    data, status = d.xfer(ins, *args, timeout_s=8, **kw)
    assert status == sw, (ins, hex(status), hex(sw), d.screen())
    return data


def send_op(raw):
    """The operation in chunks of 240 bytes. The answer to the last one, or None when a review opens."""
    chunks = [raw[i:i + 240] for i in range(0, len(raw), 240)]
    for i, chunk in enumerate(chunks[:-1]):
        call(12, i, 128, chunk)
    d.send(12, len(chunks) - 1, 0, chunks[-1])
    return d.recv(0.3)


def pages():
    out = [d.screen()]
    for _ in range(40):
        if "Sign transaction" in out[-1]:
            return out
        out.append(d.press("right", settle=0.3)[0])
    raise RuntimeError(out[-6:])


print(d.wait_screen(lambda s: "demo" in s))
d.pause()
# The ECDSA key needs no leanSPHINCS key: its address before anything else.
assert call(11) == owner, (call(11).hex(), owner.hex())
call(11, 1, sw=0x6A86)
call(11, data=b"\0", sw=0x6A87)
d.send(9)
assert "key" in d.wait_screen(lambda s: "key" in s)
d.walk_to("Continue", settle=0.3)
d.press("both", settle=0.3)
answer, ticks = d.ticks_until_answer(limit=700)
assert answer == (expected_pk, 0x9000), answer
d.tick(35)

# The operation of lean-account's own test (test/Device.t.sol in a scratch copy of that repository): its
# default account pays 1.5 ether.
SENDER = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")
RECIPIENT = bytes.fromhex("006217c47ffA5Eb3F3c92247ffFE22AD998242c5")
CHAIN = 31337
op = U.pay(SENDER, 0, RECIPIENT, 1_500_000_000_000_000_000)
raw = U.wire(CHAIN, U.ENTRY_POINT_V09, op)
h = U.user_op_hash(CHAIN, U.ENTRY_POINT_V09, op)

# Refused before any screen: another EntryPoint, a byte too many, a call that is not a payment.
for bad, why in ((U.wire(CHAIN, bytes(20), op), "another EntryPoint"), (raw + b"\0", "a byte after"),
                 (U.wire(CHAIN, U.ENTRY_POINT_V09, dict(op, callData=U.batch([(RECIPIENT, 0, b"\x12\x34\x56\x78")]))), "an unknown call")):
    assert send_op(bad) == (b"", 0x6A80), why
    assert "demo" in d.screen(), d.screen()

# A rejection: no answer but 6985, nothing readable, the counter where it was.
assert send_op(raw) is None
assert "Review operation" in d.wait_screen(lambda s: "Review operation" in s), d.screen()
call(8, sw=0x6901)
shown = pages()
print(shown)
assert re.search(r"Account \((\d+%|ready)\)", shown[1]), "every page's title carries the signature's progress"
flat = re.sub(r" \((\d+%|ready)\)", "", "".join(shown)).replace(" | ", "")
for want in ("Account0x" + SENDER.hex(), "Send1.5 ETH", "To0x" + RECIPIENT.hex(),
             "Max fees0.0053 ETH", "Chain ID31337", "Nonce0", "Signature"):
    assert want in flat, (want, flat)
d.press("right", settle=0.3)
assert "Reject" in d.screen(), d.screen()
d.press("both", settle=0.3)
answer, _ = d.ticks_until_answer(limit=100)
assert answer == (b"", 0x6985), answer
d.tick(35)
call(8, sw=0xB008)
assert call(10)[1:5] == bytes(4)

# The approval: the hash, the ECDSA signature, then the leanSPHINCS signature in chunks.
assert send_op(raw) is None
assert "Review operation" in d.wait_screen(lambda s: "Review operation" in s), d.screen()
d.tick(120)
d.walk_to("Sign transaction", settle=0.3)
d.press("both", settle=0.3)
answer, ticks = d.ticks_until_answer(limit=300)
assert answer is not None and answer[1] == 0x9000 and len(answer[0]) == 99, answer
got_hash, ecdsa, length = answer[0][:32], answer[0][32:97], answer[0][97:]
assert got_hash == h, (got_hash.hex(), h.hex())
assert length == SIG.to_bytes(2, "big")
assert recover(h, ecdsa) == owner, "the ECDSA signature is the owner's, over the operation's hash"
assert recover(U.k(b"another"), ecdsa) != owner
d.tick(35)
sig = b"".join(call(8, i) for i in range((SIG + 239) // 240))
m = h + bytes(8)
assert len(sig) == SIG and ref.verify(expected_pk, m, sig), "the leanSPHINCS signature of the hash and eight zero bytes"
assert not ref.verify(expected_pk, h + b"LST\1" + bytes(4), sig)
assert call(10)[1:5] == (1).to_bytes(4, "big")
# The same operation again: the same two signatures (both are deterministic).
assert send_op(raw) is None
d.wait_screen(lambda s: "Review operation" in s)
d.walk_to("Sign transaction", settle=0.3)
d.press("both", settle=0.3)
again, _ = d.ticks_until_answer(limit=300)
assert again == answer
fixture = os.environ.get("HYBRID_FIXTURE")
if fixture:
    Path(fixture).write_text(json.dumps({
        "owner": "0x" + owner.hex(), "publicKey": "0x" + expected_pk.hex(), "userOpHash": "0x" + h.hex(),
        "signature": "0x" + (b"\x00\x41" + ecdsa + SIG.to_bytes(2, "big") + sig).hex()}) + "\n")
    print("fixture written:", fixture)
print("PASS hybrid", sys.argv[1], "owner 0x" + owner.hex())
