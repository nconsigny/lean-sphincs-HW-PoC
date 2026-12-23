"""A frame transaction (EIP-8141 at the revision hegota-devnet-1 pins) signed in Speculos by both keys, then
by leanSPHINCS alone: the signature hash against tests/frame_ref.py (which reproduces the EIP's vector), and
each proof as the EIP's two protocol verifiers check it. Only public emulator phrases."""

import hashlib
import sys
from pathlib import Path

from Crypto.Hash import keccak
from transport import Dev

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/signer"))
import frame_ref as F
import k1
import lean_ref as L
import ref_pr90 as ref

ref.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
ref.shake256 = lambda data, n: hashlib.shake_256(data).digest(n)
SIG, CHUNKS = ref.SIG, (ref.SIG + 239) // 240
d = Dev()


def call(ins, *args, sw=0x9000, **kw):
    data, status = d.xfer(ins, *args, timeout_s=8, **kw)
    assert status == sw, (ins, hex(status), hex(sw), d.screen())
    return data


def send(payload, alone):
    raw = F.wire(payload)
    chunks = [raw[i:i + 240] for i in range(0, len(raw), 240)]
    for i, chunk in enumerate(chunks[:-1]):
        call(12, i, 128, chunk)
    d.send(12, len(chunks) - 1, 1 if alone else 0, chunks[-1])
    return d.recv(0.3)


def sign(payload, alone, expect):
    assert send(payload, alone) is None, d.screen()
    assert "Review operation" in d.wait_screen(lambda s: "Review operation" in s), d.screen()
    pages = [d.screen()]
    while "Sign transaction" not in pages[-1]:
        pages.append(d.press("right", settle=0.3)[0])
        assert len(pages) < 40, pages
    flat = "".join(pages).replace(" | ", "")
    for want in expect + ["Signed by" + ("leanSPHINCS" if alone else "ECDSA + leanSPHINCS")]:
        assert want.replace("=", "") in flat, (want, pages)
    d.press("both", settle=0.3)
    answer, _ = d.ticks_until_answer(limit=400)
    assert answer is not None and answer[1] == 0x9000, answer
    wide = F.sig_hash_40(payload)
    body = answer[0]
    assert body[:32] == wide[:32], "the first 32 bytes of the signature hash"
    ecdsa = b"" if alone else body[32:97]
    d.tick(35)
    sig = b"".join(call(8, i) for i in range(CHUNKS))
    # The draft's leansphincs_verifier: key (40) | msg (40) | signature, over the whole 40-byte hash.
    assert ref.verify(pk, wide, sig), "leanSPHINCS over the 40-byte signature hash"
    assert not ref.verify(pk, wide[:32] + bytes(8), sig)
    if not alone:
        # The draft's secp256k1_verifier: v (0 or 1) | r | s over the first 32 bytes, recovering the key.
        proof = bytes([ecdsa[64] - 27]) + ecdsa[:64]
        assert proof[0] in (0, 1) and k1.recover(wide[:32], ecdsa) == owner
    return wide


x = lambda b: "0x" + b.hex()
print(d.wait_screen(lambda s: "Post-quantum" in s))
d.pause()
owner = call(11)
d.send(9)
assert "key" in d.wait_screen(lambda s: "key" in s)
d.walk_to("Continue", settle=0.3)
d.press("both", settle=0.3)
pk = d.ticks_until_answer(limit=700)[0][0]
d.tick(35)
SENDER = bytes.fromhex("11" * 20)
TO = bytes.fromhex("33" * 20)
approve = F.frame(F.VERIFY, b"", bytes.fromhex("4334241b"), flags=3)
pay = F.frame(F.SENDER, TO, b"", value=1_500_000_000_000_000_000)

# Both keys: their two proofs, the account's approval, a payment.
both = F.elided(31337, 7, SENDER, [F.ecdsa_proof(owner), F.leansphincs_proof(pk), approve, pay], 10**16, 10**9)
sign(both, False, ["Action=Frame transaction", "Account=" + x(SENDER), "ECDSA proof=" + x(owner), "PQ proof 1/2=" + x(pk[:20]),
                   "PQ proof 2/2=" + x(pk[20:]), "Approves=Execution and payment", "Send=1.5 ETH", "To=" + x(TO),
                   "Max fees=0.01 ETH", "Chain ID=31337", "Nonce=7"])

# leanSPHINCS alone, and a change of the account: the list without ECDSA.
alone = L.signers(None, pk)
rotate = F.elided(31337, 8, SENDER, [F.leansphincs_proof(pk), approve, F.frame(F.SENDER, b"", F.call_set_signers(alone))], 10**16, 0)
sign(rotate, True, ["PQ proof 1/2=" + x(pk[:20]), "Account change=New signers", "Signers after=1: PQ",
                    "Signer 1=PQ, this device's key", "Nonce=8"])

# Refused before any screen: a transaction without the device's proofs; both signers asked for one that
# has the leanSPHINCS proof alone; a frame the review cannot show.
other = F.elided(31337, 9, SENDER, [F.leansphincs_proof(bytes(range(40))), approve, pay], 10**16, 0)
assert send(other, True) == (b"", 0x6A80)
assert send(rotate, False) == (b"", 0x6A80)
unknown = F.elided(31337, 9, SENDER, [F.leansphincs_proof(pk), approve, F.frame(F.SENDER, TO, b"\x12\x34\x56\x78")], 10**16, 0)
assert send(unknown, True) == (b"", 0x6A80)
assert call(10)[1:5] == (2).to_bytes(4, "big")
print("PASS frame", sys.argv[1], "owner", x(owner))
