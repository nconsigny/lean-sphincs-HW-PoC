"""The life of a lean-account, every signature made by the app in Speculos (doc/HYBRID.md): the account of
the app's two keys is installed, pays, proves and adopts a list without ECDSA, pays with leanSPHINCS alone,
changes its wallet code in a validation update, and signs a message. Each digest is checked against
tests/lean_ref.py and each signature independently; LEAN_FIXTURE gets what lean-account's contracts are then
run on (test/Device.t.sol, test_device_life, in a scratch copy of that repository). Emulator phrases only."""

import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

from Crypto.Hash import keccak
from transport import Dev

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/signer"))
import k1
import lean_ref as L
import ref_pr90 as ref
import userop_ref as U

ref.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
ref.shake256 = lambda data, n: hashlib.shake_256(data).digest(n)
SIG, CHUNKS = ref.SIG, (ref.SIG + 239) // 240

# The contracts of lean-account's test of this life (test/Device.t.sol, DeviceLifeTest, run with
# `forge test --isolate`: each call a transaction of its own; test_emit_life prints these addresses).
CHAIN = 31337
FACTORY = bytes.fromhex("5991A2dF15A8F6A256D3Ec51E99254Cd3fb576A9")
PROXY_HASH = bytes.fromhex("713e0bc78ac9b346102709d2ea90a85521c4d0b3878f91b59306a95d60f73b92")
BOOTLOADER = bytes.fromhex("5B0091f49210e7B2A57B03dfE1AB9D08289d9294")
WALLET = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")
SECOND = bytes.fromhex("03A6a84cD762D9707A21605b548aaaB891562aAb")
RECIPIENT = bytes.fromhex("006217c47ffA5Eb3F3c92247ffFE22AD998242c5")
DEADLINE = 2_000_000_000

d = Dev()


def call(ins, *args, sw=0x9000, **kw):
    data, status = d.xfer(ins, *args, timeout_s=8, **kw)
    assert status == sw, (ins, hex(status), hex(sw), d.screen())
    return data


def sign(raw, digest, alone, expect):
    """One request through the review: the screens hold `expect`, the answer is `digest` and its signatures.
    Returns the account's packed signature and the leanSPHINCS signature alone."""
    chunks = [raw[i:i + 240] for i in range(0, len(raw), 240)]
    for i, chunk in enumerate(chunks[:-1]):
        call(12, i, 128, chunk)
    d.send(12, len(chunks) - 1, 1 if alone else 0, chunks[-1])
    assert d.recv(0.3) is None, d.screen()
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
    body = answer[0]
    assert body[:32] == digest, ("the digest", body[:32].hex(), digest.hex())
    ecdsa = b"" if alone else body[32:97]
    assert body[32 + len(ecdsa):] == SIG.to_bytes(2, "big")
    if not alone:
        assert k1.recover(digest, ecdsa) == owner
    d.tick(35)
    sig = b"".join(call(8, i) for i in range(CHUNKS))
    assert ref.verify(pk, digest + bytes(8), sig)
    packed = (b"" if alone else b"\x00\x41" + ecdsa) + SIG.to_bytes(2, "big") + sig
    return packed, sig


print(d.wait_screen(lambda s: "Post-quantum" in s))
d.pause()
owner = call(11)
d.send(9)
assert "key" in d.wait_screen(lambda s: "key" in s)
d.walk_to("Continue", settle=0.3)
d.press("both", settle=0.3)
answer, _ = d.ticks_until_answer(limit=700)
pk = answer[0]
d.tick(35)
both, alone = L.signers(owner, pk), L.signers(None, pk)
account = L.account_address(FACTORY, PROXY_HASH, both, 0)
x = lambda b: "0x" + b.hex()
out = {"owner": x(owner), "publicKey": x(pk), "account": x(account), "deadline": DEADLINE}

# 1. The installation of the wallet on the account of the device's keys: the device works the address out.
out["install"], _ = sign(L.wire_install(CHAIN, FACTORY, PROXY_HASH, 0, BOOTLOADER, WALLET, DEADLINE),
                         L.migration_hash(CHAIN, account, BOOTLOADER, WALLET, b"", DEADLINE), False,
                         ["Action=Install wallet code", "Your account=" + x(account), "Account index=0",
                          "Wallet code=" + x(WALLET), "Valid until=2033-05-18 03:33 UTC", "Chain ID=31337"])


def op_hash(op):
    return U.user_op_hash(CHAIN, U.ENTRY_POINT_V09, op)


def op_wire(op):
    return U.wire(CHAIN, U.ENTRY_POINT_V09, op)


# 2. A payment by both keys.
pay = U.pay(account, 0, RECIPIENT, 1_500_000_000_000_000_000)
out["pay"], _ = sign(op_wire(pay), op_hash(pay), False, ["Account=" + x(account), "Send=1.5 ETH", "To=" + x(RECIPIENT)])

# 3. The list without ECDSA: its key proves it (leanSPHINCS alone signs), then both keys adopt it.
_, out_prove = sign(L.wire_prove(CHAIN, account, alone), L.set_signers_hash(CHAIN, account, alone), True,
                    ["Action=Prove a signer list", "Account=" + x(account), "Signers after=1: PQ",
                     "Signer 1=PQ, this device's key"])
out["prove"] = x(out_prove)
rotate = dict(pay, nonce=1, callData=U.batch([(account, 0, L.call_set_signers(alone))]))
out["rotate"], _ = sign(op_wire(rotate), op_hash(rotate), False,
                        ["Account change=New signers", "Signers after=1: PQ", "Signer 1=PQ, this device's key", "Nonce=1"])

# 4. A payment by leanSPHINCS alone.
pay2 = dict(pay, nonce=2)
out["payAlone"], _ = sign(op_wire(pay2), op_hash(pay2), True, ["Send=1.5 ETH", "Nonce=2"])

# 5. Other wallet code in a validation update, with a payment. The update nonce is 2 by then (the installation,
#    then the change of signers).
pay3 = dict(pay, nonce=3)
out["update"], _ = sign(L.wire_update(CHAIN, U.ENTRY_POINT_V09, pay3, WALLET, 2, alone, SECOND),
                        L.validation_update_hash(CHAIN, account, WALLET, 2, alone, op_hash(pay3), SECOND), True,
                        ["Action=Update, then operation", "Account change=New wallet code", "New code=" + x(SECOND),
                         "Send=1.5 ETH", "Nonce=3"])

# 6. A message of an application: only its hash is shown, with a warning.
order = U.k(b"order")
out["order"], _ = sign(L.wire_message(CHAIN, account, order), L.message_hash(CHAIN, account, order), True,
                       ["Action=Sign a message hash", "Warning=Content not shown", "Hash 1/2=" + x(order[:16]),
                        "Hash 2/2=" + x(order[16:])])
# 7. An EOA that delegates to the wallet (EIP-7702): its first, sponsored operation stores the device's two
#    keys as its signers, and they sign it. The EOA's own key signed the setup (in lean-account's test, which
#    printed that signature; it is for the default phrase's keys).
EOA = bytes.fromhex("328809Bc894f92807417D2dAD6b7C998c1aFdac6")
DELEGATE = bytes.fromhex("c7183455a4C133Ae270771860664b6B7ec320bB1")
PAYMASTER = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")
AUTHORIZATION = bytes.fromhex(
    "80a2a613f6586bf81be6ab02aa672a267215a2e24a05ea2519c30ce095ae883c"
    "424e5bf4a19429524226f05f0b19c44d10a1126df956251fdfde734a7dad3dbc1b")
first = dict(sender=EOA, nonce=0, initCode=L.MARKER_7702 + L.call_initialize_sponsored(both, AUTHORIZATION), callData=b"",
             accountGasLimits=U.gas_word(499_999, 250_000), preVerificationGas=450_000, gasFees=U.gas_word(10**9, 2 * 10**9),
             paymasterAndData=PAYMASTER + U.gas_word(100_000, 0))
first_hash = L.delegated_op_hash(CHAIN, U.ENTRY_POINT_V09, first, DELEGATE)
if "TEST_BIP39" not in os.environ:
    assert first_hash.hex() == "de784fa615fb167267a87ae6ec3b2d71e0d0d9df79d7b5f49a5f37d9bbab45d9", first_hash.hex()
eoa_sig, _ = sign(L.wire_delegated(CHAIN, U.ENTRY_POINT_V09, first, DELEGATE), first_hash, False,
                  ["Action=Operation of your EOA", "Runs the code=" + x(DELEGATE), "Setup=Stores its signers",
                   "Signers after=2: ECDSA + PQ", "Signer 1=ECDSA, this device's key", "Signer 2=PQ, this device's key",
                   "Account=" + x(EOA), "Call=None",
                   "Paymaster=" + x(PAYMASTER)])
if os.environ.get("LEAN_FIXTURE_7702"):
    Path(os.environ["LEAN_FIXTURE_7702"]).write_text(json.dumps({"userOpHash": x(first_hash), "signature": x(eoa_sig)}) + "\n")
assert call(10)[1:5] == (8).to_bytes(4, "big")
for key in ("install", "pay", "rotate", "payAlone", "update", "order"):
    out[key] = x(out[key])
if os.environ.get("LEAN_FIXTURE"):
    Path(os.environ["LEAN_FIXTURE"]).write_text(json.dumps(out) + "\n")
    print("fixture written:", os.environ["LEAN_FIXTURE"])
print("PASS lean", sys.argv[1], "account", x(account))
