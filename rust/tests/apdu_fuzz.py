"""Random and malformed APDUs against the app in Speculos, checked against a model of the host protocol.

Only public emulator test phrases. A fixed seed (FUZZ_SEED), so a failure repeats; FUZZ_CASES per phase.

Three phases: without a key, with a key, and with a released signature. For every command the model below
says the status word, the data, and whether a screen opens instead of an answer. Whatever is sent:
  - the app answers (or shows the one screen the command asks for) and stays alive;
  - no signature byte is readable except after the one approval this script gives;
  - the signature counter moves only by that approval;
  - a command during a review is answered 6901 and changes nothing.
"""

import hashlib
import os
import random
import struct
import sys
from collections import Counter
from pathlib import Path

from Crypto.Hash import keccak
from transport import Dev
import userop_ref as U

pr90 = sys.argv[1] == "pr90"
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/signer"))
if pr90:
    import ref_pr90 as ref
else:
    import ref
ref.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
ref.shake256 = lambda data, n: hashlib.shake_256(data).digest(n)

rng = random.Random(int(os.environ.get("FUZZ_SEED", "20261219")))
CASES = int(os.environ.get("FUZZ_CASES", "1500"))
model_name = os.environ.get("DEVICE", "nanosplus")
touch = model_name in ("flex", "stax")
NAME = b"leanSPHINCS PR90" if pr90 else b"leanSPHINCS"
MAX_TX, MAX_OP, CHUNKS = 510, 2048, (ref.SIG + 239) // 240
d = Dev()
seen = Counter()


def raw(apdu, timeout=4.0):
    d.sock.sendall(struct.pack(">I", len(apdu)) + apdu)
    return d.recv(timeout)


def apdu(cla, ins, p1, p2, data):
    return bytes([cla, ins, p1, p2, len(data)]) + data


def tap(x, y, ticks=2):
    d._post("/finger", dict(x=x, y=y, action="press"))
    d.tick(ticks)
    d._post("/finger", dict(x=x, y=y, action="release"))
    d.tick(2)


def click(text):
    assert text in d.wait_screen(lambda s: text in s), d.screen()
    item = next(e for e in d._get("/events?currentscreenonly=true")["events"] if e["text"] == text)
    tap(item["x"] + 8, item["y"] + 10)


def home():
    d.tick(35)
    screen = d.wait_screen(lambda s: "demo" in s or "leanSPHINCS" in s, timeout=0.6)
    if "demo" not in screen and "leanSPHINCS" not in screen:
        d.press("both")


def refuse(kind):
    """Refuses the screen that is open: a key creation, a public key or a transaction."""
    if touch:
        if kind == "create":
            click("Cancel")
        elif kind == "key":
            click("Cancel")
        else:
            click("Reject")
            click("Yes, reject")
    else:
        text = {"create": "Cancel", "key": "Cancel", "review": "Reject transaction"}[kind]
        d.walk_to(text, settle=0.3)
        d.press("both", settle=0.3)


def well_formed(tx):
    if len(tx) < 55 or len(tx) > MAX_TX or tx[0] != 1:
        return False
    memo = tx[55:]
    return (
        int.from_bytes(tx[53:55], "big") == len(memo)
        and all(32 <= b <= 126 for b in memo)
        and not memo.startswith(b" ")
        and not memo.endswith(b" ")
        and b"  " not in memo
    )


class Model:
    """The host protocol of rust/README.md, written again here."""

    def __init__(self):
        self.key = False
        self.sig = False
        self.rx, self.next = b"", 0
        self.rxop, self.nextop = b"", 0

    def reset_rx(self):
        self.rx, self.next = b"", 0

    def reset_rxop(self):
        self.rxop, self.nextop = b"", 0

    def expect(self, cla, ins, p1, p2, data):
        """(sw, data or None for "not checked", screen): what the app must do with this command."""
        if cla != 0xE0:
            # Answered by the SDK before the app sees it: a transaction being received is not interrupted.
            return 0x6E00, b"", None
        # A chunk continues only the message of its own command.
        if ins != 6:
            self.reset_rx()
        if ins != 12:
            self.reset_rxop()
        if pr90 and ins == 12:
            # A chunk of a user operation. What random bytes complete is never an operation: 6A80.
            self.sig = False
            if p1 == 0:
                self.reset_rxop()
            # P2 of the last chunk: 00 an account of both signers, 01 of leanSPHINCS alone.
            if p1 != self.nextop or p1 == 255 or p2 not in (0, 1, 128) or (p1 == 254 and p2 == 128):
                self.reset_rxop()
                return 0x6A86, b"", None
            if len(self.rxop) + len(data) > MAX_OP or (p2 == 128 and not data):
                self.reset_rxop()
                return 0x6A87, b"", None
            self.rxop += data
            if p2 == 128:
                self.nextop = p1 + 1
                return 0x9000, b"", None
            whole, self.rxop, self.nextop = self.rxop, b"", 0
            if not self.key:
                return 0xB007, b"", None  # a request is read with the device's keys: no key, no reading
            if whole not in self.operations:
                return 0x6A80, b"", None
            return None, None, "review"
        if ins != 6:
            if ins not in (3, 4, 5, 8, 9, 10) and not (pr90 and ins == 11):
                return 0x6D00, b"", None
            if p2 != 0 or not (p1 == 0 or ins == 8 or (ins == 5 and p1 == 1)):
                return 0x6A86, b"", None
            if data:
                return 0x6A87, b"", None
            if ins == 3:
                return 0x9000, bytes([0, 9, 0]), None
            if ins == 4:
                return 0x9000, NAME, None
            if ins == 5:
                if not self.key:
                    return 0xB007, b"", None
                return (None, None, "key") if p1 == 1 else (0x9000, self.pk, None)
            if ins == 8:
                if p1 >= CHUNKS:
                    return 0x6A86, b"", None
                if not self.sig:
                    return 0xB008, b"", None
                return 0x9000, self.signature[240 * p1 : 240 * p1 + 240], None
            if ins == 9:
                return (0xB009, b"", None) if self.key else (None, None, "create")
            if ins == 11:
                return 0x9000, self.owner, None
            return 0x9000, None, None  # 10: checked by its caller
        # A transaction chunk. Any of them ends a released signature.
        self.sig = False
        if p1 == 0:
            self.reset_rx()
        if p1 != self.next or p1 == 255 or p2 not in (0, 128) or (p1 == 254 and p2 != 0):
            self.reset_rx()
            return 0x6A86, b"", None
        if len(self.rx) + len(data) > MAX_TX or (p2 and not data):
            self.reset_rx()
            return 0x6A87, b"", None
        self.rx += data
        if p2:
            self.next = p1 + 1
            return 0x9000, b"", None
        tx = self.rx
        self.reset_rx()
        if not well_formed(tx):
            return 0x6A80, b"", None
        if not self.key:
            return (0xB007, b"", None)
        return None, None, "review"


m = Model()
m.operations = set()  # the user operations this script has made: the only ones that open a review


def valid_tx():
    memo = b" ".join(
        bytes(rng.randrange(33, 127) for _ in range(rng.randrange(1, 9))) for _ in range(rng.randrange(0, 5))
    )
    return b"\1" + bytes(rng.randrange(256) for _ in range(52)) + len(memo).to_bytes(2, "big") + memo


def operation():
    """A user operation of a lean-account: one or two payments or token transfers."""
    calls = []
    for _ in range(rng.randrange(1, 3)):
        to = bytes(rng.randrange(256) for _ in range(20))
        if rng.randrange(2):
            calls.append((to, rng.randrange(2**70), b""))
        else:
            calls.append((to, 0, U.erc20_transfer(bytes(rng.randrange(256) for _ in range(20)), rng.randrange(2**80))))
    op = dict(sender=bytes(rng.randrange(256) for _ in range(20)), nonce=rng.randrange(2**32), initCode=b"",
              callData=U.batch(calls), accountGasLimits=U.gas_word(rng.randrange(1, 10**6), rng.randrange(1, 10**6)),
              preVerificationGas=rng.randrange(1, 10**5), gasFees=U.gas_word(1, rng.randrange(1, 10**10)),
              paymasterAndData=b"")
    return U.wire(rng.choice([1, 31337]), U.ENTRY_POINT_V09, op)


def random_command():
    """A command, biased to the ones that get far."""
    kind = rng.randrange(22 if pr90 else 20)
    if kind >= 20:  # a chunk of a user operation, mostly the one that is expected
        p1 = m.nextop if rng.randrange(8) else rng.choice([0, 1, 254, 255, rng.randrange(256)])
        p2 = rng.choice([0, 128, 128, 128, 1, 2, rng.randrange(256)])
        n = rng.choice([0, 1, 177, 240, 255, rng.randrange(256)])
        return 0xE0, 12, p1, p2, bytes(rng.randrange(256) for _ in range(n))
    cla = 0xE0 if rng.randrange(12) else rng.randrange(256)
    if cla == 0xB0:
        cla = 0xB1  # B0 is the system's class, answered by the SDK (B0 A7 leaves the app): not the app's protocol
    if kind < 7:  # a transaction chunk, mostly the one that is expected
        p1 = m.next if rng.randrange(8) else rng.choice([0, 1, 2, 254, 255, rng.randrange(256)])
        p2 = rng.choice([0, 128, 128, 128, 128, 1, 0x40, rng.randrange(256)])
        n = rng.choice([0, 1, 2, 54, 55, 56, 200, 240, 255, rng.randrange(256)])
        return cla, 6, p1, p2, bytes(rng.randrange(256) for _ in range(n))
    if kind < 9:  # a whole transaction in one chunk, valid or one byte off
        tx = bytearray(valid_tx())
        if rng.randrange(3) == 0:
            tx[rng.randrange(len(tx))] ^= 1 << rng.randrange(8)
        return cla, 6, 0, 0, bytes(tx)
    ins = rng.choice([3, 4, 5, 8, 9, 10, 10, 8, 5, 11, rng.randrange(256), rng.randrange(16)])
    p1 = rng.choice([0, 0, 0, 1, CHUNKS - 1, CHUNKS, 255, rng.randrange(256)])
    p2 = rng.choice([0, 0, 0, 0, 1, 128, rng.randrange(256)])
    n = rng.choice([0, 0, 0, 0, 1, 32, ref.MSG_LEN, 255])
    return cla, ins, p1, p2, bytes(rng.randrange(256) for _ in range(n))


def info():
    data, sw = raw(apdu(0xE0, 10, 0, 0, b""))
    assert sw == 0x9000 and len(data) == 13, (data.hex(), hex(sw))
    return data


def step(count):
    changed = False
    if pr90 and rng.randrange(25) == 0:
        # A whole user operation, valid or with one bit changed, in its chunks: only the last may open a screen.
        whole = bytearray(operation())
        if rng.randrange(3):
            m.operations.add(bytes(whole))
        else:
            whole[rng.randrange(1, len(whole))] ^= 1 << rng.randrange(8)
            assert bytes(whole) not in m.operations
            changed = True
        chunks = [bytes(whole[i:i + 240]) for i in range(0, len(whole), 240)]
        for i, chunk in enumerate(chunks[:-1]):
            assert m.expect(0xE0, 12, i, 128, chunk)[0] == 0x9000
            assert raw(apdu(0xE0, 12, i, 128, chunk)) == (b"", 0x9000)
        cla, ins, p1, p2, data = 0xE0, 12, len(chunks) - 1, rng.randrange(2), chunks[-1]
    else:
        cla, ins, p1, p2, data = random_command()
    want_sw, want_data, screen = m.expect(cla, ins, p1, p2, data)
    if changed and want_sw == 0x6A80:
        want_sw = None  # (one changed bit can leave an operation the app shows, or one it refuses)
    answer = raw(apdu(cla, ins, p1, p2, data), 0.4 if screen or want_sw is None else 4.0)
    if want_sw is None and screen is None:
        if answer is None:
            screen = "review" if m.key else None
            assert screen, "a review without a key"
        else:
            assert answer in ((b"", 0x6A80), (b"", 0xB007)), answer
            seen[(ins, "changed bit refused")] += 1
            return
    label = (ins if cla == 0xE0 else "cla", screen or hex(want_sw))
    seen[label] += 1
    if screen is None:
        assert answer is not None, ("no answer", cla, ins, p1, p2, data.hex(), d.screen())
        got, sw = answer
        assert sw == want_sw, ("status", hex(sw), hex(want_sw), cla, ins, p1, p2, data.hex())
        if want_data is not None:
            assert got == want_data, ("data", got.hex(), cla, ins, p1, p2)
        else:
            assert len(got) == 13 and got[1:5] == count.to_bytes(4, "big") and got[0] == (2 if m.key else 0), got.hex()
        return
    assert answer is None, ("an answer where a screen was due", answer, ins, p1, p2)
    word = {"create": "key", "key": "Verify", "review": "Review "}[screen]
    assert word in d.wait_screen(lambda s: word in s), (screen, d.screen())
    # A command during the screen: refused by the SDK, the screen stays, nothing is readable.
    for _ in range(rng.randrange(3)):
        c2 = random_command()
        other = raw(apdu(*c2))
        assert other == (b"", 0x6901), (other, c2)
    if screen == "review":
        d.tick(rng.choice([0, 1, 5, 60]))
    refuse(screen)
    answer, _ = d.ticks_until_answer(limit=220)
    assert answer == (b"", 0x6985), (screen, answer, d.screen())
    home()
    assert raw(apdu(0xE0, 8, 0, 0, b"")) == (b"", 0xB008)


def malformed():
    """Frames that are not a short APDU with its Lc: refused without data, or dropped if shorter than a
    header. (A bare header is a command with Lc = 0.)"""
    cases = [b"", b"\xe0", b"\xe0\x03", b"\xe0\x03\x00", b"\xe0\x03\x00\x00", b"\xe0\x0a\x00\x00"]
    for _ in range(60):
        c = bytearray(apdu(0xE0, rng.choice([3, 5, 6, 8, 9, 10]), 0, 0, bytes(rng.randrange(256) for _ in range(rng.randrange(40)))))
        how = rng.randrange(4)
        if how == 0:
            c[4] = (c[4] + rng.randrange(1, 255)) % 256  # Lc that is not the length
        elif how == 1:
            del c[rng.randrange(4, len(c)) :]  # cut short
        elif how == 2:
            c += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300)))  # bytes after the data
        else:
            c[4:5] = b"\x00" + (len(c[5:]) + rng.randrange(2)).to_bytes(2, "big")  # an extended length, or one off
        cases.append(bytes(c))
    for c in cases:
        answer = raw(c, 3.0)
        if answer is None:
            # Dropped without an answer (seen for an empty frame, and for frames longer than the 260 bytes
            # of a short APDU plus a few): the app must still be there.
            seen[("malformed", "dropped", "empty" if not c else "too long")] += 1
            assert (len(c) < 4 or len(c) > 262) and len(info()) == 13, ("no answer", c.hex(), d.screen())
            continue
        got, sw = answer
        seen[("malformed", hex(sw))] += 1
        lc_ok = (
            len(c) == 4
            or (len(c) >= 5 and c[4] == len(c) - 5)
            or (len(c) >= 7 and c[4] == 0 and int.from_bytes(c[5:7], "big") == len(c) - 7)  # an extended length
        )
        assert lc_ok or sw != 0x9000, ("a malformed frame was accepted", c.hex(), got.hex())
        if sw != 0x9000:
            assert got == b"", (c.hex(), got.hex())
    assert "Review" not in d.screen() and "key" not in d.screen().replace("PR90", ""), d.screen()
    assert raw(apdu(0xE0, 3, 0, 0, b"")) == (bytes([0, 9, 0]), 0x9000)  # (ends what a frame may have begun)
    m.reset_rx()


print(d.wait_screen(lambda s: "demo" in s or "leanSPHINCS" in s))
d.pause()
if pr90:
    m.owner, sw = raw(apdu(0xE0, 11, 0, 0, b""))
    assert sw == 0x9000 and len(m.owner) == 20, (m.owner.hex(), hex(sw))
assert info()[0] == 0
malformed()
for _ in range(CASES):
    step(0)
assert info()[0] == 0 and info()[1:5] == bytes(4)
print("no key:", dict(sorted(seen.items(), key=str)))
seen.clear()

# The key, with consent.
d.send(9)
assert "key" in d.wait_screen(lambda s: "key" in s)
if touch:
    click("Continue")
else:
    d.walk_to("Continue", settle=0.3)
    d.press("both", settle=0.3)
answer, ticks = d.ticks_until_answer(limit=700)
assert answer and answer[1] == 0x9000 and len(answer[0]) == ref.MSG_LEN, answer
m.key, m.pk = True, answer[0]
home()
malformed()
for _ in range(CASES):
    step(0)
assert info()[1:5] == bytes(4) and info()[9] == 0
print("key:", dict(sorted(seen.items(), key=str)))
seen.clear()

# One approval, then the same commands around the released signature.
tx = valid_tx()
msg = ref.keccak256(tx) + b"LST\1" + bytes(ref.MSG_LEN - 36)
d.send(6, 0, 0, tx)
assert d.recv(0.3) is None and "Review transaction" in d.wait_screen(lambda s: "Review transaction" in s)
d.tick(30)
if touch:
    for page in range(2, 12):
        if "Hold to sign" in d.screen():
            break
        last = d.screen()
        d._post("/finger", dict(x=350, y=300, x2=45, y2=300, action="press-and-release", delay=0.1))
        d.tick(3)
        d.wait_screen(lambda s: s and s != last)
    assert "Hold to sign" in d.screen(), d.screen()
    assert raw(apdu(0xE0, 8, 0, 0, b"")) == (b"", 0x6901)
    tap(*((335, 510) if model_name == "stax" else (395, 430)), 25)
else:
    d.walk_to("Sign transaction", settle=0.3)
    assert raw(apdu(0xE0, 8, 0, 0, b"")) == (b"", 0x6901)
    d.press("both", settle=0.3)
answer, ticks = d.ticks_until_answer(limit=400)
assert answer == (msg + ref.SIG.to_bytes(2, "big"), 0x9000), answer
home()
signature = b""
for i in range(CHUNKS):
    part, sw = raw(apdu(0xE0, 8, i, 0, b""))
    assert sw == 0x9000
    signature += part
assert len(signature) == ref.SIG and ref.verify(m.pk, msg, signature)
m.sig, m.signature = True, signature
assert info()[1:5] == (1).to_bytes(4, "big") and info()[9] == 8
for _ in range(CASES):
    was = m.sig
    step(1)
    if was and not m.sig:
        seen["signature ended by a transaction chunk"] += 1
assert info()[1:5] == (1).to_bytes(4, "big")
print("signed:", dict(sorted(seen.items(), key=str)))
print("PASS apdu fuzz", sys.argv[1], model_name)
