"""Integration with Speculos. Only public, deterministic emulator test vectors."""

import hashlib
import hmac
import os
import re
import sys
from pathlib import Path

from Crypto.Hash import keccak
from transport import Dev

pr90 = sys.argv[1] == "pr90"
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/signer"))
if pr90:
    import ref_pr90 as ref
else:
    import ref
ref.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
ref.shake256 = lambda data, n: hashlib.shake_256(data).digest(n)
seed = bytes.fromhex(
    os.environ.get(
        "TEST_BIP39",
        "b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564",
    )
)
material = hmac.digest(b"leanSPHINCS seed", seed, "sha512")
path = (44, 1272979177, 0, 0, 0) if pr90 else (19539, 60, 345915949, 0)
for index in path:
    material = hmac.digest(
        material[32:],
        b"\0" + material[:32] + (index | 2**31).to_bytes(4, "big"),
        "sha512",
    )
expected_pk, sk = ref.keygen(material[:32], 10)
if pr90:
    # Independent public test vectors for the two fixtures selected by test.sh.
    if "TEST_BIP39" in os.environ:
        seed_hex = "9637caa3ce3042843bd2bc80edec4b3a574a484d6bb18c5da29fa2f58bff156c"
        pk_hex = "dde9dba8ed5d35d3c248b89aa1bca4090c0a92c6b293c422dfee08a23a1d0c6a66a0ba5c8a21d976"
    else:
        seed_hex = "5a7ecca605dd48c236fd92467a693b12faa2914f8a649392cedd7db27b0306a5"
        pk_hex = "f8f51be54fa2eab46034bf639d5b12eadd84394fc79d24ef176c7b29e2e50fc6e55bfd2986f9dcd1"
    assert material[:32] == bytes.fromhex(seed_hex)
    assert expected_pk == bytes.fromhex(pk_hex)
d = Dev()
model = os.environ.get("DEVICE", "nanosplus")
touch = model in ("flex","stax")


def tap(x, y, ticks=2):
    d._post("/finger",dict(x=x,y=y,action="press"))
    d.tick(ticks)
    d._post("/finger",dict(x=x,y=y,action="release"))
    d.tick(2)


def click(text):
    assert text in d.wait_screen(lambda s:text in s),d.screen()
    events = d._get("/events?currentscreenonly=true")["events"]
    item = next(e for e in events if e["text"]==text)
    tap(item["x"]+8,item["y"]+10)


def swipe():
    last=d.screen()
    d._post("/finger",dict(x=350,y=300,x2=45,y2=300,action="press-and-release",delay=0.1))
    d.tick(3)
    assert d.wait_screen(lambda s:s and s!=last) != last


def touch_review(reject,nonce):
    pages=[]
    for page in range(2,12):
        swipe()
        label=f"{page} of "
        screen=d.wait_screen(lambda s:label in s)
        assert label in screen,screen
        pages.append(re.sub(r"\d+ of \d+$","",screen.split(" | Reject")[0]).rstrip(" |"))
        if "Hold to sign" in screen:
            break
    print(pages)
    fields="".join(pages).replace(" | ","")
    expected=("Amount1.5 LSXTo0x"+bytes(range(20)).hex()+
        f"Max fees0.0021 LSXChain ID1Nonce{nonce}Memorent for December")
    # The last line says how far the signature's preparation is.
    assert re.fullmatch(re.escape(expected)+r"Signature(Preparing \d+%|Ready to sign|Starts on approval)Sign transaction.*",fields),fields
    assert "Hold to sign" in d.screen()
    if reject:
        click("Reject")
        click("Yes, reject")
    else:
        x,y=(335,510) if model=="stax" else (395,430)
        tap(x,y,1)
        assert d.recv(0.1) is None
        assert "Hold to sign" in d.screen()
        tap(x,y,25)



def home():
    d.tick(35)
    screen = d.wait_screen(lambda s: "demo" in s or "leanSPHINCS" in s, timeout=0.6)
    if "demo" not in screen and "leanSPHINCS" not in screen:
        print("home", screen, d.press("both"))


def choose(text):
    if touch:
        if text == "Confirm":
            assert "Swipe to continue" in d.wait_screen(lambda s:"Swipe to continue" in s)
            swipe()
            assert expected_pk.hex() in d.wait_screen(lambda s:"Confirm" in s).replace(" | ","")
        click(text)
        return
    # (On these devices every page's title carries the signature's progress: "To (60%)", "To (ready)".)
    pages = [re.sub(r" \((\d+%|ready)\)", "", page) for page in d.walk_to(text, settle=0.3)]
    print(pages)
    d.press("both", settle=0.3)
    return pages


def call(ins, *args, sw=0x9000, **kw):
    data, status = d.xfer(ins, *args, timeout_s=8, **kw)
    assert status == sw, (ins, hex(status), hex(sw), d.screen())
    return data


print(d.wait_screen(lambda s: "demo" in s or "leanSPHINCS" in s))
assert call(3) == bytes([0, 9, 0])
assert call(10)[0] == 0
call(7, data=bytes(ref.MSG_LEN), sw=0x6D00)
call(9, data=bytes(32), sw=0x6A87)
call(9, 1, sw=0x6A86)
call(6, data=bytes(ref.MSG_LEN), sw=0x6A80)
d.pause()
d.send(9)
assert "key" in d.wait_screen(lambda s: "key" in s)
choose("Cancel")
assert d.recv() == (b"", 0x6985)
home()
assert call(10)[0] == 0
d.send(9)
assert "key" in d.wait_screen(lambda s: "key" in s)
choose("Continue")
answer, ticks = d.ticks_until_answer(limit=600)
print("Created", ticks, answer[0].hex(), hex(answer[1]))
assert answer == (expected_pk, 0x9000), expected_pk.hex()
home()
assert call(5) == expected_pk
d.send(5, 1)
assert d.recv(0.2) is None
choose("Confirm")
assert d.recv() == (expected_pk, 0x9000)
home()
call(6, 0, 128, b"\1")
call(6, 2, 0, b"\1", sw=0x6A86)
call(6, 1, 0, b"\1", sw=0x6A86)
call(6, 0, 128, b"\1")
call(3)
call(6, 1, 0, b"\1", sw=0x6A86)
call(9, sw=0xB009)
memo = b"rent for December"
tx = (
    b"\1"
    + (1).to_bytes(8, "big")
    + (42).to_bytes(8, "big")
    + bytes(range(20))
    + (1500000000).to_bytes(8, "big")
    + (2100000).to_bytes(8, "big")
    + len(memo).to_bytes(2, "big")
    + memo
)
count = 0
for reject, review_ticks in [
    (True, 400),
    (False, 400),
    (True, 1),
    (True, 4),
    (False, 400),
    (False, 0),
]:
    # First two rejections after a release exhaust the precomputation allowance.
    # Approval is still possible after that, but all the work runs after consent.
    nonce = 42 + count
    tx = tx[:9] + nonce.to_bytes(8, "big") + tx[17:]
    m = ref.keccak256(tx) + b"LST\1" + bytes(ref.MSG_LEN - 36)
    call(6, 0, 128, tx[:40])
    d.send(6, 1, 0, tx[40:])
    assert d.recv(0.2) is None, d.screen()
    assert "Review transaction" in d.screen(), d.screen()
    d.tick(review_ticks)
    call(8, sw=0x6901)
    if touch:
        touch_review(reject,nonce)
    else:
        pages = choose("Reject transaction" if reject else "Sign transaction")
        assert pages[1] == "Amount | 1.5 LSX"
        assert pages[2].replace(" | ", "") == "To0x" + bytes(range(20)).hex()
        assert pages[3:7] == [
            "Max fees | 0.0021 LSX",
            "Chain ID | 1",
            f"Nonce | {nonce}",
            "Memo | rent for De | cember",
        ]
    answer, ticks = d.ticks_until_answer(limit=220)
    print(
        "Reject" if reject else "Approve",
        "review ticks",
        review_ticks,
        "remaining ticks",
        ticks,
    )
    home()
    if reject:
        assert answer == (b"", 0x6985)
        assert call(10)[1:5] == count.to_bytes(4, "big")
        call(8, sw=0xB008)
    else:
        assert answer == (m + ref.SIG.to_bytes(2, "big"), 0x9000)
        assert ticks < 8 if count == 0 else ticks > 25, ticks  # (all of it after the consent: at least 25 slices)
        count += 1
        sig = b"".join(call(8, i) for i in range((ref.SIG + 239) // 240))
        assert ref.verify(expected_pk, m, sig)
        assert sig == ref.sign(sk, m)
        assert not ref.verify(expected_pk, m[:-1] + bytes([m[-1] ^ 1]), sig)
        assert call(10)[1:5] == count.to_bytes(4, "big")
        assert not ref.verify(expected_pk, m, bytes([sig[0] ^ 1]) + sig[1:])
print("PASS", sys.argv[1])
