"""Device sessions of the app on a Nano S Plus. See README.md in this directory.

    python rust/device/session.py                 the device, over USB (the app loaded by load.sh and open)
    LSF_SESSION_EMULATOR=1 TEST_SCRIPT=../device/session.py TEST_TIMEOUT=900 rust/test.sh app
                                                  the same steps against Speculos, the buttons pressed by
                                                  this script: a rehearsal of the script, not a measurement

Throwaway recovery phrase only. Nothing here cuts the power. It stops at the first unexpected answer, writes
SESSION-STOPPED next to the results and refuses to start again while that file exists.

Steps: first contact; refusals; key creation (timed); the public key on the screen; a signature approved
at once; a rejection; a signature approved after the review has done its work; more signatures (timed);
then, after the app was closed and the device unplugged and plugged in again by hand, the key and the
counter read again.
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE.parent / "tests"), str(ROOT / "tests" / "signer"), str(ROOT / "host")]

from Crypto.Hash import keccak  # noqa: E402
import ref_160 as ref  # noqa: E402
import k1  # noqa: E402
import userop_ref as U  # noqa: E402

ref.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
ref.shake256 = lambda data, n: hashlib.shake_256(data).digest(n)

APP, CLA, LIFETIME = "leanSPHINCS", 0xE0, 130687
VERSIONS = (bytes([0, 12, 0]), bytes([0, 13, 0]))  # app-leansphincs. (Before: no accounts; their session.py is in git)
CHUNKS = (ref.SIG + 239) // 240
OUT = HERE.parent / "results" / "device"
STOPPED = OUT / "SESSION-STOPPED"
ACCOUNT = 0  # the user's account whose keys sign (--account)
log = {"started": time.strftime("%Y-%m-%d %H:%M:%S"), "steps": []}


class Stop(Exception):
    pass


def record(step, **kw):
    log["steps"].append(dict(step=step, **kw))
    print(f"  [{step}] " + ", ".join(f"{k}={v}" for k, v in kw.items()), flush=True)


class Hid:
    """The device. The user presses the buttons; this script asks and waits."""

    emulator = False

    def __init__(self):
        from ledger_hid import Ledger

        self.l = Ledger()
        # An answer the device sent after an earlier run had given up waiting is still in the USB queue: read it
        # away, or it would be taken for the answer to the next command.
        stale = 0
        while self.l.dev.read(64, 100):
            stale += 1
        if stale:
            print(f"  (discarded {stale} USB report(s) left over from an earlier run)")
        name, version = self.l.running_app()
        if name != APP:
            raise Stop(f'the open app is "{name}", not "{APP}": open it on the device (or run load.sh)')
        log["app"] = [name, version]

    def send(self, ins, p1=0, p2=0, data=b""):
        apdu = bytes([CLA, ins, p1, p2, len(data)]) + data
        raw = struct.pack(">H", len(apdu)) + apdu
        seq = off = 0
        while off < len(raw):
            hdr = struct.pack(">HBH", 0x0101, 0x05, seq)
            chunk = raw[off : off + 64 - len(hdr)]
            pkt = hdr + chunk
            self.l.dev.write(b"\x00" + pkt + b"\x00" * (64 - len(pkt)))
            off += len(chunk)
            seq += 1

    def recv(self, timeout_s):
        resp, seq, total = b"", 0, None
        deadline = time.monotonic() + timeout_s
        while total is None or len(resp) < total:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            # Never 0: hidapi reads a timeout of 0 ms as "block until the device answers".
            r = bytes(self.l.dev.read(64, max(1, int(min(left, 1.0) * 1000))))
            if not r:
                continue
            if seq == 0:
                total = struct.unpack(">H", r[5:7])[0]
                resp += r[7:]
            else:
                resp += r[5:]
            seq += 1
        resp = resp[:total]
        return resp[:-2], int.from_bytes(resp[-2:], "big")

    def user(self, what, _action=None):
        """The user does `what` on the device and presses Enter here at that moment. Returns that time."""
        self.flush_keys()
        input(f"\n>>> ON THE DEVICE: {what}\n    Press Enter here at the moment you do it: ")
        return time.monotonic()

    @staticmethod
    def flush_keys():
        """Forgets keys typed before the question (an Enter pressed twice would answer the next one at once)."""
        try:
            import termios

            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass

    def ask(self, question):
        self.flush_keys()
        answer = input(f"\n??? {question}\n    Type ok and press Enter to go on; anything else stops the session: ")
        if answer.strip().lower() not in ("ok", "yes"):
            raise Stop(f'the answer to "{question}" was "{answer.strip()}"')


class Emulator:
    """Speculos, started by rust/test.sh: the same steps, the buttons pressed by this script."""

    emulator = True

    def __init__(self):
        from transport import Dev

        self.d = Dev()
        self.d.wait_screen(lambda s: "Post-quantum" in s)
        log["app"] = [APP, "emulator"]

    def send(self, ins, p1=0, p2=0, data=b""):
        self.d.send(ins, p1, p2, data)

    def recv(self, timeout_s):
        return self.d.recv(timeout_s)

    def user(self, what, action=None):
        print(f"\n>>> (emulator) {what}")
        time.sleep(0.3)
        if action:
            self.d.walk_to(action, settle=0.4)
            self.d.press("both", settle=0.4)
        return time.monotonic()

    def ask(self, question):
        print(f"\n??? (emulator) {question}: ok")
        time.sleep(1.5)


def call(dev, ins, p1=0, p2=0, data=b"", want=0x9000, timeout_s=10):
    dev.send(ins, p1, p2, data)
    answer = dev.recv(timeout_s)
    if answer is None:
        raise Stop(f"no answer to E0 {ins:02X} {p1:02X} {p2:02X} within {timeout_s} s")
    got, sw = answer
    if sw != want:
        raise Stop(f"E0 {ins:02X} {p1:02X} {p2:02X} answered {sw:04X}, expected {want:04X}")
    return got


def number(account=None):
    """An account as it begins the data of every command that uses a key: the one of this session if none is given."""
    return (ACCOUNT if account is None else account).to_bytes(4, "big")


def chunks_of(message, account=None):
    data = number(account) + message
    return [data[k:k + 240] for k in range(0, len(data), 240)]


def info(dev, account=None):
    b = call(dev, 10, data=number(account))
    if len(b) != 13:
        raise Stop(f"the key information has {len(b)} bytes")
    return dict(state=b[0], count=int.from_bytes(b[1:5], "big"), lifetime=int.from_bytes(b[5:9], "big"),
                released=b[9], flags=b[10], progress=int.from_bytes(b[11:13], "big"))


def transaction(nonce, memo=b"device session"):
    return (b"\1" + (1).to_bytes(8, "big") + nonce.to_bytes(8, "big") + bytes(range(20))
            + (1500000000).to_bytes(8, "big") + (2100000).to_bytes(8, "big") + len(memo).to_bytes(2, "big") + memo)


def sign(dev, pk, nonce, wait_s, label, account=None):
    """One signature through the review. wait_s: how long the review is left to work before the approval."""
    shown_account = int.from_bytes(number(account), "big")
    tx = transaction(nonce)
    m = ref.keccak256(tx) + b"LST\1" + bytes(ref.MSG_LEN - 36)
    before = info(dev, account)["count"]
    call(dev, 6, 0, 128, number(account) + tx[:40])
    t_send = time.monotonic()
    dev.send(6, 1, 0, tx[40:])
    early = dev.recv(0.5)
    if early is not None:
        record(label, answered_early=f"{early[1]:04X}", data=early[0].hex())
        raise Stop(f"the transaction was answered {early[1]:04X} before any review")
    if wait_s:
        print(f"    (the review is on the screen; waiting {wait_s} s before the approval is asked for)")
        time.sleep(wait_s)
    t_ok = dev.user(f'the review shows 1.5 LSX to 0x0001..1213, nonce {nonce}, memo "device session", '
                    f'Signed by leanSPHINCS of account {shown_account}: go to "Sign transaction" and press both buttons',
                    "Sign transaction")
    answer = dev.recv(240)
    t_end = time.monotonic()
    if answer is None:
        raise Stop("no answer within 240 s of the approval")
    if answer != (m + ref.SIG.to_bytes(2, "big"), 0x9000):
        raise Stop(f"the approval was answered {answer[1]:04X} with {len(answer[0])} bytes")
    sig = b"".join(call(dev, 8, i) for i in range(CHUNKS))
    if len(sig) != ref.SIG or not ref.verify(pk, m, sig):
        raise Stop("THE SIGNATURE DOES NOT VERIFY under the device's public key")
    if ref.verify(pk, m[:-1] + bytes([m[-1] ^ 1]), sig):
        raise Stop("the signature verifies for another message")
    after = info(dev, account)
    if after["count"] != before + 1 or after["released"] != 8:
        raise Stop(f"the counter went from {before} to {after['count']}")
    record(label, nonce=nonce, waited_s=wait_s, send_to_answer_s=round(t_end - t_send, 1),
           approval_to_answer_s=round(t_end - t_ok, 1), counter=after["count"], verified=True)
    return sig


def create(dev, account=None):
    """The key of the account, with the user's consent: the public key."""
    shown = int.from_bytes(number(account), "big")
    dev.send(9, data=number(account))
    early = dev.recv(1.5)
    if early is not None:
        record("key creation", account=shown, answered_early=f"{early[1]:04X}", data=early[0].hex())
        raise Stop(f"key creation was answered {early[1]:04X} before the question on the screen")
    t_ok = dev.user(f'no key yet: the screen asks "Create signing key / Account {shown}, from recovery phrase": go to '
                    '"Continue" and press both buttons', "Continue")
    answer = dev.recv(900)
    t_end = time.monotonic()
    if answer is None:
        raise Stop("key creation gave no answer within 900 s")
    if answer[1] == 0xB00C:
        record("key creation", account=shown, refused="B00C")
        raise Stop("B00C: the firmware refused the derivation, or ignores the master key string: report it")
    if answer[1] != 0x9000 or len(answer[0]) != ref.MSG_LEN:
        raise Stop(f"key creation answered {answer[1]:04X}")
    record("key creation", account=shown, seconds=round(t_end - t_ok, 1), public_key=answer[0].hex())
    return answer[0]


def hybrid(dev, out_dir):
    """A lean-account user operation signed by both keys (doc/HYBRID.md): the operation of lean-account's
    own test, so that its contracts can be run on what the device signed."""
    v, name, i = call(dev, 3), call(dev, 4), info(dev)
    record("first contact", version=v.hex(), name=name.decode(), **i)
    if v not in VERSIONS or name != APP.encode() or i["flags"] != 0x31:
        raise Stop("this is not the app 0.12.0 or 0.13.0 with its countermeasures (flags 31)")
    if i["state"] == 0:
        create(dev)
        i = info(dev)
    if i["state"] != 2:
        raise Stop(f"the key state is {i['state']}")
    pk = call(dev, 5, data=number())
    owner = call(dev, 11, data=number())
    if len(owner) != 20:
        raise Stop(f"the ECDSA address has {len(owner)} bytes")
    record("keys", public_key=pk.hex(), ecdsa_owner="0x" + owner.hex(), counter=i["count"])
    sender = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")
    recipient = bytes.fromhex("006217c47ffA5Eb3F3c92247ffFE22AD998242c5")
    chain = 31337
    op = U.pay(sender, 0, recipient, 1_500_000_000_000_000_000)
    raw = U.wire(chain, U.ENTRY_POINT_V09, op)
    h = U.user_op_hash(chain, U.ENTRY_POINT_V09, op)

    def send(alone=False):
        chunks = chunks_of(raw)
        for k, chunk in enumerate(chunks[:-1]):
            call(dev, 12, k, 128, chunk)
        t = time.monotonic()
        dev.send(12, len(chunks) - 1, 1 if alone else 0, chunks[-1])
        early = dev.recv(0.5)
        if early is not None:
            record("user operation", answered_early=f"{early[1]:04X}", data=early[0].hex())
            raise Stop(f"the user operation was answered {early[1]:04X} before any review")
        return t

    shown = ('the review ("Review operation of your account") shows Account 0x1d14..f211, Send 1.5 ETH, '
             'To 0x0062..42c5, Max fees 0.0053 ETH, Chain ID 31337, Nonce 0, Signed by "leanSPHINCS & ECDSA '
             f'of account {ACCOUNT}", then Signature')
    # A rejection first.
    send()
    dev.user('REJECT this first review: go to "Reject transaction" and press both buttons. On the way, check that '
             + shown, "Reject transaction")
    answer = dev.recv(240)
    if answer != (b"", 0x6985):
        raise Stop("the rejection was not answered 6985: " + ("no answer" if answer is None else f"{answer[1]:04X}"))
    call(dev, 8, want=0xB008)
    if info(dev)["count"] != i["count"]:
        raise Stop("the counter moved at a rejection")
    record("user operation rejected", counter=i["count"])
    # The approval, twice: once at once, once when the Signature line says "Ready to sign".
    results = []
    for label, wait in (("approved at once", 'go straight to "Sign transaction"'),
                        ("approved when ready", 'wait until the Signature line says "Ready to sign", then go to '
                                                '"Sign transaction"')):
        t_send = send()
        t_ok = dev.user(f"{shown}: {wait} and press both buttons", "Sign transaction")
        answer = dev.recv(240)
        t_end = time.monotonic()
        if answer is None or answer[1] != 0x9000 or len(answer[0]) != 99:
            raise Stop("the approval was answered " + ("nothing" if answer is None else f"{answer[1]:04X}"))
        got, ecdsa, length = answer[0][:32], answer[0][32:97], answer[0][97:]
        if got != h or length != ref.SIG.to_bytes(2, "big"):
            raise Stop("the device's userOpHash is not the operation's")
        if k1.recover(h, ecdsa) != owner:
            raise Stop("THE ECDSA SIGNATURE IS NOT the owner's over the operation's hash")
        sig = b"".join(call(dev, 8, k) for k in range(CHUNKS))
        if len(sig) != ref.SIG or not ref.verify(pk, h + bytes(8), sig):
            raise Stop("THE leanSPHINCS SIGNATURE DOES NOT VERIFY for the hash and eight zero bytes")
        results.append((ecdsa, sig))
        record("user operation " + label, send_to_answer_s=round(t_end - t_send, 1),
               approval_to_answer_s=round(t_end - t_ok, 1), counter=info(dev)["count"], ecdsa_signer_is_owner=True,
               leansphincs_verified=True)
    if results[0] != results[1]:
        raise Stop("the same operation gave two different pairs of signatures")
    ecdsa, sig = results[0]
    # The same operation for an account with leanSPHINCS alone.
    t_send = send(alone=True)
    t_ok = dev.user('the same review, but Signed by says "leanSPHINCS" without ECDSA: check that line, then go to '
                    '"Sign transaction" and press both buttons', "Sign transaction")
    answer = dev.recv(240)
    t_end = time.monotonic()
    if answer != (h + ref.SIG.to_bytes(2, "big"), 0x9000):
        raise Stop("the approval for leanSPHINCS alone was answered "
                   + ("nothing" if answer is None else f"{answer[1]:04X} with {len(answer[0])} bytes"))
    if b"".join(call(dev, 8, k) for k in range(CHUNKS)) != sig:
        raise Stop("leanSPHINCS alone gave another signature for the same hash")
    record("user operation, leanSPHINCS alone", send_to_answer_s=round(t_end - t_send, 1),
           approval_to_answer_s=round(t_end - t_ok, 1), counter=info(dev)["count"], no_ecdsa_in_answer=True,
           leansphincs_verified=True)
    # One file a run, and the emulator's apart: a rehearsal never replaces what a device signed.
    fixture = out_dir / (("emulator-" if dev.emulator else "") + "hybrid-fixture-" + time.strftime("%Y%m%d-%H%M%S") + ".json")
    fixture.write_text(json.dumps({
        "owner": "0x" + owner.hex(), "publicKey": "0x" + pk.hex(), "userOpHash": "0x" + h.hex(),
        "signature": "0x" + (b"\x00\x41" + ecdsa + ref.SIG.to_bytes(2, "big") + sig).hex(),
        "signatureAlone": "0x" + (ref.SIG.to_bytes(2, "big") + sig).hex()}) + "\n")
    record("done", fixture=fixture.name, counter=info(dev)["count"])


def life(dev, out_dir, config=None):
    """The life of a lean-account, each signature made by the device (rust/tests/life_requests.py): its
    account is installed, pays, proves and adopts a list without ECDSA, pays with leanSPHINCS alone, changes
    its wallet code, signs a message; and an EOA stores the device's keys as its signers. Eight reviews."""
    import life_requests as R

    v, name, i = call(dev, 3), call(dev, 4), info(dev)
    record("first contact", version=v.hex(), name=name.decode(), **i)
    if v not in VERSIONS or name != APP.encode() or i["flags"] != 0x31:
        raise Stop("this is not the app 0.12.0 or 0.13.0 with its countermeasures (flags 31)")
    if i["state"] == 0:
        create(dev)
        i = info(dev)
    if i["state"] != 2:
        raise Stop(f"the key state is {i['state']}")
    pk, owner = call(dev, 5, data=number()), call(dev, 11, data=number())
    cfg = R.load(config) if config else R.FORGE
    account, authorization, steps = R.steps(owner, pk, cfg)
    record("keys", public_key=pk.hex(), ecdsa_owner="0x" + owner.hex(), account="0x" + account.hex(), counter=i["count"])
    out = {"owner": "0x" + owner.hex(), "publicKey": "0x" + pk.hex(), "account": "0x" + account.hex(),
           "deadline": cfg["deadline"], "authorization": "0x" + authorization.hex(), "config": cfg}
    for step, (what, raw, digest, alone, shown) in enumerate(steps, 1):
        chunks = chunks_of(raw)
        for k, chunk in enumerate(chunks[:-1]):
            call(dev, 12, k, 128, chunk)
        dev.send(12, len(chunks) - 1, 1 if alone else 0, chunks[-1])
        early = dev.recv(0.5)
        if early is not None:
            record(what, answered_early=f"{early[1]:04X}")
            raise Stop(f"request {step} ({what}) was answered {early[1]:04X} before any review")
        signed_by = "leanSPHINCS" if alone else "leanSPHINCS & ECDSA"
        dev.user(f"review {step} of {len(steps)} ({what}). Check these lines, then sign:\n      "
                 + "\n      ".join(line.replace("=", ": ", 1) for line in shown + [f"Signed by={signed_by} of account {ACCOUNT}"]),
                 "Sign transaction")
        answer = dev.recv(240)
        if answer is None or answer[1] != 0x9000:
            raise Stop(f"request {step} ({what}) was answered " + ("nothing" if answer is None else f"{answer[1]:04X}"))
        body = answer[0]
        ecdsa = b"" if alone else body[32:97]
        if body[:32] != digest or body[32 + len(ecdsa):] != ref.SIG.to_bytes(2, "big"):
            raise Stop(f"request {step} ({what}): the device's digest is not the one this script computed")
        if not alone and k1.recover(digest, ecdsa) != owner:
            raise Stop(f"request {step} ({what}): THE ECDSA SIGNATURE IS NOT the owner's")
        sig = b"".join(call(dev, 8, k) for k in range(CHUNKS))
        if not ref.verify(pk, digest + bytes(8), sig):
            raise Stop(f"request {step} ({what}): THE leanSPHINCS SIGNATURE DOES NOT VERIFY")
        packed = (b"" if alone else b"\x00\x41" + ecdsa) + ref.SIG.to_bytes(2, "big") + sig
        out[what] = "0x" + (sig if what == "prove" else packed).hex()
        record(what, digest=digest.hex(), signed_by=signed_by, counter=info(dev)["count"], verified=True)
    fixture = out_dir / (("emulator-" if dev.emulator else "") + "life-fixture-" + time.strftime("%Y%m%d-%H%M%S") + ".json")
    fixture.write_text(json.dumps(out) + "\n")
    record("done", fixture=fixture.name, counter=info(dev)["count"])


def accounts(dev, other):
    """The keys of two accounts in one app: each with its own counter, before and after a power cycle; and how long the
    app takes to go from one key to the other."""
    v, name = call(dev, 3), call(dev, 4)
    record("first contact", version=v.hex(), name=name.decode())
    if v not in VERSIONS or name != APP.encode():
        raise Stop("this is not the app 0.12.0 or 0.13.0")
    both = (ACCOUNT, other)
    owners = [call(dev, 11, data=number(account)) for account in both]
    if owners[0] == owners[1]:
        raise Stop("two accounts have the same ECDSA key")
    keys, counts = {}, {}
    for account in both:
        i = info(dev, account)
        if i["state"] == 0:
            create(dev, account)
        elif i["state"] != 2:
            raise Stop(f"the state of the key of account {account} is {i['state']}")
        keys[account], counts[account] = call(dev, 5, data=number(account)), info(dev, account)["count"]
    if keys[ACCOUNT] == keys[other]:
        raise Stop("two accounts have the same leanSPHINCS key")
    record("keys", **{f"account_{account}": dict(public_key=keys[account].hex(), ecdsa_owner="0x" + owner.hex(),
                                                 counter=counts[account]) for account, owner in zip(both, owners)})

    def seconds(account):
        t = time.monotonic()
        state = info(dev, account)["state"]
        return round(time.monotonic() - t, 2), state

    absent = max(both) + 1
    seconds(both[1])
    times = dict(same_key=seconds(both[1])[0], other_key=seconds(both[0])[0], and_back=seconds(both[1])[0])
    times["no_key"], state = seconds(absent)
    if state not in (0, 6):
        raise Stop(f"account {absent} has a key in state {state}")
    record("GET_KEY_INFO, seconds", **times)

    def counters(when):
        got = {account: info(dev, account)["count"] for account in both}
        if got != counts:
            raise Stop(f"{when}: the counters are {got}, not {counts}")

    for turn, account in enumerate((other, ACCOUNT, other)):
        sign(dev, keys[account], 2000 + turn, 0, f"signature of account {account}", account)
        counts[account] += 1
        counters(f"after a signature of account {account}")
    if not dev.emulator:
        dev.ask('Quit the app on the device ("Quit app"), unplug the device, plug it in again, enter the PIN and '
                f'open "{APP}" again. Is its home screen showing?')
        dev.__init__()
        counters("after the power cycle")
        if any(call(dev, 5, data=number(account)) != keys[account] for account in both):
            raise Stop("after the power cycle: another key")
        record("after a power cycle", keys_same=True, counters=dict(counts))
    record("done", counters=dict(counts))


def session(dev, signatures):
    # 1. First contact.
    v, name, i = call(dev, 3), call(dev, 4), info(dev)
    record("first contact", version=v.hex(), name=name.decode(), **i)
    if v not in VERSIONS or name != APP.encode() or i["lifetime"] != LIFETIME or i["flags"] != 0x31:
        raise Stop("this is not the app 0.12.0 or 0.13.0 with its countermeasures (flags 31)")
    # 2. Refusals that need no key.
    for ins, p1, p2, data, sw in ((7, 0, 0, b"", 0x6D00), (3, 1, 0, b"", 0x6A86), (3, 0, 0, b"\0", 0x6A87),
                                  (6, 1, 0, b"\1", 0x6A86), (6, 0, 0, bytes(40), 0x6A80), (8, 0, 0, b"", 0xB008), (10, 0, 0, b"", 0x6A87),
                                  (10, 0, 0, bytes([128, 0, 0, 0]), 0x6A80)):
        call(dev, ins, p1, p2, data, want=sw)
    record("refusals", checked=8)
    # 3. The key.
    if i["state"] == 0:
        create(dev)
    elif i["state"] == 1:
        raise Stop("a key creation was interrupted on this device: finish it by hand first (E0 09) and report")
    elif i["state"] != 2:
        raise Stop(f"the key state is {i['state']}")
    pk = call(dev, 5, data=number())
    i = info(dev)
    if i["state"] != 2:
        raise Stop("no ready key after the key creation")
    record("key", public_key=pk.hex(), counter=i["count"])
    # 4. The public key on the screen.
    dev.send(5, 1, data=number())
    dev.user(f"the screen shows the public key 0x{pk.hex()}: compare, go to \"Confirm\" and press both buttons",
             "Confirm")
    answer = dev.recv(240)
    if answer != (pk, 0x9000):
        raise Stop("the confirmed public key is not the one read before: "
                   + ("no answer within 240 s" if answer is None else f"{answer[1]:04X} with {len(answer[0])} bytes"))
    record("public key confirmed on the screen")
    nonce = 1000 + i["count"]
    # 5. A signature approved as soon as the review is there: all of the work after the approval.
    sign(dev, pk, nonce, 0, "signature, approved at once")
    # 6. A rejection.
    tx = transaction(nonce + 1)
    count = info(dev)["count"]
    call(dev, 6, 0, 128, number() + tx[:40])
    dev.send(6, 1, 0, tx[40:])
    dev.user('a review is on the screen: go to "Reject transaction" and press both buttons', "Reject transaction")
    answer = dev.recv(240)
    if answer != (b"", 0x6985):
        record("rejection", answer="none within 240 s" if answer is None else f"{answer[1]:04X} {answer[0].hex()}")
        raise Stop("the rejection was not answered 6985: "
                   + ("no answer within 240 s" if answer is None else f"{answer[1]:04X} with {len(answer[0])} bytes"))
    call(dev, 8, want=0xB008)
    if info(dev)["count"] != count:
        raise Stop("the counter moved at a rejection")
    record("rejection", counter=count)
    # 7. A signature whose review is left to work first, then more.
    sign(dev, pk, nonce + 2, 25, "signature, approved after 25 s of review")
    for k in range(signatures):
        sign(dev, pk, nonce + 3 + k, 0 if k % 2 else 25, f"signature {k + 3}")
    # 8. Closed, unplugged, plugged in again: the key and the counter are still there.
    count = info(dev)["count"]
    if not dev.emulator:
        dev.ask('Quit the app on the device ("Quit app"), unplug the device, plug it in again, enter the PIN and '
                f'open "{APP}" again. Is its home screen showing?')
        dev.__init__()
        again = info(dev)
        if call(dev, 5, data=number()) != pk or again["count"] != count or again["state"] != 2:
            raise Stop(f"after the power cycle: state {again['state']}, counter {again['count']} (was {count})")
        call(dev, 8, want=0xB008)
        record("after a power cycle", public_key_same=True, counter=again["count"])
        sign(dev, pk, nonce + 3 + signatures, 0, "signature after the power cycle")
    record("done", counter=info(dev)["count"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--emulator", action="store_true")
    ap.add_argument("profile", nargs="?", help="(given by rust/test.sh in the emulator: ignored)")
    ap.add_argument("--signatures", type=int, default=4, help="timed signatures after the first two (default 4)")
    ap.add_argument("--life", action="store_true",
                    help="the life of a lean-account in eight reviews (a key must exist: run --hybrid first)")
    ap.add_argument("--config", help="with --life: the chain and the contracts (a file written by rust/device/chain.py)")
    ap.add_argument("--hybrid", action="store_true",
                    help="a lean-account user operation signed by both keys, in place of the usual steps")
    ap.add_argument("--account", type=int, default=0, help="the user's account whose keys sign (default 0)")
    ap.add_argument("--accounts", type=int, metavar="OTHER",
                    help="the keys of two accounts, --account and OTHER, in turn (in place of the usual steps)")
    args = ap.parse_args()
    global ACCOUNT
    ACCOUNT = args.account
    args.emulator = args.emulator or os.environ.get("LSF_SESSION_EMULATOR") == "1"
    args.hybrid = args.hybrid or os.environ.get("LSF_SESSION_HYBRID") == "1"
    args.life = args.life or os.environ.get("LSF_SESSION_LIFE") == "1"
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / (("emulator-" if args.emulator else "session-") + time.strftime("%Y%m%d-%H%M%S") + ".json")
    if STOPPED.exists() and not args.emulator:
        sys.exit(f"{STOPPED} exists: an earlier session stopped. Read it, report, and delete it before another run.")
    status = 0
    try:
        dev = Emulator() if args.emulator else Hid()
        if args.life:
            life(dev, OUT, args.config or os.environ.get("LSF_SESSION_CONFIG"))
        elif args.hybrid:
            hybrid(dev, OUT)
        elif args.accounts is not None:
            accounts(dev, args.accounts)
        else:
            session(dev, args.signatures)
        print("\nSESSION COMPLETE")
    except (Stop, OSError, KeyboardInterrupt) as e:
        status = 1
        log["stopped"] = f"{type(e).__name__}: {e}"
        print(f"\nSTOP: {e}\nDo not retry. Send nothing more. Write down what the screen shows, and report.")
        if not args.emulator:
            STOPPED.write_text(f"{log['started']}: {log['stopped']}\n")
    out.write_text(json.dumps(log, indent=1) + "\n")
    print(f"results: {out}")
    sys.exit(status)


if __name__ == "__main__":
    main()
