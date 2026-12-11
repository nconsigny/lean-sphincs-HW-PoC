"""Shared code of the emulator suites of app 0.8.0 (lean-sphincs commit 898685d, standard profile; doc/DESIGN.md
4.5, 12.4): the commands of both classes, a Speculos connection with its REST API (screen, buttons, ticker), the
reference (tests/signer/ref.py through refx.py), the native signer (tests/signer/lsf_cli.c built with the host's
gcc) and the permutation counts of doc/DESIGN.md 6.4 and 8.1 computed from the reference's walk and counters.
Nothing here talks to a device.

    Dev()       the APDU port $SPECULOS_APDU_PORT (scripts/speculos-rootless.sh sets it); the REST API on
                $LSF_API_PORT when the emulator was started with --api-port (the suites' .sh scripts do it)
    Reference   ref.py on a seed: keys, signatures, the walk (w digests), the counters, the top leaf, the cost
    Native      lsf_cli of this tree (built by native_cli()): the same operations on the native signer

The emulator's REST API (Speculos 0.27.4): GET /events?currentscreenonly=true (the text of the screen), POST
/button/{left,right,both} {"action": "press"} then {"action": "release"} (no tick of their own), POST /ticker/
{"action": "pause" | "resume" | "single-step"}. With the ticker paused one single step is one ticker event, which the
app handles (one call of its pump, at most one slice) before the next is sent.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
sys.path.insert(0, str(ROOT / "unit-tests" / "tx"))
import refx  # noqa: E402

ref = refx.ref

# ---- the commands (doc/APDU.md) ----
CLA, CLA_TEST = 0xE0, 0xE1
# CLA 0xE0, every build (4.1)
GET_VERSION, GET_APP_NAME, GET_PUBLIC_KEY, SIGN_TX, SIGN_HASH, GET_SIGNATURE, GENERATE_KEY, GET_KEY_INFO = range(3, 11)
# CLA 0xE1, TEST builds (4.5): 0.7.0's set bit for bit, and three additions
INFO, KEYGEN, PUBKEY, SIGN, GET_SIG, STATS, NOP, RESET, FAULT = 1, 2, 3, 4, 5, 6, 8, 0x0A, 0x0B
GET_SCHED_STATS, SET_SLICE, DERIVE_PROBE = 0x0C, 0x0D, 0x0E
TEST_INS = [INFO, KEYGEN, PUBKEY, SIGN, GET_SIG, STATS, NOP, RESET, FAULT, GET_SCHED_STATS, SET_SLICE, DERIVE_PROBE]

VERSION = (0, 8, 0)
NAME_DEFAULT, NAME_TEST, NAME_FAULT = "leanSPHINCS final", "leanSPHINCS final TEST", "leanSPHINCS final FAULT"
PARAMS = [18, 18, 5, 5, 16, 10, 36, 16, 1, 84, 10]  # INFO: n, layers 18 5 5, k, a, v, chain, T (2 bytes), kept bits
CM_ALL = 0x3F         # tags, double middle, double bottom, double FORS, counter re-check, the walk run twice
CM_FAULT = CM_ALL | 0x80   # the fault-injection build: the engine sets bit 0x80 with the injector
LIFETIME = 287700
SIG_BYTES, CHUNK = ref.SIG, 240     # 5,646 bytes: 24 chunks of 240, the last of 126
SIG_CHUNKS = -(-SIG_BYTES // CHUNK)
LSF_SLICE = 60000                   # lsf_dev.h: the step of the TEST commands
STEP_CAP = 230000                   # test_cmds.c: the largest host budget
SLICE_REVIEW, SLICE_FINISH, SLICE_KEYGEN = 500, 1700, 1150     # constants.h (7.3)
RUN_OVER, ATOM_PRE, ATOM_POST, ATOM_KEYGEN, KG_OVER = 14, 556, 865, 588, 30   # lsf_dev.h (6.2)
STORE, NVM = 88064, 89088           # LSF_STORE_BYTES; the app's NVM object (store, settings, guard), 10.1
HDR_SLOTS = (0, 512)
TAG_OFF, TAG_SLOT, TAGS_PER_PG, PAGE = 55296, 32, 16, 512
SW_OK, SW_DENY = 0x9000, 0x6985
SW_LIFETIME, SW_STORE, SW_FAULT, SW_CEILING, SW_SEQUENCE, SW_NOT_AVAILABLE, SW_NO_KEY, SW_OVER_CAP = \
    0xB001, 0xB002, 0xB003, 0xB004, 0xB005, 0xB006, 0xB007, 0xB008
SW_WRONG_LENGTH, SW_P1P2, SW_INS, SW_CLA, SW_BUSY = 0x6700, 0x6A86, 0x6D00, 0x6E00, 0x6901
# The 8.3 known answers for Speculos' default recovery phrase (doc/DESIGN.md 8.3, column 1): P || root
PK_SPECULOS = bytes.fromhex("8c088d8ece09ab03c8188d3189da52702d05e26dce145709c6087c6436f18179daf255a6")
SK_SEED_SPECULOS = bytes.fromhex("481bb1ac5b775d7494a4286fb430fe5eb0c66933f8a22ae58bf9b76240e5b1bc")

VECTORS = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())

# ---- the permutation counts (doc/DESIGN.md 6.4, 8.1) ----
KEYGEN_PERMS, KEYGEN_WRITES = 568025, 209       # 8.1, on an erased store
FORS_PERMS = 16 * 2183 + 3                      # the 16 FORS trees and the FORS key: 34,931
TREE_PERMS = 32 * 551 + 31                      # a lower tree: 17,663
LEAF_PERMS = 551                                # a one-time key
VERIFY_LATER, VERIFY_FIRST = 832, 835           # verification (829), the tag (read, or written and read), the counter
POST_LATER, POST_FIRST = 1385, 1388             # after an approval at LSF_WAIT: w + these (6.4)
PHASE_NAMES = ["walk", "fors", "counters", "lower_trees", "top", "verify", "fors_again", "trees_again", "counters_again"]
# 6.4's expected totals (with every countermeasure) and 7.3's
EXPECT_LATER, EXPECT_FIRST, EXPECT_NO_CM, EXPECT_POST = 135066, 152732, 77057, 1641


def sign_cost(w, counters, first):
    """The permutations of a signature with every countermeasure: w the walk's digests (the misses and the landing),
    counters the three least counters, first whether it is the first under its top leaf. The walk's column holds
    the begin (2), the walk (w), the tag read (1), and after the approval SK.prf and the base again (2) and the
    walk again (w): 2 w + 5 (6.4). Returns the total, the nine phases, and what runs after an approval at
    LSF_WAIT (R_OPEN 2 + w, the top key 551, the verification 832 or 835)."""
    c = sum(x + 1 for x in counters)
    phases = [2 * w + 5, FORS_PERMS, c, 2 * TREE_PERMS, LEAF_PERMS, VERIFY_FIRST if first else VERIFY_LATER,
              FORS_PERMS, 2 * TREE_PERMS if first else TREE_PERMS, c]
    post = w + (POST_FIRST if first else POST_LATER)
    return dict(total=sum(phases), phases=phases, post=post, pre=sum(phases) - post)


def _tries():
    """Expected counters tried in one WOTS+C counter search (tests/signer/costs.py): 16^36 over the number of 36-digit
    base-16 strings of digit sum 340."""
    row = [1] + [0] * 340
    for _ in range(36):
        new, acc = [0] * 341, 0
        for i in range(341):
            acc += row[i]
            if i >= 16:
                acc -= row[i - 16]
            new[i] = acc
        row = new
    return 16 ** 36 / row[340]


def expected_costs():
    """6.4's expected totals from sign_cost at the expectations: w = 256 (2^18 / 2^10), each counter search
    _tries() counters (each counter c costs c + 1 tries)."""
    t = _tries()
    later = sign_cost(256, [t - 1] * 3, False)
    first = sign_cost(256, [t - 1] * 3, True)
    return round(later["total"]), round(first["total"]), later["post"]


_later, _first, _post = expected_costs()
assert (_later, _first, _post) == (EXPECT_LATER, EXPECT_FIRST, EXPECT_POST), (_later, _first, _post)


# ---- results ----
FAILS: list[str] = []


def check(cond, what):
    print(("PASS  " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        FAILS.append(what)
    return cond


def note(text):
    print("      " + text, flush=True)


def finish(name):
    if FAILS:
        print("FAILED: %d (%s)" % (len(FAILS), name), flush=True)
        sys.exit(1)
    sys.exit(0)


# ---- the reference ----

class Reference:
    """ref.py (through refx) on one seed."""

    def __init__(self, seed: bytes):
        self.seed = seed
        self.pk, self.sk = ref.keygen(seed, ref.STANDARD)
        self._sigs = {}

    def sign(self, m: bytes) -> bytes:
        if m not in self._sigs:
            self._sigs[m] = ref.sign(self.sk, m)
        return self._sigs[m]

    def verify(self, m, sig):
        return ref.verify(self.pk, m, sig)

    def walk(self, m):
        """(w, index): the digests of the randomizer walk (its misses and its landing) and the index it lands on."""
        S, P, prf, root, b, kept, surrogates = self.sk
        R0, i = int.from_bytes(ref.keccak256(prf + P + ref.FRAME + m)[:ref.N], "big"), 0
        while True:
            index, _ = ref.digest(((R0 + i) % 2 ** (8 * ref.N)).to_bytes(ref.N, "big"), P, self.pk[ref.N:], m)
            if ref.position(index, 2)[1] < 2 ** b:
                return i + 1, index
            i += 1

    def top_leaf(self, m):
        return ref.position(self.walk(m)[1], 2)[1]

    def counters(self, m):
        """The three least counters, as the reference's signature holds them (each layer's first 4 bytes)."""
        sig, at, out = self.sign(m), ref.N + ref.K * (ref.A + 1) * ref.N, []
        for h in ref.LAYERS:
            out.append(int.from_bytes(sig[at:at + 4], "big"))
            at += 4 + ref.V * ref.N + h * ref.N
        return out

    def cost(self, m, first):
        return sign_cost(self.walk(m)[0], self.counters(m), first)


class TopLeaves:
    """Which top leaves of a key have signed (the first signature under a leaf builds its middle tree twice and writes
    its tag): the suites keep the record, and compare each signature's cost with what it predicts."""

    def __init__(self, reference: Reference):
        self.r, self.used = reference, set()

    def first(self, m):
        return self.r.top_leaf(m) not in self.used

    def signed(self, m):
        self.used.add(self.r.top_leaf(m))


def msg(tag: bytes, i: int) -> bytes:
    """A 36-byte message of the TEST commands: SHA-256 of the tag and the number, and 4 zero bytes."""
    return hashlib.sha256(tag + b" %d" % i).digest() + bytes(4)


# ---- the native signer (tests/signer/lsf_cli.c on ledger-app/src/crypto of this tree) ----

def native_cli(out_dir) -> pathlib.Path:
    """Builds lsf_cli with the host's gcc into out_dir (as tests/signer/run.sh does, with LSF_STATS) and returns it."""
    out = pathlib.Path(out_dir) / "lsf_cli"
    src = ROOT / "ledger-app" / "src" / "crypto"
    subprocess.run(["gcc", "-O2", "-DLSF_TEST_HARNESS=1", "-DLSF_STATS=1", "-I", str(src), str(ROOT / "tests/signer/lsf_cli.c"),
                    str(src / "lsf.c"), str(src / "lsf_dev.c"), str(src / "keccak.c"), "-o", str(out)], check=True)
    return out


class Native:
    """One lsf_cli process: its own store, one command a line (tests/signer/lsf_cli.c)."""

    def __init__(self, path):
        self.p = subprocess.Popen([str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def cmd(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def keygen(self, seed: bytes, budget=LSF_SLICE):
        out = self.cmd("keygen %s %d 0" % (seed.hex(), budget))
        assert out[0] == "pk", out
        return dict(pk=bytes.fromhex(out[1]), perms=int(out[3]), steps=int(out[5]), writes=int(out[9]))

    def sign(self, m: bytes, budget=LSF_SLICE, when="0"):
        """The signature approved as the app does (right after the begin, or `when` = "wait"): its bytes and counts."""
        out = self.cmd("sign %s %d 0 %s" % (m.hex(), budget, when))
        if out[0] != "sig":
            return dict(err=" ".join(out))
        return dict(sig=bytes.fromhex(out[1]), perms=int(out[3]), steps=int(out[5]), phases=[int(x) for x in out[7:16]],
                    writes=int(out[19]), count=int(out[25]))

    def sign_at_wait(self, m: bytes, review=SLICE_REVIEW, finish=SLICE_FINISH):
        """As the app's scheduler: steps of `review` until LSF_WAIT, the approval, steps of `finish`: the calls before the
        approval (the one that answers LSF_WAIT with them), the calls after it, the permutations before it and in all."""
        a = self.cmd("signb %s %d" % (m.hex(), review))
        assert a[0] == "signb" and a[1] == "2", a
        assert self.cmd("approve") == ["approve", "0"]
        b = self.cmd("sstep %d 100000" % finish)
        assert b[0] == "sstep" and b[1] == "0", b
        return dict(pre_calls=int(a[3]) - 1, post_calls=int(b[3]) - int(a[3]), perms_pre=int(a[5]), perms=int(b[5]))

    def close(self):
        self.p.stdin.close()
        self.p.wait(10)


# ---- the emulator ----

class ApduError(Exception):
    def __init__(self, sw, data=b""):
        super().__init__("status word 0x%04X" % sw)
        self.sw, self.data = sw, data


class Dev:
    """An APDU connection to Speculos (request = length (u32 BE) || APDU; answer = length || data || status word),
    with send() and recv() apart so that a deferred answer can be awaited while the buttons and the ticker are
    driven; and the REST API when $LSF_API_PORT is set."""

    def __init__(self, port=None, api=None):
        port = port or int(os.environ.get("SPECULOS_APDU_PORT", "9999"))
        api = api or os.environ.get("LSF_API_PORT")
        self.api = int(api) if api else None
        deadline = time.monotonic() + 20
        while True:
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError("no Speculos APDU server on port %d" % port) from None
                time.sleep(0.2)
        self.paused = False
        self.ticks = 0
        self.tcla = CLA_TEST    # the class of the test commands: 0xE1 here, 0xE0 for the TEST builds of 0.5.0 to 0.7.0

    def close(self):
        self.sock.close()

    # ---- APDUs ----
    def send(self, cla, ins, p1=0, p2=0, data=b""):
        apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Speculos closed the APDU connection (did the app exit or crash?)")
            buf += chunk
        return buf

    def recv(self, timeout_s=5.0):
        """(data, sw), or None if nothing came within timeout_s."""
        self.sock.settimeout(timeout_s)
        try:
            head = self._read(4)
        except (socket.timeout, TimeoutError):
            return None
        self.sock.settimeout(60.0)
        (n,) = struct.unpack(">I", head)
        raw = self._read(n + 2)
        return raw[:-2], int.from_bytes(raw[-2:], "big")

    def xfer(self, cla, ins, p1=0, p2=0, data=b"", timeout_s=600.0):
        """(data, sw) of one command."""
        self.send(cla, ins, p1, p2, data)
        r = self.recv(timeout_s)
        if r is None:
            raise TimeoutError("no answer to %02X %02X within %s s" % (cla, ins, timeout_s))
        return r

    def sw(self, cla, ins, p1=0, p2=0, data=b""):
        return self.xfer(cla, ins, p1, p2, data)[1]

    def apdu(self, cla, ins, p1=0, p2=0, data=b"", timeout_s=600.0):
        d, sw = self.xfer(cla, ins, p1, p2, data, timeout_s)
        if sw != SW_OK:
            raise ApduError(sw, d)
        return d

    def running_app(self):
        """B0 01 (the SDK's): the name and the version of the running app."""
        b = self.apdu(0xB0, 0x01)
        n = b[1]
        return b[2:2 + n].decode(), b[3 + n:3 + n + b[2 + n]].decode()

    # ---- REST ----
    def _get(self, path):
        with urllib.request.urlopen("http://127.0.0.1:%d%s" % (self.api, path), timeout=30) as r:
            return json.loads(r.read() or b"{}")

    def _post(self, path, body):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.api, path), data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()

    def lines(self):
        return [e["text"] for e in self._get("/events?currentscreenonly=true").get("events", [])]

    def screen(self):
        return " | ".join(self.lines())

    def wait_screen(self, pred, timeout=10.0):
        t0 = time.monotonic()
        while True:
            s = self.screen()
            if pred(s) or time.monotonic() - t0 > timeout:
                return s
            time.sleep(0.03)

    def press(self, which, settle=1.5):
        """A press and a release of the button(s) (two requests, no tick); returns the screen after it."""
        before = self.screen()
        self._post("/button/%s" % which, {"action": "press"})
        self._post("/button/%s" % which, {"action": "release"})
        t0 = time.monotonic()
        while time.monotonic() - t0 < settle:
            time.sleep(0.02)
            if self.screen() != before:
                break
        return self.screen()

    def pause(self):
        self._post("/ticker/", {"action": "pause"})
        self.paused = True

    def resume(self):
        self._post("/ticker/", {"action": "resume"})
        self.paused = False

    def tick(self, n=1):
        """n single ticks with the ticker paused: each is handled by the app before the next is sent."""
        assert self.paused
        for _ in range(n):
            self._post("/ticker/", {"action": "single-step"})
        self.ticks += n

    def ticks_until_answer(self, limit=5000, first_wait=0.3):
        """Ticks sent one at a time until the pending answer arrives: (answer, ticks sent)."""
        r, n = self.recv(first_wait), 0
        while r is None and n < limit:
            self.tick()
            n += 1
            r = self.recv(0.01)
        if r is None:
            r = self.recv(2.0)
        return r, n

    def walk_to(self, text, exact=False, limit=200):
        """Presses right from the current page until a page has `text` (or is exactly [text]); returns the pages."""
        pages = [self.lines()]
        for _ in range(limit):
            if (pages[-1] == [text]) if exact else (text in " ".join(pages[-1])):
                return pages
            self.press("right")
            pages.append(self.lines())
        raise RuntimeError("no page with %r; the last pages: %r" % (text, pages[-5:]))

    def home(self):
        """From a status screen back to the home screen (with the ticker paused it does not end by itself)."""
        for _ in range(3):
            s = self.screen()
            if any(w in s for w in ("signed", "rejected", "Key ready", "verified", "cancelled", "failed")):
                self.press("right")
            else:
                break
        return self.screen()

    # ---- CLA 0xE0 ----
    def key_info(self):
        d, sw = self.xfer(CLA, GET_KEY_INFO)
        assert sw == SW_OK and len(d) == 13, (d.hex(), hex(sw))
        return dict(state=d[0], count=int.from_bytes(d[1:5], "big"), lifetime=int.from_bytes(d[5:9], "big"), flags=d[9],
                    cm=d[10], per_mille=int.from_bytes(d[11:13], "big"), raw=d.hex())

    def read_signature(self, cla=CLA, ins=GET_SIGNATURE, order=None):
        """(the 5,646 bytes, 0x9000) or (None, the first status word that is not 0x9000)."""
        chunks = {}
        for i in (order or range(SIG_CHUNKS)):
            d, sw = self.xfer(cla, ins, i)
            if sw != SW_OK:
                return None, sw
            chunks[i] = d
        return b"".join(chunks[i] for i in range(SIG_CHUNKS)), SW_OK

    def send_sign_tx(self, T, chunk=255):
        """Every chunk but the last is answered 9000; the last is sent and its answer left pending."""
        parts = [T[i:i + chunk] for i in range(0, len(T), chunk)] or [b""]
        for i, part in enumerate(parts[:-1]):
            d, sw = self.xfer(CLA, SIGN_TX, i, 0x80, part)
            assert sw == SW_OK and d == b"", hex(sw)
        self.send(CLA, SIGN_TX, len(parts) - 1, 0x00, parts[-1])

    # ---- CLA 0xE1 (TEST builds) ----
    def info(self):
        b = self.apdu(self.tcla, INFO)
        assert len(b) == 22, b.hex()
        return dict(version=tuple(b[:3]), params=list(b[3:14]), status=b[14], count=int.from_bytes(b[15:19], "big"),
                    flags=b[19], kg=b[20], cm=b[21], raw=b.hex())

    def run_op(self, ins, first_data, budget=None):
        """KEYGEN or SIGN of CLA 0xE1: the begin, then steps until done; (the permutations of each APDU, the total).
        Raises ApduError on a refusal."""
        out = self.apdu(self.tcla, ins, 0, 0, first_data)
        per = [int.from_bytes(out[1:5], "big")]
        while out[0] == 1:
            out = self.apdu(self.tcla, ins, 1, 0, budget.to_bytes(4, "big") if budget else b"")
            per.append(int.from_bytes(out[1:5], "big"))
        assert out[0] == 0, out.hex()
        return per, int.from_bytes(out[5:9], "big")

    def run_continue(self, ins, budget=None):
        """The steps of an operation in progress (after a restart); (the permutations of each APDU, the total)."""
        out, per = b"\x01", []
        while out[0] == 1:
            out = self.apdu(self.tcla, ins, 1, 0, budget.to_bytes(4, "big") if budget else b"")
            per.append(int.from_bytes(out[1:5], "big"))
        return per, int.from_bytes(out[5:9], "big")

    def read_sig(self, length=SIG_BYTES):
        """GET_SIG of the test commands: the signature (of `length` bytes: an older app's are longer)."""
        chunks = []
        for i in range(-(-length // CHUNK)):
            d, sw = self.xfer(self.tcla, GET_SIG, i)
            if sw != SW_OK:
                raise ApduError(sw)
            chunks.append(d)
        return b"".join(chunks)

    def stats(self):
        """GET_STATS: (total, the nine phases)."""
        st = self.apdu(self.tcla, STATS)
        v = [int.from_bytes(st[4 * q:4 * q + 4], "big") for q in range(len(st) // 4)]
        return v[0], v[1:]

    def sched_stats(self):
        """GET_SCHED_STATS: the eight counts of the last operation driven by the screen."""
        st = self.apdu(CLA_TEST, GET_SCHED_STATS)
        assert len(st) == 32, st.hex()
        names = ["ticks_pre", "slices_pre", "perms_pre", "ticks_post", "slices_post", "perms_post", "max_pre", "max_post"]
        return dict(zip(names, (int.from_bytes(st[4 * q:4 * q + 4], "big") for q in range(8))))

    def set_slice(self, review, finish):
        return self.sw(CLA_TEST, SET_SLICE, 0, 0, review.to_bytes(4, "big") + finish.to_bytes(4, "big"))


def sw_of(f):
    """The status word of a call that raises ApduError on a refusal (0x9000 if it does not)."""
    try:
        f()
        return SW_OK
    except ApduError as e:
        return e.sw


def tx_case(name):
    import tx_cases
    for c in tx_cases.accepted_cases():
        if c["name"] == name:
            return c
    raise KeyError(name)


def tx_of(nonce, memo=b"emu"):
    """A SIGN_TX transaction (version 1, doc/TRANSACTION.md) with this nonce, and its m (tx_cases.py)."""
    import tx_cases
    T = tx_cases.serialize(1, nonce, bytes(range(20)), 10 ** 18, 21000, memo)
    return T, tx_cases.message(T)


def review_pages_text(pages):
    return " / ".join(" | ".join(p) for p in pages)


def ws(text):
    return re.sub(r"\s+", "", text)
