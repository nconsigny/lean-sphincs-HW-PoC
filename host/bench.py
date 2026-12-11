#!/usr/bin/env python3
"""Device measurements of the app (ledger-app 0.8.0: lean-sphincs commit 898685d, standard profile, hypertree 18 + 5 + 5;
its TEST build "leanSPHINCS final TEST", once a build is approved for loading by the user), over USB, every
signature checked. The test commands are under CLA 0xE1 (doc/APDU.md; doc/DESIGN.md 4.5); the steps follow the first
device session of doc/DESIGN.md 7.3. Nothing here loads anything, and this script is run by the user: nothing in
this repository runs it against a device.

    .venv/bin/python host/bench.py [--sigs 20] [--again 10] [--screen-sigs] [--out results/session-final/final-<time>.json]
    env/venv-speculos/bin/python host/bench.py --speculos PORT [--speculos-api API]    # rehearsal under Speculos
    tests/emu/speculos_bench.sh                                                         # the rehearsal, started for you

  F0  GET_VERSION (E0 03: the app is found; it declares no U2F, 3.4) and DERIVE_PROBE (E1 0E: does the OS accept a
      SLIP-21 derivation under a curve mask that holds only the SLIP-21 bit? 0 = accepted; 8.3 says what to try if not)
  F1  key generation of the vector key 0 (tests/signer/vectors.json), in the app's own steps of 60,000 units (a page
      write counts 15): wall-clock per APDU, permutations (568,025 on an erased store, 8.1), public key = the vector's
  F2  --sigs signatures through E1 04 (headless, self-approved): the 4 vector messages first (bytes = the vectors'),
      then messages H(i); each verified by tests/signer/ref.py; per signature the wall-clock of the computing APDUs, of
      reading the 5,646 bytes, the permutations (of the signature and of each APDU) and their split by phase (E1 06),
      compared with the cost of doc/DESIGN.md 6.4 from the reference's walk and counters, and whether it was the
      first under its top leaf. Then the first --again messages are signed a second time (the steady state of a key
      in use); the bytes must be the same as the first time
  F3  INFO at the end: the counter grew by the number of signatures (--sigs + --again)
  F4  (--screen-sigs) the scheduler on the device: for each pair of budgets (SET_SLICE, E1 0D; review 400, 500, 550
      with finish 1,700, then 500 with 1,000) a SIGN_TX that the user reviews and approves on the device after about
      --approve-after seconds; GET_SCHED_STATS (E1 0C) after it: ticks, slices and permutations before and after the
      approval, the largest slice of each, the tick rate; the signature = the reference's. The budgets are set back
      to 500 / 1,700 at the end (they are RAM only). Then what to look at by eye (7.3, items 4 to 6).

A key generation with the seed of the key the device holds gives that key back WITH its counter and its tags. So on a
device that has already run this script the counter goes on from where it was, and the messages of the earlier run
are not "the first under their top leaf" any more: the script says so. For a run like the first, send RESET before
(APDU E1 0A 00 00 05 "RESET": it erases the key, the counter and the tags), or delete and reload the app.

At the first abnormal sign (USB error, reboot, unexpected screen) the script stops; follow legacy-p99r/SAFETY.md.
Wall-clock includes USB; the rate in signing is permutations divided by the computing APDUs' wall-clock (each APDU's
~5 ms of USB included).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import statistics
import sys
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
sys.path.insert(0, str(ROOT / "unit-tests" / "tx"))
import refx  # noqa: E402

ref = refx.ref

CLA, CLA_TEST = 0xE0, 0xE1
GET_VERSION, SIGN_TX, GET_SIGNATURE = 0x03, 0x06, 0x08
INFO, KEYGEN, PUBKEY, SIGN, GET_SIG, STATS = 1, 2, 3, 4, 5, 6
GET_SCHED_STATS, SET_SLICE, DERIVE_PROBE = 0x0C, 0x0D, 0x0E
SIG_BYTES, CHUNK = ref.SIG, 240     # 5,646 bytes, 24 GET_SIG APDUs
PHASES = ["walk", "fors", "counters", "lower_trees", "top", "verify", "fors_again", "trees_again", "counters_again"]
SCHED = ["ticks_pre", "slices_pre", "perms_pre", "ticks_post", "slices_post", "perms_post", "max_pre", "max_post"]
# Expected permutations of a signature (doc/DESIGN.md 6.4): under a top leaf that has signed, the first under a top
# leaf, without the fault countermeasures; after an approval at LSF_WAIT (w + 1,385 at w = 256)
EXPECT_LATER, EXPECT_FIRST, EXPECT_NO_CM, EXPECT_POST = 135066, 152732, 77057, 1641
KEYGEN_PERMS = 568025               # 8.1, on an erased store
FORS_PERMS, TREE_PERMS = 16 * 2183 + 3, 32 * 551 + 31
CM_ALL = 0x3F
VERSION, PARAMS = [0, 8, 0], [18, 18, 5, 5, 16, 10, 36, 16, 1, 84, 10]
STEP = 60000                        # the app's own step of the test commands (lsf_dev.h, LSF_SLICE)
BUDGETS = [(400, 1700), (500, 1700), (550, 1700), (500, 1000)]   # 7.3, item 3 of the first device session
SLICE_REVIEW, SLICE_FINISH = 500, 1700
LOOK = ["4. whether a tap shorter than a busy slice is ever lost (Speculos queues every button event)",
        "5. whether late ticks are merged; what a spinner update costs",
        "6. what a lock during the review, during the progress screen and during key generation does (7.4)"]


def sw_of(e):
    return getattr(e, "sw", None)


def sign_cost(w, counters, first):
    """doc/DESIGN.md 6.4: the permutations of a signature with every countermeasure (tests/emu/lsf_emu.py, sign_cost)."""
    c = sum(x + 1 for x in counters)
    phases = [2 * w + 5, FORS_PERMS, c, 2 * TREE_PERMS, 551, 835 if first else 832, FORS_PERMS,
              2 * TREE_PERMS if first else TREE_PERMS, c]
    return phases, w + (1388 if first else 1385)


class Ref:
    def __init__(self, seed):
        self.pk, self.sk = ref.keygen(seed, ref.STANDARD)

    def walk(self, m):
        S, P, prf, root, b, kept, surrogates = self.sk
        R0, i = int.from_bytes(ref.keccak256(prf + P + ref.FRAME + m)[:ref.N], "big"), 0
        while True:
            index, _ = ref.digest(((R0 + i) % 2 ** (8 * ref.N)).to_bytes(ref.N, "big"), P, self.pk[ref.N:], m)
            if ref.position(index, 2)[1] < 2 ** b:
                return i + 1, ref.position(index, 2)[1]
            i += 1

    def counters(self, sig):
        at, out = ref.N + ref.K * (ref.A + 1) * ref.N, []
        for h in ref.LAYERS:
            out.append(int.from_bytes(sig[at:at + 4], "big"))
            at += 4 + ref.V * ref.N + h * ref.N
        return out


def run(dev, ins, data):
    apdus, t_all = [], time.perf_counter()
    t = time.perf_counter()
    out = dev.apdu(CLA_TEST, ins, 0, 0, data, timeout_s=120)
    apdus.append((time.perf_counter() - t, int.from_bytes(out[1:5], "big")))
    while out[0] == 1:
        t = time.perf_counter()
        out = dev.apdu(CLA_TEST, ins, 1, 0, b"", timeout_s=120)
        apdus.append((time.perf_counter() - t, int.from_bytes(out[1:5], "big")))
    return apdus, int.from_bytes(out[5:9], "big"), time.perf_counter() - t_all


class Rehearsal:
    """Under Speculos only: the buttons the user would press, through the emulator's REST API."""

    def __init__(self, api):
        self.api = api

    def _post(self, path, body):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.api, path), data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()

    def lines(self):
        with urllib.request.urlopen("http://127.0.0.1:%d/events?currentscreenonly=true" % self.api, timeout=30) as r:
            return [e["text"] for e in json.loads(r.read() or b"{}").get("events", [])]

    def press(self, which):
        before = self.lines()
        self._post("/button/%s" % which, {"action": "press"})
        self._post("/button/%s" % which, {"action": "release"})
        t0 = time.monotonic()
        while self.lines() == before and time.monotonic() - t0 < 1.5:
            time.sleep(0.02)

    def approve(self):
        for _ in range(200):
            if "Sign transaction" in " ".join(self.lines()):
                self.press("both")
                return
            self.press("right")
        raise SystemExit("rehearsal: no page 'Sign transaction'")

    def home(self):
        for _ in range(3):
            if any(w in " ".join(self.lines()) for w in ("signed", "rejected", "failed")):
                self.press("right")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigs", type=int, default=20)
    ap.add_argument("--again", type=int, default=10, help="how many of the first messages are signed a second time")
    ap.add_argument("--screen-sigs", action="store_true", help="F4: SIGN_TX reviewed and approved on the device, at each pair of budgets")
    ap.add_argument("--approve-after", type=float, default=30.0, help="F4: seconds of review before the approval")
    ap.add_argument("--speculos", type=int, default=None, help="APDU port of a Speculos running the TEST build")
    ap.add_argument("--speculos-api", type=int, default=None, help="its REST API port: the rehearsal presses the buttons (F4)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    if args.speculos:
        sys.path.insert(0, str(ROOT / "tests" / "emu"))
        from speculos_apdu import Speculos
        dev = Speculos(args.speculos)
    else:
        sys.path.insert(0, str(ROOT / "host"))
        from ledger_hid import Ledger
        dev = Ledger()
    rehearsal = Rehearsal(args.speculos_api) if args.speculos and args.speculos_api else None
    name, version = dev.running_app()
    if name != "leanSPHINCS final TEST":
        raise SystemExit(f"open the TEST build first: running app is {name!r}")
    # F0: the app is found and answers; DERIVE_PROBE
    v0 = dev.apdu(CLA, GET_VERSION)
    probe = dev.apdu(CLA_TEST, DERIVE_PROBE)
    info = dev.apdu(CLA_TEST, INFO)
    if len(info) < 22 or info[21] != CM_ALL:
        raise SystemExit(f"this is not the build with every fault countermeasure and no injector (INFO {info.hex()}): stop")
    if list(info[:3]) != VERSION or list(v0) != VERSION or list(info[3:14]) != PARAMS:
        raise SystemExit(f"this is not app 0.8.0 at n 18, layers 18 5 5, FORS 16 x 10, T 340, kept 10 (INFO {info.hex()}): stop")
    probe_code = int.from_bytes(probe, "big")
    v = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())["keys"][0]
    rec = dict(app=name, version=version, transport="speculos" if args.speculos else "usb",
               started=datetime.datetime.now().isoformat(timespec="seconds"), info=info.hex(),
               F0=dict(get_version=v0.hex(), derive_probe=probe.hex()))
    print(f"{name} {version}; INFO {info.hex()}")
    print(f"F0: GET_VERSION {v0.hex()} (the app is found and answers); DERIVE_PROBE {probe.hex()}: "
          + ("0, the OS accepts the SLIP-21 derivation of this build's label" if probe_code == 0 else
             f"REFUSED ({probe_code:#x}): no default build may be loaded before this is settled (doc/DESIGN.md 8.3)"))

    apdus, perms, wall = run(dev, KEYGEN, bytes.fromhex(v["seed"]))
    pk = dev.apdu(CLA_TEST, PUBKEY)
    if pk.hex() != v["pk"]:
        raise SystemExit("F1: the public key differs from the vector's: stop (legacy-p99r/SAFETY.md)")
    count0 = int.from_bytes(dev.apdu(CLA_TEST, INFO)[15:19], "big")
    rec["counter_after_keygen"] = count0
    if count0:
        print(f"F1: this key was on the device already and has signed: its counter is {count0} and its tags are kept. "
              f"Signatures under top leaves that have signed are not 'first'. RESET first for a run like the first.")
    rec["F1_keygen"] = dict(seconds=wall, permutations=perms, apdus=[dict(s=a, perms=p) for a, p in apdus],
                            rate=perms / sum(a for a, _ in apdus), most_permutations_in_one_apdu=max(p for _, p in apdus))
    print(f"F1 key generation: {wall:.1f} s, {perms:,} permutations in {len(apdus)} APDUs "
          f"(expected {KEYGEN_PERMS:,} on an erased store; longest {max(a for a, _ in apdus):.1f} s, at most "
          f"{max(p for _, p in apdus):,} permutations in one), {rec['F1_keygen']['rate']:,.0f} permutations/s; public key = vector's")

    r = Ref(bytes.fromhex(v["seed"]))
    used = set()

    def sign_one(label, m, vector_sig=None, same_as="vector"):
        apdus, perms, _ = run(dev, SIGN, m)
        t = time.perf_counter()
        sig = b"".join(dev.apdu(CLA_TEST, GET_SIG, j) for j in range(-(-SIG_BYTES // CHUNK)))
        t_read = time.perf_counter() - t
        st = dev.apdu(CLA_TEST, STATS)
        phases = {PHASES[q]: int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(len(PHASES))}
        first = phases["trees_again"] == 2 * TREE_PERMS   # both lower trees were built twice
        ok = len(sig) == SIG_BYTES and ref.verify(pk, m, sig)
        same = sig.hex() == vector_sig if vector_sig else None
        w, top = r.walk(m)
        want, _ = sign_cost(w, r.counters(sig), top not in used) if ok else (None, None)
        if ok:
            used.add(top)
        cost_ok = want == [phases[p] for p in PHASES]
        compute = sum(a for a, _ in apdus)
        print(f"{label}: {compute:.2f} s ({len(apdus)} APDUs) + {t_read:.2f} s to read, {perms:,} permutations "
              f"({perms / compute:,.0f}/s), {'first under its top leaf' if first else 'top leaf already used'}, "
              f"verified {ok}, the cost of 6.4 {cost_ok}{'' if same is None else f', = {same_as} ' + str(same)}")
        if not ok or same is False or not cost_ok:
            raise SystemExit("a signature failed its check: stop (legacy-p99r/SAFETY.md)")
        return dict(m=m.hex(), sig=sig.hex(), seconds=compute, read_seconds=t_read, permutations=perms, apdus=len(apdus),
                    longest_apdu_s=max(a for a, _ in apdus), apdu_permutations=[p for _, p in apdus], phases=phases,
                    first_under_its_top_leaf=first, verified=ok, equals_vector=same, walk=w)

    sigs = []
    for i in range(args.sigs):
        vec = v["sigs"][i] if i < len(v["sigs"]) else None
        m = bytes.fromhex(vec["m"]) if vec else hashlib.sha3_256(b"final bench %d" % i).digest() + bytes(4)
        sigs.append(sign_one(f"F2 signature {i}", m, vec["sig"] if vec else None))
    again = []
    for i in range(min(args.again, len(sigs))):
        x = sign_one(f"F2 signature {i} again", bytes.fromhex(sigs[i]["m"]), sigs[i]["sig"], "the first time")
        if x["first_under_its_top_leaf"]:
            raise SystemExit("F2: a top leaf that has signed was taken as new: stop")
        again.append(x)
    for x in sigs + again:
        del x["sig"]
    secs = [x["seconds"] for x in sigs] or [0.0]
    rate = sum(x["permutations"] for x in sigs) / sum(secs) if sigs else 0.0
    most = max((p for x in sigs + again for p in x["apdu_permutations"]), default=0)
    firsts = [x["seconds"] for x in sigs if x["first_under_its_top_leaf"]]

    def mean_s(seconds):
        return f"mean {statistics.mean(seconds):.2f} s" if seconds else "none"

    rec["F2_signatures"] = dict(list=sigs, again=again, mean_s=statistics.mean(secs), max_s=max(secs), rate=rate,
                                most_permutations_in_one_apdu=most,
                                most_apdus_in_one_signature=max((x["apdus"] for x in sigs + again), default=0),
                                first_uses=len(firsts), mean_first_s=statistics.mean(firsts) if firsts else None,
                                mean_again_s=statistics.mean([x["seconds"] for x in again]) if again else None,
                                expected_s_at_rate=dict(top_leaf_already_used=EXPECT_LATER / rate, first_under_a_top_leaf=EXPECT_FIRST / rate,
                                                        without_countermeasures=EXPECT_NO_CM / rate,
                                                        after_an_approval_at_wait=EXPECT_POST / rate) if rate else None)
    if sigs:
        print(f"F2: {len(sigs)} signatures ({len(firsts)} the first under their top leaf: {mean_s(firsts)}), max {max(secs):.2f} s; "
              f"{len(again)} signed again (top leaf already used): {mean_s([x['seconds'] for x in again])}; "
              f"{rate:,.0f} permutations/s in signing. Expected at this rate: "
              f"{EXPECT_LATER / rate:.1f} s under a top leaf that has signed ({EXPECT_LATER:,} permutations), {EXPECT_FIRST / rate:.1f} s "
              f"the first under a top leaf ({EXPECT_FIRST:,}); without the fault countermeasures {EXPECT_NO_CM / rate:.1f} s "
              f"({EXPECT_NO_CM:,}); after an approval at LSF_WAIT {EXPECT_POST / rate:.2f} s ({EXPECT_POST:,})")
        print(f"F2: at most {most:,} permutations in one signing APDU, over {len(sigs) + len(again)} signatures (a step of "
              f"{STEP:,} units passes it by at most 14, and the first APDU adds the begin's 2); at most "
              f"{rec['F2_signatures']['most_apdus_in_one_signature']} computing APDUs in one signature")
    count = int.from_bytes(dev.apdu(CLA_TEST, INFO)[15:19], "big")
    rec["F3_counter"] = count
    print(f"F3: counter {count} ({count0} after the key generation, {len(sigs) + len(again)} signatures)")
    if count - count0 != len(sigs) + len(again):
        raise SystemExit("F3: the counter did not grow by the number of signatures: stop")

    if args.screen_sigs:
        import tx_cases
        rec["F4_scheduler"] = []
        for j, (review, finish) in enumerate(BUDGETS):
            dev.apdu(CLA_TEST, SET_SLICE, 0, 0, review.to_bytes(4, "big") + finish.to_bytes(4, "big"))
            T = tx_cases.serialize(1, 900000 + j + count, bytes(range(20)), 10 ** 18, 21000, b"bench %d/%d" % (review, finish))
            m = tx_cases.message(T)
            w, top = r.walk(m)
            result = {}

            def exchange():
                try:
                    for i in range(0, len(T) - 255, 255):
                        dev.apdu(CLA, SIGN_TX, i // 255, 0x80, T[i:i + 255])
                    last = (len(T) - 1) // 255
                    result["answer"] = dev.apdu(CLA, SIGN_TX, last, 0, T[last * 255:], timeout_s=900)
                except Exception as e:  # the transport's ApduError (USB or Speculos), or a timeout
                    result["error"] = e
                result["t"] = time.perf_counter()

            t0 = time.perf_counter()
            th = threading.Thread(target=exchange)
            th.start()
            if rehearsal:
                time.sleep(args.approve_after)
                rehearsal.approve()
            else:
                print(f"F4 ({review}/{finish}): review the transaction on the device (memo 'bench {review}/{finish}') and approve "
                      f"it after about {args.approve_after:.0f} s on screen")
            th.join()
            if "error" in result:
                raise SystemExit(f"F4: SIGN_TX answered {sw_of(result['error'])}: stop ({result['error']})")
            total_s = result["t"] - t0
            if rehearsal:
                rehearsal.home()
            sig = b"".join(dev.apdu(CLA, GET_SIGNATURE, i) for i in range(-(-SIG_BYTES // CHUNK)))
            raw = dev.apdu(CLA_TEST, GET_SCHED_STATS)
            st = {SCHED[q]: int.from_bytes(raw[4 * q:4 * q + 4], "big") for q in range(8)}
            phases, post = sign_cost(w, r.counters(sig), top not in used)
            used.add(top)
            ok = (result["answer"] == m + SIG_BYTES.to_bytes(2, "big") and ref.verify(pk, m, sig) and sig == ref.sign(r.sk, m)
                  and st["perms_pre"] + st["perms_post"] in (sum(phases), sum(phases) + 2) and st["slices_pre"] <= st["ticks_pre"]
                  and st["max_pre"] <= max(review + 14, 556) and st["max_post"] <= max(finish + 14, 865))
            ticks = st["ticks_pre"] + st["ticks_post"]
            row = dict(review=review, finish=finish, seconds=total_s, w=w, expected_post_at_wait=post, stats=st,
                       ticks_per_second=ticks / total_s if total_s else None, verified=ok)
            rec["F4_scheduler"].append(row)
            print(f"F4 budgets {review}/{finish}: answer {total_s:.1f} s after the SIGN_TX; before the approval {st['ticks_pre']} ticks, "
                  f"{st['slices_pre']} slices, {st['perms_pre']:,} permutations (largest slice {st['max_pre']}); after it "
                  f"{st['ticks_post']} ticks, {st['slices_post']} slices, {st['perms_post']:,} permutations (largest {st['max_post']}; "
                  f"w + {1388 if post - w == 1388 else 1385} = {post:,} if the approval came at LSF_WAIT); "
                  f"{row['ticks_per_second']:.1f} ticks/s; the signature = the reference's, the counts = 6.4's: {ok}")
            if not ok:
                raise SystemExit("F4: a signature or its statistics failed a check: stop (legacy-p99r/SAFETY.md)")
        dev.apdu(CLA_TEST, SET_SLICE, 0, 0, SLICE_REVIEW.to_bytes(4, "big") + SLICE_FINISH.to_bytes(4, "big"))
        print("F4: budgets set back to 500 / 1,700. To look at by eye now (doc/DESIGN.md 7.3):")
        for line in LOOK:
            print("    " + line)
    out = pathlib.Path(args.out or ROOT / "results" / "session-final" /
                       f"final-{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}{'-speculos' if args.speculos else ''}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rec, indent=1) + "\n")
    print(f"written {out}")
    print("== bench: every check passed")


if __name__ == "__main__":
    main()
