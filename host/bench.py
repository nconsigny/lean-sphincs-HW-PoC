#!/usr/bin/env python3
"""Device measurements of the app (ledger-app 0.7.0: lean-sphincs commit 898685d, standard profile, hypertree
18 + 5 + 5; TEST build "leanSPHINCS final TEST", scripts/load.sh test): key generation and signatures timed over
USB, every signature checked.

    .venv/bin/python host/bench.py [--sigs 20] [--again 10] [--out results/session-final/final-<time>.json]
    env/venv-speculos/bin/python host/bench.py --speculos PORT     # rehearsal under Speculos

  F1  key generation of the vector key 0 (tests/signer/vectors.json), in the app's own steps of 60,000
      permutations (at most 61,744 in one APDU: about 11 s, modelled): wall-clock per APDU,
      permutations, public key = the vector's
  F2  --sigs signatures: the 4 vector messages first (bytes = the vectors'), then messages H(i);
      each verified by tests/signer/ref.py; per signature the wall-clock of the computing APDUs, of
      reading the 5,646 bytes, the permutations (of the signature and of each of its APDUs: the most
      one APDU computes at the app's own step) and their split by phase (GET_STATS), and whether it
      was the first signature under its top leaf (the middle tree is then built twice and a tag
      written: 17,666 permutations more). Then the first --again messages are signed a
      second time: their top leaves have signed, which is the steady state of a key in use; the
      bytes must be the same as the first time.
  F3  INFO at the end: the counter grew by the number of signatures (--sigs + --again)

A key generation with the seed of the key the device holds gives that key back WITH its counter and its tags
(lsf_dev.c keeps them: a key's one-time state is not reset by making the key again). So on a device that has
already run this script the counter goes on from where it was, and the messages of the earlier run are not
"the first under their top leaf" any more: the script says so. For a run like the first, send RESET before
(APDU E0 0A 00 00 05 "RESET": it erases the key, the counter and the tags), or delete and reload the app.

Nothing here loads anything. At the first abnormal sign (USB error, reboot, unexpected screen) the
script stops; follow legacy-p99r/SAFETY.md. Wall-clock includes USB; the rate in signing is permutations divided
by the computing APDUs' wall-clock (each APDU's ~5 ms of USB included).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import refx  # noqa: E402

ref = refx.ref

CLA, INFO, KEYGEN, PUBKEY, SIGN, GET_SIG, STATS = 0xE0, 1, 2, 3, 4, 5, 6
SIG_BYTES, CHUNK = ref.SIG, 240     # 5,646 bytes, 24 GET_SIG APDUs
PHASES = ["grind", "fors", "wots_counter", "lower_trees", "top", "verify", "fors_again", "trees_again", "counters_again"]
# Expected permutations of a signature (tests/signer/costs.py): under a top leaf that has signed, the
# first under a top leaf, and what the same signature costs without the fault countermeasures.
EXPECT_LATER, EXPECT_FIRST, EXPECT_NO_CM = 134807, 152473, 77054
TREE_PERMS = 32 * 551 + 31          # a lower tree rebuilt: 17,663
CM_ALL = 0x1F


def run(dev, ins, data):
    apdus, t_all = [], time.perf_counter()
    t = time.perf_counter()
    out = dev.apdu(CLA, ins, 0, 0, data, timeout_s=120)
    apdus.append((time.perf_counter() - t, int.from_bytes(out[1:5], "big")))
    while out[0] == 1:
        t = time.perf_counter()
        out = dev.apdu(CLA, ins, 1, 0, b"", timeout_s=120)
        apdus.append((time.perf_counter() - t, int.from_bytes(out[1:5], "big")))
    return apdus, int.from_bytes(out[5:9], "big"), time.perf_counter() - t_all


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigs", type=int, default=20)
    ap.add_argument("--again", type=int, default=10, help="how many of the first messages are signed a second time")
    ap.add_argument("--speculos", type=int, default=None, help="APDU port of a Speculos running the test build")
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
    name, version = dev.running_app()
    if name != "leanSPHINCS final TEST":
        raise SystemExit(f"open the TEST build first (scripts/load.sh test): running app is {name!r}")
    info = dev.apdu(CLA, INFO)
    if len(info) < 22 or info[21] != CM_ALL:
        raise SystemExit(f"this is not the build with every fault countermeasure and no injector (INFO {info.hex()}): stop")
    if list(info[:3]) != [0, 7, 0] or list(info[3:14]) != [18, 18, 5, 5, 16, 10, 36, 16, 1, 84, 10]:
        raise SystemExit(f"this is not app 0.7.0 at n 18, layers 18 5 5, FORS 16 x 10, T 340, kept 10 (INFO {info.hex()}): stop")
    v = json.loads((ROOT / "tests" / "signer" / "vectors.json").read_text())["keys"][0]
    rec = dict(app=name, version=version, transport="speculos" if args.speculos else "usb",
               started=datetime.datetime.now().isoformat(timespec="seconds"), info=info.hex())
    print(f"{name} {version}; INFO {info.hex()}")

    apdus, perms, wall = run(dev, KEYGEN, bytes.fromhex(v["seed"]))
    pk = dev.apdu(CLA, PUBKEY)
    if pk.hex() != v["pk"]:
        raise SystemExit("F1: the public key differs from the vector's: stop (legacy-p99r/SAFETY.md)")
    count0 = int.from_bytes(dev.apdu(CLA, INFO)[15:19], "big")
    rec["counter_after_keygen"] = count0
    if count0:
        print(f"F1: this key was on the device already and has signed: its counter is {count0} and its tags are kept. "
              f"Signatures under top leaves that have signed are not 'first'. RESET first for a run like the first.")
    rec["F1_keygen"] = dict(seconds=wall, permutations=perms, apdus=[dict(s=a, perms=p) for a, p in apdus],
                            rate=perms / sum(a for a, _ in apdus), most_permutations_in_one_apdu=max(p for _, p in apdus))
    print(f"F1 key generation: {wall:.1f} s, {perms:,} permutations in {len(apdus)} APDUs "
          f"(longest {max(a for a, _ in apdus):.1f} s, at most {max(p for _, p in apdus):,} permutations in one), "
          f"{rec['F1_keygen']['rate']:,.0f} permutations/s; public key = vector's")

    def sign_one(label, m, vector_sig=None, same_as="vector"):
        apdus, perms, _ = run(dev, SIGN, m)
        t = time.perf_counter()
        sig = b"".join(dev.apdu(CLA, GET_SIG, j) for j in range(-(-SIG_BYTES // CHUNK)))
        t_read = time.perf_counter() - t
        st = dev.apdu(CLA, STATS)
        phases = {PHASES[q]: int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(len(PHASES))}
        first = phases["trees_again"] == 2 * TREE_PERMS   # both lower trees were built twice
        ok = len(sig) == SIG_BYTES and ref.verify(pk, m, sig)
        same = sig.hex() == vector_sig if vector_sig else None
        compute = sum(a for a, _ in apdus)
        print(f"{label}: {compute:.2f} s ({len(apdus)} APDUs) + {t_read:.2f} s to read, {perms:,} permutations "
              f"({perms / compute:,.0f}/s), {'first under its top leaf' if first else 'top leaf already used'}, "
              f"verified {ok}{'' if same is None else f', = {same_as} ' + str(same)}")
        if not ok or same is False:
            raise SystemExit("a signature failed its check: stop (legacy-p99r/SAFETY.md)")
        return dict(m=m.hex(), sig=sig.hex(), seconds=compute, read_seconds=t_read, permutations=perms, apdus=len(apdus),
                    longest_apdu_s=max(a for a, _ in apdus), apdu_permutations=[p for _, p in apdus], phases=phases,
                    first_under_its_top_leaf=first, verified=ok, equals_vector=same)

    sigs = []
    for i in range(args.sigs):
        vec = v["sigs"][i] if i < len(v["sigs"]) else None
        m = bytes.fromhex(vec["m"]) if vec else hashlib.sha3_256(b"final bench %d" % i).digest() + bytes(4)
        sigs.append(sign_one(f"F2 signature {i}", m, vec["sig"] if vec else None))
    # The first messages again: their top leaves have signed now, so these are signatures of a key in
    # use (the tag in flash is compared, the middle tree is built once). The bytes must be the same.
    again = []
    for i in range(min(args.again, len(sigs))):
        r = sign_one(f"F2 signature {i} again", bytes.fromhex(sigs[i]["m"]), sigs[i]["sig"], "the first time")
        if r["first_under_its_top_leaf"]:
            raise SystemExit("F2: a top leaf that has signed was taken as new: stop")
        again.append(r)
    for x in sigs + again:
        del x["sig"]
    secs = [x["seconds"] for x in sigs]
    rate = sum(x["permutations"] for x in sigs) / sum(secs)
    most = max(p for x in sigs + again for p in x["apdu_permutations"])
    firsts = [x["seconds"] for x in sigs if x["first_under_its_top_leaf"]]

    def mean_s(seconds):
        """The mean of some signatures' seconds for the report; "none" where there is no such signature."""
        return f"mean {statistics.mean(seconds):.2f} s" if seconds else "none"

    rec["F2_signatures"] = dict(list=sigs, again=again, mean_s=statistics.mean(secs), max_s=max(secs), rate=rate,
                                most_permutations_in_one_apdu=most, most_apdus_in_one_signature=max(x["apdus"] for x in sigs + again),
                                first_uses=len(firsts),
                                mean_first_s=statistics.mean(firsts) if firsts else None,       # None: no such signature in this run
                                mean_again_s=statistics.mean([x["seconds"] for x in again]) if again else None,
                                expected_s_at_rate=dict(top_leaf_already_used=EXPECT_LATER / rate, first_under_a_top_leaf=EXPECT_FIRST / rate,
                                                        without_countermeasures=EXPECT_NO_CM / rate))
    count = int.from_bytes(dev.apdu(CLA, INFO)[15:19], "big")
    rec["F3_counter"] = count
    print(f"F2: {len(sigs)} signatures ({len(firsts)} the first under their top leaf: {mean_s(firsts)}), max {max(secs):.2f} s; "
          f"{len(again)} signed again (top leaf already used): {mean_s([x['seconds'] for x in again])}; "
          f"{rate:,.0f} permutations/s in signing. Expected at this rate: "
          f"{EXPECT_LATER / rate:.1f} s under a top leaf that has signed ({EXPECT_LATER:,} permutations), {EXPECT_FIRST / rate:.1f} s "
          f"the first under a top leaf ({EXPECT_FIRST:,}); without the fault countermeasures {EXPECT_NO_CM / rate:.1f} s ({EXPECT_NO_CM:,})")
    print(f"F2: at most {most:,} permutations in one signing APDU, over {len(sigs) + len(again)} signatures "
          f"(the code's bound at the app's own step: 64,097); at most {rec['F2_signatures']['most_apdus_in_one_signature']} computing "
          f"APDUs in one signature (3, or 4 for a signature of more than about 180,000 permutations)")
    print(f"F3: counter {count} ({count0} after the key generation, {len(sigs) + len(again)} signatures)")
    if count - count0 != len(sigs) + len(again):
        raise SystemExit("F3: the counter did not grow by the number of signatures: stop")
    out = pathlib.Path(args.out or ROOT / "results" / "session-final" /
                       f"final-{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}{'-speculos' if args.speculos else ''}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rec, indent=1) + "\n")
    print(f"written {out}")


if __name__ == "__main__":
    main()
