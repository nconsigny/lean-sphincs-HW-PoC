#!/usr/bin/env python3
"""Keccak-f permutations of key generation and of a signature, by phase, measured on lsf_cli over N messages
under vector key 0, and what each fault countermeasure adds (ledger-app/src/crypto/lsf_dev.h, LSF_CM_*).

    env/venv/bin/python -I tests/signer/costs.py --cli tests/signer/build/lsf_cli [--n 400] [--json FILE]

Run it on a build with every countermeasure (the default) and on one with none
(-DLSF_CM_TOP_TAGS=0 -DLSF_CM_DOUBLE_MIDDLE=0 -DLSF_CM_DOUBLE_BOTTOM=0 -DLSF_CM_DOUBLE_FORS=0
-DLSF_CM_COUNTER_RECHECK=0 -DLSF_CM_WALK_RECHECK=0): the difference is what the countermeasures cost.

The fixed parts are exact; the grinding into the kept subtree (2^(18-10) = 256 attempts expected) and the three
WOTS+C counter searches (about 1,719 attempts each) vary by message, so the expected signature is the fixed
parts plus those expectations, and the measured means are printed next to it. The walk's column holds the begin
(P and SK.prf derived from the seed and P compared, then the base of the randomizer: 2), the walk's attempts, the
tag read (1), and what runs after the approval: SK.prf and the base derived again (2) and, with the walk run
again, its attempts a second time. Also printed: what is left to
do after the approval when the review outlasted the computation. The upstream cost model
(lean-sphincs commit 898685d, scripts/scheme.py) is printed for comparison: key generation 565,258, signing
78,319 for its own signer profile (a 16 KiB cache, a one-time signature made apart from the trees, no
verification).
"""
import argparse
import hashlib
import json
import os
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from check import Cli  # noqa: E402

PHASES = "grind fors counter tree top verify fors2 tree2 recheck".split()
GRIND = 1 << 8           # expected attempts of the randomizer walk: 2^18 / 2^10
MODEL_KEYGEN, MODEL_SIGN = 565258, 78319      # lean-sphincs 898685d, scripts/scheme.py, standard profile


def n_sum(v, q, s):
    """Number of v-digit base-q strings of digit sum s."""
    row = [1] + [0] * s
    for _ in range(v):
        new = [0] * (s + 1)
        acc = 0
        for i in range(s + 1):
            acc += row[i]
            if i >= q:
                acc -= row[i - q]
            new[i] = acc
        row = new
    return row[s]


TRIES = 16**36 / n_sum(36, 16, 340)   # expected counters tried per WOTS+C signature


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--n", type=int, default=400)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    k = json.load(open(os.path.join(HERE, "vectors.json")))["keys"][0]
    cli = Cli(args.cli, args.run)
    cm = cli.cmd("cm")[1:]
    kg = cli.cmd("keygen %s %d 0" % (k["seed"], 1 << 30))
    assert kg[0] == "pk" and kg[1] == k["pk"], kg[:2]
    keygen, keygen_writes = int(kg[3]), int(kg[9])
    rows = {"first": [], "later": []}
    seen = set()
    for i in range(args.n):
        m = hashlib.sha256(b"cost %d" % i).digest() + bytes(4)
        top = int(cli.cmd("walk " + m.hex())[2])
        out = cli.cmd("sign %s %d 0" % (m.hex(), 1 << 30))
        assert out[0] == "sig", out[:3]
        rows["later" if top in seen else "first"].append([int(out[3])] + list(map(int, out[7:7 + len(PHASES)])))
        seen.add(top)
    if not rows["later"]:
        # every top leaf was new: sign the first message again, so that there is a row of the steady state
        m = hashlib.sha256(b"cost 0").digest() + bytes(4)
        out = cli.cmd("sign %s %d 0" % (m.hex(), 1 << 30))
        rows["later"].append([int(out[3])] + list(map(int, out[7:7 + len(PHASES)])))
    cli.close()
    print("countermeasures compiled in (tags, middle, bottom, FORS, recheck, walk): %s; %d signatures" % (" ".join(cm), args.n))
    print("key generation: %d permutations and %d page writes on an erased store (the upstream model: %d; %d more: the store's "
          "checks and records, the counter record of 0, and the surrogates and the root computed twice)"
          % (keygen, keygen_writes, MODEL_KEYGEN, keygen - MODEL_KEYGEN))
    res = {"cm": cm, "n": args.n, "tries_expected": TRIES, "keygen": keygen, "keygen_writes": keygen_writes}
    for kind in ("first", "later"):
        r = rows[kind]
        cols = list(zip(*r))
        mean = [st.mean(c) for c in cols]
        res[kind] = dict(n=len(r), total_mean=mean[0], phases_mean=dict(zip(PHASES, mean[1:])),
                         phases_min=dict(zip(PHASES, map(min, cols[1:]))), phases_max=dict(zip(PHASES, map(max, cols[1:]))))
        print("%-5s use of a top leaf, %3d signatures: mean %9.0f   %s" % (kind, len(r), mean[0], "  ".join(
            "%s %.0f" % (n, v) for n, v in zip(PHASES, mean[1:]))))
    walks = [r[1] for kind in rows for r in rows[kind]]
    tags, recheck, walk2 = cm[0] == "1", cm[4] == "1", cm[5] == "1"
    print("the walk's phase (the begin's key derivation and the randomizer's base, the attempts%s; after the approval SK.prf and the base again%s): min %d, mean %.1f, max %d" % (
        ", the tag read" if tags else "", ", the attempts again" if walk2 else "", min(walks), st.mean(walks), max(walks)))
    # Everything but the walk and the counter searches is fixed (per kind of use): take it from a row.

    def expected(row):
        return ((2 + GRIND + (1 if tags else 0)) + (2 + (GRIND if walk2 else 0)) + row[2] + 3 * TRIES + row[4] + row[5] + row[6]
                + row[7] + row[8] + (3 * TRIES if recheck else 0))

    first, later = rows["first"][0], rows["later"][0]
    print("fixed parts: FORS %d, the two lower trees %d, the top key %d, verification and records %d (first use) / %d (later), "
          "FORS again %d, trees again %d (first use) / %d (later)"
          % (first[2], first[4], first[5], first[6], later[6], first[7], first[8], later[8]))
    print("expected: the walk %d attempts, each counter search %.1f (three: %.1f)" % (GRIND, TRIES, 3 * TRIES))
    res["expected_first"], res["expected_later"] = expected(first), expected(later)
    print("EXPECTED signature, a top leaf's first: %.1f permutations" % res["expected_first"])
    print("EXPECTED signature, a top leaf that has signed: %.1f permutations" % res["expected_later"])
    # What is held back until the approval: the walk again (or only its base), the top key, the verification
    # and its records.
    after = 2 + (GRIND if walk2 else 0)
    res["after_approval_first"], res["after_approval_later"] = after + first[5] + first[6], after + later[5] + later[6]
    print("EXPECTED after the approval (the randomizer %d, the top key %d, the verification and its records %d / %d): %d permutations "
          "at a top leaf's first signature, %d under a top leaf that has signed; before it: %.1f and %.1f"
          % (after, first[5], first[6], later[6], res["after_approval_first"], res["after_approval_later"],
             res["expected_first"] - res["after_approval_first"], res["expected_later"] - res["after_approval_later"]))
    print("the upstream model's signature: %d (its profile: 256 + 34,931 + 35,326 as here, and 3 x 345 for one-time signatures made "
          "apart from the trees, 1,612 to rebuild part of the kept subtree from a 16 KiB cache, 3 x 1,719.2 for the counters, "
          "the randomizer; no verification, no records)" % MODEL_SIGN)
    res["fixed"] = dict(fors=later[2], trees=later[4], top=later[5], verify_later=later[6], verify_first=first[6],
                        fors2=later[7], tree2_later=later[8], tree2_first=first[8])
    if args.json:
        with open(args.json, "w") as f:
            json.dump(res, f, indent=1)
            f.write("\n")


if __name__ == "__main__":
    main()
