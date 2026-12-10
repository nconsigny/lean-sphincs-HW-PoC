#!/usr/bin/env python3
"""Slices of the signer (lsf_cli, any build of it; lean-sphincs commit 898685d, standard profile): a signature
made in steps of any budget is the signature of the vectors, costs the same permutations in every phase, and no
step does more than the slice rule allows (ledger-app/src/crypto/lsf_dev.h, "THE SLICE RULE").

    budgets        the budgets 0, 1, 12, 285, 500, 556, 570, 1,700, the app's own 60,000, three very large ones and
                   a budget drawn anew for every step: each gives the vector's signature byte for byte and the same
                   permutations, in total and in each of the nine phases, at a top leaf's first signature and at a
                   later one; key generation at the same budgets gives the vector's key and one total
    slice bound    a step that runs neither the top one-time key nor the verification does at most
                   max(budget + 14, 556) units, any step at most max(budget + 14, 865) (a unit: a permutation, or a
                   fifteenth of a write to the store); the steps, and the largest step of each kind, are those of
                   a model of the rule written here from the reference's walk and counters
    sweep          the same for EVERY budget from 1 to --sweep (5,000 unless --quick), in parallel processes
    long walk      the bound on the vector long_walk, whose walk of 4,450 digests is longer than any budget here
    no write       nothing is written to the store before the last sub-step (the verification and the records)
    carried state  the SHAKE256 state of a FORS tree's secrets call stays in the signer between two steps of a
                   tree and nowhere else: zero before a tree, at the end of each tree, after the signature, after
                   an error and after a new begin; one bit of it flipped, in the first or in the second
                   computation: refused (FAULT), nothing released, nothing written; its counters or the tree-hash
                   state's disturbed: refused at the next step, before any permutation

    env/venv/bin/python -I tests/signer/slices.py --cli PATH [--run "qemu-arm -cpu cortex-m33"] [--quick] [--sweep N] [--jobs J]
"""
import argparse
import bisect
import concurrent.futures
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import refx  # noqa: E402
from check import Cli, check, finish, layout  # noqa: E402

ref = refx.ref
RUN_OVER, ATOM_PRE, ATOM_POST, WRITE_COST = 14, 556, 865, 15    # lsf_dev.h
K, A, LEAVES, LEAF_PERMS = ref.K, ref.A, 1 << ref.LAYERS[0], 551
PH_GRIND, PH_FORS, PH_COUNTER, PH_TREE, PH_TOP, PH_VERIFY, PH_FORS2, PH_TREE2, PH_RECHECK = range(9)   # LSF_PH_*
FAULT = -4
BIG = 1 << 30
BUDGETS = [1, 12, 285, 500, 556, 570, 1700]
LARGE = [60000, 1 << 31, (1 << 32) - 1]


def bound(budget, post):
    """The most units one step of this budget may do (a budget of 0 is taken as 1)."""
    return max(max(budget, 1) + RUN_OVER, ATOM_POST if post else ATOM_PRE)


# ---- A model of the slice rule ----

def fors_leaf_costs(last_tree):
    """Permutations of each of the 1,024 leaves of a FORS tree: the leaf's hash, the nodes it completes, a squeeze
    when its secret starts a new 136-byte block of the SHAKE256 output; the first leaf also the absorb; the last
    leaf of the 16th tree also the FORS key (3)."""
    out = []
    for j in range(1 << A):
        first, last = ref.N * j, ref.N * j + ref.N - 1
        p = 1 + (last // 136 - (first - 1) // 136 if j else 1 + last // 136)
        k = j + 1
        while k % 2 == 0:
            p, k = p + 1, k // 2
        out.append(p + (3 if last_tree and j == (1 << A) - 1 else 0))
    return out


def prefix(costs):
    out = [0]
    for c in costs:
        out.append(out[-1] + c)
    return out


TREE0, TREE15 = prefix(fors_leaf_costs(False)), prefix(fors_leaf_costs(True))
assert TREE0[-1] == 2183 and TREE15[-1] == 2186 and max(fors_leaf_costs(True)) == RUN_OVER


def substeps(walk, counters, first_use, tags=True):
    """The sub-steps of a signature with every countermeasure, in order: ("ones", n) a run of n items of one
    permutation; ("leaves", prefix sums) a run of FORS leaves; ("whole", units, size the rule takes, is it the top
    key or the verification)."""
    seq = [("ones", walk), ("leaves", prefix([2 if tags else 1]))]      # the misses; the landing and the tag read
    for _ in range(2):
        seq += [("leaves", TREE15 if c == K - 1 else TREE0) for c in range(K)]

    def tree():
        out = []
        for j in range(LEAVES):
            nodes, k = 0, j + 1
            while k % 2 == 0:
                nodes, k = nodes + 1, k // 2
            out.append(("whole", LEAF_PERMS + nodes, ATOM_PRE, False))
        return out

    for layer in range(3):
        seq += [("ones", counters[layer] + 1)] * 2
        if layer < 2:
            seq += tree() + (tree() if layer == 0 or first_use else [])
    verify = 829 + ((1 + 3 + 2 if first_use else 1 + 2) if tags else 2)
    writes = (2 if first_use else 1) if tags else 1
    return seq + [("whole", LEAF_PERMS, LEAF_PERMS, True), ("whole", verify + WRITE_COST * writes, ATOM_POST, True)]


def model(seq, budget):
    """The calls of lsf_dev_sign_step at this budget: (how many, the most units of one that ran neither the top key
    nor the verification, the most units of one that did)."""
    budget = max(budget, 1)
    steps, done, post, most = 0, 0, False, [0, 0]

    def close():
        nonlocal steps, done, post
        steps += 1
        most[post] = max(most[post], done)
        done, post = 0, False

    for item in seq:
        if item[0] == "ones":
            left = item[1]
            while left:
                take = min(left, budget - done)
                done, left = done + take, left - take
                if done >= budget:
                    close()
        elif item[0] == "leaves":
            pre, i, n = item[1], 0, len(item[1]) - 1
            while i < n:
                j = bisect.bisect_left(pre, budget - done + pre[i], i + 1)    # the leaf that reaches the budget
                if j > n:
                    done += pre[n] - pre[i]
                    break
                done += pre[j] - pre[i]
                i = j
                close()
        else:
            _, units, size, top = item
            if done > 0 and done + size > budget:
                close()
            done, post = done + units, post or top
            if done >= budget:
                close()
    if done:
        close()
    return steps, most[0], most[1]


# ---- The signer ----

class Sig:
    """The answer of sign, signr or finish."""

    def __init__(self, out):
        self.ok = out[0] == "sig"
        self.err = (int(out[1]) if out[1].lstrip("-").isdigit() else out[1]) if out[0] == "err" else 0
        if self.ok:
            self.sig, self.perms, self.steps = out[1], int(out[3]), int(out[5])
            self.phases = tuple(map(int, out[7:16]))
            at = out.index("units")
            self.units, self.writes, self.pre, self.post, self.count = (int(out[at + i]) for i in (1, 3, 5, 7, 9))
            self.trace = [tuple(map(int, x.split(":"))) for x in out[out.index("trace") + 1:]] if "trace" in out else None


def one_budget(cli, sv, seq, want, budget, stats):
    """One signature at a fixed budget, checked; the list of what is wrong, and the answer."""
    s = Sig(cli.cmd("sign %s %d 0" % (sv["m"], budget)))
    if not s.ok:
        return ["err %s" % s.err], s
    bad = []
    if s.sig != sv["sig"]:
        bad.append("another signature")
    if s.perms != want.perms or (stats and s.phases != want.phases):
        bad.append("permutations %d, phases %s" % (s.perms, s.phases))
    if s.perms != s.units - WRITE_COST * s.writes or s.writes != want.writes:
        bad.append("the signer's total %d, counted outside %d; %d writes" % (s.perms, s.units - WRITE_COST * s.writes, s.writes))
    if s.pre > bound(budget, False) or s.post > bound(budget, True):
        bad.append("a step of %d units before the top layer (the bound: %d), of %d from it on (%d)"
                   % (s.pre, bound(budget, False), s.post, bound(budget, True)))
    if seq is not None and (s.steps - 1, s.pre, s.post) != model(seq, budget):
        bad.append("%d steps, the largest %d and %d units; the model: %s" % (s.steps - 1, s.pre, s.post, model(seq, budget)))
    return bad, s


def sweep_worker(args, k, sv, budgets, first_budgets):
    """A process of its own: vector key 0, then one signature of sv at each budget under its top leaf's tag, and
    one at each of first_budgets as that leaf's first signature. Returns (budget, first use, what is wrong) for
    the bad ones, the signatures made, and the largest step seen beyond its budget."""
    cli = Cli(args.cli, args.run)
    stats = cli.cmd("build")[4] == "1"
    assert cli.cmd("keygen %s %d 0" % (k["seed"], BIG))[1] == k["pk"]
    cli.cmd("snap")
    want = {True: Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG)))}
    want[False] = Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG)))
    if not (want[True].ok and want[False].ok):
        cli.close()
        return [(0, False, "no signature in one step")], 0, 0
    seq = {first: substeps(sv["walk"], sv["counters"], first) for first in (True, False)} if cli.cmd("cm")[1:] == ["1"] * 5 else {True: None, False: None}
    bad, over = [], 0
    for first, todo in ((False, budgets), (True, first_budgets)):
        for b in todo:
            if first:
                cli.cmd("restore")
                cli.cmd("init")
            wrong, s = one_budget(cli, sv, seq[first], want[first], b, stats)
            if wrong:
                bad.append((b, first, "; ".join(wrong)))
            elif s.pre > ATOM_PRE:
                over = max(over, s.pre - b)
    cli.close()
    return bad, len(budgets) + len(first_budgets), over


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--quick", action="store_true", help="no sweep over every budget, no key generation at each budget")
    ap.add_argument("--sweep", type=int, default=None, help="every budget from 1 to this (default 5,000; 0 with --quick)")
    ap.add_argument("--jobs", type=int, default=min(16, os.cpu_count() or 1))
    ap.add_argument("--seed", type=int, default=None, help="of the budgets drawn here (default: a new one each run, printed)")
    args = ap.parse_args()
    sweep = args.sweep if args.sweep is not None else (0 if args.quick else 5000)
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1, 1 << 31)
    rnd = random.Random(seed)
    v = json.load(open(os.path.join(HERE, "vectors.json")))
    k = v["keys"][0]
    sv = k["sigs"][0]
    cli = Cli(args.cli, args.run)
    lay = layout(cli)
    cm = cli.cmd("cm")[1:]
    full = cm == ["1"] * 5
    build = cli.cmd("build")
    stats = build[4] == "1"
    print("      the build: lsf_dev_t is %s bytes, statistics %s, a run of the walk at most %s digests; countermeasures %s; "
          "the seed of this run's budgets: %d" % (f"{int(build[2]):,}", "on" if stats else "off (LSF_STATS=0)", f"{int(build[6]):,}", " ".join(cm), seed))

    def store():
        return cli.cmd("peek 0 %d" % lay["store"])[1]

    def state():
        out = cli.cmd("state")
        return dict(zip(out[1::2], map(int, out[2::2])))

    def step(budget, count=1, until=None):
        out = cli.cmd("sstep %d %d%s" % (budget, count, "" if until is None else " %d" % until))
        return int(out[1]), dict(zip(out[2::2], map(int, out[3::2])))

    out = cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
    check(out[0] == "pk" and out[1] == k["pk"], "key 0 of the vectors")
    cli.cmd("snap")             # the store of a key that has not signed: every top leaf is at its first use

    def fresh():
        cli.cmd("restore")
        cli.cmd("init")

    # What a signature costs when it is made in one step: the reference of the rows below.
    want = {}
    for first in (True, False):
        want[first] = s = Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG)))
        check(s.ok and s.sig == sv["sig"] and s.writes == (1 + first if cm[0] == "1" else 1) and s.steps == 2 and s.perms == s.units - WRITE_COST * s.writes,
              "in one step, %s: the vector's signature; %s permutations (the signer's total and this test's count), %d write%s to the store"
              % ("its top leaf's first signature" if first else "under its top leaf's tag", f"{s.perms:,}" if s.ok else "-", s.writes if s.ok else 0,
                 "s" if s.ok and s.writes > 1 else ""))
    if not (want[True].ok and want[False].ok):
        cli.close()
        return finish()
    seq = {first: substeps(sv["walk"], sv["counters"], first) if full else None for first in (True, False)}
    if full:
        total = {first: sum(x[1] if x[0] != "leaves" else x[1][-1] for x in seq[first]) for first in seq}
        check(all(want[first].ok and want[first].units == 1 + total[first] for first in seq),
              "the model of the sub-steps (from the reference's walk of %d misses and counters %s) has the units of both: %s and %s with the begin"
              % (sv["walk"], sv["counters"], f"{1 + total[True]:,}", f"{1 + total[False]:,}"))

    # budgets, slice bound: the fixed budgets, at a first signature and at a later one.
    for first in (True, False):
        rows = []
        for b in [0] + BUDGETS + LARGE:
            if first:
                fresh()
            wrong, s = one_budget(cli, sv, seq[first], want[first], b, stats)
            rows.append("%d: %s steps, at most %s and %s units" % (b, s.steps - 1, s.pre, s.post) if not wrong else "%d: %s" % (b, "; ".join(wrong)))
            check(not wrong, "budget %s, %s: the vector's signature, %s permutations and every phase as in one step; %s steps, none of more than "
                  "%s units before the top layer (the bound: %d) nor of more than %s from it on (%d)%s%s"
                  % (f"{b:,}", "a first signature" if first else "a later signature", f"{s.perms:,}" if s.ok else "-", f"{s.steps - 1:,}" if s.ok else "-",
                     s.pre if s.ok else "-", bound(b, False), s.post if s.ok else "-", bound(b, True),
                     ", as the model of the rule has them" if full else "", "" if not wrong else " [" + "; ".join(wrong) + "]"))
    # A budget drawn anew for every step.
    for mx in (3, 40, 600, 3000) if not args.quick else (40, 3000):
        for first in (True, False):
            if first:
                fresh()
            s = Sig(cli.cmd("signr %s %d %d" % (sv["m"], rnd.randrange(1, 1 << 31), mx)))
            good = s.ok and s.sig == sv["sig"] and s.perms == want[first].perms and (not stats or s.phases == want[first].phases) and s.trace is not None
            over = [(b, u, p) for b, u, p in s.trace if u > bound(b, p)] if good else []
            check(good and not over and len(s.trace) == s.steps - 1 and sum(u for _, u, _ in s.trace) + 1 == s.units,
                  "a budget drawn for every step from 0 to %s, %s: the vector's signature, the same permutations in every phase; %s steps, "
                  "each within the bound of its own budget%s" % (f"{mx:,}", "a first signature" if first else "a later signature",
                                                                 f"{s.steps - 1:,}" if s.ok else "-", "" if not over else " [not: %s]" % over[:3]))

    # sweep: every budget, in processes of their own.
    if sweep:
        jobs = max(1, min(args.jobs, sweep))
        firsts = list(range(1, min(sweep, 1000) + 1))
        with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
            res = list(ex.map(lambda j: sweep_worker(args, k, sv, list(range(1 + j, sweep + 1, jobs)), firsts[j::jobs]), range(jobs)))
        bad = sorted(x for r in res for x in r[0])
        done, over = sum(r[1] for r in res), max(r[2] for r in res)
        check(not bad and done == sweep + len(firsts),
              "EVERY budget from 1 to %s (%s signatures: each budget under the top leaf's tag, 1 to %s also as the leaf's first signature): "
              "the vector's signature, the same permutations in every phase, no step beyond its bound%s; the most a step passed its "
              "budget, of the steps longer than a one-time key: %d units (LSF_RUN_OVER is %d)"
              % (f"{sweep:,}", f"{done:,}", f"{len(firsts):,}", ", steps as the model has them" if full else "", over, RUN_OVER))
        for b, first, wrong in bad[:10]:
            check(False, "  budget %d, %s: %s" % (b, "first" if first else "later", wrong))

    # no write: the store before the last sub-step.
    fresh()
    before = store()
    r0 = cli.cmd("sbegin " + sv["m"])
    r, st = step(600, 1 << 20, PH_VERIFY)
    check(r0 == ["sbegin", "1"] and r == 1 and st["phase"] == PH_VERIFY and st["writes"] == 0 and store() == before,
          "a first signature up to its last sub-step (%s steps of 600): nothing was written to the store" % f"{st['steps'] - 1:,}")
    s = Sig(cli.cmd("finish 600"))
    check(s.ok and s.sig == sv["sig"] and s.writes == (2 if cm[0] == "1" else 1) and s.perms == want[True].perms and store() != before,
          "  the last sub-step (the verification and the records): the vector's signature, %d writes" % (s.writes if s.ok else 0))

    # carried state: where the state of a FORS tree's secrets call is, and where it is not.
    fresh()
    st0 = state()
    cli.cmd("sbegin " + sv["m"])
    step(1, 1 << 20, PH_FORS)                       # the walk, one digest a step
    st1 = state()
    r, st = step(1, 1)                              # the first leaf of FORS tree 0
    st2 = state()
    check(st0["fszero"] == 1 and st0["on"] == 0 and st1["phase"] == PH_FORS and st1["fszero"] == 1 and st1["on"] == 0
          and st2["fszero"] == 0 and st2["on"] == 1 and st2["next"] == 1 and st2["c"] == 0,
          "the state of a FORS tree's secrets call: zero before a signature and after the walk; in the signer once the tree's first leaf is made")
    r, st = step(1, (1 << A) - 2)
    st3 = state()
    r, st = step(1, 1)                              # the tree's last leaf
    st4 = state()
    check(st3["next"] == (1 << A) - 1 and st3["fszero"] == 0 and st3["on"] == 1 and st4["c"] == 1 and st4["fszero"] == 1 and st4["on"] == 0,
          "  one leaf a step: still there before the tree's last leaf, wiped with it (tree 1 not begun)")
    step(300, 3)
    mid = state()
    check(cli.cmd("sbegin " + sv["m"]) == ["sbegin", "1"] and mid["on"] == 1 and mid["fszero"] == 0 and state()["fszero"] == 1 and state()["on"] == 0,
          "  a new begin while tree %d is in progress (leaf %d): wiped" % (mid["c"], mid["next"]))
    s = Sig(cli.cmd("finish 300"))
    check(s.ok and s.sig == sv["sig"] and state()["fszero"] == 1, "  that signature finished in steps of 300: the vector's; the state is zero after it")

    # One bit of it flipped in a tree of the first, then of the second computation; then its counters and the
    # tree-hash state's, which the signer tests at the head of every run.
    for name, phase, tree, what, at_once in (("first", PH_FORS, 0, "fors 0", False), ("first", PH_FORS, 9, "fors 777", False),
                                             ("second", PH_FORS2, 0, "fors 1599", False), ("second", PH_FORS2, 15, "fors 64", False),
                                             ("first", PH_FORS, 3, "left 0", True), ("first", PH_FORS, 3, "left 4", True),
                                             ("second", PH_FORS2, 3, "pos 0", True), ("second", PH_FORS2, 3, "next 0", True),
                                             ("first", PH_FORS, 3, "next 10", True), ("second", PH_FORS2, 3, "height 0", True)):
        fresh()
        before, c0 = store(), int(cli.cmd("init")[6])
        cli.cmd("sbegin " + sv["m"])
        step(137, 1 << 20, phase)
        while True:
            r, st = step(137, 1)
            if st["phase"] != phase or (st["c"] == tree and st["on"] == 1 and st["next"] > 300):
                break
        ready = r == 1 and st["phase"] == phase and st["c"] == tree and st["on"] == 1
        perms = st["perms"]
        cli.cmd("flip " + what)
        r, st = step(137, 1)
        if at_once:
            good = ready and r == FAULT and st["perms"] == perms
        else:
            s = Sig(cli.cmd("finish 137")) if r == 1 else None
            good = ready and (r == FAULT or (s is not None and not s.ok and s.err == FAULT))
        after = state()
        check(good and after["fszero"] == 1 and after["op"] == 0 and store() == before and int(cli.cmd("init")[6]) == c0,
              "%s (bit %s) disturbed in tree %d of the %s FORS computation: refused (FAULT)%s, nothing released, nothing written, the state wiped"
              % ("the carried SHAKE256 state" if what.startswith("fors") else "its counter `%s`" % what.split()[0] if what[0] in "lp" else
                 "the tree-hash state's `%s`" % what.split()[0], what.split()[1], tree, name, " at the next step, before any permutation" if at_once else ""))
    s = Sig(cli.cmd("sign %s %d 0" % (sv["m"], 137)))
    check(s.ok and s.sig == sv["sig"] and s.perms == want[True].perms, "  the same message then signs: the vector's signature")

    if not args.quick:
        # key generation at the same budgets: the vector's key, one total.
        totals = []
        for b in BUDGETS + [BIG]:
            cli.cmd("reset")
            out = cli.cmd("keygen %s %d 0" % (k["seed"], b))
            totals.append((out[0] == "pk" and out[1] == k["pk"], out[3] if out[0] == "pk" else "-"))
        check(all(ok for ok, _ in totals) and len(set(t for _, t in totals)) == 1,
              "key generation on an erased store at the budgets %s and in one step: the vector's key, %s permutations each time"
              % (BUDGETS, " / ".join(sorted(set(t for _, t in totals)))))
    # long walk: a walk far longer than the budgets (4,450 digests). The bound on a run of the walk is what the
    # signatures above cannot show: their walk is shorter than a one-time key.
    lw = v["long_walk"]
    out = cli.cmd("keygen %s %d 0" % (lw["seed"], BIG))
    seq_lw = substeps(lw["walk"], lw["counters"], False) if full else None
    w = [Sig(cli.cmd("sign %s %d 0" % (lw["m"], BIG))) for _ in range(2)][1]
    check(out[1] == lw["pk"] and w.ok and w.sig == lw["sig"], "the vector long_walk (a walk of %s digests), in one step" % f"{lw['attempts']:,}")
    for b in [1, 12, 285, 500, 1700, 4096, 4097]:
        wrong, s = one_budget(cli, lw, seq_lw, w, b, stats)
        check(not wrong, "long_walk at budget %s: the vector's signature, the same permutations; %s steps, at most %s units before the top layer "
              "(the bound: %d)%s" % (f"{b:,}", f"{s.steps - 1:,}" if s.ok else "-", s.pre if s.ok else "-", bound(b, False),
                                     "" if not wrong else " [" + "; ".join(wrong) + "]"))
    cli.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
