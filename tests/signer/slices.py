#!/usr/bin/env python3
"""Slices of the signer and its approval (lsf_cli, any build of it; lean-sphincs commit 898685d, standard profile):
a signature made in steps of any budget, approved at any time, is the signature of the vectors and costs the same
permutations in every phase; no step does more than the slice rule allows (ledger-app/src/crypto/lsf_dev.h, "THE
SLICE RULE"); and nothing of what is held back exists, and nothing is written, before the approval (lsf_dev.h,
"THE APPROVAL AND WHAT IS HELD BACK"); key generation by leaves and sub-steps under the same rule, resumable after a
power cut at any of its writes, and a key whose counter record is lost (doc/DESIGN.md 8.2).

    budgets        the budgets 0, 1, 12, 285, 500, 556, 570, 1,700, the app's own 60,000, three very large ones and
                   a budget drawn anew for every step: each gives the vector's signature byte for byte and the same
                   permutations, in total and in each of the nine phases, at a top leaf's first signature and at a
                   later one; outside --quick every signature of the vectors at those budgets; key generation at
                   the same budgets (and 588, 1,105: the sizes the rule takes) gives the vector's key and one total
    progress       lsf_dev_sign_progress and lsf_dev_keygen_progress read after every step: never lower, below
                   1,000 until LSF_OK, 1,000 then; the same value at LSF_WAIT at every budget; after each page of a
                   key generation the value computed here
    slice bound    a step made before the approval does at most max(budget + 14, 556) units, a step made after it
                   at most max(budget + 14, 865) (a unit: a permutation, or a fifteenth of a write to the store);
                   the steps, and what each does, are those of a model of the rule written here from the
                   reference's walk and counters
    approval       approved before the first step, after a number of steps drawn here, and when the signer
    timing         answers LSF_WAIT: the same bytes, the same permutations
    sweep          the same for EVERY budget from 1 to --sweep (5,000 unless --quick), in parallel processes: each
                   budget approved at LSF_WAIT under the top leaf's tag, and 1 to 1,000 also approved before the
                   first step as the leaf's first signature
    long walk      the bound on the vector long_walk, whose walk of 4,450 digests is longer than any budget here
    wait           without an approval the steps end in LSF_WAIT, never in LSF_OK; a step more is LSF_WAIT again
                   and no permutation; no signature can be read
    held back      at LSF_WAIT bytes 0 to 17 (the randomizer) and 4,674 to 5,645 (the top layer's one-time
                   signature and path) of the buffer are zero, the rest is the vector's, and neither the
                   randomizer nor SK.prf (from which it is one permutation away) is anywhere in the signer's
                   state; for every signature of the vectors
    no write       the store is unchanged between the begin and LSF_WAIT, after an abort, and until the last
                   sub-step of an approved signature
    abort          lsf_dev_abort in every phase, also in the middle of a FORS tree and of the walk run again, when
                   a signature is released, during a key generation and when nothing runs: the buffer, the
                   operation state, the approval word, the seed and SK.prf are zero, nothing was written; the
                   same message then signs to the vector (a top leaf's first signature is still its first); a key
                   generation aborted resumes with its seed (lsf_dev_keygen_resume); lsf_dev_wipe zeroes all
    gate           the approval word, the approval bit, the check bits or their complement disturbed one at a
                   time at LSF_WAIT and before each sub-step that follows, and each bit of the release gate taken
                   out of both encodings where only the gate asks for it: no signature is released, nothing is
                   written, and the test at the head of that sub-step refuses before any permutation (a lost
                   approval word while the approval bit says it was given: refused, not LSF_WAIT); the approval
                   word or a check bit disturbed after LSF_OK: no signature can be read; the counter in RAM
                   disturbed (not its complement): refused before any write; a disturbed state that would make no
                   progress (a lower tree's leaf not taken, a second counter search with nothing left to try):
                   refused by the next step, which does not run for ever
    approve        lsf_dev_sign_approve with another token, or with a message that differs in one bit: refused
                   (FAULT), everything wiped, nothing written; with no signature in progress: LSF_ERR_SEQUENCE
                   and nothing changed
    seed           (vector key 1: key 0's seed is zeros) the seed comes with each operation: a begin, a key
                   generation's resume or lsf_dev_seed_check with a seed one bit off is refused (LSF_ERR_SEED),
                   and a refused begin leaves the signature in progress untouched; the seed is in the state for
                   the operation only (wiped by LSF_OK, an abort, an error, a refused approval, the end of a key
                   generation), SK.prf never (after the begin, in the FORS trees, at LSF_WAIT, in the walk run
                   again); lsf_dev_init loads no secret; the headers' mode byte and seed field (the build's: 'T' or
                   'D' and the seed, 'S' and zeros), the field that held SK.prf zero; no 8 bytes of SK.prf in the
                   store, nor of the seed but in the headers' seed fields (none in a build that keeps none);
                   lsf_dev_stored_seed; LSF_ERR_SEQUENCE from a step whose op or key_status is disturbed wipes the
                   operation and its seed; a begin given pointers into the signer's state
    stack          right after each step, no 8 bytes of the walk's randomizers or of FORS secrets in the 16 KB of
                   stack below the signer's calls (not under AddressSanitizer: its frames are larger than the
                   3,072 bytes the scrub covers)
    carried state  the SHAKE256 state of a FORS tree's secrets call stays in the signer between two steps of a
                   tree and nowhere else: zero before a tree, at the end of each tree, after the signature, after
                   an error and after a new begin; one bit of it flipped, in the first or in the second
                   computation: refused (FAULT), nothing released, nothing written; its counters or the tree-hash
                   state's disturbed: refused at the next step, before any permutation
    key generation on an erased store at the budgets 0, 1, 12, 285, 556, 570, 588, 1,150, 1,700, 15,465, 16,000,
                   60,000 and in one step (--quick: 16,000), and with a budget drawn for every step: the vector's key,
                   568,025 permutations and 209 writes, every step the units a model of the rule (written here from
                   8.2) gives, none above max(budget + 30, 588); at 16,000 each step that starts a page completes it
                   (15,465 units) and the one that starts the last unit ends it (at most 15,457); at 16,000 with a
                   restart after every step (lsf_dev_init, lsf_dev_keygen_resume) the same; the counter record of 0
                   in the ring; lsf_dev_abort wipes its progress; a power cut at every write after the begin
                   (--quick: 14 of them, every kind), the write lost, landed or torn: after the store is read again
                   it resumes (a seed one bit off, or another key's seed, refused: it never goes on under another
                   seed) and gives the same store; the begin's write lost; a disturbed leaf, node, page, sub-step or
                   record number: refused before any permutation, nothing written; a write of a page of leaves, of
                   nodes or of tag records lost or one bit wrong: LSF_ERR_STORE, no READY header, resumed to the
                   key; a stored page of leaves damaged: the header put back to it, resumed to the key; a header
                   numbered 0xFFFFFFFE; vector keys 1 and 2 at 570; lsf_dev_keygen_begin over a signature wipes it
    counter lost   a READY key whose ring is erased: LSF_LOAD_RING when no tag of it is valid (also when its tags
                   are erased too), LSF_LOAD_RING_SIGNED when one is; signing refused (LSF_ERR_STORE), no public
                   key, the seed still checked; LSF_LOAD_RING made again gets its record of 0; a key that has
                   signed: its key generation ends with LSF_ERR_STORE in the first step of sub-step 5, the ring, the
                   tags and both header slots as they were at its start; a key that has signed made again keeps
                   its ring and tags byte for byte and its counter, also after a power cut at its writes and after
                   one bit of its progress words flipped (sub-step 5's decision word)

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
from check import HDR_BYTES, HDR_DATA, PAGE, Cli, check, finish, hdr_check, layout, ring_record  # noqa: E402

ref = refx.ref
RUN_OVER, ATOM_PRE, ATOM_POST, WRITE_COST = 14, 556, 865, 15    # lsf_dev.h
K, A, LEAVES, LEAF_PERMS = ref.K, ref.A, 1 << ref.LAYERS[0], 551
PH_GRIND, PH_FORS, PH_COUNTER, PH_TREE, PH_TOP, PH_VERIFY, PH_FORS2, PH_TREE2, PH_RECHECK, PH_R_OPEN = range(10)   # LSF_PH_*
OP_NONE, OP_KEYGEN, OP_SIGN, OP_SIG_READY = range(4)            # LSF_OP_*
WAIT, FAULT, SEQUENCE = 2, -4, -6                               # LSF_WAIT, LSF_ERR_FAULT, LSF_ERR_SEQUENCE
TOKEN, APPROVED = 0x3CA5C35A, 0x5AC3963C                        # LSF_APPROVE_TOKEN, LSF_APPROVED
CK_FORS, CK_APPROVED, CK_WALK, CK_COUNTED = 0, 7, 8, 9          # the bit numbers of LSF_CK_*
HELD = ((0, ref.N), (4674, ref.SIG))                            # what is held back: R; the top layer after its counter
BIG = 1 << 30
BUDGETS = [1, 12, 285, 500, 556, 570, 1700]
LARGE = [60000, 1 << 31, (1 << 32) - 1]
NAMES = {None: "approved before the first step", "wait": "approved at LSF_WAIT"}


def bound(budget, post):
    """The most units one step of this budget may do (a budget of 0 is taken as 1): before the approval, after it."""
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
    """The sub-steps of a signature with every countermeasure, in order, in two lists: what runs before the
    approval, and what runs only after it. ("ones", n) a run of n items of one permutation; ("leaves", prefix
    sums) a run of items of those costs; ("whole", units, the size the rule takes)."""
    seq = [("ones", walk), ("leaves", prefix([2 if tags else 1]))]      # the misses; the landing and the tag read
    for _ in range(2):
        seq += [("leaves", TREE15 if c == K - 1 else TREE0) for c in range(K)]

    def tree():
        out = []
        for j in range(LEAVES):
            nodes, k = 0, j + 1
            while k % 2 == 0:
                nodes, k = nodes + 1, k // 2
            out.append(("whole", LEAF_PERMS + nodes, ATOM_PRE))
        return out

    for layer in range(3):
        seq += [("ones", counters[layer] + 1)] * 2
        if layer < 2:
            seq += tree() + (tree() if layer == 0 or first_use else [])
    verify = 829 + ((1 + 3 + 2 if first_use else 1 + 2) if tags else 2)
    writes = (2 if first_use else 1) if tags else 1
    # After the approval: SK.prf and the randomizer's base again (2 permutations, a sub-step of their own), the
    # walk's digests again (the landing is a digest like the others: no tag is read), the top key, the
    # verification with its records.
    after = [("leaves", prefix([2])), ("ones", walk + 1),
             ("whole", LEAF_PERMS, LEAF_PERMS), ("whole", verify + WRITE_COST * writes, ATOM_POST)]
    return seq, after


def run_model(seq, budget, steps):
    """Appends to `steps` the units of each call of lsf_dev_sign_step at this budget over the sub-steps `seq`;
    returns what the last call, not yet ended, has done (0: the last call ended with the last sub-step)."""
    budget = max(budget, 1)
    done = 0
    for item in seq:
        if item[0] == "ones":
            left = item[1]
            while left:
                take = min(left, budget - done)
                done, left = done + take, left - take
                if done >= budget:
                    steps.append(done)
                    done = 0
        elif item[0] == "leaves":
            pre, i, n = item[1], 0, len(item[1]) - 1
            while i < n:
                j = bisect.bisect_left(pre, budget - done + pre[i], i + 1)    # the item that reaches the budget
                if j > n:
                    done += pre[n] - pre[i]
                    break
                done += pre[j] - pre[i]
                i = j
                steps.append(done)
                done = 0
        else:
            _, units, size = item
            if done > 0 and done + size > budget:
                steps.append(done)
                done = 0
            done += units
            if done >= budget:
                steps.append(done)
                done = 0
    return done


def model(seqs, budget, when):
    """The calls of lsf_dev_sign_step at this budget: (how many, the most units of one made before the approval,
    the most units of one made after it). `when`: None, approved before the first step; "wait", approved when a
    step answers LSF_WAIT; a number, approved after that many steps (or at LSF_WAIT if it comes first)."""
    before, after = seqs
    waiting = []
    left = run_model(before, budget, waiting)
    waiting.append(left)                    # the step that answers LSF_WAIT: what was left of the last call, or nothing
    if when is None or (when != "wait" and when < len(waiting)):
        steps = []
        left = run_model(before + after, budget, steps)
        n = when or 0
    else:
        steps, n = waiting, len(waiting)
        left = run_model(after, budget, steps)
    if left:
        steps.append(left)                  # the call that ends with LSF_OK before its budget is reached
    return len(steps), max(steps[:n], default=0), max(steps[n:], default=0)


def prf_of(seed):
    """SK.prf of a seed (ref.py's keygen: the 32 bytes after P)."""
    return ref.shake256(ref.TAG + bytes(6) + bytes([ref.STANDARD]) + ref.adrs(0, 0, ref.KEYS) + bytes.fromhex(seed), ref.N + 32)[ref.N:]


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


def one_budget(cli, sv, seqs, want, budget, stats, when=None):
    """One signature at a fixed budget, checked; the list of what is wrong, and the answer."""
    s = Sig(cli.cmd("sign %s %d 0%s" % (sv["m"], budget, "" if when is None else " %s" % when)))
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
        bad.append("a step of %d units before the approval (the bound: %d), of %d after it (%d)"
                   % (s.pre, bound(budget, False), s.post, bound(budget, True)))
    if seqs is not None and (s.steps - 1, s.pre, s.post) != model(seqs, budget, when):
        bad.append("%d steps, the largest %d and %d units; the model: %s" % (s.steps - 1, s.pre, s.post, model(seqs, budget, when)))
    return bad, s


def sweep_worker(args, k, sv, budgets, first_budgets):
    """A process of its own: vector key 0, then one signature of sv at each budget under its top leaf's tag,
    approved at LSF_WAIT, and one at each of first_budgets as that leaf's first signature, approved before the
    first step. Returns (budget, first use, what is wrong) for the bad ones, the signatures made, and the largest
    step seen beyond its budget."""
    cli = Cli(args.cli, args.run)
    stats = cli.cmd("build")[4] == "1"
    assert cli.cmd("keygen %s %d 0" % (k["seed"], BIG))[1] == k["pk"]
    cli.cmd("snap")
    want = {True: Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG)))}
    want[False] = Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG)))
    if not (want[True].ok and want[False].ok):
        cli.close()
        return [(0, False, "no signature in one step")], 0, 0
    seq = {first: substeps(sv["walk"], sv["counters"], first) for first in (True, False)} if cli.cmd("cm")[1:] == ["1"] * 6 else {True: None, False: None}
    bad, over = [], 0
    for first, todo in ((False, budgets), (True, first_budgets)):
        for b in todo:
            if first:
                cli.cmd("restore")
                cli.cmd("init")
            wrong, s = one_budget(cli, sv, seq[first], want[first], b, stats, None if first else "wait")
            if wrong:
                bad.append((b, first, "; ".join(wrong)))
            else:
                over = max([over] + [x - b for x in (s.pre, s.post) if x > ATOM_POST])
    cli.close()
    return bad, len(budgets) + len(first_budgets), over


# ---- Key generation (lsf_dev.h, "The sub-steps of a key generation"; doc/DESIGN.md 8.2) ----

KG_OVER, ATOM_KEYGEN = 30, 588                      # lsf_dev.h
KG_PAGES, NODES_PER_PG, KEPT, NODES, TREE_PAGES, RING_SLOTS, TAG_PAGES = 36, 28, 1024, 2047, 74, 32, 64
KG_BEGIN = (4, 1)                                   # the begin: P (1), the header (3); one write
KG_PERMS, KG_WRITES = 568025, 209                   # on an erased store (doc/DESIGN.md 8.1)
KG_SUBS = ["leaves", "nodes", "seal", "check", "signed", "ring", "record0", "tags", "tags back", "ready"]   # 1 .. 10


def kg_bound(budget):
    """The most units one step of key generation of this budget may do."""
    return max(max(budget, 1) + KG_OVER, ATOM_KEYGEN)


def kg_segments(tags=True):
    """The sub-steps of a key generation on an erased store after its begin, in order: ("whole", units, the size
    the rule takes) or ("run", [the units of each item]). Written here from 8.2, not from the signer."""
    seq = []
    for _ in range(KG_PAGES):                                     # 28 leaves, the last with the page and the header
        seq += [("whole", LEAF_PERMS, LEAF_PERMS)] * (NODES_PER_PG - 1) + [("whole", ATOM_KEYGEN, ATOM_KEYGEN)]
    seq += [("whole", LEAF_PERMS, LEAF_PERMS)] * (KEPT - KG_PAGES * NODES_PER_PG)              # 1: leaves 1,008 .. 1,023
    seq.append(("run", [1 + (4 + WRITE_COST if g % NODES_PER_PG == 0 else 0) for g in range(KEPT, NODES)]))   # 2
    seq.append(("whole", 4 + 20 + WRITE_COST, 4 + 20 + WRITE_COST))                         # 3
    seq.append(("run", [4] * TREE_PAGES))                                                    # 4
    seq.append(("run", [0] * (RING_SLOTS + (KEPT if tags else 0))))                          # 5: no check on an erased store
    seq.append(("run", [WRITE_COST] * RING_SLOTS))                                           # 6
    seq.append(("whole", 2 + WRITE_COST, 2 + WRITE_COST))                                    # 7
    seq.append(("run", [(16 if tags else 0) + WRITE_COST] * TAG_PAGES))                      # 8
    if tags:
        seq.append(("run", [1] * KEPT))                                                      # 9
    seq.append(("whole", 3 + 1 + WRITE_COST, RING_SLOTS + 3 + WRITE_COST))                   # 10
    return seq


def kg_model(seq, budget_of):
    """The units of each call of lsf_dev_keygen_step over the sub-steps `seq`, the n-th call with the budget
    budget_of(n): the slice rule as lsf_dev.h states it."""
    steps, si, ii, n = [], 0, 0, 0
    while si < len(seq):
        b, done = max(budget_of(n), 1), 0
        while si < len(seq) and done < b:
            if seq[si][0] == "whole":
                _, units, size = seq[si]
                if done != 0 and done + size > b:
                    break
                done, si = done + units, si + 1
            else:
                costs, limit, ru = seq[si][1], b - done, 0
                while True:
                    ru, ii = ru + costs[ii], ii + 1
                    if ii >= len(costs) or ru >= limit:
                        break
                done += ru
                if ii == len(costs):
                    si, ii = si + 1, 0
        steps.append(done)
        n += 1
    return steps


class Kg:
    """The answer of keygen or keygenr."""

    def __init__(self, out):
        self.ok = out[0] == "pk"
        self.pk = out[1] if self.ok else None
        self.err = " ".join(out)[:60] if not self.ok else ""
        if self.ok:
            self.perms, self.steps, self.units, self.writes, self.largest, self.last = (int(out[i]) for i in (3, 5, 7, 9, 11, 13))
            self.trace = [tuple(map(int, x.split(":"))) for x in out[out.index("trace") + 1:]] if "trace" in out else None


def dump(cli):
    """The whole store."""
    return bytes.fromhex(cli.cmd("peek 0 %d" % layout(cli)["store"])[1])


def load(cli, image):
    """The store set to `image`, page by page (follow it with `init`)."""
    for at in range(0, len(image), PAGE):
        assert cli.cmd("put %s %d" % (image[at:at + PAGE].hex(), at)) == ["ok"]


def newest_header(image):
    """The newest valid header of a store image (its 272 bytes), or None."""
    best = None
    for at in (0, PAGE):
        h = image[at:at + HDR_BYTES]
        if h[:4] == b"LSF1" and hdr_check(h) == h[HDR_DATA:]:
            if best is None or int.from_bytes(h[8:12], "little") > int.from_bytes(best[8:12], "little"):
                best = h
    return best


def same_key_store(image, ref_image):
    """True if a store holds what the reference store holds: the kept subtree, the ring and the tags byte for byte,
    and a newest valid header with the same fields but its sequence number and its check."""
    h, r = newest_header(image), newest_header(ref_image)
    return (h is not None and r is not None and image[2 * PAGE:] == ref_image[2 * PAGE:]
            and h[:8] == r[:8] and h[12:HDR_DATA] == r[12:HDR_DATA])


def kg_images(cli, seed, budget):
    """A key generation over the store as it is, in steps of `budget` (16,000: each ends at a page's end): the store
    after the begin and after each of the 36 pages (37 images, index = pages done), and at the end; the answer of
    the last step. The answer is that of a step that did not end where it should, and no image."""
    images = []
    out = cli.cmd("kgbegin " + seed)
    if out != ["kgbegin", "1"]:
        return None, None, out
    images.append(dump(cli))
    for p in range(KG_PAGES):
        out = cli.cmd("kgstep %d" % budget)
        if out[:2] != ["kgstep", "1"] or cli.cmd("kgstate")[4:7:2] != [str(p + 1), "0"]:
            return None, None, out
        images.append(dump(cli))
    out = cli.cmd("kgstep %d" % BIG)
    return images, dump(cli), out


def one_cut(cli, images, final, seed, other, n, mode, budget, pk, count="0"):
    """The key generation resumed after a power cut at its n-th write after the begin (1 .. 208 on an erased store;
    mode 0 lost, 1 landed, 2 torn), from the image of the pages done before it (images[pages]). What is wrong, or
    "". The key must then load with this counter."""
    base = min((n - 1) // 2, KG_PAGES)
    load(cli, images[base])
    st = cli.cmd("init")
    if st[2] != "1" or cli.cmd("kgresume " + seed) != ["kgresume", "1"]:
        return "the image of %d pages does not resume (%s)" % (base, " ".join(st))
    out = cli.cmd("kgcut %d %d %d" % (budget, n - 2 * base, mode))
    if out[3] != "1":
        return "no cut (%s)" % " ".join(out)
    st = cli.cmd("init")
    if st[2] == "1":
        res = [cli.cmd("kgresume " + other), cli.cmd("kgresume " + seed)]
        if res != [["kgresume", "-7"], ["kgresume", "1"]]:
            return "resumed: %s" % res
        out = cli.cmd("kgstep %d" % BIG)
        if out[:2] != ["kgstep", "0"]:
            return "the resumed key generation: %s" % " ".join(out[:2])
        st = cli.cmd("init")
    if st[2:7:2] != ["2", "0", count] or cli.cmd("pubkey") != ["pk", pk]:
        return "after the resume: %s, %s" % (" ".join(st), cli.cmd("pubkey")[:1])
    if not same_key_store(dump(cli), final):
        return "the store differs from the one key generation without a cut"
    return ""


def cut_worker(args, seed, other, pk, cuts):
    """A process of its own: the reference key generation of the seed on an erased store, then each cut (n, mode,
    budget) of `cuts`; returns [(n, mode, budget, what is wrong)] for the bad ones."""
    cli = Cli(args.cli, args.run)
    cli.cmd("reset")
    images, final, out = kg_images(cli, seed, 16000)
    if images is None or out[:2] != ["kgstep", "0"]:
        cli.close()
        return [(0, 0, 0, "the reference key generation: %s" % " ".join(out[:2]))]
    bad = cuts_at(cli, images, final, seed, other, pk, cuts)
    cli.close()
    return bad


def cuts_at(cli, images, final, seed, other, pk, cuts, count="0"):
    """one_cut for each (n, mode, budget) of `cuts`: [(n, mode, budget, what is wrong)] for the bad ones."""
    bad = []
    for n, mode, budget in cuts:
        why = one_cut(cli, images, final, seed, other, n, mode, budget, pk, count)
        if why:
            bad.append((n, mode, budget, why))
    return bad


def keygen_rows(cli, args, rnd, v, tags):
    """The rows "key generation" and "counter lost" (doc/DESIGN.md 12.1) and the slice rule of key generation."""
    k, k1 = v["keys"][0], v["keys"][1]
    seed, other = k["seed"], "%02x%s" % (int(k["seed"][:2], 16) ^ 0x10, k["seed"][2:])
    P, root = bytes.fromhex(k["P"]), bytes.fromhex(k["root"])
    lay = layout(cli)
    seq = kg_segments(tags)
    units = KG_BEGIN[0] + WRITE_COST * KG_BEGIN[1] + sum(x[1] if x[0] == "whole" else sum(x[1]) for x in seq)
    check(units == KG_PERMS + WRITE_COST * KG_WRITES or not tags,
          "key generation: the model of its sub-steps (8.2) has %s units with the begin: %s permutations and %d page writes"
          % (f"{units:,}", f"{KG_PERMS:,}", KG_WRITES))

    def keygen(budget, restart=0, seed_=seed):
        cli.cmd("reset")
        return Kg(cli.cmd("keygen %s %d %d" % (seed_, budget, restart)))

    def verdict(g, budget, model):
        bad = []
        if not g.ok or g.pk != k["pk"]:
            return ["no key (%s)" % g.err]
        if tags and (g.perms, g.writes) != (KG_PERMS, KG_WRITES):
            bad.append("%d permutations, %d writes" % (g.perms, g.writes))
        if g.units != g.perms + WRITE_COST * g.writes:
            bad.append("units %d" % g.units)
        if budget is not None and g.largest > kg_bound(budget):
            bad.append("a step of %d units (the bound %d)" % (g.largest, kg_bound(budget)))
        if model is not None and (g.steps - 1, g.largest, g.last, g.units - KG_BEGIN[0] - WRITE_COST * KG_BEGIN[1]) != (len(model), max(model), model[-1], sum(model)):
            bad.append("%d steps, the largest %d, the last %d; the model: %d, %d, %d" % (g.steps - 1, g.largest, g.last, len(model), max(model), model[-1]))
        return bad

    # budgets: the vector's key, the same permutations and writes, the steps of the model, the bound. 570: the last unit's
    # third sub-step (39 units) does not fit after its second; 1,105: two leaves fit, a page's 28th leaf (588) after one
    # does not. The progress (lsf_dev_keygen_progress) read after each step: never lower, below 1,000 until LSF_OK.
    budgets = [570, 1105, 16000] if args.quick else [0, 1, 12, 285, 500, 556, 570, 588, 1105, 1150, 1700, 15465, 16000, 60000, BIG]
    for b in budgets:
        g = keygen(b)
        pr = cli.cmd("kgprog")
        bad = verdict(g, b, kg_model(seq, lambda n: b))
        bad += [] if pr[1] == "1000" and pr[3] == "0" and int(pr[5]) <= 999 else ["progress: %s" % " ".join(pr)]
        check(not bad, "key generation at budget %s on an erased store: the vector's key, %s permutations and %s writes, %s steps as the model "
              "of the rule gives them, at most %s units a step (the bound %s)%s"
              % (f"{b:,}", f"{g.perms:,}" if g.ok else "-", g.writes if g.ok else "-", f"{g.steps - 1:,}" if g.ok else "-",
                 f"{g.largest:,}" if g.ok else "-", f"{kg_bound(b):,}", "" if not bad else " [" + "; ".join(bad) + "]"))
        if b == 16000 and g.ok:
            check(g.steps - 1 == KG_PAGES + 1 and g.largest == 15465 and g.last <= 15457,
                  "  at 16,000: each of the 36 steps that starts at a page's first leaf completes that page (15,465 units), the one that starts "
                  "the last unit ends it (%s units, at most 15,457)" % f"{g.last:,}")
    # The other vector keys, at one budget.
    for kx in ([] if args.quick else v["keys"][1:]):
        cli.cmd("reset")
        g = Kg(cli.cmd("keygen %s %d 0" % (kx["seed"], 570)))
        check(g.ok and g.pk == kx["pk"] and (not tags or (g.perms, g.writes) == (KG_PERMS, KG_WRITES)) and g.largest <= kg_bound(570)
              and (seq is None or [g.steps - 1, g.largest, g.last] == [len(kg_model(seq, lambda n: 570)), max(kg_model(seq, lambda n: 570)), kg_model(seq, lambda n: 570)[-1]]),
              "key generation of vector key %d at budget 570: its key, %s permutations and %s writes, the steps of the model" % (
                  v["keys"].index(kx), f"{g.perms:,}" if g.ok else "-", g.writes if g.ok else "-"))
    for mx in ([2000] if args.quick else [600, 2000, 20000]):
        rs = rnd.randrange(1, 1 << 31)
        cli.cmd("reset")
        g = Kg(cli.cmd("keygenr %s %d %d" % (seed, rs, mx)))
        model = kg_model(seq, lambda n: g.trace[n][0] if n < len(g.trace) else 0) if g.ok else None
        bad = verdict(g, None, None) + ([] if not g.ok or [u for _, u in g.trace] == model else ["the steps differ from the model"])
        bad += [] if not g.ok or all(u <= kg_bound(b) for b, u in g.trace) else ["a step above its bound"]
        check(not bad, "key generation with a budget drawn from 0 .. %s for each step (seed %d): the vector's key, the same permutations, each "
              "step the units the model gives (%s steps)%s" % (f"{mx:,}", rs, f"{len(g.trace):,}" if g.ok else "-", "" if not bad else " [" + "; ".join(bad) + "]"))
    g = keygen(16000, 1)
    bad = verdict(g, 16000, kg_model(seq, lambda n: 16000))
    check(not bad, "key generation at 16,000 with a restart after every step (lsf_dev_init, then lsf_dev_keygen_resume with the seed): the "
          "vector's key, nothing computed twice (%s permutations)%s" % (f"{g.perms:,}" if g.ok else "-", "" if not bad else " [" + "; ".join(bad) + "]"))
    ring = bytes.fromhex(cli.cmd("peek %d %d" % (lay["ring"], RING_SLOTS * PAGE))[1])
    slot, rec = ring_record(P, root, 0)
    st = cli.cmd("init")
    empty = b"LSFE" + bytes(PAGE - 4)
    check(slot == 0 and ring[:len(rec)] == rec and not any(ring[len(rec):PAGE])
          and all(ring[i * PAGE:(i + 1) * PAGE] == empty for i in range(1, RING_SLOTS)) and st[2:7:2] == ["2", "0", "0"],
          "the counter record of 0 is in the ring (slot 0, as this test computes it), and the 31 other slots are empty slots "
          "(the word LSFE, then zeros); the key loads, counter 0")

    # abort during a key generation: its progress is wiped with the operation; it resumes at the page's first leaf.
    cli.cmd("reset")
    r = [cli.cmd("kgbegin " + seed), cli.cmd("kgstep 1000")[:2], cli.cmd("kgstate")]
    out = cli.cmd("abort")
    z, kgs = cli.cmd("opzero"), cli.cmd("kgstate")
    res = [cli.cmd("kgresume " + seed), cli.cmd("kgstate")]
    check(r[0] == ["kgbegin", "1"] and r[1] == ["kgstep", "1"] and r[2][6] == "1" and out == ["ok"] and z == ["opzero", "1", "op", str(OP_NONE)]
          and kgs[2::2] == ["0"] * 6 and res[0] == ["kgresume", "1"] and res[1][2:7:2] == ["1", "0", "0"],
          "lsf_dev_abort after one leaf of a key generation: its progress (leaf, sub-step, item) is wiped with the operation; resumed, it "
          "starts again at the page's first leaf")

    # Power cuts: the store after the begin and after each page, and the key; then a cut at a write, the store read
    # again, the key generation resumed (a seed one bit off is refused) and finished: the same store, but the
    # headers' sequence numbers. The quick run takes writes of the last page and of every sub-step of the last
    # unit, in each of the three ways; the full run every write, each way, in parallel processes.
    cli.cmd("reset")
    images, final, out = kg_images(cli, seed, 16000)
    check(images is not None and out[:2] == ["kgstep", "0"] and cli.cmd("pubkey") == ["pk", k["pk"]],
          "key generation in steps of 16,000, each the page it starts, the store kept after the begin and after each page: the vector's key")
    if images is None:
        return
    if args.quick:
        cuts = [(71, 0, 1150), (72, 2, 1150), (73, 1, 1150), (109, 0, 557), (110, 2, 16000), (111, 1, 1150), (142, 0, 1150),
                (143, 0, 1150), (143, 2, 16000), (144, 1, 1150), (207, 2, 1150), (208, 0, 1150), (208, 2, 557), (208, 1, 1150)]
        bad = cuts_at(cli, images, final, seed, other, k["pk"], cuts)
    else:
        allc = [(n, mode, (1150, 16000, 557)[(n + mode) % 3]) for n in range(1, KG_WRITES) for mode in (0, 1, 2)]
        jobs = max(1, args.jobs)
        with concurrent.futures.ProcessPoolExecutor(jobs) as ex:
            parts = list(ex.map(cut_worker, [args] * jobs, [seed] * jobs, [other] * jobs, [k["pk"]] * jobs, [allc[i::jobs] for i in range(jobs)]))
        bad = [x for part in parts for x in part]
        cuts = allc
    check(not bad, "a power cut at %d writes of a key generation (%s), the write lost, landed or torn: after the store is "
          "read again the key generation resumes (a seed one bit off: LSF_ERR_SEED) and ends with the vector's key, counter 0, the subtree, "
          "the ring and the tags byte for byte those of a key generation without a cut%s"
          % (len(cuts), "every write after the begin, each way" if not args.quick else "the last page, its header, and every kind of write "
             "of the last unit", "" if not bad else " [" + "; ".join("write %d mode %d budget %d: %s" % x for x in bad[:4]) + "]"))
    # the begin's own write lost: no key generation was begun; it is begun again.
    cli.cmd("reset")
    cli.cmd("wfault 1 0")
    r0 = cli.cmd("kgbegin " + seed)
    st = cli.cmd("init")
    r1 = cli.cmd("kgbegin " + seed)
    check(r0 == ["kgbegin", "1"] and cli.cmd("wfault 0 0") == ["wfault", "0"] and st[2] == "0" and r1 == ["kgbegin", "1"]
          and cli.cmd("init")[2:11:8] == ["1", "0"],
          "the begin's header write lost: the store has no key generation (status 0); it is begun again (status 1, 0 pages)")

    # lsf_dev_keygen_progress at each page's end (steps of 16,000): the units done of the 571,160 of a key generation, as
    # this test computes them (the begin 19, a page 15,465), and 1,000 when the key is ready.
    cli.cmd("reset")
    cli.cmd("kgbegin " + seed)
    got, want_p = [int(cli.cmd("kgprog")[1])], [19 * 1000 // 571160]
    for p in range(KG_PAGES):
        cli.cmd("kgstep 16000")
        got.append(int(cli.cmd("kgprog")[1]))
        want_p.append((19 + (p + 1) * 15465) * 1000 // 571160)
    out = cli.cmd("kgstep 16000")
    check(got == want_p and out[:2] == ["kgstep", "0"] and cli.cmd("kgprog")[1] == "1000",
          "lsf_dev_keygen_progress after the begin and after each of the 36 pages: %s ... %s, as this test computes it; 1,000 once the key "
          "is ready" % (got[:3], got[-2:]))

    # The read-backs of the last unit (8.2 sub-steps 4 and 9): a write of a page of leaves, of a page of nodes or of a page
    # of tag records lost, or landed with one bit wrong: LSF_ERR_STORE, no READY header; resumed, the key. A page of
    # leaves that fails its check puts the header back to that page (it is never written again otherwise).
    rows = []
    for name, base, n, pages in (("a page of leaves (page 35)", KG_PAGES - 1, 1, KG_PAGES - 1), ("a page of nodes (page 36)", KG_PAGES, 1, KG_PAGES),
                                 ("a page of tag records (the first)", KG_PAGES, 72, KG_PAGES)):
        if "tag" in name and not tags:
            continue
        for mode in (0, 1):
            load(cli, images[base])
            cli.cmd("init")
            cli.cmd("kgresume " + seed)
            cli.cmd("wfault %d %d" % (n, mode))
            out = cli.cmd("kgstep %d" % BIG)
            left = cli.cmd("wfault 0 0")
            st = cli.cmd("init")
            res = [cli.cmd("kgresume " + seed), cli.cmd("kgstep %d" % BIG)[:2]]
            good = (out[:2] == ["kgstep", "-3"] and left == ["wfault", "0"] and st[2:11:8] == ["1", str(pages)]
                    and res == [["kgresume", "1"], ["kgstep", "0"]] and cli.cmd("pubkey") == ["pk", k["pk"]] and same_key_store(dump(cli), final))
            rows.append((name, mode, good, " ".join(out[:2] + st)))
    check(all(r[2] for r in rows), "key generation, %s: each write lost or landed with a bit wrong: LSF_ERR_STORE, no READY header (the "
          "header after it: the page of leaves %d, else 36 pages done); resumed, the vector's key and the store of a key generation without "
          "the fault" % ("; ".join(sorted(set(r[0] for r in rows))), KG_PAGES - 1) + ("" if all(r[2] for r in rows) else " [%s]" % [r for r in rows if not r[2]]))
    load(cli, images[KG_PAGES])
    cli.cmd("poke %d 16" % (layout(cli)["tree"] + 5 * PAGE + 7))  # one bit of stored page 5
    st0 = cli.cmd("init")
    r1 = [cli.cmd("kgresume " + seed), cli.cmd("kgstep %d" % BIG)[:2]]
    st1 = cli.cmd("init")
    r2 = [cli.cmd("kgresume " + seed), cli.cmd("kgstep %d" % BIG)[:2]]
    check(st0[2:11:8] == ["1", "36"] and r1 == [["kgresume", "1"], ["kgstep", "-3"]] and st1[2:11:8] == ["1", "5"]
          and r2 == [["kgresume", "1"], ["kgstep", "0"]] and cli.cmd("pubkey") == ["pk", k["pk"]] and same_key_store(dump(cli), final),
          "a key generation with its 36 pages done and one bit of stored page 5 wrong: the resume ends with LSF_ERR_STORE and puts the header "
          "back to 5 pages done; resumed again, it computes pages 5 to 35 again and ends with the vector's key")
    # The newest header's sequence number about to wrap (0xFFFFFFFE, 35 pages done): the key generation ends, its READY
    # header gets the number 0, and the store read again takes it as the newest (numbers compared modulo 2^32).
    h = bytearray(newest_header(images[KG_PAGES - 1]))
    h[8:12] = (0xFFFFFFFE).to_bytes(4, "little")
    h[HDR_DATA:HDR_BYTES] = hdr_check(bytes(h))
    load(cli, bytes(h) + bytes(2 * PAGE - len(h)) + images[KG_PAGES - 1][2 * PAGE:])
    st0 = cli.cmd("init")
    res = [cli.cmd("kgresume " + seed), cli.cmd("kgstep %d" % BIG)[:2]]
    st1 = cli.cmd("init")
    hn = dump(cli)[:HDR_BYTES]                                      # slot 0: the READY header, number 0
    check(st0[2:11:8] == ["1", "35"] and res == [["kgresume", "1"], ["kgstep", "0"]] and st1[2:7:2] == ["2", "0", "0"]
          and hdr_check(hn) == hn[HDR_DATA:] and hn[8:12] == bytes(4) and hn[6] == 2 and cli.cmd("pubkey") == ["pk", k["pk"]],
          "a key generation whose header has the sequence number 0xFFFFFFFE (35 pages done): it ends, its READY header has the number 0, "
          "and the store read again has the key ready (the newer of 0xFFFFFFFF and 0, modulo 2^32)")

    # A key generation can never go on under another seed: resumed after a restart with another key's seed, refused.
    cli.cmd("reset")
    cli.cmd("kgbegin " + seed)
    cli.cmd("kgstep 16000")
    cli.cmd("init")
    check(cli.cmd("kgresume " + k1["seed"]) == ["kgresume", "-7"] and cli.cmd("kgstep %d" % BIG)[:2] == ["kgstep", str(SEQUENCE)]
          and cli.cmd("kgresume " + seed) == ["kgresume", "1"],
          "a key generation interrupted after its first page: resumed with the seed of another key (vector key 1), refused (LSF_ERR_SEED), "
          "and no step runs; with its own seed, taken")

    # A disturbed progress number: refused (FAULT) before it addresses anything, nothing written; resumable.
    for name, sub, step, what, bit in (("the leaf of a page (1 made 33)", 0, True, "kgleaf", 5), ("the node of sub-step 2", 2, True, "kgitem", 12),
                                       ("the page of sub-step 4", 4, True, "kgitem", 7), ("the sub-step (5 made 13)", 5, False, "kgsub", 3),
                                       ("the sub-step (8 made 24)", 8, False, "kgsub", 4), ("the record of sub-step 9", 9, True, "kgitem", 11)):
        if sub == 9 and not tags:
            continue
        load(cli, images[0 if sub == 0 else KG_PAGES])
        cli.cmd("init")
        cli.cmd("kgresume " + seed)
        if sub:
            cli.cmd("kgstep 1 %d" % sub)
        if step:
            cli.cmd("kgstep %d" % (1000 if sub == 0 else 1))
        before = cli.cmd("kgstate")
        w0 = cli.cmd("storesum")
        cli.cmd("flip %s %d" % (what, bit))
        out = cli.cmd("kgstep %d" % BIG)
        w1 = cli.cmd("storesum")
        z = cli.cmd("opzero")
        st = cli.cmd("init")
        res = [cli.cmd("kgresume " + seed), cli.cmd("kgstate")]
        check(int(before[8]) == sub and out[:2] == ["kgstep", str(FAULT)] and out[3] == "0" and w0 == w1 and z[1] == "1" and st[2] == "1"
              and res[0] == ["kgresume", "1"] and res[1][4:7:2] == [st[10], "0"],
              "key generation, %s disturbed (bit %d): refused (FAULT) before any permutation, nothing written, its state wiped; it resumes "
              "at its page (%s pages done)" % (name, bit, st[10]))

    # COUNTER LOST (8.2): a READY key whose ring holds no valid record of it.
    cli.cmd("reset")
    g = Kg(cli.cmd("keygen %s %d 0" % (seed, BIG)))
    ready = dump(cli)
    sv = v["keys"][0]["sigs"][0]
    s1 = Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG)))
    signed = dump(cli)
    ring_at, tags_at, end = lay["ring"], lay["tags"], lay["store"]
    check(g.ok and s1.ok and s1.count == 1, "key 0 made, and one signature (counter 1)")

    def lost(image, also_tags=False):
        load(cli, image)
        cli.cmd("fill %d %d 0" % (ring_at, RING_SLOTS * PAGE))
        if also_tags:
            cli.cmd("fill %d %d 0" % (tags_at, end - tags_at))
        return cli.cmd("init")

    def refused():
        """What a key without a counter record answers: signing (LSF_ERR_STORE), the public key, the seed check."""
        return (Sig(cli.cmd("sign %s %d 0" % (sv["m"], BIG))).err, cli.cmd("pubkey")[:2], cli.cmd("seedcheck " + seed)[:4],
                cli.cmd("seedcheck " + other)[1])

    want_refused = (-3, ["err", "nokey"], ["seedcheck", "0", "perms", "1"], "-7")
    st = lost(ready)
    r = refused()
    g2 = Kg(cli.cmd("keygen %s %d 0" % (seed, BIG)))
    st2 = cli.cmd("init")
    ring = bytes.fromhex(cli.cmd("peek %d %d" % (ring_at, len(rec)))[1])
    check(st[2:7:2] == ["0", "3", "0"] and r == want_refused and g2.ok and g2.pk == k["pk"] and st2[2:7:2] == ["2", "0", "0"] and ring == rec,
          "the ring of a key that has not signed erased: no key (LSF_LOAD_RING; status %s, load error %s); signing refused (LSF_ERR_STORE), no "
          "public key, the seed still checked (1 permutation; another seed LSF_ERR_SEED); a key generation gives it a record of 0 (%s "
          "permutations): ready, counter 0" % (st[2], st[4], f"{g2.perms:,}" if g2.ok else "-"))
    st = lost(signed, True)
    check(st[2:7:2] == ["0", "3", "0"] and refused() == want_refused,
          "the ring AND the tags of a key that has signed erased: LSF_LOAD_RING, as a key that never signed (what remains of the gap, 8.2)")
    st = lost(signed)
    r = refused()
    check(st[2:7:2] == ["0", "4" if tags else "3", "0"] and r == want_refused,
          "the ring of a key that has signed erased, its tag in flash: no key (%s: load error %s); signing refused (LSF_ERR_STORE), no public "
          "key, the seed still checked" % ("LSF_LOAD_RING_SIGNED" if tags else "LSF_LOAD_RING, a build without tags", st[4]))
    if tags:
        # Its key generation, begun (the engine allows it; the application does not offer it), reaches sub-step 5 and
        # ends there with LSF_ERR_STORE: the ring, the tags and both header slots as they were at the start of
        # that sub-step, no READY header. From the store of the 36 pages of that key with the ring erased and its
        # tags, which is what the begin and the pages leave over it.
        check(cli.cmd("kgbegin " + seed) == ["kgbegin", "1"], "  a key generation can be begun over it")
        image = images[KG_PAGES][:ring_at] + bytes(RING_SLOTS * PAGE) + signed[tags_at:]
        load(cli, image)
        st = cli.cmd("init")
        res = cli.cmd("kgresume " + seed)
        out5 = cli.cmd("kgstep 1 5")
        at5 = dump(cli)
        out = cli.cmd("kgstep 1")
        after = dump(cli)
        st2 = cli.cmd("init")
        res2 = [cli.cmd("kgresume " + seed), cli.cmd("kgstep %d" % BIG)[:2]]
        check(st[2] == "1" and res == ["kgresume", "1"] and out5[:2] == ["kgstep", "1"] and out5[-3] == "5" and out[:2] == ["kgstep", "-3"]
              and after == at5 and st2[2:11:8] == ["1", "36"] and res2 == [["kgresume", "1"], ["kgstep", "-3"]],
              "  its last unit ends with LSF_ERR_STORE in the first step of sub-step 5 (budget 1): the ring, the tags and both header slots "
              "as at the start of that sub-step, no READY header (status 1, 36 pages); resumed, refused again")
    # Making again a key that has signed keeps its ring and its tags byte for byte, and its counter.
    image = images[KG_PAGES][:ring_at] + signed[ring_at:]
    load(cli, image)
    cli.cmd("init")
    cli.cmd("kgresume " + seed)
    out = cli.cmd("kgstep %d" % BIG)
    now = dump(cli)
    st = cli.cmd("init")
    check(out[:2] == ["kgstep", "0"] and now[ring_at:] == signed[ring_at:] and st[2:7:2] == ["2", "0", "1"] and cli.cmd("pubkey") == ["pk", k["pk"]],
          "a key that has signed (counter 1, its tag) made again (its last unit, %s permutations): its ring and its tags byte for byte as they "
          "were, counter 1" % out[3])
    # Its progress words disturbed (one bit, between two steps): sub-step 5's decision that the key has not signed is a
    # word of mixed bits that only a scan of every item makes; without it sub-steps 6 to 8 refuse, and nothing of the
    # ring and the tags is written over.
    rows = []
    for name, sub, what, bit in (("sub-step 5 made 6 (the ring cleared)", 5, "kgsub", 0), ("sub-step 5 made 7 (the record of 0)", 5, "kgsub", 1),
                                 ("the item of sub-step 5 made 1,024 (the ring and most tags not read)", 5, "kgitem", 10),
                                 ("sub-step 4 made 8 (the tags written)", 4, "kgsub", 2), ("the decision word set before sub-step 5", 5, "kgcheck", 0)):
        load(cli, image)
        cli.cmd("init")
        cli.cmd("kgresume " + seed)
        cli.cmd("kgstep 1 %d" % sub)
        before = dump(cli)
        cli.cmd("flip %s %d" % (what, bit))
        out = cli.cmd("kgstep %d" % BIG)
        after = dump(cli)
        st = cli.cmd("init")
        res = [cli.cmd("kgresume " + seed), cli.cmd("kgstep %d" % BIG)[:2]]
        st2 = cli.cmd("init")
        refused = out[:2] == ["kgstep", str(FAULT)] and after == before and st[2] == "1" and res == [["kgresume", "1"], ["kgstep", "0"]]
        done = out[:2] == ["kgstep", "0"] and after[ring_at:] == before[ring_at:]
        good = (refused or done) and st2[2:7:2] == ["2", "0", "1"] and dump(cli)[ring_at:] == signed[ring_at:]
        rows.append((name, good, out[1]))
    check(all(g for _, g, _ in rows), "a key that has signed made again, one bit of its progress flipped before a sub-step of the last unit (%s): "
          "refused (FAULT) before any write (%s), or done with the ring and tags kept; its ring and tags never written over; resumed: "
          "counter 1, ring and tags byte for byte" % ("; ".join(n for n, _, _ in rows), ", ".join(r for _, _, r in rows))
          + ("" if all(g for _, g, _ in rows) else " [%s]" % [n for n, g, _ in rows if not g]))
    if not args.quick:
        load(cli, signed)
        cli.cmd("init")
        g3 = Kg(cli.cmd("keygen %s %d 0" % (seed, 1150)))
        now = dump(cli)
        check(g3.ok and g3.pk == k["pk"] and now[ring_at:] == signed[ring_at:] and cli.cmd("init")[6] == "1",
              "  the same from its begin, in steps of 1,150: ring and tags byte for byte, counter 1 (%s permutations, %s writes)"
              % (f"{g3.perms:,}" if g3.ok else "-", g3.writes if g3.ok else "-"))
    # Power cuts while it is made again: its READY header lost or torn, a page of its subtree; it keeps all.
    images2 = {KG_PAGES: image}
    cuts2 = [(73, 0, 1150), (110, 2, 1150), (111, 0, 1150), (111, 2, 16000)] if args.quick else [(n, m, 1150) for n in range(73, 112) for m in (0, 1, 2)]
    load(cli, image)
    cli.cmd("init")
    cli.cmd("kgresume " + seed)
    cli.cmd("kgstep %d" % BIG)
    final2 = dump(cli)
    bad = cuts_at(cli, images2, final2, seed, other, k["pk"], cuts2, "1")
    check(not bad and final2[ring_at:] == signed[ring_at:],
          "a power cut at %d writes of the last unit of a key that has signed (a subtree page, the READY header; lost, landed or "
          "torn): resumed, the same key, its ring and tags byte for byte, counter 1%s"
          % (len(cuts2), "" if not bad else " [" + "; ".join("write %d mode %d: %s" % (x[0], x[1], x[3]) for x in bad[:4]) + "]"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--quick", action="store_true", help="no sweep over every budget, no key generation at each budget, the vectors of key 0 only")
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
    full = cm == ["1"] * 6
    tags = cm[0] == "1"
    build = cli.cmd("build")
    stats = build[4] == "1"
    print("      the build: lsf_dev_t is %s bytes, statistics %s, a run of the walk at most %s digests; countermeasures %s; "
          "the seed of this run's budgets: %d" % (f"{int(build[2]):,}", "on" if stats else "off (LSF_STATS=0)", f"{int(build[6]):,}", " ".join(cm), seed))

    def store():
        """A sum of the store and the writes made to it since the harness started."""
        out = cli.cmd("storesum")
        return out[1], int(out[3])

    def state():
        out = cli.cmd("state")
        return dict(zip(out[1::2], map(int, out[2::2])))

    def step(budget, count=1, until=None, timeout=None):
        out = cli.cmd("sstep %d %d%s" % (budget, count, "" if until is None else " %d" % until), timeout)
        return int(out[1]), dict(zip(out[2::2], map(int, out[3::2])))

    def opzero():
        return cli.cmd("opzero") == ["opzero", "1", "op", str(OP_NONE)]

    def count():
        return int(cli.cmd("init")[6])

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
        check(s.ok and s.sig == sv["sig"] and s.writes == (1 + first if tags else 1) and s.steps == 2 and s.perms == s.units - WRITE_COST * s.writes,
              "in one step, %s: the vector's signature; %s permutations (the signer's total and this test's count), %d write%s to the store"
              % ("its top leaf's first signature" if first else "under its top leaf's tag", f"{s.perms:,}" if s.ok else "-", s.writes if s.ok else 0,
                 "s" if s.ok and s.writes > 1 else ""))
    if not (want[True].ok and want[False].ok):
        cli.close()
        return finish()
    seq = {first: substeps(sv["walk"], sv["counters"], first) if full else None for first in (True, False)}
    if full:
        total = {first: sum(x[1] if x[0] != "leaves" else x[1][-1] for part in seq[first] for x in part) for first in seq}
        after = {first: sum(x[1] if x[0] != "leaves" else x[1][-1] for x in seq[first][1]) for first in seq}
        check(all(want[first].ok and want[first].units == 2 + total[first] for first in seq),
              "the model of the sub-steps (from the reference's walk of %d misses and counters %s) has the units of both: %s and %s with the begin "
              "(2: the key derived from the seed, the randomizer's base)"
              % (sv["walk"], sv["counters"], f"{2 + total[True]:,}", f"{2 + total[False]:,}"))
        check(after[True] == sv["walk"] + 1389 + 2 * WRITE_COST and after[False] == sv["walk"] + 1386 + WRITE_COST
              and (not stats or all(want[first].phases[PH_GRIND] == 2 * (sv["walk"] + 1) + 5 for first in seq)),
              "  of them after the approval: the misses of the walk (%d) and 1,389 permutations at a first signature, and 1,386 at a later one; "
              "the walk's column of the statistics is twice the walk's digests and 5 (%s)" % (sv["walk"], want[True].phases[PH_GRIND] if stats else "no statistics"))

    # budgets, slice bound, approval timing: the fixed budgets, at a first signature and at a later one, approved
    # before the first step and at LSF_WAIT.
    progress = []                       # (budget, first, when, the answer of sprog)
    for first in (True, False):
        for when in (None, "wait"):
            for b in [0] + BUDGETS + LARGE if not (args.quick and when) else [1, 285, 556, 1700, 60000]:
                if first:
                    fresh()
                wrong, s = one_budget(cli, sv, seq[first], want[first], b, stats, when)
                progress.append((b, first, when, cli.cmd("sprog")))
                check(not wrong, "budget %s, %s, %s: the vector's signature, %s permutations and every phase as in one step; %s steps, none of more "
                      "than %s units before the approval (the bound: %d) nor of more than %s after it (%d)%s%s"
                      % (f"{b:,}", "a first signature" if first else "a later signature", NAMES[when], f"{s.perms:,}" if s.ok else "-",
                         f"{s.steps - 1:,}" if s.ok else "-", s.pre if s.ok else "-", bound(b, False), s.post if s.ok else "-", bound(b, True),
                         ", as the model of the rule has them" if full else "", "" if not wrong else " [" + "; ".join(wrong) + "]"))
    # lsf_dev_sign_progress (doc/DESIGN.md 6.2): after the begin, then read after every step of those signatures.
    bad = [(b, f, w, " ".join(p)) for b, f, w, p in progress
           if p[1] != "1000" or p[3] != "0" or int(p[5]) > 999 or (w == "wait") != (p[7] != "9999") or not int(p[9]) <= int(p[5])]
    at_wait = {f: sorted(set(int(p[7]) for b, f2, w, p in progress if w == "wait" and f2 == f)) for f in (True, False)}
    check(not bad and all(len(at_wait[f]) == 1 and int(progress[0][3][9]) < at_wait[f][0] < 1000 for f in (True, False)),
          "lsf_dev_sign_progress over each step of those %d signatures: never lower than after the step before, below 1,000 until LSF_OK, 1,000 "
          "at LSF_OK; at LSF_WAIT the same value at every budget (%s at a first signature, %s at a later one): a function of the state"
          % (len(progress), at_wait[True], at_wait[False]) + ("" if not bad else " [%s]" % bad[:3]))

    # Approved after a number of steps drawn here, at a few budgets: the same bytes, and the steps of the model.
    rows = []
    for b in (12, 285, 570) if not args.quick else (285,):
        waiting = want[False].steps if not full else model(seq[False], b, "wait")[0]
        for after_steps in sorted(rnd.sample(range(1, max(waiting, 3)), 2)) if full else [7]:
            wrong, s = one_budget(cli, sv, seq[False], want[False], b, stats, after_steps)
            rows.append((b, after_steps, wrong))
    check(all(not wrong for _, _, wrong in rows), "approved after a number of steps drawn here (budget, steps: %s): the vector's signature, the same "
          "permutations in every phase, each step within its bound%s%s"
          % (", ".join("%d, %d" % (b, n) for b, n, _ in rows), ", the steps of the model" if full else "",
             "".join(" [%d after %d: %s]" % (b, n, "; ".join(w)) for b, n, w in rows if w)))
    # A budget drawn anew for every step, and the approval after a number of steps drawn too.
    for mx in (3, 40, 600, 3000) if not args.quick else (40, 3000):
        for first in (True, False):
            if first:
                fresh()
            when = rnd.choice(["0", "wait", str(rnd.randrange(1, 400))])
            s = Sig(cli.cmd("signr %s %d %d %s" % (sv["m"], rnd.randrange(1, 1 << 31), mx, when)))
            pr = cli.cmd("sprog")
            good = s.ok and s.sig == sv["sig"] and s.perms == want[first].perms and (not stats or s.phases == want[first].phases) and s.trace is not None
            good = good and pr[1] == "1000" and pr[3] == "0" and int(pr[5]) <= 999
            over = [(b, u, p) for b, u, p in s.trace if u > bound(b, p)] if good else []
            check(good and not over and len(s.trace) == s.steps - 1 and sum(u for _, u, _ in s.trace) + 2 == s.units,
                  "a budget drawn for every step from 0 to %s, %s, approved %s: the vector's signature, the same permutations in every phase; "
                  "%s steps (%s before the approval), each within the bound of its own budget; the progress never lower after a step%s"
                  % (f"{mx:,}", "a first signature" if first else "a later signature",
                     {"0": "before the first step", "wait": "at LSF_WAIT"}.get(when, "after %s steps" % when),
                     f"{s.steps - 1:,}" if s.ok else "-", f"{sum(1 for _, _, p in s.trace if not p):,}" if good else "-", "" if not over else " [not: %s]" % over[:3]))

    # budgets, for every signature of the vectors: each key made again, each of its messages in the order of the vectors
    # at each fixed budget and at a budget drawn for every step, approved at LSF_WAIT (a top leaf's first signature
    # or a later one, as it is in the vectors). Not with --quick.
    if not args.quick:
        rows, n = [], 0
        for ki, key in enumerate(v["keys"]):
            cli.cmd("reset")
            g = Kg(cli.cmd("keygen %s %d 0" % (key["seed"], BIG)))
            rows += [] if g.ok and g.pk == key["pk"] else [(ki, -1, 0, "key: %s" % g.err)]
            for si, vec in enumerate(key["sigs"]):
                cli.cmd("snap")
                w1 = Sig(cli.cmd("sign %s %d 0" % (vec["m"], BIG)))
                first_use = w1.ok and tags and w1.writes == 2
                seq_v = substeps(vec["walk"], vec["counters"], first_use) if full else None
                for b in [0] + BUDGETS + [60000]:
                    cli.cmd("restore")
                    cli.cmd("init")
                    wrong, s1 = one_budget(cli, vec, seq_v, w1, b, stats, "wait")
                    n += 1
                    rows += [(ki, si, b, "; ".join(wrong))] if wrong or not w1.ok else []
                cli.cmd("restore")
                cli.cmd("init")
                s1 = Sig(cli.cmd("signr %s %d %d wait" % (vec["m"], rnd.randrange(1, 1 << 31), 1200)))
                n += 1
                if not (s1.ok and s1.sig == vec["sig"] and s1.perms == w1.perms and all(u <= bound(b, p) for b, u, p in s1.trace)):
                    rows.append((ki, si, "drawn", "err %s" % s1.err if not s1.ok else "another signature, or a step beyond its bound"))
        check(not rows, "every signature of the vectors (3 keys made again, 4 messages each, in their order) at the budgets 0, %s and 60,000 and at a "
              "budget drawn for every step (0 .. 1,200), approved at LSF_WAIT: %d signatures, each the vector's bytes, the permutations and "
              "phases of the same signature in one step, every step within its bound%s%s" % (", ".join(f"{b:,}" for b in BUDGETS), n,
                                                                                    ", the steps of the model" if full else "",
                                                                                    "" if not rows else " [%s]" % rows[:3]))
        cli.cmd("reset")
        cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
        cli.cmd("snap")             # key 0 again, nothing signed

    # sweep: every budget, in processes of their own.
    if sweep:
        jobs = max(1, min(args.jobs, sweep))
        firsts = list(range(1, min(sweep, 1000) + 1))
        with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
            res = list(ex.map(lambda j: sweep_worker(args, k, sv, list(range(1 + j, sweep + 1, jobs)), firsts[j::jobs]), range(jobs)))
        bad = sorted(x for r in res for x in r[0])
        done, over = sum(r[1] for r in res), max(r[2] for r in res)
        check(not bad and done == sweep + len(firsts),
              "EVERY budget from 1 to %s (%s signatures: each budget approved at LSF_WAIT under the top leaf's tag, 1 to %s also approved before "
              "the first step as the leaf's first signature): the vector's signature, the same permutations in every phase, no step beyond its "
              "bound%s; the most a step passed its budget, of the steps longer than the verification: %d units (LSF_RUN_OVER is %d)"
              % (f"{sweep:,}", f"{done:,}", f"{len(firsts):,}", ", steps as the model has them" if full else "", over, RUN_OVER))
        for b, first, wrong in bad[:10]:
            check(False, "  budget %d, %s: %s" % (b, "first" if first else "later", wrong))

    # wait, held back, no write: a first signature up to LSF_WAIT, then approved and finished.
    def held_back(vec, budget, name, seed):
        """A signature of vec made up to LSF_WAIT without an approval: what the buffer and the state hold. Neither
        R nor SK.prf (from which R is one permutation away) may be in the state."""
        before = store()
        out = cli.cmd("signb %s %d" % (vec["m"], budget))
        buf = cli.cmd("sigbuf")[1]
        st = state()
        zero = all(not any(bytes.fromhex(buf[2 * a:2 * b])) for a, b in HELD)
        rest = buf[2 * HELD[0][1]:2 * HELD[1][0]] == vec["sig"][2 * HELD[0][1]:2 * HELD[1][0]]
        nowhere = cli.cmd("ramfind " + vec["R"]) == ["ramfind", "0"] and cli.cmd("ramfind " + prf_of(seed).hex()) == ["ramfind", "0"]
        check(out[:2] == ["signb", str(WAIT)] and int(out[7]) == 0 and store() == before and st["phase"] == PH_R_OPEN and st["approved"] == 0
              and st["readable"] == 0 and st["op"] == OP_SIGN and zero and rest and nowhere,
              "%s, steps of %s without an approval: they end in LSF_WAIT (%s steps), no signature can be read, nothing was written to the store; "
              "the buffer's bytes 0 to 17 (the randomizer) and 4,674 to 5,645 (the top layer's one-time signature and path) are zero, "
              "bytes 18 to 4,673 are the vector's, and neither the randomizer nor SK.prf is anywhere in the signer's state"
              % (name, f"{budget:,}", f"{int(out[3]) - 1:,}" if out[0] == "signb" else "-"))
        return int(out[5]) if out[0] == "signb" else 0, before

    fresh()
    waited, before = held_back(sv, 600, "the vector's message, its top leaf's first signature", k["seed"])
    r, st = step(600, 3)
    s1 = Sig(cli.cmd("finish 600"))
    check(r == WAIT and st["perms"] == waited and s1.err == WAIT and state()["readable"] == 0 and store() == before,
          "  more steps: LSF_WAIT again, no permutation, nothing written, no signature")
    found0 = cli.cmd("ramfind " + sv["R"])
    check(cli.cmd("approve") == ["approve", "0"] and state()["approved"] == 1 and store() == before and found0 == ["ramfind", "0"],
          "  the approval (the token and the message): accepted; it computes nothing and writes nothing")
    r, st = step(600, 1 << 20, PH_VERIFY)
    check(r == 1 and st["phase"] == PH_VERIFY and st["writes"] == 0 and store() == before and cli.cmd("ramfind " + sv["R"]) == ["ramfind", "1"],
          "  then up to the last sub-step: still nothing written (the randomizer is in the buffer now)")
    s = Sig(cli.cmd("finish 600"))
    check(s.ok and s.sig == sv["sig"] and s.writes == (2 if tags else 1) and s.perms == want[True].perms and store() != before and state()["readable"] == 1
          and (not full or s.perms - waited == sv["walk"] + 1389),
          "  the last sub-step (the verification and the records): the vector's signature, %d writes; %s permutations after the approval"
          % (s.writes if s.ok else 0, f"{s.perms - waited:,}" if s.ok else "-"))
    # The control of `ramfind`: the walk's randomizer is in the state while the walk goes on.
    fresh()
    cli.cmd("sbegin " + sv["m"])
    check(cli.cmd("ramfind " + sv["R0"]) == ["ramfind", "1"] and (sv["walk"] == 0 or cli.cmd("ramfind " + sv["R"]) == ["ramfind", "0"]),
          "  (the search finds a randomizer that is there: the base of the walk, right after the begin)")

    # approval timing at one budget, in the harness's own steps: before the first step, and in the middle.
    for name, steps_before in (("before the first step", 0), ("after 40 steps of 600", 40)):
        fresh()
        cli.cmd("sbegin " + sv["m"])
        if steps_before:
            step(600, steps_before)
        ok = cli.cmd("approve") == ["approve", "0"]
        s = Sig(cli.cmd("finish 600"))
        check(ok and s.ok and s.sig == sv["sig"] and s.perms == want[True].perms, "approved %s: no LSF_WAIT, the vector's signature, the same permutations" % name)

    # abort: in every phase. A first signature each time: after the abort its top leaf's record is still empty.
    def to_phase(phase, budget, approve):
        """A signature of the vector's message brought to `phase` (the phase R_OPEN without an approval: LSF_WAIT)."""
        cli.cmd("sbegin " + sv["m"])
        if approve == "first":
            cli.cmd("approve")
        r, st = step(budget, 1 << 20, phase)
        if approve == "at wait":
            cli.cmd("approve")
        return r, st

    places = [("in the walk", PH_GRIND, 7, None, 3), ("in the middle of a FORS tree", PH_FORS, 300, None, 2),
              ("in the middle of a FORS tree of the second computation", PH_FORS2, 300, None, 2),
              ("in a counter search", PH_COUNTER, 100, None, 1), ("in a counter search's second run", PH_RECHECK, 100, None, 1),
              ("in a lower tree", PH_TREE, 600, None, 3), ("in a lower tree's second build", PH_TREE2, 600, None, 3),
              ("at LSF_WAIT", PH_R_OPEN, 600, None, 2), ("at LSF_WAIT, approved", PH_R_OPEN, 600, "at wait", 0),
              ("in the walk run again", PH_R_OPEN, 600, "at wait", 3), ("before the top one-time key", PH_TOP, 1, "first", 0),
              ("before the verification", PH_VERIFY, 600, "first", 0)]
    # (a build without a countermeasure does not have its phase)
    there = {PH_FORS2: cm[3] == "1", PH_RECHECK: cm[4] == "1", PH_TREE2: cm[1] == "1" or cm[2] == "1"}
    places = [p for p in places if there.get(p[1], True) and (cm[5] == "1" or p[0] != "in the walk run again")]
    if args.quick:
        places = [p for p in places if p[1] not in (PH_GRIND, PH_COUNTER, PH_RECHECK, PH_TREE, PH_TREE2, PH_TOP)]
    for name, phase, budget, approve, more in places:
        fresh()
        before, c0 = store(), count()
        r, st = to_phase(phase, budget, approve)
        if more:
            r, st = step(1 if phase == PH_R_OPEN and approve else budget, more)
        ready = st["phase"] == phase and (r == 1 or (phase == PH_R_OPEN and r == WAIT))
        mid = state()
        out = cli.cmd("abort")
        z, after = opzero(), state()
        s = Sig(cli.cmd("sign %s 600 0 wait" % sv["m"]))
        check(ready and out == ["ok"] and z and after["fszero"] == 1 and after["readable"] == 0 and (phase not in (PH_FORS, PH_FORS2) or mid["on"] == 1)
              and (name != "in the walk run again" or mid["walk2"] == 1) and s.ok and s.sig == sv["sig"] and s.perms == want[True].perms
              and s.writes == want[True].writes and s.count == c0 + 1,
              "abort %s: the buffer, the operation state and the approval word are zero, no operation, nothing written; the same message then "
              "signs to the vector, as its top leaf's first signature" % name)
        if phase == PH_R_OPEN and approve is None:
            check(s.ok and store()[1] == before[1] + s.writes, "  (the store: only the writes of that signature)")
    # A released signature, a key generation, nothing at all.
    out, st = cli.cmd("abort"), state()
    check(out == ["ok"] and opzero() and st["readable"] == 0, "abort with a released signature: it is wiped, with the approval word and the check bits")
    out = cli.cmd("abort")
    check(out == ["ok"] and opzero() and count() == 1 and cli.cmd("pubkey") == ["pk", k["pk"]], "abort when nothing runs: nothing changes (the key, the counter)")
    s = Sig(cli.cmd("sign %s 600 0 wait" % sv["m"]))
    check(s.ok and s.sig == sv["sig"] and s.count == 2, "  and the message signs again: the same bytes")
    if not args.quick:
        cli.cmd("reset")
        r0 = cli.cmd("kgbegin " + k["seed"])
        r1 = cli.cmd("kgstep 40000")
        before = store()
        out, z = cli.cmd("abort"), opzero()
        r2 = cli.cmd("kgstep 40000")
        same = store() == before
        st = cli.cmd("init")
        r3 = [cli.cmd("kgresume"), cli.cmd("kgstep %d" % BIG)]
        check(r0 == ["kgbegin", "1"] and r1[:2] == ["kgstep", "1"] and out == ["ok"] and z and same and r2[:2] == ["kgstep", str(SEQUENCE)]
              and st[2] == "1" and int(st[10]) >= 2 and r3[0] == ["kgresume", "1"] and r3[1][:2] == ["kgstep", "0"] and cli.cmd("pubkey") == ["pk", k["pk"]],
              "abort during a key generation (%s pages done): its page buffer and the seed are wiped, nothing written, no step until it is "
              "resumed with the seed; the store read again, it resumes at that page and gives the vector's key" % st[10])
        cli.cmd("snap")
    # lsf_dev_wipe: all of the signer's state.
    fresh()
    to_phase(PH_FORS, 300, None)
    step(300, 9)
    out = cli.cmd("wipe")
    zero = [cli.cmd("ramfind " + x) for x in (k["seed"], k["P"], k["prf"], k["root"]) if any(bytes.fromhex(x))]    # (the seed of key 0 is zeros)
    st = state()
    check(out == ["ok"] and opzero() and len(zero) >= 3 and all(z == ["ramfind", "0"] for z in zero) and cli.cmd("pubkey") == ["err", "nokey"]
          and cli.cmd("sbegin " + sv["m"]) == ["sbegin", "-1"] and st["fszero"] == 1,
          "lsf_dev_wipe in the middle of a signature: the operation is wiped, and P, SK.prf and the root are nowhere in the state (nor the seed, "
          "searched for when it is not all zeros, as key 0's is); no key until the store is read again")
    check(cli.cmd("init")[2] == "2" and Sig(cli.cmd("sign %s 600 0" % sv["m"])).sig == sv["sig"], "  read again: the key, and the vector's signature")
    # lsf_dev_keygen_begin over a signature in progress: the signature's state goes, the carried state of its FORS tree
    # (which lies beyond the page buffer that key generation uses) and the approval with it.
    fresh()
    to_phase(PH_FORS, 300, "first")
    step(300, 3)
    mid = state()
    out = cli.cmd("kgbegin " + k["seed"])
    st = state()
    buf = cli.cmd("sigbuf")[1]
    check(mid["phase"] == PH_FORS and mid["on"] == 1 and mid["fszero"] == 0 and mid["approved"] == 1 and out == ["kgbegin", "1"]
          and st["fszero"] == 1 and st["on"] == 0 and st["approved"] == 0 and st["checks"] == 0 and st["readable"] == 0 and not any(bytes.fromhex(buf)),
          "lsf_dev_keygen_begin over a signature approved and stopped inside a FORS tree: the buffer, the carried state of the tree's secrets "
          "call, the approval word and the check bits are wiped")
    cli.cmd("abort")

    # gate: the approval and the check bits disturbed, one at a time.
    def disturbed(name, phase, approve, flips, expect, at_once, more=0, now=False):
        """A first signature brought to `phase`, one thing flipped (`flip`, or `setw` given whole), then
        finished: nothing may be released and nothing written. expect: the answer of the steps that follow;
        at_once: refused before any permutation; now: refused by the first step after the flip (the signature is
        not finished: a signer that went on would go on for ever). A step that does not answer within 60 s, or a
        finish within 600 s, is a FAIL."""
        fresh()
        before, c0 = store(), count()
        r, st = to_phase(phase, 600, approve)
        if more:
            r, st = step(1, more)
        ready = st["phase"] == phase and r in (1, WAIT)
        perms = st["perms"]
        for f in flips:
            cli.cmd(f if f.startswith("setw ") else "flip " + f)
        r, st = step(600, 1, timeout=60)
        s = Sig(cli.cmd("finish 600", 600)) if r in (1, WAIT) and not now else None
        err = r if s is None else s.err if not s.ok else 0
        good = ready and err == expect and (s is None or not s.ok) and (not at_once or st["perms"] == perms)
        after = state()
        check(good and after["readable"] == 0 and store() == before and count() == c0 and (expect == WAIT or (opzero() and after["fszero"] == 1)),
              "%s: %s, no signature can be read, nothing written%s"
              % (name, "LSF_WAIT for good" if expect == WAIT else "refused (FAULT)%s" % (" before any permutation" if at_once else ""),
                 "" if expect == WAIT else ", everything wiped"))

    disturbed("at LSF_WAIT, approved, one bit of the approval word flipped (the approval bit says it was given)", PH_R_OPEN, "at wait",
              ["approved 3"], FAULT, True)
    disturbed("at LSF_WAIT, not approved, one bit of the approval word set", PH_R_OPEN, None, ["approved 28"], WAIT, True)
    disturbed("at LSF_WAIT, not approved, the approval bit set in the check bits and cleared in their complement (the word is not there)",
              PH_R_OPEN, None, ["ckboth %d" % CK_APPROVED], FAULT, True)
    disturbed("at LSF_WAIT, not approved, the approval bit set in the check bits only", PH_R_OPEN, None, ["checks %d" % CK_APPROVED], FAULT, True)
    disturbed("at LSF_WAIT, approved, one bit of the counter in RAM flipped (not of its complement: the record would be another)",
              PH_R_OPEN, "at wait", ["count 0"], FAULT, False)
    disturbed("in a lower tree, the tree-hash state's stack pointer disturbed (bit 4): the leaf is not taken", PH_TREE, None, ["sp 4"], FAULT,
              False, now=True)
    if cm[4] == "1":
        disturbed("in a counter search's second run, its counter at 0xFFFFFFFF and the second run's at 0 (nothing left to try)", PH_RECHECK, None,
                  ["setw counter 0xFFFFFFFF", "setw counter2 0"], FAULT, True, now=True)
    disturbed("at LSF_WAIT, approved, the approval bit cleared in the check bits (their complement no longer agrees)", PH_R_OPEN, "at wait",
              ["checks %d" % CK_APPROVED], FAULT, True)
    disturbed("at LSF_WAIT, approved, the approval bit taken out of the check bits and of their complement (they agree: only the release gate "
              "asks for it)", PH_R_OPEN, "at wait", ["ckboth %d" % CK_APPROVED], FAULT, False)
    if full:
        disturbed("at LSF_WAIT, approved, the bit of the FORS check cleared in the check bits", PH_R_OPEN, "at wait", ["checks %d" % CK_FORS], FAULT, True)
        disturbed("at LSF_WAIT, approved, a bit of the complement flipped", PH_R_OPEN, "at wait", ["checks_n 4"], FAULT, True)
        disturbed("at LSF_WAIT, approved, a check bit that nothing set (the cached leaf's) set in the check bits", PH_R_OPEN, "at wait", ["checks 6"], FAULT, True)
        disturbed("at LSF_WAIT, approved, the bit of the FORS check taken out of both encodings", PH_R_OPEN, "at wait", ["ckboth %d" % CK_FORS], FAULT, True)
        disturbed("in the walk run again, one bit of the approval word flipped", PH_R_OPEN, "at wait", ["approved 0"], FAULT, True, more=3)
        disturbed("before the top one-time key, the bit of the FORS check taken out of both encodings (only the release gate is left to ask "
                  "for it)", PH_TOP, "first", ["ckboth %d" % CK_FORS], FAULT, False)
        # The release gate asks for each of its bits (lsf_dev.c, CHECKS_ALWAYS): each taken out of both encodings, alone, where only
        # the gate is left to ask for it.
        for name, bit, phase in (("the bottom tree's check", 1, PH_TOP), ("the middle tree's check (a first signature)", 2, PH_TOP),
                                 ("the counter check of layer 0", 3, PH_TOP), ("the counter check of layer 1", 4, PH_TOP),
                                 ("the counter check of the top layer", 5, PH_TOP), ("the cached leaf's check", 6, PH_VERIFY),
                                 ("the check of the walk run again", CK_WALK, PH_VERIFY)):
            disturbed("before the %s, %s (bit %d) taken out of both encodings: the release gate" % ("top one-time key" if phase == PH_TOP else
                      "verification", name, bit), phase, "first", ["ckboth %d" % bit], FAULT, False)
    disturbed("before the top one-time key, one bit of the approval word flipped", PH_TOP, "first", ["approved 17"], FAULT, True)
    disturbed("before the verification, one bit of the approval word flipped", PH_VERIFY, "first", ["approved 30"], FAULT, True)
    disturbed("before the verification, a bit of the check bits' complement flipped (the release gate)", PH_VERIFY, "first", ["checks_n 1"], FAULT, False)
    disturbed("before the verification, the approval bit taken out of both encodings (the release gate)", PH_VERIFY, "first",
              ["ckboth %d" % CK_APPROVED], FAULT, False)
    # After LSF_OK: the signature can be read only with the approval word, the approval bit and the bit of the
    # counter's read-back, in check bits that agree with their complement.
    fresh()
    s = Sig(cli.cmd("sign %s 600 0 wait" % sv["m"]))
    st = state()
    rows = []
    for f in ("approved 0", "approved 31", "ckboth %d" % CK_COUNTED, "ckboth %d" % CK_APPROVED, "checks %d" % CK_COUNTED, "checks_n 12"):
        cli.cmd("flip " + f)
        rows.append(state()["readable"])
        cli.cmd("flip " + f)
        rows.append(1 - state()["readable"])
    check(s.ok and st["readable"] == 1 and st["op"] == OP_SIG_READY and st["approved"] == 1 and not any(rows),
          "after LSF_OK the signature can be read; with one bit of the approval word flipped, the bit of the counter's read-back or the approval "
          "bit taken out, or the check bits and their complement in disagreement, it cannot (each put back: it can again)")
    found = [cli.cmd("ramfind " + x)[1] for x in (sv["m"], sv["sig"][:2 * ref.N], sv["sig"][2 * 5322:2 * 5386])]
    check(st["wzero"] == 1 and st["checks"] & (1 << CK_COUNTED | 1 << CK_APPROVED | 1 << CK_WALK) == (1 << CK_COUNTED | 1 << CK_APPROVED | (1 << CK_WALK if cm[5] == "1" else 0))
          and st["ckok"] == 1 and found == ["0", "1", "1"],
          "  the working values of the operation are wiped with LSF_OK (the message, the counts, the roots, the tag copy, the tree-hash state): "
          "only the check bits and their complement are left of them; the signature stays in its buffer")
    check(cli.cmd("approve") == ["approve", str(SEQUENCE)] and state()["readable"] == 1 and cli.cmd("sigbuf")[1] == sv["sig"],
          "  an approval when the signature is released: LSF_ERR_SEQUENCE, nothing changed")

    # approve: another token, another message, no signature in progress.
    m = bytes.fromhex(sv["m"])
    others = [("the word of a rejection (every bit of the token inverted)", "0x%08x" % (TOKEN ^ 0xFFFFFFFF), None),
              ("the token with one bit flipped", "0x%08x" % (TOKEN ^ (1 << 9)), None), ("the token 0", "0", None),
              ("the engine's own approval word as the token", "0x%08x" % APPROVED, None),
              ("the token, and a message that differs in its first bit", "0x%08x" % TOKEN, bytes([m[0] ^ 0x80]) + m[1:]),
              ("the token, and a message that differs in its last bit", "0x%08x" % TOKEN, m[:-1] + bytes([m[-1] ^ 1]))]
    for i, (name, token, other) in enumerate(others if not args.quick else others[:2] + others[5:]):
        fresh()
        before, c0 = store(), count()
        if i % 2:
            cli.cmd("sbegin " + sv["m"])
            step(600, 20)                               # in the middle of the FORS trees
        else:
            cli.cmd("signb %s 600" % sv["m"])           # at LSF_WAIT
        out = cli.cmd("approve %s%s" % (token, "" if other is None else " " + other.hex()))
        z, st = opzero(), state()
        r, _ = step(600, 1)
        check(out == ["approve", str(FAULT)] and z and st["fszero"] == 1 and st["approved"] == 0 and r == SEQUENCE and store() == before and count() == c0,
              "lsf_dev_sign_approve with %s, %s: refused (FAULT), everything of the operation wiped, nothing written"
              % (name, "in the middle of the FORS trees" if i % 2 else "at LSF_WAIT"))
    fresh()
    out0 = cli.cmd("approve")
    cli.cmd("sbegin " + sv["m"])
    cli.cmd("abort")
    out1 = cli.cmd("approve")
    check(out0 == ["approve", str(SEQUENCE)] and out1 == ["approve", str(SEQUENCE)] and opzero() and state()["approved"] == 0,
          "lsf_dev_sign_approve with no signature in progress (before any, after an abort): LSF_ERR_SEQUENCE, nothing changed")
    cli.cmd("sbegin " + sv["m"])
    out = [cli.cmd("approve"), cli.cmd("approve")]
    s = Sig(cli.cmd("finish 600"))
    check(out == [["approve", "0"]] * 2 and s.ok and s.sig == sv["sig"] and s.perms == want[True].perms,
          "the right token and message, given twice: accepted twice; the vector's signature")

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
    cli.cmd("approve")
    s = Sig(cli.cmd("finish 300"))
    check(s.ok and s.sig == sv["sig"] and state()["fszero"] == 1, "  that signature finished in steps of 300: the vector's; the state is zero after it")

    # One bit of it flipped in a tree of the first, then of the second computation; then its counters and the
    # tree-hash state's, which the signer tests at the head of every run.
    for name, phase, tree, what, at_once in (("first", PH_FORS, 0, "fors 0", False), ("first", PH_FORS, 9, "fors 777", False),
                                             ("second", PH_FORS2, 0, "fors 1599", False), ("second", PH_FORS2, 15, "fors 64", False),
                                             ("first", PH_FORS, 3, "left 0", True), ("first", PH_FORS, 3, "left 4", True),
                                             ("second", PH_FORS2, 3, "pos 0", True), ("second", PH_FORS2, 3, "next 0", True),
                                             ("first", PH_FORS, 3, "next 10", True), ("second", PH_FORS2, 3, "height 0", True)):
        if cm[3] != "1" and (phase == PH_FORS2 or not at_once):
            continue                                # a build without the second FORS computation: nothing compares a FORS key
        fresh()
        before, c0 = store(), count()
        cli.cmd("sbegin " + sv["m"])
        cli.cmd("approve")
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
        check(good and after["fszero"] == 1 and after["op"] == 0 and store() == before and count() == c0,
              "%s (bit %s) disturbed in tree %d of the %s FORS computation: refused (FAULT)%s, nothing released, nothing written, the state wiped"
              % ("the carried SHAKE256 state" if what.startswith("fors") else "its counter `%s`" % what.split()[0] if what[0] in "lp" else
                 "the tree-hash state's `%s`" % what.split()[0], what.split()[1], tree, name, " at the next step, before any permutation" if at_once else ""))
    s = Sig(cli.cmd("sign %s %d 0" % (sv["m"], 137)))
    check(s.ok and s.sig == sv["sig"] and s.perms == want[True].perms, "  the same message then signs: the vector's signature")

    # seed: the seed comes with each operation and is kept nowhere else; SK.prf is never in the state (lsf_dev.h,
    # THE SEED). With vector key 1: key 0's seed is all zeros, which a search could not tell from zeroed bytes.
    k1 = v["keys"][1]
    seed1, prf1, m1 = k1["seed"], prf_of(k1["seed"]).hex(), k1["sigs"][0]["m"]
    other = "%02x%s" % (int(seed1[:2], 16) ^ 1, seed1[2:])          # one bit of the seed flipped
    kept = build[8] == "1"                                          # LSF_SEED_STORED
    mode = build[10]                                                # the header's mode byte: 'T', 'D' or 'S'

    def ram(x):
        return cli.cmd("ramfind " + x) == ["ramfind", "1"]

    def in_store(x):
        return cli.cmd("storefind " + x) == ["storefind", "1"]

    seed_fields = ((20, 52), (PAGE + 20, PAGE + 52))                # the seed field of each header slot

    def windows(x, allowed=()):
        """The offsets in the store where an 8-byte window of x is, outside the `allowed` ranges."""
        img, x, found = dump(cli), bytes.fromhex(x), []
        for i in range(len(x) - 7):
            at = img.find(x[i:i + 8])
            while at >= 0:
                if not any(a <= at and at + 8 <= e for a, e in allowed):
                    found.append(at)
                at = img.find(x[i:i + 8], at + 1)
        return found

    cli.cmd("reset")
    cli.cmd("init")
    no_header = cli.cmd("seedcheck " + seed1)
    out = cli.cmd("keygen %s %d 0" % (seed1, BIG))
    hdr = [bytes.fromhex(cli.cmd("peek %d 272" % off)[1]) for off in (0, 512)]
    check(no_header[:2] == ["seedcheck", "-1"] and out[1] == k1["pk"] and opzero() and not ram(seed1) and not ram(prf1)
          and all(h[5] == ord(mode) and h[20:52] == (bytes.fromhex(seed1) if kept else bytes(32)) and not any(h[70:102]) for h in hdr)
          and not windows(prf1) and not windows(seed1, seed_fields if kept else ()) and in_store(seed1) == kept,
          "vector key 1 made (lsf_dev_seed_check before: no header, LSF_ERR_NO_KEY): neither its seed nor SK.prf is in the state afterwards; both "
          "headers of mode '%s' (the build's), their seed field %s, the field that held SK.prf until format version 3 zero; no 8 bytes of SK.prf "
          "anywhere in the store, of the seed %s" % (mode, "the seed" if kept else "zero", "only in the headers' seed fields" if kept else "nowhere either"))
    st = cli.cmd("init")
    c_right, c_other = cli.cmd("seedcheck " + seed1), cli.cmd("seedcheck " + other)
    stored = cli.cmd("storedseed")
    check(st[2] == "2" and c_right == ["seedcheck", "0", "perms", "1"] and c_other == ["seedcheck", "-7", "perms", "1"] and opzero() and not ram(seed1)
          and stored == ["storedseed", "1" if kept else "0", seed1 if kept else "00" * 32],
          "the store read again: no secret loaded; lsf_dev_seed_check: the key's seed LSF_OK, the seed with one bit flipped LSF_ERR_SEED, 1 "
          "permutation each, nothing kept; lsf_dev_stored_seed: %s" % ("the seed of the header" if kept else "false and zeros (this build keeps none)"))
    before = store()
    r_other = cli.cmd("sbegin %s %s" % (m1, other))
    z = opzero()
    r_right = cli.cmd("sbegin %s %s" % (m1, seed1))
    seen = [ram(seed1), not ram(prf1)]
    r, st1 = step(300, 9)                                           # in the FORS trees
    r_other2 = cli.cmd("sbegin %s %s" % (m1, other))
    st2 = state()
    seen += [not ram(prf1)]
    r, st3 = step(600, 1 << 20)                                     # to LSF_WAIT
    seen += [r == WAIT, ram(seed1), not ram(prf1)]
    cli.cmd("approve")
    r, st4 = step(1, 2)                                             # R_OPEN: the derivation again, a digest of the walk
    seen += [st4["walk2"] == 1 or cm[5] != "1", not ram(prf1)]          # (a build without the walk run again has no second walk)
    s = Sig(cli.cmd("finish 600"))
    check(r_other == ["sbegin", "-7"] and z and r_right == ["sbegin", "1"] and r_other2 == ["sbegin", "-7"] and st2["phase"] == st1["phase"]
          and st2["next"] == st1["next"] and st2["on"] == 1 and all(seen) and s.ok and s.sig == k1["sigs"][0]["sig"] and not ram(seed1)
          and not ram(prf1) and store() != before,
          "lsf_dev_sign_begin with the seed one bit off: LSF_ERR_SEED, nothing begun; with the key's seed: begun, and the seed is in the state "
          "for the operation; a begin with the wrong seed in the middle of it: LSF_ERR_SEED, the signature in progress goes on untouched; SK.prf "
          "is nowhere in the state after the begin, in the FORS trees, at LSF_WAIT and in the walk run again; approved and finished: the "
          "vector's signature, and the seed is wiped with LSF_OK")
    ways = []
    for name, end in (("lsf_dev_abort", lambda: cli.cmd("abort")), ("a refused approval", lambda: cli.cmd("approve 0")),
                      ("an error (the carried state of a FORS tree disturbed)", lambda: (cli.cmd("flip left 0"), step(600, 1)))):
        cli.cmd("sbegin %s" % m1)
        step(300, 4)
        was = ram(seed1)
        end()
        ways.append((name, was and opzero() and not ram(seed1)))
    check(all(w for _, w in ways), "the seed is wiped from the state by %s" % ", ".join(n for n, _ in ways))
    r0 = cli.cmd("kgbegin " + seed1)
    r1 = cli.cmd("kgstep 20000")
    was = ram(seed1)
    cli.cmd("abort")
    gone = opzero() and not ram(seed1)
    r2 = [cli.cmd("kgstep 20000"), cli.cmd("kgresume " + other), cli.cmd("kgresume " + seed1), cli.cmd("kgstep %d" % BIG)]
    check(r0 == ["kgbegin", "1"] and r1[:2] == ["kgstep", "1"] and was and gone and r2[0][:2] == ["kgstep", str(SEQUENCE)] and r2[1] == ["kgresume", "-7"]
          and r2[2] == ["kgresume", "1"] and r2[3][:2] == ["kgstep", "0"] and cli.cmd("pubkey") == ["pk", k1["pk"]] and opzero() and not ram(seed1)
          and not ram(prf1) and not windows(prf1) and not windows(seed1, seed_fields if kept else ()) and in_store(seed1) == kept,
          "a key generation of key 1, aborted after a page: the seed wiped; resumed (lsf_dev_keygen_resume) with the seed one bit off: "
          "LSF_ERR_SEED, with the key's: it ends with key 1, and the seed is wiped with LSF_OK; no 8 bytes of SK.prf %sin the store"
          % ("" if kept else "or of the seed "))
    # LSF_ERR_SEQUENCE from a step whose operation is disturbed (op, key_status): the operation is wiped, its seed with it.
    rows = []
    for name, flip in (("op made LSF_OP_NONE", "op 1"), ("op made LSF_OP_SIG_READY", "op 0")):
        cli.cmd("sbegin %s" % m1)
        step(300, 4)
        was = ram(seed1) and state()["on"] == 1
        cli.cmd("flip " + flip)
        r, _ = step(300, 1)
        rows.append((name, was and r == SEQUENCE and opzero() and not ram(seed1) and state()["fszero"] == 1 and state()["readable"] == 0))
    cli.cmd("kgbegin " + seed1)
    cli.cmd("kgstep 20000")
    was = ram(seed1)
    cli.cmd("flip status 0")                                        # LSF_KEY_KEYGEN made LSF_KEY_NONE
    out = cli.cmd("kgstep 20000")
    rows.append(("a key generation's key_status disturbed", was and out[:2] == ["kgstep", str(SEQUENCE)] and not ram(seed1) and cli.cmd("opzero")[1] == "1"))
    st = cli.cmd("init")
    res = [cli.cmd("kgresume " + seed1), cli.cmd("kgstep %d" % BIG)[:2]]
    check(all(w for _, w in rows) and st[2] == "1" and res == [["kgresume", "1"], ["kgstep", "0"]] and cli.cmd("pubkey") == ["pk", k1["pk"]],
          "LSF_ERR_SEQUENCE from a step of an operation in progress whose state says another (%s): the operation is wiped, its seed "
          "and the carried state of its FORS tree with it; the key generation then resumes from the store to key 1"
          % ", ".join(n for n, _ in rows) + ("" if all(w for _, w in rows) else " [%s]" % [n for n, w in rows if not w]))
    # A begin given pointers into the signer's own state (the message and the seed of the operation in progress): it
    # copies them before it wipes, and the new operation has them.
    cli.cmd("sbegin %s" % m1)
    step(300, 4)
    out = cli.cmd("sbegin self")
    ok = cli.cmd("approve 0x%08x %s" % (TOKEN, m1)) == ["approve", "0"]
    s = Sig(cli.cmd("finish 600"))
    cli.cmd("kgbegin " + seed1)
    cli.cmd("kgstep 20000")
    out2 = cli.cmd("kgbegin self")
    g = cli.cmd("kgstep %d" % BIG)
    check(out == ["sbegin", "1"] and ok and s.ok and s.sig == k1["sigs"][0]["sig"] and out2 == ["kgbegin", "1"] and g[:2] == ["kgstep", "0"]
          and cli.cmd("pubkey") == ["pk", k1["pk"]],
          "lsf_dev_sign_begin given the message and the seed of the signature in progress as pointers into the signer's state: the new "
          "signature has them (the approval of that message accepted, the vector's signature); lsf_dev_keygen_begin likewise: key 1")
    # The stack below the signer's calls (lsf_stack_scrub at the end of every call): right after each step, none of the
    # walk's randomizers (8 bytes of each: R0, R0 + 1, ...; the last 8 bytes of R) and none of the first secrets of FORS
    # tree 0 (8 bytes each) is there. In steps of 1 through the walk and the walk run again, of 137 through the FORS
    # trees. The control: bytes left on that stack by the harness itself are found.
    v1 = k1["sigs"][0]
    r0 = int(v1["R0"], 16)
    walk_pats = [((r0 + i) % (1 << 144)).to_bytes(ref.N, "big")[:8].hex() for i in range(min(v1["walk"] + 1, 63))] + [v1["R"][20:]]
    index, _ = ref.digest(bytes.fromhex(v1["R"]), bytes.fromhex(k1["P"]), bytes.fromhex(k1["root"]), bytes.fromhex(v1["m"]))
    ftree, fleaf = ref.position(index, 0)
    fors_pats = [x[:8].hex() for x in ref.secrets(bytes.fromhex(k1["P"]), bytes.fromhex(seed1), 64, ref.adrs(0, ftree, ref.FORS_PRF, fleaf, 0, 0))]
    if build[12] == "1":
        # AddressSanitizer's frames are larger than the device's, and lsf_stack_scrub zeroes the 3,072 bytes that the
        # device's need (12.1): a randomizer is left about 3.8 KB below the calls there. Not this build's to show.
        print("      the stack below the signer's calls: not searched in a build with AddressSanitizer (its frames are larger "
              "than the 3,072 bytes the scrub covers; the other builds search it)")
    else:
        cli.cmd("stackpat " + walk_pats[0])
        cli.cmd("stackplant " + walk_pats[0])
        control = cli.cmd("stackhits")
        hits = []
        cli.cmd("stackpat " + " ".join(walk_pats))
        cli.cmd("sbegin %s" % m1)
        step(1, 1 << 20, PH_FORS)
        hits.append(cli.cmd("stackhits"))
        cli.cmd("stackpat " + " ".join(fors_pats))
        step(137, 20)                                                   # FORS tree 0 (2,183 permutations), and into tree 1
        hits.append(cli.cmd("stackhits"))
        cli.cmd("stackpat " + " ".join(walk_pats))
        step(600, 1 << 20)
        cli.cmd("approve")
        step(1, 1 << 20, PH_TOP)
        hits.append(cli.cmd("stackhits"))
        cli.cmd("stackpat")
        s = Sig(cli.cmd("finish 600"))
        check(control == ["stackhits", "1", "calls", "1"] and all(h[1] == "0" and int(h[3]) > 2 for h in hits) and s.ok and s.sig == v1["sig"],
              "the stack below the signer's calls, searched right after each step (%s steps): no 8 bytes of a randomizer of the walk, in the "
              "walk and in the walk run again, nor of the first 64 secrets of FORS tree 0 in the FORS trees (the control: bytes the harness "
              "leaves there are found)" % "+".join(h[3] for h in hits) + ("" if all(h[1] == "0" for h in hits) and control[1:2] == ["1"] else
                                                                           " [control %s, hits %s]" % (control, hits)))
    cli.cmd("seed " + k["seed"])                                    # the host seed, for a build that keeps none: key 0 again

    # held back, for every signature of the vectors: each key's four messages (the first two are first signatures
    # of their top leaves), in steps of another budget each.
    for ki, key in enumerate(v["keys"] if not args.quick else v["keys"][:1]):
        if args.quick:
            fresh()             # key 0 as it was made, nothing signed
        else:
            cli.cmd("reset")
            out = cli.cmd("keygen %s %d 0" % (key["seed"], BIG))
        for si, vec in enumerate(key["sigs"]):
            budget = (285, 570, 1700, 60000)[si]
            held_back(vec, budget, "key %d, signature %d of the vectors" % (ki, si), key["seed"])
            ok = cli.cmd("approve") == ["approve", "0"]
            s = Sig(cli.cmd("finish %d" % budget))
            check(ok and s.ok and s.sig == vec["sig"] and s.count == si + 1, "  approved and finished: the vector's signature; counter %d" % (si + 1))
    # long walk: a walk far longer than the budgets (4,450 digests). The bound on a run of the walk is what the
    # signatures above cannot show: their walk is shorter than a one-time key.
    lw = v["long_walk"]
    out = cli.cmd("keygen %s %d 0" % (lw["seed"], BIG))
    seq_lw = substeps(lw["walk"], lw["counters"], False) if full else None
    held_back(lw, 4096, "the vector long_walk", lw["seed"])
    cli.cmd("abort")
    w = [Sig(cli.cmd("sign %s %d 0" % (lw["m"], BIG))) for _ in range(2)][1]
    check(out[1] == lw["pk"] and w.ok and w.sig == lw["sig"], "the vector long_walk (a walk of %s digests, twice), in one step" % f"{lw['attempts']:,}")
    for b in [1, 12, 285, 500, 1700, 4096, 4097]:
        wrong, s = one_budget(cli, lw, seq_lw, w, b, stats, "wait")
        check(not wrong, "long_walk at budget %s, approved at LSF_WAIT: the vector's signature, the same permutations; %s steps, at most %s units "
              "before the approval (the bound: %d) and %s after it (%d)%s"
              % (f"{b:,}", f"{s.steps - 1:,}" if s.ok else "-", s.pre if s.ok else "-", bound(b, False), s.post if s.ok else "-", bound(b, True),
                 "" if not wrong else " [" + "; ".join(wrong) + "]"))
    # Key generation: its slices, power cuts, a lost counter.
    keygen_rows(cli, args, rnd, v, tags)
    cli.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
