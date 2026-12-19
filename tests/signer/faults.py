#!/usr/bin/env python3
"""Fault injection against the signer's countermeasures (lean-sphincs commit 898685d, standard profile;
ledger-app/src/crypto/lsf_dev.h, LSF_CM_*), through lsf_cli built with the test-only injector
(-DLSF_FAULT_HOOK=1).

Default build (every countermeasure): each injected fault is refused, nothing is released, the counter
does not advance, no tag is written, and the same message then signs normally; the tag records survive
a power cut between the tag write and the counter write, refuse when damaged or erased, stay with
the stored key while a new key generation has only begun, and stay when the key's READY header is lost
and its key generation is resumed (also when the only trace of a signature is a tag). The faults:

  - a wrong leaf in FORS tree 0, in the bottom tree and in the middle tree (each in its first and in its second
    computation), the least counter of each layer skipped;
  - the squeeze of a SHAKE256 call that gives secrets, disturbed (one bit of the sponge's state: the call's
    first secret and those of every later block are others): the leaf secrets of FORS tree 0 (either computation), the chain starts of the
    one-time key that signs in the bottom tree and in the middle tree (either build) and of the top one-time key;
  - the absorb of such a call, disturbed (one bit of the seed in the block: every secret of the call is another),
    for FORS tree 0 and for the signing key of the bottom tree and of the middle tree, in either computation: a
    second computation that read on from the first call's absorbed state would agree with a faulted first one,
    and would not see a fault in its own absorb;
  - a second computation not made at all (a fault on control flow: the FORS key, the bottom tree, the middle
    tree at a top leaf's first signature, each layer's counter search): its check bit is missing, and the
    signature is refused;
  - the randomizer walk: its base disturbed, its landing skipped once (it lands at the next kept randomizer),
    the base of the walk run again after the approval disturbed, the walk not run again: the second walk, and
    the release gate that asks for its check bit, refuse each (a signature at another randomizer would verify);
  - the counter write and its branch skipped: the bit that only the counter's read-back sets is missing;
  - the approval word cleared inside the last sub-step, after the test at its head, after the release gate and
    after the tag write: the release gate, the test before the tag write and the test before the counter write
    refuse, each before its write;
  - a write to the store lost, or landed with one bit wrong (the harness's store, lsf_cli's `wfault`): the tag
    record and the counter record, each read back before a signature can be read;
  - the top authentication path as it is copied into the signature (its first node, from the kept subtree,
    and its last, a surrogate: these two the verification before release refuses);
  - at key generation, the squeeze of the surrogates (either computation): the last unit refuses, and repeated
    without the fault it gives the key of the vectors. (In every variant: this check has no flag.) The write of the
    counter record of 0 lost or landed with a bit wrong: its read-back refuses; resumed, it is written again.

    --off          a build with every LSF_CM_* = 0: the same faults release signatures that verify
                   (the threat, shown on the signer itself: one top key signing two codewords), and a
                   skipped landing of the walk releases a signature under another randomizer; a
                   fault in the top path or in the top key's secrets is still refused (the verification
                   and the comparison with the cached leaf are not options), and so are a disturbed base of
                   either walk (the randomizer is derived again after the approval: the signature made for
                   another one does not verify), a skipped counter write and a cleared approval word
    --no-middle    a build with LSF_CM_DOUBLE_MIDDLE=0: a fault at a top leaf's first use is released
                   and recorded; the leaf then refuses every honest signature (one codeword only:
                   availability is lost, not security)
    --no-tags      a build with LSF_CM_TOP_TAGS=0: the middle tree is built twice at every signature

    --budget N     every signature of the faults is made in steps of N units and approved when the signer answers
                   LSF_WAIT, as the application makes it (default: one step): so that each fault also lands in a
                   computation cut into slices, whose second computation is spread over many steps

    env/venv/bin/python -I tests/signer/faults.py --cli PATH [--off | --no-middle | --no-tags] [--budget N] [--run "qemu-arm -cpu cortex-m33"]
"""
import argparse
import hashlib
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import refx  # noqa: E402
from check import Cli, check, finish, layout, lose_ready_header  # noqa: E402

ref = refx.ref
FORS_KEY, BOTTOM_ROOT, MIDDLE_ROOT, COUNTER0, FORS_KEY2, BOTTOM_ROOT2, CUT_AFTER_TAG = 1, 2, 3, 4, 7, 8, 9
MIDDLE_ROOT2, TOP_SIBLING, SURROGATE = 10, 11, 12       # lsf_dev.h, LSF_FP_*
FORS_SECRETS, FORS_SECRETS2, BOTTOM_SECRETS, BOTTOM_SECRETS2, MIDDLE_SECRETS, MIDDLE_SECRETS2, TOP_SECRETS = 13, 14, 15, 16, 17, 18, 19
KG_SURROGATES, KG_SURROGATES2 = 20, 21
FORS_ABSORB, FORS_ABSORB2, BOTTOM_ABSORB, BOTTOM_ABSORB2, MIDDLE_ABSORB, MIDDLE_ABSORB2 = 22, 23, 24, 25, 26, 27
SKIP_FORS2, SKIP_BOTTOM2, SKIP_MIDDLE2, SKIP_RECHECK0, WALK = 28, 29, 30, 31, 34
WALK_MISS, WALK2, SKIP_WALK2, SKIP_COUNT, UNAPPROVE_VERIFY, UNAPPROVE_GATE, UNAPPROVE_TAG = 35, 36, 37, 38, 39, 40, 41
TAG_SLOT, TAGS_PER_PG, PAGE, KEPT = 32, 16, 512, 1 << ref.STANDARD
KIND_EMPTY, KIND_TAG = 0xE5, 0x7A
FAULT, STORE = -4, -3
BIG = 1 << 30


def msg(i):
    return hashlib.sha256(b"faults %d" % i).digest() + b"\0\0\0" + bytes([i & 0xFF])


def kept_randomizers(k, m):
    """The randomizers of m under vector key k whose index lands in the kept leaves, in the order of the walk
    R0, R0 + 1, ...: the first is the honest signature's (ref.py's sign, its walk only)."""
    P, prf, root = (bytes.fromhex(k[x]) for x in ("P", "prf", "root"))
    base = int.from_bytes(ref.keccak256(prf + P + ref.FRAME + m)[:ref.N], "big")
    for step in itertools.count():
        R = ((base + step) % (1 << 8 * ref.N)).to_bytes(ref.N, "big")
        top_leaf = ref.position(ref.digest(R, P, root, m)[0], 2)[1]
        if top_leaf < KEPT:
            yield R


def honest_randomizer(k, m):
    return next(kept_randomizers(k, m))


def num(x):
    """A permutation count for a message; "-" when the signature was refused and there is none."""
    return "-" if x is None else f"{x:,}"


class Dev:
    def __init__(self, cli, budget=BIG):
        self.cli = cli
        self.budget = budget
        self.tags = layout(cli)["tags"]

    def tag_off(self, leaf):
        return self.tags + (leaf // TAGS_PER_PG) * PAGE + (leaf % TAGS_PER_PG) * TAG_SLOT

    def count(self):
        return int(self.cli.cmd("init")[6])

    def sign(self, m, fault=0, restart=0):
        """(signature or None, error code, permutations)"""
        if fault:
            self.cli.cmd("fault %d" % fault)
        out = self.cli.cmd("sign %s %d %d%s" % (m.hex(), self.budget, restart, "" if self.budget == BIG else " wait"))
        if fault:
            self.cli.cmd("fault 0")
        if out[0] != "sig":
            return None, int(out[1]), None
        return bytes.fromhex(out[1]), 0, int(out[3])

    def peek(self, off, n):
        return bytes.fromhex(self.cli.cmd("peek %d %d" % (off, n))[1])

    def write(self, off, data):
        for i, b in enumerate(data):
            self.cli.cmd("fill %d 1 %d" % (off + i, b))

    def slot(self, leaf):
        return self.peek(self.tag_off(leaf), TAG_SLOT)

    def all_tags(self):
        return self.peek(self.tags, KEPT * TAG_SLOT)

    def walk(self, m):
        w = self.cli.cmd("walk " + m.hex())
        return int(w[2])

    def store(self):
        """A sum of the whole store."""
        return self.cli.cmd("storesum")[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--off", action="store_true")
    ap.add_argument("--no-middle", action="store_true")
    ap.add_argument("--no-tags", action="store_true")
    ap.add_argument("--budget", type=int, default=BIG, help="the budget of a step of every signature (default: one step)")
    args = ap.parse_args()
    v = json.load(open(os.path.join(HERE, "vectors.json")))
    keys, off = v["keys"], v["params"]["offsets"]
    L2 = off["layers"][2]                                  # the top layer in a signature: its counter
    TOP_WOTS = slice(L2, L2 + v["params"]["wots_bytes"])   # its counter and one-time signature
    k = keys[0]
    pk = bytes.fromhex(k["pk"])
    cli = Cli(args.cli, args.run)
    dev = Dev(cli, args.budget)
    if args.budget != BIG:
        print("      every signature in steps of %s units, approved when the signer answers LSF_WAIT" % f"{args.budget:,}")
    TAG_OFF = dev.tags
    cm = cli.cmd("cm")[1:]
    want = ["0"] * 6 if args.off else ["1", "0", "1", "1", "1", "1"] if args.no_middle else ["0", "1", "1", "1", "1", "1"] if args.no_tags else ["1"] * 6
    check(cm == want, "countermeasures compiled in: tags, middle, bottom, FORS, recheck, walk = %s" % " ".join(cm))
    check(cli.cmd("fault 0") == ["ok"], "the build has the test-only fault injector")

    # Key generation with the squeeze of the surrogates disturbed, in its first and in its second computation:
    # the last unit refuses (FAULT) and no header says the key is ready; after a reset the unit is repeated and
    # gives the key of the vectors.
    for name, point in (("first", KG_SURROGATES), ("second", KG_SURROGATES2)):
        cli.cmd("reset")
        cli.cmd("fault %d" % point)
        out = cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
        st = cli.cmd("init")
        check(out == ["err", str(FAULT)] and st[2] == "1" and st[10] == "36" and cli.cmd("pubkey") == ["err", "nokey"],
              "key generation, the surrogates' squeeze disturbed in their %s computation: refused (FAULT), no key; the store says "
              "key generation in progress, 36 pages done" % name)
        res = cli.cmd("kgresume")
        out = cli.cmd("kgstep %d" % BIG)
        check(res == ["kgresume", "1"] and out[:2] == ["kgstep", "0"] and cli.cmd("pubkey") == ["pk", k["pk"]] and cli.cmd("init")[2:7:4] == ["2", "0"],
              "  resumed with the seed, the last unit repeated without the fault (%s permutations): the public key of the vector, counter 0" % out[3])
    # The counter record of 0 that key generation writes (its 144th write on an erased store: the begin's header,
    # 36 pages and their headers, 37 pages of the subtree's upper levels and its last page, the 32 ring pages
    # cleared), lost or landed with one bit wrong: its read-back refuses (STORE), no READY header; resumed, the
    # last unit writes it again. (Signatures play no part: once, whatever --budget.)
    if args.budget == BIG:
        for mode, how in ((0, "lost"), (1, "landed with one bit wrong")):
            cli.cmd("reset")
            cli.cmd("wfault %d %d" % (1 + 2 * 36 + 37 + 1 + 32 + 1, mode))
            out = cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
            hit = cli.cmd("wfault 0 0") == ["wfault", "0"]
            st = cli.cmd("init")
            res = cli.cmd("kgresume")
            out2 = cli.cmd("kgstep %d" % BIG)
            st2 = cli.cmd("init")
            rec = cli.cmd("peek %d 34" % layout(cli)["ring"])[1]
            check(hit and out == ["err", str(STORE)] and st[2:11:8] == ["1", "36"] and res == ["kgresume", "1"] and out2[:2] == ["kgstep", "0"]
                  and st2[2:7:2] == ["2", "0", "0"] and rec[:8] == b"LSFC".hex() and cli.cmd("pubkey") == ["pk", k["pk"]],
                  "key generation, the write of the counter record of 0 %s: refused (STORE) by its read-back, no key (the store says key "
                  "generation, 36 pages done); resumed, the record is written again: the vector's key, counter 0" % how)
    cli.cmd("reset")
    out = cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
    check(out[1] == k["pk"], "key 0 of the vectors")

    # Messages and the top leaves their walks land on: A and B under one top leaf, and others on
    # top leaves of their own.
    top_of, by_top, pair, i = {}, {}, None, 0
    while pair is None or len([m for m in by_top.values() if m not in pair]) < 56:
        m = msg(i)
        top_of[m] = dev.walk(m)
        if pair is None and top_of[m] in by_top:
            pair = (by_top[top_of[m]], m)
        by_top.setdefault(top_of[m], m)
        i += 1
    A, B = pair
    top = top_of[A]
    fresh = iter([m for m in by_top.values() if top_of[m] != top])
    print("      %d messages walked; A and B share top leaf %d" % (i, top))

    def ok(sig, m):
        return sig is not None and ref.verify(pk, m, sig)

    def always_refused(name):
        """The faults that are refused in every variant: the counter write skipped, and the approval word
        cleared inside the last sub-step. Without tags a signature makes one write, the counter's."""
        for what, point in (("the counter write and its branch skipped", SKIP_COUNT),
                            ("the approval word cleared after the test at the head of the verification", UNAPPROVE_VERIFY),
                            ("the approval word cleared after the release gate", UNAPPROVE_GATE),
                            ("the approval word cleared before the counter write", UNAPPROVE_TAG)):
            m = next(fresh)
            c0, before = dev.count(), dev.store()
            sf, err, _ = dev.sign(m, point)
            check(sf is None and err == FAULT and dev.count() == c0 and (cm[0] == "1" or dev.store() == before),
                  "%s: %s: refused (FAULT), nothing released, counter unchanged (%d)%s"
                  % (name, what, c0, "" if cm[0] == "1" else ", nothing written"))
            sg, _, _ = dev.sign(m)
            check(ok(sg, m) and dev.count() == c0 + 1, "  the same message without the fault: signed, counter %d" % (c0 + 1))

    if args.off:
        sa, _, _ = dev.sign(A)
        sb, _, _ = dev.sign(B, MIDDLE_ROOT)
        check(ok(sb, B), "OFF: a faulted middle root under a used top leaf is released, and verifies")
        check(sa is not None and sb is not None and sa[TOP_WOTS] != sb[TOP_WOTS],
              "OFF: the top key of leaf %d has now signed two different codewords (the forgery precondition)" % top)
        for name, point in (("FORS key", FORS_KEY), ("bottom root", BOTTOM_ROOT), ("layer-0 counter", COUNTER0),
                            ("layer-1 counter", COUNTER0 + 1), ("top-layer counter", COUNTER0 + 2),
                            ("squeeze of a FORS tree's secrets", FORS_SECRETS),
                            ("squeeze of the chain starts of the bottom tree's signing key", BOTTOM_SECRETS),
                            ("squeeze of the chain starts of the middle tree's signing key", MIDDLE_SECRETS),
                            ("absorb of the call for a FORS tree's secrets", FORS_ABSORB),
                            ("absorb of the call for the chain starts of the bottom tree's signing key", BOTTOM_ABSORB),
                            ("absorb of the call for the chain starts of the middle tree's signing key", MIDDLE_ABSORB)):
            m = next(fresh)
            sf, _, _ = dev.sign(m, point)
            check(ok(sf, m), "OFF: a fault in the %s is released, and verifies" % name)
            sg, _, _ = dev.sign(m)
            check(ok(sg, m) and sg != sf and sg[:off["fors"]] == sf[:off["fors"]],
                  "  the same message without the fault: another signature (the same randomizer): a one-time key has signed two values")
        for name, point in (("top path's first node (from the kept subtree)", TOP_SIBLING), ("top path's last node (a surrogate)", SURROGATE),
                            ("squeeze of the top one-time key's chain starts", TOP_SECRETS)):
            m = next(fresh)
            sf, err, _ = dev.sign(m, point)
            check(sf is None and err == FAULT, "OFF: a fault in the %s is still refused (FAULT): the verification before release and "
                  "the comparison with the cached leaf are always there" % name)
        # The randomizer walk without its second run: the randomizer is still derived again after the approval
        # (the base, and the misses the first walk counted), so a signature made for a walk from another base
        # does not verify; a landing skipped once is not seen: a signature under the next kept randomizer.
        for name, point in (("base of the randomizer walk", WALK), ("base of the randomizer derived again after the approval", WALK2)):
            m = next(fresh)
            c0 = dev.count()
            sf, err, _ = dev.sign(m, point)
            check(sf is None and err == FAULT and dev.count() == c0, "OFF: a fault in the %s is still refused (FAULT): the randomizer is derived "
                  "again and the verification is always there" % name)
        m = next(fresh)
        sf, _, _ = dev.sign(m, WALK_MISS)
        kept = kept_randomizers(k, m)
        first, second = next(kept), next(kept)
        sg, _, _ = dev.sign(m)
        check(ok(sf, m) and sf[:ref.N] == second and ok(sg, m) and sg[:ref.N] == first,
              "OFF: the walk's landing skipped once: a signature is released under the NEXT kept randomizer, and verifies (the honest one's "
              "is the first)")
        always_refused("OFF")
        cli.close()
        return finish()

    if args.no_tags:
        sa, _, pa = dev.sign(A)
        sb, err, _ = dev.sign(B, MIDDLE_ROOT)
        check(ok(sa, A) and sb is None and err == FAULT, "no tags: the middle tree is built twice at every signature; a faulted one is refused")
        sb, err, _ = dev.sign(B, MIDDLE_SECRETS)
        check(sb is None and err == FAULT, "no tags: the chain starts of the middle tree's signing key disturbed: refused")
        for name, point in (("first", MIDDLE_ABSORB), ("second", MIDDLE_ABSORB2)):
            sb, err, _ = dev.sign(B, point)
            check(sb is None and err == FAULT, "no tags: the absorb of the call for those chain starts disturbed in the %s build: refused" % name)
        sb, err, _ = dev.sign(B, SKIP_MIDDLE2)
        check(sb is None and err == FAULT, "no tags: the second build of the middle tree not made: refused by the gate of check bits")
        sb, _, pb = dev.sign(B)
        check(ok(sb, B) and sb[TOP_WOTS] == sa[TOP_WOTS], "no tags: B without the fault signs what A's top key signed (%s and %s permutations)" % (num(pa), num(pb)))
        always_refused("no tags")
        cli.close()
        return finish()

    if args.no_middle:
        # Trust on first use without the double computation: the fault is released and recorded.
        c0 = dev.count()
        sa, _, _ = dev.sign(A, MIDDLE_ROOT)
        check(ok(sa, A) and dev.count() == c0 + 1, "no double middle: a fault at the first use of top leaf %d is released (it verifies) and recorded" % top)
        sb, err, _ = dev.sign(B)
        sa2, err2, _ = dev.sign(A)
        check(sb is None and err == FAULT and sa2 is None and err2 == FAULT and dev.count() == c0 + 1,
              "  that leaf then refuses every honest signature: its key signed one codeword and signs no other (availability lost, no second codeword)")
        m = next(fresh)
        check(ok(dev.sign(m)[0], m), "  other top leaves sign")
        always_refused("no double middle")
        cli.close()
        return finish()

    # ---- every countermeasure ----
    tags = dev.all_tags()
    check(all(tags[TAG_SLOT * j + 30] == KIND_EMPTY for j in range(KEPT)) and len(set(tags[TAG_SLOT * j + 22:TAG_SLOT * j + 30] for j in range(KEPT))) == KEPT,
          "after key generation each of the %s top leaves has an empty record with its own check" % f"{KEPT:,}")
    sa, _, pa = dev.sign(A)
    rec = dev.slot(top)
    check(ok(sa, A), "A, first use of top leaf %d: signed (%s permutations: the middle tree built twice)" % (top, num(pa)))
    check(rec[30] == KIND_TAG and rec[18:22] == sa[L2:L2 + 4], "  its record is now a tag, with the counter of the signature's top layer")
    c0 = dev.count()
    sb, err, _ = dev.sign(B, MIDDLE_ROOT)
    check(sb is None and err == FAULT and dev.count() == c0 and dev.slot(top) == rec,
          "B, same top leaf, a faulted middle root: refused by the tag (FAULT), nothing released, counter %d, tag unchanged" % c0)
    sb, err, _ = dev.sign(B, MIDDLE_SECRETS)
    check(sb is None and err == FAULT and dev.count() == c0 and dev.slot(top) == rec,
          "B, the squeeze of the chain starts of the middle tree's signing key disturbed: refused by the tag (FAULT), nothing released, tag unchanged")
    sb, err, _ = dev.sign(B, MIDDLE_ABSORB)
    check(sb is None and err == FAULT and dev.count() == c0 and dev.slot(top) == rec,
          "B, the absorb of the call for those chain starts disturbed: refused by the tag (FAULT), nothing released, tag unchanged")
    sb, _, pb = dev.sign(B)
    check(ok(sb, B) and sb[TOP_WOTS] == sa[TOP_WOTS] and dev.slot(top) == rec,
          "B again, no fault: released (%s permutations), its top key signs exactly what A's did" % num(pb))
    # The top authentication path (18 nodes: 10 from the kept subtree, 8 surrogates), disturbed as it is
    # copied into the signature, and the top one-time key made from disturbed chain starts, under this top
    # leaf that has signed: the verification, and the comparison with the cached leaf, refuse.
    for name, point in (("top path's first node (height 0, from the kept subtree)", TOP_SIBLING),
                        ("top path's last node (the last surrogate: the signature's last byte)", SURROGATE),
                        ("squeeze of the top one-time key's chain starts", TOP_SECRETS)):
        c0 = dev.count()
        sf, err, _ = dev.sign(B, point)
        check(sf is None and err == FAULT and dev.count() == c0 and dev.slot(top) == rec,
              "B, the %s disturbed: refused (FAULT), nothing released, counter %d, tag unchanged" % (name, c0))
    check(dev.sign(B)[0] == sb, "  B without the fault: the same bytes as before")
    for name, point in (("FORS key (first computation)", FORS_KEY), ("FORS key (second computation)", FORS_KEY2),
                        ("bottom root (first computation)", BOTTOM_ROOT), ("bottom root (second computation)", BOTTOM_ROOT2),
                        ("middle root at a top leaf's first use", MIDDLE_ROOT),
                        ("middle root at a top leaf's first use (second computation)", MIDDLE_ROOT2),
                        ("layer-0 counter", COUNTER0), ("layer-1 counter", COUNTER0 + 1), ("top-layer counter", COUNTER0 + 2),
                        ("top path's first node (from the kept subtree), at a top leaf's first use", TOP_SIBLING),
                        ("top path's last node (a surrogate), at a top leaf's first use", SURROGATE),
                        ("squeeze of a FORS tree's secrets (first computation)", FORS_SECRETS),
                        ("squeeze of a FORS tree's secrets (second computation)", FORS_SECRETS2),
                        ("squeeze of the chain starts of the bottom tree's signing key (first build)", BOTTOM_SECRETS),
                        ("squeeze of the chain starts of the bottom tree's signing key (second build)", BOTTOM_SECRETS2),
                        ("squeeze of the chain starts of the middle tree's signing key, at a top leaf's first use (first build)", MIDDLE_SECRETS),
                        ("squeeze of the chain starts of the middle tree's signing key, at a top leaf's first use (second build)", MIDDLE_SECRETS2),
                        ("squeeze of the top one-time key's chain starts, at a top leaf's first use", TOP_SECRETS),
                        ("absorb of the call for a FORS tree's secrets (first computation)", FORS_ABSORB),
                        ("absorb of the call for a FORS tree's secrets (second computation)", FORS_ABSORB2),
                        ("absorb of the call for the chain starts of the bottom tree's signing key (first build)", BOTTOM_ABSORB),
                        ("absorb of the call for the chain starts of the bottom tree's signing key (second build)", BOTTOM_ABSORB2),
                        ("absorb of the call for the chain starts of the middle tree's signing key, at a top leaf's first use (first build)", MIDDLE_ABSORB),
                        ("absorb of the call for the chain starts of the middle tree's signing key, at a top leaf's first use (second build)", MIDDLE_ABSORB2),
                        ("control flow (the second computation of the FORS key is not made: its check bit is missing)", SKIP_FORS2),
                        ("control flow (the second build of the bottom tree is not made: its check bit is missing)", SKIP_BOTTOM2),
                        ("control flow (the second build of the middle tree is not made at a top leaf's first use: its check bit is missing)", SKIP_MIDDLE2),
                        ("control flow (the second counter search of layer 0 is not made: its check bit is missing)", SKIP_RECHECK0),
                        ("control flow (the second counter search of layer 1 is not made: its check bit is missing)", SKIP_RECHECK0 + 1),
                        ("control flow (the second counter search of the top layer is not made: its check bit is missing)", SKIP_RECHECK0 + 2),
                        ("base of the randomizer walk (the signature made at the randomizer it lands on would verify)", WALK),
                        ("randomizer walk: its landing skipped once, so that it lands at the next kept randomizer (a signature that would verify)", WALK_MISS),
                        ("base of the randomizer walk run again after the approval", WALK2),
                        ("control flow (the walk is not run again: its check bit is missing, the release gate must refuse)", SKIP_WALK2),
                        ("approval word, cleared after the test at the head of the verification (the release gate must refuse)", UNAPPROVE_VERIFY),
                        ("approval word, cleared after the release gate (the test before the tag write must refuse)", UNAPPROVE_GATE)):
        m = next(fresh)
        c0, before, whole = dev.count(), dev.slot(top_of[m]), dev.store()
        sf, err, _ = dev.sign(m, point)
        check(sf is None and err == FAULT and dev.count() == c0 and dev.slot(top_of[m]) == before and before[30] == KIND_EMPTY and dev.store() == whole,
              "a fault in the %s: refused (FAULT), nothing released, counter unchanged, no tag written, the store unchanged" % name)
        sg, _, _ = dev.sign(m)
        check(ok(sg, m) and sg[:ref.N] == honest_randomizer(k, m), "  the same message without the fault: signed, under the honest randomizer")
    # The same four faults of the walk and the two of the approval under a top leaf that has signed (B's): the
    # test before the counter write is then the one after the release gate.
    for name, point in (("base of the randomizer walk", WALK), ("randomizer walk: its landing skipped once", WALK_MISS),
                        ("base of the randomizer walk run again", WALK2), ("control flow (the walk is not run again)", SKIP_WALK2),
                        ("approval word, cleared after the test at the head of the verification", UNAPPROVE_VERIFY),
                        ("approval word, cleared after the release gate (the test before the counter write must refuse)", UNAPPROVE_GATE),
                        ("approval word, cleared before the counter write (no tag is written under this leaf)", UNAPPROVE_TAG),
                        ("control flow (the counter write and its branch are skipped: the bit of its read-back is missing)", SKIP_COUNT)):
        c0, whole = dev.count(), dev.store()
        sf, err, _ = dev.sign(B, point)
        check(sf is None and err == FAULT and dev.count() == c0 and dev.store() == whole,
              "B (its top leaf has signed), a fault in the %s: refused (FAULT), nothing released, counter unchanged (%d), the store unchanged" % (name, c0))
    check(dev.sign(B)[0] == sb, "  B without the fault: the same bytes as before")
    # After the tag write of a top leaf's first signature: the approval word cleared there, or the counter
    # write skipped. Nothing is released and the counter does not move; the tag stays (it holds a value that
    # passed every check), and the message then signs under it.
    for name, point in (("the approval word cleared after the tag write: the test before the counter write refuses", UNAPPROVE_TAG),
                        ("the counter write and its branch skipped: the bit that only its read-back sets is missing", SKIP_COUNT)):
        m = next(fresh)
        c0, before = dev.count(), dev.slot(top_of[m])
        ring = dev.peek(layout(cli)["ring"], 32 * PAGE)
        sf, err, _ = dev.sign(m, point)
        rec_m = dev.slot(top_of[m])
        check(sf is None and err == FAULT and dev.count() == c0 and before[30] == KIND_EMPTY and rec_m[30] == KIND_TAG
              and dev.peek(layout(cli)["ring"], 32 * PAGE) == ring,
              "a top leaf's first signature, %s (FAULT): nothing released, counter unchanged (%d), no counter record written; the tag is in flash" % (name, c0))
        sf, _, _ = dev.sign(m)
        check(ok(sf, m) and dev.count() == c0 + 1 and sf[L2:L2 + 4] == rec_m[18:22] and dev.slot(top_of[m]) == rec_m,
              "  the same message then signs under that tag; counter %d" % (c0 + 1))

    # A power cut between the tag write and the counter write: the tag stays, no signature left the
    # device, the counter did not move; the same message then signs, under the recorded tag.
    m = next(fresh)
    c0 = dev.count()
    sf, err, _ = dev.sign(m, CUT_AFTER_TAG)
    rec_m = dev.slot(top_of[m])
    check(sf is None and dev.count() == c0 and rec_m[30] == KIND_TAG, "power cut right after a tag write: nothing released, counter unchanged (%d), the tag is in flash" % c0)
    sf, _, _ = dev.sign(m, restart=1)
    check(ok(sf, m) and dev.count() == c0 + 1 and sf[L2:L2 + 4] == rec_m[18:22] and dev.slot(top_of[m]) == rec_m,
          "  after the restart the same message signs under that tag; counter %d" % (c0 + 1))

    # A write to the store that is lost, or lands with one bit wrong (the harness's store: `wfault`). A top
    # leaf's first signature makes two writes, the tag record and then the counter record; each is read back
    # before the signature can be read.
    def sign_wfault(m, nth, mode):
        cli.cmd("wfault %d %d" % (nth, mode))
        sf, err, _ = dev.sign(m)
        return sf, err, cli.cmd("wfault 0 0") == ["wfault", "0"]      # the last: the fault did happen

    m = next(fresh)
    c0, before = dev.count(), dev.slot(top_of[m])
    sf, err, hit = sign_wfault(m, 1, 0)
    check(hit and sf is None and err == STORE and dev.count() == c0 and dev.slot(top_of[m]) == before and before[30] == KIND_EMPTY,
          "the write of a tag record lost: refused (STORE) by its read-back, nothing released, counter unchanged (%d), the record still empty" % c0)
    check(ok(dev.sign(m)[0], m) and dev.count() == c0 + 1, "  the same message then signs (its top leaf's first signature); counter %d" % (c0 + 1))
    m = next(fresh)
    c0, before = dev.count(), dev.slot(top_of[m])
    sf, err, hit = sign_wfault(m, 1, 1)
    after = dev.slot(top_of[m])
    check(hit and sf is None and err == STORE and dev.count() == c0 and after != before and after[30] == KIND_TAG,
          "the write of a tag record landed with one bit wrong: refused (STORE) by its read-back, nothing released, counter unchanged")
    sf, err, _ = dev.sign(m)
    check(sf is None and err == STORE and dev.count() == c0, "  that top leaf (%d) refuses from then on (STORE): a record that fails its check is never taken for empty" % top_of[m])
    m = next(fresh)
    c0 = dev.count()
    sf, err, hit = sign_wfault(m, 2, 0)
    rec_m = dev.slot(top_of[m])
    check(hit and sf is None and err == STORE and dev.count() == c0 and rec_m[30] == KIND_TAG,
          "the write of the counter record lost: refused (STORE) by its read-back, nothing released, counter unchanged (%d); the tag was written" % c0)
    sf, _, _ = dev.sign(m)
    check(ok(sf, m) and dev.count() == c0 + 1 and sf[L2:L2 + 4] == rec_m[18:22] and dev.slot(top_of[m]) == rec_m,
          "  the same message then signs under that tag; counter %d" % (c0 + 1))
    m = next(fresh)
    c0 = dev.count()
    sf, err, hit = sign_wfault(m, 2, 1)
    # The slot now holds a record that fails its check, right after the newest valid one: it counts as one signature
    # (it cannot be told from the record of a released signature that was damaged later).
    check(hit and sf is None and err == STORE and dev.count() == c0 + 1,
          "the write of the counter record landed with one bit wrong: refused (STORE) by its read-back, nothing released; the damaged "
          "slot counts as one signature (counter %d)" % (c0 + 1))
    check(ok(dev.sign(m)[0], m) and dev.count() == c0 + 2, "  the same message then signs; counter %d" % (c0 + 2))

    # Damaged, erased and overwritten records: that top leaf refuses (fail closed); restored, it signs.
    at = dev.tag_off(top)
    for name, damage in (("one bit of the root flipped", lambda: cli.cmd("poke %d 1" % (at + 5))),
                         ("one bit of the kind flipped", lambda: cli.cmd("poke %d 1" % (at + 30))),
                         ("erased to zeros (zeros are not an empty record)", lambda: cli.cmd("fill %d %d 0" % (at, TAG_SLOT))),
                         ("erased to 0xFF", lambda: cli.cmd("fill %d %d 255" % (at, TAG_SLOT))),
                         ("the whole page of 16 records zeroed", lambda: cli.cmd("fill %d %d 0" % (TAG_OFF + (top // TAGS_PER_PG) * PAGE, PAGE)))):
        page = dev.peek(TAG_OFF + (top // TAGS_PER_PG) * PAGE, PAGE)
        damage()
        c0 = dev.count()
        sf, err, _ = dev.sign(A)
        check(sf is None and err == STORE and dev.count() == c0, "the tag of top leaf %d %s: refused (STORE), nothing released" % (top, name))
        dev.write(TAG_OFF + (top // TAGS_PER_PG) * PAGE, page)
    sf, _, _ = dev.sign(A)
    check(sf is not None and sf[TOP_WOTS] == sa[TOP_WOTS], "the record restored: top leaf %d signs, the same codeword" % top)
    # An empty record of another leaf copied over a tag (a tag made "empty" again) is refused: the check covers the leaf.
    other = next(j for j in range(KEPT) if j != top and dev.slot(j)[30] == KIND_EMPTY)
    dev.write(at, dev.slot(other))
    sf, err, _ = dev.sign(A)
    check(sf is None and err == STORE, "the empty record of leaf %d copied over the tag of leaf %d: refused (the check covers the leaf)" % (other, top))
    dev.write(at, rec)
    cli.cmd("poke %d 1" % (at + 5))
    m = next(fresh)
    check(ok(dev.sign(m)[0], m), "a damaged record does not affect another top leaf (%d)" % top_of[m])
    cli.cmd("poke %d 1" % (at + 5))

    # A key generation that has only begun (power cut before its first step): the stored key's counter
    # and tags are untouched, so if the new header is lost the old key comes back whole.
    n0 = dev.count()
    tags = dev.all_tags()
    check(cli.cmd("kgbegin %s" % keys[1]["seed"]) == ["kgbegin", "1"], "a key generation begun over the stored key, then the power cut")
    st = cli.cmd("init")
    seqs = [int.from_bytes(dev.peek(h + 8, 4), "little") for h in (0, PAGE)]
    newest = 0 if seqs[0] > seqs[1] else PAGE
    check(st[2] == "1" and dev.all_tags() == tags, "  it would resume (status 1); the tags of the stored key are untouched")
    cli.cmd("poke %d 255" % (newest + 20))
    st = cli.cmd("init")
    check(st[2] == "2" and int(st[6]) == n0, "  the new header lost (damaged): the stored key is back, counter %d" % n0)
    sb2, _, _ = dev.sign(B)
    check(sb2 == sb, "  and signs under its tags as before")
    cli.cmd("poke %d 255" % (newest + 20))
    # The new key completed: counter 0, every record empty for the new key, its vector signature.
    k1 = keys[1]
    out = cli.cmd("keygen %s %d 1" % (k1["seed"], 30000))
    tags1 = dev.all_tags()
    check(out[1] == k1["pk"] and dev.count() == 0 and all(tags1[TAG_SLOT * j + 30] == KIND_EMPTY for j in range(KEPT)) and tags1 != tags,
          "key 1 generated (in steps, the state re-read after each): counter 0, %s empty records of its own" % f"{KEPT:,}")
    out = cli.cmd("sign %s %d 0" % (k1["sigs"][0]["m"], BIG))
    check(out[0] == "sig" and out[1] == k1["sigs"][0]["sig"], "  its first vector signature, byte for byte")

    # A key whose only trace of signing is a tag (the power was cut after the tag write of its first signature:
    # the counter is 0), then its READY header lost and its key generation resumed: the last unit must keep the
    # tag. (Clearing it would let that top key sign another middle root at its "first" signature.)
    cli.cmd("reset")
    cli.cmd("keygen %s %d 0" % (k["seed"], BIG))
    m = next(fresh)
    sf, err, _ = dev.sign(m, CUT_AFTER_TAG)
    rec_m = dev.slot(top_of[m])
    was, st = lose_ready_header(cli)
    cli.cmd("kgresume")
    out = cli.cmd("kgstep %d" % BIG)
    check(sf is None and rec_m[30] == KIND_TAG and was and st[2] == "1" and out[:2] == ["kgstep", "0"] and dev.count() == 0
          and dev.slot(top_of[m]) == rec_m and cli.cmd("pubkey") == ["pk", k["pk"]],
          "a key with one tag and counter 0 (a power cut after the tag write), its READY header lost, its key generation resumed: "
          "the same key, the tag of top leaf %d is kept" % top_of[m])
    sf, _, pf = dev.sign(m)
    check(ok(sf, m) and sf[L2:L2 + 4] == rec_m[18:22] and dev.count() == 1 and dev.slot(top_of[m]) == rec_m,
          "  the message signs under that tag (%s permutations); counter 1" % num(pf))

    # COVERED since the walk is run again after the approval (it was the gap README.md names under "What this
    # does not cover"): a fault in the randomizer walk. The first walk goes on from another randomizer and lands
    # elsewhere; the second, from the base derived again, does not land where the first did. Nothing is
    # released, the counter does not move, and the same message then signs under the honest randomizer.
    m = next(fresh)
    c0, whole = dev.count(), dev.store()
    sf, err, _ = dev.sign(m, WALK)
    c1, same = dev.count(), dev.store() == whole
    sg, _, _ = dev.sign(m)
    check(sf is None and err == FAULT and c1 == c0 and same and ok(sg, m) and sg[:ref.N] == honest_randomizer(k, m) and dev.count() == c0 + 1,
          "the base of the randomizer walk disturbed (key 0 made again, counter %d): refused (FAULT), nothing released, the "
          "counter and the store unchanged; the same message then signs under the honest randomizer (%d)" % (c0, c0 + 1))
    cli.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
