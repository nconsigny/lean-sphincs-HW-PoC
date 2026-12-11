"""The fault countermeasures of the app (0.8.0: lean-sphincs commit 898685d, standard profile) under Speculos, through
its test commands (CLA 0xE1) and through its screen (doc/DESIGN.md 6.6, 6.9, 12.4). Every fault point of the engine
(lsf_dev.h, LSF_FP_* 1 to 41) is armed with E1 0B in the FAULT build (scripts/build.sh fault) and must be refused
with nothing released and nothing written. Run by tests/emu/speculos_faults.sh in phases that share one NVM image:

  --phase 0   the FAULT build: its home screen, INFO and GET_KEY_INFO (countermeasures BF: 3F and the injector bit);
              unknown fault points refused; key generation of vector key 0 with the squeeze of the surrogates
              disturbed (20): its last step is refused (B003), there is no key; the emulator is then stopped
  --phase 1   the same build, image reloaded: the last unit resumed with the second computation of the surrogates
              disturbed (21): refused again; then without a fault: the vector's public key. A signed (the first
              signature under its top leaf); B, under the same top leaf, with a faulted middle tree: refused (B003),
              nothing to read, counter unchanged; B without the fault: its top key signs what A's did; then every
              other point of signing (1 to 41 but 9, 20, 21) on messages C and E (E's top leaf has not signed:
              the middle tree is built twice there), each refused with the counter unchanged and nothing to read;
              C and E then sign as first signatures under their top leaves (no refused one wrote a tag); the
              approval cleared inside the last sub-step (39, 40, 41) at a first use: 39 and 40 write no tag, 41
              leaves its tag (6.7 row 4: the same message then signs under it); at a later use (40, 41, and 38
              the counter write skipped): refused, the counter unchanged; a power cut right after the tag write
              of D (9)
  --phase 2   the same build, image reloaded: the counter; D signs under the tag written before the cut; A with a
              faulted middle tree is refused (the tag survived the restart); A without the fault gives the same bytes
  --damage    (no emulator) flips one bit of the tag record of A's top leaf in the NVM image
  --phase 3   the TEST build on that image: A and B (that top leaf) are refused (B002), C (another top leaf)
              signs; this build has no fault-injection command
  --screen    the FAULT build, empty image: a failure through the screen. A fault armed with E1 0B, then a SIGN_TX
              (CLA 0xE0) reviewed with the emulator's buttons: approved, the answer is B003 and the screen says
              "Signing failed"; rejected, 6985; nothing can be read, the counter is unchanged. Points found during the
              review (1, the FORS key; 35, the walk's landing skipped) and after the approval (36, the second walk;
              11, the top path; 39, the approval word in the verification; 38, the counter write; 41, after the tag
              write). Clean signatures in between equal the reference.

Signatures are verified by tests/signer/ref.py. Times are emulation wall-clock, not device times.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import time

import lsf_emu as E
from lsf_emu import ApduError, check, note

ref = E.ref
# lsf_dev.h, LSF_FP_*
FORS_KEY, BOTTOM_ROOT, MIDDLE_ROOT, COUNTER0, COUNTER1, COUNTER2, FORS_KEY2, BOTTOM_ROOT2, CUT_AFTER_TAG = 1, 2, 3, 4, 5, 6, 7, 8, 9
MIDDLE_ROOT2, TOP_SIBLING, SURROGATE, FORS_SECRETS, FORS_SECRETS2 = 10, 11, 12, 13, 14
BOTTOM_SECRETS, BOTTOM_SECRETS2, MIDDLE_SECRETS, MIDDLE_SECRETS2, TOP_SECRETS, KG_SURROGATES, KG_SURROGATES2 = 15, 16, 17, 18, 19, 20, 21
FORS_ABSORB, FORS_ABSORB2, BOTTOM_ABSORB, BOTTOM_ABSORB2, MIDDLE_ABSORB, MIDDLE_ABSORB2 = 22, 23, 24, 25, 26, 27
SKIP_FORS2, SKIP_BOTTOM2, SKIP_MIDDLE2, SKIP_RECHECK0, SKIP_RECHECK1, SKIP_RECHECK2 = 28, 29, 30, 31, 32, 33
WALK, WALK_MISS, WALK2, SKIP_WALK2, SKIP_COUNT, UNAPPROVE_VERIFY, UNAPPROVE_GATE, UNAPPROVE_TAG = 34, 35, 36, 37, 38, 39, 40, 41
POINTS = 41
L2 = 4670                       # offset of the top layer in a signature (lsf.h, LSF_OFF_LAYER2)
TOP_WOTS = slice(L2, L2 + 4 + 36 * 18)

# Every point of signing, with what it disturbs, and whether it needs a top leaf that has not signed ("E": the middle
# tree is built twice only there) or not ("C"). 9 (a power cut), 20 and 21 (key generation) and 39 to 41 at a first use
# are run apart. Each must be refused with B003, the counter unchanged and nothing to read.
SIGN_POINTS = [
    (FORS_KEY, "the FORS key (tree 0, first computation)", "C"),
    (BOTTOM_ROOT, "the bottom tree's root, first computation", "C"),
    (MIDDLE_ROOT, "the middle tree's root at a top leaf's first signature, first computation", "E"),
    (COUNTER0, "the least counter of the bottom layer skipped", "C"),
    (COUNTER1, "the least counter of the middle layer skipped", "C"),
    (COUNTER2, "the least counter of the top layer skipped", "C"),
    (FORS_KEY2, "the FORS key, second computation", "C"),
    (BOTTOM_ROOT2, "the bottom tree's root, second computation", "C"),
    (MIDDLE_ROOT2, "the middle tree's root at a top leaf's first signature, second computation", "E"),
    (TOP_SIBLING, "the top path (its first node, from the kept subtree)", "C"),
    (SURROGATE, "the top path (its last node, a surrogate)", "C"),
    (FORS_SECRETS, "the squeeze of a FORS tree's secrets", "C"),
    (FORS_SECRETS2, "the squeeze of a FORS tree's secrets, second computation", "C"),
    (BOTTOM_SECRETS, "the squeeze of the chain starts of the bottom tree's signing key", "C"),
    (BOTTOM_SECRETS2, "the squeeze of the chain starts of the bottom tree's signing key, second build", "C"),
    (MIDDLE_SECRETS, "the squeeze of the chain starts of the middle tree's signing key, at a top leaf's first signature", "E"),
    (MIDDLE_SECRETS2, "the squeeze of the chain starts of the middle tree's signing key, second build", "E"),
    (TOP_SECRETS, "the squeeze of the chain starts of the top one-time key", "C"),
    (FORS_ABSORB, "the absorb of the call for a FORS tree's secrets", "C"),
    (FORS_ABSORB2, "the absorb of the call for a FORS tree's secrets, second computation", "C"),
    (BOTTOM_ABSORB, "the absorb of the call for the chain starts of the bottom tree's signing key", "C"),
    (BOTTOM_ABSORB2, "the same, second build", "C"),
    (MIDDLE_ABSORB, "the absorb of the call for the chain starts of the middle tree's signing key, at a top leaf's first signature", "E"),
    (MIDDLE_ABSORB2, "the same, second build", "E"),
    (SKIP_FORS2, "control flow: the second computation of the FORS key not made (the gate of check bits)", "C"),
    (SKIP_BOTTOM2, "control flow: the second build of the bottom tree not made (the gate)", "C"),
    (SKIP_MIDDLE2, "control flow: the second build of the middle tree not made at a top leaf's first signature (the gate)", "E"),
    (SKIP_RECHECK0, "control flow: the second counter search of the bottom layer not made (the gate)", "C"),
    (SKIP_RECHECK1, "control flow: the second counter search of the middle layer not made (the gate)", "C"),
    (SKIP_RECHECK2, "control flow: the second counter search of the top layer not made (the gate)", "C"),
    (WALK, "the base of the randomizer walk, one bit (refused since 0.8.0: the walk is run again)", "C"),
    (WALK_MISS, "the first walk's landing skipped once (it lands at the next kept randomizer: a signature that would verify)", "C"),
    (WALK2, "the base of the second walk, one bit", "C"),
    (SKIP_WALK2, "the walk not run again (the gate)", "C"),
    (UNAPPROVE_VERIFY, "the approval word cleared after the test at the head of the verification (the gate)", "C"),
]
# The points inside the last sub-step that may write, each at a first use on a message of its own (whether a tag was
# written is then seen in the cost of the clean signature of the same message) and at a later use.
LAST_POINTS = [
    (UNAPPROVE_VERIFY, "the approval word cleared after the test at the head of the verification (the gate)", False),
    (UNAPPROVE_GATE, "the approval word cleared after the release gate (the test before the tag write)", False),
    (UNAPPROVE_TAG, "the approval word cleared after the tag write (the test before the counter write; the tag stays, 6.7 row 4)", True),
    (SKIP_COUNT, "the counter write and its branch skipped (no read-back: refused, the counter unchanged; the tag stays)", True),
]


def top_of(r, m):
    return r.top_leaf(m)


class Faults:
    def __init__(self, dev, r):
        self.dev, self.r = dev, r
        self.count = dev.info()["count"]

    def sign(self, m, fault=0):
        """(signature or None, status word): the fault armed first."""
        if fault:
            self.dev.apdu(E.CLA_TEST, E.FAULT, fault)
        try:
            self.dev.run_op(E.SIGN, m)
            return self.dev.read_sig(), E.SW_OK
        except ApduError as e:
            return None, e.sw

    def refused(self, m, fault, what, sw_want=E.SW_FAULT):
        sig, sw = self.sign(m, fault)
        i = self.dev.info()
        return check(sig is None and sw == sw_want and self.dev.sw(E.CLA_TEST, E.GET_SIG, 0) == E.SW_SEQUENCE and i["count"] == self.count
                     and not i["flags"] & 0x20,
                     "point %d, %s: refused (%04X), nothing to read (B005), counter %d" % (fault, what, sw, self.count))

    def signs(self, m, what, first, same_as=None):
        sig, sw = self.sign(m)
        _, phases = self.dev.stats()
        cost = self.r.cost(m, first)
        ok = sig is not None and sig == self.r.sign(m) and self.r.verify(m, sig) and phases == cost["phases"] \
            and (same_as is None or sig == same_as)
        if sig is not None:
            self.count += 1
        check(ok and self.dev.info()["count"] == self.count,
              "%s: = the reference, verified; its cost %s (trees again %d); counter %d"
              % (what, "the first under its top leaf" if first else "under its top leaf's tag", phases[7], self.count))
        return sig


def messages(r, n_tops, pair=True):
    """Messages E.msg(b"speculos faults", j): a pair under one top leaf, then n_tops more under top leaves of their own."""
    by_top, tops, out, j = {}, {}, None, 0
    while out is None or len(by_top) < n_tops + 1:
        m = E.msg(b"speculos faults", j)
        tops[m] = r.top_leaf(m)
        if out is None and tops[m] in by_top:
            out = (by_top[tops[m]], m)
        by_top.setdefault(tops[m], m)
        j += 1
    A, B = out
    others = [m for m in by_top.values() if tops[m] != tops[A]]
    return A, B, others, tops, j


def phase0(dev, name, k):
    s = dev.wait_screen(lambda s: s != "")
    i, ki = dev.info(), dev.key_info()
    check(name == E.NAME_FAULT and i["cm"] == E.CM_FAULT and ki["flags"] == 0x83 and ki["cm"] == E.CM_FAULT and s == "FAULT INJECTION | emulator only",
          "the fault-injection build: %r, home %r; INFO countermeasures %#04x, GET_KEY_INFO flags %02X (TEST, seed kept, fault "
          "injection), countermeasures %02X (3F and the injector bit 80)" % (name, s, i["cm"], ki["flags"], ki["cm"]))
    check(dev.sw(E.CLA_TEST, E.FAULT, POINTS + 1) == E.SW_P1P2 and dev.sw(E.CLA_TEST, E.FAULT, 99) == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.FAULT, 255) == E.SW_P1P2 and dev.sw(E.CLA_TEST, E.FAULT, 1, 1) == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.FAULT, 1, 0, b"\x00") == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.FAULT, 0) == E.SW_OK,
          "unknown fault points (42, 99, 255) and P2 = 1: 6A86; with data: 6700; point 0 (none): 9000")
    check(dev.sw(E.CLA, E.GENERATE_KEY) == E.SW_NOT_AVAILABLE and dev.xfer(E.CLA, E.GET_APP_NAME)[0] == E.NAME_FAULT.encode(),
          "GENERATE_KEY: B006 (a TEST build); GET_APP_NAME 'leanSPHINCS final FAULT'")
    dev.apdu(E.CLA_TEST, E.FAULT, KG_SURROGATES)
    sw = E.sw_of(lambda: dev.run_op(E.KEYGEN, bytes.fromhex(k["seed"])))
    i = dev.info()
    check(sw == E.SW_FAULT and i["status"] == 1 and i["kg"] == 36 and dev.sw(E.CLA_TEST, E.PUBKEY) == E.SW_DENY
          and dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes(36)) == E.SW_DENY and dev.key_info()["state"] == 1,
          "point 20, key generation with the squeeze of the surrogates disturbed: its last step is refused (B003); no key, no "
          "public key, no signature (6985); INFO: key generation, 36 pages done; the emulator is now stopped")


def phase1(dev, k, rec):
    pk = bytes.fromhex(k["pk"])
    r = E.Reference(bytes.fromhex(k["seed"]))
    i = dev.info()
    check(i["status"] == 1 and i["kg"] == 36, "after the restart: key generation in progress, 36 pages done")
    dev.apdu(E.CLA_TEST, E.FAULT, KG_SURROGATES2)
    sw = E.sw_of(lambda: dev.run_continue(E.KEYGEN))
    i = dev.info()
    check(sw == E.SW_FAULT and i["status"] == 1 and i["kg"] == 36 and dev.sw(E.CLA_TEST, E.PUBKEY) == E.SW_DENY,
          "point 21, the last unit resumed with the second computation of the surrogates disturbed: refused (B003), still no key")
    per, total = dev.run_continue(E.KEYGEN)
    check(dev.apdu(E.CLA_TEST, E.PUBKEY) == pk and dev.info()["count"] == 0,
          "the last unit repeated without the fault (%d APDU, %s permutations): public key = vector, counter 0" % (len(per), f"{total:,}"))
    A, B, others, tops, j = messages(r, 9)
    C, D, Ef, Cl = others[:4]
    firsts = others[4:8]
    rec.update(A=A.hex(), B=B.hex(), C=C.hex(), D=D.hex(), top=tops[A], Cl=Cl.hex())
    note("%d messages walked; A and B share top leaf %d; C, D, E, C' and four more each under a top leaf of its own" % (j, tops[A]))
    f = Faults(dev, r)
    sa = f.signs(A, "A, the first signature under top leaf %d" % tops[A], True)
    _, ph = dev.stats()
    check(ph[6] == E.FORS_PERMS and ph[7] == 2 * E.TREE_PERMS and ph[8] > 0 and ph[0] == 2 * r.walk(A)[0] + 5,
          "  its second computations: FORS %d, both lower trees %d, counter searches %d permutations; the walk twice (%d)" % (ph[6], ph[7], ph[8], ph[0]))
    f.refused(B, MIDDLE_ROOT, "B, the same top leaf, a faulted middle tree (the tag refuses)")
    sb = f.signs(B, "B without the fault", False)
    check(sb is not None and sb[TOP_WOTS] == sa[TOP_WOTS], "  B's top key signs exactly what A's did")
    f.refused(B, MIDDLE_SECRETS, "B, the squeeze of the chain starts of the middle tree's signing key disturbed (the tag refuses)")
    for point, what, which in SIGN_POINTS:
        f.refused({"C": C, "E": Ef}[which], point, what)
    seen = {p for p, _, _ in SIGN_POINTS} | {p for p, _, _ in LAST_POINTS} | {CUT_AFTER_TAG, KG_SURROGATES, KG_SURROGATES2}
    check(seen == set(range(1, POINTS + 1)), "every point 1 to 41 is armed in this suite (%d points)" % len(seen))
    # No refused signature wrote anything: C and E sign as the first signatures under their top leaves.
    sc = f.signs(C, "C without a fault, after %d refusals" % sum(1 for x in SIGN_POINTS if x[2] == "C"), True)
    f.signs(Ef, "E without a fault, after %d refusals" % sum(1 for x in SIGN_POINTS if x[2] == "E"), True)
    # Inside the last sub-step at a first use: 39 and 40 write no tag; 41 and 38 come after the tag write, which stays.
    for (point, what, tag), m in zip(LAST_POINTS, firsts):
        f.refused(m, point, what + ", at a first use")
        f.signs(m, "  the same message then: %s" % ("the tag written before the refusal stays, it signs under it" if tag
                                                    else "no tag was written, it is the first under its top leaf"), not tag)
    # ... and at a later use: the counter write is refused
    for point, what, _ in LAST_POINTS:
        f.refused(C, point, what + ", at a later use (C)%s" % ("; there it has point 40's effect" if point == UNAPPROVE_TAG else ""))
    f.signs(C, "C again without a fault", False, same_as=sc)
    sd, sw = f.sign(D, CUT_AFTER_TAG)
    check(sd is None and dev.info()["count"] == f.count,
          "point 9, D stopped right after its tag write (as a power cut would): nothing released (%04X), counter %d; the emulator is now stopped" % (sw, f.count))
    rec.update(sig_a=sa.hex(), count=f.count)


def phase2(dev, k, rec):
    pk = bytes.fromhex(k["pk"])
    r = E.Reference(bytes.fromhex(k["seed"]))
    A, D = bytes.fromhex(rec["A"]), bytes.fromhex(rec["D"])
    f = Faults(dev, r)
    check(f.count == rec["count"] and dev.apdu(E.CLA_TEST, E.PUBKEY) == pk, "after the restart: the key, counter %d" % f.count)
    f.signs(D, "D, under the tag written before the cut", False)
    f.refused(A, MIDDLE_ROOT, "A with a faulted middle tree: the tag of top leaf %d survived the restart" % rec["top"])
    f.signs(A, "A without the fault", False, same_as=bytes.fromhex(rec["sig_a"]))
    rec["count"] = f.count


def damage(path, rec):
    img = bytearray(pathlib.Path(path).read_bytes())
    leaf = rec["top"]
    off = E.TAG_OFF + (leaf // E.TAGS_PER_PG) * E.PAGE + (leaf % E.TAGS_PER_PG) * E.TAG_SLOT
    check(img[off + 30] == 0x7A, "the NVM image holds a tag for top leaf %d (the store is at offset 0 of the image)" % leaf)
    img[off + 5] ^= 1
    pathlib.Path(path).write_bytes(img)
    note("one bit of that record flipped in the image")


def phase3(dev, name, k, rec):
    r = E.Reference(bytes.fromhex(k["seed"]))
    A, B, Cl = (bytes.fromhex(rec[x]) for x in ("A", "B", "Cl"))
    f = Faults(dev, r)
    i = dev.info()
    check(name == E.NAME_TEST and i["cm"] == E.CM_ALL and i["count"] == rec["count"],
          "the TEST build on that image: counter %d, no fault injector (countermeasures 3F)" % i["count"])
    check(dev.sw(E.CLA_TEST, E.FAULT, MIDDLE_ROOT) == E.SW_INS, "no fault-injection command in the TEST build (6D00)")
    for nm, m in (("A", A), ("B", B)):
        sig, sw = f.sign(m)
        check(sig is None and sw == E.SW_STORE and dev.info()["count"] == f.count, "%s, whose top leaf's record is damaged: refused (B002), fail closed" % nm)
    f.signs(Cl, "C', another top leaf", True)


# ---- a failure through the screen ----

def screen(dev, k):
    seed = bytes.fromhex(k["seed"])
    r = E.Reference(seed)
    dev.wait_screen(lambda s: s != "")
    dev.run_op(E.KEYGEN, seed)
    check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"], "the FAULT build, empty image: vector key 0 through E1 02")
    dev.pause()
    tops = E.TopLeaves(r)
    nonce = [0]

    def next_tx(first=None):
        """A SIGN_TX whose top leaf is new (first=True), has signed (False), or either (None)."""
        for _ in range(20000):
            nonce[0] += 1
            T, m = E.tx_of(nonce[0])
            if first is None or tops.first(m) == first:
                return T, m
        raise RuntimeError("no transaction found under a %s top leaf" % ("new" if first else "used"))

    def review(T, ticks, approve, during=None):
        dev.send_sign_tx(T)
        time.sleep(0.2)
        dev.tick(ticks)
        if during:
            during()
        dev.walk_to("Sign transaction")
        if not approve:
            dev.press("right")
        dev.press("both")
        resp, n = dev.ticks_until_answer()
        return resp, n, dev.screen()

    def clean(what):
        T, m = next_tx()
        resp, n, scr = review(T, 400, True)
        sig, sw = dev.read_signature()
        check(resp == (m + b"\x16\x0e", E.SW_OK) and sig == r.sign(m), "%s: a SIGN_TX with no fault armed signs to the reference" % what)
        tops.signed(m)
        dev.home()

    for point, when, first in ((FORS_KEY, "found during the review", None), (WALK_MISS, "found during the review", None),
                               (WALK2, "the second walk, after the approval", None), (TOP_SIBLING, "the top path, after the approval", None),
                               (UNAPPROVE_VERIFY, "the approval word, inside the verification", None),
                               (SKIP_COUNT, "the counter write", None), (UNAPPROVE_TAG, "after the tag write, at a first use", True)):
        for approve in (True, False):
            if point in (UNAPPROVE_VERIFY, SKIP_COUNT, UNAPPROVE_TAG) and not approve:
                continue
            count0 = dev.key_info()["count"]
            T, m = next_tx(first)
            check(dev.sw(E.CLA_TEST, E.FAULT, point) == E.SW_OK, "fault point %d armed (E1 0B)" % point)
            busy = []
            resp, n, scr = review(T, 700, approve, during=lambda: busy.append((dev.xfer(E.CLA, E.GET_VERSION, timeout_s=3), dev.screen())))
            st = dev.sched_stats()
            check(busy[0][0] == (b"", E.SW_BUSY) and "Review transaction" in busy[0][1],
                  "point %d (%s), after 700 ticks: the review is on screen (%r) and the answer is owed (GET_VERSION: 6901)"
                  % (point, when, busy[0][1]))
            if approve:
                check(resp == (b"", E.SW_FAULT) and "Signing failed" in scr,
                      "  approved: the answer %s (expect B003) after %d tick(s); the screen says %r" % ("%04X" % resp[1] if resp else None, n, scr))
            else:
                check(resp == (b"", E.SW_DENY) and "rejected" in scr, "  rejected: the answer %s (expect 6985); the screen says %r"
                      % ("%04X" % resp[1] if resp else None, scr))
            dev.home()
            ok = dev.sw(E.CLA, E.GET_SIGNATURE, 0) == E.SW_SEQUENCE and dev.sw(E.CLA_TEST, E.GET_SIG, 0) == E.SW_SEQUENCE \
                and dev.key_info()["count"] == count0
            check(ok, "  nothing can be read (E0 08 and E1 05: B005), the counter is unchanged (%d); slices before the approval %d"
                  % (count0, st["slices_pre"]))
            if point == UNAPPROVE_TAG:
                tops.signed(m)          # its tag stays (6.7 row 4)
                T41, m41 = T, m
            if not approve and point != FORS_KEY and point != WALK_MISS:
                # the fault was not reached by the rejected signature (it sits after the approval): a headless one refuses it
                check(E.sw_of(lambda: dev.run_op(E.SIGN, m)) == E.SW_FAULT, "  (the armed fault, not reached, is refused in a headless signature)")
            if not approve and point in (FORS_KEY, WALK_MISS):
                check(dev.sw(E.CLA_TEST, E.FAULT, 0) == E.SW_OK, "  (the injector disarmed with point 0)")
            # Two failed or rejected reviews use the credit of 7.7: a released signature gives it back.
            clean("  then")
    resp, n, scr = review(T41, 400, True)
    sig, sw = dev.read_signature()
    _, phases = dev.stats()
    check(resp is not None and resp[1] == E.SW_OK and sig == r.sign(m41) and phases[7] == E.TREE_PERMS,
          "the transaction of point 41 again, no fault: the reference's signature, under the tag that point 41 left (trees again "
          "%d: the middle tree built once)" % phases[7])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, default=0)
    ap.add_argument("--screen", action="store_true")
    ap.add_argument("--damage", default=None, help="the NVM image to damage (no emulator)")
    ap.add_argument("--json", required=True)
    args = ap.parse_args()
    k = E.VECTORS["keys"][0]
    J = pathlib.Path(args.json)
    rec = json.loads(J.read_text()) if J.exists() else {}
    if args.damage:
        damage(args.damage, rec)
        E.finish("speculos_faults")
    dev = E.Dev()
    name, version = dev.running_app()
    if args.screen:
        screen(dev, k)
    elif args.phase == 0:
        phase0(dev, name, k)
    elif args.phase == 1:
        phase1(dev, k, rec)
    elif args.phase == 2:
        phase2(dev, k, rec)
    elif args.phase == 3:
        phase3(dev, name, k, rec)
    dev.close()
    J.write_text(json.dumps(rec, indent=1) + "\n")
    E.finish("speculos_faults")


if __name__ == "__main__":
    main()
