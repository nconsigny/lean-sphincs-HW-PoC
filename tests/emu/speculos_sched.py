"""The scheduler of the app (0.8.0: lean-sphincs commit 898685d, standard profile) in its TEST build under Speculos,
with the ticker paused and every tick sent by this script (doc/DESIGN.md 7.1, 7.3, 7.7, 12.4). A SIGN_TX is reviewed
through the emulator's buttons and GET_SCHED_STATS (E1 0C) read afterwards. Run by tests/emu/speculos_sched.sh.

What is checked, for messages under top leaves that have signed and at first uses (each with w under 1,000):

  at LSF_WAIT   at the review budgets 500 (the default), 285 and 550 (SET_SLICE, E1 0D): one slice per tick until the
                engine answers LSF_WAIT, exactly the slices that the slice rule gives from the reference's walk and
                counters (tests/signer/slices.py's model, and the native signer's steps), none after it until the
                approval although more ticks are sent; after an approval at LSF_WAIT exactly w + 1,385 permutations
                (w + 1,388 at a first use) in at most 2 slices of the finish budget (1,700); no slice over the bound
                of 6.2 (max(budget + 14, 556) before the approval, max(1,700 + 14, 865) after); the permutations
                before and after the approval = the cost of 6.4 from the reference = the native signer's; the
                signature = the reference's
  early         approved before LSF_WAIT: one slice per tick before, the rest after; the same bytes
  the credit    (7.7) three SIGN_TX rejected in a row: slices before the rejection for the first two, none for the
                third (only the 2 permutations of the begin that checks the request); a fourth, approved: no slice
                before the approval and the whole signature after it; the next one computes before approval again

Times are emulation wall-clock on this host, not device times.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

import lsf_emu as E
from lsf_emu import check, note

sys.path.insert(0, str(E.ROOT / "tests" / "signer"))
import slices  # noqa: E402  (tests/signer/slices.py: its model of the slice rule, read only)


def bound_pre(budget):
    return max(budget + E.RUN_OVER, E.ATOM_PRE)


def bound_post(budget):
    return max(budget + E.RUN_OVER, E.ATOM_POST)


class Sched:
    def __init__(self, dev, reference, cli):
        self.dev, self.r, self.cli = dev, reference, cli
        self.tops = E.TopLeaves(reference)
        self.nonce = 0
        self.count = dev.key_info()["count"]

    def tx(self, first, w_max=1000):
        """A SIGN_TX whose top leaf has signed (first=False) or not (True), with a walk of fewer than w_max digests."""
        for _ in range(20000):
            self.nonce += 1
            T, m = E.tx_of(self.nonce, b"sched")
            if self.tops.first(m) == first and self.r.walk(m)[0] < w_max:
                return T, m
        raise RuntimeError("no transaction found under a %s top leaf (has no signature been released?)" % ("new" if first else "used"))

    def model(self, m, first, review, finish=E.SLICE_FINISH, when="wait"):
        """The slice rule applied to the reference's walk and counters (slices.py): the slices before LSF_WAIT (a call
        that does no permutation is not one), whether the call that answers LSF_WAIT does none, the slices after
        the approval, and the largest slice before it."""
        w = self.r.walk(m)[0]
        before, after = slices.substeps(w - 1, self.r.counters(m), first)
        pre = []
        left = slices.run_model(before, review, pre)
        if left:
            pre.append(left)
        post = []
        if when == "wait":
            rest = slices.run_model(after, finish, post)
        else:
            rest = slices.run_model(before + after, finish, post)
        if rest:
            post.append(rest)
        return dict(pre=len(pre), idle_wait=left == 0, post=len(post), max_pre=max(pre), w=w)

    def review(self, T, ticks, choice):
        """SIGN_TX sent, `ticks` ticks, the review walked to its last page, then the choice (approve / reject)."""
        self.dev.send_sign_tx(T)
        time.sleep(0.2)
        self.dev.tick(ticks)
        self.dev.walk_to("Sign transaction")
        if choice == "reject":
            self.dev.press("right")
        self.dev.press("both")
        resp, n = self.dev.ticks_until_answer()
        st = self.dev.sched_stats()
        self.dev.home()
        return resp, n, st

    def approved(self, T, m, ticks, review, what, when="wait", deferred=False):
        first = self.tops.first(m)
        md = self.model(m, first, review, when=when if when == "wait" else None)
        cost = self.r.cost(m, first)
        resp, n, st = self.review(T, ticks, "approve")
        sig, sw = self.dev.read_signature()
        ok_sig = resp == (m + b"\x16\x0e", E.SW_OK) and sig == self.r.sign(m)
        if resp is not None and resp[1] == E.SW_OK:
            # released (whatever its bytes): its top leaf has signed and the counter has moved
            self.count += 1
            self.tops.signed(m)
        nat = None
        if self.cli:
            nat = self.cli.sign_at_wait(m, review) if when == "wait" else self.cli.sign(m, E.SLICE_FINISH, "0")
        check(ok_sig and self.dev.key_info()["count"] == self.count,
              "%s: SIGN_TX (w %d, %s), %d ticks of review, approved: 9000 m || 160E after %d more tick(s); the signature = "
              "the reference's; counter %d" % (what, md["w"], "the first under its top leaf" if first else "a top leaf that has signed",
                                              ticks, n, self.count))
        # A deferred review (7.7): the begin runs twice, once to check the request before the review (2 perms), once to sign.
        check(st["perms_pre"] + st["perms_post"] == cost["total"] + (2 if deferred else 0) and (nat is None or nat["perms"] == cost["total"]),
              "  permutations before and after the approval %s + %s = %s%s, the cost of 6.4 from the reference's walk and counters%s"
              % (f"{st['perms_pre']:,}", f"{st['perms_post']:,}", f"{cost['total']:,}", " + 2 (the begin run twice, 7.7)" if deferred else "",
                 " = the native signer's" if nat else ""))
        check(st["max_pre"] <= bound_pre(review) and st["max_post"] <= bound_post(E.SLICE_FINISH),
              "  no slice over the bound of 6.2: the largest before the approval %d (<= %d), after it %d (<= %d)"
              % (st["max_pre"], bound_pre(review), st["max_post"], bound_post(E.SLICE_FINISH)))
        check(st["ticks_post"] == n and st["ticks_post"] == st["slices_post"] - 1,
              "  after the approval: %d slice(s), the first in the turn of the approval, then one a tick (%d ticks)"
              % (st["slices_post"], st["ticks_post"]))
        return st, md, cost, first, nat

    def at_wait(self, review, first, what):
        T, m = self.tx(first)
        md = self.model(m, first, review)
        ticks = md["pre"] + (1 if md["idle_wait"] else 0) + 5
        st, md, cost, first, nat = self.approved(T, m, ticks, review, what)
        check(st["ticks_pre"] == ticks and st["slices_pre"] == md["pre"] and st["max_pre"] == md["max_pre"]
              and (nat is None or (nat["pre_calls"] == md["pre"] + (1 if md["idle_wait"] else 0) and nat["post_calls"] == md["post"]
                                   and nat["perms_pre"] == st["perms_pre"])),
              "  before the approval: %d ticks, %d slices = the slices of the rule at %d (slices.py's model%s), the largest %d; "
              "none after LSF_WAIT although %d more ticks were sent"
              % (st["ticks_pre"], st["slices_pre"], review, " and the native signer's steps" if nat else "", st["max_pre"],
                 ticks - md["pre"]))
        want = md["w"] + (E.POST_FIRST if first else E.POST_LATER)
        check(st["perms_post"] == want == cost["post"] and st["slices_post"] == md["post"] <= 2
              and (nat is None or nat["perms"] - nat["perms_pre"] == want),
              "  after an approval at LSF_WAIT: exactly w + %d = %s permutations (6.4) in %d slice(s) of %d (the model: %d; at most 2)"
              % (E.POST_FIRST if first else E.POST_LATER, f"{st['perms_post']:,}", st["slices_post"], E.SLICE_FINISH, md["post"]))
        return st

    def early(self, review):
        T, m = self.tx(False)
        first = False
        md = self.model(m, first, review)
        ticks = md["pre"] // 2
        st, _, cost, _, _ = self.approved(T, m, ticks, review, "approved before LSF_WAIT", when="early")
        check(st["ticks_pre"] == ticks and st["slices_pre"] == ticks and st["perms_post"] == cost["total"] - st["perms_pre"]
              and st["perms_post"] > cost["post"],
              "  one slice per tick before the approval (%d ticks, %d slices, %s permutations), the rest after it (%s)"
              % (ticks, st["slices_pre"], f"{st['perms_pre']:,}", f"{st['perms_post']:,}"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=None)
    args = ap.parse_args()
    cli_path = args.cli or os.environ.get("LSF_CLI")
    k = E.VECTORS["keys"][0]
    seed = bytes.fromhex(k["seed"])
    dev = E.Dev()
    name, version = dev.running_app()
    check(name == E.NAME_TEST and version == "0.8.0", "the TEST build: %r %s" % (name, version))
    dev.wait_screen(lambda s: s != "")
    per, total = dev.run_op(E.KEYGEN, seed)
    check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"] and total == E.KEYGEN_PERMS, "vector key 0 through E1 02 (%s permutations)" % f"{total:,}")
    cli = E.Native(cli_path) if cli_path else None
    if cli:
        cli.keygen(seed)
    dev.pause()
    r = E.Reference(seed)
    s = Sched(dev, r, cli)
    # At LSF_WAIT: the default budgets, then SET_SLICE 285 and 550 (the finish budget stays 1,700)
    for review in (E.SLICE_REVIEW, 285, 550):
        if review != E.SLICE_REVIEW:
            check(dev.set_slice(review, E.SLICE_FINISH) == E.SW_OK, "SET_SLICE %d / %d" % (review, E.SLICE_FINISH))
        for first in (True, False):
            s.at_wait(review, first, "review budget %d" % review)
    check(dev.set_slice(E.SLICE_REVIEW, E.SLICE_FINISH) == E.SW_OK, "SET_SLICE 500 / 1,700 (the constants of 7.3) again")
    s.early(E.SLICE_REVIEW)
    # The credit (7.7): it is 2 after every released signature.
    pre = []
    for j in range(3):
        T, m = s.tx(False)
        resp, n, st = s.review(T, 50, "reject")
        pre.append(st)
        check(resp == (b"", E.SW_DENY) and dev.key_info()["count"] == s.count and dev.sw(E.CLA, E.GET_SIGNATURE, 0) == E.SW_SEQUENCE,
              "rejection %d: 6985, counter %d, nothing to read; before the rejection %d ticks, %d slices, %d permutations"
              % (j + 1, s.count, st["ticks_pre"], st["slices_pre"], st["perms_pre"]))
    check(pre[0]["slices_pre"] == 50 and pre[1]["slices_pre"] == 50 and pre[2]["slices_pre"] == 0 and pre[2]["perms_pre"] == 2
          and pre[2]["ticks_pre"] == 50 and all(x["slices_post"] == x["perms_post"] == 0 for x in pre),
          "the credit: slices before the rejection for the first two (50 and 50 of 50 ticks), none for the third (only the 2 "
          "permutations of the begin that checks the request); nothing after any rejection")
    T, m = s.tx(False)
    st, md, cost, first, nat = s.approved(T, m, 50, E.SLICE_REVIEW, "the fourth, approved after 50 ticks", when="early", deferred=True)
    check(st["slices_pre"] == 0 and st["perms_pre"] == 2 and st["perms_post"] == cost["total"] and st["slices_post"] == md["post"],
          "  no slice before the approval (2 permutations: the begin's check), the whole signature after it: %s permutations "
          "(its begin again with them) in %d slices of %d" % (f"{st['perms_post']:,}", st["slices_post"], E.SLICE_FINISH))
    st = s.at_wait(E.SLICE_REVIEW, False, "the next one (the credit is 2 again)")
    check(st["slices_pre"] > 0, "  it computes before the approval again (%d slices)" % st["slices_pre"])
    note("ticks sent: %d" % dev.ticks)
    if cli:
        cli.close()
    dev.close()
    E.finish("speculos_sched")


if __name__ == "__main__":
    main()
