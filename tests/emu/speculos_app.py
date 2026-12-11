"""The app (ledger-app, 0.8.0: lean-sphincs commit 898685d, standard profile) under Speculos, its TEST builds
through the test commands of CLA 0xE1 (doc/DESIGN.md 4.5, 12.4), against tests/signer/vectors.json, the
reference (tests/signer/ref.py) and the native signer (tests/signer/lsf_cli.c, built by speculos_app.sh). Every
permutation count is compared with the cost of doc/DESIGN.md 6.4 and 8.1 computed from the reference's walk and
counters, and with the native signer's. Run by tests/emu/speculos_app.sh in phases that share one NVM image:

  --phase 1   TEST build: INFO, GET_KEY_INFO, the refusals of the test commands (no fault injector, no key from a
              device secret, SET_SLICE's bounds, DERIVE_PROBE's parameters), DERIVE_PROBE's answer; key generation
              begun and left after two APDUs (the emulator is then stopped: the page in progress is lost)
  --phase 2   TEST build, image reloaded: key generation resumed to the end, public key = vector, the
              permutations of the two runs = 568,025 + what the restart lost; two signatures (the app's own step,
              a test budget) = vectors, each the first under its top leaf; counter 2; refusals (budget over the
              cap, wrong lengths and parameters, reading a signature that is not ready)
  --phase 3   TEST build, image reloaded: the key and the counter (2) survived; a third signature; counter 3; rule 5 of
              4.4: a released signature stays readable through the commands that start no operation and is wiped by
              each that does, also when it is refused
  --damage-header IMAGE   (no emulator) flips one bit of the newest header of the NVM image, the one that says
              READY; the other slot holds the header written before it ("key generation, 36 pages done")
  --phase 5   TEST build on that image: no key, key generation in progress at 36 pages; KEYGEN P1 = 1 repeats
              the last unit: the same key WITH its counter and its tags (a message that has signed signs
              again with the same bytes, its middle tree built once); the counter goes on
  --phase 4   the default build on the TEST build's image: the key is not loaded (another mode: key state 4), no
              signature; the test commands do not exist (CLA 0xE1: 6E00 for every INS)
  --device    the default build, empty image, through its screen: a key from Speculos' recovery phrase (the key
              of doc/DESIGN.md 8.3), two SIGN_TX signatures = the reference's for that seed
  --phase 6   TEST build, empty image: under vector key 0, a message whose signature takes 4 computing APDUs at
              the app's own step; then the vector `long_walk` (another key): its walk of 4,450 digests is more
              than one run of 4,096
  --lifetime3 the TEST build with LSF_LIFETIME=3: three signatures through CLA 0xE1, then a SIGN_TX through CLA
              0xE0 answers 0xB001 before any screen, GET_KEY_INFO reports 3 of 3

Times are emulation wall-clock on this host, not device times.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import time

import lsf_emu as E
from lsf_emu import check, note, sw_of

ROOT = E.ROOT
ref = E.ref
# Under vector key 0, a message whose counter searches are long: its signature (the first under its top leaf) takes 4
# computing APDUs at the app's own step of 60,000 (tests/signer/check.py, FOUR_STEPS_MESSAGE)
FOUR_APDUS_MESSAGE = hashlib.sha256(b"four apdus 1719").digest() + bytes(4)
PAGE_PERMS = 15435          # a page of 28 leaves at key generation: 28 x 551, its check, the header's (8.1)


class Phase:
    def __init__(self, args):
        self.args = args
        v = E.VECTORS
        self.v, self.k = v, v["keys"][0]
        self.seed = bytes.fromhex(self.k["seed"])
        self.J = pathlib.Path(args.json) if args.json else None
        self.rec = json.loads(self.J.read_text()) if self.J and self.J.exists() else {}
        self.cli = E.Native(args.cli) if args.cli else None
        self.max_apdu = self.rec.get("max_apdu_perms", {})

    def save(self):
        self.rec["max_apdu_perms"] = self.max_apdu
        if self.J:
            self.J.write_text(json.dumps(self.rec, indent=1) + "\n")

    def apdus(self, what, per, budget):
        """The permutations of each computing APDU of an operation: each at most its budget and the largest sub-step
        or run overshoot the slice rule allows (6.2), the most of them recorded."""
        bound = max(budget + E.RUN_OVER, E.ATOM_POST) if what == "sign" else budget + E.ATOM_KEYGEN
        self.max_apdu[what] = max(self.max_apdu.get(what, 0), max(per))
        return max(per) <= bound

    def native_keygen(self, seed):
        if self.cli:
            return self.cli.keygen(seed)
        return None

    def sign_checked(self, dev, reference, tops, m, budget=None, what="", vector=None):
        """A signature through E1 04 / E1 05: equal to the vector (or the reference), its permutations = the cost from
        the reference's walk and counters = the native signer's, in total and in each phase."""
        first = tops.first(m)
        per, total = dev.run_op(E.SIGN, m, budget)
        sig = dev.read_sig()
        st_total, phases = dev.stats()
        cost = reference.cost(m, first)
        nat = self.cli.sign(m) if self.cli else None
        want = bytes.fromhex(vector) if vector else reference.sign(m)
        ok_nat = nat is None or (nat.get("sig") == sig and nat["perms"] == total and nat["phases"] == phases)
        check(sig == want and total == st_total == cost["total"] and phases == cost["phases"] and ok_nat
              and self.apdus("sign", per, budget or E.LSF_SLICE),
              "%s= %s (%d APDUs, %s permutations = the cost from the reference's walk (w %d) and counters%s%s; phases %s; "
              "at most %s in one APDU)" % (what, "the vector" if vector else "the reference", len(per), f"{total:,}",
                                           reference.walk(m)[0], ", the first under its top leaf" if first else "",
                                           " = the native signer's" if nat else "", phases, f"{max(per):,}"))
        tops.signed(m)
        return sig, total, phases, per


def phase1(P, dev, name, version):
    check(name == E.NAME_TEST and version == "0.8.0", "TEST build: app name %r, version %s" % (name, version))
    i = dev.info()
    check(i["version"] == E.VERSION and i["params"] == E.PARAMS and i["status"] == 0 and i["count"] == 0 and i["kg"] == 0
          and i["flags"] == 0x01, "E1 01 INFO: version 0.8.0; n 18, layers 18 5 5, FORS 16 x 10, WOTS+C 36 x 16, T 340, kept 10; "
          "no key; flags 01 (a TEST build) (%s)" % i["raw"])
    check(i["cm"] == E.CM_ALL, "INFO: every fault countermeasure (the walk run twice too), no fault injector (%#04x)" % i["cm"])
    ki = dev.key_info()
    check(ki["state"] == 0 and ki["lifetime"] == E.LIFETIME and ki["flags"] == 0x03 and ki["cm"] == E.CM_ALL and ki["per_mille"] == 0,
          "E0 0A GET_KEY_INFO: no key, lifetime 287,700, flags 03 (TEST build, seed kept), countermeasures 3F (%s)" % ki["raw"])
    check(dev.xfer(E.CLA, E.GET_VERSION) == (bytes(E.VERSION), E.SW_OK) and dev.xfer(E.CLA, E.GET_APP_NAME) == (E.NAME_TEST.encode(), E.SW_OK),
          "E0 03, E0 04: 00 08 00 and the name")
    check(dev.sw(E.CLA_TEST, E.FAULT, 1) == E.SW_INS, "no fault-injection command in this build (E1 0B: 6D00)")
    check(dev.sw(E.CLA_TEST, 0x07) == E.SW_INS and dev.sw(E.CLA_TEST, 0x09) == E.SW_INS and dev.sw(E.CLA_TEST, 0x0F) == E.SW_INS
          and dev.sw(E.CLA_TEST, 0x00) == E.SW_INS, "E1 00, 07, 09, 0F: 6D00 (0.7.0's numbering, nothing else)")
    check(dev.sw(E.CLA_TEST, E.KEYGEN, 0, 0, b"") == E.SW_NOT_AVAILABLE, "a TEST build makes no key from a device secret (E1 02 without a seed: B006)")
    check(dev.sw(E.CLA, E.GENERATE_KEY) == E.SW_NOT_AVAILABLE and dev.sw(E.CLA, E.GENERATE_KEY, 2) == E.SW_P1P2,
          "E0 09 GENERATE_KEY: B006 in a TEST build (after its P1 check: P1 = 2 is 6A86)")
    check(dev.xfer(E.CLA_TEST, E.NOP) == (b"", E.SW_OK) and dev.sw(E.CLA_TEST, E.NOP, 1) == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.INFO, 0, 0, b"x") == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.INFO, 0, 1) == E.SW_P1P2,
          "NOP 9000; NOP P1 = 1: 6A86; INFO with data: 6700, with P2 = 1: 6A86")
    check(dev.sw(E.CLA_TEST, E.KEYGEN, 0, 0, P.seed[:31]) == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.KEYGEN, 0, 1, P.seed) == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.KEYGEN, 2) == E.SW_P1P2 and dev.sw(E.CLA_TEST, E.KEYGEN, 1) == E.SW_SEQUENCE,
          "KEYGEN: a 31-byte seed 6700, P2 = 1 6A86, P1 = 2 6A86, a step with none in progress B005")
    check(dev.sw(E.CLA_TEST, E.RESET, 0, 0, b"RESEX") == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.RESET, 1, 0, b"RESET") == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.PUBKEY) == E.SW_DENY and dev.sw(E.CLA_TEST, E.GET_SIG, 0) == E.SW_SEQUENCE
          and dev.sw(E.CLA_TEST, E.GET_SIG, 24) == E.SW_P1P2,
          "RESET without its word 6700, with P1 = 1 6A86; GET_PUBKEY without a key 6985 (0.7.0's \"no key\"); GET_SIG 0: B005, 24: 6A86")
    # The three additions of 0.8.0
    d, sw = dev.xfer(E.CLA_TEST, E.DERIVE_PROBE)
    P.rec["derive_probe"] = d.hex()
    check(sw == E.SW_OK and len(d) == 4, "E1 0E DERIVE_PROBE: the derivation's result code, 4 bytes: %s (0 = accepted: Speculos "
          "derives this build's own label LEANSPHINCS-TEST)" % d.hex())
    check(d == bytes(4), "  DERIVE_PROBE under Speculos: 00000000")
    check(dev.sw(E.CLA_TEST, E.DERIVE_PROBE, 1) == E.SW_P1P2 and dev.sw(E.CLA_TEST, E.DERIVE_PROBE, 0, 1) == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.DERIVE_PROBE, 0, 0, b"\x00") == E.SW_WRONG_LENGTH,
          "DERIVE_PROBE with P1 or P2 not 0: 6A86; with data: 6700")
    check(dev.xfer(E.CLA_TEST, E.GET_SCHED_STATS) == (bytes(32), E.SW_OK) and dev.sw(E.CLA_TEST, E.GET_SCHED_STATS, 1) == E.SW_P1P2,
          "E1 0C GET_SCHED_STATS before any operation of the screen: 32 zero bytes; with P1 = 1: 6A86")
    bad = [(49, 1700), (500, 49), (2501, 1700), (500, 2501), (0, 0), (2 ** 32 - 1, 1700)]
    check(all(dev.set_slice(r, f) == E.SW_OVER_CAP for r, f in bad), "E1 0D SET_SLICE: a budget under 50 or over 2,500: B008 (%s)" % bad)
    check(dev.set_slice(50, 50) == E.SW_OK and dev.set_slice(2500, 2500) == E.SW_OK and dev.set_slice(500, 1700) == E.SW_OK,
          "SET_SLICE 50/50, 2,500/2,500, 500/1,700: 9000")
    check(dev.sw(E.CLA_TEST, E.SET_SLICE, 0, 0, bytes(7)) == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.SET_SLICE, 1, 0, bytes(8)) == E.SW_P1P2,
          "SET_SLICE with 7 bytes 6700, with P1 = 1 6A86")
    # Key generation begun: the first APDU (the begin and a step of 60,000), a second of 20,000; then the emulator stops.
    out = dev.apdu(E.CLA_TEST, E.KEYGEN, 0, 0, P.seed)
    out2 = dev.apdu(E.CLA_TEST, E.KEYGEN, 1, 0, (20000).to_bytes(4, "big"))
    per = [int.from_bytes(out[1:5], "big"), int.from_bytes(out2[1:5], "big")]
    i = dev.info()
    ki = dev.key_info()
    pages = i["kg"]
    check(out[0] == 1 and out2[0] == 1 and i["status"] == 1 and pages == (sum(per) - 1) // PAGE_PERMS and pages >= 4
          and P.apdus("keygen", per[:1], E.LSF_SLICE) and P.apdus("keygen", per[1:], 20000)
          and per[0] > E.LSF_SLICE - 30 * E.ATOM_KEYGEN and per[1] > 20000 - 30 * E.ATOM_KEYGEN,
          "key generation begun: %s and %s permutations in two APDUs (budgets 60,000 and 20,000), %d pages of leaves done "
          "(15,435 each, after the begin's 1; a step counts a page write as 15 units, so it ends a little under its budget in "
          "permutations)" % (f"{per[0]:,}", f"{per[1]:,}", pages))
    check(ki["state"] == 1 and 0 < ki["per_mille"] < 1000, "GET_KEY_INFO: key generation interrupted, %d per mille" % ki["per_mille"])
    P.rec.update(phase1_kg_pages=pages, phase1_kg_perms=sum(per), phase1_per_mille=ki["per_mille"])
    note("the emulator is now stopped: the leaves of the page in progress (%s permutations) are lost, as on a device"
         % f"{sum(per) - 1 - pages * PAGE_PERMS:,}")


def phase2(P, dev):
    k = P.k
    i = dev.info()
    check(i["status"] == 1 and i["kg"] == P.rec["phase1_kg_pages"] and dev.key_info()["per_mille"] <= P.rec["phase1_per_mille"],
          "after the restart: key generation at page %d, %d per mille (what was done of the page in progress is lost)"
          % (i["kg"], dev.key_info()["per_mille"]))
    t0 = time.perf_counter()
    per, total = dev.run_continue(E.KEYGEN)
    pk = dev.apdu(E.CLA_TEST, E.PUBKEY)
    lost = P.rec["phase1_kg_perms"] - 1 - P.rec["phase1_kg_pages"] * PAGE_PERMS
    nat = P.native_keygen(P.seed)
    # The resume derives P again (1 perm, the begin's), and the pages after the last one stored are made again.
    check(pk.hex() == k["pk"] and sum(per) == E.KEYGEN_PERMS - P.rec["phase1_kg_perms"] + lost + 1 and P.apdus("keygen", per, E.LSF_SLICE)
          and (nat is None or (nat["pk"] == pk and nat["perms"] == E.KEYGEN_PERMS and nat["writes"] == E.KEYGEN_WRITES)),
          "key generation resumed (%d more APDUs, %.0f s emulated): public key = vector; the two runs made %s + %s permutations "
          "= 568,025 (8.1, = the native signer's, with 209 writes) + the %s the restart lost + 1 (the resume derives P again)"
          % (len(per), time.perf_counter() - t0, f"{P.rec['phase1_kg_perms']:,}", f"{sum(per):,}", f"{lost:,}"))
    i, ki = dev.info(), dev.key_info()
    check(i["status"] == 2 and i["count"] == 0 and i["flags"] == 0x01 and ki["state"] == 2 and ki["per_mille"] == 1000 and ki["count"] == 0,
          "the key is ready: INFO status 2, counter 0; GET_KEY_INFO state 2, 1,000 per mille")
    # A whole key generation in steps of the app's own size on a fresh native store: what the APDUs of a key generation
    # cost (the native signer's steps; their count and their bound are those of the emulator in phase 6)
    check(sw_of(lambda: dev.apdu(E.CLA_TEST, E.GET_SIG, 0)) == E.SW_SEQUENCE, "no signature to read yet (B005)")
    check(dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes(35)) == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes(37)) == E.SW_WRONG_LENGTH,
          "a 35-byte and a 37-byte message are refused (6700)")
    check(dev.sw(E.CLA_TEST, E.SIGN, 1, 0, (E.STEP_CAP + 1).to_bytes(4, "big")) == E.SW_OVER_CAP,
          "a step budget over the cap (230,001) is refused (B008)")
    check(dev.sw(E.CLA_TEST, E.SIGN, 1, 0, bytes(3)) == E.SW_WRONG_LENGTH and dev.sw(E.CLA_TEST, E.SIGN, 2) == E.SW_P1P2
          and dev.sw(E.CLA_TEST, E.SIGN, 0, 1, bytes(36)) == E.SW_P1P2 and dev.sw(E.CLA_TEST, E.SIGN, 1) == E.SW_SEQUENCE,
          "SIGN: a 3-byte budget 6700, P1 = 2 6A86, P2 = 1 6A86, a step with no signature in progress B005")
    r = E.Reference(P.seed)
    tops = E.TopLeaves(r)
    if P.cli:
        P.cli.keygen(P.seed)
    for j, budget in ((0, None), (1, E.STEP_CAP)):
        sv = k["sigs"][j]
        m = bytes.fromhex(sv["m"])
        sig, total, phases, per = P.sign_checked(dev, r, tops, m, budget, "signature %d (budget %s) " % (j, budget or "60,000"), sv["sig"])
        P.rec.setdefault("signatures", []).append(dict(m=sv["m"], walk=sv["walk"], counters=sv["counters"], apdus=len(per),
                                                       perms=total, phases=phases))
    check(dev.info()["count"] == 2 and dev.key_info()["count"] == 2, "counter 2 (INFO and GET_KEY_INFO)")
    check(dev.xfer(E.CLA_TEST, E.GET_SCHED_STATS) == (bytes(32), E.SW_OK),
          "GET_SCHED_STATS: still zero (the signatures of CLA 0xE1 are not driven by the screen)")
    P.rec["tops"] = sorted(tops.used)


def phase3(P, dev):
    k = P.k
    i, pk = dev.info(), dev.apdu(E.CLA_TEST, E.PUBKEY)
    check(i["status"] == 2 and i["count"] == 2 and pk.hex() == k["pk"], "after the restart: the key and the counter (2) are back")
    r = E.Reference(P.seed)
    tops = E.TopLeaves(r)
    tops.used = set(P.rec["tops"])
    if P.cli:
        P.cli.keygen(P.seed)
        for sv in k["sigs"][:2]:
            P.cli.sign(bytes.fromhex(sv["m"]))
    sv = k["sigs"][2]
    P.sign_checked(dev, r, tops, bytes.fromhex(sv["m"]), None, "signature 2 ", sv["sig"])
    check(dev.info()["count"] == 3, "counter 3")
    # Rule 5 of 4.4: a released signature stays readable through the commands that do not start an operation, and is
    # wiped by each that does, before its own checks (also when it is then refused).
    keep = [("E0 03 GET_VERSION", E.CLA, E.GET_VERSION, 0, 0, b""), ("E0 0A GET_KEY_INFO", E.CLA, E.GET_KEY_INFO, 0, 0, b""),
            ("E0 05 GET_PUBLIC_KEY P1 = 0", E.CLA, E.GET_PUBLIC_KEY, 0, 0, b""), ("E1 01 INFO", E.CLA_TEST, E.INFO, 0, 0, b""),
            ("E1 06 GET_STATS", E.CLA_TEST, E.STATS, 0, 0, b""), ("E1 03 GET_PUBKEY", E.CLA_TEST, E.PUBKEY, 0, 0, b""),
            ("E1 08 NOP", E.CLA_TEST, E.NOP, 0, 0, b""), ("E1 0C GET_SCHED_STATS", E.CLA_TEST, E.GET_SCHED_STATS, 0, 0, b""),
            ("E1 04 P1 = 1 (a step with none in progress: B005)", E.CLA_TEST, E.SIGN, 1, 0, b"")]
    wipe = [("E1 04 SIGN P1 = 0 with a 35-byte message (6700)", E.CLA_TEST, E.SIGN, 0, 0, bytes(35), E.SW_WRONG_LENGTH),
            ("E1 02 KEYGEN P1 = 0 with P2 = 1 (6A86)", E.CLA_TEST, E.KEYGEN, 0, 1, P.seed, E.SW_P1P2),
            ("E1 0A RESET without its word (6700)", E.CLA_TEST, E.RESET, 0, 0, b"RESEX", E.SW_WRONG_LENGTH),
            ("E0 06 SIGN_TX chunk 0, more to come (9000)", E.CLA, E.SIGN_TX, 0, 0x80, E.tx_case("minimal")["T"][:40], E.SW_OK),
            ("E0 07 SIGN_HASH with 35 bytes", E.CLA, E.SIGN_HASH, 0, 0, bytes(35), None)]
    for j, (what, cla, ins, p1, p2, data, want) in enumerate(wipe):
        m = E.msg(b"rule 5", j)
        per, total = dev.run_op(E.SIGN, m)
        sig = dev.read_sig()
        ok = sig == r.sign(m)
        if j == 0:
            for kw, kc, ki, k1, k2, kd in keep:
                dev.xfer(kc, ki, k1, k2, kd)
            ok = ok and dev.read_sig() == sig
            check(ok, "rule 5: a released signature stays readable after %s" % ", ".join(x[0] for x in keep))
        sw = dev.sw(cla, ins, p1, p2, data)
        check(ok and (want is None or sw == want) and dev.sw(E.CLA_TEST, E.GET_SIG, 0) == E.SW_SEQUENCE,
              "rule 5: %s (%04X) wipes the released signature: E1 05 then B005" % (what, sw))
    if P.cli:
        P.cli.close()
    P.rec["count3"] = dev.info()["count"]


def damage_header(path):
    img = bytearray(pathlib.Path(path).read_bytes())
    h = [img[off:off + 272] for off in E.HDR_SLOTS]
    seq = [int.from_bytes(x[8:12], "little") for x in h]
    new = 0 if seq[0] > seq[1] else 1
    check(all(x[:5] == b"LSF1\x04" and x[5] == ord("T") for x in h) and h[new][6] == 2 and h[1 - new][6] == 1
          and int.from_bytes(h[1 - new][12:16], "little") == 36 and abs(seq[0] - seq[1]) == 1
          and all(x[70:102] == bytes(32) for x in h),
          "the NVM image: two headers of format version 4, mode 'T', the field that held SK.prf zero; the newest says READY, "
          "the other slot holds the header before it (key generation, 36 pages done)")
    img[E.HDR_SLOTS[new] + 20] ^= 1
    pathlib.Path(path).write_bytes(img)
    note("one bit of the READY header flipped in the image")


def phase5(P, dev):
    k = P.k
    i = dev.info()
    check(i["status"] == 1 and i["kg"] == 36 and i["count"] == 0 and dev.sw(E.CLA_TEST, E.PUBKEY) == E.SW_DENY
          and dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes(36)) == E.SW_DENY and dev.sw(E.CLA, E.SIGN_TX, 0, 0, E.tx_case("minimal")["T"]) == E.SW_NO_KEY,
          "the READY header damaged: no key (E1: 6985, E0 SIGN_TX: B007), INFO says key generation in progress, 36 pages done")
    per, total = dev.run_continue(E.KEYGEN)
    i = dev.info()
    check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"] and i["status"] == 2, "KEYGEN P1 = 1 (%d APDU, %s permutations): the last unit "
          "repeated, the same public key" % (len(per), f"{sum(per):,}"))
    want = P.rec["count3"]
    check(i["count"] == want, "  its counter is still %d (%d): a resumed key generation does not clear the counter of the key it makes"
          % (want, i["count"]))
    sv = k["sigs"][0]
    m = bytes.fromhex(sv["m"])
    per, total = dev.run_op(E.SIGN, m)
    _, phases = dev.stats()
    r = E.Reference(P.seed)
    cost = r.cost(m, first=False)
    check(dev.read_sig().hex() == sv["sig"] and phases == cost["phases"] and phases[7] == E.TREE_PERMS and dev.info()["count"] == want + 1,
          "  signature 0 again = vector, under its top leaf's tag (trees again: %d permutations, the bottom tree only; the cost of "
          "a top leaf that has signed): the tags were kept; counter %d" % (phases[7], want + 1))


def phase4(P, dev, name):
    check(name == E.NAME_DEFAULT, "the default build on the TEST build's image: %r" % name)
    ki = dev.key_info()
    check(ki["state"] == 4 and ki["count"] == 0 and ki["per_mille"] == 0 and ki["flags"] & 0x83 == 0 and ki["cm"] == E.CM_ALL,
          "the TEST key is not loaded by the default build (a header of another build mode: key state 4), count 0; flags without "
          "TEST, seed-in-flash or fault bits; countermeasures 3F (%s)" % ki["raw"])
    check(dev.sw(E.CLA, E.SIGN_TX, 0, 0, E.tx_case("minimal")["T"]) == E.SW_NO_KEY and dev.sw(E.CLA, E.GET_PUBLIC_KEY) == E.SW_NO_KEY
          and dev.sw(E.CLA, E.GET_SIGNATURE, 0) == E.SW_SEQUENCE, "no signature (SIGN_TX: B007), no public key (B007), nothing to read (B005)")
    bad = [ins for ins in range(256) if dev.sw(E.CLA_TEST, ins) != E.SW_CLA]
    check(not bad, "the default build has no test command: CLA 0xE1 answers 6E00 for each of the 256 INS (others: %s)" % bad)


def device(P, dev, name):
    """The default build, empty store, through its screen (the flows themselves are 12.3's, WP4's)."""
    check(name == E.NAME_DEFAULT, "default build: app name %r" % name)
    s = dev.wait_screen(lambda s: s != "")
    dev.pause()
    ki = dev.key_info()
    check(ki["state"] == 0 and ki["flags"] == 0 and ki["cm"] == E.CM_ALL, "default build, empty store: no key, flags 00, countermeasures 3F; home %r" % s)
    dev.send(E.CLA, E.GENERATE_KEY)
    time.sleep(0.15)
    dev.walk_to("Create key", exact=True)
    dev.press("both")
    r, n = dev.ticks_until_answer()
    check(r == (E.PK_SPECULOS, E.SW_OK), "GENERATE_KEY approved: the key of doc/DESIGN.md 8.3 for Speculos' recovery phrase after %d ticks" % n)
    dev.home()
    reference = E.Reference(E.SK_SEED_SPECULOS)
    check(reference.pk == E.PK_SPECULOS, "  (the reference makes the same key from the SK.seed of 8.3)")
    for j, (case, ticks) in enumerate((("minimal", 700), ("whole_and_tiny", 3))):
        c = E.tx_case(case)
        dev.send_sign_tx(c["T"])
        time.sleep(0.15)
        dev.tick(ticks)
        dev.walk_to("Sign transaction")
        dev.press("both")
        r, n = dev.ticks_until_answer()
        sig, sw = dev.read_signature()
        check(r == (c["m"] + b"\x16\x0e", E.SW_OK) and sig == reference.sign(c["m"]) and reference.verify(c["m"], sig),
              "SIGN_TX `%s` (%d ticks of review, approved, %d more to the answer): the reference's signature, verified" % (case, ticks, n))
        P.rec.setdefault("device_signatures", []).append(dict(pk=E.PK_SPECULOS.hex(), m=c["m"].hex(), sig=sig.hex()))
        dev.home()
    check(dev.key_info()["count"] == 2, "counter 2")
    check(dev.sw(E.CLA_TEST, E.INFO) == E.SW_CLA and dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes(36)) == E.SW_CLA,
          "no test command (E1 01, E1 04: 6E00)")


def phase6(P, dev, name):
    k = P.k
    check(name == E.NAME_TEST and dev.info()["status"] == 0, "test build, empty image: no key")
    per, total = dev.run_op(E.KEYGEN, P.seed)
    nat = P.native_keygen(P.seed)
    check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"] and total == sum(per) == E.KEYGEN_PERMS and P.apdus("keygen", per, E.LSF_SLICE)
          and (nat is None or len(per) == nat["steps"] - 1),
          "key 0 of the vectors: %d APDUs at the app's own step (= the native signer's steps), %s permutations (8.1); at most %s in one"
          % (len(per), f"{total:,}", f"{max(per):,}"))
    r = E.Reference(P.seed)
    tops = E.TopLeaves(r)
    sig, total, phases, per = P.sign_checked(dev, r, tops, FOUR_APDUS_MESSAGE, None, "a signature whose counter searches are long ")
    check(len(per) == 4 and ref.verify(bytes.fromhex(k["pk"]), FOUR_APDUS_MESSAGE, sig),
          "  it took %d computing APDUs at the app's own step (4 expected), verified by ref.py" % len(per))
    lw = P.v["long_walk"]
    per, total = dev.run_op(E.KEYGEN, bytes.fromhex(lw["seed"]))
    nat = P.native_keygen(bytes.fromhex(lw["seed"]))
    # Over a store that holds a tag of another key (key 0 signed one message): one permutation more, the check of that
    # record computed once to see that it is not this key's (README.md of 0.7.0, "Key generation")
    check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == lw["pk"] and dev.info()["count"] == 0 and total == E.KEYGEN_PERMS + 1
          and (nat is None or nat["perms"] == total),
          "the key of the vector long_walk over key 0's store (%d APDUs, %s permutations = 568,025 + 1 for the one tag of "
          "another key = the native signer's), counter 0" % (len(per), f"{total:,}"))
    rl = E.Reference(bytes.fromhex(lw["seed"]))
    w = rl.walk(bytes.fromhex(lw["m"]))[0]
    sig, total, phases, per = P.sign_checked(dev, rl, E.TopLeaves(rl), bytes.fromhex(lw["m"]), None, "long_walk: signature ", lw["sig"])
    check(int(lw["attempts"]) == w > 4096 and phases[0] == 2 * w + 5,
          "long_walk: its walk of %s digests is more than one run of 4,096; the walk's phase %s permutations = 2 w + 5 (the begin, "
          "the walk, the tag read, SK.prf and the base again, the walk again)" % (f"{w:,}", f"{phases[0]:,}"))


def lifetime3(P, dev, name):
    k = P.k
    check(name == E.NAME_TEST, "lifetime3 build: %r" % name)
    dev.wait_screen(lambda s: s != "")
    per, total = dev.run_op(E.KEYGEN, P.seed)
    check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"] and dev.key_info()["lifetime"] == 3,
          "vector key 0 through E1 02; GET_KEY_INFO: lifetime 3")
    r = E.Reference(P.seed)
    tops = E.TopLeaves(r)
    if P.cli:
        P.cli.keygen(P.seed)
    for j in range(3):
        sv = k["sigs"][j]
        P.sign_checked(dev, r, tops, bytes.fromhex(sv["m"]), None, "signature %d of 3 " % (j + 1), sv["sig"])
    ki = dev.key_info()
    check(ki["count"] == 3 and ki["lifetime"] == 3 and ki["state"] == 2, "GET_KEY_INFO reports 3 of 3 (%s)" % ki["raw"])
    home = dev.screen()
    c = E.tx_case("whole_and_tiny")
    rr = dev.xfer(E.CLA, E.SIGN_TX, 0, 0, c["T"], timeout_s=5)
    time.sleep(0.3)
    check(rr == (b"", E.SW_LIFETIME) and dev.screen() == home and "Review" not in dev.screen(),
          "a SIGN_TX through CLA 0xE0 answers %04X (B001, SW_LIFETIME) before any screen (the screen stays %r)" % (rr[1], home))
    check(dev.sw(E.CLA_TEST, E.GET_SIG, 0) == E.SW_SEQUENCE, "  and it wiped the signature released before it (E1 05: B005; rule 5 of 4.4)")
    check(dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes.fromhex(k["sigs"][3]["m"])) == E.SW_LIFETIME,
          "the test command SIGN (E1 04): B001 as well")
    ki = dev.key_info()
    check(ki["count"] == 3 and dev.info()["count"] == 3, "the count stays 3")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, default=0)
    ap.add_argument("--device", action="store_true")
    ap.add_argument("--lifetime3", action="store_true")
    ap.add_argument("--json", default=None)
    ap.add_argument("--cli", default=os.environ.get("LSF_CLI"), help="the native lsf_cli (speculos_app.sh builds it)")
    ap.add_argument("--damage-header", default=None, help="the NVM image whose READY header is damaged (no emulator)")
    args = ap.parse_args()
    if args.damage_header:
        damage_header(args.damage_header)
        E.finish("speculos_app")
    P = Phase(args)
    dev = E.Dev()
    name, version = dev.running_app()
    if args.device:
        device(P, dev, name)
    elif args.lifetime3:
        lifetime3(P, dev, name)
    else:
        {1: lambda: phase1(P, dev, name, version), 2: lambda: phase2(P, dev), 3: lambda: phase3(P, dev),
         5: lambda: phase5(P, dev), 4: lambda: phase4(P, dev, name), 6: lambda: phase6(P, dev, name)}[args.phase]()
    dev.close()
    P.save()
    E.finish("speculos_app")


if __name__ == "__main__":
    main()
