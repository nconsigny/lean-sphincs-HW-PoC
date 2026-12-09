"""The fault countermeasures of the app (0.7.0: lean-sphincs commit 898685d, standard profile) under Speculos,
through its APDUs. Run by tests/emu/speculos_faults.sh in phases that share one NVM image:

  --phase 0   the fault-injection build (scripts/build.sh fault; APDU 0B arms one fault for the next
              signature or key generation): key generation of vector key 0 with the squeeze of the
              surrogates disturbed: its last step is refused (B003), there is no key; the emulator is
              then stopped
  --phase 1   the same build, image reloaded: the key generation resumes at its last unit and gives the
              vector's public key; A signed (the first signature under its top leaf); B, under the same
              top leaf, with a faulted middle tree: refused (B003), nothing to read, counter unchanged;
              B without the fault: its top key signs what A's did; a faulted FORS key, bottom tree,
              counter search, a faulted middle tree at a top leaf's first signature (either
              computation), the squeeze of the secrets of a FORS tree and of the chain starts of the
              signing key of the bottom tree, of the middle tree and of the top tree, a disturbed
              top path (its first node, its last surrogate), the absorb of the call for the secrets of
              a FORS tree and for the chain starts of the signing key of the bottom tree and of the
              middle tree (either computation), and a second computation not made at all (the FORS
              key, the bottom tree, the middle tree, a counter search: the gate of check bits): each
              refused; a power cut right after the tag write of D
  --phase 2   the same build, image reloaded: the counter; D signs under the tag written before the
              cut; A with a faulted middle tree is refused (the tag survived the restart); A without
              the fault gives the same bytes as before
  --damage    (no emulator) flips one bit of the tag record of A's top leaf in the NVM image
  --phase 3   the TEST build of dist/ on that image: A and B (that top leaf) are refused (B002), C
              (another top leaf) signs; this build has no fault-injection APDU

Signatures are verified by tests/signer/ref.py. Times are emulation wall-clock, not device times.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

from speculos_apdu import ApduError, Speculos
from speculos_app import CLA, CM_ALL, FAULT, GET_SIG, INFO, KEYGEN, PUBKEY, SIGN, check, info, read_sig, run_op, run_op_continue, sw_of
import speculos_app

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import refx  # noqa: E402

ref = refx.ref
FORS_KEY, BOTTOM_ROOT, MIDDLE_ROOT, COUNTER0, CUT_AFTER_TAG = 1, 2, 3, 4, 9
MIDDLE_ROOT2, TOP_SIBLING, SURROGATE = 10, 11, 12       # lsf_dev.h, LSF_FP_*
FORS_SECRETS, BOTTOM_SECRETS, MIDDLE_SECRETS, MIDDLE_SECRETS2, TOP_SECRETS, KG_SURROGATES = 13, 15, 17, 18, 19, 20
FORS_ABSORB, FORS_ABSORB2, BOTTOM_ABSORB, BOTTOM_ABSORB2, MIDDLE_ABSORB, MIDDLE_ABSORB2 = 22, 23, 24, 25, 26, 27
SKIP_FORS2, SKIP_BOTTOM2, SKIP_MIDDLE2, SKIP_RECHECK0 = 28, 29, 30, 31
TAG_OFF, TAG_SLOT, TAGS_PER_PG, PAGE = 55296, 32, 16, 512    # lsf_dev.h: the tags in the store, which is at offset 0 of the NVM image
L2 = 4670                                                # offset of the top layer in a signature (lsf.h, LSF_OFF_LAYER2)
TOP_WOTS = slice(L2, L2 + 4 + 36 * 18)
FORS_PERMS, TREE_PERMS = 16 * 2183 + 3, 32 * 551 + 31    # the FORS key; a lower tree
SW_STORE, SW_FAULT, SW_SEQUENCE = 0xB002, 0xB003, 0xB005


def msg(i):
    return hashlib.sha256(b"speculos faults %d" % i).digest() + bytes(4)


def top_leaf(k, m):
    """The top leaf the randomizer walk lands on for m under vector key k (ref.py's sign, its walk only)."""
    P, prf, root = (bytes.fromhex(k[x]) for x in ("P", "prf", "root"))
    R0, i = int.from_bytes(ref.keccak256(prf + P + ref.FRAME + m)[:ref.N], "big"), 0
    while True:
        index, _ = ref.digest(((R0 + i) % 2**(8 * ref.N)).to_bytes(ref.N, "big"), P, root, m)
        if ref.position(index, 2)[1] < 2**ref.STANDARD:
            return ref.position(index, 2)[1]
        i += 1


def sign(dev, m, fault=0):
    """(signature or None, status word)"""
    if fault:
        dev.apdu(CLA, FAULT, fault)
    try:
        run_op(dev, SIGN, m)
    except ApduError as e:
        return None, e.sw
    return read_sig(dev), 0x9000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, default=0)
    ap.add_argument("--damage", default=None, help="the NVM image to damage (no emulator)")
    ap.add_argument("--json", required=True)
    args = ap.parse_args()
    k = json.load(open(ROOT / "tests" / "signer" / "vectors.json"))["keys"][0]
    pk = bytes.fromhex(k["pk"])
    J = pathlib.Path(args.json)
    rec = json.loads(J.read_text()) if J.exists() else {}

    if args.damage:
        img = bytearray(pathlib.Path(args.damage).read_bytes())
        leaf = rec["top"]
        off = TAG_OFF + (leaf // TAGS_PER_PG) * PAGE + (leaf % TAGS_PER_PG) * TAG_SLOT
        check(img[off + 30] == 0x7A, "the NVM image holds a tag for top leaf %d (the store is at offset 0 of the image)" % leaf)
        img[off + 5] ^= 1
        pathlib.Path(args.damage).write_bytes(img)
        print("      one bit of that record flipped in the image")
        return finish()

    dev = Speculos()
    name, version = dev.running_app()
    if args.phase == 0:
        i = info(dev)
        check(name == "leanSPHINCS final FAULT" and i["cm"] == CM_ALL | 0x80, "the fault-injection build: %r %s, INFO countermeasures %#04x" % (name, version, i["cm"]))
        check(sw_of(lambda: dev.apdu(CLA, FAULT, 99)) == 0x6A86, "an unknown fault point is refused")
        dev.apdu(CLA, FAULT, KG_SURROGATES)
        sw = sw_of(lambda: run_op(dev, KEYGEN, bytes.fromhex(k["seed"])))
        i = info(dev)
        check(sw == SW_FAULT and i["status"] == 1 and i["kg"] == 36 and sw_of(lambda: dev.apdu(CLA, PUBKEY)) == 0x6985
              and sw_of(lambda: dev.apdu(CLA, SIGN, 0, 0, bytes(36))) == 0x6985,
              "key generation with the squeeze of the surrogates disturbed: its last step is refused (B003); no key, no "
              "public key, no signature (6985); INFO: key generation, 36 pages done; the emulator is now stopped")
    elif args.phase == 1:
        i = info(dev)
        check(i["status"] == 1 and i["kg"] == 36, "after the restart: key generation in progress, 36 pages done")
        n, total, _ = run_op_continue(dev, KEYGEN)
        check(dev.apdu(CLA, PUBKEY) == pk and info(dev)["count"] == 0,
              "the last unit repeated without the fault (%d APDU, %s permutations): public key = vector, counter 0" % (n, f"{total:,}"))
        # A and B under one top leaf; C, D and E under top leaves of their own.
        tops, by_top, pair, j = {}, {}, None, 0
        while pair is None or len(by_top) < 6:
            m = msg(j)
            tops[m] = top_leaf(k, m)
            if pair is None and tops[m] in by_top:
                pair = (by_top[tops[m]], m)
            by_top.setdefault(tops[m], m)
            j += 1
        A, B = pair
        C, D, E = [m for m in by_top.values() if tops[m] != tops[A]][:3]
        rec.update(A=A.hex(), B=B.hex(), C=C.hex(), D=D.hex(), top=tops[A])
        print("      %d messages walked; A and B share top leaf %d" % (j, tops[A]))
        sa, _ = sign(dev, A)
        check(sa is not None and ref.verify(pk, A, sa), "A, the first signature under top leaf %d: verified by ref.py" % tops[A])
        st = dev.apdu(CLA, speculos_app.STATS)
        ph = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(9)]
        check(ph[6] == FORS_PERMS and ph[7] == 2 * TREE_PERMS and ph[8] > 0, "  its second computations: FORS %d, both lower trees %d, counter searches %d permutations" % (ph[6], ph[7], ph[8]))
        sb, sw = sign(dev, B, MIDDLE_ROOT)
        check(sb is None and sw == SW_FAULT and sw_of(lambda: dev.apdu(CLA, GET_SIG, 0)) == SW_SEQUENCE and info(dev)["count"] == 1,
              "B, same top leaf, a faulted middle tree: refused (B003), no signature to read, counter 1")
        sb, _ = sign(dev, B)
        check(sb is not None and ref.verify(pk, B, sb) and sb[TOP_WOTS] == sa[TOP_WOTS], "B without the fault: verified, its top key signs exactly what A's did")
        st = dev.apdu(CLA, speculos_app.STATS)
        ph = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(9)]
        check(ph[7] == TREE_PERMS, "  the middle tree was built once (the tag covers it): trees again %d permutations" % ph[7])
        sf, sw = sign(dev, B, MIDDLE_SECRETS)
        check(sf is None and sw == SW_FAULT and info(dev)["count"] == 2,
              "B with the squeeze of the chain starts of the middle tree's signing key disturbed: refused by the tag (B003), counter 2")
        for what, point, m in (("FORS key", FORS_KEY, C), ("bottom tree", BOTTOM_ROOT, C), ("counter search of the middle layer", COUNTER0 + 1, C),
                               ("middle tree at a top leaf's first signature", MIDDLE_ROOT, E),
                               ("middle tree at a top leaf's first signature, its second computation", MIDDLE_ROOT2, E),
                               ("top path (its first node, from the kept subtree)", TOP_SIBLING, C),
                               ("top path (its last node, a surrogate)", SURROGATE, C),
                               ("squeeze of a FORS tree's secrets", FORS_SECRETS, C),
                               ("squeeze of the chain starts of the bottom tree's signing key", BOTTOM_SECRETS, C),
                               ("squeeze of the chain starts of the middle tree's signing key, at a top leaf's first signature", MIDDLE_SECRETS, E),
                               ("squeeze of the chain starts of the middle tree's signing key, in the second build", MIDDLE_SECRETS2, E),
                               ("squeeze of the chain starts of the top one-time key", TOP_SECRETS, C),
                               ("absorb of the call for a FORS tree's secrets", FORS_ABSORB, C),
                               ("absorb of the call for a FORS tree's secrets, in the second computation", FORS_ABSORB2, C),
                               ("absorb of the call for the chain starts of the bottom tree's signing key", BOTTOM_ABSORB, C),
                               ("absorb of the call for the chain starts of the bottom tree's signing key, in the second build", BOTTOM_ABSORB2, C),
                               ("absorb of the call for the chain starts of the middle tree's signing key, at a top leaf's first signature", MIDDLE_ABSORB, E),
                               ("absorb of the call for the chain starts of the middle tree's signing key, in the second build", MIDDLE_ABSORB2, E),
                               ("control flow (the second computation of the FORS key is not made: the gate of check bits)", SKIP_FORS2, C),
                               ("control flow (the second build of the bottom tree is not made: the gate)", SKIP_BOTTOM2, C),
                               ("control flow (the second build of the middle tree is not made at a top leaf's first signature: the gate)", SKIP_MIDDLE2, E),
                               ("control flow (the second counter search of the bottom layer is not made: the gate)", SKIP_RECHECK0, C),
                               ("control flow (the second counter search of the top layer is not made: the gate)", SKIP_RECHECK0 + 2, C)):
            sf, sw = sign(dev, m, point)
            check(sf is None and sw == SW_FAULT and info(dev)["count"] == 2, "a faulted %s: refused (B003), counter 2" % what)
        sc, _ = sign(dev, C)
        check(sc is not None and ref.verify(pk, C, sc) and info(dev)["count"] == 3, "C without a fault: verified, counter 3")
        sd, sw = sign(dev, D, CUT_AFTER_TAG)
        check(sd is None and info(dev)["count"] == 3, "D stopped right after its tag write (as a power cut would): nothing released, counter 3; the emulator is now stopped")
        rec.update(sig_a=sa.hex())
    elif args.phase == 2:
        A, D = bytes.fromhex(rec["A"]), bytes.fromhex(rec["D"])
        check(info(dev)["count"] == 3 and dev.apdu(CLA, PUBKEY) == pk, "after the restart: the key, counter 3")
        sd, _ = sign(dev, D)
        check(sd is not None and ref.verify(pk, D, sd) and info(dev)["count"] == 4, "D signs under the tag written before the cut; counter 4")
        st = dev.apdu(CLA, speculos_app.STATS)
        ph = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(9)]
        check(ph[7] == TREE_PERMS, "  (its middle tree built once: the tag was found in flash)")
        sf, sw = sign(dev, A, MIDDLE_ROOT)
        check(sf is None and sw == SW_FAULT, "A with a faulted middle tree: refused (B003): the tag of top leaf %d survived the restart" % rec["top"])
        sa, _ = sign(dev, A)
        check(sa is not None and sa.hex() == rec["sig_a"], "A without the fault: the same bytes as before the restart")
    elif args.phase == 3:
        A, B, C = (bytes.fromhex(rec[x]) for x in "ABC")
        i = info(dev)
        check(name == "leanSPHINCS final TEST" and i["cm"] == CM_ALL and i["count"] == 5, "the TEST build of dist/ on that image: counter 5, no fault injector")
        check(sw_of(lambda: dev.apdu(CLA, FAULT, MIDDLE_ROOT)) == 0x6D00, "no fault-injection APDU in the build of dist/ (6D00)")
        for nm, m in (("A", A), ("B", B)):
            sf, sw = sign(dev, m)
            check(sf is None and sw == SW_STORE, "%s, whose top leaf's record is damaged: refused (B002), fail closed" % nm)
        sc, _ = sign(dev, C)
        check(sc is not None and ref.verify(pk, C, sc) and info(dev)["count"] == 6, "C, another top leaf: signs; counter 6")
    dev.close()
    J.write_text(json.dumps(rec, indent=1) + "\n")
    return finish()


def finish():
    if speculos_app.FAILS:
        print("FAILED: %d" % len(speculos_app.FAILS))
        sys.exit(1)


if __name__ == "__main__":
    main()
