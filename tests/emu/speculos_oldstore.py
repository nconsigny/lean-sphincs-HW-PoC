"""A store written by an older app given to this app (0.8.0: lean-sphincs commit 898685d, standard profile; header
format version 4, a store of 88,064 bytes) under Speculos (doc/DESIGN.md 10.3, 12.4). The older apps: 0.5.0
(hypertree 22 + 6 + 6, header format version 1) and 0.6.0 (16 + 6 + 6, version 2), both with a store of 52,736 bytes,
and 0.7.0 (this scheme, 18 + 5 + 5, version 3: the seed and SK.prf in clear in the header; the store of 88,064 bytes).
The old store must have no key for this app, nothing must be signed from it, no APDU may fault, its header pages are
zeroed, and a key generation must then work; with the same seed, a 0.7.0 key that has signed keeps its counter and
its tags (10.3: the ring and the tags are bound to the key). Run by tests/emu/speculos_oldstore.sh, once per older
app, in phases that share NVM images. The test commands are those of 0.7.0 bit for bit (4.5): CLA 0xE0 for the older
builds, 0xE1 for this one; the class is taken per build.

  --phase 1   the older TEST build (from git: dist/leansphincs-final-test.elf of its commit), CLA 0xE0: its vector
              key 0, its first vector signature; counter 1. The emulator is stopped: its NVM image is the old store
              (the script pads it with zeros to this app's NVM object)
  --phase 2   this TEST build on that image: no key (INFO status 0, no load error), no public key (6985), no
              signature (6985), nothing in progress (B005); GET_KEY_INFO state 0; SIGN_TX B007. (The script then
              checks that both header pages are zero in the saved image and every other byte is the old store's.)
  --phase 3   this TEST build on that image: a key generation begun (one APDU), the emulator stopped. (The script
              checks the image: a format-version-4 header, the pages of this key, the old store elsewhere.)
  --phase 4   this TEST build, that image reloaded: the key generation resumes and ends: public key = this app's
              vector; counter 0, or for the 0.7.0 store 1 (the 0.7.0 key, the same seed, has signed once: its counter
              and its tag are kept); two vector signatures (for 0.7.0 the first under that tag: its middle tree built
              once)
  --phase 5   this TEST build, its own image reloaded: the key and the counter are back; a third signature
  --phase 6   this DEFAULT build on the old image: no key, no signature; nothing written but the header pages zeroed
  --phase 7   this DEFAULT build on that image, through its screen: a key generation gives the key of Speculos'
              recovery phrase (doc/DESIGN.md 8.3), counter 0; a SIGN_TX signature = the reference's
  --phase 8   this TEST build on the old image: RESET, then no key (the script then checks that every byte of the
              store is zero in the saved image)
  --phase 9   this TEST build on that erased image: key generation works

Times are emulation wall-clock, not device times.
"""
from __future__ import annotations

import argparse
import json
import time

import lsf_emu as E
from lsf_emu import check

OLD = {"0.5.0": dict(sig=5826, layers=[18, 22, 6, 6], commit="c1f3b4d"),
       "0.6.0": dict(sig=5718, layers=[18, 16, 6, 6], commit="9791ef5"),
       "0.7.0": dict(sig=5646, layers=[18, 18, 5, 5], commit="93250f2")}
NEW = "0.8.0"


def no_key(dev, what):
    i = dev.info()
    check(i["status"] == 0 and i["count"] == 0 and i["kg"] == 0 and i["flags"] == 0x01,
          "%s: no key (INFO status %d, counter %d, flags %#04x: a TEST build, nothing in progress, no load error)"
          % (what, i["status"], i["count"], i["flags"]))
    check(dev.sw(E.CLA_TEST, E.PUBKEY) == E.SW_DENY, "  no public key (6985)")
    check(dev.sw(E.CLA_TEST, E.SIGN, 0, 0, bytes(36)) == E.SW_DENY, "  no signature (6985)")
    check(dev.sw(E.CLA_TEST, E.SIGN, 1) == E.SW_SEQUENCE and dev.sw(E.CLA_TEST, E.KEYGEN, 1) == E.SW_SEQUENCE
          and dev.sw(E.CLA_TEST, E.GET_SIG, 0) == E.SW_SEQUENCE, "  no operation to continue, nothing to read (B005)")
    no_key_e0(dev, "  ")
    check(dev.info()["status"] == 0, "  the app still answers INFO: no fault")


def no_key_e0(dev, what):
    ki = dev.key_info()
    check(ki["state"] == 0 and ki["count"] == 0 and ki["per_mille"] == 0, "%sGET_KEY_INFO: state 0, count 0 (%s)" % (what, ki["raw"]))
    check(dev.sw(E.CLA, E.SIGN_TX, 0, 0, E.tx_case("minimal")["T"]) == E.SW_NO_KEY and dev.sw(E.CLA, E.GET_PUBLIC_KEY) == E.SW_NO_KEY
          and dev.sw(E.CLA, E.GET_SIGNATURE, 0) == E.SW_SEQUENCE, "%sSIGN_TX and GET_PUBLIC_KEY: B007; GET_SIGNATURE: B005" % what)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, required=True)
    ap.add_argument("--old", required=True, choices=sorted(OLD), help="the older app's version")
    ap.add_argument("--old-vectors", required=True, help="tests/signer/vectors.json of the older app (from its git commit)")
    args = ap.parse_args()
    k = E.VECTORS["keys"][0]
    o = OLD[args.old]
    old = json.load(open(args.old_vectors))
    ko = old["keys"][0]
    seed = bytes.fromhex(k["seed"])
    store = "the %s store" % args.old
    dev = E.Dev()
    name, version = dev.running_app()
    same_key = args.old == "0.7.0"      # 0.7.0's vector key 0 is this app's: the same scheme and seed
    r = E.Reference(seed)

    if args.phase == 1:
        dev.tcla = E.CLA            # 0.7.0's numbering under CLA 0xE0
        i = dev.info()
        sig_bytes = old.get("sig_bytes") or old["params"]["sig_bytes"]
        check(name == E.NAME_TEST and version == args.old and i["params"][:4] == o["layers"] and sig_bytes == o["sig"],
              "app %s (git %s): %r %s, n and layers %s" % (args.old, o["commit"], name, version, o["layers"]))
        dev.run_op(E.KEYGEN, bytes.fromhex(ko["seed"]))
        check(dev.apdu(E.CLA, E.PUBKEY).hex() == ko["pk"], "  its vector key 0")
        check(ko["pk"] == k["pk"] if same_key else ko["pk"] != k["pk"], "  (%s this app's vector key 0)" % ("=" if same_key else "not"))
        sv = ko["sigs"][0]
        dev.run_op(E.SIGN, bytes.fromhex(sv["m"]))
        sig = dev.read_sig(o["sig"])
        check(sig.hex() == sv["sig"] and dev.info()["count"] == 1,
              "  its first vector signature (%s bytes), counter 1; the emulator is now stopped" % f"{o['sig']:,}")
    elif args.phase == 2:
        check(name == E.NAME_TEST and version == NEW, "this TEST build on %s: %r %s" % (store, name, version))
        no_key(dev, store)
    elif args.phase == 3:
        no_key(dev, store + " (its headers zeroed)")
        out = dev.apdu(E.CLA_TEST, E.KEYGEN, 0, 0, seed)
        i = dev.info()
        check(out[0] == 1 and i["status"] == 1 and i["kg"] >= 3, "a key generation begun over %s: %d pages done; the emulator is now stopped"
              % (store, i["kg"]))
        print("KG_PAGES %d" % i["kg"])
    elif args.phase == 4:
        i = dev.info()
        check(i["status"] == 1 and i["kg"] >= 3, "after the restart: key generation at page %d" % i["kg"])
        per, total = dev.run_continue(E.KEYGEN)
        i = dev.info()
        want = 1 if same_key else 0
        check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"] and i["status"] == 2 and i["count"] == want,
              "the key generation over %s resumed (%d more APDUs): public key = this app's vector, counter %d%s"
              % (store, len(per), i["count"], " (the 0.7.0 key, made again from its seed, keeps the counter of its one signature)"
                 if same_key else ""))
        tops = E.TopLeaves(r)
        if same_key:
            tops.signed(bytes.fromhex(ko["sigs"][0]["m"]))
        for j in (0, 1):
            sv = k["sigs"][j]
            m = bytes.fromhex(sv["m"])
            first = tops.first(m)
            dev.run_op(E.SIGN, m)
            _, phases = dev.stats()
            check(dev.read_sig().hex() == sv["sig"] and phases == r.cost(m, first)["phases"],
                  "  signature %d = vector (5,646 bytes); its cost %s" % (j, "the first under its top leaf" if first else
                                                                       "under the tag 0.7.0 wrote (its middle tree built once)"))
            tops.signed(m)
        check(dev.info()["count"] == want + 2, "  counter %d" % (want + 2))
    elif args.phase == 5:
        i = dev.info()
        want = 3 if same_key else 2
        check(i["status"] == 2 and i["count"] == want and dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"],
              "after a restart: the new key and the counter (%d) are back" % want)
        sv = k["sigs"][2]
        dev.run_op(E.SIGN, bytes.fromhex(sv["m"]))
        check(dev.read_sig().hex() == sv["sig"] and dev.info()["count"] == want + 1, "  signature 2 = vector, counter %d" % (want + 1))
    elif args.phase == 6:
        check(name == E.NAME_DEFAULT and version == NEW, "this DEFAULT build on %s: %r %s" % (store, name, version))
        no_key_e0(dev, "  ")
        check(dev.sw(E.CLA_TEST, E.INFO) == E.SW_CLA, "  no test command (6E00)")
    elif args.phase == 7:
        check(name == E.NAME_DEFAULT, "this DEFAULT build on %s again" % store)
        dev.wait_screen(lambda s: s != "")
        dev.pause()
        no_key_e0(dev, "  ")
        dev.send(E.CLA, E.GENERATE_KEY)
        time.sleep(0.15)
        dev.walk_to("Create key", exact=True)
        dev.press("both")
        resp, n = dev.ticks_until_answer()
        check(resp == (E.PK_SPECULOS, E.SW_OK) and dev.key_info()["count"] == 0,
              "a key generation over %s through the screen (%d ticks): the key of doc/DESIGN.md 8.3, counter 0" % (store, n))
        dev.home()
        rs = E.Reference(E.SK_SEED_SPECULOS)
        c = E.tx_case("minimal")
        dev.send_sign_tx(c["T"])
        time.sleep(0.15)
        dev.tick(10)
        dev.walk_to("Sign transaction")
        dev.press("both")
        resp, n = dev.ticks_until_answer()
        sig, sw = dev.read_signature()
        check(resp == (c["m"] + b"\x16\x0e", E.SW_OK) and sig == rs.sign(c["m"]) and dev.key_info()["count"] == 1,
              "  a SIGN_TX through the screen: the reference's signature; counter 1")
    elif args.phase == 8:
        check(name == E.NAME_TEST, "this TEST build on %s again" % store)
        check(dev.sw(E.CLA_TEST, E.RESET, 0, 0, b"RESET") == E.SW_OK, "RESET on %s" % store)
        no_key(dev, "after RESET")
    elif args.phase == 9:
        no_key(dev, "the erased store")
        per, total = dev.run_op(E.KEYGEN, seed)
        check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"] and total == E.KEYGEN_PERMS,
              "key generation after RESET: public key = this app's vector, %s permutations (8.1)" % f"{total:,}")
    dev.close()
    E.finish("speculos_oldstore")


if __name__ == "__main__":
    main()
