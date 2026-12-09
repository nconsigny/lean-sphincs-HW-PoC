"""A store written by an older app given to this app (0.7.0: lean-sphincs commit 898685d, standard profile; header
format version 3, a store of 88,064 bytes) under Speculos. The older apps: 0.5.0 (hypertree 22 + 6 + 6, header
format version 1) and 0.6.0 (16 + 6 + 6, version 2), both with a store of 52,736 bytes. The old store must have
no key for this app, nothing must be signed from it, no APDU may fault, and a key generation must then work.
Run by tests/emu/speculos_oldstore.sh, once per older app, in phases that share NVM images:

  --phase 1   the older TEST build (from git: dist/leansphincs-final-test.elf of its commit): its vector key 0,
              its first vector signature; counter 1. The emulator is stopped: its NVM image is the old store
              (the script pads it with zeros to this app's NVM data)
  --phase 2   this TEST build on that image: no key (INFO status 0, no load error), no public key (6985),
              no signature (6985), nothing in progress (B005); then a key generation is begun (one APDU: 4
              pages of leaves) and the emulator stopped. (The script then checks that the saved image still
              holds the old store's bytes where this app has not written yet: the app ran on the old image.)
  --phase 3   this TEST build, that image reloaded: the key generation resumes and ends: public key = this
              app's vector; two vector signatures; counter 2
  --phase 4   this TEST build, its own image reloaded: the key and the counter are back; a third signature
  --phase 5   this DEVICE build on the old image: no key; a key from the device's random generator;
              a signature verified by tests/signer/ref.py
  --phase 6   this TEST build on the old image: RESET, then no key (the script then checks that every byte
              of the store is zero in the saved image)
  --phase 7   this TEST build on that erased image: key generation works

Times are emulation wall-clock, not device times.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from speculos_apdu import Speculos
from speculos_app import CLA, GET_SIG, INFO, KEYGEN, PUBKEY, RESET, SIGN, check, info, read_sig, run_op, run_op_continue, sw_of
import speculos_app

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import refx  # noqa: E402

ref = refx.ref
OLD = {"0.5.0": dict(sig=5826, layers=[18, 22, 6, 6], commit="c1f3b4d"), "0.6.0": dict(sig=5718, layers=[18, 16, 6, 6], commit="9791ef5")}
NEW = "0.7.0"


def no_key(dev, what):
    i = info(dev)
    check(i["status"] == 0 and i["count"] == 0 and i["kg"] == 0 and i["flags"] & 0xF8 == 0,
          "%s: no key (INFO status %d, counter %d, flags %#04x: nothing in progress, no load error)" % (what, i["status"], i["count"], i["flags"]))
    check(sw_of(lambda: dev.apdu(CLA, PUBKEY)) == 0x6985, "  no public key (6985)")
    check(sw_of(lambda: dev.apdu(CLA, SIGN, 0, 0, bytes(36))) == 0x6985, "  no signature (6985)")
    check(sw_of(lambda: dev.apdu(CLA, SIGN, 1)) == 0xB005 and sw_of(lambda: dev.apdu(CLA, KEYGEN, 1)) == 0xB005
          and sw_of(lambda: dev.apdu(CLA, GET_SIG, 0)) == 0xB005, "  no operation to continue, nothing to read (B005)")
    check(info(dev)["status"] == 0, "  the app still answers INFO: no fault")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, required=True)
    ap.add_argument("--old", required=True, choices=sorted(OLD), help="the older app's version")
    ap.add_argument("--old-vectors", required=True, help="tests/signer/vectors.json of the older app (from its git commit)")
    args = ap.parse_args()
    k = json.load(open(ROOT / "tests" / "signer" / "vectors.json"))["keys"][0]
    o = OLD[args.old]
    old = json.load(open(args.old_vectors))
    ko = old["keys"][0]
    seed = bytes.fromhex(k["seed"])
    store = "the %s store" % args.old
    dev = Speculos()
    name, version = dev.running_app()

    if args.phase == 1:
        i = info(dev)
        check(name == "leanSPHINCS final TEST" and version == args.old and i["params"][:4] == o["layers"] and old["sig_bytes"] == o["sig"],
              "app %s (git %s): %r %s, n and layers %s" % (args.old, o["commit"], name, version, o["layers"]))
        run_op(dev, KEYGEN, bytes.fromhex(ko["seed"]))
        check(dev.apdu(CLA, PUBKEY).hex() == ko["pk"], "  its vector key 0")
        sv = ko["sigs"][0]
        run_op(dev, SIGN, bytes.fromhex(sv["m"]))
        sig = b"".join(dev.apdu(CLA, GET_SIG, j) for j in range(-(-o["sig"] // speculos_app.CHUNK)))
        check(sig.hex() == sv["sig"] and info(dev)["count"] == 1,
              "  its first vector signature (%s bytes), counter 1; the emulator is now stopped" % f"{o['sig']:,}")
    elif args.phase == 2:
        check(name == "leanSPHINCS final TEST" and version == NEW, "this TEST build on %s: %r %s" % (store, name, version))
        no_key(dev, store)
        out = dev.apdu(CLA, KEYGEN, 0, 0, seed, timeout_s=600)
        i = info(dev)
        check(out[0] == 1 and i["status"] == 1 and i["kg"] == 4, "a key generation begun over %s: 4 pages done; the emulator is now stopped" % store)
    elif args.phase == 3:
        i = info(dev)
        check(i["status"] == 1 and i["kg"] == 4, "after the restart: key generation at page 4")
        n, total, _ = run_op_continue(dev, KEYGEN)
        i = info(dev)
        check(dev.apdu(CLA, PUBKEY).hex() == k["pk"] and i["status"] == 2 and i["count"] == 0,
              "the key generation over %s resumed (%d more APDUs): public key = this app's vector, counter 0" % (store, n))
        for j in (0, 1):
            sv = k["sigs"][j]
            run_op(dev, SIGN, bytes.fromhex(sv["m"]))
            check(read_sig(dev).hex() == sv["sig"], "  signature %d = vector (5,646 bytes)" % j)
        check(info(dev)["count"] == 2, "  counter 2")
    elif args.phase == 4:
        i = info(dev)
        check(i["status"] == 2 and i["count"] == 2 and dev.apdu(CLA, PUBKEY).hex() == k["pk"], "after a restart: the new key and the counter (2) are back")
        sv = k["sigs"][2]
        run_op(dev, SIGN, bytes.fromhex(sv["m"]))
        check(read_sig(dev).hex() == sv["sig"] and info(dev)["count"] == 3, "  signature 2 = vector, counter 3")
    elif args.phase == 5:
        check(name == "leanSPHINCS final" and version == NEW, "this DEVICE build on %s: %r %s" % (store, name, version))
        no_key(dev, store)
        n, _, _ = run_op(dev, KEYGEN, b"", test=False)
        pk = dev.apdu(CLA, PUBKEY)
        check(len(pk) == 36 and pk.hex() not in (k["pk"], ko["pk"]), "a key from the device's random generator (%d APDUs)" % n)
        m = bytes.fromhex(k["sigs"][0]["m"])
        run_op(dev, SIGN, m, test=False)
        check(ref.verify(pk, m, read_sig(dev)) and info(dev)["count"] == 1, "  its signature is verified by ref.py; counter 1")
    elif args.phase == 6:
        check(name == "leanSPHINCS final TEST", "this TEST build on %s again" % store)
        check(sw_of(lambda: dev.apdu(CLA, RESET, 0, 0, b"RESET")) == 0x9000, "RESET on %s" % store)
        no_key(dev, "after RESET")
    elif args.phase == 7:
        no_key(dev, "the erased store")
        run_op(dev, KEYGEN, seed)
        check(dev.apdu(CLA, PUBKEY).hex() == k["pk"], "key generation after RESET: public key = this app's vector")
    dev.close()
    if speculos_app.FAILS:
        print("FAILED: %d" % len(speculos_app.FAILS))
        sys.exit(1)


if __name__ == "__main__":
    main()
