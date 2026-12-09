"""A store written by app 0.5.0 (top height 22, h = 34) given to this app (0.6.0: top height 16, h = 28) under
Speculos. The header's format version changed with the number of surrogates it holds (13 then, 7 now): the
old store must have no key for this app, nothing must be signed from it, no APDU may fault, and a key
generation must then work. Run by tests/emu/speculos_oldstore.sh in phases that share NVM images:

  --phase 1   the 0.5.0 TEST build (from git c1f3b4d: dist/leansphincs-final-test.elf): its vector key 0, its
              first vector signature (5,826 bytes); counter 1. The emulator is stopped: its NVM image is the
              0.5.0 store
  --phase 2   this TEST build on that image: no key (INFO status 0, no load error), no public key (6985),
              no signature (6985), nothing in progress (B005); then key generation with the same seed:
              public key = this variant's vector; two vector signatures; counter 2
  --phase 3   this TEST build, its own image reloaded: the key and the counter are back; a third signature
  --phase 4   this DEVICE build on the 0.5.0 image: no key; a key from the device's random generator;
              a signature verified by tests/signer/ref.py
  --phase 5   this TEST build on the 0.5.0 image: RESET, then no key (the script then checks that every byte
              of the store is zero in the saved image)
  --phase 6   this TEST build on that erased image: key generation works

Times are emulation wall-clock, not device times.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from speculos_apdu import Speculos
from speculos_app import CLA, GET_SIG, INFO, KEYGEN, PUBKEY, RESET, SIGN, check, info, read_sig, run_op, sw_of
import speculos_app

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import ref  # noqa: E402

OLD_SIG_BYTES = 5826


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
    ap.add_argument("--old-vectors", required=True, help="tests/signer/vectors.json of app 0.5.0 (git c1f3b4d)")
    args = ap.parse_args()
    k = json.load(open(ROOT / "tests" / "signer" / "vectors.json"))["keys"][0]
    old = json.load(open(args.old_vectors))
    ko = old["keys"][0]
    seed = bytes.fromhex(k["seed"])
    dev = Speculos()
    name, version = dev.running_app()

    if args.phase == 1:
        i = info(dev)
        check(name == "leanSPHINCS final TEST" and version == "0.5.0" and i["params"][:4] == [18, 22, 6, 6] and old["sig_bytes"] == OLD_SIG_BYTES,
              "app 0.5.0 (git c1f3b4d): %r %s, layers 22 6 6" % (name, version))
        run_op(dev, KEYGEN, bytes.fromhex(ko["seed"]))
        check(dev.apdu(CLA, PUBKEY).hex() == ko["pk"] and ko["seed"] == k["seed"] and ko["pk"] != k["pk"],
              "  its vector key 0 (the same seed as this variant's key 0, another public key)")
        sv = ko["sigs"][0]
        run_op(dev, SIGN, bytes.fromhex(sv["m"]))
        sig = b"".join(dev.apdu(CLA, GET_SIG, j) for j in range(-(-OLD_SIG_BYTES // speculos_app.CHUNK)))
        check(sig.hex() == sv["sig"] and info(dev)["count"] == 1, "  its first vector signature (5,826 bytes), counter 1; the emulator is now stopped")
    elif args.phase == 2:
        check(name == "leanSPHINCS final TEST" and version == "0.6.0", "this TEST build on the 0.5.0 store: %r %s" % (name, version))
        no_key(dev, "the 0.5.0 store")
        n, total, _ = run_op(dev, KEYGEN, seed)
        i = info(dev)
        check(dev.apdu(CLA, PUBKEY).hex() == k["pk"] and i["status"] == 2 and i["count"] == 0,
              "key generation over the 0.5.0 store (%d APDUs, %s permutations): public key = this variant's vector, counter 0" % (n, f"{total:,}"))
        for j in (0, 1):
            sv = k["sigs"][j]
            run_op(dev, SIGN, bytes.fromhex(sv["m"]))
            check(read_sig(dev).hex() == sv["sig"], "  signature %d = vector (5,718 bytes)" % j)
        check(info(dev)["count"] == 2, "  counter 2")
    elif args.phase == 3:
        i = info(dev)
        check(i["status"] == 2 and i["count"] == 2 and dev.apdu(CLA, PUBKEY).hex() == k["pk"], "after a restart: the new key and the counter (2) are back")
        sv = k["sigs"][2]
        run_op(dev, SIGN, bytes.fromhex(sv["m"]))
        check(read_sig(dev).hex() == sv["sig"] and info(dev)["count"] == 3, "  signature 2 = vector, counter 3")
    elif args.phase == 4:
        check(name == "leanSPHINCS final" and version == "0.6.0", "this DEVICE build on the 0.5.0 store: %r %s" % (name, version))
        no_key(dev, "the 0.5.0 store")
        n, _, _ = run_op(dev, KEYGEN, b"", test=False)
        pk = dev.apdu(CLA, PUBKEY)
        check(len(pk) == 36 and pk.hex() not in (k["pk"], ko["pk"]), "a key from the device's random generator (%d APDUs)" % n)
        m = bytes.fromhex(k["sigs"][0]["m"])
        run_op(dev, SIGN, m, test=False)
        check(ref.params().verify(pk, m, read_sig(dev))[0] and info(dev)["count"] == 1, "  its signature is verified by ref.py; counter 1")
    elif args.phase == 5:
        check(name == "leanSPHINCS final TEST", "this TEST build on the 0.5.0 store again")
        check(sw_of(lambda: dev.apdu(CLA, RESET, 0, 0, b"RESET")) == 0x9000, "RESET on the 0.5.0 store")
        no_key(dev, "after RESET")
    elif args.phase == 6:
        no_key(dev, "the erased store")
        run_op(dev, KEYGEN, seed)
        check(dev.apdu(CLA, PUBKEY).hex() == k["pk"], "key generation after RESET: public key = this variant's vector")
    dev.close()
    if speculos_app.FAILS:
        print("FAILED: %d" % len(speculos_app.FAILS))
        sys.exit(1)


if __name__ == "__main__":
    main()
