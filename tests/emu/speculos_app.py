"""The app (ledger-app, 0.7.0: lean-sphincs commit 898685d, standard profile) under Speculos, against tests/signer/vectors.json. Run by
tests/emu/speculos_app.sh in phases that share one NVM image:

  --phase 1   test build: INFO; key generation begun and left after two steps (the emulator is then stopped)
  --phase 2   test build, image reloaded: key generation resumed to the end, public key = vector; two
              signatures (the app's own step, a test budget) = vectors, each the first under its top leaf
              (the middle tree built twice, a tag written); counter 2; refusals (budget over the cap,
              wrong lengths, reading a signature that is not ready)
  --phase 3   test build, image reloaded: the key and the counter (2) survived; a third signature; counter 3
  --damage-header IMAGE   (no emulator) flips one bit of the newest header of the NVM image, the one that says
              READY; the other slot holds the header written before it ("key generation, 36 pages done")
  --phase 5   test build on that image: no key, key generation in progress at 36 pages; KEYGEN P1 = 1 repeats
              the last unit: the same key WITH its counter (3) and its tags (a message that has signed signs
              again with the same bytes, its middle tree built once); counter 4
  --phase 4   device build on the test build's image: the key is not loaded (another mode)
  --device    device build, empty image: a key from the device's random generator; two signatures,
              verified by tests/signer/ref.py; host seeds and budgets refused
  --phase 6   test build, empty image: under vector key 0, a message whose signature costs 189,678 permutations
              takes 4 computing APDUs at the app's own step (nearly every signature takes 3); then the vector
              `long_walk` (another key): its walk of 4,450 attempts is more than one unit of 4,096 attempts

Times are emulation wall-clock on this host, not device times.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import time

from speculos_apdu import ApduError, Speculos

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "signer"))
import refx  # noqa: E402

ref = refx.ref

CLA = 0xE0
INFO, KEYGEN, PUBKEY, SIGN, GET_SIG, STATS, NOP, RESET, FAULT = 1, 2, 3, 4, 5, 6, 8, 0x0A, 0x0B
PHASES = ["grind", "fors", "counters", "lower_trees", "top", "verify", "fors_again", "trees_again", "counters_again"]
CM_ALL = 0x1F   # INFO's last byte: tags, double middle, double bottom, double FORS, counter re-check (0x80: the fault injector)
SIG_BYTES, CHUNK = ref.SIG, 240    # 5,646 bytes: 24 GET_SIG APDUs
VERSION = (0, 7, 0)
PARAMS = [18, 18, 5, 5, 16, 10, 36, 16, 1, 84, 10]     # INFO: n, layers 18 5 5, k, a, v, chain, T (2 bytes), kept bits
FAILS = []
MAX_APDU = 0  # the most permutations one APDU did (test build)
# tests/signer/check.py, FOUR_STEPS_MESSAGE: under vector key 0, the first signature under its top leaf, 189,678 permutations
FOUR_APDUS_MESSAGE = hashlib.sha256(b"four apdus 1719").digest() + bytes(4)


def check(cond, what):
    print(("PASS  " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        FAILS.append(what)


def sw_of(f):
    try:
        f()
        return 0x9000
    except ApduError as e:
        return e.sw


def info(dev):
    b = dev.apdu(CLA, INFO)
    return dict(version=tuple(b[:3]), params=list(b[3:14]), status=b[14], count=int.from_bytes(b[15:19], "big"),
                flags=b[19], kg=b[20], cm=b[21])


def run_op(dev, ins, first_data, budget=None, test=True):
    """begin + steps until done; returns (APDUs, permutations total, wall-clock)."""
    global MAX_APDU
    t0 = time.perf_counter()
    out = dev.apdu(CLA, ins, 0, 0, first_data, timeout_s=600)
    n = 1
    while True:
        if test:
            MAX_APDU = max(MAX_APDU, int.from_bytes(out[1:5], "big"))
        if out[0] != 1:
            break
        data = budget.to_bytes(4, "big") if budget else b""
        out = dev.apdu(CLA, ins, 1, 0, data, timeout_s=600)
        n += 1
    total = int.from_bytes(out[5:9], "big") if test else None
    return n, total, time.perf_counter() - t0


def run_op_continue(dev, ins, budget=None):
    """The steps of an operation in progress (after a restart), test build; returns (APDUs, permutations total)."""
    global MAX_APDU
    out, n = [1], 0
    while out[0] == 1:
        out = dev.apdu(CLA, ins, 1, 0, budget.to_bytes(4, "big") if budget else b"", timeout_s=600)
        n += 1
        MAX_APDU = max(MAX_APDU, int.from_bytes(out[1:5], "big"))
    return n, int.from_bytes(out[5:9], "big"), None


def read_sig(dev):
    return b"".join(dev.apdu(CLA, GET_SIG, i) for i in range(-(-SIG_BYTES // CHUNK)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, default=0)
    ap.add_argument("--device", action="store_true")
    ap.add_argument("--json", default=None)
    ap.add_argument("--damage-header", default=None, help="the NVM image whose READY header is damaged (no emulator)")
    args = ap.parse_args()
    v = json.load(open(ROOT / "tests" / "signer" / "vectors.json"))
    k = v["keys"][0]
    seed = bytes.fromhex(k["seed"])
    if args.damage_header:
        img = bytearray(pathlib.Path(args.damage_header).read_bytes())
        h = [img[off:off + 272] for off in (0, 512)]            # the two header slots (the store is at offset 0)
        seq = [int.from_bytes(x[8:12], "little") for x in h]
        new = 0 if seq[0] > seq[1] else 1
        check(all(x[:5] == b"LSF1\x03" for x in h) and h[new][6] == 2 and h[1 - new][6] == 1
              and int.from_bytes(h[1 - new][12:16], "little") == 36 and abs(seq[0] - seq[1]) == 1,
              "the NVM image: the newest header says READY, the other slot holds the header before it (key generation, 36 pages done)")
        img[new * 512 + 20] ^= 1
        pathlib.Path(args.damage_header).write_bytes(img)
        print("      one bit of the READY header flipped in the image")
        sys.exit(1 if FAILS else 0)
    dev = Speculos()
    name, version = dev.running_app()
    rec = {}
    if args.json and pathlib.Path(args.json).exists():
        rec = json.loads(pathlib.Path(args.json).read_text())

    if args.device:
        check(name == "leanSPHINCS final", "device build: app name %r, version %s" % (name, version))
        i = info(dev)
        check(i["flags"] & 1 == 0 and i["status"] == 0, "device build: no key, not a test build")
        check(i["cm"] == CM_ALL, "device build: every fault countermeasure, no fault injector (INFO %#04x)" % i["cm"])
        check(sw_of(lambda: dev.apdu(CLA, FAULT, 1)) == 0x6D00, "device build: no fault-injection APDU (6D00)")
        check(sw_of(lambda: dev.apdu(CLA, KEYGEN, 0, 0, seed)) == 0xB006, "device build: a host seed is refused (B006)")
        n, _, dt = run_op(dev, KEYGEN, b"", test=False)
        pk = dev.apdu(CLA, PUBKEY)
        check(len(pk) == 36, "device build: key from the device's random generator in %d APDUs (%.0f s emulated)" % (n, dt))
        check(sw_of(lambda: dev.apdu(CLA, SIGN, 1, 0, (1000).to_bytes(4, "big"))) in (0x6700, 0xB005),
              "device build: no host budget")
        for j, sv in enumerate(k["sigs"][:2]):
            m = bytes.fromhex(sv["m"])
            n, _, dt = run_op(dev, SIGN, m, test=False)
            sig = read_sig(dev)
            check(len(sig) == SIG_BYTES and ref.verify(pk, m, sig),
                  "device build: signature %d (%d APDUs) verified by ref.py under the device's key" % (j, n))
            rec.setdefault("device_signatures", []).append(dict(pk=pk.hex(), m=sv["m"], sig=sig.hex()))
        check(sw_of(lambda: dev.apdu(CLA, STATS)) == 0xB006, "device build: no statistics (B006)")
        check(info(dev)["count"] == 2, "device build: counter 2")
    elif args.phase == 1:
        check(name == "leanSPHINCS final TEST", "test build: app name %r, version %s" % (name, version))
        i = info(dev)
        check(i["version"] == VERSION and version == "0.7.0", "INFO: app version 0.7.0")
        check(i["params"] == PARAMS and i["flags"] & 1, "INFO: n 18, layers 18 5 5, FORS 16 x 10, WOTS+C 36 x 16, T 340, kept 10; test build")
        check(i["cm"] == CM_ALL, "INFO: every fault countermeasure, no fault injector (%#04x)" % i["cm"])
        check(sw_of(lambda: dev.apdu(CLA, FAULT, 1)) == 0x6D00, "no fault-injection APDU in this build (6D00)")
        check(sw_of(lambda: dev.apdu(CLA, KEYGEN, 0, 0, b"")) == 0xB006, "a test build makes no key from the device's generator")
        out = dev.apdu(CLA, KEYGEN, 0, 0, seed, timeout_s=600)
        out = dev.apdu(CLA, KEYGEN, 1, 0, (20000).to_bytes(4, "big"), timeout_s=600)
        i = info(dev)
        check(out[0] == 1 and i["status"] == 1 and i["kg"] >= 2, "key generation begun, %d pages done; the emulator is now stopped" % i["kg"])
        rec["phase1_kg_pages"] = i["kg"]
    elif args.phase == 2:
        i = info(dev)
        check(i["status"] == 1 and i["kg"] == rec.get("phase1_kg_pages"), "after the restart: key generation at page %d" % i["kg"])
        t0 = time.perf_counter()
        out = [1]
        n = 0
        while out[0] == 1:
            out = dev.apdu(CLA, KEYGEN, 1, 0, timeout_s=600)
            n += 1
            global MAX_APDU
            MAX_APDU = max(MAX_APDU, int.from_bytes(out[1:5], "big"))
        pk = dev.apdu(CLA, PUBKEY)
        check(pk.hex() == k["pk"], "key generation resumed (%d more APDUs, %.0f s emulated): public key = vector" % (n, time.perf_counter() - t0))
        check(sw_of(lambda: dev.apdu(CLA, GET_SIG, 0)) == 0xB005, "no signature to read yet (B005)")
        check(sw_of(lambda: dev.apdu(CLA, SIGN, 0, 0, bytes(35))) == 0x6700, "a 35-byte message is refused")
        check(sw_of(lambda: dev.apdu(CLA, SIGN, 1, 0, (230001).to_bytes(4, "big"))) == 0xB008, "a step budget over the cap is refused (B008)")
        for j, budget in ((0, None), (1, 230000)):
            sv = k["sigs"][j]
            n, total, dt = run_op(dev, SIGN, bytes.fromhex(sv["m"]), budget)
            sig = read_sig(dev)
            st = dev.apdu(CLA, STATS)
            phases = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(len(PHASES))]
            check(sig.hex() == sv["sig"], "signature %d = vector (%d APDUs, %s permutations, phases %s; %.0f s emulated)"
                  % (j, n, f"{total:,}", phases, dt))
            rec.setdefault("signatures", []).append(dict(m=sv["m"], walk=sv["walk"], counters=sv["counters"], apdus=n,
                                                         perms=total, phases=phases))
        check(info(dev)["count"] == 2, "counter 2")
        rec["max_apdu_perms_default_slice_keygen_and_sign0"] = MAX_APDU
        print("      the most permutations in one APDU (keygen steps, signature 0 at the app's slice; signature 1 at the cap): %s" % f"{MAX_APDU:,}")
    elif args.phase == 3:
        i = info(dev)
        pk = dev.apdu(CLA, PUBKEY)
        check(i["status"] == 2 and i["count"] == 2 and pk.hex() == k["pk"], "after the restart: the key and the counter (2) are back")
        sv = k["sigs"][2]
        n, total, dt = run_op(dev, SIGN, bytes.fromhex(sv["m"]))
        check(read_sig(dev).hex() == sv["sig"] and info(dev)["count"] == 3, "signature 2 = vector, counter 3")
    elif args.phase == 5:
        i = info(dev)
        check(i["status"] == 1 and i["kg"] == 36 and i["count"] == 0 and sw_of(lambda: dev.apdu(CLA, PUBKEY)) == 0x6985
              and sw_of(lambda: dev.apdu(CLA, SIGN, 0, 0, bytes(36))) == 0x6985,
              "the READY header damaged: no key (6985), INFO says key generation in progress, 36 pages done")
        n, total, _ = run_op_continue(dev, KEYGEN)
        i = info(dev)
        check(dev.apdu(CLA, PUBKEY).hex() == k["pk"] and i["status"] == 2, "KEYGEN P1 = 1 (%d APDU): the last unit repeated, the same public key" % n)
        check(i["count"] == 3, "  its counter is still 3 (%d): a resumed key generation does not clear the counter of the key it makes" % i["count"])
        sv = k["sigs"][0]
        n, total, dt = run_op(dev, SIGN, bytes.fromhex(sv["m"]))
        st = dev.apdu(CLA, STATS)
        phases = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(len(PHASES))]
        check(read_sig(dev).hex() == sv["sig"] and phases[7] == 32 * 551 + 31 and info(dev)["count"] == 4,
              "  signature 0 again = vector, under its top leaf's tag (trees again: %d permutations, the bottom tree only): the tags were kept; counter 4" % phases[7])
    elif args.phase == 6:
        check(name == "leanSPHINCS final TEST" and info(dev)["status"] == 0, "test build, empty image: no key")
        run_op(dev, KEYGEN, seed)
        check(dev.apdu(CLA, PUBKEY).hex() == k["pk"], "key 0 of the vectors")
        n, total, dt = run_op(dev, SIGN, FOUR_APDUS_MESSAGE)
        check(n == 4 and total == 189678 and ref.verify(bytes.fromhex(k["pk"]), FOUR_APDUS_MESSAGE, read_sig(dev)),
              "a signature of %s permutations (its counter searches are long), at the app's own step: %d computing APDUs, "
              "verified by ref.py" % (f"{total:,}", n))
        lw = v["long_walk"]
        n, total, dt = run_op(dev, KEYGEN, bytes.fromhex(lw["seed"]))
        check(dev.apdu(CLA, PUBKEY).hex() == lw["pk"] and info(dev)["count"] == 0,
              "the key of the vector long_walk (%d APDUs, %s permutations), counter 0" % (n, f"{total:,}"))
        n, total, dt = run_op(dev, SIGN, bytes.fromhex(lw["m"]))
        sig = read_sig(dev)
        st = dev.apdu(CLA, STATS)
        phases = [int.from_bytes(st[4 + 4 * q:8 + 4 * q], "big") for q in range(len(PHASES))]
        check(sig.hex() == lw["sig"] and lw["attempts"] > 4096 and phases[0] == lw["attempts"] + 2,
              "long_walk: signature = vector (%d APDUs, %s permutations); its walk of %s attempts is more than one unit of "
              "4,096 (the walk's phase: %s permutations: the randomizer, the attempts, the tag read)"
              % (n, f"{total:,}", f"{lw['attempts']:,}", f"{phases[0]:,}"))
    elif args.phase == 4:
        check(name == "leanSPHINCS final", "device build on the test build's image")
        i = info(dev)
        check(i["status"] == 0 and i["flags"] & 0x40, "the test key is not loaded by the device build (other mode)")
        check(sw_of(lambda: dev.apdu(CLA, SIGN, 0, 0, bytes(36))) == 0x6985, "no signature without a key")
    dev.close()
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(rec, indent=1) + "\n")
    if FAILS:
        print("FAILED: %d" % len(FAILS))
        sys.exit(1)


if __name__ == "__main__":
    main()
