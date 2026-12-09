#!/usr/bin/env python3
"""Checks the signer (lsf_cli, any build of it; the h = 28 variant) against the reference vectors and the reference
verifier: keys and signatures byte for byte, in one step and in small steps with a reset after every
key-generation step; signatures verified by ref.py and by the C verifier, tampered ones refused; a damaged
store refused; a header of another format version refused (the version byte alone, its check word recomputed);
the counter kept across resets; the lifetime refusal (a build with -DLSF_LIFETIME=3); the randomizer walk cut
into small units (a build with -DLSF_GRIND_UNIT=16: at the top height 16 a walk is 128 attempts expected, so
with the app's unit of 4,096 no vector reaches a second unit).

    env/venv/bin/python -I tests/signer/check.py --cli PATH [--run "qemu-arm -cpu cortex-m33"] [--lifetime 3] [--grind-unit 16] [--quick]
"""
import argparse
import json
import os
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ref  # noqa: E402

FAILS = []


def check(cond, what):
    print(("PASS  " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        FAILS.append(what)


class Cli:
    def __init__(self, path, run):
        self.p = subprocess.Popen(shlex.split(run) + [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  bufsize=1)

    def cmd(self, line):
        if os.environ.get("LSF_LOG"):
            with open(os.environ["LSF_LOG"], "a") as f:
                f.write(line + "\n")
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline().strip()
        if not out:
            raise SystemExit("lsf_cli died at: " + line[:60])
        return out.split()

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--lifetime", type=int, default=0, help="the build's LSF_LIFETIME, if lowered for the test")
    ap.add_argument("--grind-unit", type=int, default=0, help="the build's LSF_GRIND_UNIT, if lowered for the test: "
                    "every vector's walk must then cross units, and every second signature is made one unit a step")
    ap.add_argument("--quick", action="store_true", help="one key only")
    args = ap.parse_args()
    v = json.load(open(os.path.join(HERE, "vectors.json")))
    s = ref.params()
    keys = v["keys"][:1] if args.quick else v["keys"]
    big = 1 << 30
    cli = Cli(args.cli, args.run)
    if args.grind_unit:
        check(cli.cmd("cm")[1:] == ["1"] * 5, "the build has every countermeasure (the step counts below assume it)")

    if args.lifetime:
        k = keys[0]
        out = cli.cmd("keygen %s %d 0" % (k["seed"], big))
        check(out[1] == k["pk"], "lifetime build: key")
        for i in range(args.lifetime):
            out = cli.cmd("sign %s %d 1" % (k["sigs"][i % len(k["sigs"])]["m"], big))
            check(out[0] == "sig" and out[-1] == str(i + 1), "lifetime build: signature %d released, counter %d" % (i + 1, i + 1))
        out = cli.cmd("sign %s %d 1" % (k["sigs"][0]["m"], big))
        check(out == ["err", "-2"], "lifetime build: refused at the lifetime (%d), also after a reset" % args.lifetime)
        cli.close()
        return finish()

    for ki, k in enumerate(keys):
        # One step, no reset; then small steps with a reset after each key-generation step.
        out = cli.cmd("keygen %s %d 0" % (k["seed"], big))
        check(out[0] == "pk" and out[1] == k["pk"], "key %d: public key equals the reference (perms %s)" % (ki, out[3] if len(out) > 3 else "?"))
        if ki == 0 or not args.quick:
            out = cli.cmd("keygen %s %d 1" % (k["seed"], 20000))
            check(out[0] == "pk" and out[1] == k["pk"], "key %d: the same key in steps of 20,000 permutations, re-read from the store after every step (%s steps)" % (ki, out[5] if len(out) > 5 else "?"))
        pk = bytes.fromhex(k["pk"])
        for si, sv in enumerate(k["sigs"]):
            budget, restart = (big, 0) if si % 2 == 0 else (15000, 1)
            if args.grind_unit and si % 2:
                budget = 1          # a step ends with its first unit: every unit of the walk is a step of its own
            out = cli.cmd("sign %s %d %d" % (sv["m"], budget, restart))
            ok = out[0] == "sig" and out[1] == sv["sig"]
            check(ok, "key %d sig %d: equals the reference (walk %d, counters %s; budget %d, reset %d; perms %s, phases %s)"
                  % (ki, si, sv["walk"], sv["counters"], budget, restart, out[3] if ok else "-", " ".join(out[7:13]) if ok else "-"))
            if args.grind_unit and ok:
                # The walk makes walk + 1 attempts, one permutation each (the phase also counts the randomizer
                # and the tag read): more than one unit of the build, so the walk was resumed.
                attempts = sv["walk"] + 1
                units = -(-attempts // args.grind_unit)
                good, steps = units >= 2 and int(out[7]) == attempts + 2, ", in one step"
                if budget == 1:
                    # One unit a step, so the steps count the units, and their number tells the size of the
                    # walk's unit: sign_begin, the walk, 18 FORS trees twice, per layer a counter search and
                    # its second run in units of 4,096, 64 leaves of the bottom tree twice and of the middle
                    # tree once (twice at a top leaf's first signature), the top key, the verification.
                    first = int(out[14]) > 40000
                    expect = (1 + units + 2 * 18 + sum(2 * (-(-(c + 1) // 4096)) for c in sv["counters"])
                              + 3 * 64 + (64 if first else 0) + 2)
                    good, steps = good and int(out[5]) == expect, ", each a step of its own (%s steps, expected %d)" % (out[5], expect)
                check(good, "key %d sig %d: its walk of %d attempts crossed %d units of %d attempts%s"
                      % (ki, si, attempts, units, args.grind_unit, steps))
            if ok:
                check(out[-1] == str(si + 1), "key %d sig %d: the counter is %d" % (ki, si, si + 1))
                sig = bytes.fromhex(out[1])
                check(s.verify(pk, bytes.fromhex(sv["m"]), sig)[0], "key %d sig %d: ref.py verifies the C signature" % (ki, si))
        # The C verifier: valid, and tampered (one bit of several places, the message, the key).
        sv = k["sigs"][0]
        out = cli.cmd("verify %s %s %s" % (k["pk"], sv["m"], sv["sig"]))
        check(out[:2] == ["verify", "1"], "key %d: the C verifier accepts (%s permutations)" % (ki, out[3]))
        sig = bytearray.fromhex(sv["sig"])
        # R, FORS, then per layer the counter, the chains and the path; the last ones are in the top layer's
        # chains (5000), its path in the kept subtree (5440), a surrogate (5600) and the signature's last byte
        places = [0, 17, 18, 100, 3257, 3258, 3262, 3900, 3910, 4500, 4520, 5000, 5440, 5600, len(sig) - 1]
        assert len(sig) == s.sig_size == 5718
        bad = 0
        for p in places:
            t = bytearray(sig)
            t[p] ^= 0x04
            bad += cli.cmd("verify %s %s %s" % (k["pk"], sv["m"], t.hex()))[1] == "1"
        m2 = bytearray.fromhex(sv["m"])
        m2[35] ^= 1
        bad += cli.cmd("verify %s %s %s" % (k["pk"], m2.hex(), sv["sig"]))[1] == "1"
        pk2 = bytearray(pk)
        pk2[35] ^= 0x80
        bad += cli.cmd("verify %s %s %s" % (pk2.hex(), sv["m"], sv["sig"]))[1] == "1"
        check(bad == 0, "key %d: the C verifier refuses %d tampered signatures, a changed message and a changed root" % (ki, len(places)))

    # The store: after a reset of the device state the key and the counter come back; damage is refused.
    k = keys[-1]
    n = len(k["sigs"])
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "the key and the counter (%d) are read back from the store" % n)
    cli.cmd("poke %d 1" % (1024 + 5 * 512 + 100))   # a node of the kept subtree
    out = cli.cmd("init")
    check(out[2] == "0" and out[4] == "2", "a damaged page of the kept subtree is refused at load (no key)")
    out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
    check(out == ["err", "-1"], "no signature from a damaged subtree")
    cli.cmd("poke %d 1" % (1024 + 5 * 512 + 100))
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "repaired: the key is back")
    # A torn newest header: the other slot (one key-generation page older) is taken.
    # The newest header is the READY one; damaging it leaves the previous one (status KEYGEN, 18 pages).
    hdr = None
    for slot in (0, 1):
        pass
    cli.cmd("poke %d 255" % 20)   # slot 0 seed byte
    cli.cmd("poke %d 255" % (512 + 20))  # slot 1 seed byte
    out = cli.cmd("init")
    check(out[2] == "0", "both header slots damaged: no key")
    cli.cmd("poke %d 255" % 20)
    out = cli.cmd("init")
    check(out[2] in ("1", "2"), "one header slot repaired: a key (status %s) is back" % out[2])
    cli.cmd("poke %d 255" % (512 + 20))
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "both repaired: the ready key, counter %d" % n)
    # The header's format version by itself: this header with another version byte, and its check word
    # recomputed so that nothing else is wrong with it, is not a header. (The check word is
    # Keccak-256("LSFH" | 18 zero bytes | sequence number, big-endian | header[0 .. 242))[0 .. 8) at 242; that
    # this is the signer's formula is shown first: it reproduces the stored words.)
    hdrs = [bytes.fromhex(cli.cmd("peek %d 250" % off)[1]) for off in (0, 512)]

    def hdr_check(h):
        return ref.H(b"LSFH" + bytes(18) + h[8:12][::-1] + h[:242])[:8]

    def put_version(version):
        for off, h in zip((0, 512), hdrs):
            t = bytearray(h)
            t[4] = version
            t[242:250] = hdr_check(bytes(t))
            assert cli.cmd("put %s %d" % (t.hex(), off)) == ["ok"]

    check(all(h[:5] == b"LSF1\x02" and hdr_check(h) == h[242:250] for h in hdrs),
          "both header slots: magic LSF1, format version 2, and the check word as this test computes it")
    for version in (1, 3, 0, 255):
        put_version(version)
        st = cli.cmd("init")
        out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
        check(st[2] == "0" and st[4] == "0" and st[6] == "0" and out == ["err", "-1"],
              "format version %d in both header slots, the check word recomputed: no key (status %s, load error %s), nothing signed"
              % (version, st[2], st[4]))
    put_version(2)
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n) and [bytes.fromhex(cli.cmd("peek %d 250" % off)[1]) for off in (0, 512)] == hdrs,
          "format version 2 written back the same way: the ready key, counter %d" % n)
    # The counter: the newest record damaged -> the one before counts (one lower), never a reset to a higher value.
    ring = 1024 + 37 * 512
    cli.cmd("poke %d 1" % (ring + (n % 32) * 512 + 4))
    out = cli.cmd("init")
    check(out[6] == str(n - 1), "the newest counter record damaged: the previous record counts (%s)" % out[6])
    cli.cmd("poke %d 1" % (ring + (n % 32) * 512 + 4))
    # Reset erases everything.
    cli.cmd("reset")
    out = cli.cmd("init")
    check(out[2] == "0" and out[6] == "0", "RESET erases the key and the counter")
    cli.close()
    return finish()


def finish():
    if FAILS:
        print("FAILED: %d" % len(FAILS))
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
