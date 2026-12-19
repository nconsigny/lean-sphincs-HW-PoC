#!/usr/bin/env python3
"""Checks the signer (lsf_cli, any build of it; lean-sphincs commit 898685d, standard profile) against the reference
vectors and the reference verifier: keys and signatures byte for byte, in one step and in small steps with a
reset after every key-generation step; signatures verified by ref.py and by the C verifier, tampered ones
refused; a damaged store refused; a header of another format version or of another scheme revision refused
(that byte or word alone, the check word recomputed); the counter kept across resets; the counter record of 0 that
key generation writes; the counter ring erased: no key (LSF_LOAD_RING_SIGNED with a tag of the key in flash,
LSF_LOAD_RING without), nothing signed; a key's counter and tags kept when its READY header is lost and its key
generation is resumed; the lifetime refusal (a build with
-DLSF_LIFETIME=3), also then, and at the real limit (a counter record of 287,699 written by the test: one more
signature, then none), a counter record above the limit read as the limit; the randomizer walk cut into small
runs (a build with -DLSF_GRIND_UNIT=8: a walk is 256 digests expected, so with the app's cap of 4,096 a run none
of the 12 signatures of the keys reaches a second run inside one step), and the vector `long_walk`, whose walk of
4,450 digests crosses a run of 4,096 in the app's own configuration; a signature one sub-step a step (budget 1),
whose steps are counted from the reference's walk and counters; a signature that takes 4 steps of the app's own
size (60,000 units), where nearly all take 3. (Steps of every other budget: tests/signer/slices.py.)

    env/venv/bin/python -I tests/signer/check.py --cli PATH [--run "qemu-arm -cpu cortex-m33"] [--lifetime 3] [--grind-unit 8] [--quick]
"""
import argparse
import hashlib
import json
import os
import select
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import refx  # noqa: E402

ref = refx.ref
FAILS = []
PAGE = 512
HDR_DATA, HDR_BYTES = 264, 272      # lsf_dev.c: the header's data and its length with the check word
HDR_VERSION = 4
SCHEME_ID = 0x898685D6              # lsf.h, LSF_SCHEME_ID: the first 32 bits of the lean-sphincs commit
K, LEAVES = ref.K, 1 << ref.LAYERS[0]    # 16 FORS trees; 32 leaves in a lower tree
SLICE, WALK_UNIT = 60000, 4096      # lsf_dev.h: LSF_SLICE, the app's own step; LSF_GRIND_UNIT, the cap of a run of the walk
# A message whose signature under vector key 0, the first under its top leaf, costs 189,678 permutations (its
# three counter searches try 23,620 counters in all; 5,158 expected): found by a search over 24,000 messages.
FOUR_STEPS_MESSAGE = hashlib.sha256(b"four apdus 1719").digest() + bytes(4)


def check(cond, what):
    print(("PASS  " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        FAILS.append(what)


class Cli:
    def __init__(self, path, run):
        self.p = subprocess.Popen(shlex.split(run) + [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  bufsize=1)

    def cmd(self, line, timeout=None):
        """One command and its answer. With a timeout (seconds): a harness that has not answered by then is
        killed, and that is a FAIL (a step that never ends)."""
        if os.environ.get("LSF_LOG"):
            with open(os.environ["LSF_LOG"], "a") as f:
                f.write(line + "\n")
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        if timeout is not None and not select.select([self.p.stdout], [], [], timeout)[0]:
            self.p.kill()
            check(False, "lsf_cli did not answer within %d s: %s" % (timeout, line[:60]))
            raise SystemExit(1)
        out = self.p.stdout.readline().strip()
        if not out:
            raise SystemExit("lsf_cli died at: " + line[:60])
        return out.split()

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def layout(cli):
    """The store's layout as the build under test has it (lsf_dev.h)."""
    s = list(map(int, cli.cmd("sizes")[1:]))
    return dict(store=s[0], tree=s[1], ring=s[2], tags=s[3], sig=s[4])


def hdr_check(h):
    """The header's check word: Keccak-256("LSFH" | 18 zero bytes | sequence number, big-endian | header[0 .. 264))[0 .. 8)."""
    return refx.fast_keccak256(b"LSFH" + bytes(18) + h[8:12][::-1] + h[:HDR_DATA])[:8]


def ring_record(P, root, count):
    """A counter record as the signer writes it (lsf_dev.c): "LSFC" | count (4, little-endian) | the key's root (18)
    | check (8), the check being Keccak-256("LSFC" | P | slot, big-endian | the 26 bytes before)[0 .. 8). Returns
    the slot (count mod 32: the record is at the start of that page of the ring) and the 34 bytes."""
    slot = count % 32
    r = b"LSFC" + count.to_bytes(4, "little") + root
    return slot, r + refx.fast_keccak256(b"LSFC" + P + slot.to_bytes(4, "big") + r)[:8]


def lose_ready_header(cli):
    """Damages the newest header, the one that says READY, and re-reads the store: the app falls back to the
    other slot, which holds the header written before it ("key generation, 36 pages done"). Returns what the
    headers were (newest READY and the other KEYGEN at 36 pages), and the status after."""
    h = [bytes.fromhex(cli.cmd("peek %d %d" % (off, HDR_BYTES))[1]) for off in (0, PAGE)]
    seq = [int.from_bytes(x[8:12], "little") for x in h]
    new = 0 if seq[0] > seq[1] else 1
    was = h[new][6] == 2 and h[1 - new][6] == 1 and int.from_bytes(h[1 - new][12:16], "little") == 36 and abs(seq[0] - seq[1]) == 1
    cli.cmd("poke %d 255" % (new * PAGE + 20))
    return was, cli.cmd("init")


def sub_steps(walk, counters, first):
    """The steps of a signature at budget 1 in a build with every countermeasure, approved before its first step,
    as lsf_cli counts them. A step is then one sub-step (lsf_dev.h, the slice rule): the begin; a digest of the
    walk (walk misses and the landing); a leaf of a FORS tree (16 trees of 1,024, twice); a counter of a layer's
    search or of its second run; a one-time key of the bottom tree (32, twice) or of the middle tree (32; twice at
    a top leaf's first signature); the base of the randomizer derived again; a digest of the walk run again; the
    top key; the verification."""
    return (1 + (walk + 1) + 2 * K * (1 << ref.A) + sum(2 * (c + 1) for c in counters)
            + 3 * LEAVES + (LEAVES if first else 0) + 1 + (walk + 1) + 2)


def walk_digests(k, m):
    """The digests of the randomizer walk of m under vector key k (ref.py's sign, its walk only): the misses and
    the landing."""
    P, prf, root = (bytes.fromhex(k[x]) for x in ("P", "prf", "root"))
    base = int.from_bytes(ref.keccak256(prf + P + ref.FRAME + m)[:ref.N], "big")
    n = 0
    while True:
        R = ((base + n) % (1 << 8 * ref.N)).to_bytes(ref.N, "big")
        n += 1
        if ref.position(ref.digest(R, P, root, m)[0], 2)[1] < (1 << ref.STANDARD):
            return n


def tamper_places(p):
    """A byte in each region of a signature (the parameters' offsets): R, FORS, then per layer the counter, the
    chain values and the path; the top path in the kept subtree, a surrogate, the signature's last byte."""
    o, layers = p["offsets"], p["offsets"]["layers"]
    places = [0, ref.N - 1, o["fors"], o["fors"] + 5 * ref.N, layers[0] - 1]
    for layer, at in enumerate(layers):
        places += [at, at + 3, at + 4, at + p["wots_bytes"] - 1, at + p["wots_bytes"]]
    places += [layers[1] - 1, layers[2] - 1, o["top_path"], o["surrogates"] - 1, o["surrogates"], p["sig_bytes"] - 1]
    return places


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--lifetime", type=int, default=0, help="the build's LSF_LIFETIME, if lowered for the test")
    ap.add_argument("--grind-unit", type=int, default=0, help="the build's LSF_GRIND_UNIT, if lowered for the test: "
                    "every vector's walk must then cross runs, and every second signature is made one sub-step a step")
    ap.add_argument("--quick", action="store_true", help="one key only")
    args = ap.parse_args()
    v = json.load(open(os.path.join(HERE, "vectors.json")))
    p = v["params"]
    assert p["commit"].startswith("898685d6") and p["layers"] == list(ref.LAYERS) and p["sig_bytes"] == ref.SIG == 5646
    keys = v["keys"][:1] if args.quick else v["keys"]
    big = 1 << 30
    cli = Cli(args.cli, args.run)
    lay = layout(cli)
    cm = cli.cmd("cm")[1:]      # the countermeasures compiled in: tags, middle, bottom, FORS, recheck, walk
    check(lay == dict(store=88064, tree=1024, ring=38912, tags=55296, sig=5646),
          "the store: 88,064 bytes (the kept subtree at 1,024, the counter ring at 38,912, the tags at 55,296); signatures of 5,646 bytes")
    if args.grind_unit:
        check(cm == ["1"] * 6, "the build has every countermeasure (the step counts below assume it)")

    if args.lifetime:
        k = keys[0]
        out = cli.cmd("keygen %s %d 0" % (k["seed"], big))
        check(out[1] == k["pk"], "lifetime build: key")
        # A valid counter record of this key above the lifetime (this build writes none): the key is at its
        # lifetime. (Taken for no record, the counter would fall back: here to 0.)
        slot, rec = ring_record(bytes.fromhex(k["P"]), bytes.fromhex(k["root"]), args.lifetime + 1)
        assert cli.cmd("put %s %d" % (rec.hex(), lay["ring"] + slot * PAGE)) == ["ok"]
        st = cli.cmd("init")
        out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
        check(st[2] == "2" and st[6] == str(args.lifetime) and out == ["err", "-2"],
              "lifetime build: a counter record of %d, above the lifetime: read as the lifetime (%s), every signature refused"
              % (args.lifetime + 1, st[6]))
        cli.cmd("fill %d %d 0" % (lay["ring"] + slot * PAGE, PAGE))
        check(cli.cmd("init")[6] == "0", "lifetime build: that record removed: counter 0")
        for i in range(args.lifetime):
            out = cli.cmd("sign %s %d 1" % (k["sigs"][i % len(k["sigs"])]["m"], big))
            check(out[0] == "sig" and out[-1] == str(i + 1), "lifetime build: signature %d released, counter %d" % (i + 1, i + 1))
        out = cli.cmd("sign %s %d 1" % (k["sigs"][0]["m"], big))
        check(out == ["err", "-2"], "lifetime build: refused at the lifetime (%d), also after a reset" % args.lifetime)
        # The READY header lost, the key generation resumed: the same key, and it is still at its lifetime.
        # (Before app 0.7.0 the resumed last unit cleared the counter and the tags: the key signed again.)
        was, st = lose_ready_header(cli)
        res = cli.cmd("kgresume")
        out = cli.cmd("kgstep %d" % big)
        st2 = cli.cmd("init")
        check(was and st[2] == "1" and res == ["kgresume", "1"] and out[:2] == ["kgstep", "0"] and cli.cmd("pubkey") == ["pk", k["pk"]] and st2[2] == "2" and st2[6] == str(args.lifetime),
              "lifetime build: the READY header damaged, the key generation resumed from the header before it: the same key, counter still %d (%s)"
              % (args.lifetime, st2[6]))
        out = cli.cmd("sign %s %d 1" % (k["sigs"][0]["m"], big))
        check(out == ["err", "-2"], "lifetime build: and still refused at the lifetime: the counter was not cleared")
        cli.close()
        return finish()

    for ki, k in enumerate(keys):
        # One step, no reset; then small steps with a reset after each key-generation step.
        out = cli.cmd("keygen %s %d 0" % (k["seed"], big))
        check(out[0] == "pk" and out[1] == k["pk"], "key %d: public key equals the reference (perms %s)" % (ki, out[3] if len(out) > 3 else "?"))
        slot, rec = ring_record(bytes.fromhex(k["P"]), bytes.fromhex(k["root"]), 0)
        check(cli.cmd("peek %d %d" % (lay["ring"] + slot * PAGE, len(rec)))[1] == rec.hex() and cli.cmd("init")[2:7:2] == ["2", "0", "0"],
              "key %d: its key generation wrote the counter record of 0 (as this test computes it); the key loads, counter 0" % ki)
        if ki == 0 or not args.quick:
            out = cli.cmd("keygen %s %d 1" % (k["seed"], 20000))
            check(out[0] == "pk" and out[1] == k["pk"], "key %d: the same key in steps of 20,000 permutations, re-read from the store after every step (%s steps)" % (ki, out[5] if len(out) > 5 else "?"))
        pk = bytes.fromhex(k["pk"])
        for si, sv in enumerate(k["sigs"]):
            budget, restart = (big, 0) if si % 2 == 0 else (15000, 1)
            if args.grind_unit and si % 2:
                budget = 1          # a step is one sub-step: every digest of the walk is a step of its own
            out = cli.cmd("sign %s %d %d" % (sv["m"], budget, restart))
            ok = out[0] == "sig" and out[1] == sv["sig"]
            check(ok, "key %d sig %d: equals the reference (walk %d, counters %s; budget %d, reset %d; perms %s, phases %s)"
                  % (ki, si, sv["walk"], sv["counters"], budget, restart, out[3] if ok else "-", " ".join(out[7:16]) if ok else "-"))
            if args.grind_unit and ok:
                # The walk makes walk + 1 digests, one permutation each, and makes them again after the
                # approval (the phase also counts the begin's key derivation and the randomizer's base, the tag
                # read, and SK.prf and the base derived again): more than one run of the build, so each walk was resumed, inside one step
                # when the budget is large.
                attempts = sv["walk"] + 1
                units = -(-attempts // args.grind_unit)
                good, steps = units >= 2 and int(out[7]) == 2 * attempts + 5, ", in one step"
                if budget == 1:
                    # One sub-step a step: the steps count the sub-steps (the walk's are its digests, whatever
                    # the cap of a run).
                    first = int(out[14]) > 3 * LEAVES * 551 // 2      # the phase "trees again": two trees, not one
                    expect = sub_steps(sv["walk"], sv["counters"], first)
                    good, steps = good and int(out[5]) == expect, ", each digest a step of its own (%s steps, expected %d)" % (out[5], expect)
                check(good, "key %d sig %d: its walk of %d digests, made twice, crossed %d runs of %d digests each time%s"
                      % (ki, si, attempts, units, args.grind_unit, steps))
            if ok:
                check(out[-1] == str(si + 1), "key %d sig %d: the counter is %d" % (ki, si, si + 1))
                sig = bytes.fromhex(out[1])
                check(ref.verify(pk, bytes.fromhex(sv["m"]), sig), "key %d sig %d: ref.py verifies the C signature" % (ki, si))
        # The C verifier: valid, and tampered (one bit of several places, the message, the key).
        sv = k["sigs"][0]
        out = cli.cmd("verify %s %s %s" % (k["pk"], sv["m"], sv["sig"]))
        check(out[:2] == ["verify", "1"] and out[3] == "829", "key %d: the C verifier accepts (%s permutations)" % (ki, out[3]))
        sig = bytearray.fromhex(sv["sig"])
        places = tamper_places(p)
        assert len(sig) == ref.SIG and max(places) == len(sig) - 1
        bad = 0
        for at in places:
            t = bytearray(sig)
            t[at] ^= 0x04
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
    for page, what in ((5, "a page of leaves"), (73, "the last page (the kept subtree's root)")):
        at = lay["tree"] + page * PAGE + (100 if page == 5 else 40)   # a node of the kept subtree
        cli.cmd("poke %d 1" % at)
        out = cli.cmd("init")
        check(out[2] == "0" and out[4] == "2", "a damaged page of the kept subtree (%s) is refused at load (no key)" % what)
        out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
        check(out == ["err", "-1"], "  no signature from a damaged subtree")
        cli.cmd("poke %d 1" % at)
        out = cli.cmd("init")
        check(out[2] == "2" and out[6] == str(n), "  repaired: the key is back")
    # The two header slots: with both damaged there is no key; with one repaired a key is back.
    cli.cmd("poke %d 255" % 20)            # slot 0, a seed byte
    cli.cmd("poke %d 255" % (PAGE + 20))   # slot 1, a seed byte
    out = cli.cmd("init")
    check(out[2] == "0", "both header slots damaged: no key")
    cli.cmd("poke %d 255" % 20)
    out = cli.cmd("init")
    check(out[2] in ("1", "2"), "one header slot repaired: a key (status %s) is back" % out[2])
    cli.cmd("poke %d 255" % (PAGE + 20))
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n), "both repaired: the ready key, counter %d" % n)
    # The header's format version and its scheme word, each by itself: this header with another version byte,
    # or another scheme word, and its check word recomputed so that nothing else is wrong with it, is not a
    # header. (That hdr_check is the signer's formula is shown first: it reproduces the stored words.)
    hdrs = [bytes.fromhex(cli.cmd("peek %d %d" % (off, HDR_BYTES))[1]) for off in (0, PAGE)]

    def put_headers(change):
        for off, h in zip((0, PAGE), hdrs):
            t = bytearray(h)
            change(t)
            t[HDR_DATA:HDR_BYTES] = hdr_check(bytes(t))
            assert cli.cmd("put %s %d" % (t.hex(), off)) == ["ok"]

    def version(x):
        def change(t):
            t[4] = x
        return change

    def scheme(x):
        def change(t):
            t[16:20] = x.to_bytes(4, "little")
        return change

    check(all(h[:5] == b"LSF1" + bytes([HDR_VERSION]) and h[16:20] == SCHEME_ID.to_bytes(4, "little") and hdr_check(h) == h[HDR_DATA:] for h in hdrs),
          "both header slots: magic LSF1, format version 4, the scheme word 898685d6, and the check word as this test computes it")
    mode = chr(hdrs[0][5])
    build = cli.cmd("build")
    kept = mode in ("D", "T")
    check(all(h[5] == hdrs[0][5] and not any(h[70:102]) and h[20:52] == (bytes.fromhex(k["seed"]) if kept else bytes(32)) for h in hdrs)
          and mode == build[10] and kept == (build[8] == "1"),
          "  their mode byte '%s', the build's (a TEST build: 'T'; a seed kept in the store: 'D'; never stored: 'S'); the field that held "
          "SK.prf until format version 3 is zero in both, and the seed field %s" % (mode, "holds the key's seed" if kept else "is zero"))
    for name, change in ([("format version %d" % x, version(x)) for x in (1, 2, 3, 0, 255)]
                         + [("the scheme word %08x" % x, scheme(x)) for x in (0x3219D4A6, SCHEME_ID ^ 1, 0)]):
        put_headers(change)
        st = cli.cmd("init")
        out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
        pages = [bytes.fromhex(cli.cmd("peek %d %d" % (off, PAGE))[1]) for off in (0, PAGE)]
        old = name.startswith("format version") and 1 <= int(name.split()[-1]) <= 3
        check(st[2] == "0" and st[4] == "0" and st[6] == "0" and out == ["err", "-1"] and all(not any(pg) for pg in pages) == old,
              "%s in both header slots, the check word recomputed: no key (status %s, load error %s), nothing signed; %s"
              % (name, st[2], st[4], "both header pages zeroed whole (a header of an older app holds a seed)" if old else "the header pages left as they are"))
    put_headers(version(HDR_VERSION))
    out = cli.cmd("init")
    check(out[2] == "2" and out[6] == str(n) and [bytes.fromhex(cli.cmd("peek %d %d" % (off, HDR_BYTES))[1]) for off in (0, PAGE)] == hdrs,
          "format version 4 and the scheme word written back the same way: the ready key, counter %d" % n)
    # The counter: the newest record damaged -> the counter does not fall back to the record before it (the slot
    # after that record holds neither the record of 32 signatures earlier nor an empty slot: it counts as one).
    cli.cmd("poke %d 1" % (lay["ring"] + (n % 32) * PAGE + 4))
    out = cli.cmd("init")
    check(out[6] == str(n), "the newest counter record damaged: the counter does not fall back (%s)" % out[6])
    cli.cmd("poke %d 1" % (lay["ring"] + (n % 32) * PAGE + 4))
    # The counter at the real limit, with records written by this test as the signer writes them (that
    # ring_record is the signer's formula is shown first: it reproduces the newest record). One below the limit:
    # one more signature, then none. A record ABOVE the limit (this build writes none; a build with a higher
    # limit and the same format version would have): read as the limit, never taken for no record.
    P, root, life = bytes.fromhex(k["P"]), bytes.fromhex(k["root"]), p["lifetime"]
    slot, rec = ring_record(P, root, n)
    check(cli.cmd("peek %d 34" % (lay["ring"] + slot * PAGE))[1] == rec.hex(), "the newest counter record (%d) as this test computes it" % n)
    saved = {lay["ring"] + (c % 32) * PAGE: None for c in (life - 1, life, life + 1)}
    for at in saved:
        saved[at] = cli.cmd("peek %d 34" % at)[1]

    def put_record(count):
        slot, rec = ring_record(P, root, count)
        assert cli.cmd("put %s %d" % (rec.hex(), lay["ring"] + slot * PAGE)) == ["ok"]

    def restore_records():
        for at, old in saved.items():
            assert cli.cmd("put %s %d" % (old, at)) == ["ok"]

    put_record(life - 32)  # what the slot after the newest record holds in a ring the signer wrote
    put_record(life - 1)
    st = cli.cmd("init")
    sv = k["sigs"][0]
    out = cli.cmd("sign %s %d 0" % (sv["m"], big))
    check(st[6] == str(life - 1) and out[0] == "sig" and out[1] == sv["sig"] and out[-1] == str(life),
          "a counter record of %s (one below the lifetime): one more signature is released, counter %s" % (f"{life - 1:,}", f"{life:,}"))
    outs = [cli.cmd("sign %s %d %d" % (k["sigs"][i]["m"], big, restart)) for i, restart in ((0, 0), (1, 0), (1, 1))]
    check(all(o == ["err", "-2"] for o in outs) and cli.cmd("init")[6] == str(life),
          "  then every signature is refused (LIFETIME): a signed message, another, and again after the state is re-read")
    restore_records()
    put_record(life + 1)
    st = cli.cmd("init")
    out = cli.cmd("sign %s %d 0" % (sv["m"], big))
    check(st[2] == "2" and st[6] == str(life) and out == ["err", "-2"],
          "a counter record of %s, above the lifetime: read as the lifetime (counter %s), every signature refused"
          % (f"{life + 1:,}", st[6]))
    restore_records()
    check(cli.cmd("init")[6] == str(n), "  the records put back: counter %d" % n)
    # DETECTED since app 0.8.0 (it was "NOT DETECTED" in README.md, "Not verified"): the whole counter ring erased.
    # A READY key always has a counter record (its key generation writes a record of 0), so a key without one does
    # not load: LSF_LOAD_RING_SIGNED when a tag of it shows that it has signed, LSF_LOAD_RING when none does (a
    # build without tags: always). Its P stays loaded: the seed is still compared. Nothing is signed (STORE).
    ring_pages = [cli.cmd("peek %d %d" % (lay["ring"] + i * PAGE, PAGE))[1] for i in range(32)]
    tag_bytes = bytes.fromhex(cli.cmd("peek %d %d" % (lay["tags"], lay["store"] - lay["tags"]))[1])
    ntags = sum(tag_bytes[32 * j + 30] == 0x7A for j in range(len(tag_bytes) // 32))
    cli.cmd("fill %d %d 0" % (lay["ring"], 32 * PAGE))
    st = cli.cmd("init")
    out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
    sc = cli.cmd("seedcheck " + k["seed"])
    check(st[2] == "0" and st[4] == ("4" if cm[0] == "1" else "3") and st[6] == "0" and out == ["err", "-3"]
          and cli.cmd("pubkey") == ["err", "nokey"] and sc[:2] == ["seedcheck", "0"] and (cm[0] == "0" or 1 <= ntags <= n),
          "the counter ring erased after %d signatures (%d tags of the key still in flash): no key (status %s, load error %s: %s), every "
          "signature refused (LSF_ERR_STORE), no public key; the seed still checked against its P"
          % (n, ntags, st[2], st[4], "LSF_LOAD_RING_SIGNED" if cm[0] == "1" else "LSF_LOAD_RING, a build without tags"))
    for i, page in enumerate(ring_pages):
        assert cli.cmd("put %s %d" % (page, lay["ring"] + i * PAGE)) == ["ok"]
    check(cli.cmd("init")[2:7:2] == ["2", "0", str(n)], "  the ring put back: the key, counter %d" % n)
    if cm[0] == "1":
        # The ring and every tag erased: nothing in the store shows that the key has signed (what remains of the gap).
        saved_tags = cli.cmd("peek %d %d" % (lay["tags"], lay["store"] - lay["tags"]))[1]
        cli.cmd("fill %d %d 0" % (lay["ring"], 32 * PAGE))
        cli.cmd("fill %d %d 0" % (lay["tags"], lay["store"] - lay["tags"]))
        st = cli.cmd("init")
        out = cli.cmd("sign %s %d 0" % (k["sigs"][0]["m"], big))
        check(st[2:7:2] == ["0", "3", "0"] and out == ["err", "-3"],
              "the counter ring and every tag erased: no key (LSF_LOAD_RING: nothing shows that it has signed), every signature refused")
        for i, page in enumerate(ring_pages):
            assert cli.cmd("put %s %d" % (page, lay["ring"] + i * PAGE)) == ["ok"]
        for at in range(0, len(saved_tags) // 2, PAGE):
            assert cli.cmd("put %s %d" % (saved_tags[2 * at:2 * at + 2 * PAGE], lay["tags"] + at)) == ["ok"]
        check(cli.cmd("init")[2:7:2] == ["2", "0", str(n)], "  both put back: the key, counter %d" % n)
    # A damaged READY header after key generation, then the key generation resumed. The other header slot holds
    # the header written just before READY ("key generation, 36 pages done"): if the READY header is lost, the
    # app falls back to it, and a host can make it repeat the last unit of key generation. That unit must give
    # the SAME key back with its counter and its tags: it never clears a ring and tags that are this key's.
    # (Apps 0.5.0 and 0.6.0 cleared them: the counter went back to 0 and every top leaf was "new" again.)
    ring = cli.cmd("peek %d %d" % (lay["ring"], 32 * PAGE))
    tags = cli.cmd("peek %d %d" % (lay["tags"], lay["store"] - lay["tags"]))
    was, st = lose_ready_header(cli)
    check(was and st[2] == "1" and st[10] == "36" and st[8] == "0" and cli.cmd("pubkey") == ["err", "nokey"]
          and cli.cmd("kgstep %d" % big)[:2] == ["kgstep", "-6"],
          "the READY header damaged (the other slot holds the header before it): no key, key generation in progress at 36 pages; "
          "nothing resumes by itself (a step: LSF_ERR_SEQUENCE)")
    check(cli.cmd("kgresume %02x%s" % (int(k["seed"][:2], 16) ^ 0x80, k["seed"][2:])) == ["kgresume", "-7"] and cli.cmd("kgresume") == ["kgresume", "1"],
          "  lsf_dev_keygen_resume: refused with another seed (LSF_ERR_SEED), taken with the key's")
    out = cli.cmd("kgstep %d" % big)
    st = cli.cmd("init")
    check(out[:2] == ["kgstep", "0"] and cli.cmd("pubkey") == ["pk", k["pk"]] and st[2] == "2",
          "  the key generation resumed (its last unit, %s permutations): the same public key, ready" % out[3])
    check(st[6] == str(n), "  its counter is still %d (%s): the ring was not cleared" % (n, st[6]))
    check(cli.cmd("peek %d %d" % (lay["ring"], 32 * PAGE)) == ring and cli.cmd("peek %d %d" % (lay["tags"], lay["store"] - lay["tags"])) == tags,
          "  the counter ring and the %d tag records are byte for byte what they were (%d tags)"
          % ((lay["store"] - lay["tags"]) // 32, sum(tags[1][2 * (32 * j + 30):2 * (32 * j + 31)] == "7a" for j in range((lay["store"] - lay["tags"]) // 32))))
    sv = k["sigs"][0]
    out = cli.cmd("sign %s %d 1" % (sv["m"], big))
    lower = LEAVES * 551 + LEAVES - 1
    check(out[0] == "sig" and out[1] == sv["sig"] and out[-1] == str(n + 1) and (cm[0] == "0" or int(out[14]) == (lower if cm[2] == "1" else 0)),
          "  a message it has signed signs again, the same bytes, under its top leaf's tag (the middle tree built once); counter %d" % (n + 1))
    # Reset erases everything.
    cli.cmd("reset")
    out = cli.cmd("init")
    check(out[2] == "0" and out[6] == "0" and not any(bytes.fromhex(cli.cmd("peek 0 %d" % lay["store"])[1])),
          "RESET erases the key and the counter: every byte of the store is zero")

    # How many steps of the app's own size a signature takes. A step ends when it has done 60,000 units (a run
    # passes that by at most 14) or when the next whole sub-step would not fit, so three steps hold at most
    # 180,042 units: nearly every signature (152,732 permutations expected at a top leaf's first signature,
    # 135,066 later). This one cost 189,678 before the walk was run again; with the key derived at the begin
    # (1), SK.prf and the randomizer's base derived again (2) and the walk's digests made again it still takes
    # four.
    k0 = v["keys"][0]
    out = cli.cmd("keygen %s %d 0" % (k0["seed"], big))
    out = cli.cmd("sign %s %d 0" % (FOUR_STEPS_MESSAGE.hex(), SLICE))
    ok = out[0] == "sig" and ref.verify(bytes.fromhex(k0["pk"]), FOUR_STEPS_MESSAGE, bytes.fromhex(out[1]))
    steps = int(out[5]) - 1 if ok else 0        # lsf_cli counts the begin as a step of its own
    four = 189678 + 3 + walk_digests(k0, FOUR_STEPS_MESSAGE)
    check(ok and (cm != ["1"] * 6 or (steps == 4 and int(out[3]) == four)),
          "a signature of %s permutations (its counter searches are long; expected here: %s), in steps of the app's own size: %d steps, "
          "verified by ref.py%s" % (out[3] if ok else "-", f"{four:,}", steps, "" if cm == ["1"] * 6 else " (a build without every countermeasure: other counts)"))

    # A walk longer than one run of the app's own size: the vector `long_walk` (another key; 4,450 digests).
    # In steps of the app's own size, then one sub-step a step: every digest of the walk is then a step.
    lw = v["long_walk"]
    unit = args.grind_unit or WALK_UNIT
    units = -(-lw["attempts"] // unit)
    out = cli.cmd("keygen %s %d 0" % (lw["seed"], big))
    check(out[0] == "pk" and out[1] == lw["pk"], "the key of the vector long_walk")
    for budget in (SLICE, 1):
        out = cli.cmd("sign %s %d 0" % (lw["m"], budget))
        ok = out[0] == "sig" and out[1] == lw["sig"]
        # the walk's phase: the key derivation and the randomizer's base, one permutation an attempt, the tag
        # read; after the approval SK.prf and the base again, and the attempts again where the walk is run again
        good = (ok and lw["attempts"] > WALK_UNIT and units >= 2
                and int(out[7]) == lw["attempts"] + 2 + (cm[0] == "1") + 2 + (lw["attempts"] if cm[5] == "1" else 0))
        how = ("in steps of the app's own size (%s steps)" if budget == SLICE else "one sub-step a step (%s steps and the begin)") % (int(out[5]) - 1 if ok else "-")
        if budget == 1 and ok and cm == ["1"] * 6:
            # One sub-step a step (the second signature of this message: its top leaf has signed, so the middle
            # tree is built once).
            expect = sub_steps(lw["attempts"] - 1, lw["counters"], False)
            good, how = good and int(out[5]) == expect, "one sub-step a step (%s steps, expected %d)" % (out[5], expect)
        check(good, "long_walk: equals the reference, %s; its walk of %s digests crossed %d runs of %s digests (the walk's "
              "phase: %s permutations)" % (how, f"{lw['attempts']:,}", units, f"{unit:,}", out[7] if ok else "-"))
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
