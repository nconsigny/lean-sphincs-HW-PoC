#!/usr/bin/env python3
"""A store written by an older app given to this signer (lean-sphincs commit 898685d, standard profile: header
format version 4, 8 surrogates, a store of 88,064 bytes). It must never be read as a key: the store has no key,
nothing is signed from it, no fault, the page of each header of the older app (it holds a seed, from 0.6.0 on
also SK.prf, in clear) is zeroed whole by lsf_dev_init and nothing else is written, and a key generation then
works: over each of the three stores an old app leaves (a key that has signed, a key generation begun, a key just
made) it gives vector key 1, counter 0 and its first vector signature. The older apps:

    0.5.0   git c1f3b4d: lean-sphincs 3219d4a, hypertree 22 + 6 + 6; header format version 1, 13 surrogates
    0.6.0   git 9791ef5: the same scheme with the top height 16; header format version 2, 7 surrogates
    0.7.0   git 93250f2: this scheme (lean-sphincs 898685d, 18 + 5 + 5); header format version 3, the store of
            this signer; built twice, as the native tests build it (header mode 'D') and with -DLSF_TEST_MODE=1
            (mode 'T', as the app's TEST build)

0.5.0 and 0.6.0 with a store of 52,736 bytes (the kept subtree, the counter ring and the tags at other offsets
than now). A 0.7.0 key has the scheme and the store layout of this signer: its counter ring and its tags are
bound to the key, so a key generation here with the 0.7.0 key's own seed gives that key again and keeps its
counter and its tags (the key has signed). A 0.7.0 key that has not signed has no counter record (0.7.0 wrote
none): made again here with its seed it gets its record of 0 (mode 'D').

Each old signer is built natively from git (ledger-app/src/crypto and tests/signer/lsf_cli.c of its commit),
makes vector key 0 of ITS vectors (checked: this is the old signer) and signs twice, and its store is copied,
page by page, to the start of the store of the signer under test (lsf_cli, any build of it: also the one that
keeps no seed, -DLSF_SEED_STORED=0), the rest of which is zero, then 0xFF. So this check needs those commits in
the repository's git history: a full clone, not a source archive or a shallow clone (it then stops with one
line and exit status 2).

    env/venv/bin/python -I tests/signer/oldstore.py --cli PATH [--run "qemu-arm -cpu cortex-m33"] [--build DIR]
"""
import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import refx  # noqa: E402
from check import Cli, check, finish, layout  # noqa: E402

ref = refx.ref
OLD_APPS = [dict(version="0.5.0", commit="c1f3b4d3a8732ed27422fac784c407447a88fbf4", layers=[6, 6, 22], sig=5826, hdr=1, hdr_bytes=358,
                 store=52736, mode="D", defines=[]),
            dict(version="0.6.0", commit="9791ef5faec504247b701341411472309a43ff29", layers=[6, 6, 16], sig=5718, hdr=2, hdr_bytes=250,
                 store=52736, mode="D", defines=[]),
            dict(version="0.7.0", commit="93250f2ce753df72f0ca37315a0b0e91492bce04", layers=[5, 5, 18], sig=5646, hdr=3, hdr_bytes=272,
                 store=88064, mode="D", defines=[]),
            dict(version="0.7.0", commit="93250f2ce753df72f0ca37315a0b0e91492bce04", layers=[5, 5, 18], sig=5646, hdr=3, hdr_bytes=272,
                 store=88064, mode="T", defines=["-DLSF_TEST_MODE=1"])]
OLD_FILES = ["ledger-app/src/crypto/lsf.c", "ledger-app/src/crypto/lsf.h", "ledger-app/src/crypto/lsf_dev.c",
             "ledger-app/src/crypto/lsf_dev.h", "ledger-app/src/crypto/keccak.c", "ledger-app/src/crypto/keccak.h",
             "tests/signer/lsf_cli.c", "tests/signer/vectors.json"]
PAGE = 512                      # LSF_PAGE
HDR_VERSION, SCHEME_ID = 4, 0x898685D6
BIG = 1 << 30


def build_old(app, out):
    """lsf_cli of an older app, from git; returns (its path, its vectors)."""
    if subprocess.run(["git", "-C", ROOT, "cat-file", "-e", app["commit"] + "^{commit}"], capture_output=True).returncode != 0:
        print("oldstore.py: commit %s (app %s) is not in the git history of %s: this check builds that signer "
              "from it and needs a full clone (not a source archive or a shallow clone). NOT RUN." % (app["commit"], app["version"], ROOT))
        sys.exit(2)
    os.makedirs(out, exist_ok=True)
    for f in OLD_FILES:
        data = subprocess.run(["git", "-C", ROOT, "show", "%s:%s" % (app["commit"], f)], capture_output=True, check=True).stdout
        with open(os.path.join(out, os.path.basename(f)), "wb") as fh:
            fh.write(data)
    cli = os.path.join(out, "lsf_cli_" + app["version"] + "_" + app["mode"])
    cc = shlex.split(os.environ.get("CC", "gcc"))
    subprocess.run(cc + ["-std=c99", "-D_DEFAULT_SOURCE", "-O2"] + app["defines"] + ["-I", out] + [os.path.join(out, f) for f in
                   ("lsf_cli.c", "lsf.c", "lsf_dev.c", "keccak.c")] + ["-o", cli], check=True)
    return cli, json.load(open(os.path.join(out, "vectors.json")))


def old_stores(app, build):
    """The stores an older app leaves: (with a key that has signed, with a key generation begun over it, with its
    key just made: it has not signed), its vectors' key 0."""
    old_cli, old = build_old(app, build)
    ko = old["keys"][0]
    params = old.get("params", old)
    check(params["layers"] == app["layers"] and params["sig_bytes"] == app["sig"],
          "app %s from git %s (header mode '%s'): layers %s (top last), %s-byte signatures"
          % (app["version"], app["commit"][:7], app["mode"], app["layers"], f"{app['sig']:,}"))
    o = Cli(old_cli, "")
    out = o.cmd("keygen %s %d 0" % (ko["seed"], BIG))
    ok = out[0] == "pk" and out[1] == ko["pk"]
    unused = bytes.fromhex(o.cmd("peek 0 %d" % app["store"])[1])
    for sv in ko["sigs"][:2]:
        out = o.cmd("sign %s %d 0" % (sv["m"], BIG))
        ok = ok and out[0] == "sig" and out[1] == sv["sig"]
    ready = bytes.fromhex(o.cmd("peek 0 %d" % app["store"])[1])
    check(ok and o.cmd("init")[2:7:4] == ["2", "2"], "  it makes its vector key 0 and its first two vector signatures: a store with a key in use, counter 2")
    magic = b"LSF1" + bytes([app["hdr"]])
    check(all(ready[at:at + 5] == magic and ready[at + 5] == ord(app["mode"]) for at in (0, PAGE)),
          "  both its header slots: magic LSF1, format version %d, mode '%s'" % (app["hdr"], app["mode"]))
    # the same store with a key generation of another key begun over it (its newest header says KEYGEN)
    check(o.cmd("kgbegin %s" % old["keys"][1]["seed"]) == ["kgbegin", "1"] and o.cmd("init")[2] == "1", "  and a second store: a key generation begun over that key")
    begun = bytes.fromhex(o.cmd("peek 0 %d" % app["store"])[1])
    o.close()
    return ready, begun, unused, ko


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--build", default=os.path.join(HERE, "build", "old-apps"))
    args = ap.parse_args()
    new = json.load(open(os.path.join(HERE, "vectors.json")))
    k = new["keys"][0]
    c = Cli(args.cli, args.run)
    store = layout(c)["store"]

    def dump():
        return bytes.fromhex(c.cmd("peek 0 %d" % store)[1])

    def put(image):
        assert len(image) == store
        for at in range(0, store, PAGE):
            assert c.cmd("put %s %d" % (image[at:at + PAGE].hex(), at)) == ["ok"]
        return dump() == image

    def zeroed(image):
        """The image as lsf_dev_init leaves it: the page of each header of format version 1 to 3 zeroed."""
        out = bytearray(image)
        for at in (0, PAGE):
            if image[at:at + 4] == b"LSF1" and 1 <= image[at + 4] <= 3:
                out[at:at + PAGE] = bytes(PAGE)
        return bytes(out)

    def no_key(what, image):
        ok = put(image)
        w0 = int(c.cmd("storesum")[3])
        st = c.cmd("init")
        w1 = int(c.cmd("storesum")[3])
        want = zeroed(image)
        old = sum(want[at:at + PAGE] != image[at:at + PAGE] for at in (0, PAGE))
        check(ok and st[2] == "0" and st[4] == "0" and st[6] == "0" and st[8] == "0" and dump() == want and w1 - w0 == old,
              "%s: no key (status %s, load error %s, counter %s, no operation); %s" % (what, st[2], st[4], st[6],
              "the page of each of its %d headers of an older app zeroed whole, nothing else written" % old if old else "nothing written"))
        out = c.cmd("sign %s %d 1" % (k["sigs"][0]["m"], BIG))
        check(out == ["err", "-1"] and c.cmd("walk " + k["sigs"][0]["m"]) == ["err", "walk"] and c.cmd("pubkey") == ["err", "nokey"]
              and c.cmd("kgstep %d" % BIG)[:2] == ["kgstep", "-6"] and c.cmd("kgresume " + k["seed"]) == ["kgresume", "-6"]
              and c.cmd("seedcheck " + k["seed"])[:2] == ["seedcheck", "-1"] and c.cmd("storedseed")[1] == "0" and dump() == want,
              "  nothing is signed, no public key, no key generation to continue, no seed to check or to read; nothing more written")

    for app in OLD_APPS:
        ready, begun, unused, ko = old_stores(app, os.path.join(args.build, app["version"] + "-" + app["mode"]))
        name = "a %s store (mode '%s')" % (app["version"], app["mode"])
        rest_bytes = store - app["store"]
        # A header of the old version relabelled version 4 (one byte changed), and also given this scheme's
        # word (which lands in the old header's seed for 0.5.0 and 0.6.0): this signer then reads it as its
        # own layout, whose check is over other bytes. (Not a header of an older app either: left as it is.)
        relabelled, reworded = bytearray(ready), bytearray(ready)
        for slot in (0, PAGE):
            if ready[slot:slot + 4] == b"LSF1":
                relabelled[slot + 4] = reworded[slot + 4] = HDR_VERSION
                reworded[slot + 16:slot + 20] = SCHEME_ID.to_bytes(4, "little")
        for what, image in (("with a key that has signed", ready), ("with a key generation begun", begun), ("with its key just made", unused),
                            ("with its headers relabelled version 4", bytes(relabelled)),
                            ("with its headers relabelled version 4 and given this scheme's word", bytes(reworded))):
            for fill, rest in ((0, "zero"), (0xFF, "0xFF")) if rest_bytes else ((0, ""),):
                no_key("%s %s%s" % (name, what, ", the rest of this store " + rest if rest else ""), image + bytes([fill]) * rest_bytes)
        # A key generation over each of the three stores (doc/DESIGN.md 10.3), of vector key 1 of this signer (not the old
        # key's: its ring and tags are another key's), in steps re-read from the store after each and resumed with the
        # seed: its public key, counter 0, its first vector signature byte for byte.
        k1 = new["keys"][1]
        rows = []
        for what, image in (("a key that has signed", ready), ("a key generation begun", begun), ("its key just made", unused)):
            put(image + bytes(rest_bytes))
            c.cmd("init")
            out = c.cmd("keygen %s %d 1" % (k1["seed"], 20000))
            st = c.cmd("init")
            sig = c.cmd("sign %s %d 0" % (k1["sigs"][0]["m"], BIG))
            rows.append((what, out[0] == "pk" and out[1] == k1["pk"] and st[2:7:2] == ["2", "0", "0"] and sig[0] == "sig"
                         and sig[1] == k1["sigs"][0]["sig"] and sig[-1] == "1"))
        check(all(ok for _, ok in rows), "key generation of vector key 1 over %s with %s (in steps, re-read from the store after each and "
              "resumed with the seed): its public key, counter 0, its first vector signature byte for byte, counter 1"
              % (name, ", with ".join(w for w, _ in rows)) + ("" if all(ok for _, ok in rows) else " [not: %s]" % [w for w, ok in rows if not ok]))
        # A key generation over the old store with the old key's own seed: the key the reference gives for that
        # seed under this scheme, another public key than the old one.
        pk_ref, _ = ref.keygen(bytes.fromhex(ko["seed"]), ref.STANDARD)
        same = app["version"] == "0.7.0"        # the scheme of this signer: the old key's seed gives the old key
        put(ready + bytes(rest_bytes))
        c.cmd("init")
        out = c.cmd("keygen %s %d 1" % (ko["seed"], 20000))
        st = c.cmd("init")
        check(out[0] == "pk" and out[1] == pk_ref.hex() and (out[1] == ko["pk"]) == same and st[2] == "2" and st[6] == ("2" if same else "0"),
              "key generation over %s with the old key's seed (in steps, re-read from the store after each and resumed with the seed): the "
              "public key ref.py gives for that seed under this scheme, %s" % (name, "the old key itself, and its counter kept: 2 (it has "
              "signed twice)" if same else "not the old one; counter 0"))
        m = bytes.fromhex(ko["sigs"][0]["m"])
        out = c.cmd("sign %s %d 1" % (m.hex(), BIG))
        check(out[0] == "sig" and ref.verify(pk_ref, m, bytes.fromhex(out[1])) and (out[1] == ko["sigs"][0]["sig"]) == same
              and out[-1] == ("3" if same else "1"),
              "  a signature of the old vector's message: verified by ref.py (5,646 bytes; %s)" % ("the old signature again, under the "
              "tag the old app wrote for its top leaf; counter 3" if same else "not the old signature; counter 1"))
        if same and app["mode"] == "D":
            # A 0.7.0 key that has not signed (its store has no counter record: 0.7.0 wrote none), made again with
            # its seed: it gets its record of 0, and its counter is 0.
            put(unused + bytes(rest_bytes))
            st0 = c.cmd("init")
            out = c.cmd("keygen %s %d 0" % (ko["seed"], BIG))
            st = c.cmd("init")
            slot0 = bytes.fromhex(c.cmd("peek %d 8" % layout(c)["ring"])[1])
            check(st0[2] == "0" and out[0] == "pk" and out[1] == ko["pk"] and st[2:7:2] == ["2", "0", "0"]
                  and slot0 == b"LSFC" + bytes(4),
                  "key generation over %s whose key has not signed (no counter record), with that key's seed: the same key, "
                  "and now its counter record of 0; counter 0" % name)
        # The same with a seed of this variant's vectors: its signatures byte for byte. (For 0.7.0, key 0 of
        # its vectors is this key 0: made again, with its counter and tags.)
        put(ready + bytes(rest_bytes))
        c.cmd("init")
        out = c.cmd("keygen %s %d 1" % (k["seed"], 20000))
        st = c.cmd("init")
        c0 = 2 if same else 0
        check(out[0] == "pk" and out[1] == k["pk"] and st[2] == "2" and st[6] == str(c0),
              "key generation over %s with the seed of vector key 0: its public key, counter %d" % (name, c0))
        ok = True
        for i, sv in enumerate(k["sigs"]):
            out = c.cmd("sign %s %d %d" % (sv["m"], BIG, i % 2))
            ok = ok and out[0] == "sig" and out[1] == sv["sig"] and out[-1] == str(c0 + i + 1)
        check(ok, "  its %d vector signatures, byte for byte (5,646 bytes); counter %d" % (len(k["sigs"]), c0 + len(k["sigs"])))
        now = dump()
        magic = b"LSF1" + bytes([HDR_VERSION])
        check(now[0:5] == magic and now[PAGE:PAGE + 5] == magic and not any(now[70:102]) and not any(now[PAGE + 70:PAGE + 102]),
              "  both header slots are now format version 4, without SK.prf")
        # RESET erases an old store whole (its header was longer or shorter than this one's 272 bytes; its
        # ring and its tags were where this store has the kept subtree and the ring).
        put(ready + bytes(rest_bytes))
        c.cmd("reset")
        check(dump() == bytes(store) and c.cmd("init")[2] == "0", "RESET on %s: every byte of the store is zero" % name)
    for what, image in (("erased to 0xFF", b"\xff" * store), ("of arbitrary bytes", hashlib.shake_256(b"oldstore").digest(store))):
        no_key("a store %s" % what, image)
    c.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
