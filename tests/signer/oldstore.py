#!/usr/bin/env python3
"""A store written by an older app given to this signer (lean-sphincs commit 898685d, standard profile: header
format version 3, 8 surrogates, a store of 88,064 bytes). It must never be read as a key: the store has no key,
nothing is signed from it, and a key generation then works. The older apps:

    0.5.0   git c1f3b4d: lean-sphincs 3219d4a, hypertree 22 + 6 + 6; header format version 1, 13 surrogates
    0.6.0   git 9791ef5: the same scheme with the top height 16; header format version 2, 7 surrogates

both with a store of 52,736 bytes (the kept subtree, the counter ring and the tags at other offsets than now).

Each old signer is built natively from git (ledger-app/src/crypto and tests/signer/lsf_cli.c of its commit),
makes vector key 0 of ITS vectors (checked: this is the old signer) and signs twice, and its store is copied,
page by page, to the start of the store of the signer under test (lsf_cli, any build of it), the rest of which
is zero, then 0xFF. So this check needs those commits in the repository's git history: a full clone, not a
source archive or a shallow clone (it then stops with one line and exit status 2).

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
OLD_APPS = [dict(version="0.5.0", commit="c1f3b4d3a8732ed27422fac784c407447a88fbf4", layers=[6, 6, 22], sig=5826, hdr=1, hdr_bytes=358),
            dict(version="0.6.0", commit="9791ef5faec504247b701341411472309a43ff29", layers=[6, 6, 16], sig=5718, hdr=2, hdr_bytes=250)]
OLD_FILES = ["ledger-app/src/crypto/lsf.c", "ledger-app/src/crypto/lsf.h", "ledger-app/src/crypto/lsf_dev.c",
             "ledger-app/src/crypto/lsf_dev.h", "ledger-app/src/crypto/keccak.c", "ledger-app/src/crypto/keccak.h",
             "tests/signer/lsf_cli.c", "tests/signer/vectors.json"]
OLD_STORE, PAGE = 52736, 512     # LSF_STORE_BYTES of both old apps, and LSF_PAGE
HDR_VERSION, SCHEME_ID = 3, 0x898685D6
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
    cli = os.path.join(out, "lsf_cli_" + app["version"])
    cc = shlex.split(os.environ.get("CC", "gcc"))
    subprocess.run(cc + ["-std=c99", "-D_DEFAULT_SOURCE", "-O2", "-I", out] + [os.path.join(out, f) for f in
                   ("lsf_cli.c", "lsf.c", "lsf_dev.c", "keccak.c")] + ["-o", cli], check=True)
    return cli, json.load(open(os.path.join(out, "vectors.json")))


def old_stores(app, build):
    """The stores an older app leaves: (with a key that has signed, with a key generation begun over it), its
    vectors' key 0."""
    old_cli, old = build_old(app, build)
    ko = old["keys"][0]
    check(old["layers"] == app["layers"] and old["sig_bytes"] == app["sig"],
          "app %s from git %s: layers %s (top last), %s-byte signatures" % (app["version"], app["commit"][:7], app["layers"], f"{app['sig']:,}"))
    o = Cli(old_cli, "")
    out = o.cmd("keygen %s %d 0" % (ko["seed"], BIG))
    ok = out[0] == "pk" and out[1] == ko["pk"]
    for sv in ko["sigs"][:2]:
        out = o.cmd("sign %s %d 0" % (sv["m"], BIG))
        ok = ok and out[0] == "sig" and out[1] == sv["sig"]
    ready = bytes.fromhex(o.cmd("peek 0 %d" % OLD_STORE)[1])
    check(ok and o.cmd("init")[2:7:4] == ["2", "2"], "  it makes its vector key 0 and its first two vector signatures: a store with a key in use, counter 2")
    magic = b"LSF1" + bytes([app["hdr"]])
    check(ready[0:5] == magic or ready[PAGE:PAGE + 5] == magic, "  its header: magic LSF1, format version %d" % app["hdr"])
    # the same store with a key generation of another key begun over it (its newest header says KEYGEN)
    check(o.cmd("kgbegin %s" % old["keys"][1]["seed"]) == ["kgbegin", "1"] and o.cmd("init")[2] == "1", "  and a second store: a key generation begun over that key")
    begun = bytes.fromhex(o.cmd("peek 0 %d" % OLD_STORE)[1])
    o.close()
    return ready, begun, ko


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

    def no_key(what, image):
        ok = put(image)
        st = c.cmd("init")
        check(ok and st[2] == "0" and st[4] == "0" and st[6] == "0" and st[8] == "0",
              "%s: no key (status %s, load error %s, counter %s, no operation)" % (what, st[2], st[4], st[6]))
        out = c.cmd("sign %s %d 1" % (k["sigs"][0]["m"], BIG))
        check(out == ["err", "-1"] and c.cmd("walk " + k["sigs"][0]["m"]) == ["err", "walk"] and c.cmd("pubkey") == ["err", "nokey"]
              and c.cmd("kgstep %d" % BIG)[:2] == ["kgstep", "-6"] and dump() == image,
              "  nothing is signed, no public key, no key generation to continue; the store is untouched")

    for app in OLD_APPS:
        ready, begun, ko = old_stores(app, os.path.join(args.build, app["version"]))
        name = "a %s store" % app["version"]
        # A header of the old version relabelled version 3 (one byte changed), and also given this scheme's
        # word (which lands in the old header's seed): this signer then reads it as its own layout, whose
        # check is over other bytes.
        relabelled, reworded = bytearray(ready), bytearray(ready)
        for slot in (0, PAGE):
            if ready[slot:slot + 4] == b"LSF1":
                relabelled[slot + 4] = reworded[slot + 4] = HDR_VERSION
                reworded[slot + 16:slot + 20] = SCHEME_ID.to_bytes(4, "little")
        for what, image in (("with a key that has signed", ready), ("with a key generation begun", begun),
                            ("with its headers relabelled version 3", bytes(relabelled)),
                            ("with its headers relabelled version 3 and given this scheme's word", bytes(reworded))):
            for fill, rest in ((0, "zero"), (0xFF, "0xFF")):
                no_key("%s %s, the rest of this store %s" % (name, what, rest), image + bytes([fill]) * (store - OLD_STORE))
        # A key generation over the old store with the old key's own seed: the key the reference gives for that
        # seed under this scheme, another public key than the old one.
        pk_ref, _ = ref.keygen(bytes.fromhex(ko["seed"]), ref.STANDARD)
        put(ready + bytes(store - OLD_STORE))
        c.cmd("init")
        out = c.cmd("keygen %s %d 1" % (ko["seed"], 20000))
        st = c.cmd("init")
        check(out[0] == "pk" and out[1] == pk_ref.hex() != ko["pk"] and st[2] == "2" and st[6] == "0",
              "key generation over %s with the old key's seed (in steps, re-read from the store after each): the public key ref.py "
              "gives for that seed under this scheme, not the old one; counter 0" % name)
        m = bytes.fromhex(ko["sigs"][0]["m"])
        out = c.cmd("sign %s %d 1" % (m.hex(), BIG))
        check(out[0] == "sig" and ref.verify(pk_ref, m, bytes.fromhex(out[1])) and out[1] != ko["sigs"][0]["sig"],
              "  a signature of the old vector's message: verified by ref.py (5,646 bytes; not the old signature)")
        # The same with a seed of this variant's vectors: its signatures byte for byte.
        put(ready + bytes(store - OLD_STORE))
        c.cmd("init")
        out = c.cmd("keygen %s %d 1" % (k["seed"], 20000))
        st = c.cmd("init")
        check(out[0] == "pk" and out[1] == k["pk"] and st[2] == "2" and st[6] == "0",
              "key generation over %s with the seed of vector key 0: its public key, counter 0" % name)
        ok = True
        for i, sv in enumerate(k["sigs"]):
            out = c.cmd("sign %s %d %d" % (sv["m"], BIG, i % 2))
            ok = ok and out[0] == "sig" and out[1] == sv["sig"] and out[-1] == str(i + 1)
        check(ok, "  its %d vector signatures, byte for byte (5,646 bytes); counter %d" % (len(k["sigs"]), len(k["sigs"])))
        now = dump()
        magic = b"LSF1" + bytes([HDR_VERSION])
        check(now[0:5] == magic and now[PAGE:PAGE + 5] == magic, "  both header slots are now format version 3")
        # RESET erases an old store whole (its header was longer or shorter than this one's 272 bytes; its
        # ring and its tags were where this store has the kept subtree and the ring).
        put(ready + bytes(store - OLD_STORE))
        c.cmd("reset")
        check(dump() == bytes(store) and c.cmd("init")[2] == "0", "RESET on %s: every byte of the store is zero" % name)
    for what, image in (("erased to 0xFF", b"\xff" * store), ("of arbitrary bytes", hashlib.shake_256(b"oldstore").digest(store))):
        no_key("a store %s" % what, image)
    c.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
