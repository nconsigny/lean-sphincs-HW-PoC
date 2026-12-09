#!/usr/bin/env python3
"""A store written by app 0.5.0 (top height 22, h = 34: header format version 1, 13 surrogates) given to
this signer (top height 16, h = 28: header format version 2, 7 surrogates). It must never be read as a
key: the store has no key, nothing is signed from it, and a key generation then works.

The 0.5.0 signer is built natively from git (commit c1f3b4d3a8732ed27422fac784c407447a88fbf4:
ledger-app/src/crypto and tests/signer/lsf_cli.c), makes vector key 0 of ITS vectors (checked: this is the
old signer) and signs twice, and its store is copied, page by page, into the store of the signer under test
(lsf_cli, any build of it). So this check needs that commit in the repository's git history: a full clone,
not a source archive or a shallow clone (it then stops with one line and exit status 2).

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
from check import Cli, check, finish  # noqa: E402

OLD = "c1f3b4d3a8732ed27422fac784c407447a88fbf4"   # app 0.5.0
OLD_FILES = ["ledger-app/src/crypto/lsf.c", "ledger-app/src/crypto/lsf.h", "ledger-app/src/crypto/lsf_dev.c",
             "ledger-app/src/crypto/lsf_dev.h", "ledger-app/src/crypto/keccak.c", "ledger-app/src/crypto/keccak.h",
             "tests/signer/lsf_cli.c", "tests/signer/vectors.json"]
STORE, PAGE = 52736, 512         # LSF_STORE_BYTES and LSF_PAGE, the same in both apps
BIG = 1 << 30


def build_old(out):
    """lsf_cli of app 0.5.0, from git; returns (its path, its vectors)."""
    if subprocess.run(["git", "-C", ROOT, "cat-file", "-e", OLD + "^{commit}"], capture_output=True).returncode != 0:
        print("oldstore.py: commit %s (app 0.5.0) is not in the git history of %s: this check builds the 0.5.0 signer "
              "from it and needs a full clone (not a source archive or a shallow clone). NOT RUN." % (OLD, ROOT))
        sys.exit(2)
    os.makedirs(out, exist_ok=True)
    for f in OLD_FILES:
        data = subprocess.run(["git", "-C", ROOT, "show", "%s:%s" % (OLD, f)], capture_output=True, check=True).stdout
        with open(os.path.join(out, os.path.basename(f)), "wb") as fh:
            fh.write(data)
    cli = os.path.join(out, "lsf_cli_0.5.0")
    cc = shlex.split(os.environ.get("CC", "gcc"))
    subprocess.run(cc + ["-std=c99", "-D_DEFAULT_SOURCE", "-O2", "-I", out] + [os.path.join(out, f) for f in
                   ("lsf_cli.c", "lsf.c", "lsf_dev.c", "keccak.c")] + ["-o", cli], check=True)
    return cli, json.load(open(os.path.join(out, "vectors.json")))


def dump(cli):
    return bytes.fromhex(cli.cmd("peek 0 %d" % STORE)[1])


def put(cli, image):
    assert len(image) == STORE
    for off in range(0, STORE, PAGE):
        assert cli.cmd("put %s %d" % (image[off:off + PAGE].hex(), off)) == ["ok"]
    return dump(cli) == image


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--build", default=os.path.join(HERE, "build", "app-0.5.0"))
    args = ap.parse_args()
    new = json.load(open(os.path.join(HERE, "vectors.json")))
    k = new["keys"][0]

    # ---- the 0.5.0 signer and its stores ----
    old_cli, old = build_old(args.build)
    ko = old["keys"][0]
    check(old["layers"] == [6, 6, 22] and old["sig_bytes"] == 5826 and ko["seed"] == k["seed"] and ko["pk"] != k["pk"],
          "app 0.5.0 from git %s: layers 22 + 6 + 6, 5,826-byte signatures; the same seed gives another public key" % OLD[:7])
    o = Cli(old_cli, "")
    out = o.cmd("keygen %s %d 0" % (ko["seed"], BIG))
    ok = out[0] == "pk" and out[1] == ko["pk"]
    for sv in ko["sigs"][:2]:
        out = o.cmd("sign %s %d 0" % (sv["m"], BIG))
        ok = ok and out[0] == "sig" and out[1] == sv["sig"]
    ready = dump(o)
    check(ok and o.cmd("init")[2:7:4] == ["2", "2"], "  it makes its vector key 0 and its first two vector signatures: a store with a key in use, counter 2")
    check(ready[0:5] == b"LSF1\x01" or ready[512:517] == b"LSF1\x01", "  its header: magic LSF1, format version 1")
    # the same store with a key generation of another key begun over it (its newest header says KEYGEN)
    check(o.cmd("kgbegin %s" % old["keys"][1]["seed"]) == ["kgbegin", "1"] and o.cmd("init")[2] == "1", "  and a second store: a key generation begun over that key")
    begun = dump(o)
    o.close()
    # A version-1 header relabelled version 2 (one byte changed): this signer then reads it as its own
    # layout, whose check is over other bytes.
    relabelled = bytearray(ready)
    for slot in (0, PAGE):
        if relabelled[slot:slot + 4] == b"LSF1":
            relabelled[slot + 4] = 2
    relabelled = bytes(relabelled)

    # ---- the signer under test ----
    c = Cli(args.cli, args.run)
    for name, image in (("with a key that has signed", ready), ("with a key generation begun", begun),
                        ("with its header relabelled version 2", relabelled),
                        ("erased to 0xFF", b"\xff" * STORE),
                        ("of arbitrary bytes", hashlib.shake_256(b"oldstore").digest(STORE))):
        what = "a 0.5.0 store %s" % name if name[0] == "w" else "a store %s" % name
        ok = put(c, image)
        st = c.cmd("init")
        check(ok and st[2] == "0" and st[4] == "0" and st[6] == "0" and st[8] == "0",
              "%s: no key (status %s, load error %s, counter %s, no operation)" % (what, st[2], st[4], st[6]))
        out = c.cmd("sign %s %d 1" % (k["sigs"][0]["m"], BIG))
        check(out == ["err", "-1"] and c.cmd("walk " + k["sigs"][0]["m"]) == ["err", "walk"] and dump(c) == image,
              "  nothing is signed (no key), the store is untouched")
    # A key generation over the 0.5.0 store: the vectors of this variant, byte for byte.
    put(c, ready)
    c.cmd("init")
    out = c.cmd("keygen %s %d 1" % (k["seed"], 20000))
    st = c.cmd("init")
    check(out[0] == "pk" and out[1] == k["pk"] and st[2] == "2" and st[6] == "0",
          "key generation over the 0.5.0 store (the same seed; in steps, re-read from the store after each): the public key of this variant's vector, counter 0")
    ok = True
    for i, sv in enumerate(k["sigs"]):
        out = c.cmd("sign %s %d %d" % (sv["m"], BIG, i % 2))
        ok = ok and out[0] == "sig" and out[1] == sv["sig"] and out[-1] == str(i + 1)
    check(ok, "  its %d vector signatures, byte for byte (5,718 bytes); counter %d" % (len(k["sigs"]), len(k["sigs"])))
    now = dump(c)
    check(now[0:5] == b"LSF1\x02" and now[512:517] == b"LSF1\x02", "  both header slots are now format version 2")
    # RESET erases a 0.5.0 store whole (its header was 358 bytes, this one's is 250).
    put(c, ready)
    c.cmd("reset")
    check(dump(c) == bytes(STORE) and c.cmd("init")[2] == "0", "RESET on a 0.5.0 store: every byte of the store is zero")
    c.close()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
