#!/usr/bin/env python3
"""Checks the scheme layer alone (rust/engine/scheme-144/lsf.c through tests/signer/lsf_kat, any build of it)
against tests/signer/vectors.json, the vectors of the reference (ref.py: lean-sphincs commit 898685d).

  - the parameters, sizes and offsets of lsf.h;
  - every primitive on its known answers: Th on every address type (the one-block template and the sponge), the
    secrets of one SHAKE256 call read over several blocks, the key derivation, the surrogates and the root above
    the kept subtree, chains, one-time public keys, the digits of an encoding, the least counter, one-time
    signatures, a FORS tree with an opening, the FORS key, a whole FORS signature, a lower tree with a path, the
    digest and its fields, the randomizer and its walk;
  - the Keccak-f permutations of each, against the count that follows from the lengths of its hash calls (a call
    of l bytes: l // 136 + 1; SHAKE256: one more for each further 136 bytes of output), computed here, and
    against the count the reference made when the vectors were written;
  - keys and signatures byte for byte, made by lsf_kat's straight-line key generation and signer;
  - the verifier: every reference signature accepted (also at top leaves a standard signer never uses), and
    refused with one bit flipped in each region of the signature, in the message and in the public key, at a
    digit sum next to the target, and when made for another root;
  - the bounds of the interfaces (lsf_kat's `guards`);
  - with --random N, N rounds of inputs drawn by a seeded generator (the same at every run), each primitive
    against ref.py itself and not the vectors: keys, addresses and payloads of any value, secrets calls of any
    count, chains, digits, one-time keys, digests, randomizers, FORS trees.

    env/venv/bin/python -I tests/signer/kat.py --cli PATH [--run "qemu-arm -cpu cortex-m33"] [--quick] [--fresh] [--random N]

--quick: one key and its signatures in place of three (the verifier still sees every signature).
--fresh: first runs tests/signer/gen_vectors.py and requires its output to equal the committed vectors.json.
"""
import argparse
import hashlib
import json
import os
import random
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import refx  # noqa: E402

ref = refx.ref
FAILS = []
N, K, A, V, W, T, LAYERS, B = ref.N, ref.K, ref.A, ref.V, ref.W, ref.T, ref.LAYERS, ref.STANDARD
# ref.py below its 6-line header: lean-sphincs commit 898685d, evm/sphincs.py (11,161 bytes)
REF_HEADER_LINES, REF_SHA256 = 6, "29860b877b850ce9902ce7bb64befdba264fcb7215b154934460d0fff638ab58"

# ---- The permutations that follow from the lengths (the unit and the rule of lean-sphincs' cost model) ----
RATE, ADRS, SEED = 136, 22, 32


def hash_perms(length):
    """Keccak-256 or the absorb of SHAKE256, on `length` bytes."""
    return length // RATE + 1


def shake_perms(length, out):
    """SHAKE256 on `length` bytes read to `out` bytes."""
    return hash_perms(length) + (out - 1) // RATE


def th_perms(payload):
    return hash_perms(N + ADRS + payload)


def secrets_perms(count):
    return shake_perms(N + ADRS + SEED, count * N)


STEP, NODE, ENCODING = th_perms(N), th_perms(2 * N), th_perms(N + 4)
WOTS_SECRETS, FORS_SECRETS, SURROGATES = secrets_perms(V), secrets_perms(2**A), secrets_perms(LAYERS[2] - B)
WOTS_PK, FORS_KEY = th_perms(V * N), th_perms(K * N)
LEAF = WOTS_SECRETS + V * (W - 1) * STEP + WOTS_PK
FORS_TREE = FORS_SECRETS + 2**A * STEP + (2**A - 1) * NODE
FORS_SIGN = K * FORS_TREE + FORS_KEY
LOWER_TREE = [2**h * LEAF + (2**h - 1) * NODE for h in LAYERS[:2]]
VERIFY = (hash_perms(3 * N + len(ref.FRAME) + ref.MSG_LEN) + K * (STEP + A * NODE) + FORS_KEY
          + 3 * (ENCODING + (V * (W - 1) - T) * STEP + WOTS_PK) + sum(LAYERS) * NODE)
KEYGEN = (shake_perms(N + ADRS + SEED, N + 32) + 2**B * LEAF + (2**B - 1) * NODE + SURROGATES + (LAYERS[2] - B) * NODE)
# the figures of lean-sphincs' cost model at 898685d (scripts/scheme.py), for the same things
assert (STEP, NODE, ENCODING, WOTS_SECRETS, FORS_SECRETS, SURROGATES, WOTS_PK, FORS_KEY) == (1, 1, 1, 5, 136, 2, 6, 3)
assert (LEAF, FORS_TREE, FORS_SIGN, sum(LOWER_TREE), VERIFY, KEYGEN) == (551, 2183, 34931, 35326, 829, 565258)


def check(cond, what):
    print(("PASS  " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        FAILS.append(what)


class Cli:
    def __init__(self, path, run):
        self.p = subprocess.Popen(shlex.split(run) + [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  bufsize=1)

    def cmd(self, *words):
        line = " ".join(str(w) for w in words)
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline().strip()
        if not out:
            raise SystemExit("lsf_kat died at: " + line[:80])
        return out.split()

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def fields(out):
    """The `name value` pairs of an answer, up to its permutation counts."""
    end = out.index("perms") if "perms" in out else len(out)
    return dict(zip(out[1:end:2], out[2:end:2]))


def fresh(path):
    out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "gen_vectors.py")], stdout=subprocess.PIPE, check=True).stdout
    check(out == open(path, "rb").read(), "vectors.json equals a fresh run of gen_vectors.py (%d bytes)" % len(out))


def reference():
    lines = open(os.path.join(HERE, "ref.py"), "rb").read().split(b"\n")
    body = b"\n".join(lines[REF_HEADER_LINES:])
    check(all(x.startswith(b"#") for x in lines[:REF_HEADER_LINES]) and hashlib.sha256(body).hexdigest() == REF_SHA256,
          "ref.py: a header of %d comment lines, then the file of lean-sphincs commit 898685d unchanged (SHA-256 of its %d bytes)"
          % (REF_HEADER_LINES, len(body)))
    print("      reference: pycryptodome's Keccak-256 and SHAKE256 equal ref.py's sponges on %d comparisons (refx.py)" % refx.CHECKED)


def params(cli, v):
    p, out = v["params"], cli.cmd("params")
    f = fields(out)
    got = dict(commit=p["commit"], n=int(f["n"]), layers=[int(x) for x in f["layers"].split(",")], h=int(f["h"]), k=int(f["k"]), a=int(f["a"]),
               v=int(f["v"]), w=int(f["w"]), T=int(f["T"]), msg_bytes=int(f["msg"]), pk_bytes=int(f["pk"]),
               sig_bytes=int(f["sig"]), b=int(f["b"]), kept=int(f["kept"]), surrogates=int(f["sur"]),
               lifetime=int(f["lifetime"]), frame=f["frame"], fors_bytes=int(f["fors"]), wots_bytes=int(f["wots"]))
    off = [int(x) for x in f["off"].split(",")]
    got["offsets"] = dict(R=0, fors=off[0], layers=off[1:4], top_path=off[4], surrogates=off[5])
    check(got == p, "lsf.h: the parameters, sizes, offsets, lifetime (%d) and frame equal the vectors'" % got["lifetime"])
    check((got["n"], got["layers"], got["k"], got["a"], got["v"], got["w"], got["T"], got["msg_bytes"], got["sig_bytes"], got["b"],
           bytes.fromhex(got["frame"])) == (N, list(LAYERS), K, A, V, W, T, ref.MSG_LEN, ref.SIG, B, ref.FRAME) and ref.SIG == 5646,
          "lsf.h: the parameters equal ref.py's (signature %d bytes)" % ref.SIG)
    check(f["scheme"] == p["commit"][:8] and open(os.path.join(HERE, "ref.py")).readline().count(p["commit"]) == 1,
          "lsf.h: LSF_SCHEME_ID is the commit of the vectors and of ref.py's header (%s)" % f["scheme"])
    at = out.index("perms")
    check([int(x) for x in out[at + 2:at + 11:2]] == [LEAF, FORS_TREE, LOWER_TREE[0], VERIFY, KEYGEN],
          "lsf.h: LSF_PERMS_* equal the counts from the lengths (a one-time key %d, a FORS tree %d, a lower tree %d, "
          "verification %d, key generation %d)" % (LEAF, FORS_TREE, LOWER_TREE[0], VERIFY, KEYGEN))
    print("      " + " ".join(cli.cmd("sizes")) + "  (bytes, this build)")


def kats(cli, kat):
    P, S = kat["P"], kat["seed"]
    assert cli.cmd("setkey", P, S, "00" * 32, "00" * N) == ["ok"]

    bad = 0
    for t in kat["th"]:
        out = cli.cmd("th", *t["adrs"], t["x"])
        size = len(t["x"]) // 2
        want = th_perms(size)
        ok = out[0] == "th" and out[1] == t["out"] and t["perms"] == want and int(out[4]) == want and (
            int(out[3]) == want if size in (N, 2 * N) else out[3] == "0")
        bad += not ok
    check(bad == 0, "Th: %d known answers over the 10 address types, payloads of 18 and 36 bytes through the one-block "
          "template and the sponge (1 permutation), 648 and 288 bytes through the sponge (%d and %d)"
          % (len(kat["th"]), WOTS_PK, FORS_KEY))

    for s in kat["secrets"]:
        out = cli.cmd("secrets", *s["adrs"], s["count"])
        stream = bytes.fromhex(out[1]) if out[0] == "secrets" and out[1] != "MISSING" else b""
        want = secrets_perms(s["count"])
        ok = (len(stream) == s["count"] * N and stream[:N].hex() == s["first"] and stream[-N:].hex() == s["last"]
              and refx.fast_keccak256(stream).hex() == s["keccak256"])
        check(ok and out[2:] == ["perms", str(want), "extra", "0", "wiped", "1"] and s["perms"] == want,
              "secrets, %s: %d secrets (%d bytes) from one SHAKE256 call, read one at a time: %d permutations; none after "
              "the last, the state wiped" % (s["what"], s["count"], s["count"] * N, want))
    check([secrets_perms(c) for c in (V, 2**A, LAYERS[2] - B)] == [5, 136, 2],
          "secrets: 5 permutations for a one-time key's, 136 for a FORS tree's, 2 for the surrogates (the model's figures)")

    bad = 0
    for k in kat["keys"]:
        out = cli.cmd("keys", k["seed"])
        bad += out != ["keys", k["P"], k["prf"], "perms", "1", "seedkept", "1"] or k["perms"] != 1
    check(bad == 0, "the key derivation: P and SK.prf of %d seeds, 1 permutation" % len(kat["keys"]))
    top = kat["top"]
    out = cli.cmd("surrogates")
    check(out == ["surrogates", top["surrogates"], "perms", str(SURROGATES)] and top["surrogates_perms"] == SURROGATES,
          "the surrogates: 8 from one call, %d permutations" % SURROGATES)
    out = cli.cmd("toproot", top["kept_root"], top["surrogates"])
    want = (LAYERS[2] - B) * NODE
    check(out == ["toproot", top["root"], "perms", str(want)] and top["root_perms"] == want,
          "the root above a kept subtree: %d nodes, %d permutations" % (LAYERS[2] - B, want))

    bad = 0
    for c in kat["chain"]:
        out = cli.cmd("chain", c["layer"], c["tree"], c["leaf"], c["i"], c["start"], c["end"] - c["start"], c["value"])
        want = (c["end"] - c["start"]) * STEP
        bad += out != ["chain", c["out"], "perms", str(want)] or c["perms"] != want
    check(bad == 0, "chains: %d known answers (whole, parts, no step), a permutation a step" % len(kat["chain"]))

    bad = 0
    for w in kat["wots_pk"]:
        out = cli.cmd("wotspk", w["layer"], w["tree"], w["leaf"])
        bad += out != ["wotspk", w["pk"], "perms", str(LEAF)] or w["perms"] != LEAF
    check(bad == 0, "one-time public keys: %d known answers, %d permutations each (%d secrets, %d chain steps, %d the key)"
          % (len(kat["wots_pk"]), LEAF, WOTS_SECRETS, V * (W - 1), WOTS_PK))

    bad = 0
    for d in kat["digits"]:
        out = cli.cmd("digits", d["layer"], d["tree"], d["leaf"], d["M"], d["counter"])
        bad += out != ["digits", "".join("%x" % x for x in d["digits"]), "sum", str(d["sum"]), "perms", str(ENCODING)] or d["perms"] != ENCODING
    check(bad == 0, "the digits of an encoding: %d known answers (36 digits, their sum), 1 permutation" % len(kat["digits"]))

    for w in kat["wots_sign"]:
        digits, c = "".join("%x" % x for x in w["digits"]), w["counter"]
        out = cli.cmd("counter", w["layer"], w["tree"], w["leaf"], w["M"], 0, 2**32 - 1)
        ok = out == ["counter", "1", str(c), digits, "perms", str(c + 1)]
        # the search in two runs, as a signer in steps makes it; a run that stops short; a start past the least counter
        if c >= 2:
            first = cli.cmd("counter", w["layer"], w["tree"], w["leaf"], w["M"], 0, c // 2)
            ok = ok and first[:3] == ["counter", "0", str(c // 2)] and first[-1] == str(c // 2)
            ok = ok and cli.cmd("counter", w["layer"], w["tree"], w["leaf"], w["M"], c // 2, c + 1) == ["counter", "1", str(c), digits, "perms", str(c - c // 2 + 1)]
        ok = ok and cli.cmd("counter", w["layer"], w["tree"], w["leaf"], w["M"], c, 1) == ["counter", "1", str(c), digits, "perms", "1"]
        out = cli.cmd("wotssign", w["layer"], w["tree"], w["leaf"], w["M"])
        want = (c + 1) * ENCODING + LEAF
        ok = ok and out == ["wotssign", w["sig"], w["pk"], "perms", str(want)]
        # the reference signs with a second derivation and the chains again: its count is another
        ok = ok and w["ref_perms"] == (c + 1) * ENCODING + WOTS_SECRETS + T * STEP
        check(ok, "a one-time signature (layer %d, leaf %d): the least counter %d in %d attempts, in one run and in two; "
              "the 36 chain values and the public key in %d permutations" % (w["layer"], w["leaf"], c, c + 1, LEAF))

    for f in kat["fors_tree"]:
        out = cli.cmd("forstree", f["tree"], f["leaf"], f["c"], f["s"])
        check(out == ["forstree", f["root"], f["opening"], "perms", str(FORS_TREE)] and f["perms"] == FORS_TREE,
              "FORS tree %d, secret %d opened: the root and the opening, %d permutations (%d secrets, %d leaves, %d nodes)"
              % (f["c"], f["s"], FORS_TREE, FORS_SECRETS, 2**A, 2**A - 1))
    for f in kat["fors_key"]:
        out = cli.cmd("forskey", f["tree"], f["leaf"], f["roots"])
        check(out == ["forskey", f["key"], "perms", str(FORS_KEY)] and f["perms"] == FORS_KEY, "the FORS key from 16 roots, %d permutations" % FORS_KEY)
    for f in kat["fors"]:
        out = cli.cmd("fors", f["tree"], f["leaf"], ",".join(map(str, f["indices"])))
        check(out == ["fors", f["key"], f["sig"], "perms", str(FORS_SIGN)] and f["perms"] == FORS_SIGN,
              "a FORS signature: 16 trees, %d bytes, and its key, %d permutations" % (len(f["sig"]) // 2, FORS_SIGN))

    for t in kat["tree"]:
        out = cli.cmd("tree", t["layer"], t["tree"], t["leaf"])
        want = LOWER_TREE[t["layer"]]
        check(out == ["tree", t["root"], t["path"], "perms", str(want)] and t["perms"] == want,
              "a tree of layer %d rebuilt: its root and the path of leaf %d, %d permutations" % (t["layer"], t["leaf"], want))

    bad = 0
    for d in kat["digest"]:
        out = cli.cmd("digest", d["R"], d["root"], d["m"])
        kept = int(d["positions"][2][1] < 2**B)
        bad += out != ["digest", str(d["index"]), ",".join(map(str, d["fors"])), ",".join(str(x) for p in d["positions"] for x in p),
                       "kept", str(kept), "perms", "1"] or d["perms"] != 1
    check(bad == 0, "the digest: %d known answers (the index, the 16 FORS indices, tree and leaf at each layer), 1 permutation" % len(kat["digest"]))
    assert cli.cmd("setkey", P, S, kat["rand"][0]["prf"], "00" * N) == ["ok"]
    for r in kat["rand"]:
        check(cli.cmd("rand", r["m"]) == ["rand", r["R0"], "perms", "1"] and r["perms"] == 1, "the base of the randomizer, 1 permutation")
    check(all(cli.cmd("next", r["R"]) == ["next", r["next"]] for r in kat["next"]),
          "the next randomizer: + 1 on 18 bytes, big-endian, %d cases (carries, the wrap at 2^144)" % len(kat["next"]))
    # R + n in one addition (lsf_rand_add: what the signer takes for a walk's landing when the walk is not run
    # again) against n times the next randomizer, and both against this script's own sum.
    adds = [(r["R"], n) for r in kat["next"] for n in (0, 1, 2, 255, 256, 257, 65535, 65536, (1 << 20) - 1, 1 << 20)]
    adds += [(r["R"], n) for r in kat["next"] for n in ((1 << 24) - 1, 1 << 24, (1 << 32) - 1)]
    bad = 0
    for R, n in adds:
        want = ((int(R, 16) + n) % 2**(8 * N)).to_bytes(N, "big").hex()
        bad += cli.cmd("add", R, n) != ["add", want, want if n <= 1 << 20 else "-"]
    check(bad == 0, "the randomizer after n misses, R + n in one addition: %d cases equal n times the next randomizer (n up to 2^20) "
          "and the sum on 18 bytes, big-endian, modulo 2^144 (n up to 2^32 - 1)" % len(adds))
    for w in kat["walk"]:
        out = cli.cmd("walk", w["R0"], w["root"], w["m"])
        check(out == ["walk", w["R"], str(w["steps"]), str(w["index"]), "perms", str(w["steps"] + 1)] and w["R"][-4:] < w["R0"][-4:],
              "a walk of %d steps that carries out of the last two bytes: the same randomizer and index, a permutation an attempt" % w["steps"])
    assert cli.cmd("setkey", P, S, "00" * 32, "00" * N) == ["ok"]
    check(cli.cmd("guards") == ["guards", "PASS"], "the bounds of the interfaces (no secret after the last, no chain step "
          "past the end, no node above a root, digits and layers out of range, a counter that does not wrap)")


def randomized(cli, rounds, seed=898685):
    """Each primitive against ref.py on inputs drawn by a seeded generator."""
    rng, bad, done = random.Random(seed), {}, {}

    def note(what, ok):
        done[what] = done.get(what, 0) + 1
        if not ok:
            bad[what] = bad.get(what, 0) + 1

    def hexd(x):
        return "".join("%x" % d for d in x)

    for r in range(rounds):
        P, S, prf, root, m = (rng.randbytes(n) for n in (N, SEED, 32, N, ref.MSG_LEN))
        assert cli.cmd("setkey", P.hex(), S.hex(), prf.hex(), root.hex()) == ["ok"]
        o = ref.shake256(ref.TAG + bytes(6) + bytes([B]) + ref.adrs(0, 0, ref.KEYS) + S, N + 32)
        note("the key derivation", cli.cmd("keys", S.hex())[:3] == ["keys", o[:N].hex(), o[N:].hex()])
        # Th and secrets: any value in every field of the address
        a = (rng.randrange(256), rng.getrandbits(32), rng.randrange(256), rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32))
        x = rng.randbytes(rng.choice((N, 2 * N, rng.randrange(1, 700))))
        out = cli.cmd("th", *a, x.hex())
        note("Th", out[:2] == ["th", ref.th(P, ref.adrs(*a), x).hex()] and int(out[4]) == th_perms(len(x)))
        count = rng.choice((1, 7, 8, V, rng.randrange(1, 2**A + 1)))
        out = cli.cmd("secrets", *a, count)
        note("secrets", out == ["secrets", b"".join(ref.secrets(P, S, count, ref.adrs(*a))).hex(), "perms", str(secrets_perms(count)),
                                "extra", "0", "wiped", "1"])
        # a one-time key at a place of the hypertree
        layer = rng.randrange(3)
        tree, leaf = rng.randrange(2**(sum(LAYERS[layer + 1:]))), rng.randrange(2**LAYERS[layer])
        i, start, value, M = rng.randrange(V), rng.randrange(W), rng.randbytes(N), rng.randbytes(N)
        end = rng.randrange(start, W)
        out = cli.cmd("chain", layer, tree, leaf, i, start, end - start, value.hex())
        note("chains", out == ["chain", ref.chain(P, layer, tree, leaf, i, value, start, end).hex(), "perms", str(end - start)])
        counter = rng.getrandbits(32)
        d = ref.digits(P, layer, tree, leaf, M, ref.be32(counter))
        note("digits", cli.cmd("digits", layer, tree, leaf, M.hex(), counter) == ["digits", hexd(d), "sum", str(sum(d)), "perms", "1"])
        note("one-time public keys", cli.cmd("wotspk", layer, tree, leaf) == ["wotspk", ref.wots_pk(P, S, layer, tree, leaf).hex(), "perms", str(LEAF)])
        if r % 4 == 0:
            sig = ref.wots_sign(P, S, layer, tree, leaf, M)
            out = cli.cmd("wotssign", layer, tree, leaf, M.hex())
            note("one-time signatures", out[:3] == ["wotssign", sig.hex(), ref.wots_pk(P, S, layer, tree, leaf).hex()])
        # the digest, the randomizer
        R = rng.randbytes(N)
        index, indices = ref.digest(R, P, root, m)
        pos = [ref.position(index, lay) for lay in range(3)]
        note("digests", cli.cmd("digest", R.hex(), root.hex(), m.hex()) == ["digest", str(index), ",".join(map(str, indices)),
             ",".join(str(x) for p in pos for x in p), "kept", str(int(pos[2][1] < 2**B)), "perms", "1"])
        note("randomizers", cli.cmd("rand", m.hex()) == ["rand", ref.keccak256(prf + P + ref.FRAME + m)[:N].hex(), "perms", "1"])
        R = rng.randbytes(rng.randrange(N + 1)) + bytes([0xFF]) * N
        R = R[:N]
        note("next randomizers", cli.cmd("next", R.hex()) == ["next", ((int.from_bytes(R, "big") + 1) % 2**(8 * N)).to_bytes(N, "big").hex()])
        # a FORS tree under a bottom leaf
        if r % 4 == 0:
            tree, leaf, c, s = rng.randrange(2**(LAYERS[1] + LAYERS[2])), rng.randrange(2**LAYERS[0]), rng.randrange(K), rng.randrange(2**A)
            node = ref.fors_node(P, tree, leaf, c)
            sk = ref.secrets(P, S, 2**A, ref.adrs(0, tree, ref.FORS_PRF, leaf, 0, c << A))
            levels = ref.merkle([node(0, j, x) for j, x in enumerate(sk)], node)
            opening = sk[s] + b"".join(levels[z][(s >> z) ^ 1] for z in range(A))
            note("FORS trees", cli.cmd("forstree", tree, leaf, c, s) == ["forstree", levels[A][0].hex(), opening.hex(), "perms", str(FORS_TREE)])
    check(not bad, "%d rounds of drawn inputs against ref.py itself: %s%s" % (
        rounds, ", ".join("%d %s" % (n, what) for what, n in done.items()), "; WRONG: %s" % bad if bad else ""))


def signer(cli, keys):
    for ki, k in keys:
        out = cli.cmd("keygen", k["seed"])
        check(out == ["keygen", k["pk"], k["kept_root"], k["leaf0"], k["leaf_last"], k["kept_keccak256"], "".join(k["surrogates"]),
                      "perms", str(KEYGEN)] and k["keygen_perms"] == KEYGEN,
              "key %d: P, the root, the 2,047 nodes of the kept subtree and the surrogates equal the reference's; %d permutations"
              % (ki, KEYGEN))
        for si, s in enumerate(k["sigs"]):
            out = cli.cmd("sign", s["m"])
            want = 1 + (s["walk"] + 1) + FORS_SIGN + sum(c + 1 for c in s["counters"]) + sum(LOWER_TREE) + LEAF
            ok = out == ["sign", s["sig"], "walk", str(s["walk"]), "index", str(s["index"]), "perms", str(want)]
            # the reference derives each signing key a second time (5 + 340 a layer) and has no top key to compute
            ok = ok and s["ref_sign_perms"] == want - LEAF + 3 * (WOTS_SECRETS + T * STEP)
            check(ok, "key %d sig %d: the signature equals the reference's (walk %d, counters %s; %d permutations)"
                  % (ki, si, s["walk"], s["counters"], want))


def tamper_places(p):
    """A byte in each region of a signature, the first and the last of most."""
    o, layers = p["offsets"], p["offsets"]["layers"]
    places = [("R", 0), ("R", N - 1), ("a FORS secret", o["fors"]), ("a FORS sibling", o["fors"] + 5 * N),
              ("the last FORS sibling", layers[0] - 1)]
    for layer, at in enumerate(layers):
        end = (layers[layer + 1] if layer < 2 else p["sig_bytes"]) - 1
        places += [("layer %d counter" % layer, at), ("layer %d counter" % layer, at + 3), ("layer %d chain value" % layer, at + 4),
                   ("layer %d chain value" % layer, at + p["wots_bytes"] - 1), ("layer %d path" % layer, at + p["wots_bytes"])]
        if layer < 2:
            places.append(("layer %d path" % layer, end))
    places += [("the top path in the kept subtree", o["surrogates"] - 1), ("a surrogate", o["surrogates"]),
               ("the last surrogate", p["sig_bytes"] - 1)]
    return places


def verifier(cli, v, quick):
    p = v["params"]
    places = tamper_places(p)
    total = refused = 0
    for ki, k in enumerate(v["keys"]):
        for si, s in enumerate(k["sigs"]):
            out = cli.cmd("verify", k["pk"], s["m"], s["sig"])
            check(out == ["verify", "1", "perms", str(VERIFY), "index", str(s["index"]), "top", s["signed"][2]] and s["verify_perms"] == VERIFY,
                  "key %d sig %d: the verifier accepts the reference signature (%d permutations) and gives its index and what "
                  "its top key signs" % (ki, si, VERIFY))
            sig, m, pk = bytes.fromhex(s["sig"]), bytes.fromhex(s["m"]), bytes.fromhex(k["pk"])
            bad = []
            for n, (name, at) in enumerate(places):
                t = bytearray(sig)
                t[at] ^= 1 << ((n + si) % 8)
                if cli.cmd("verify", k["pk"], s["m"], t.hex())[1] != "0":
                    bad.append("%s (byte %d)" % (name, at))
            for name, what, at in (("the message", 1, 0), ("the message", 1, len(m) - 1), ("P", 0, 0), ("P", 0, N - 1),
                                   ("the root", 0, N), ("the root", 0, 2 * N - 1)):
                t = [bytearray(pk), bytearray(m)]
                t[what][at] ^= 0x80 >> ((ki + si) % 8)
                if cli.cmd("verify", t[0].hex(), t[1].hex(), s["sig"])[1] != "0":
                    bad.append("%s (byte %d)" % (name, at))
            total += len(places) + 6
            refused += len(places) + 6 - len(bad)
            if bad:
                check(False, "key %d sig %d: accepted with a bit flipped in %s" % (ki, si, ", ".join(bad)))
    check(refused == total, "the verifier refuses the %d reference signatures with one bit flipped: %d places of the signature "
          "(R, FORS secrets and siblings, each layer's counter, chain values and path, the surrogates), 2 of the message, "
          "2 of P, 2 of the root: %d of %d refused" % (sum(len(k["sigs"]) for k in v["keys"]), len(places), refused, total))
    if not quick:
        # one bit in every byte of one signature
        k = v["keys"][0]
        s = k["sigs"][0]
        sig, bad = bytes.fromhex(s["sig"]), 0
        for at in range(len(sig)):
            t = bytearray(sig)
            t[at] ^= 1 << (at % 8)
            bad += cli.cmd("verify", k["pk"], s["m"], t.hex())[1] != "0"
        check(bad == 0, "the verifier refuses key 0 sig 0 with one bit flipped in each of its %d bytes" % len(sig))
    for a in v["verifier"]["accept"]:
        out = cli.cmd("verify", a["pk"], a["m"], a["sig"])
        check(out[:6] == ["verify", "1", "perms", str(VERIFY), "index", str(a["index"])] and a["index"] >> 10 == a["top_leaf"] >= 2**B,
              "the verifier accepts a signature at %s (outside the kept leaves: every one a verifier must take)" % a["what"])
        t = bytearray.fromhex(a["sig"])
        t[-1] ^= 1
        check(cli.cmd("verify", a["pk"], a["m"], t.hex())[1] == "0", "and refuses it with the last bit of its top path flipped")
    for r in v["verifier"]["refuse"]:
        if "wots" in r:
            k = v["keys"][r["key"]]
            s = k["sigs"][r["sig"]]
            sig, wots = bytes.fromhex(s["sig"]), bytes.fromhex(r["wots"])
            assert r["at"] == p["offsets"]["layers"][r["layer"]] and len(wots) == p["wots_bytes"]
            pk, m, sig = k["pk"], s["m"], (sig[:r["at"]] + wots + sig[r["at"] + len(wots):]).hex()
        else:
            pk, m, sig = r["pk"], r["m"], r["sig"]
        check(ref.verify(bytes.fromhex(pk), bytes.fromhex(m), bytes.fromhex(sig)) is False and cli.cmd("verify", pk, m, sig)[1] == "0",
              "the verifier refuses a signature " + r["what"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--run", default="")
    ap.add_argument("--quick", action="store_true", help="one key in place of three; no flip of every byte")
    ap.add_argument("--fresh", action="store_true", help="vectors.json must equal a fresh run of gen_vectors.py")
    ap.add_argument("--random", type=int, default=0, metavar="N", help="N rounds of drawn inputs against ref.py itself")
    args = ap.parse_args()
    path = os.path.join(HERE, "vectors.json")
    if args.fresh:
        fresh(path)
    v = json.load(open(path))
    reference()
    cli = Cli(args.cli, args.run)
    params(cli, v)
    kats(cli, v["kat"])
    if args.random:
        randomized(cli, args.random)
    signer(cli, list(enumerate(v["keys"]))[:1 if args.quick else None])
    verifier(cli, v, args.quick)
    cli.close()
    if FAILS:
        print("FAILED: %d" % len(FAILS))
        return 1
    print("ALL PASS (scheme layer)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
