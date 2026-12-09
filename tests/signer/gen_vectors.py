#!/usr/bin/env python3
"""Test vectors of the scheme of lean-sphincs commit 898685d, standard profile (the signer keeps the first 2^10
leaves of the top tree), from the reference (ref.py: that commit's evm/sphincs.py, verbatim; run through refx.py
with pycryptodome's Keccak, checked against ref.py's own).

    env/venv/bin/python -I tests/signer/gen_vectors.py > tests/signer/vectors.json     (about 10 s)

The output is the same at every run: tests/signer/kat.py --fresh compares the committed file with one.

    params     the parameters, the sizes and the offsets of a signature, the lifetime
    keys       3 keys, 4 signatures each: what a signer must reproduce byte for byte, and what a test of a
               device needs on the way (P, SK.prf, the root, the surrogates, leaves and the root of the kept
               subtree; per signature the randomizer and its walk, the index, the FORS indices, what each layer's
               one-time key signs, the counters)
    long_walk  one more key and a message whose randomizer walk takes 4,450 attempts: more than one unit of the
               signer in ledger-app (4,096 attempts a unit). A walk is 256 attempts expected, so no signature
               of `keys` reaches a second unit; this one was found by a search over messages
    verifier   signatures only a verifier sees: at top leaves the standard signer never uses (accepted), at a
               digit sum next to the target, and made for another root (refused)
    kat        known answers of the primitives of the scheme layer (ledger-app/src/crypto/lsf.c), each with the
               Keccak-f permutations it stands for: a hash call of l bytes is l // 136 + 1, and SHAKE256 one
               more for each further 136 bytes of output

The seeds and messages: seed 00..00 with message 00 01 .. 23 is ref.py's own self-test (`python ref.py` prints
that public key); seed 80 81 .. 9f with message a0 a1 .. c3 is the key and signature of lean-sphincs' Lean tests
(formal/Tests/Spec.lean), and the inputs of `kat` are those of formal/Tests/Derivations.lean; seed 09..09 with the
last two messages is the first key of lean-sphincs' EVM test (evm/gen.py).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refx  # noqa: E402

ref = refx.ref
H = refx.fast_keccak256                 # Keccak-256, not counted
N, K, A, V, W, T, LAYERS, B = ref.N, ref.K, ref.A, ref.V, ref.W, ref.T, ref.LAYERS, ref.STANDARD
WOTS = 4 + V * N                        # bytes of a one-time signature: the counter and the chain values
COMMIT = "898685d6bc61ae81c58ebc292aaf3f18c593302a"     # the lean-sphincs commit of ref.py
LIFETIME = 287_700                      # lean-sphincs commit 898685d, scripts/scheme.py: LIMITS[10]; not in ref.py


def upstream_message(j):
    """Message j of lean-sphincs' EVM test (evm/gen.py, message(b"message", bytes([j])))."""
    j = bytes([j])
    return (H(b"message" + j) + H(b"message, end" + j))[:ref.MSG_LEN]


SEEDS = [bytes(32), bytes(range(0x80, 0xA0)), bytes([9]) * 32]
MESSAGES = [bytes(range(36)), bytes(range(0xA0, 0xC4)), upstream_message(0), upstream_message(1)]
# A walk of 4,450 attempts, found by a search over messages under this seed.
LONG_WALK_SEED = bytes.fromhex("884eb70c8db9184ff29e7becf762a4e36ee55d734eef2643fe0ef8b642487566")
LONG_WALK_MESSAGE = bytes.fromhex("00001005000000000001a2bca5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5")
SIGNER_WALK_UNIT = 4096                 # ledger-app/src/crypto/lsf_dev.h, LSF_GRIND_UNIT: attempts in one unit of signing


def hx(x):
    return x.hex()


def counted(f, *args):
    """f(*args) and the permutations its hash calls stand for."""
    with refx.count() as c:
        out = f(*args)
    return out, c.perms


def trace(pk, m, sig):
    """What the verifier derives from a signature it accepts: the index, the FORS indices, (tree, leaf) at each
    layer, what each layer's one-time key signs (the FORS key, the root of the bottom tree, the root of the middle
    tree) and the counters. It is ref.verify, step by step."""
    P, root, at = pk[:N], pk[N:], N + K * (A + 1) * N
    index, indices = ref.digest(sig[:N], P, root, m)
    M = ref.fors_pk_from_sig(P, *ref.position(index, 0), indices, sig[N:at])
    positions, signed, counters = [], [], []
    for layer, height in enumerate(LAYERS):
        tree, leaf = ref.position(index, layer)
        positions.append([tree, leaf])
        signed.append(M)
        counters.append(int.from_bytes(sig[at:at + 4], "big"))
        M = ref.wots_pk_from_sig(P, layer, tree, leaf, M, sig[at:at + WOTS])
        assert M is not None
        at += WOTS
        M = ref.climb(M, leaf, ref.chunks(sig[at:at + height * N], N), ref.tree_node(P, layer, tree))
        at += height * N
    assert M == root and at == ref.SIG
    return index, indices, positions, signed, counters


def walk(sk, m, sig):
    """The base of the randomizer and the number of steps of the walk that gave the signature's R: R = R0 + steps,
    and no earlier randomizer lands in the kept leaves."""
    S, P, prf, root, b, kept, surrogates = sk
    R0 = H(prf + P + ref.FRAME + m)[:N]
    steps = (int.from_bytes(sig[:N], "big") - int.from_bytes(R0, "big")) % 2**(8 * N)
    for i in range(steps + 1):
        R = ((int.from_bytes(R0, "big") + i) % 2**(8 * N)).to_bytes(N, "big")
        landed = ref.position(ref.digest(R, P, root, m)[0], 2)[1] < 2**b
        assert landed == (i == steps)
    return R0, steps


def sign_at(P, S, m, top_leaf, siblings):
    """A valid signature at any leaf of the top tree, under a key made for it: the root is the one the leaf's
    one-time key reaches with the 18 given siblings, and R is the first of 0, 1, 2, ... whose index has that top
    leaf. The rest is ref.sign's. (A standard signer only signs at top leaves 0 .. 1,023; a verifier must take
    any.)"""
    root = ref.climb(ref.wots_pk(P, S, 2, 0, top_leaf), top_leaf, siblings, ref.tree_node(P, 2, 0))
    i = 0
    while True:
        R = i.to_bytes(N, "big")
        index, indices = ref.digest(R, P, root, m)
        if ref.position(index, 2)[1] == top_leaf:
            break
        i += 1
    M, fors = ref.fors_sign(P, S, *ref.position(index, 0), indices)
    sig = R + fors
    for layer in range(3):
        tree, leaf = ref.position(index, layer)
        sig += ref.wots_sign(P, S, layer, tree, leaf, M)
        if layer < 2:
            levels = ref.merkle([ref.wots_pk(P, S, layer, tree, j) for j in range(2**LAYERS[layer])], ref.tree_node(P, layer, tree))
            path, M = [levels[z][(leaf >> z) ^ 1] for z in range(LAYERS[layer])], levels[-1][0]
        else:
            path = siblings
        sig += b"".join(path)
    assert ref.verify(P + root, m, sig)
    return P + root, sig, index


def wots_at_sum(P, S, layer, tree, leaf, M, total):
    """A one-time signature of M whose digits sum to `total`, not T: its chain values are the right ones for its
    digits, so it reaches the one-time public key and only the check of the sum refuses it."""
    c = 0
    while sum(x := ref.digits(P, layer, tree, leaf, M, ref.be32(c))) != total:
        c += 1
    starts = ref.wots_secrets(P, S, layer, tree, leaf)
    wots = ref.be32(c) + b"".join(ref.chain(P, layer, tree, leaf, i, starts[i], 0, x[i]) for i in range(V))
    ends = [ref.chain(P, layer, tree, leaf, i, value, x[i], W - 1) for i, value in enumerate(ref.chunks(wots[4:], N))]
    assert ref.th(P, ref.adrs(layer, tree, ref.WOTS_PK, leaf), b"".join(ends)) == ref.wots_pk(P, S, layer, tree, leaf)
    return wots


def make_keys():
    keys, sks = [], []
    for seed in SEEDS:
        (pk, sk), keygen_perms = counted(ref.keygen, seed, B)
        S, P, prf, root, b, kept, surrogates = sk
        assert pk == P + root and b == B and len(kept) == B + 1 and len(surrogates) == LAYERS[2] - B
        sigs = []
        for m in MESSAGES:
            sig, sign_perms = counted(ref.sign, sk, m)
            ok, verify_perms = counted(ref.verify, pk, m, sig)
            assert ok and len(sig) == ref.SIG
            index, indices, positions, signed, counters = trace(pk, m, sig)
            R0, steps = walk(sk, m, sig)
            sigs.append(dict(m=hx(m), R0=hx(R0), R=hx(sig[:N]), walk=steps, index=index, positions=positions,
                             fors=indices, signed=[hx(x) for x in signed], counters=counters,
                             ref_sign_perms=sign_perms, verify_perms=verify_perms, sig=hx(sig)))
        keys.append(dict(seed=hx(seed), b=b, P=hx(P), prf=hx(prf), root=hx(root), pk=hx(pk),
                         leaf0=hx(kept[0][0]), leaf_last=hx(kept[0][-1]), kept_root=hx(kept[b][0]),
                         kept_keccak256=hx(H(b"".join(node for level in kept for node in level))),
                         surrogates=[hx(x) for x in surrogates], keygen_perms=keygen_perms, sigs=sigs))
        sks.append(sk)
    return keys, sks


def make_long_walk():
    (pk, sk), keygen_perms = counted(ref.keygen, LONG_WALK_SEED, B)
    m = LONG_WALK_MESSAGE
    sig, sign_perms = counted(ref.sign, sk, m)
    assert ref.verify(pk, m, sig) and len(sig) == ref.SIG
    index, indices, positions, signed, counters = trace(pk, m, sig)
    R0, steps = walk(sk, m, sig)
    assert steps + 1 > SIGNER_WALK_UNIT
    return dict(what="a walk of %d attempts: more than one unit of %d attempts of the signer in ledger-app" % (steps + 1, SIGNER_WALK_UNIT),
                seed=hx(LONG_WALK_SEED), pk=hx(pk), keygen_perms=keygen_perms, m=hx(m), R0=hx(R0), R=hx(sig[:N]), walk=steps,
                attempts=steps + 1, index=index, positions=positions, fors=indices, counters=counters,
                ref_sign_perms=sign_perms, sig=hx(sig))


def make_verifier(keys, sks):
    accept, refuse = [], []
    P, S, m = bytes(range(N)), bytes(range(0x80, 0xA0)), MESSAGES[1]
    # Top leaves outside the kept ones: the last leaf (every level takes the sibling on the left, the key pair
    # of the addresses has three bytes) and one with alternating bits.
    for name, top_leaf in (("the last top leaf, 2^18 - 1", 2**18 - 1), ("top leaf 0x2aaaa", 0x2AAAA)):
        siblings = [bytes([0x40 + z]) * N for z in range(LAYERS[2])]
        pk, sig, index = sign_at(P, S, m, top_leaf, siblings)
        assert ref.position(index, 2) == (0, top_leaf)
        accept.append(dict(what=name, pk=hx(pk), m=hx(m), index=index, top_leaf=top_leaf, sig=hx(sig)))
    # A digit sum next to the target at each layer, in the last signature of the last key: the one-time signature
    # alone is given, the rest is that signature's.
    ki, si = len(keys) - 1, len(MESSAGES) - 1
    sk, sv = sks[ki], keys[ki]["sigs"][si]
    S, P = sk[0], sk[1]
    for layer in range(3):
        tree, leaf = sv["positions"][layer]
        for total in (T - 1, T + 1):
            wots = wots_at_sum(P, S, layer, tree, leaf, bytes.fromhex(sv["signed"][layer]), total)
            sig, at = bytes.fromhex(sv["sig"]), N + K * (A + 1) * N + sum(WOTS + h * N for h in LAYERS[:layer])
            bad = sig[:at] + wots + sig[at + WOTS:]
            assert len(bad) == ref.SIG and bad != sig and not ref.verify(bytes.fromhex(keys[ki]["pk"]), bytes.fromhex(sv["m"]), bad)
            refuse.append(dict(what="layer %d signed at digit sum %d: only the check of the sum refuses it" % (layer, total),
                               key=ki, sig=si, layer=layer, sum=total, at=at, wots=hx(wots)))
    # A signature made for the key (P, root with one bit flipped): the digest takes that root, the trees reach
    # the true one, so only the last comparison refuses it.
    S, P, prf, root, b, kept, surrogates = sk
    m = bytes.fromhex(sv["m"])
    other = root[:-1] + bytes([root[-1] ^ 1])
    forged = ref.sign((S, P, prf, other, b, kept, surrogates), m)
    assert not ref.verify(P + other, m, forged) and not ref.verify(P + root, m, forged)
    refuse.append(dict(what="made for the root with its last bit flipped: only the comparison with the root refuses it",
                       pk=hx(P + other), m=hx(m), sig=hx(forged)))
    return dict(accept=accept, refuse=refuse)


def make_kat():
    """Known answers of the primitives. P = 00 01 .. 11, the seed = 80 81 .. 9f, the middle layer, tree 0x123456,
    leaf 5, FORS tree 3: the inputs of lean-sphincs' formal/Tests/Derivations.lean."""
    P, S = bytes(range(N)), bytes(range(0x80, 0xA0))
    layer, tree, leaf, c = 1, 0x123456, 5, 3
    v20, v40 = bytes(range(0x20, 0x20 + N)), bytes(range(0x40, 0x40 + N))
    kat = dict(P=hx(P), seed=hx(S))

    # Th on every address type, fields of every width (a tree of 4 bytes is all the C code takes; the scheme's
    # trees are under 2^23), payloads of one and two hash values, and the two long ones.
    th = []

    def add_th(a, x):
        a = tuple(a) + (0,) * (6 - len(a))
        out, perms = counted(ref.th, P, ref.adrs(*a), x)
        th.append(dict(adrs=list(a), x=hx(x), out=hx(out), perms=perms))

    add_th((1, tree, ref.CHAIN, leaf, 3, 7), v20)                                  # a chain step
    add_th((1, tree, ref.WOTS_PK, leaf), b"".join(bytes([i]) * N for i in range(V)))   # a one-time public key
    add_th((1, tree, ref.TREE, 0, 3, 5), v20 + v40)                                # a tree node
    add_th((0, tree, ref.FORS_TREE, leaf, 0, 1024 * 3 + 7), v20)                   # a FORS leaf
    add_th((0, tree, ref.FORS_TREE, leaf, 2, 256 * 3 + 1), v20 + v40)              # a FORS node
    add_th((0, tree, ref.FORS_ROOTS, leaf), b"".join(bytes([i]) * N for i in range(K)))    # the FORS key
    for typ in range(10):
        a = (2, 0x7FFFFF, typ, 2**18 - 1, 0xFEDCBA98, 0x01234567)
        add_th(a, v40)
        add_th(a, v40 + v20)
        add_th((typ % 3, 0xDEADBEEF, typ, 0xFFFFFFFF, typ, 0xFFFFFFFF), bytes([typ]) * N)
    kat["th"] = th

    # Secrets: one SHAKE256 call each, read over several blocks.
    secrets = []
    for name, a, count in (("a one-time key", (layer, tree, ref.WOTS_PRF, leaf), V),
                           ("a FORS tree", (0, tree, ref.FORS_PRF, leaf, 0, c << A), 2**A),
                           ("the surrogates", (2, 0, ref.SURROGATE), LAYERS[2] - B),
                           ("one secret", (0, 0x7FFFFF, ref.FORS_PRF, 31, 0, 15 << A), 1),
                           ("7 secrets, 126 bytes: one block", (2, 0, ref.WOTS_PRF, 2**18 - 1), 7),
                           ("8 secrets, 144 bytes: two blocks", (1, 0x3FFFF, ref.WOTS_PRF, 31), 8),
                           ("68 secrets, 1,224 bytes: 9 whole blocks", (0, 1, ref.FORS_PRF, 2, 3, 4), 68)):
        a = tuple(a) + (0,) * (6 - len(a))
        out, perms = counted(ref.secrets, P, S, count, ref.adrs(*a))
        secrets.append(dict(what=name, adrs=list(a), count=count, first=hx(out[0]), last=hx(out[-1]),
                            keccak256=hx(H(b"".join(out))), perms=perms))
    kat["secrets"] = secrets

    # The key derivation (its first SHAKE256 call), and the surrogates and the root above a kept subtree.
    kat["keys"] = []
    for seed in (S, bytes(32), bytes([0xFF]) * 32):
        with refx.count() as cnt:
            o = ref.shake256(ref.TAG + bytes(6) + bytes([B]) + ref.adrs(0, 0, ref.KEYS) + seed, N + 32)
        kat["keys"].append(dict(seed=hx(seed), P=hx(o[:N]), prf=hx(o[N:]), perms=cnt.perms))
    surrogates, perms = counted(ref.secrets, P, S, LAYERS[2] - B, ref.adrs(2, 0, ref.SURROGATE))
    node = ref.tree_node(P, 2, 0)
    with refx.count() as cnt:
        root = v20
        for z, surrogate in enumerate(surrogates, B + 1):
            root = node(z, 0, root + surrogate)
    kat["top"] = dict(kept_root=hx(v20), surrogates=hx(b"".join(surrogates)), surrogates_perms=perms, root=hx(root),
                      root_perms=cnt.perms)

    # Chains: a whole one, parts, none.
    kat["chain"] = []
    for i, start, end in ((3, 7, 8), (0, 0, W - 1), (35, 0, W - 1), (17, 4, 11), (9, W - 2, W - 1), (20, 6, 6), (1, W - 1, W - 1)):
        out, perms = counted(ref.chain, P, layer, tree, leaf, i, v20, start, end)
        kat["chain"].append(dict(layer=layer, tree=tree, leaf=leaf, i=i, start=start, end=end, value=hx(v20), out=hx(out),
                                 perms=perms))

    # One-time keys: the public key, the digits of an encoding, the least counter, a signature.
    kat["wots_pk"] = []
    for lay, tr, lf in ((layer, tree, leaf), (0, 0x7FFFFF, 31), (2, 0, 2**18 - 1), (2, 0, 0)):
        out, perms = counted(ref.wots_pk, P, S, lay, tr, lf)
        kat["wots_pk"].append(dict(layer=lay, tree=tr, leaf=lf, pk=hx(out), perms=perms))
    kat["digits"] = []
    for lay, tr, lf, M, counter in ((layer, tree, leaf, v20, 0x01020304), (0, 0x7FFFFF, 31, v40, 0), (2, 0, 2**18 - 1, v40, 0xFFFFFFFF)):
        x, perms = counted(ref.digits, P, lay, tr, lf, M, ref.be32(counter))
        kat["digits"].append(dict(layer=lay, tree=tr, leaf=lf, M=hx(M), counter=counter, digits=x, sum=sum(x), perms=perms))
    kat["wots_sign"] = []
    for lay, tr, lf, M in ((layer, tree, leaf, v20), (0, 0x7FFFFF, 31, v40), (2, 0, 1023, v20)):
        sig, perms = counted(ref.wots_sign, P, S, lay, tr, lf, M)
        counter = int.from_bytes(sig[:4], "big")
        pk = ref.wots_pk_from_sig(P, lay, tr, lf, M, sig)
        assert pk == ref.wots_pk(P, S, lay, tr, lf)
        kat["wots_sign"].append(dict(layer=lay, tree=tr, leaf=lf, M=hx(M), counter=counter,
                                     digits=ref.digits(P, lay, tr, lf, M, sig[:4]), sig=hx(sig), pk=hx(pk), ref_perms=perms))

    # FORS: one tree (its root, and the opening of one secret), the key from 16 roots, and a whole signature.
    kat["fors_tree"] = []
    for tr, lf, cc, s in ((tree, leaf, c, 7), (tree, leaf, 0, 0), (0x7FFFFF, 31, 15, 1023), (0, 0, 8, 0x2AA)):
        node = ref.fors_node(P, tr, lf, cc)
        with refx.count() as cnt:
            sk = ref.secrets(P, S, 1 << A, ref.adrs(0, tr, ref.FORS_PRF, lf, 0, cc << A))
            levels = ref.merkle([node(0, j, x) for j, x in enumerate(sk)], node)
        opening = sk[s] + b"".join(levels[z][(s >> z) ^ 1] for z in range(A))
        kat["fors_tree"].append(dict(tree=tr, leaf=lf, c=cc, s=s, root=hx(levels[A][0]), opening=hx(opening), perms=cnt.perms))
    roots = b"".join(bytes([i]) * N for i in range(K))
    out, perms = counted(ref.th, P, ref.adrs(0, tree, ref.FORS_ROOTS, leaf), roots)
    kat["fors_key"] = [dict(tree=tree, leaf=leaf, roots=hx(roots), key=hx(out), perms=perms)]
    indices = [241, 282, 708, 869, 527, 357, 769, 76, 234, 775, 112, 360, 831, 95, 90, 186]
    (key, sig), perms = counted(ref.fors_sign, P, S, tree, leaf, indices)
    assert ref.fors_pk_from_sig(P, tree, leaf, indices, sig) == key
    kat["fors"] = [dict(tree=tree, leaf=leaf, indices=indices, key=hx(key), sig=hx(sig), perms=perms)]

    # A lower tree: its root and the path of a leaf.
    kat["tree"] = []
    for lay, tr, lf in ((layer, tree, leaf), (0, 0x7FFFFF, 31), (0, 0, 0)):
        with refx.count() as cnt:
            levels = ref.merkle([ref.wots_pk(P, S, lay, tr, j) for j in range(2**LAYERS[lay])], ref.tree_node(P, lay, tr))
        path = b"".join(levels[z][(lf >> z) ^ 1] for z in range(LAYERS[lay]))
        kat["tree"].append(dict(layer=lay, tree=tr, leaf=lf, root=hx(levels[-1][0]), path=hx(path), perms=cnt.perms))

    # The digest and its fields; the base of the randomizer; the steps of the randomizer; a walk.
    m, prf = bytes(range(0xA0, 0xC4)), bytes(range(0x60, 0x80))
    kat["digest"] = []
    for R, root in ((v40, v20), (bytes(N), bytes(N)), (bytes([0xFF]) * N, v40)):
        with refx.count() as cnt:
            d = ref.keccak256(R + P + root + ref.FRAME + m)
        index, indices = ref.digest(R, P, root, m)
        kat["digest"].append(dict(R=hx(R), root=hx(root), m=hx(m), digest=hx(d), index=index, fors=indices,
                                  positions=[list(ref.position(index, lay)) for lay in range(3)], perms=cnt.perms))
    with refx.count() as cnt:
        o = ref.keccak256(prf + P + ref.FRAME + m)
    kat["rand"] = [dict(prf=hx(prf), m=hx(m), R0=hx(o[:N]), perms=cnt.perms)]
    kat["next"] = []
    for R in (bytes(N), bytes(N - 1) + b"\xff", bytes(N - 2) + b"\xff\xff", b"\x12" + bytes([0xFF]) * (N - 1), bytes([0xFF]) * N, v40):
        kat["next"].append(dict(R=hx(R), next=hx(((int.from_bytes(R, "big") + 1) % 2**(8 * N)).to_bytes(N, "big"))))
    # A walk that carries out of the last byte: it starts 3 below a multiple of 2^16.
    R0, root, i = bytes(range(0x40, 0x40 + N - 2)) + b"\xff\xfd", v20, 0
    while True:
        R = ((int.from_bytes(R0, "big") + i) % 2**(8 * N)).to_bytes(N, "big")
        index, indices = ref.digest(R, P, root, m)
        if ref.position(index, 2)[1] < 2**B:
            break
        i += 1
    kat["walk"] = [dict(R0=hx(R0), root=hx(root), m=hx(m), R=hx(R), steps=i, index=index, fors=indices)]
    return kat


def main():
    keys, sks = make_keys()
    off, offsets = N + K * (A + 1) * N, [N]
    for h in LAYERS:
        offsets.append(off)
        off += WOTS + h * N
    assert off == ref.SIG == 5646
    params = dict(commit=COMMIT, n=N, layers=list(LAYERS), h=sum(LAYERS), k=K, a=A, v=V, w=W, T=T, msg_bytes=ref.MSG_LEN, pk_bytes=2 * N,
                  sig_bytes=ref.SIG, b=B, kept=2**B, surrogates=LAYERS[2] - B, lifetime=LIFETIME,
                  frame=hx(ref.FRAME), fors_bytes=K * (A + 1) * N, wots_bytes=WOTS,
                  offsets=dict(R=0, fors=offsets[0], layers=offsets[1:], top_path=offsets[3] + WOTS,
                               surrogates=offsets[3] + WOTS + B * N))
    out = dict(source="lean-sphincs commit %s, evm/sphincs.py (tests/signer/ref.py, verbatim), standard profile (b = 10); "
                      "written by tests/signer/gen_vectors.py" % COMMIT,
               params=params, keys=keys, long_walk=make_long_walk(), verifier=make_verifier(keys, sks), kat=make_kat())
    text = json.dumps(out, indent=1)
    # lists of numbers on one line
    text = re.sub(r"\[\s+((?:\d+,\s+)*\d+)\s+\]", lambda x: "[" + re.sub(r"\s+", " ", x.group(1)) + "]", text)
    sys.stdout.write(text + "\n")


if __name__ == "__main__":
    main()
