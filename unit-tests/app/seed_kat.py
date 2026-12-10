#!/usr/bin/env python3
"""The known answers of the seed derivation (doc/DESIGN.md 8.3), computed from a recovery phrase with no code of
ledger-app/src/platform/seed.c: Python's hashlib and hmac (and unicodedata for NFKD) for stage 1, the Keccak-256 of
tests/signer/ref.py (the reference: lean-sphincs commit 898685d) for seed_kdf, and ref.py for stage 2.

    stage 1   BIP39 seed = PBKDF2-HMAC-SHA512(NFKD(words), "mnemonic" || NFKD(passphrase), 2,048 rounds), 64 bytes
              SLIP-21 master = HMAC-SHA512(key "Symmetric key seed", BIP39 seed)
              node = HMAC-SHA512(key master[0..32), 0x00 || label), 64 bytes; k = node[32..64)
              SK.seed = Keccak-256("LSF-SEED-KDF-001" || 898685D6 || 0x00 0x28 context || 16 parameter bytes
                                   || key index (4) || k), 114 bytes
    stage 2   the public key P || root = ref.keygen(SK.seed, 10)  (--pk: slow, minutes with ref.py's own Keccak)

    python3 unit-tests/app/seed_kat.py                  the three phrases of 8.3's table: words, BIP39 seed, k, SK.seed
    python3 unit-tests/app/seed_kat.py --pk             also the public key (and, for the first phrase, the signature of
                                                        m = 0, 1, ..., 35: its SHA-256 and ref.verify)
    python3 unit-tests/app/seed_kat.py --check          the self-checks and the known answers of 8.3; exit status 1 on a
                                                        difference (the unit tests run this)
    python3 unit-tests/app/seed_kat.py --words "..." [--passphrase P] [--label L] [--index I] [--pk]   any phrase

--fast takes ref.py through tests/signer/refx.py (pycryptodome's Keccak, checked against ref.py's at import) for the
public key and the signature; seed_kdf always uses ref.py's own Keccak-256.
"""
import argparse
import hashlib
import hmac
import os
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests", "signer"))
import ref  # noqa: E402

SPECULOS_WORDS = ("glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact "
                  "monster seven myth punch hobby comfort wild raise skin")
ALL_WORDS = " ".join(["all"] * 12)
LABEL = "LEANSPHINCS"

# The fixed 82 bytes of seed_kdf's input (8.3), as the design writes them: computed below from ref.py's constants
# and compared with this.
PREFIX_82 = ("4c53462d534545442d4b44462d303031898685d600286c65616e535048494e43533a6e31383a68352e352e31383a6b31366131307731"
             "367633365433343012120505100a241001540a242020000000000000")

# The known answers of 8.3 (columns: Speculos' default phrase; "all" x 12; Speculos' phrase with passphrase TREZOR).
KNOWN = [
    dict(words=SPECULOS_WORDS, passphrase="",
         bip39="b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84"
               "b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564",
         k="d088c568499bbbca295bca0a134e22a869edb3c42c6a8aa499d1d3c7727c3548",
         sk_seed="481bb1ac5b775d7494a4286fb430fe5eb0c66933f8a22ae58bf9b76240e5b1bc",
         pk="8c088d8ece09ab03c8188d3189da52702d05e26dce145709c6087c6436f18179daf255a6",
         sig_sha256="33e0852bf8463bdb0ce85b0c11bcfff6d3b85eaee1ea83aa3f9657595a2b8427"),
    dict(words=ALL_WORDS, passphrase="",
         bip39="c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f"
               "74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8",
         k="cb8ee882a8e5d7bb16476d1722be37afe6d5c1466746cf3b8f395336a75fbfee",
         sk_seed="cf0aec6c179d48aed1abcaa96f198fdd97ab0a65a93df38fdf28d94145fd0940",
         pk="bf50de867a6fae060c6d79f7322219f6eb7f97445bb9f916989e01a821df32b0963b2786"),
    dict(words=SPECULOS_WORDS, passphrase="TREZOR",
         bip39="d47553a2c95101d758a95e70b152fe812bd2e85a6446bf5a098fc95d8e8a59c8"
               "7326de495d9fccce1d45d78c8d1635ccb7731cc769e8a02119c04cfd3deaa938",
         k="6d185253e3a91238a34e2546af0a515f723090ef290d9657e80af683a9a8c684",
         sk_seed="376df2e57c595f95e86c49fdcc0c0510dcf5d4213a06cba5772620fb3f4ff18a",
         pk="4ec553fc27f2bbf9b7a6a162a1f5946bd7b613158965da544570a3ff62915046eba43e6a"),
]
# The SK.seed of the wrong half, node[0..32), for the first phrase (8.3 gives its ends): another key.
WRONG_HALF_ENDS = ("706ecbdb", "8ac3")


def bip39_seed(words, passphrase=""):
    w = unicodedata.normalize("NFKD", words).encode("utf-8")
    s = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", w, s, 2048)


def slip21_master(seed):
    return hmac.new(b"Symmetric key seed", seed, hashlib.sha512).digest()


def slip21_node(seed, label):
    return hmac.new(slip21_master(seed)[:32], b"\x00" + label.encode("ascii"), hashlib.sha512).digest()


def kdf_prefix(index=0):
    params = bytes([ref.N, 18, 5, 5, ref.K, ref.A, ref.V, ref.W, ref.T >> 8, ref.T & 0xFF, ref.STANDARD,
                    ref.MSG_LEN, 32, 32, 0, 0])
    return b"LSF-SEED-KDF-001" + bytes.fromhex("898685d6") + ref.FRAME + params + index.to_bytes(4, "big")


def seed_kdf(k, index=0):
    data = kdf_prefix(index) + k
    assert len(data) == 114
    return ref.keccak256(data)


def derive(words, passphrase="", label=LABEL, index=0):
    seed = bip39_seed(words, passphrase)
    node = slip21_node(seed, label)
    k = node[32:]
    return seed, node, k, seed_kdf(k, index)


def public_key(sk_seed, fast):
    r = ref
    if fast:
        import refx
        r = refx.ref
    pk, sk = r.keygen(sk_seed, r.STANDARD)
    return r, pk, sk


def show(words, passphrase, label, index, want_pk, fast):
    seed, node, k, sk_seed = derive(words, passphrase, label, index)
    print(f"words          {words}")
    print(f"passphrase     {passphrase!r}")
    print(f"label          {label}   key index {index}")
    print(f"BIP39 seed     {seed.hex()}")
    print(f"node[0..32)    {node[:32].hex()}")
    print(f"k = node[32..64) = out64[0..32)  {k.hex()}")
    print(f"SK.seed        {sk_seed.hex()}")
    if want_pk:
        r, pk, sk = public_key(sk_seed, fast)
        print(f"public key     {pk.hex()}")
        if words == SPECULOS_WORDS and passphrase == "" and label == LABEL and index == 0:
            m = bytes(range(36))
            sig = r.sign(sk, m)
            print(f"signature of m = 00 01 .. 23: {len(sig)} bytes, SHA-256 {hashlib.sha256(sig).hexdigest()}, "
                  f"ref.verify {r.verify(pk, m, sig)}")
    print()


def check(want_pk, fast):
    fails = []

    def expect(cond, what):
        print(("PASS  " if cond else "FAIL  ") + what)
        if not cond:
            fails.append(what)

    # Self-checks of stage 1's code: BIP39's own vector ("abandon" x 11 + "about", passphrase TREZOR) and SLIP-0021's
    # master key for "all" x 12; ref.py's Keccak-256 on the empty input.
    v = bip39_seed("abandon " * 11 + "about", "TREZOR").hex()
    expect(v == "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf1"
                "41630c7a3c4ab7c81b2f001698e7463b04", "BIP39 vector: abandon x 11 about, passphrase TREZOR")
    expect(slip21_master(bip39_seed(ALL_WORDS))[32:].hex()
           == "dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756",
           "SLIP-0021 master key of all x 12")
    expect(ref.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
           "ref.py Keccak-256 of the empty input")
    expect(kdf_prefix(0).hex() == PREFIX_82 and len(kdf_prefix(0)) == 82, "the 82 fixed bytes of seed_kdf = 8.3")
    for i, kn in enumerate(KNOWN):
        seed, node, k, sk_seed = derive(kn["words"], kn["passphrase"])
        name = f"column {i + 1} ({'Speculos default' if kn['words'] == SPECULOS_WORDS else 'all x 12'}" \
               f"{', passphrase ' + kn['passphrase'] if kn['passphrase'] else ''})"
        expect(seed.hex() == kn["bip39"], f"{name}: BIP39 seed")
        expect(k.hex() == kn["k"], f"{name}: k = {k.hex()}")
        expect(sk_seed.hex() == kn["sk_seed"], f"{name}: SK.seed = {sk_seed.hex()}")
        if i == 0:
            w = seed_kdf(node[:32]).hex()
            expect(w.startswith(WRONG_HALF_ENDS[0]) and w.endswith(WRONG_HALF_ENDS[1]) and w != kn["sk_seed"],
                   f"{name}: the wrong half node[0..32) gives SK.seed {w}, another key")
        if want_pk:
            r, pk, sk = public_key(sk_seed, fast)
            expect(pk.hex() == kn["pk"], f"{name}: public key {pk.hex()}")
            if "sig_sha256" in kn:
                m = bytes(range(36))
                sig = r.sign(sk, m)
                expect(len(sig) == 5646 and hashlib.sha256(sig).hexdigest() == kn["sig_sha256"]
                       and r.verify(pk, m, sig), f"{name}: signature of m = 00 .. 23, SHA-256 and ref.verify")
    print("ALL PASS" if not fails else f"{len(fails)} FAILED")
    return not fails


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--pk", action="store_true")
    ap.add_argument("--fast", action="store_true")
    ap.add_argument("--words")
    ap.add_argument("--passphrase", default="")
    ap.add_argument("--label", default=LABEL)
    ap.add_argument("--index", type=int, default=0)
    a = ap.parse_args()
    if a.check:
        sys.exit(0 if check(a.pk, a.fast) else 1)
    if a.words:
        show(a.words, a.passphrase, a.label, a.index, a.pk, a.fast)
        return
    for kn in KNOWN:
        show(kn["words"], kn["passphrase"], LABEL, 0, a.pk, a.fast)


if __name__ == "__main__":
    main()
