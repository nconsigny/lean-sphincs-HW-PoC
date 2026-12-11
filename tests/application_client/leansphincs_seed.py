"""The key the device must make, computed on the host (doc/DESIGN.md 8.3), and the reference signer.

Stage 1, from the recovery phrase to the scheme's 32-byte seed SK.seed, is written here from the standards with
Python's `unicodedata`, `hashlib` and `hmac` only (no Ledger library, no code shared with the app's seed.c):

    BIP39     seed = PBKDF2-HMAC-SHA512(password = NFKD(words), salt = "mnemonic" || NFKD(passphrase), 2048), 64 bytes
    SLIP-0021 master node = HMAC-SHA512(key = "Symmetric key seed", msg = seed)
              child node  = HMAC-SHA512(key = parent[0..32), msg = 0x00 || label);  key(node) = node[32..64)
    seed_kdf  SK.seed = Keccak-256("LSF-SEED-KDF-001" || 898685D6 || frame || 16 parameter bytes || index || k)

seed_kdf hashes with the Keccak-256 of tests/signer/ref.py (its own sponge, not a library's). Stage 2, from SK.seed
to the public key and the signatures, is tests/signer/ref.py itself (lean-sphincs commit 898685d), imported through
tests/signer/refx.py, which checks pycryptodome's Keccak against ref.py's and then uses it for speed.
"""

import hashlib
import hmac
import os
import sys
import unicodedata

_SIGNER = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "signer"))
if _SIGNER not in sys.path:
    sys.path.insert(0, _SIGNER)
import refx  # noqa: E402  (tests/signer/refx.py: tests/signer/ref.py with a checked, fast Keccak)

ref = refx.ref
REF_KECCAK256 = refx.SLOW_KECCAK256    # ref.py's own Keccak-256 sponge, kept by refx before the swap

# Speculos' default recovery phrase (its --seed default): never a user's
SPECULOS_MNEMONIC = ("glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle "
                     "enact monster seven myth punch hobby comfort wild raise skin")
LABEL = b"LEANSPHINCS"           # the default build's SLIP-21 label
TEST_LABEL = b"LEANSPHINCS-TEST"  # the TEST builds' label

# seed_kdf's fixed part (8.3)
KDF_TAG = b"LSF-SEED-KDF-001"
SCHEME_ID = 0x898685D6
PARAMETERS = bytes([ref.N, ref.LAYERS[2], ref.LAYERS[1], ref.LAYERS[0], ref.K, ref.A, ref.V, ref.W, ref.T >> 8,
                    ref.T & 0xFF, ref.STANDARD,
                    ref.MSG_LEN, 32, 32, 0, 0])


def bip39_seed(mnemonic: str, passphrase: str = "") -> bytes:
    words = unicodedata.normalize("NFKD", mnemonic).encode("utf-8")
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", words, salt, 2048, 64)


def slip21_master(seed: bytes) -> bytes:
    return hmac.new(b"Symmetric key seed", seed, hashlib.sha512).digest()


def slip21_child(node: bytes, label: bytes) -> bytes:
    return hmac.new(node[:32], b"\x00" + label, hashlib.sha512).digest()


def slip21_key(node: bytes) -> bytes:
    return node[32:64]


def seed_kdf_input(k: bytes, index: int = 0) -> bytes:
    assert len(k) == 32
    data = (KDF_TAG + SCHEME_ID.to_bytes(4, "big") + ref.FRAME + PARAMETERS + index.to_bytes(4, "big") + k)
    assert len(data) == 114
    return data


def seed_kdf(k: bytes, index: int = 0) -> bytes:
    return REF_KECCAK256(seed_kdf_input(k, index))


def slip21_seed(mnemonic: str, label: bytes = LABEL, index: int = 0, passphrase: str = "") -> bytes:
    """SK.seed of a recovery phrase (and passphrase) for a SLIP-21 label: stage 1 of 8.3."""
    node = slip21_child(slip21_master(bip39_seed(mnemonic, passphrase)), label)
    return seed_kdf(slip21_key(node), index)


class Reference:
    """tests/signer/ref.py on one SK.seed, standard profile."""

    _cache: dict[bytes, "Reference"] = {}

    def __init__(self, seed: bytes) -> None:
        self.seed = seed
        self.public_key, self.sk = ref.keygen(seed, ref.STANDARD)
        self._sigs: dict[bytes, bytes] = {}

    @classmethod
    def of(cls, seed: bytes) -> "Reference":
        if seed not in cls._cache:
            cls._cache[seed] = cls(seed)
        return cls._cache[seed]

    def sign(self, m: bytes) -> bytes:
        if m not in self._sigs:
            self._sigs[m] = ref.sign(self.sk, m)
        return self._sigs[m]

    def verify(self, m: bytes, sig: bytes) -> bool:
        return ref.verify(self.public_key, m, sig)

    def walk(self, m: bytes) -> tuple[int, int]:
        """(the misses of the randomizer walk, the hypertree index it lands on), as ref.sign makes them."""
        _seed, P, prf, root, b, _kept, _surrogates = self.sk
        o = ref.keccak256(prf + P + ref.FRAME + m)
        r0, misses = int.from_bytes(o[:ref.N], "big"), 0
        while True:
            r = ((r0 + misses) % 2 ** (8 * ref.N)).to_bytes(ref.N, "big")
            index, _ = ref.digest(r, P, root, m)
            if ref.position(index, 2)[1] < 2 ** b:
                return misses, index
            misses += 1

    def top_leaf(self, m: bytes) -> int:
        return ref.position(self.walk(m)[1], 2)[1]

    @staticmethod
    def counters(sig: bytes) -> list[int]:
        """The WOTS+C counter of each layer, bottom first, read from a signature."""
        at, out = ref.N + ref.K * (ref.A + 1) * ref.N, []
        for height in ref.LAYERS:
            out.append(int.from_bytes(sig[at:at + 4], "big"))
            at += 4 + ref.V * ref.N + height * ref.N
        return out


def expected_public_key(mnemonic: str = SPECULOS_MNEMONIC, passphrase: str = "", label: bytes = LABEL) -> bytes:
    return Reference.of(slip21_seed(mnemonic, label, 0, passphrase)).public_key


def expected_signature(m: bytes, mnemonic: str = SPECULOS_MNEMONIC, passphrase: str = "",
                       label: bytes = LABEL) -> bytes:
    return Reference.of(slip21_seed(mnemonic, label, 0, passphrase)).sign(m)
