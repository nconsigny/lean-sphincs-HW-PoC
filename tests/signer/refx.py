#!/usr/bin/env python3
"""The reference (ref.py: lean-sphincs commit 898685d, evm/sphincs.py, verbatim) with a fast Keccak.

ref.py computes Keccak-256 and SHAKE256 with a sponge in pure Python: exact, and slow (a key takes minutes).
Importing this module

  1. checks pycryptodome's Keccak-256 and SHAKE256 against ref.py's two sponges: on fixed lengths around the
     136-byte block (inputs) and around whole output blocks (SHAKE256 read over several blocks: the 648 bytes of
     a one-time key's chain starts, the 18,432 bytes of a FORS tree's secrets), and on SELFCHECK random inputs
     of random lengths; any difference stops the import;
  2. replaces ref.keccak256 and ref.shake256 by pycryptodome's (ref.py's functions look the two names up at
     every call), counting the calls and the Keccak-f permutations they stand for:
         a call of l bytes costs l // 136 + 1, and SHAKE256 one more for each further 136 bytes of output
     (the unit and the rule of lean-sphincs' cost model). `with refx.count() as c:` gives c.calls and c.perms.

The tests use `refx.ref`, never ref.py alone.

    env/venv/bin/python -I tests/signer/refx.py [N]     the same check on N random inputs (default 3,000)
"""
import os
import random
import sys

from Crypto.Hash import SHAKE256, keccak

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ref  # noqa: E402

RATE = 136
SELFCHECK = 150         # random inputs checked at every import, each through both functions
SLOW_KECCAK256, SLOW_SHAKE256 = ref.keccak256, ref.shake256     # ref.py's own, kept for the check

calls = 0               # hash calls made through ref.py since the import
perms = 0               # the Keccak-f permutations they stand for


def fast_keccak256(data):
    return keccak.new(digest_bits=256, data=data).digest()


def fast_shake256(data, length):
    return SHAKE256.new(data).read(length)


def keccak256(data):
    global calls, perms
    calls += 1
    perms += len(data) // RATE + 1
    return fast_keccak256(data)


def shake256(data, length):
    global calls, perms
    calls += 1
    perms += len(data) // RATE + 1 + (length - 1) // RATE
    return fast_shake256(data, length)


class count:
    """The calls and permutations of the block: `with refx.count() as c: ...; c.calls, c.perms`."""

    def __enter__(self):
        self.calls0, self.perms0, self.calls, self.perms = calls, perms, None, None
        return self

    def __exit__(self, *exc):
        self.calls, self.perms = calls - self.calls0, perms - self.perms0
        return False


def selfcheck(n, seed=898685):
    """pycryptodome against ref.py's sponges; returns the number of comparisons made."""
    rng, done = random.Random(seed), 0

    def one(data, length):
        nonlocal done
        if SLOW_KECCAK256(data) != fast_keccak256(data):
            raise AssertionError("Keccak-256 differs on an input of %d bytes" % len(data))
        if SLOW_SHAKE256(data, length) != fast_shake256(data, length):
            raise AssertionError("SHAKE256 differs on an input of %d bytes read to %d" % (len(data), length))
        done += 2

    assert fast_keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert fast_shake256(b"", 4).hex() == "46b9dd2b"
    # the lengths of the scheme's hash inputs, and the block boundaries; outputs within a block and at its end
    for size in (0, 1, 58, 62, 72, 76, 128, 132, 135, 136, 137, 271, 272, 273, 328, 407, 408, 688):
        for length in (1, 18, 50, 135, 136, 137):
            one(rng.randbytes(size), length)
    # one SHAKE256 call read over several blocks: surrogates, a one-time key, exact blocks, a FORS tree
    for size, length in ((72, 144), (72, 272), (72, 273), (72, 648), (72, 18 * 1024), (0, 3 * RATE), (RATE, 5 * RATE + 1)):
        one(rng.randbytes(size), length)
    for _ in range(n):
        one(rng.randbytes(rng.randrange(0, 5 * RATE + 2)), rng.randrange(1, 6 * RATE + 2))
    return done


CHECKED = selfcheck(SELFCHECK)
ref.keccak256, ref.shake256 = keccak256, shake256

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    print("ok: pycryptodome's Keccak-256 and SHAKE256 equal ref.py's sponges on %d comparisons "
          "(%d at import, %d random inputs here; SHAKE256 read up to %d bytes)" % (CHECKED + selfcheck(n, seed=n), CHECKED, n, 18 * 1024))
