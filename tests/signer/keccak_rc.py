#!/usr/bin/env python3
"""Checks the round constants of the device's Keccak-f[1600] (ledger-app/src/crypto/keccak_rc.S) and of the
portable one (keccak.c, the host builds) against the definition of Keccak-f: the 24 constants computed here
from the LFSR of the Keccak reference (x^8 + x^6 + x^5 + x^4 + 1), not copied from either file.

  - keccak_rc.S holds one table, `keccak_rc`, global and word-aligned, and nothing else (no instruction):
    48 words, constant i as its even bits then its odd bits (the bit-interleaved lanes of the assembly);
  - keccak.c's RC[24] (the portable permutation) has the same 24 constants;
  - keccak_thumb2.S, the first version of the permutation, which held the table until the table moved, is no
    longer among the device's sources;
  - with --git REV (a commit before the move, 93250f2 = app 0.7.0), the table's lines are byte for byte the lines
    of keccak_rc in that commit's keccak_thumb2.S.

    env/venv/bin/python -I tests/signer/keccak_rc.py [--git 93250f2]
"""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRYPTO = os.path.join(ROOT, "ledger-app", "src", "crypto")
FAILS = 0


def check(ok, what):
    global FAILS
    print(("PASS  " if ok else "FAIL  ") + what)
    FAILS += 0 if ok else 1


def round_constants():
    """The 24 round constants of Keccak-f[1600]: bit 2^j - 1 of constant i is rc(j + 7 i), j = 0..6."""
    def rc(t):
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1
    return [sum(rc(j + 7 * i) << ((1 << j) - 1) for j in range(7)) for i in range(24)]


def interleave(x):
    """A 64-bit lane as (its even bits, its odd bits), each packed into a 32-bit word."""
    even = sum(((x >> (2 * k)) & 1) << k for k in range(32))
    odd = sum(((x >> (2 * k + 1)) & 1) << k for k in range(32))
    return even, odd


def table_lines(text):
    """The lines from the label keccak_rc: to the last .word line after it."""
    lines = text.split("\n")
    start = lines.index("keccak_rc:")
    end = start + 1
    while end < len(lines) and lines[end].strip().startswith(".word"):
        end += 1
    return lines[start:end]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git", help="a commit whose keccak_thumb2.S holds the table (app 0.7.0: 93250f2)")
    a = ap.parse_args()
    rcs = round_constants()
    check(rcs[0] == 1 and rcs[1] == 0x8082 and rcs[23] == 0x8000000080008008,
          "the round constants computed from the LFSR: RC[0] = 0x1, RC[1] = 0x8082, RC[23] = 0x8000000080008008")

    path = os.path.join(CRYPTO, "keccak_rc.S")
    if not os.path.exists(path):
        check(False, "ledger-app/src/crypto/keccak_rc.S exists")
        return
    src = open(path, encoding="ascii").read()
    body = [re.sub(r"@.*$", "", ln).strip() for ln in src.split("\n")]
    body = [ln for ln in body if ln]
    words = []
    for ln in body:
        if ln.startswith(".word"):
            words += [int(w, 16) for w in ln[len(".word"):].split(",")]
    want = [w for x in rcs for w in interleave(x)]
    check(words == want, "keccak_rc.S: 48 words, the 24 constants interleaved (even bits, odd bits), in order")
    other = [ln for ln in body if not ln.startswith(".word")]
    allowed = {".syntax unified", ".thumb", ".text", ".global keccak_rc", ".p2align 2", "keccak_rc:",
               ".type keccak_rc, %object", ".size keccak_rc, . - keccak_rc"}
    check(set(other) <= allowed and "keccak_rc:" in other and ".global keccak_rc" in other
          and ".p2align 2" in other and other.index(".p2align 2") < other.index("keccak_rc:"),
          "keccak_rc.S: one global, word-aligned table and no instruction (lines other than .word: %s)"
          % "; ".join(other))

    csrc = open(os.path.join(CRYPTO, "keccak.c"), encoding="ascii").read()
    m = re.search(r"static const uint64_t RC\[24\] = \{(.*?)\};", csrc, re.S)
    crc = [int(v.strip().rstrip("ull").rstrip("u"), 16) for v in m.group(1).split(",") if v.strip()] if m else []
    check(crc == rcs, "keccak.c: the portable permutation's RC[24] are the same 24 constants")

    check(not os.path.exists(os.path.join(CRYPTO, "keccak_thumb2.S")),
          "keccak_thumb2.S (the first version of the permutation) is no longer in ledger-app/src/crypto")

    if a.git:
        old = subprocess.run(["git", "-C", ROOT, "show", a.git + ":ledger-app/src/crypto/keccak_thumb2.S"],
                             capture_output=True, text=True)
        if old.returncode != 0:
            check(False, "git show %s:ledger-app/src/crypto/keccak_thumb2.S (a full clone is needed)" % a.git)
        else:
            check(table_lines(src) == table_lines(old.stdout),
                  "keccak_rc.S: the label and its 24 .word lines are byte for byte those of %s's keccak_thumb2.S"
                  % a.git)


if __name__ == "__main__":
    main()
    print("== keccak_rc: %s" % ("ALL PASS" if FAILS == 0 else "%d FAIL" % FAILS))
    sys.exit(1 if FAILS else 0)
