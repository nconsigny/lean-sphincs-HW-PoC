#!/usr/bin/env bash
# A store written by app 0.5.0 (top height 22, h = 34: header format version 1) given to this app (0.6.0,
# top height 16, h = 28: header format version 2) under Speculos (tests/emu/speculos_oldstore.py). The
# 0.5.0 TEST build is taken from git (c1f3b4d3a8732ed27422fac784c407447a88fbf4:dist/leansphincs-final-test.elf,
# checked against the hash below and against that commit's dist/SHA256SUMS); it makes a key and a signature,
# and its NVM image is then given to this TEST build and this DEVICE build: no key, no signature, no fault;
# key generation then works. After a RESET the store is zero in every byte.
# Needs that commit in the git history: a full clone, not a source archive or a shallow clone.
#
#   tests/emu/speculos_oldstore.sh [test.elf [device.elf]]    # default: dist/leansphincs-final-{test,device}.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-final-test.elf}")"
DEV_ELF="$(realpath "${2:-$ROOT/dist/leansphincs-final-device.elf}")"
OLD=c1f3b4d3a8732ed27422fac784c407447a88fbf4   # app 0.5.0
OLD_ELF_SHA256=61f556cb19d83bf6a68ac454cb767b57057ce269322212adf7471bfd1827573c   # its dist/leansphincs-final-test.elf
git -C "$ROOT" cat-file -e "$OLD^{commit}" 2>/dev/null || {
    echo "speculos_oldstore.sh: commit $OLD (app 0.5.0) is not in the git history of $ROOT: this check takes the 0.5.0 build from it and needs a full clone. NOT RUN." >&2; exit 2; }
RUN="${FINAL_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/oldstore-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin nvram-0.5.0.bin
OLD_ELF="$RUN/leansphincs-final-test.elf"   # the name dist/SHA256SUMS of that commit has
git -C "$ROOT" show "$OLD:dist/leansphincs-final-test.elf" > "$OLD_ELF"
echo "$OLD_ELF_SHA256  leansphincs-final-test.elf" | sha256sum -c --quiet -
git -C "$ROOT" show "$OLD:dist/SHA256SUMS" | grep ' leansphincs-final-test.elf$' | sha256sum -c --quiet -
git -C "$ROOT" show "$OLD:tests/signer/vectors.json" > "$RUN/vectors-0.5.0.json"
T="$ROOT/tests/emu/speculos_oldstore.py"
V="$RUN/vectors-0.5.0.json"
echo "0.5.0 test $(sha256sum "$OLD_ELF" | cut -c1-16)...  test $(sha256sum "$ELF" | cut -c1-16)...  device $(sha256sum "$DEV_ELF" | cut -c1-16)...  run directory $RUN"
SPECULOS_ARGS="--save-nvram" SPECULOS_LOG="$RUN/speculos-1.log" "$ROOT/scripts/speculos-rootless.sh" run "$OLD_ELF" -- python "$T" --phase 1 --old-vectors "$V"
[ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
cp main_nvram.bin nvram-0.5.0.bin
python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read()
h = [b[o:o + 5] for o in (0, 512)]
ok = len(b) >= 52736 and all(x[:4] in (b"LSF1", bytes(4)) for x in h) and any(x == b"LSF1\x01" for x in h)
print(("PASS  " if ok else "FAIL  ") + "the 0.5.0 NVM image: %d bytes, header magic LSF1, format version 1" % len(b))
sys.exit(0 if ok else 1)' nvram-0.5.0.bin
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-2.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 2 --old-vectors "$V"
SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-3.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 3 --old-vectors "$V"
cp nvram-0.5.0.bin main_nvram.bin
SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-4.log" "$ROOT/scripts/speculos-rootless.sh" run "$DEV_ELF" -- python "$T" --phase 4 --old-vectors "$V"
cp nvram-0.5.0.bin main_nvram.bin
SPECULOS_ARGS="--load-nvram --save-nvram" SPECULOS_LOG="$RUN/speculos-5.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 5 --old-vectors "$V"
python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read()
ok = len(b) >= 52736 and not any(b[:52736])
print(("PASS  " if ok else "FAIL  ") + "after RESET every byte of the store (52,736) is zero in the NVM image: nothing of the 0.5.0 header (358 bytes) is left")
sys.exit(0 if ok else 1)' main_nvram.bin
SPECULOS_ARGS="--load-nvram" SPECULOS_LOG="$RUN/speculos-6.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python "$T" --phase 6 --old-vectors "$V"
if grep -qiE 'exception|fault|segv|abort|crash' "$RUN"/speculos-[2-6].log; then
    echo "FAIL: a Speculos log of this app on the 0.5.0 store mentions a fault:"; grep -iE 'exception|fault|segv|abort|crash' "$RUN"/speculos-[2-6].log; exit 1
fi
echo "PASS  no fault, exception or abort in the Speculos logs of this app on the 0.5.0 store"
rm -f main_nvram.bin
echo "== ALL PASS (speculos_oldstore)"
