#!/usr/bin/env bash
# The signer (ledger-app/src/crypto: lsf.c, lsf_dev.c; the h = 28 variant, hypertree 16 + 6 + 6) against the
# reference vectors (tests/signer/vectors.json, from tests/signer/ref.py = lean-sphincs evm/gen.py's Scheme at
# 3219d4a with the top layer's height 16 in place of 22):
#   native, -O2 with every warning an error            all keys, signatures, steps and resets, the store checks
#   native, AddressSanitizer + UBSan                   the same
#   native, a store of app 0.5.0 (tests/signer/oldstore.py)   the 0.5.0 signer (h = 34) is built from git, its store
#                                                      given to this signer: no key, nothing signed, a key
#                                                      generation then works; also under ASan+UBSan and qemu.
#                                                      Needs commit c1f3b4d3a8732ed27422fac784c407447a88fbf4 in the
#                                                      git history (a full clone); without it the script stops
#                                                      there. LSF_OLDSTORE=0 leaves these checks out, loudly.
#   native, LSF_LIFETIME=3                             the counter refuses the 4th signature, also after a reset
#   native, LSF_GRIND_UNIT=16                          the randomizer walk in units of 16 attempts in place of 4,096
#                                                      (the walk is 128 attempts expected at h = 28, so no vector
#                                                      reaches a second unit of the app's size): every vector's
#                                                      walk crosses units, and steps; also under ASan+UBSan
#   native, fault injection (tests/signer/faults.py)   with the test-only injector (-DLSF_FAULT_HOOK=1): every
#                                                      injected fault refused; the tag records (empty at key
#                                                      generation, a power cut after a tag write, damaged and
#                                                      erased records, a key generation only begun). Then the
#                                                      variants: every LSF_CM_* = 0 (the same faults released as
#                                                      signatures that verify: the threat), no double middle
#                                                      (a first-use fault recorded: that leaf refuses from then
#                                                      on), no tags (the middle tree twice at every signature).
#                                                      Each variant also reproduces the vectors.
#   Cortex-M33 Thumb-2 with the assembly Keccak, under qemu-arm (needs env/builder and env/arch, as
#   legacy-p99r/tests/native/ls_dev_check.sh; skipped loudly without them)
#   LSF_THUMB2=0 tests/signer/run.sh                    skip the qemu part
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
S="$ROOT/ledger-app/src/crypto"
T="$ROOT/tests/signer"
OUT="${LSF_BUILD_DIR:-$T/build}"
PY="${PY:-$ENVDIR/venv/bin/python}"
CC="${CC:-gcc}"
mkdir -p "$OUT"
SRC="$T/lsf_cli.c $S/lsf.c $S/lsf_dev.c $S/keccak.c"
WARN="-std=c99 -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
NOT_RUN=""
oldstore() {  # oldstore <oldstore.py arguments>: the checks on a store of app 0.5.0, unless LSF_OLDSTORE=0
    if [ "${LSF_OLDSTORE:-1}" = 1 ]; then
        $PY -I "$T/oldstore.py" "$@" --build "$OUT/app-0.5.0"
    else
        echo "SKIPPED: a store of app 0.5.0 (LSF_OLDSTORE=0)"
        case "$NOT_RUN" in *0.5.0-store*) ;; *) NOT_RUN="${NOT_RUN:+$NOT_RUN, }the 0.5.0-store checks (LSF_OLDSTORE=0)" ;; esac
    fi
}

echo "== native, -O2"
$CC $WARN -O2 -I "$S" $SRC -o "$OUT/lsf_cli"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli"
echo "== native, AddressSanitizer and UBSan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -I "$S" $SRC -o "$OUT/lsf_cli_san"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_san" --quick
echo "== native, a store written by app 0.5.0 (h = 34)"
oldstore --cli "$OUT/lsf_cli"
echo "== native, a store written by app 0.5.0, under AddressSanitizer and UBSan"
oldstore --cli "$OUT/lsf_cli_san"
echo "== native, LSF_LIFETIME=3"
$CC $WARN -O2 -DLSF_LIFETIME=3u -I "$S" $SRC -o "$OUT/lsf_cli_life3"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_life3" --lifetime 3
echo "== native, LSF_GRIND_UNIT=16: the randomizer walk in units of 16 attempts"
$CC $WARN -O2 -DLSF_GRIND_UNIT=16u -I "$S" $SRC -o "$OUT/lsf_cli_grind16"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_grind16" --grind-unit 16
echo "== native, LSF_GRIND_UNIT=16 under AddressSanitizer and UBSan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -DLSF_GRIND_UNIT=16u -I "$S" $SRC -o "$OUT/lsf_cli_grind16_san"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_grind16_san" --grind-unit 16 --quick
echo "== native, fault injection (every countermeasure)"
$CC $WARN -O2 -DLSF_FAULT_HOOK=1 -I "$S" $SRC -o "$OUT/lsf_cli_fault"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault"
echo "== native, fault injection under AddressSanitizer and UBSan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -DLSF_FAULT_HOOK=1 -I "$S" $SRC -o "$OUT/lsf_cli_fault_san"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault_san"
variant() {  # variant <name> <faults.py option> <defines...>: the vectors, then the faults
    local name="$1" opt="$2"
    shift 2
    echo "== native, variant: $name"
    $CC $WARN -O2 -DLSF_FAULT_HOOK=1 "$@" -I "$S" $SRC -o "$OUT/lsf_cli_$opt"
    $PY -I "$T/check.py" --cli "$OUT/lsf_cli_$opt" --quick >/dev/null || { echo "FAIL  the vectors differ in this variant"; exit 1; }
    echo "PASS  the vectors are the same (honest signatures do not change)"
    $PY -I "$T/faults.py" --cli "$OUT/lsf_cli_$opt" "--$opt"
}
variant "every countermeasure compiled out" off -DLSF_CM_TOP_TAGS=0 -DLSF_CM_DOUBLE_MIDDLE=0 -DLSF_CM_DOUBLE_BOTTOM=0 -DLSF_CM_DOUBLE_FORS=0 -DLSF_CM_COUNTER_RECHECK=0
variant "no double middle (tags only)" no-middle -DLSF_CM_DOUBLE_MIDDLE=0
variant "no tags (double middle at every signature)" no-tags -DLSF_CM_TOP_TAGS=0

if [ "${LSF_THUMB2:-1}" = 1 ]; then
    QEMU=${LS_QEMU_ARM:-$ENVDIR/arch/root/usr/bin/qemu-arm-static}
    BUILDER=${LS_BUILDER_IMAGE:-$ENVDIR/builder}
    if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
        echo "SKIPPED: thumb2: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
        NOT_RUN="${NOT_RUN:+$NOT_RUN, }the Thumb-2 part (no qemu-arm or no arm-none-eabi-gcc)"
    else
        echo "== the device's code path: Cortex-M33 Thumb-2, assembly Keccak (KECCAK_PERM=2), under qemu-arm"
        mkdir -p "$OUT/thumb2"
        cat > "$OUT/thumb2/build.sh" <<'SH'
set -e
S=/app/ledger-app/src/crypto; T=/app/tests/signer
ARCH="-mcpu=cortex-m33 -mthumb"
mkdir -p /tmp/o
for f in lsf lsf_dev; do
    arm-none-eabi-gcc $ARCH -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -fstack-usage -I $S -c $S/$f.c -o /tmp/o/$f.o
done
echo "code size, arm-none-eabi-gcc -Os (text data bss):"
arm-none-eabi-size /tmp/o/lsf.o /tmp/o/lsf_dev.o | awk 'NR > 1 {printf "  %-12s %5d %3d %3d\n", $6, $1, $2, $3}' | sed 's|/tmp/o/||'
echo "largest stack frames, bytes (arm-none-eabi-gcc -Os):"
cat /tmp/o/lsf*.su | awk -F'\t' '{print "  " $2, $1}' | sort -k1,1 -rn | head -8
CORE="$S/keccak.c $S/keccak_thumb2.S $S/keccak_v2_thumb2.S $S/lsf.c $S/lsf_dev.c"
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -I $S $T/lsf_cli.c $CORE -o /work/lsf_cli
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -DLSF_FAULT_HOOK=1 -I $S $T/lsf_cli.c $CORE -o /work/lsf_cli_fault
SH
        "$ROOT/scripts/in-rootfs.sh" "$BUILDER" -b "$ROOT:/app" -b "$OUT/thumb2:/work" -- sh /work/build.sh
        $PY -I "$T/check.py" --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33" --quick
        $PY -I "$T/faults.py" --cli "$OUT/thumb2/lsf_cli_fault" --run "$QEMU -cpu cortex-m33"
        oldstore --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33"
    fi
else
    echo "SKIPPED: thumb2 (LSF_THUMB2=0)"
    NOT_RUN="${NOT_RUN:+$NOT_RUN, }the Thumb-2 part (LSF_THUMB2=0)"
fi
echo "== ALL PASS (h = 28 variant, 16 + 6 + 6)${NOT_RUN:+; NOT RUN: $NOT_RUN}"
