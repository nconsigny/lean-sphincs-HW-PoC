#!/usr/bin/env bash
# The signer's code under rust/engine against the reference (tests/signer/ref.py: lean-sphincs commit
# 898685d, evm/sphincs.py, verbatim) and its vectors (tests/signer/vectors.json, written by gen_vectors.py).
#
#   tests/signer/run.sh --scheme     the scheme-layer stage alone
#   tests/signer/run.sh              that stage, then the device stages
#   tests/signer/run.sh --mutants    the mutants alone (the CI runs them in a job of their own)
#
# STAGE 1, THE SCHEME LAYER (lsf.c alone, through tests/signer/lsf_kat.c and kat.py):
#   the reference's fast Keccak        pycryptodome's Keccak-256 and SHAKE256 against ref.py's own sponges
#   keccak_rc.py                       the round constants of keccak_rc.S (the device's, bit-interleaved) and of
#                                      keccak.c's portable permutation against the definition of Keccak-f; with
#                                      the git history, keccak_rc.S's table byte for byte that of app 0.7.0's
#                                      keccak_thumb2.S (commit 93250f2), which is no longer a source
#   ref.py                             below its header it is the upstream file (its SHA-256; byte for byte when
#                                      the lean-sphincs repository is there: $LEAN_SPHINCS_REPO, default a clone
#                                      named lean-sphincs next to this repository, read through git only)
#   vectors.json                       equals a fresh run of gen_vectors.py
#   native, -O2, every warning an error   every primitive on its known answers with its permutation count, keys
#                                      and signatures byte for byte, the verifier on every reference signature
#                                      and on tampered ones, the bounds of the interfaces; then every primitive
#                                      against ref.py itself on drawn inputs (400 rounds; 100 in the two below)
#   native, AddressSanitizer + UBSan   the same
#   Cortex-M33 Thumb-2 with the assembly Keccak, under qemu-arm (needs env/builder and env/arch; skipped loudly
#   without them; LSF_THUMB2=0 skips it): the same
#
# THE DEVICE STAGES (lsf_dev.c over lsf.c, through tests/signer/lsf_cli.c; check.py, slices.py, faults.py,
# oldstore.py). Every build of lsf_cli is a harness of the tests (-DLSF_TEST_HARNESS=1, lsf_dev.h) and has the
# signer's statistics (-DLSF_STATS=1) but one:
#   native, the engine as a device build               lsf_dev.c without the harness's marker: with its defaults
#                                                      it compiles and has no lsf_dev_reset (a TEST build has
#                                                      it); with a countermeasure off, LSF_LIFETIME=3 or the
#                                                      fault injector it does not compile (lsf_dev.h's #error)
#   native, -O2 with every warning an error            all keys, signatures, steps and resets, the store checks
#                                                      (the counter at the real limit and a counter record
#                                                      above it among them; the counter record of 0 of a new
#                                                      key; the ring erased: no key, nothing signed), a
#                                                      signature of 4 steps of the
#                                                      app's own size, one of a sub-step a step, and the
#                                                      vector long_walk: a walk of 4,450 digests, which
#                                                      crosses a run of 4,096
#   native, AddressSanitizer + UBSan                   the same
#   native, slices (tests/signer/slices.py)            a signature in steps of EVERY budget from 1 to 5,000, of
#                                                      very large ones and of a budget drawn for every step,
#                                                      approved before its first step, at a step drawn and when
#                                                      the signer answers LSF_WAIT: the vector's bytes, the same
#                                                      permutations in every phase, no step beyond the bound of
#                                                      the slice rule (lsf_dev.h), the steps a model of the
#                                                      rule gives. Without an approval: LSF_WAIT, and for every
#                                                      signature of the vectors the randomizer and the top
#                                                      layer are not in the buffer nor the randomizer anywhere
#                                                      in the state; nothing written before the last sub-step
#                                                      and never by an abort; lsf_dev_abort in every phase and
#                                                      lsf_dev_wipe; the approval word and the check bits
#                                                      disturbed one at a time; lsf_dev_sign_approve with another
#                                                      token or message; the carried state of a FORS tree's
#                                                      secrets call wiped at the end of its tree, by an error,
#                                                      by an abort and by a new begin, and refused when
#                                                      disturbed. Key generation in steps of every kind of
#                                                      budget (the vector key, 568,025 permutations, 209
#                                                      writes, the steps of a model of the rule), a power cut
#                                                      at every one of its writes (--quick: 14), a key whose
#                                                      counter record is lost (LSF_LOAD_RING,
#                                                      LSF_LOAD_RING_SIGNED, the refusal at sub-step 5).
#                                                      LSF_SWEEP=N: budgets 1 to N (0: none).
#                                                      Without the sweep (--quick) also under ASan+UBSan, with
#                                                      LSF_GRIND_UNIT=8 and under qemu
#   native, LSF_STATS=0                                the signer as the app's default build has it, without
#                                                      the statistics: slices.py --quick
#   native, LSF_SEED_STORED=0                          the signer as the SLIP-21 build has it (header mode 'S',
#                                                      no seed in the store): check.py --quick, slices.py --quick
#                                                      (the seed and SK.prf searched for in the store) and the
#                                                      old stores
#   native, LSF_TEST_MODE=1                            the signer as the app's TEST build has it (header mode
#                                                      'T', the seed kept): check.py --quick, slices.py --quick
#   native, stores of apps 0.5.0, 0.6.0 and 0.7.0 (tests/signer/oldstore.py)   the three older signers (h = 34,
#                                                      22 + 6 + 6; h = 28, 16 + 6 + 6; h = 28, 18 + 5 + 5, this
#                                                      scheme, also built as the TEST build) are built from git,
#                                                      their stores given to this signer: no key, nothing signed,
#                                                      the pages of their headers (a seed in clear) zeroed, a key
#                                                      generation then works (over a 0.7.0 store with the 0.7.0
#                                                      key's seed: that key, its counter and tags kept); also
#                                                      under ASan+UBSan and qemu, and with LSF_SEED_STORED=0.
#                                                      Needs commits c1f3b4d3a8732ed27422fac784c407447a88fbf4,
#                                                      9791ef5faec504247b701341411472309a43ff29 and
#                                                      93250f2ce753df72f0ca37315a0b0e91492bce04 in the git history
#                                                      (a full clone); without them the script stops there.
#                                                      LSF_OLDSTORE=0 leaves these checks out, loudly.
#   native, LSF_LIFETIME=3                             the counter refuses the 4th signature, also after a reset
#   native, LSF_GRIND_UNIT=8                           the randomizer walk in runs of 8 digests in place of 4,096
#                                                      (the walk is 256 digests expected, so of the vectors only
#                                                      long_walk reaches a second run of the app's size): every
#                                                      vector's walk crosses runs, and steps; also under ASan+UBSan
#   native, fault injection (tests/signer/faults.py)   with the test-only injector (-DLSF_FAULT_HOOK=1): every
#                                                      injected fault refused (wrong leaves, skipped counters,
#                                                      disturbed squeezes and absorbs of secrets calls, second
#                                                      computations not made, a disturbed top path, the
#                                                      surrogates at key generation; the randomizer walk: its
#                                                      base, a landing skipped, the base of the walk run again,
#                                                      the walk not run again; the counter write skipped; the
#                                                      approval word cleared inside the last sub-step); the tag
#                                                      records (empty at key generation, a power cut after a
#                                                      tag write, a tag or counter write lost or wrong, damaged
#                                                      and erased records, a key generation only begun); all of
#                                                      it again with every signature made in steps of 137 units
#                                                      and approved at LSF_WAIT (--budget 137), so that each
#                                                      fault lands in a computation cut into slices. Then
#                                                      the variants: every LSF_CM_* = 0 (the same faults released
#                                                      as signatures that verify: the threat), no double middle
#                                                      (a first-use fault recorded: that leaf refuses from then
#                                                      on), no tags (the middle tree twice at every signature).
#                                                      Each variant also reproduces the vectors, refuses a
#                                                      skipped counter write and a cleared approval word, and
#                                                      holds back the same bytes until the approval
#                                                      (slices.py --quick).
#   native, mutants (tests/signer/mutants.py)          89 copies of the signer with one check, one second
#                                                      computation, one limit of the slice rule, one wipe, one
#                                                      test of the approval or one step of key generation's
#                                                      counter record taken out: each must make its
#                                                      test fail (and the copy without a change pass).
#                                                      LSF_MUTANTS=0 leaves this out, loudly.
#   Cortex-M33 Thumb-2 with the assembly Keccak, under qemu-arm (needs env/builder and env/arch, as
#   legacy-p99r/tests/native/ls_dev_check.sh; skipped loudly without them). The two builds run inside the
#   builder image through scripts/in-rootfs-overlay.sh, with the writable layer $LSF_OVERLAY (default
#   env/full-app/overlay): the image's own files are never written.
#   LSF_THUMB2=0 tests/signer/run.sh                    skip the qemu parts
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
S="$ROOT/rust/engine"
SC="$S/scheme-144"  # the scheme these tests are written for
T="$ROOT/tests/signer"
OUT="${LSF_BUILD_DIR:-$T/build}"
PY="${PY:-$ENVDIR/venv/bin/python}"
CC="${CC:-gcc}"
mkdir -p "$OUT"
HARNESS="-DLSF_TEST_HARNESS=1"   # every build of lsf_cli: a harness of the tests, not a device build (lsf_dev.h)
SRC="$HARNESS $T/lsf_cli.c $SC/lsf.c $S/lsf_dev.c $S/keccak.c"
WARN="-std=c99 -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
STATS="-DLSF_STATS=1"       # the builds of lsf_cli: the signer's own permutation counts, as a TEST build of the app
SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
NOT_RUN=""
SCHEME_ONLY=0
case "${1:-}" in
    --scheme) SCHEME_ONLY=1 ;;
    --mutants) exec "$PY" -I "$T/mutants.py" --out "$OUT/mutants" --cc "$CC" ;;
    "") ;;
    *) echo "usage: $0 [--scheme | --mutants]" >&2; exit 2 ;;
esac
QEMU=${LS_QEMU_ARM:-$ENVDIR/arch/root/usr/bin/qemu-arm-static}
BUILDER=${LS_BUILDER_IMAGE:-$ENVDIR/builder}
OVERLAY=${LSF_OVERLAY:-$ENVDIR/full-app/overlay}

# ---- Stage 1: the scheme layer ----
KAT_SRC="$T/lsf_kat.c $SC/lsf.c $S/keccak.c"
REF_COMMIT=898685d6bc61ae81c58ebc292aaf3f18c593302a
LS_REPO="${LEAN_SPHINCS_REPO:-$ROOT/../lean-sphincs}"
echo "== scheme layer: the reference"
$PY -I "$T/refx.py"
if git -C "$LS_REPO" cat-file -e "$REF_COMMIT:evm/sphincs.py" 2>/dev/null; then
    tail -n +7 "$T/ref.py" | cmp - <(git -C "$LS_REPO" show "$REF_COMMIT:evm/sphincs.py") \
        || { echo "FAIL  tests/signer/ref.py differs from lean-sphincs $REF_COMMIT evm/sphincs.py below its header"; exit 1; }
    echo "PASS  tests/signer/ref.py below its 6-line header is lean-sphincs ${REF_COMMIT:0:7}'s evm/sphincs.py, byte for byte"
else
    echo "NOT CHECKED: ref.py against the upstream file byte for byte (no lean-sphincs repository with commit ${REF_COMMIT:0:7} at $LS_REPO); kat.py checks its recorded SHA-256"
fi
echo "== scheme layer: the round constants of the device's Keccak-f (keccak_rc.S) and of the portable one"
RC_COMMIT=93250f2ce753df72f0ca37315a0b0e91492bce04
if git -C "$ROOT" cat-file -e "$RC_COMMIT:ledger-app/src/crypto/keccak_thumb2.S" 2>/dev/null; then
    $PY -I "$T/keccak_rc.py" --git "$RC_COMMIT"
else
    $PY -I "$T/keccak_rc.py"
    echo "NOT CHECKED: keccak_rc.S against app 0.7.0's table byte for byte (commit ${RC_COMMIT:0:7} not in the git history)"
fi
echo "== scheme layer: native, -O2"
$CC $WARN -O2 -I "$S" -I "$SC" $KAT_SRC -o "$OUT/lsf_kat"
$PY -I "$T/kat.py" --cli "$OUT/lsf_kat" --fresh --random 400
echo "== scheme layer: native, AddressSanitizer and UBSan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -I "$S" -I "$SC" $KAT_SRC -o "$OUT/lsf_kat_san"
$PY -I "$T/kat.py" --cli "$OUT/lsf_kat_san" --random 100
if [ "${LSF_THUMB2:-1}" = 1 ]; then
    if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
        echo "SKIPPED: scheme layer, thumb2: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
        NOT_RUN="${NOT_RUN:+$NOT_RUN, }the Thumb-2 part of the scheme layer (no qemu-arm or no arm-none-eabi-gcc)"
    else
        echo "== scheme layer: Cortex-M33 Thumb-2, assembly Keccak (KECCAK_PERM=2), under qemu-arm"
        mkdir -p "$OUT/thumb2-kat"
        cat > "$OUT/thumb2-kat/build.sh" <<'SH'
set -e
S=/app/rust/engine; SC=$S/scheme-144; T=/app/tests/signer
ARCH="-mcpu=cortex-m33 -mthumb"
mkdir -p /tmp/o
arm-none-eabi-gcc $ARCH -std=c99 -O3 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -fstack-usage -I $S -I $SC -c $SC/lsf.c -o /tmp/o/lsf.o
# the Keccak as the device has it: keccak.c every warning an error, the round constants, the permutation
arm-none-eabi-gcc $ARCH -std=c99 -O3 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -I $S -I $SC -c $S/keccak.c -o /tmp/o/keccak.o
arm-none-eabi-gcc $ARCH -c $S/keccak_rc.S -o /tmp/o/keccak_rc.o
arm-none-eabi-gcc $ARCH -c $S/keccak_v2_thumb2.S -o /tmp/o/keccak_v2_thumb2.o
echo "code size, arm-none-eabi-gcc -O3 as in the app (text data bss):"
arm-none-eabi-size /tmp/o/lsf.o /tmp/o/keccak.o /tmp/o/keccak_rc.o /tmp/o/keccak_v2_thumb2.o | awk 'NR > 1 {sub("/tmp/o/", "", $6); printf "  %-18s %5d %3d %3d\n", $6, $1, $2, $3}'
echo "largest stack frames of lsf.c, bytes (arm-none-eabi-gcc -O3):"
cat /tmp/o/lsf.su | awk -F'\t' '{print "  " $2, $1}' | sed 's|/app/rust/engine/||' | sort -k1,1 -rn | head -8
CORE="$S/keccak.c $S/keccak_rc.S $S/keccak_v2_thumb2.S $SC/lsf.c"
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -I $S -I $SC $T/lsf_kat.c $CORE -o /work/lsf_kat
SH
        "$ROOT/scripts/in-rootfs-overlay.sh" "$BUILDER" "$OVERLAY" -b "$ROOT:/app" -b "$OUT/thumb2-kat:/work" -- sh /work/build.sh
        $PY -I "$T/kat.py" --cli "$OUT/thumb2-kat/lsf_kat" --run "$QEMU -cpu cortex-m33" --random 100
    fi
else
    echo "SKIPPED: scheme layer, thumb2 (LSF_THUMB2=0)"
    NOT_RUN="${NOT_RUN:+$NOT_RUN, }the Thumb-2 part of the scheme layer (LSF_THUMB2=0)"
fi
echo "== SCHEME LAYER PASS (lean-sphincs ${REF_COMMIT:0:7}, standard profile)${NOT_RUN:+; NOT RUN: $NOT_RUN}"
if [ "$SCHEME_ONLY" = 1 ]; then
    exit 0
fi

# ---- The device stages ----
oldstore() {  # oldstore <oldstore.py arguments>: the checks on stores of apps 0.5.0 to 0.7.0, unless LSF_OLDSTORE=0
    if [ "${LSF_OLDSTORE:-1}" = 1 ]; then
        $PY -I "$T/oldstore.py" "$@" --build "$OUT/old-apps"
    else
        echo "SKIPPED: stores of apps 0.5.0, 0.6.0 and 0.7.0 (LSF_OLDSTORE=0)"
        case "$NOT_RUN" in *old-store*) ;; *) NOT_RUN="${NOT_RUN:+$NOT_RUN, }the old-store checks (LSF_OLDSTORE=0)" ;; esac
    fi
}

echo "== native, the engine as a device build compiles it (no LSF_TEST_HARNESS): lsf_dev.h's #error, lsf_dev_reset"
$CC $WARN -O2 -I "$S" -I "$SC" -c "$S/lsf_dev.c" -o "$OUT/lsf_dev_device.o" \
    || { echo "FAIL  the engine with its defaults does not compile as a device build"; exit 1; }
if nm "$OUT/lsf_dev_device.o" | grep -q lsf_dev_reset; then
    echo "FAIL  a device build that is not a TEST build has lsf_dev_reset"; exit 1
fi
$CC $WARN -O2 -DLSF_TEST_MODE=1 -I "$S" -I "$SC" -c "$S/lsf_dev.c" -o "$OUT/lsf_dev_test.o"
nm "$OUT/lsf_dev_test.o" | grep -q ' T lsf_dev_reset' || { echo "FAIL  a TEST build has no lsf_dev_reset"; exit 1; }
echo "PASS  the engine compiles as a device build with its defaults, without lsf_dev_reset (a TEST build has it)"
for d in LSF_CM_TOP_TAGS=0 LSF_CM_DOUBLE_MIDDLE=0 LSF_CM_DOUBLE_BOTTOM=0 LSF_CM_DOUBLE_FORS=0 LSF_CM_COUNTER_RECHECK=0 LSF_CM_WALK_RECHECK=0 \
         LSF_LIFETIME=3u LSF_FAULT_HOOK=1; do
    if $CC $WARN -O2 -D$d -I "$S" -I "$SC" -c "$S/lsf_dev.c" -o "$OUT/lsf_dev_refused.o" 2>"$OUT/lsf_dev_refused.log"; then
        echo "FAIL  a device build that is not a TEST build compiles with $d"; exit 1
    fi
    grep -q 'a production build has its profile.s countermeasures' "$OUT/lsf_dev_refused.log" \
        || { echo "FAIL  a device build with $d fails, but not by lsf_dev.h's #error"; cat "$OUT/lsf_dev_refused.log"; exit 1; }
done
echo "PASS  a device build that is not a TEST build does not compile with a countermeasure off, another lifetime or the fault injector (lsf_dev.h's #error, 8 builds)"
echo "== native, -O2"
$CC $WARN $STATS -O2 -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli"
echo "== native, AddressSanitizer and UBSan"
$CC $WARN $STATS $SAN -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_san"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_san" --quick
SWEEP="${LSF_SWEEP:-5000}"
echo "== native, slices: every budget from 1 to $SWEEP, the slice rule's bound, the approval and what is held back, abort, the carried state of a FORS tree"
$PY -I "$T/slices.py" --cli "$OUT/lsf_cli" --sweep "$SWEEP"
if [ "$SWEEP" -lt 5000 ]; then
    echo "SKIPPED: the budgets above $SWEEP of the sweep from 1 to 5,000 (LSF_SWEEP=$SWEEP)"
    NOT_RUN="${NOT_RUN:+$NOT_RUN, }the budgets above $SWEEP of the sweep (LSF_SWEEP=$SWEEP)"
fi
echo "== native, slices under AddressSanitizer and UBSan"
$PY -I "$T/slices.py" --cli "$OUT/lsf_cli_san" --quick
echo "== native, LSF_STATS=0: the signer as the app's default build has it, without the statistics"
$CC $WARN -O2 -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_nostats"
$PY -I "$T/slices.py" --cli "$OUT/lsf_cli_nostats" --quick
echo "== native, LSF_SEED_STORED=0: the signer as the SLIP-21 build has it, no seed in the store"
$CC $WARN $STATS -O2 -DLSF_SEED_STORED=0 -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_noseed"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_noseed" --quick
$PY -I "$T/slices.py" --cli "$OUT/lsf_cli_noseed" --quick
echo "== native, LSF_TEST_MODE=1: the signer as the app's TEST build has it (header mode 'T', the seed kept, the statistics)"
$CC $WARN -O2 -DLSF_TEST_MODE=1 -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_test"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_test" --quick
$PY -I "$T/slices.py" --cli "$OUT/lsf_cli_test" --quick
echo "== native, stores written by app 0.5.0 (22 + 6 + 6), app 0.6.0 (16 + 6 + 6) and app 0.7.0 (18 + 5 + 5)"
oldstore --cli "$OUT/lsf_cli"
echo "== native, stores written by apps 0.5.0 to 0.7.0, under AddressSanitizer and UBSan"
oldstore --cli "$OUT/lsf_cli_san"
echo "== native, stores written by apps 0.5.0 to 0.7.0, to the signer that keeps no seed (LSF_SEED_STORED=0)"
oldstore --cli "$OUT/lsf_cli_noseed"
echo "== native, LSF_LIFETIME=3"
$CC $WARN $STATS -O2 -DLSF_LIFETIME=3u -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_life3"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_life3" --lifetime 3
echo "== native, LSF_GRIND_UNIT=8: the randomizer walk in runs of 8 digests"
$CC $WARN $STATS -O2 -DLSF_GRIND_UNIT=8u -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_grind8"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_grind8" --grind-unit 8
$PY -I "$T/slices.py" --cli "$OUT/lsf_cli_grind8" --quick
echo "== native, LSF_GRIND_UNIT=8 under AddressSanitizer and UBSan"
$CC $WARN $STATS $SAN -DLSF_GRIND_UNIT=8u -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_grind8_san"
$PY -I "$T/check.py" --cli "$OUT/lsf_cli_grind8_san" --grind-unit 8 --quick
echo "== native, fault injection (every countermeasure)"
$CC $WARN $STATS -O2 -DLSF_FAULT_HOOK=1 -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_fault"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault"
echo "== native, fault injection, every signature in steps of 137 units"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault" --budget 137
echo "== native, fault injection under AddressSanitizer and UBSan"
$CC $WARN $STATS $SAN -DLSF_FAULT_HOOK=1 -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_fault_san"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault_san"
echo "== native, fault injection under AddressSanitizer and UBSan, every signature in steps of 137 units"
$PY -I "$T/faults.py" --cli "$OUT/lsf_cli_fault_san" --budget 137
variant() {  # variant <name> <faults.py option> <defines...>: the vectors, the faults, then the approval and what is held back
    local name="$1" opt="$2"
    shift 2
    echo "== native, variant: $name"
    $CC $WARN $STATS -O2 -DLSF_FAULT_HOOK=1 "$@" -I "$S" -I "$SC" $SRC -o "$OUT/lsf_cli_$opt"
    $PY -I "$T/check.py" --cli "$OUT/lsf_cli_$opt" --quick >/dev/null || { echo "FAIL  the vectors differ in this variant"; exit 1; }
    echo "PASS  the vectors are the same (honest signatures do not change)"
    $PY -I "$T/faults.py" --cli "$OUT/lsf_cli_$opt" "--$opt"
    $PY -I "$T/slices.py" --cli "$OUT/lsf_cli_$opt" --quick
}
variant "every countermeasure compiled out" off -DLSF_CM_TOP_TAGS=0 -DLSF_CM_DOUBLE_MIDDLE=0 -DLSF_CM_DOUBLE_BOTTOM=0 -DLSF_CM_DOUBLE_FORS=0 -DLSF_CM_COUNTER_RECHECK=0 -DLSF_CM_WALK_RECHECK=0
variant "no double middle (tags only)" no-middle -DLSF_CM_DOUBLE_MIDDLE=0
variant "no tags (double middle at every signature)" no-tags -DLSF_CM_TOP_TAGS=0
if [ "${LSF_MUTANTS:-1}" = 1 ]; then
    echo "== native, mutants: the signer with one check, one second computation, one limit, one wipe or one test of the approval taken out must fail its test"
    $PY -I "$T/mutants.py" --out "$OUT/mutants" --cc "$CC"
else
    echo "SKIPPED: the mutants (LSF_MUTANTS=0)"
    NOT_RUN="${NOT_RUN:+$NOT_RUN, }the mutants (LSF_MUTANTS=0)"
fi

if [ "${LSF_THUMB2:-1}" = 1 ]; then
    if [ ! -x "$QEMU" ] || [ ! -x "$BUILDER/rootfs/usr/bin/arm-none-eabi-gcc" ]; then
        echo "SKIPPED: thumb2: no $QEMU or no $BUILDER/rootfs/usr/bin/arm-none-eabi-gcc"
        NOT_RUN="${NOT_RUN:+$NOT_RUN, }the Thumb-2 part (no qemu-arm or no arm-none-eabi-gcc)"
    else
        echo "== the device's code path: Cortex-M33 Thumb-2, assembly Keccak (KECCAK_PERM=2), under qemu-arm"
        mkdir -p "$OUT/thumb2"
        cat > "$OUT/thumb2/build.sh" <<'SH'
set -e
S=/app/rust/engine; SC=$S/scheme-144; T=/app/tests/signer
ARCH="-mcpu=cortex-m33 -mthumb"
mkdir -p /tmp/o
for f in $SC/lsf $S/lsf_dev; do
    arm-none-eabi-gcc $ARCH -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -fstack-usage -I $S -I $SC -c $f.c -o /tmp/o/$(basename $f).o
done
# the engine as the SLIP-21 build has it (no seed in the store): it compiles, every warning an error
arm-none-eabi-gcc $ARCH -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -DLSF_SEED_STORED=0 -I $S -I $SC -c $S/lsf_dev.c -o /tmp/o/noseed.o
echo "code size, arm-none-eabi-gcc -Os (text data bss):"
arm-none-eabi-size /tmp/o/lsf.o /tmp/o/lsf_dev.o | awk 'NR > 1 {printf "  %-12s %5d %3d %3d\n", $6, $1, $2, $3}' | sed 's|/tmp/o/||'
echo "largest stack frames, bytes (arm-none-eabi-gcc -Os):"
cat /tmp/o/lsf*.su | awk -F'\t' '{print "  " $2, $1}' | sort -k1,1 -rn | head -8
CORE="$S/keccak.c $S/keccak_rc.S $S/keccak_v2_thumb2.S $SC/lsf.c $S/lsf_dev.c"
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -DLSF_STATS=1 -DLSF_TEST_HARNESS=1 -I $S -I $SC $T/lsf_cli.c $CORE -o /work/lsf_cli
arm-none-eabi-gcc $ARCH -std=gnu99 -O2 -w --specs=rdimon.specs -DKECCAK_PERM=2 -DLSF_STATS=1 -DLSF_TEST_HARNESS=1 -DLSF_FAULT_HOOK=1 -I $S -I $SC $T/lsf_cli.c $CORE -o /work/lsf_cli_fault
SH
        "$ROOT/scripts/in-rootfs-overlay.sh" "$BUILDER" "$OVERLAY" -b "$ROOT:/app" -b "$OUT/thumb2:/work" -- sh /work/build.sh
        $PY -I "$T/check.py" --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33" --quick
        $PY -I "$T/slices.py" --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33" --quick
        $PY -I "$T/faults.py" --cli "$OUT/thumb2/lsf_cli_fault" --run "$QEMU -cpu cortex-m33"
        oldstore --cli "$OUT/thumb2/lsf_cli" --run "$QEMU -cpu cortex-m33"
    fi
else
    echo "SKIPPED: thumb2 (LSF_THUMB2=0)"
    NOT_RUN="${NOT_RUN:+$NOT_RUN, }the Thumb-2 part (LSF_THUMB2=0)"
fi
echo "== ALL PASS (lean-sphincs ${REF_COMMIT:0:7}, standard profile: the scheme layer and the device layer)${NOT_RUN:+; NOT RUN: $NOT_RUN}"
