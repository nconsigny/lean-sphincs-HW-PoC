#!/usr/bin/env bash
# The scheduler of the app (0.8.0: lean-sphincs commit 898685d, standard profile) in its TEST build under Speculos, the
# ticker paused and every tick sent by tests/emu/speculos_sched.py (doc/DESIGN.md 7.3, 7.7, 12.4): SIGN_TX reviewed with
# the emulator's buttons, GET_SCHED_STATS after each: one slice per tick, the slices of the slice rule before LSF_WAIT
# and none after it until the approval, exactly w + 1,385 (w + 1,388 at a first use) permutations after an approval at
# LSF_WAIT in at most 2 slices, at the review budgets 500, 285 and 550; the credit of 7.7. The native signer
# (tests/signer/lsf_cli.c, built here with the host's gcc) signs the same messages: the same permutations and steps.
#
#   tests/emu/speculos_sched.sh [test.elf]    # default: $LSF_OUT_DIR (or dist/) leansphincs-final-test.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
ELF="$(realpath "${1:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-test.elf}")"
[ -f "$ELF" ] || { echo "speculos_sched.sh: no $ELF (scripts/build.sh)" >&2; exit 1; }
RUN="${FINAL_RUN_DIR:-$ENVDIR/run/sched-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin
gcc -O2 -DLSF_TEST_HARNESS=1 -DLSF_STATS=1 -I "$ROOT/ledger-app/src/crypto" "$ROOT/tests/signer/lsf_cli.c" \
    "$ROOT"/ledger-app/src/crypto/{lsf,lsf_dev,keccak}.c -o "$RUN/lsf_cli"
echo "test $(sha256sum "$ELF" | cut -c1-16)...  run directory $RUN"
API="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
t0=$SECONDS
LSF_API_PORT="$API" LSF_CLI="$RUN/lsf_cli" SPECULOS_ARGS="--api-port $API" SPECULOS_LOG="$RUN/speculos.log" \
    "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- python -u "$ROOT/tests/emu/speculos_sched.py"
if grep -qiE 'exception|segv|abort|crash|fault at' "$RUN"/speculos.log; then
    echo "FAIL: the Speculos log mentions a fault:"; grep -iE 'exception|segv|abort|crash|fault at' "$RUN"/speculos.log; exit 1
fi
echo "PASS  no exception, abort or crash in the Speculos log"
echo "== ALL PASS (speculos_sched, $((SECONDS - t0)) s)"
