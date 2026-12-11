#!/usr/bin/env bash
# The fault countermeasures of the app (0.8.0: lean-sphincs commit 898685d, standard profile) under Speculos
# (tests/emu/speculos_faults.py; doc/DESIGN.md 6.6, 6.9, 12.4): the emulator's fault-injection build over three runs that
# share one NVM image (a key generation refused at its last unit for disturbed surrogates, in either computation, resumed
# after a restart; every fault point of signing, 1 to 41, refused through the test commands; the tags across a restart
# and across a power cut after a tag write), then the TEST build on that image with one tag record damaged (that top leaf
# refuses, others sign), then the fault-injection build alone: failures through the screen (the answer B003, "Signing
# failed"; a rejection 6985; nothing to read).
#
#   scripts/build.sh fault && scripts/build.sh     # the fault build (tests/emu/build/, never dist/), then the TEST build
#   tests/emu/speculos_faults.sh [fault.elf [test.elf]]
#       default: $LSF_OUT_DIR (or tests/emu/build/) leansphincs-final-fault.elf, $LSF_OUT_DIR (or dist/) leansphincs-final-test.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
FAULT_ELF="$(realpath "${1:-${LSF_OUT_DIR:-$ROOT/tests/emu/build}/leansphincs-final-fault.elf}")"
ELF="$(realpath "${2:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-test.elf}")"
[ -f "$FAULT_ELF" ] || { echo "no $FAULT_ELF: run scripts/build.sh fault" >&2; exit 1; }
RUN="${FINAL_RUN_DIR:-$ENVDIR/run/faults-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin speculos_faults.json
T="$ROOT/tests/emu/speculos_faults.py"
J="$RUN/speculos_faults.json"
echo "fault build $(sha256sum "$FAULT_ELF" | cut -c1-16)...  test build $(sha256sum "$ELF" | cut -c1-16)...  run directory $RUN"
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
spec() {  # spec <log> <elf> "<nvram arguments>" <arguments of speculos_faults.py>: the REST API on a port of its own
    local log="$1" elf="$2" nv="$3"; shift 3
    local api; api="$(free_port)"
    LSF_API_PORT="$api" SPECULOS_ARGS="--api-port $api $nv" SPECULOS_LOG="$RUN/speculos-$log.log" \
        "$ROOT/scripts/speculos-rootless.sh" run "$elf" -- python -u "$T" --json "$J" "$@"
}
t0=$SECONDS
spec 0 "$FAULT_ELF" "--save-nvram" --phase 0
[ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
spec 1 "$FAULT_ELF" "--load-nvram --save-nvram" --phase 1
spec 2 "$FAULT_ELF" "--load-nvram --save-nvram" --phase 2
PYTHONPATH="$ROOT/tests/emu" "$ENVDIR/venv-speculos/bin/python" -u "$T" --damage "$RUN/main_nvram.bin" --json "$J"
spec 3 "$ELF" "--load-nvram" --phase 3
rm -f main_nvram.bin
spec 4 "$FAULT_ELF" "" --screen
if grep -qiE 'exception|segv|abort|crash|fault at' "$RUN"/speculos-*.log; then
    echo "FAIL: a Speculos log mentions a fault:"; grep -iE 'exception|segv|abort|crash|fault at' "$RUN"/speculos-*.log; exit 1
fi
echo "PASS  no exception, abort or crash in the Speculos logs"
echo "== ALL PASS (speculos_faults, $((SECONDS - t0)) s); record: $J"
