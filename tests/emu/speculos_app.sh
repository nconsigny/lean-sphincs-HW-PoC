#!/usr/bin/env bash
# The app (0.8.0: lean-sphincs commit 898685d, standard profile) under Speculos (tests/emu/speculos_app.py; doc/DESIGN.md
# 12.4): the TEST build over three emulator runs that share one NVM image (key generation interrupted by a restart, which
# loses the page in progress; the key and the counter surviving a restart), a fourth after the image's READY header is
# damaged (the key generation resumed: the same key with its counter and its tags), the default build on that image (key
# refused, no test command), then the default build alone through its screen (the key of Speculos' recovery phrase,
# signatures = the reference's), then the TEST build alone (a signature of 4 computing APDUs; the vector long_walk,
# whose walk is longer than one run), then the lifetime3 build (three signatures, then SW_LIFETIME before any screen).
# Every signature and key is compared with tests/signer/ref.py or the vectors, every permutation count with the cost of
# doc/DESIGN.md 6.4 and 8.1 and with the native signer (tests/signer/lsf_cli.c, built here with the host's gcc).
#
#   tests/emu/speculos_app.sh [test.elf [default.elf [lifetime3.elf]]]
#       default: $LSF_OUT_DIR (or dist/) leansphincs-final-{test,device}.elf, and $LSF_OUT_DIR (or tests/emu/build/)
#       leansphincs-final-lifetime3.elf (scripts/build.sh; scripts/build.sh lifetime3)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
ELF="$(realpath "${1:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-test.elf}")"
DEV_ELF="$(realpath "${2:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-device.elf}")"
LT3_ELF="$(realpath "${3:-${LSF_OUT_DIR:-$ROOT/tests/emu/build}/leansphincs-final-lifetime3.elf}")"
for f in "$ELF" "$DEV_ELF" "$LT3_ELF"; do [ -f "$f" ] || { echo "speculos_app.sh: no $f (scripts/build.sh; scripts/build.sh lifetime3)" >&2; exit 1; }; done
RUN="${FINAL_RUN_DIR:-$ENVDIR/run/final-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin speculos_app.json
T="$ROOT/tests/emu/speculos_app.py"
J="$RUN/speculos_app.json"
gcc -O2 -DLSF_TEST_HARNESS=1 -DLSF_STATS=1 -I "$ROOT/ledger-app/src/crypto" "$ROOT/tests/signer/lsf_cli.c" \
    "$ROOT"/ledger-app/src/crypto/{lsf,lsf_dev,keccak}.c -o "$RUN/lsf_cli"
export LSF_CLI="$RUN/lsf_cli"
echo "test $(sha256sum "$ELF" | cut -c1-16)...  default $(sha256sum "$DEV_ELF" | cut -c1-16)...  lifetime3 $(sha256sum "$LT3_ELF" | cut -c1-16)...  run directory $RUN"
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
spec() {  # spec <log> <elf> "<nvram arguments>" <arguments of speculos_app.py>: the REST API on a port of its own
    local log="$1" elf="$2" nv="$3"; shift 3
    local api; api="$(free_port)"
    LSF_API_PORT="$api" SPECULOS_ARGS="--api-port $api $nv" SPECULOS_LOG="$RUN/speculos-$log.log" \
        "$ROOT/scripts/speculos-rootless.sh" run "$elf" -- python -u "$T" --json "$J" "$@"
}
t0=$SECONDS
spec 1 "$ELF" "--save-nvram" --phase 1
[ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
spec 2 "$ELF" "--load-nvram --save-nvram" --phase 2
spec 3 "$ELF" "--load-nvram --save-nvram" --phase 3
PYTHONPATH="$ROOT/tests/emu" "$ENVDIR/venv-speculos/bin/python" -u "$T" --damage-header "$RUN/main_nvram.bin"
spec 3b "$ELF" "--load-nvram --save-nvram" --phase 5
spec 4 "$DEV_ELF" "--load-nvram" --phase 4
rm -f main_nvram.bin
spec 5 "$DEV_ELF" "" --device
spec 6 "$ELF" "" --phase 6
spec 7 "$LT3_ELF" "" --lifetime3
if grep -qiE 'exception|segv|abort|crash|fault at' "$RUN"/speculos-*.log; then
    echo "FAIL: a Speculos log mentions a fault:"; grep -iE 'exception|segv|abort|crash|fault at' "$RUN"/speculos-*.log; exit 1
fi
echo "PASS  no exception, abort or crash in the Speculos logs"
echo "== ALL PASS (speculos_app, $((SECONDS - t0)) s); record: $J"
