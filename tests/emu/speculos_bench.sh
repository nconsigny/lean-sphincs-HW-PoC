#!/usr/bin/env bash
# The rehearsal of host/bench.py under Speculos (nothing here talks to a device): the TEST build (0.8.0) started with its
# REST API, then host/bench.py --speculos PORT --speculos-api API with every step, F4 included (the buttons the user
# would press are pressed through the emulator's REST API; the ticker runs at its own pace, 100 ms, as on a device).
# Under Speculos the app computes about 100 times faster than the device, so the times mean nothing; the counts do.
#
#   tests/emu/speculos_bench.sh [test.elf] [arguments of host/bench.py]
#       default: $LSF_OUT_DIR (or dist/) leansphincs-final-test.elf; --sigs 6 --again 3 --screen-sigs --approve-after 30
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
ELF="$(realpath "${1:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-test.elf}")"
shift || true
[ -f "$ELF" ] || { echo "speculos_bench.sh: no $ELF (scripts/build.sh)" >&2; exit 1; }
RUN="${FINAL_RUN_DIR:-$ENVDIR/run/bench-$$}"
mkdir -p "$RUN"
cd "$RUN"
rm -f main_nvram.bin
ARGS=("$@")
[ ${#ARGS[@]} -gt 0 ] || ARGS=(--sigs 6 --again 3 --screen-sigs --approve-after 30)
API="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
t0=$SECONDS
SPECULOS_ARGS="--api-port $API" SPECULOS_LOG="$RUN/speculos.log" "$ROOT/scripts/speculos-rootless.sh" run "$ELF" -- \
    sh -c 'exec python -u "$1/host/bench.py" --speculos "$SPECULOS_APDU_PORT" --speculos-api "$2" --out "$3/bench.json" "${@:4}"' \
    _ "$ROOT" "$API" "$RUN" "${ARGS[@]}"
echo "== ALL PASS (host/bench.py --speculos rehearsal, $((SECONDS - t0)) s); record: $RUN/bench.json"
