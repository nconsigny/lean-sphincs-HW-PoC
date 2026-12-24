#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
profile="${1:?app or app-144}"
export DEVICE=${DEVICE:-nanosplus}
case "$DEVICE" in
  nanosplus) suffix=; model=nanosp ;;
  nanox|stax|flex) suffix="-$DEVICE"; model=$DEVICE ;;
  *) exit 2 ;;
esac
elf="$PWD/out/leansphincs${profile#app}$suffix.elf"
api=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export SPECULOS_LOG="$PWD/out/speculos-$profile$suffix-${2:-default}${TEST_SCRIPT:+-fuzz}.log"
case "${2:-default}" in
  default) unset TEST_BIP39 ;;
  second) export TEST_BIP39=c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8; SPEC_EXTRA="--seed hex:$TEST_BIP39" ;;
  *) exit 2 ;;
esac
export LEDGER_POC_ENV="$(realpath ../env)" SPECULOS_ARGS="--model $model --api-port $api ${SPEC_EXTRA:-}" DRV_API_PORT="$api"
../scripts/speculos-rootless.sh run "$elf" -- timeout ${TEST_TIMEOUT:-300} python -B -u "$PWD/tests/${TEST_SCRIPT:-review.py}" "$profile"
