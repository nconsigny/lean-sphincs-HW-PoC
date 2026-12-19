#!/usr/bin/env bash
# Power loss at every store write and damage to every page, natively, for the two profiles (tests/powerloss.c).
# About 15 minutes on 16 cores. Logs in out/powerloss/.
set -euo pipefail
cd "$(dirname "$0")"
src=../ledger-app/src/crypto
mkdir -p .build out/powerloss
for profile in stand pr90; do
  opts=(); scheme="$src"
  if [[ $profile == pr90 ]]; then opts=(-DLSF_PR90=1); scheme=engine; fi
  gcc -O2 -Wall -Wextra -Werror -DLSF_SLIP10=1 -DLSF_SEED_STORED=0 -DLSF_TEST_MODE=0 -DLSF_FAULT_HOOK=0 \
      "${opts[@]}" -I"$src" -I. tests/powerloss.c "$src/keccak.c" "$scheme/lsf.c" "$src/lsf_dev.c" \
      -o ".build/powerloss-$profile"
done
jobs=()
for profile in ${PROFILES:-stand pr90}; do
  jobs+=("$profile damage 0")
  for mode in 0 1 2 3 4 5 6; do jobs+=("$profile keygen $mode" "$profile sign $mode"); done
done
printf '%s\n' "${jobs[@]}" | xargs -P "${JOBS:-16}" -L 1 bash -c \
  '.build/powerloss-$0 $1 $2 >out/powerloss/$0-$1-$2.log 2>&1 || echo "FAILED $0 $1 $2"'
fail=0
for j in "${jobs[@]}"; do
  set -- $j
  tail -n 1 "out/powerloss/$1-$2-$3.log" | grep -q '^PASS' || { echo "FAIL $j"; tail -n 3 "out/powerloss/$1-$2-$3.log"; fail=1; }
done
# The summary lines of every run, then the cuts that ended in a refused store (none is expected).
{ grep -h -v '^  ' out/powerloss/*.log | grep -v '^PASS' | sort | uniq -c | sort -rn | head -80; } || true
{ grep -h '^  refused' out/powerloss/*.log | sed 's/write [0-9]* of/write N of/; s/signature [0-9]*/signature N/' | sort | uniq -c; } || true
exit $fail
