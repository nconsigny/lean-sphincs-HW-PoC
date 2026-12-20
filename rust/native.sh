#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cargo test --locked --manifest-path lsf-shell/Cargo.toml
src=../ledger-app/src/crypto
mkdir -p .build
for profile in stand pr90;do
  opts=()
  scheme="$src"
  if [[ "$profile" = pr90 ]];then opts=(-DLSF_PR90=1);scheme=engine;fi
  gcc -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
      -DLSF_SLIP10=1 -DLSF_SEED_STORED=0 -DLSF_TEST_MODE=0 -DLSF_FAULT_HOOK=0 "${opts[@]}" -I"$src" -I. \
      tests/store.c "$src/keccak.c" "$scheme/lsf.c" "$src/lsf_dev.c" -o ".build/test-$profile"
  ".build/test-$profile"
done
./tagfault.sh
