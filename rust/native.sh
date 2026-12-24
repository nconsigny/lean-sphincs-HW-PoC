#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cargo test --locked --manifest-path requests/Cargo.toml
src=engine
mkdir -p .build
for profile in app-144 app; do
  scheme="$src/scheme${profile#app}"
  gcc -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
      -DLSF_SLIP10=1 -DLSF_SEED_STORED=0 -DLSF_TEST_MODE=0 -DLSF_FAULT_HOOK=0 -I"$src" -I"$scheme" \
      tests/store.c "$src/keccak.c" "$scheme/lsf.c" "$src/lsf_dev.c" -o ".build/test-$profile"
  ".build/test-$profile"
done
./tagfault.sh
