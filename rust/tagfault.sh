#!/usr/bin/env bash
# The compact tag records of the pr90 store against injected faults (tests/tagfault.c), natively, in a test
# harness build with the fault injector; then the same test on an engine whose tag comparison always agrees,
# which must release a signature (exit status 3): the test bites.
set -euo pipefail
cd "$(dirname "$0")"
src=../ledger-app/src/crypto
mkdir -p .build/tagfault
flags=(-O2 -Wall -Wextra -Werror -DLSF_PR90=1 -DLSF_TEST_HARNESS=1 -DLSF_FAULT_HOOK=1 -DLSF_SEED_STORED=0 -DLSF_TEST_MODE=0 -I"$src" -I.)
gcc "${flags[@]}" tests/tagfault.c "$src/keccak.c" engine/lsf.c "$src/lsf_dev.c" -o .build/tagfault/test
.build/tagfault/test
python3 -I - "$src/lsf_dev.c" .build/tagfault/lsf_dev_mutant.c <<'PY'
import sys
s = open(sys.argv[1]).read()
a = "    return equal(ck, s, 8) ? LSF_TAG_VALID : LSF_ERR_FAULT;"
assert s.count(a) == 1, "the compact tag comparison moved: update tagfault.sh"
open(sys.argv[2], "w").write(s.replace(a, "    (void) ck; return LSF_TAG_VALID;"))
PY
gcc "${flags[@]}" -Wno-unused-but-set-variable -DTAG_MUTANT tests/tagfault.c "$src/keccak.c" engine/lsf.c .build/tagfault/lsf_dev_mutant.c -o .build/tagfault/mutant
status=0
.build/tagfault/mutant || status=$?
[[ $status == 3 ]] || { echo "FAIL: the engine without the tag comparison did not release a faulted signature"; exit 1; }
echo "PASS the engine without the tag comparison releases a faulted signature: the test above depends on it"
