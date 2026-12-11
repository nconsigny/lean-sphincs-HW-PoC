#!/usr/bin/env bash
# The compile commands of the app's default build carry none of the flags that Ledger forbids, and the switches of
# this app have their production values there (doc/DESIGN.md 3.1, 13.2; N1 R7).
#
#   scripts/check-default-flags.sh          locally: through scripts/in-rootfs-overlay.sh, in the pinned builder
#                                           image with the pinned SDK (.sdk, or $LSF_SDK_DIR: a copy of it)
#   scripts/check-default-flags.sh --here   inside a builder image (CI: .github/workflows/signer_tests.yml), with
#                                           its make and its $BOLOS_SDK
#
# Ledger's guidelines enforcer makes the same test (ledger-app-workflows, scripts/check_makefile.sh): a make
# --dry-run of the object of the first C file with a main( or app_main( that its grep finds, and a substring
# search in what make prints for each string of its config/forbidden-flags.json. In this repository that grep can
# find another program's main.c first (legacy-p99r/), so this script makes the test on this app's own entry point
# and on every compile command of the build:
#
#   - the files of ledger-app/ that git lists (git ls-files -co --exclude-standard: nothing ignored, no build
#     output) are copied to a temporary git repository (the work tree is not written), and make --dry-run
#     --always-make prints the commands of the default build, the build of a plain make with only BOLOS_SDK and TARGET set, as every workflow runs it;
#   - there must be a compile command for src/app_main.c and one for src/crypto/lsf_dev.c;
#   - no command of the build may contain DEBUG=1, DEBUG_OVER_USB=1, PRODUCTION_BUILD=0 or
#     DEBUG_OS_STACK_CONSUMPTION=1 (the list of ledger-app-workflows' config/forbidden-flags.json at c45b162; with
#     $LSF_WORKFLOWS_DIR set, that clone's list is read and its strings checked too);
#   - every compile command of a C file of the app has -DLSF_TEST_MODE=0, -DLSF_FAULT_HOOK=0, -DLSF_SEED_STORED=0,
#     -DLSF_PRECOMPUTE=1, -DAPPNAME="leanSPHINCS final" and no -DLSF_LIFETIME: the default build is the production
#     shape (ledger-app/Makefile, doc/DESIGN.md 3.4).
#
# Exit status 0 when every check passes, 1 otherwise. Nothing is built and nothing is loaded.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# copy_app <dir>: the files of ledger-app/ that git lists (and this script) into <dir>, made a git repository,
# since the SDK asks git for the top level of the app.
copy_app() {
    (cd "$ROOT" && git -c safe.directory="$ROOT" ls-files -z -co --exclude-standard -- ledger-app ledger_app.toml scripts/check-default-flags.sh) \
        | (cd "$ROOT" && xargs -0 cp --parents -t "$1")
    git -C "$1" init -q
}

if [ "${1:-}" != --here ]; then
    [ $# -eq 0 ] || { echo "usage: $0 [--here]" >&2; exit 2; }
    ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
    OVL="${LSF_OVERLAY:-$ENVDIR/full-app/overlay}"
    SDK="$(readlink -f "${LSF_SDK_DIR:-$ROOT/.sdk}")"
    [ -f "$SDK/Makefile.standard_app" ] || { echo "FAIL: no SDK at $SDK (scripts/build.sh fetches it)" >&2; exit 1; }
    COPY="$(mktemp -d)"
    trap 'rm -rf "$COPY"' EXIT
    copy_app "$COPY"
    rc=0
    "$ROOT/scripts/in-rootfs-overlay.sh" "$ENVDIR/builder" "$OVL" -b "$COPY:/app" -b "$SDK:/sdk" -w /app \
        -e BOLOS_SDK=/sdk -e PYTHONDONTWRITEBYTECODE=1 -e LSF_APP_COPY=/app ${LSF_WORKFLOWS_DIR:+-b "$LSF_WORKFLOWS_DIR:/workflows" -e LSF_WORKFLOWS_DIR=/workflows} \
        -- bash /app/scripts/check-default-flags.sh --here || rc=$?
    exit "$rc"
fi

[ -n "${BOLOS_SDK:-}" ] && [ -f "$BOLOS_SDK/Makefile.standard_app" ] || { echo "FAIL: BOLOS_SDK is not an SDK" >&2; exit 1; }
FORBIDDEN=("DEBUG=1" "DEBUG_OVER_USB=1" "PRODUCTION_BUILD=0" "DEBUG_OS_STACK_CONSUMPTION=1")
if [ -n "${LSF_WORKFLOWS_DIR:-}" ]; then
    mapfile -t more < <(python3 -I -c 'import json, sys
for f in json.load(open(sys.argv[1]))["forbidden"]["c"]: print(f)' "$LSF_WORKFLOWS_DIR/config/forbidden-flags.json")
    FORBIDDEN+=("${more[@]}")
fi
# (make prints the name as the SDK quotes it: -DAPPNAME=\""leanSPHINCS final"\"; the TEST build's ends in TEST"\")
WANT=("-DLSF_TEST_MODE=0" "-DLSF_FAULT_HOOK=0" "-DLSF_SEED_STORED=0" "-DLSF_PRECOMPUTE=1" '-DAPPNAME=\""leanSPHINCS final"\"')

if [ -n "${LSF_APP_COPY:-}" ]; then
    TMP="$LSF_APP_COPY"
else
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT
    copy_app "$TMP"
fi
OUT="$TMP/dry-run.txt"
make -C "$TMP/ledger-app" --dry-run --always-make BOLOS_SDK="$BOLOS_SDK" TARGET=nanos2 > "$OUT" 2>&1 || {
    echo "FAIL: make --dry-run of the default build failed:" >&2; tail -20 "$OUT" >&2; exit 1; }

fail=0
pass() { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
# verdict <count of offending lines> <message when 0> <message otherwise>
verdict() { if [ "$1" = 0 ]; then pass "$2"; else bad "$3"; fi; }
# The compile commands of the app's C files: the lines that compile a C file of the copy's ledger-app/src (make
# prints the source as an absolute path, last on the line).
mapfile -t CC_LINES < <(grep -E -- "^[^ ]+ -c .* $TMP/ledger-app/src/[^ ]+\.c\$" "$OUT" || true)
lines() { [ "${#CC_LINES[@]}" -eq 0 ] || printf '%s\n' "${CC_LINES[@]}"; }
for f in src/app_main.c src/crypto/lsf_dev.c; do
    if lines | grep -E -- " $TMP/ledger-app/$f\$" >/dev/null; then pass "a compile command for ledger-app/$f"
    else bad "no compile command for ledger-app/$f in the dry run"; fi
done
if [ "${#CC_LINES[@]}" -ge 10 ]; then pass "${#CC_LINES[@]} compile commands of the app's C files"
else bad "only ${#CC_LINES[@]} compile commands of the app's C files"; fi
for flag in "${FORBIDDEN[@]}"; do
    n="$(grep -cF -- "$flag" "$OUT" || true)"
    verdict "$n" "no command of the default build contains $flag" "$n lines of the dry run contain $flag"
done
for want in "${WANT[@]}"; do
    missing="$(lines | grep -cvF -- "$want" || true)"
    verdict "$missing" "every compile command of the app has $want" "$missing compile commands lack $want"
done
n="$(lines | grep -cF -- "-DLSF_LIFETIME" || true)"
verdict "$n" "no compile command sets LSF_LIFETIME (the scheme's 287,700)" "$n compile commands set LSF_LIFETIME"
echo "the compile command of src/app_main.c:"
lines | grep -E -- " $TMP/ledger-app/src/app_main\.c\$" | head -1 | tr ' ' '\n' | grep -E '^-D' | tr '\n' ' '
echo
if [ "$fail" = 0 ]; then echo "== ALL PASS (check-default-flags)"; else echo "== FAILED (check-default-flags)"; exit 1; fi
