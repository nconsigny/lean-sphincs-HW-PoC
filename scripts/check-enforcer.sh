#!/usr/bin/env bash
# Ledger's guidelines enforcer, run locally on this repository (doc/DESIGN.md 13.2; N1 R1 to R13): the scripts of
# ledger-app-workflows (scripts/check_all.sh and the scripts it calls), each check on its own, in the pinned
# builder image through scripts/in-rootfs-overlay.sh. Nothing is loaded on a device, the work tree is not written.
#
#   scripts/check-enforcer.sh
#
# Environment:
#   LSF_WORKFLOWS_DIR     a clone of LedgerHQ/ledger-app-workflows (its scripts write __pycache__ next to themselves
#                         unless PYTHONDONTWRITEBYTECODE is set, which this script sets). Default: a clone into the
#                         scratch directory (network), checked out at $LSF_WORKFLOWS_REF (default c45b162, the
#                         revision doc/DESIGN.md read). The tag v1 that the workflow files call moves: at 9c9caf6
#                         (2026-12-10) its scripts call ledger-manifest --get-build-system, which ledgered 0.20.0 of
#                         scripts/setup-overlay.sh does not have (0.23.0 has it); this script stops with a message then
#   LSF_APP_DATABASE_DIR  a clone of LedgerHQ/ledger-app-database. Default: a shallow clone into the scratch
#                         directory (network). It is only read
#   LSF_CHECK_DIR         the scratch directory (default: a new temporary directory, removed at the end)
#   LSF_OVERLAY           the writable layer of scripts/in-rootfs-overlay.sh (default env/full-app/overlay;
#                         scripts/setup-overlay.sh puts ImageMagick and ledgered 0.20.0 in it, which the checks need)
#   LSF_CHANGELOG_BASE    the commit the changelog check compares HEAD with (default: git merge-base HEAD main,
#                         what a pull request into main would be compared with)
#
# What it does:
#   1. copies the files that git ls-files -co --exclude-standard lists to <scratch>/app, so that the ignored links
#      env, .sdk and .venv are not followed (the makefile check runs grep -R on the whole repository), and makes
#      the copy a git repository whose remote origin is a made-up URL that nothing contacts (check_all.sh reads
#      the repository's name from it);
#   2. builds the copy with a plain make -j in ledger-app/, with only BOLOS_SDK set (the image's SDK for the Nano S
#      Plus, which this script checks is the commit scripts/build.sh pins), as the enforcer's build job does;
#   3. runs check_all.sh -c <check> for manifest (with ledger-manifest --check first), icons, makefile, readme and
#      scan, for the Nano S Plus, and the scan of the TEST build as well (the SDK's scan-build target with
#      LSF_TEST_MODE=1, ENABLE_SDK_WERROR=1: not an enforcer check); app_load_params twice: against the database as it is (it must FAIL, and only
#      with "Missing 'leansphincs' definition": Ledger has no record of this app, the expected state) and against
#      a copy of the database with the record of doc/DESIGN.md 13.2 added (it must pass); the changelog check
#      (check_changelog.sh, git only) on this repository between LSF_CHANGELOG_BASE and HEAD.
#
# Exit status 0 when every check has its expected result, 1 otherwise. A table of the results is printed last.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
OVL="${LSF_OVERLAY:-$ENVDIR/full-app/overlay}"
SDK_COMMIT="d56084c98523794c7920ca5c5b55a703381ba680"   # scripts/build.sh's pin, tag v26.6.4
VARIANT="leansphincs"
# The record to propose to LedgerHQ/ledger-app-database (doc/DESIGN.md 13.2).
RECORD='{"appName": "leanSPHINCS final", "appFlags": {"nanos2": "0x000"}, "curve": ["slip21"], "path": [null], "path_slip21": "LEANSPHINCS"}'

[ -f "$OVL/.setup-complete" ] || { echo "FAIL: $OVL is not set up: run scripts/setup-overlay.sh (LSF_OVERLAY=$OVL)" >&2; exit 1; }
if [ -n "${LSF_CHECK_DIR:-}" ]; then
    W="$LSF_CHECK_DIR"; mkdir -p "$W"; W="$(cd "$W" && pwd)"
else
    W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
fi
for d in app manifests db-with-record logs; do
    [ ! -e "$W/$d" ] || { echo "FAIL: $W/$d exists: give an empty LSF_CHECK_DIR" >&2; exit 1; }
done
if [ -z "${LSF_WORKFLOWS_DIR:-}" ]; then
    LSF_WORKFLOWS_DIR="$W/ledger-app-workflows"
    git clone -q https://github.com/LedgerHQ/ledger-app-workflows.git "$LSF_WORKFLOWS_DIR"
    git -C "$LSF_WORKFLOWS_DIR" checkout -q "${LSF_WORKFLOWS_REF:-c45b162}"
fi
if [ -z "${LSF_APP_DATABASE_DIR:-}" ]; then
    LSF_APP_DATABASE_DIR="$W/ledger-app-database"
    git clone -q --depth 1 https://github.com/LedgerHQ/ledger-app-database.git "$LSF_APP_DATABASE_DIR"
fi
WF="$(cd "$LSF_WORKFLOWS_DIR" && pwd)"; DB="$(cd "$LSF_APP_DATABASE_DIR" && pwd)"
[ -x "$WF/scripts/check_all.sh" ] || { echo "FAIL: no scripts/check_all.sh in $WF" >&2; exit 1; }
[ -f "$DB/app-load-params-db.json" ] || { echo "FAIL: no app-load-params-db.json in $DB" >&2; exit 1; }
mkdir -p "$W/app" "$W/manifests" "$W/db-with-record" "$W/logs"

# 1. The copy.
(cd "$ROOT" && git ls-files -z -co --exclude-standard) | (cd "$ROOT" && xargs -0 cp -P --parents -t "$W/app")
git -C "$W/app" init -q
git -C "$W/app" remote add origin https://example.invalid/leansphincs-ledger-app.git
# The database with this app's record added (the database itself is not written).
cp -a "$DB/." "$W/db-with-record/"
python3 -I - "$W/db-with-record/app-load-params-db.json" "$VARIANT" "$RECORD" <<'PY'
import json, sys
path, variant, record = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
db = json.load(open(path))
assert variant not in db, "the database already has a record named %s: compare it with doc/DESIGN.md 13.2" % variant
db[variant] = record
json.dump(db, open(path, "w"), indent=2, sort_keys=True)
PY

# in_image <command...>: a command in the builder image, the copy at /app, the clones at /workflows and /db.
in_image() {
    "$ROOT/scripts/in-rootfs-overlay.sh" "$ENVDIR/builder" "$OVL" -b "$W/app:/app" -b "$WF:/workflows" \
        -b "$DB:/db" -b "$W/db-with-record:/db2" -b "$W/manifests:/manifests" -w /app \
        -e PYTHONDONTWRITEBYTECODE=1 -e TERM=dumb -- "$@"
}

# 2. The plain build.
echo "== the build: make -j in ledger-app/ of the copy, BOLOS_SDK=\$NANOSP_SDK"
# shellcheck disable=SC2016  # expanded inside the image
in_image bash -c 'set -e
    sdk="$NANOSP_SDK"; got="$(git -c safe.directory="$sdk" -C "$sdk" rev-parse HEAD)"
    echo "the image SDK for the Nano S Plus: $sdk at $got"
    [ "$got" = "'"$SDK_COMMIT"'" ] || { echo "FAIL: not the pinned SDK '"$SDK_COMMIT"'"; exit 1; }
    make -C ledger-app -j BOLOS_SDK="$sdk"' > "$W/logs/build.log" 2>&1 || {
    tail -30 "$W/logs/build.log"; echo "FAIL: the plain build of the copy failed ($W/logs/build.log)"; exit 1; }
grep -E 'image SDK' "$W/logs/build.log"
if grep -qF -- '--get-build-system' "$WF"/scripts/*.sh && ! in_image ledger-manifest --help | grep -qF -- '--get-build-system'; then
    echo "FAIL: the workflows at $WF call ledger-manifest --get-build-system, which the overlay's ledgered lacks:"
    echo "      use a clone at c45b162 (LSF_WORKFLOWS_DIR), or a layer with a newer ledgered (LSF_OVERLAY)"; exit 1
fi
[ -f "$W/app/ledger-app/build/nanos2/bin/app.elf" ] || { echo "FAIL: no build/nanos2/bin/app.elf after the build"; exit 1; }

# 3. The checks.
declare -A RESULT
run_check() {  # run_check <name> <command...>: its log in logs/<name>.log, its exit status in RESULT
    local name="$1" rc=0; shift
    echo "== $name"
    in_image "$@" > "$W/logs/$name.log" 2>&1 || rc=$?
    RESULT[$name]=$rc
    grep -aE 'ERROR|\[ERROR\]|error:|FAIL|Successful|Fail with|No bugs found|bug[s]? found|compliant|passed' "$W/logs/$name.log" \
        | sed 's/\x1b\[[0-9;]*m//g' | head -12 || true
    echo "   exit status $rc"
}
CA=(/workflows/scripts/check_all.sh -a /app -b ledger-app)
run_check manifest-file ledger-manifest -v --check . ledger_app.toml
run_check manifest "${CA[@]}" -c manifest -t nanosp -m /manifests/manifest_nanosp.json
run_check icons "${CA[@]}" -c icons -t nanosp -m /manifests
run_check makefile "${CA[@]}" -c makefile -t nanosp -m /manifests -w /workflows
run_check readme "${CA[@]}" -c readme
run_check scan "${CA[@]}" -c scan -t nanosp
# Not an enforcer check: the same analysis of the TEST build (doc/DESIGN.md 13.2 asks it of both builds of dist/).
# shellcheck disable=SC2016  # expanded inside the image
run_check scan-test-build bash -c 'make -C ledger-app -j -s --no-print-directory BOLOS_SDK="$NANOSP_SDK" ENABLE_SDK_WERROR=1 LSF_TEST_MODE=1 scan-build'
run_check app_load_params "${CA[@]}" -c app_load_params -m /manifests -d /db
run_check app_load_params-with-record "${CA[@]}" -c app_load_params -m /manifests -d /db2
# The changelog check: git only, on this repository (the copy has no history).
BASE="${LSF_CHANGELOG_BASE:-$(git -C "$ROOT" merge-base HEAD main)}"
echo "== changelog (base $BASE, head HEAD)"
: > "$W/logs/changelog.out"
GITHUB_OUTPUT="$W/logs/changelog.out" bash "$WF/scripts/check_changelog.sh" "$ROOT" "$BASE" HEAD > "$W/logs/changelog.log" 2>&1 \
    && RESULT[changelog]=0 || RESULT[changelog]=$?
sed 's/\x1b\[[0-9;]*m//g' "$W/logs/changelog.log" | head -4
VERDICT="$(sed -n 's/^verdict=//p' "$W/logs/changelog.out")"
echo "   verdict: ${VERDICT:-none}"

# The verdicts.
fail=0
row() { printf '| %-28s | %-6s | %s\n' "$1" "$2" "$3"; }
echo
row "check" "result" "expected"
for c in manifest-file manifest icons makefile readme scan scan-test-build; do
    if [ "${RESULT[$c]}" = 0 ]; then row "$c" PASS "pass"; else row "$c" FAIL "pass (exit ${RESULT[$c]}, $W/logs/$c.log)"; fail=1; fi
done
if [ "${RESULT[changelog]}" = 0 ] && [ "$VERDICT" = ok ]; then row changelog PASS "pass: CHANGELOG changed since $BASE"
else row changelog FAIL "verdict ${VERDICT:-none}, exit ${RESULT[changelog]}"; fail=1; fi
alp="$(sed 's/\x1b\[[0-9;]*m//g' "$W/logs/app_load_params.log")"
errors="$(grep -c '\[ERROR\]' <<< "$alp" || true)"
if [ "${RESULT[app_load_params]}" != 0 ] && [ "$errors" = 1 ] && grep -qF "Missing '$VARIANT' definition" <<< "$alp"; then
    row app_load_params "FAIL" "fail, for the missing record only (expected: Ledger has no record of this app)"
else
    row app_load_params "WRONG" "should fail with only \"Missing '$VARIANT' definition\" (exit ${RESULT[app_load_params]}, $errors errors)"; fail=1
fi
if [ "${RESULT[app_load_params-with-record]}" = 0 ]; then row app_load_params-with-record PASS "pass (the record of doc/DESIGN.md 13.2 added to a copy)"
else row app_load_params-with-record FAIL "pass (exit ${RESULT[app_load_params-with-record]})"; fail=1; fi
echo
echo "workflows: $(git -C "$WF" log -1 --format='%h %cs' 2>/dev/null || echo '?'); database: $(git -C "$DB" log -1 --format='%h %cs' 2>/dev/null || echo '?'); logs: $W/logs"
if [ "$fail" = 0 ]; then echo "== ALL AS EXPECTED (check-enforcer)"; else echo "== FAILED (check-enforcer)"; exit 1; fi
