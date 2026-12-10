#!/usr/bin/env bash
# Builds the app (ledger-app, app 0.8.0: lean-sphincs commit 898685d, standard profile, with the fault
# countermeasures; doc/DESIGN.md 3.3, 3.4) into dist/, with Ledger's pinned builder image and SDK (the same pins
# as legacy-p99r/scripts/build-rootless.sh; this script fetches them on first use):
#
#   dist/leansphincs-final-test.{apdu,elf}     TEST build, "leanSPHINCS final TEST": host seeds, CLA 0xE1
#   dist/leansphincs-final-device.{apdu,elf}   the default build, "leanSPHINCS final": the production shape
#   dist/SHA256SUMS, dist/budget-*.txt, dist/BUILD-INFO.txt
#
#   scripts/build.sh fault       builds instead the emulator's fault-injection build (the TEST build plus the
#                                injector, APDU E1 0B, app name "leanSPHINCS final FAULT") into tests/emu/build/,
#                                for tests/emu/speculos_faults.sh
#   scripts/build.sh lifetime3   builds instead a TEST build with a lifetime of 3 signatures (LSF_LIFETIME=3)
#                                into tests/emu/build/, for tests/emu (emulator only)
#   Neither is ever put in dist/, and this script fails if a build of dist/ contains the fault injector
#   (g_lsf_fault), or if the default build contains the test commands (lsf_test_dispatch), lsf_dev_reset, or a
#   symbol with "u2f" in its name. It fails too if the symbols of a build cannot be read (the list must name
#   app_main), and if the SLIP-21 label in a build's install parameters is not its own: "LEANSPHINCS" for the
#   default build and for no other, "LEANSPHINCS-TEST" for the TEST, fault and lifetime3 builds.
#
#   LSF_OUT_DIR=<dir> scripts/build.sh [fault|lifetime3]   the same files into <dir> in place of dist/ or
#                                tests/emu/build/ (dist/ keeps the builds it has; every work before the release
#                                builds this way).
# Every command inside the image runs through scripts/in-rootfs-overlay.sh with the writable layer
# env/full-app/overlay (LSF_OVERLAY selects another; scripts/setup-overlay.sh adds the tools of the checks to it):
# the shared image is never written.
#
# NOT approved for loading: scripts/load.sh loads a build only once its hashes are listed in
# scripts/APPROVED-SHA256, which the user fills after review (legacy-p99r/SAFETY.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
IMAGE_REPO="ledgerhq/ledger-app-builder/ledger-app-builder-lite"
IMAGE_DIGEST="sha256:442b6fa0407e243333a1be723f6d817c775ac78db198b56f63b833acf0930160"
SDK_COMMIT="d56084c98523794c7920ca5c5b55a703381ba680"  # ledger-secure-sdk, branch API_LEVEL_26
SDK_DIR="$ROOT/.sdk"
APP="$ROOT/ledger-app"
OUT="${LSF_OUT_DIR:-$ROOT/dist}"
OVL="${LSF_OVERLAY:-$ENVDIR/full-app/overlay}"
BIN="$APP/build/nanos2/bin"

"$ROOT/scripts/oci-pull.sh" "$IMAGE_REPO" "$IMAGE_DIGEST" "$ENVDIR/builder"
if [ "$(git -C "$SDK_DIR" rev-parse HEAD 2>/dev/null)" != "$SDK_COMMIT" ]; then
    rm -rf "$SDK_DIR"
    git init -q "$SDK_DIR"
    git -C "$SDK_DIR" fetch -q --depth 1 https://github.com/LedgerHQ/ledger-secure-sdk.git "$SDK_COMMIT"
    git -C "$SDK_DIR" checkout -q FETCH_HEAD
fi
# One build of the app: build_one [VAR=value ...] (make variables), into $BIN.
build_one() {
    rm -rf "$APP/glyphs" && mkdir -p "$APP/glyphs"
    "$ROOT/scripts/in-rootfs-overlay.sh" "$ENVDIR/builder" "$OVL" -b "$ROOT:/work" -b "$(readlink -f "$SDK_DIR"):/sdk" -w /work/ledger-app \
        -e BOLOS_SDK=/sdk -e TARGET=nanos2 -e PYTHONDONTWRITEBYTECODE=1 -- \
        bash -c "set -o pipefail; make APP_DIR=/work clean >/dev/null 2>&1 && make APP_DIR=/work -j $* 2>&1 | grep -v 'No names found'"
}
# The symbols of the ELF just built ($BIN/app.elf), one name a line (llvm-nm of the image: no file names).
symbols() {
    "$ROOT/scripts/in-rootfs-overlay.sh" "$ENVDIR/builder" "$OVL" -b "$ROOT:/work" -w /work/ledger-app -- \
        llvm-nm --format=just-symbols build/nanos2/bin/app.elf
}
# read_symbols: the symbols of the ELF just built, into SYMS. The checks below must not pass because the list
# could not be read: the build fails if llvm-nm fails, or if the list does not name app_main, which every build has.
SYMS=""
read_symbols() {
    SYMS="$(symbols)" || { echo "FAIL: the symbols of the ELF cannot be read" >&2; exit 1; }
    grep -qx app_main <<< "$SYMS" || { echo "FAIL: the symbol list of the ELF does not name app_main" >&2; exit 1; }
}
# fail_if_symbol <what> <grep -E pattern> [-i]: the ELF just built must have no symbol that matches (read_symbols first).
fail_if_symbol() {
    local hits
    [ -n "$SYMS" ] || { echo "FAIL: $1: no symbol list" >&2; exit 1; }
    hits="$(grep -E ${3:-} -- "$2" <<< "$SYMS" || true)"
    if [ -n "$hits" ]; then
        echo "FAIL: $1: $(echo "$hits" | tr '\n' ' ')" >&2; exit 1
    fi
}
# require_label <label>: the install parameters of the ELF just built must declare the curve mask of SLIP-21 alone
# (0x08) and one SLIP-21 path, 0x00 || <label>, as doc/DESIGN.md 3.4 has it for this build: the tag 4 of the object
# install_parameters is 08 | 0x80 + path length | 00 <label> | 00 (the SDK's last, empty entry). So no build but the
# default one can hold the right to derive the real key's node, whatever its make command line was.
require_label() {
    python3 -I - "$BIN/app.elf" "$1" <<'PY' || { echo "FAIL: the SLIP-21 label of the ELF is not \"$1\"" >&2; exit 1; }
import struct, sys
data = open(sys.argv[1], "rb").read()
label = sys.argv[2].encode()
assert data[:4] == b"\x7fELF" and data[4] == 1 and data[5] == 1, "not a 32-bit little-endian ELF"
shoff, = struct.unpack_from("<I", data, 0x20)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
def name(table, offset):
    start = table[4] + offset
    return data[start:data.index(b"\0", start)].decode()
by_name = {name(sections[shstrndx], s[0]): s for s in sections}
symtab, strtab = by_name[".symtab"], by_name[".strtab"]
found = None
for i in range(symtab[5] // 16):
    n, value, size, _info, _other, shndx = struct.unpack_from("<IIIBBH", data, symtab[4] + 16 * i)
    if name(strtab, n) == "install_parameters":
        home = sections[shndx]
        found = data[home[4] + value - home[3]:home[4] + value - home[3] + size]
assert found, "no install_parameters object"
tags, at = {}, 0
while at + 2 <= len(found):
    tag, length = found[at], found[at + 1]
    tags[tag] = found[at + 2:at + 2 + length]
    at += 2 + length
want = bytes([0x08, 0x80 | (1 + len(label)), 0x00]) + label + b"\x00"
got = tags.get(4)
if got != want:
    sys.exit("install parameters, tag 4: %s, wanted %s" % (got.hex() if got is not None else None, want.hex()))
PY
}

if [ "${1:-}" = fault ] || [ "${1:-}" = lifetime3 ]; then
    FOUT="${LSF_OUT_DIR:-$ROOT/tests/emu/build}"
    mkdir -p "$FOUT"
    if [ "$1" = fault ]; then
        build_one LSF_TEST_MODE=1 LSF_FAULT_HOOK=1
        read_symbols
        grep -qx g_lsf_fault <<< "$SYMS" || { echo "the fault build has no injector?" >&2; exit 1; }
    else
        build_one LSF_TEST_MODE=1 LSF_LIFETIME=3
        read_symbols
        fail_if_symbol "the lifetime3 build contains the fault injector" '^g_lsf_fault$'
    fi
    require_label "LEANSPHINCS-TEST"
    cp "$BIN/app.elf" "$FOUT/leansphincs-final-$1.elf"
    echo "$1 build (emulator only, not for a device): $FOUT/leansphincs-final-$1.elf"
    echo "ledger-app/build now holds that build: run scripts/build.sh again before anything reads it."
    exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [fault|lifetime3]" >&2; exit 2; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
# The budget files name the ELF relative to the repository, or by the output directory's own name when
# it is outside the repository, so that they do not depend on the machine.
case "$OUT/" in "$ROOT"/*) BDIR="$ROOT" OUTREL="${OUT#"$ROOT"/}" ;; *) BDIR="$(dirname "$OUT")" OUTREL="$(basename "$OUT")" ;; esac
# (only the two builds of this run: with LSF_OUT_DIR the directory may also hold the fault and lifetime3 builds)
rm -f "$OUT"/leansphincs-final-{test,device}.{apdu,elf} "$OUT"/budget-*.txt
for mode in test device; do   # device last
    if [ "$mode" = test ]; then build_one LSF_TEST_MODE=1; else build_one; fi
    name="leansphincs-final-$mode"
    # The fault injector of the countermeasure tests must not be in a build of dist/; the default build has no
    # test command, no reset of the store and no U2F (doc/DESIGN.md 3.4, 4.5). The real SLIP-21 label is the
    # default build's alone.
    read_symbols
    fail_if_symbol "$name contains the test fault injector" '^g_lsf_fault$'
    if [ "$mode" = device ]; then
        fail_if_symbol "$name contains the test commands" '^lsf_test_dispatch$'
        fail_if_symbol "$name contains lsf_dev_reset" '^lsf_dev_reset$'
        fail_if_symbol "$name contains a U2F symbol" 'u2f' -i
        require_label "LEANSPHINCS"
    else
        grep -qx lsf_test_dispatch <<< "$SYMS" || { echo "FAIL: $name has no test commands?" >&2; exit 1; }
        require_label "LEANSPHINCS-TEST"
    fi
    cp "$BIN/app.elf" "$OUT/$name.elf"
    cp "$BIN/app.apdu" "$OUT/$name.apdu"
    if [ -x "$ENVDIR/venv/bin/python" ]; then
        # Relative paths, so that the budget files do not depend on where the repository is.
        (cd "$ROOT" && { (cd "$BDIR" && "$ENVDIR/venv/bin/python" "$ROOT/scripts/elf-budget.py" "$OUTREL/$name.elf")
          "$ENVDIR/venv/bin/python" scripts/stack-estimate.py ledger-app; }) > "$OUT/budget-$mode.txt" 2>&1 || true
    fi
done
{ echo "app version $(sed -n 's/^APPVERSION_[MNP] = //p' "$APP/Makefile" | paste -sd.), built by scripts/build.sh"
  echo "leanSphincs as lean-sphincs commit 898685d defines it, standard users' profile (hypertree 18 + 5 + 5, the first 2^10 top leaves kept; FORS 16 x 10; signature 5,646 bytes), KECCAK_PERM=2"
  echo "lifetime limit 287,700 signatures: the limit lean-sphincs proves for this profile (its scripts/scheme.py, LIMITS); NVM of 89,088 bytes: the store of 88,064 bytes (header format version 4; a header of apps 0.5.0 to 0.7.0 is no key, and its page is zeroed), the settings record, a guard page"
  echo "fault countermeasures (src/crypto/lsf_dev.h): top tags, double middle, double bottom, double FORS, counter re-check, the randomizer walk run twice: all on (0x3F); a signature is released only after the user's approval (lsf_dev_sign_approve) and is counted; no fault injector"
  echo "leansphincs-final-device: the default build; the key's seed from the recovery phrase (the SLIP-21 node of LEANSPHINCS, then one Keccak-256: doc/DESIGN.md 8.3), never stored; load parameters: curve slip21, SLIP-21 label LEANSPHINCS, no U2F; no test command, no host seed; the commands of CLA 0xE0 (doc/APDU.md): a signature is computed in slices while its review is on screen"
  echo "leansphincs-final-test: TEST build (CLA 0xE1: host seeds, headless self-approved signing, statistics, the scheduler's statistics E1 0C and slice budgets E1 0D, the derivation probe E1 0E); load parameters: curve slip21, SLIP-21 label LEANSPHINCS-TEST; NOT for a real key"
  echo "NOT approved for loading until listed in scripts/APPROVED-SHA256 (scripts/load.sh); see legacy-p99r/SAFETY.md."; } > "$OUT/BUILD-INFO.txt"
(cd "$OUT" && sha256sum leansphincs-final-test.apdu leansphincs-final-test.elf \
    leansphincs-final-device.apdu leansphincs-final-device.elf > SHA256SUMS && cat SHA256SUMS)
