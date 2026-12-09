#!/usr/bin/env bash
# A store written by an older app given to this app (0.7.0: lean-sphincs commit 898685d, standard profile; header
# format version 3) under Speculos (tests/emu/speculos_oldstore.py). The older apps, each a TEST build taken
# from git (dist/leansphincs-final-test.elf of its commit, checked against the hash below and against that
# commit's dist/SHA256SUMS):
#     0.5.0   c1f3b4d3a8732ed27422fac784c407447a88fbf4   hypertree 22 + 6 + 6, header format version 1
#     0.6.0   9791ef5faec504247b701341411472309a43ff29   hypertree 16 + 6 + 6, header format version 2
# Each makes a key and a signature, and its NVM image (the old store, 52,736 bytes, padded with zeros to this
# app's NVM data) is then given to this TEST build and this DEVICE build: no key, no signature, no fault; key
# generation then works (begun, the emulator restarted, resumed). After a RESET the store is zero in every byte.
# Needs those commits in the git history: a full clone, not a source archive or a shallow clone.
#
#   tests/emu/speculos_oldstore.sh [test.elf [device.elf]]    # default: dist/leansphincs-final-{test,device}.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="$(realpath "${1:-$ROOT/dist/leansphincs-final-test.elf}")"
DEV_ELF="$(realpath "${2:-$ROOT/dist/leansphincs-final-device.elf}")"
STORE=88064      # LSF_STORE_BYTES of this app
NVM=88576        # its NVM data: the store and one page (src/main.c)
OLD_STORE=52736  # LSF_STORE_BYTES of app 0.5.0 and of app 0.6.0
TOP="${FINAL_RUN_DIR:-${LEDGER_POC_ENV:-$ROOT/env}/run/oldstore-$$}"
T="$ROOT/tests/emu/speculos_oldstore.py"
spec() {  # spec <log number> <elf> <speculos arguments> <phase>
    SPECULOS_ARGS="$3" SPECULOS_LOG="$RUN/speculos-$1.log" "$ROOT/scripts/speculos-rootless.sh" run "$2" -- python "$T" --phase "$4" --old "$VERSION" --old-vectors "$V"
}
old_app() {  # old_app <version> <commit> <sha256 of its dist/leansphincs-final-test.elf> <header format version>
    VERSION="$1"; local commit="$2" sha="$3" hdr="$4"
    git -C "$ROOT" cat-file -e "$commit^{commit}" 2>/dev/null || {
        echo "speculos_oldstore.sh: commit $commit (app $VERSION) is not in the git history of $ROOT: this check takes the $VERSION build from it and needs a full clone. NOT RUN." >&2; exit 2; }
    RUN="$TOP/$VERSION"
    mkdir -p "$RUN"
    cd "$RUN"
    rm -f main_nvram.bin main_nvram.bin.backup "nvram-$VERSION.bin"
    local old_elf="$RUN/leansphincs-final-test.elf"   # the name dist/SHA256SUMS of that commit has
    git -C "$ROOT" show "$commit:dist/leansphincs-final-test.elf" > "$old_elf"
    echo "$sha  leansphincs-final-test.elf" | sha256sum -c --quiet -
    git -C "$ROOT" show "$commit:dist/SHA256SUMS" | grep ' leansphincs-final-test.elf$' | sha256sum -c --quiet -
    V="$RUN/vectors-$VERSION.json"
    git -C "$ROOT" show "$commit:tests/signer/vectors.json" > "$V"
    echo "== app $VERSION: its test build $(sha256sum "$old_elf" | cut -c1-16)...  this test build $(sha256sum "$ELF" | cut -c1-16)...  this device build $(sha256sum "$DEV_ELF" | cut -c1-16)...  run directory $RUN"
    spec 1 "$old_elf" "--save-nvram" 1
    [ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
    # The old image, padded with zeros to this app's NVM data: the old store is at its start.
    python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read()
version, old_store, nvm = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
h = [b[o:o + 5] for o in (0, 512)]
magic = b"LSF1" + bytes([version])
ok = old_store <= len(b) <= nvm and all(x[:4] in (b"LSF1", bytes(4)) for x in h) and any(x == magic for x in h) and any(b[1024:old_store])
print(("PASS  " if ok else "FAIL  ") + "the old NVM image: %d bytes, header magic LSF1, format version %d; padded with zeros to %d bytes" % (len(b), version, nvm))
open(sys.argv[2], "wb").write(b + bytes(nvm - len(b)))
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin" "$hdr" "$OLD_STORE" "$NVM"
    cp "nvram-$VERSION.bin" main_nvram.bin
    spec 2 "$ELF" "--load-nvram --save-nvram" 2
    # The image after this app began a key generation (two headers at most, 4 pages of leaves): everything
    # else is still the old store, byte for byte: the app ran on the old image.
    python3 -I -c 'import sys
new, old = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
nvm, old_store = int(sys.argv[3]), int(sys.argv[4])
rest = slice(1024 + 4 * 512, old_store)       # after the two header pages and the 4 pages written
ok = (len(new) == nvm and b"LSF1\x03" in (new[:5], new[512:517]) and new[rest] == old[rest] and len(set(old[rest])) > 200
      and new[1024:1024 + 4 * 512] != old[1024:1024 + 4 * 512])
print(("PASS  " if ok else "FAIL  ") + "the image after the key generation began: a format-version-3 header, 4 pages of this key, and the old "
      "store untouched in its other %d bytes: the app ran on the old image" % (rest.stop - rest.start))
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin" "$NVM" "$OLD_STORE"
    spec 3 "$ELF" "--load-nvram --save-nvram" 3
    python3 -I -c 'import sys
new = open(sys.argv[1], "rb").read()
ok = len(new) == int(sys.argv[2]) and new[:5] == b"LSF1\x03" and new[512:517] == b"LSF1\x03"
print(("PASS  " if ok else "FAIL  ") + "the image after this app made its key: %d bytes, both header slots format version 3" % len(new))
sys.exit(0 if ok else 1)' main_nvram.bin "$NVM"
    spec 4 "$ELF" "--load-nvram" 4
    cp "nvram-$VERSION.bin" main_nvram.bin
    spec 5 "$DEV_ELF" "--load-nvram" 5
    cp "nvram-$VERSION.bin" main_nvram.bin
    spec 6 "$ELF" "--load-nvram --save-nvram" 6
    python3 -I -c 'import sys
b, old = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
store = int(sys.argv[3])
ok = len(b) >= store and not any(b[:store]) and any(old[:store])
print(("PASS  " if ok else "FAIL  ") + "after RESET every byte of the store (%d) is zero in the NVM image: nothing of the old store is left" % store)
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin" "$STORE"
    spec 7 "$ELF" "--load-nvram" 7
    if grep -qiE 'exception|fault|segv|abort|crash' "$RUN"/speculos-[2-7].log; then
        echo "FAIL: a Speculos log of this app on the $VERSION store mentions a fault:"; grep -iE 'exception|fault|segv|abort|crash' "$RUN"/speculos-[2-7].log; exit 1
    fi
    echo "PASS  no fault, exception or abort in the Speculos logs of this app on the $VERSION store"
    rm -f main_nvram.bin main_nvram.bin.backup
}
old_app 0.5.0 c1f3b4d3a8732ed27422fac784c407447a88fbf4 61f556cb19d83bf6a68ac454cb767b57057ce269322212adf7471bfd1827573c 1
old_app 0.6.0 9791ef5faec504247b701341411472309a43ff29 ad329dd67548afc0755d5993af5225002fba11f08fae9b9b3c2f60855234e676 2
echo "== ALL PASS (speculos_oldstore: stores of app 0.5.0 and of app 0.6.0)"
