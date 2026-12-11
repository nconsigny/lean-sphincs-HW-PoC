#!/usr/bin/env bash
# A store written by an older app given to this app (0.8.0: lean-sphincs commit 898685d, standard profile; header format
# version 4) under Speculos (tests/emu/speculos_oldstore.py; doc/DESIGN.md 10.3, 12.4). The older apps, each a TEST build
# taken from git (dist/leansphincs-final-test.elf of its commit, checked against the hash below and against that commit's
# dist/SHA256SUMS):
#     0.5.0   c1f3b4d3a8732ed27422fac784c407447a88fbf4   hypertree 22 + 6 + 6, header format version 1, store 52,736 bytes
#     0.6.0   9791ef5faec504247b701341411472309a43ff29   hypertree 16 + 6 + 6, header format version 2, store 52,736 bytes
#     0.7.0   93250f2ce753df72f0ca37315a0b0e91492bce04   hypertree 18 + 5 + 5, header format version 3, store 88,064 bytes
# Each makes a key and a signature, and its NVM image (the old store, padded with zeros to this app's NVM object of
# 89,088 bytes) is then given to this TEST build and this default build: no key, no signature, no fault, both header pages
# zeroed and nothing else written; key generation then works (begun, the emulator restarted, resumed); for the 0.7.0 store
# the key made again from the same seed keeps its counter and its tags. After a RESET the store is zero in every byte.
# Needs those commits in the git history: a full clone, not a source archive or a shallow clone.
#
#   tests/emu/speculos_oldstore.sh [test.elf [default.elf]]    # default: $LSF_OUT_DIR (or dist/) leansphincs-final-{test,device}.elf
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
ELF="$(realpath "${1:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-test.elf}")"
DEV_ELF="$(realpath "${2:-${LSF_OUT_DIR:-$ROOT/dist}/leansphincs-final-device.elf}")"
STORE=88064      # LSF_STORE_BYTES of this app
NVM=89088        # its NVM object: the store, the settings page, the guard page (doc/DESIGN.md 10.1)
TOP="${FINAL_RUN_DIR:-$ENVDIR/run/oldstore-$$}"
T="$ROOT/tests/emu/speculos_oldstore.py"
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
spec() {  # spec <log number> <elf> <speculos arguments> <phase>: the REST API on a port of its own
    local api; api="$(free_port)"
    LSF_API_PORT="$api" SPECULOS_ARGS="--api-port $api $3" SPECULOS_LOG="$RUN/speculos-$1.log" \
        "$ROOT/scripts/speculos-rootless.sh" run "$2" -- python -u "$T" --phase "$4" --old "$VERSION" --old-vectors "$V"
}
image() {  # image <python check> <arguments>: a check of NVM images, one PASS or FAIL line
    python3 -I -c "$@"
}
old_app() {  # old_app <version> <commit> <sha256 of its dist/leansphincs-final-test.elf> <header format version> <its store>
    VERSION="$1"; local commit="$2" sha="$3" hdr="$4" old_store="$5"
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
    echo "== app $VERSION: its test build $(sha256sum "$old_elf" | cut -c1-16)...  this test build $(sha256sum "$ELF" | cut -c1-16)...  this default build $(sha256sum "$DEV_ELF" | cut -c1-16)...  run directory $RUN"
    spec 1 "$old_elf" "--save-nvram" 1
    [ -s main_nvram.bin ] || { echo "FAIL: Speculos left no NVM image"; exit 1; }
    # The old image, padded with zeros to this app's NVM object: the old store is at its start.
    image 'import sys
b = open(sys.argv[1], "rb").read()
version, old_store, nvm = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
h = [b[o:o + 5] for o in (0, 512)]
magic = b"LSF1" + bytes([version])
ok = old_store <= len(b) <= nvm and all(x[:4] in (b"LSF1", bytes(4)) for x in h) and any(x == magic for x in h) and any(b[1024:old_store])
print(("PASS  " if ok else "FAIL  ") + "the old NVM image: %d bytes, header magic LSF1, format version %d; padded with zeros to %d bytes" % (len(b), version, nvm))
open(sys.argv[2], "wb").write(b + bytes(nvm - len(b)))
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin" "$hdr" "$old_store" "$NVM"
    cp "nvram-$VERSION.bin" main_nvram.bin
    spec 2 "$ELF" "--load-nvram --save-nvram" 2
    # 10.3: the slot of an old header is zeroed, the page whole (it holds a seed, and from 0.6.0 on SK.prf); nothing
    # else is written.
    image 'import sys
new, old = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
n = min(len(new), len(old))
ok = len(new) >= 1024 and not any(new[:1024]) and any(old[:1024]) and new[1024:n] == old[1024:n] and not any(old[n:]) and not any(new[n:])
print(("PASS  " if ok else "FAIL  ") + "the image after this TEST build started on it: both header pages (1,024 bytes) zero, every other byte the old image'"'"'s")
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin"
    cp main_nvram.bin "nvram-$VERSION-zeroed.bin"
    spec 3 "$ELF" "--load-nvram --save-nvram" 3 | tee "$RUN/phase3.log"
    local pages; pages="$(sed -n 's/^KG_PAGES //p' "$RUN/phase3.log")"
    # The image after this app began a key generation: a header of version 4, the pages of leaves written, and the
    # old store untouched in its other bytes: the app ran on the old image.
    image 'import sys
new, old = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
nvm, old_store, pages = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
written = slice(1024, 1024 + pages * 512)
rest = slice(1024 + pages * 512, old_store)
n = min(len(new), old_store)
same = sys.argv[6] == "3"   # the 0.7.0 store holds this very key (the same scheme and seed): its pages are the same bytes
ok = (b"LSF1\x04" in (new[:5], new[512:517]) and new[rest.start:n] == old[rest.start:n] and len(set(old[rest])) > 200
      and (new[written] == old[written] if same else new[written] != old[written]))
print(("PASS  " if ok else "FAIL  ") + "the image after the key generation began: a format-version-4 header, %d pages of this key%s, and the old "
      "store untouched in its other %d bytes: the app ran on the old image"
      % (pages, " (the bytes 0.7.0 wrote for the same key)" if same else "", rest.stop - rest.start))
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin" "$NVM" "$old_store" "$pages" "$hdr"
    spec 4 "$ELF" "--load-nvram --save-nvram" 4
    image 'import sys
new = open(sys.argv[1], "rb").read()
ok = len(new) >= int(sys.argv[2]) and new[:5] == b"LSF1\x04" and new[512:517] == b"LSF1\x04" and new[5] == new[517] == ord("T")
print(("PASS  " if ok else "FAIL  ") + "the image after this app made its key: %d bytes, both header slots format version 4, mode T" % len(new))
sys.exit(0 if ok else 1)' main_nvram.bin "$STORE"
    spec 5 "$ELF" "--load-nvram" 5
    cp "nvram-$VERSION.bin" main_nvram.bin
    spec 6 "$DEV_ELF" "--load-nvram --save-nvram" 6
    image 'import sys
new, old = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
n = min(len(new), len(old))
ok = len(new) >= 1024 and not any(new[:1024]) and new[1024:n] == old[1024:n] and not any(new[n:])
print(("PASS  " if ok else "FAIL  ") + "the image after the default build started on it: both header pages zero, every other byte the old image'"'"'s")
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin"
    spec 7 "$DEV_ELF" "--load-nvram" 7
    cp "nvram-$VERSION.bin" main_nvram.bin
    spec 8 "$ELF" "--load-nvram --save-nvram" 8
    image 'import sys
b, old = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
store = int(sys.argv[3])
ok = len(b) >= store and not any(b[:store]) and any(old[:store])
print(("PASS  " if ok else "FAIL  ") + "after RESET every byte of the store (%d) is zero in the NVM image: nothing of the old store is left" % store)
sys.exit(0 if ok else 1)' main_nvram.bin "nvram-$VERSION.bin" "$STORE"
    spec 9 "$ELF" "--load-nvram" 9
    if grep -qiE 'exception|segv|abort|crash|fault at' "$RUN"/speculos-[2-9].log; then
        echo "FAIL: a Speculos log of this app on the $VERSION store mentions a fault:"; grep -iE 'exception|segv|abort|crash|fault at' "$RUN"/speculos-[2-9].log; exit 1
    fi
    echo "PASS  no exception, abort or crash in the Speculos logs of this app on the $VERSION store"
    rm -f main_nvram.bin main_nvram.bin.backup
}
t0=$SECONDS
old_app 0.5.0 c1f3b4d3a8732ed27422fac784c407447a88fbf4 61f556cb19d83bf6a68ac454cb767b57057ce269322212adf7471bfd1827573c 1 52736
old_app 0.6.0 9791ef5faec504247b701341411472309a43ff29 ad329dd67548afc0755d5993af5225002fba11f08fae9b9b3c2f60855234e676 2 52736
old_app 0.7.0 93250f2ce753df72f0ca37315a0b0e91492bce04 60ceacd477bba8ee4d813825ca016131f8c02005f766d2b8826bcb4e57e66a04 3 88064
echo "== ALL PASS (speculos_oldstore: stores of apps 0.5.0, 0.6.0 and 0.7.0; $((SECONDS - t0)) s)"
