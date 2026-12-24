#!/usr/bin/env bash
# Every test of the Rust app that needs no device. Only emulator test phrases are used.
#   native    the requests crate's tests (the parser and the reassembly on random input among them), the engine's
#             storage policies under AddressSanitizer, power loss at every store write and damage to every page
#   emulator  per device: the review flow against the reference signer, random and malformed APDUs against a
#             model of the protocol, the deepest stack reached; on the Nano S Plus a lean-account user operation
#             signed by both keys (tests/hybrid.py)
# Builds first: rust/build.sh, and DEVICE=nanox|stax|flex rust/build.sh. SKIP_POWERLOSS=1 leaves out the
# power-loss runs (about 6 minutes on 16 cores).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out out/emu
./native.sh 2>&1 | tee out/native.log
cargo clippy --locked --manifest-path requests/Cargo.toml --all-targets -- -D warnings
[[ ${SKIP_POWERLOSS:-0} == 1 ]] || ./powerloss.sh | tee out/powerloss.txt
python="$(realpath ../env)/venv-speculos/bin/python"
# The user operation's reference against the hash and call data lean-account's contracts give, and the
# parser's vectors as that reference writes them.
"$python" -B tests/userop_ref.py
"$python" -B tests/lean_ref.py
"$python" -B tests/frame_ref.py tests/vectors/eip-8141-mixed-signatures.json
cp requests/tests/userop_vectors.txt .build/userop_vectors.before
"$python" -B tests/gen_userop_vectors.py >/dev/null
cmp requests/tests/userop_vectors.txt .build/userop_vectors.before
: >out/stack.txt
for device in nanosplus nanox stax flex; do
    case "$device" in nanosplus) suffix=; profiles="app-144 app" ;; *) suffix="-$device"; profiles=app ;; esac
    for profile in $profiles; do
        elf="out/leansphincs${profile#app}$suffix.elf"
        python3 tests/check_path.py "$profile" "$elf"
        for phrase in default second; do
            DEVICE=$device ./test.sh "$profile" "$phrase" | tee "out/emu/$profile-$device-$phrase-review.txt"
        done
        DEVICE=$device TEST_SCRIPT=apdu_fuzz.py TEST_TIMEOUT=1500 ./test.sh "$profile" default |
            tail -n 1 | tee "out/emu/$profile-$device-default-apdu_fuzz.txt"
        "$python" -B tests/stack.py "$elf" "$profile" "$device" | grep STACK | tee -a out/stack.txt
        # A lean-account user operation signed by both keys (Nano S Plus: the test drives its buttons).
        if [[ $profile == app && $device == nanosplus ]]; then
            TEST_SCRIPT=hybrid.py TEST_TIMEOUT=900 ./test.sh app default | tail -n 1 | tee out/emu/app-nanosplus-hybrid.txt
            TEST_SCRIPT=hybrid.py TEST_TIMEOUT=900 ./test.sh app second | tail -n 1
            # The life of a lean-account: installed, pays, changes its signers and its code, signs a message.
            TEST_SCRIPT=lean.py TEST_TIMEOUT=1400 ./test.sh app default | tail -n 1 | tee out/emu/app-nanosplus-lean.txt
            # A frame transaction (EIP-8141, a draft) signed by both keys and by leanSPHINCS alone.
            TEST_SCRIPT=frame.py TEST_TIMEOUT=900 ./test.sh app default | tail -n 1 | tee out/emu/app-nanosplus-frame.txt
        fi
    done
done
(cd out && sha256sum leansphincs*.elf >SHA256SUMS)
echo "ALL PASS"
