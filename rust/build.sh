#!/usr/bin/env bash
# Builds the app for DEVICE (nanosplus by default, nanox, stax, flex) in the local builder image: rust/out/leansphincs*.elf.
#   rust/build.sh [app] [app-144]   app-144 is the same app over the earlier 144-bit scheme (Nano S Plus, emulator only)
set -euo pipefail
cd "$(dirname "$0")"
envdir="$(realpath ../env)"
sdk="${SDK26:-$(realpath ../.sdk)}"
cache="$PWD/.build/cargo-home"
device=${DEVICE:-nanosplus}
case "$device" in
  nanosplus) suffix= ;;
  nanox|stax|flex) suffix="-$device" ;;
  *) exit 2 ;;
esac
mkdir -p out "$cache"
if (( $# == 0 )); then
  if [[ $device == nanosplus ]]; then set -- app-144 app; else set -- app; fi
fi
for profile in "$@"; do
  bin="leansphincs${profile#app}"  # leansphincs, or leansphincs-144
  case "$profile" in app|app-144) ;; *) exit 2;; esac
  [[ $device == nanosplus || $profile == app ]] || exit 2
  action="${ACTION:-build}"
  case "$action" in
    build) flags=(-- --locked) ;;
    clippy) flags=(-- --locked -- -Dwarnings) ;;
    *) exit 2 ;;
  esac
  ../scripts/in-rootfs-overlay.sh "$envdir/builder-rust" "$PWD/.build/overlay-$profile$suffix" \
      -b "$PWD/..:/work" -b "$sdk:/sdk26" -b "$cache:/cargo" -w "/work/rust/$profile" \
      -e CARGO_HOME=/cargo -e LEDGER_SDK_PATH=/sdk26 -e HEAP_SIZE=2048 \
      -- cargo ledger "$action" "$device" "${flags[@]}"
  if [[ ${ACTION:-build} == build ]]; then
    python3 tests/check_path.py "$profile" "$profile/target/$device/release/$bin"
    cp "$profile/target/$device/release/$bin" "out/$bin$suffix.elf"
    # The install script of the same build (what device/load.sh sends), made by cargo ledger from this ELF.
    cp "$profile/target/$device/release/$bin.apdu" "out/$bin$suffix.apdu"
    sha256sum "out/$bin$suffix.elf"
  fi
done
