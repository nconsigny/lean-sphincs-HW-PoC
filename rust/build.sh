#!/usr/bin/env bash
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
  if [[ $device == nanosplus ]]; then set -- stand pr90; else set -- pr90; fi
fi
for profile in "$@"; do
  case "$profile" in stand|pr90) ;; *) exit 2;; esac
  [[ $device == nanosplus || $profile == pr90 ]] || exit 2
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
    python3 tests/check_path.py "$profile" "$profile/target/$device/release/lsf-$profile"
    cp "$profile/target/$device/release/lsf-$profile" "out/lsf-$profile$suffix.elf"
    # The install script of the same build (what device/load.sh sends), made by cargo ledger from this ELF.
    cp "$profile/target/$device/release/lsf-$profile.apdu" "out/lsf-$profile$suffix.apdu"
    sha256sum "out/lsf-$profile$suffix.elf"
  fi
done
