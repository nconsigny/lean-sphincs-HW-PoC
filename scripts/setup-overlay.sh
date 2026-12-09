#!/usr/bin/env bash
# Prepares the writable layer that scripts/build.sh and every check inside the builder image use
# (scripts/in-rootfs-overlay.sh): env/full-app/overlay, on top of the pinned builder image, with the
# three things the image lacks for the full app's tooling:
#
#   ImageMagick                          icon checks of Ledger's guidelines enforcer
#   libclang-rt-21-dev                   the sanitizer and libFuzzer runtimes of the image's clang (fuzzing/),
#                                        the version of the image's clang-21 package exactly
#   ledgered 0.20.0                      ledger-manifest that reads the root ledger_app.toml (the image has 0.16.0)
#
#   scripts/setup-overlay.sh             fetch the image if needed, then install; does nothing when done before
#
# The image's shared root filesystem is never written: everything lands in env/full-app/overlay/upper.
# Needs the network (Debian and apt.llvm.org mirrors, PyPI) on the first run.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVDIR="${LEDGER_POC_ENV:-$ROOT/env}"
IMAGE_REPO="ledgerhq/ledger-app-builder/ledger-app-builder-lite"
IMAGE_DIGEST="sha256:442b6fa0407e243333a1be723f6d817c775ac78db198b56f63b833acf0930160"
OVL="${LSF_OVERLAY:-$ENVDIR/full-app/overlay}"
LEDGERED_VERSION="0.20.0"
STAMP="$OVL/.setup-complete"
WANT="$IMAGE_DIGEST imagemagick libclang-rt-21-dev ledgered==$LEDGERED_VERSION"

"$ROOT/scripts/oci-pull.sh" "$IMAGE_REPO" "$IMAGE_DIGEST" "$ENVDIR/builder"
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ]; then
    echo "setup-overlay: $OVL is ready ($WANT)"
    exit 0
fi
mkdir -p "$OVL"
"$ROOT/scripts/in-rootfs-overlay.sh" "$ENVDIR/builder" "$OVL" -e DEBIAN_FRONTEND=noninteractive \
    -e LEDGERED_VERSION="$LEDGERED_VERSION" -- bash -c '
set -euo pipefail
v="$(dpkg-query -W -f="\${Version}" clang-21)"
apt-get -q -o APT::Sandbox::User=root update
apt-get -q -o APT::Sandbox::User=root install -y --no-install-recommends imagemagick "libclang-rt-21-dev=$v"
rm -rf /var/lib/apt/lists/*
PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 pip install -q --break-system-packages "ledgered==$LEDGERED_VERSION"
magick -version | head -1
dpkg-query -W libclang-rt-21-dev imagemagick
ledger-manifest --help >/dev/null
python3 -c "import importlib.metadata as m; print(\"ledgered\", m.version(\"ledgered\"))"
'
echo "$WANT" > "$STAMP"
echo "setup-overlay: $OVL is ready ($WANT)"
