#!/usr/bin/env bash
# Like scripts/in-rootfs.sh, with a private writable layer on top of the image:
# the image's rootfs is the read-only lower layer of an overlay, every write (apt-get install,
# pip install, new mount points) lands in <overlay-dir>/upper. The shared rootfs is never written.
# The host's /etc/resolv.conf is bound over the image's (the image's 1.1.1.1 does not resolve here).
#
#   in-rootfs-overlay.sh <image-dir> <overlay-dir> [-b host-dir:guest-dir]... [-w guest-cwd] [-e NAME=value]... -- cmd [args]
#
# <image-dir> holds rootfs/ and config.json (scripts/oci-pull.sh). <overlay-dir> is created if missing
# (upper/, work/, merged/). One process at a time per <overlay-dir>: the script takes a lock on it
# (overlayfs does not allow one upper directory under two mounts).
# Inside, the caller appears as uid 0; only uid 0 and gid 0 exist, so apt needs
#   -o APT::Sandbox::User=root
# scripts/build.sh runs every build through this wrapper, with the layer env/full-app/overlay that
# scripts/setup-overlay.sh prepares.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 <image-dir> <overlay-dir> [-b host:guest]... [-w dir] [-e K=V]... -- cmd [args]" >&2; exit 2; }
IMG="$(cd "$1" && pwd)"; shift
OVL="$1"; shift
mkdir -p "$OVL/upper" "$OVL/work" "$OVL/merged"
OVL="$(cd "$OVL" && pwd)"
ROOTFS="$IMG/rootfs"
[ -d "$ROOTFS/usr" ] || { echo "in-rootfs-overlay: no root filesystem in $ROOTFS" >&2; exit 1; }

BINDS=(); ENVS=(); WD=/
while [ $# -gt 0 ]; do
    case "$1" in
        -b) BINDS+=("$2"); shift 2 ;;
        -w) WD="$2"; shift 2 ;;
        -e) ENVS+=("$2"); shift 2 ;;
        --) shift; break ;;
        *) break ;;
    esac
done
[ $# -ge 1 ] || { echo "in-rootfs-overlay: no command" >&2; exit 2; }

mapfile -t IMGENV < <(python3 -I -c 'import json, sys
for e in (json.load(open(sys.argv[1])).get("config", {}).get("Env") or []): print(e)' "$IMG/config.json")

exec 9> "$OVL/.lock"
flock 9

export _IR_ROOTFS="$ROOTFS" _IR_OVL="$OVL" _IR_WD="$WD"
_IR_BINDS="$(printf '%s\n' "${BINDS[@]+"${BINDS[@]}"}")"; export _IR_BINDS
exec unshare --user --map-root-user --mount --propagation private -- bash -c '
set -euo pipefail
R="$_IR_OVL/merged"
mount -t overlay overlay -o "lowerdir=$_IR_ROOTFS,upperdir=$_IR_OVL/upper,workdir=$_IR_OVL/work,userxattr" "$R"
mkdir -p "$R/proc" "$R/dev" "$R/tmp"
mount --rbind /proc "$R/proc"
mount --rbind /dev "$R/dev"
mount -t tmpfs -o mode=1777 tmpfs "$R/tmp"
[ -e "$R/etc/resolv.conf" ] || : > "$R/etc/resolv.conf"
mount --bind /etc/resolv.conf "$R/etc/resolv.conf"
while IFS= read -r b; do
    [ -n "$b" ] || continue
    src="${b%%:*}"; dst="${b#*:}"
    if [ -d "$src" ]; then mkdir -p "$R$dst"; else mkdir -p "$(dirname "$R$dst")"; [ -e "$R$dst" ] || : > "$R$dst"; fi
    mount --bind "$src" "$R$dst"
done <<< "$_IR_BINDS"
unset _IR_ROOTFS _IR_OVL _IR_WD _IR_BINDS
exec chroot "$R" /usr/bin/env -i HOME=/tmp "$@"
' in-rootfs-overlay "${IMGENV[@]+"${IMGENV[@]}"}" "${ENVS[@]+"${ENVS[@]}"}" /bin/sh -c 'cd "$0" && exec "$@"' "$WD" "$@"
