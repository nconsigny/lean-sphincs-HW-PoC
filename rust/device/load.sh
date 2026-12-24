#!/usr/bin/env bash
# Installs the app on a USB-connected, unlocked Nano S Plus, then opens it. Run on the machine the device is
# plugged into.
#
#   rust/device/load.sh              rust/out/leansphincs.{apdu,elf}, built by rust/build.sh
#   rust/device/load.sh <directory>  leansphincs.{apdu,elf} of that directory: a build of app-leansphincs
#
# ALLOW-LIST: the .apdu and its .elf are sent only if the SHA-256 of each is in rust/device/APPROVED-SHA256
# under its own file name. That list is the device owner's. Nothing is sent before these checks and the question.
#
# SAFETY (legacy-p99r/SAFETY.md): any crash of an unsigned app may wipe the device. Use a device set up with a
# THROWAWAY recovery phrase; restore the real phrase only afterwards.
#
# PY: a Python with hidapi, ledgerblue and pycryptodome (host/requirements.txt). Default: .venv of this tree, then
# the one of the leanSPHINCS-ledger-poc checkout next to it.
set -euo pipefail
APP_NAME="leanSPHINCS"
export APP_NAME
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DIR="$(cd "${1:-$HERE/../out}" && pwd)"
APDU="$DIR/leansphincs.apdu"
ELF="$DIR/leansphincs.elf"
APPROVED="$HERE/APPROVED-SHA256"
PY="${PY:-$ROOT/.venv/bin/python}"
[ -x "$PY" ] || PY="$ROOT/../leanSPHINCS-ledger-poc/.venv/bin/python"
[ -x "$PY" ] || { echo "no Python with hidapi and ledgerblue: set PY (host/requirements.txt)" >&2; exit 1; }
[ -f "$APDU" ] && [ -f "$ELF" ] || { echo "no leansphincs.apdu and leansphincs.elf in $DIR: build the app" >&2; exit 1; }
for f in "$APDU" "$ELF"; do
    h="$(sha256sum "$f" | cut -d' ' -f1)"; n="$(basename "$f")"
    grep -v '^#' "$APPROVED" | grep -qxF "$h  $n" || {
        echo "REFUSED: $n ($h) is not in rust/device/APPROVED-SHA256: not loaded. Nothing was sent to the device." >&2
        exit 1
    }
done
if grep -qa g_lsf_fault "$ELF"; then
    echo "REFUSED: $ELF contains the test fault injector: not loaded." >&2; exit 1
fi
cat <<'WARN'
================================================================================================
 This is an UNSIGNED, UNAUDITED RESEARCH APP. ANY CRASH OF AN UNSIGNED APP
 MAY WIPE THE DEVICE (legacy-p99r/SAFETY.md: it happened on 2026-11-11).
 -> Use a device set up with a THROWAWAY recovery phrase. A factory reset also erases passkeys,
    the Passwords app's entries and other apps' settings.
 -> Do not cut the power while the app works.
 -> At the first abnormal sign (USB error, reboot, Ledger logo, "Booting n%", unexpected PIN
    prompt): STOP, send nothing more, report.
================================================================================================
WARN
printf 'Does this device hold ONLY a throwaway recovery phrase?\nType the word yes and press Enter to load; anything else cancels: '
read -r answer || answer=""
answer="$(printf '%s' "$answer" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
case "$answer" in
    yes|ok) ;;
    *) echo "not loaded: the answer was \"$answer\". Nothing was sent to the device." >&2; exit 3 ;;
esac
echo "loading $APDU ($(sha256sum "$APDU" | cut -d' ' -f1)) as \"$APP_NAME\""
cd "$ROOT/host"
"$PY" - <<'PYEOF'
import time
from ledger_hid import Ledger
d = Ledger()
if d.running_app()[0] != "BOLOS":
    d.quit_app()
    d.close()
    time.sleep(2)
    d = Ledger()
v = d.device_version()
d.close()
print(f"device: target {v['target_id']}, firmware {v['se_version']}")
if v["target_id"] != "0x33100004" or not v["se_version"].startswith("1.6."):
    raise SystemExit("expected a Nano S Plus (0x33100004) on firmware 1.6.x (API level 26, the SDK this build "
                     "pins): not loaded")
PYEOF
"$PY" -m ledgerblue.runScript --scp --fileName "$APDU" --elfFile "$ELF" 2>&1 | grep -v "b'04"
"$PY" - <<'PYEOF'
import os
import time
from ledger_hid import ApduError, Ledger
APP = os.environ["APP_NAME"]
d = Ledger()
d.open_app(APP)
d.close()
for _ in range(10):
    time.sleep(1.5)
    try:
        d = Ledger()
        name = d.running_app()[0]
        d.close()
        if name == APP:
            print(f"{APP} is open")
            break
    except (ApduError, OSError, RuntimeError):
        pass
else:
    raise SystemExit(f"could not open {APP}: open it on the device")
PYEOF
