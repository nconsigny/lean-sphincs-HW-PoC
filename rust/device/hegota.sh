#!/usr/bin/env bash
# The life of the device's account on hegota-devnet-0: seven reviews (session.py --life with the devnet's
# configuration, results/device/hegota-config.json). Run on the machine the device is plugged into.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PY:-$HOME/projects/leanSPHINCS-ledger-poc/.venv/bin/python}"
exec "$PY" session.py --life --config ../results/device/hegota-config.json
