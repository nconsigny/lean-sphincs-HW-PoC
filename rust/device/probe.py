"""Read-only: which app is open, and the app's key information. Sends nothing that changes anything."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "host"))
from ledger_hid import ApduError, Ledger
d = Ledger()
while d.dev.read(64, 100):
    print("(discarded a USB report left over from an earlier run)")
print("open app:", d.running_app())
for ins, name in ((3, "version"), (10, "key information")):
    try:
        print(name + ":", d.apdu(0xE0, ins).hex())
    except ApduError as e:
        print(name + f": status {e.sw:04X}")
try:
    pk = d.apdu(0xE0, 5)
    i = d.apdu(0xE0, 10)
    print("public key:", pk.hex())
    print("state", i[0], "counter", int.from_bytes(i[1:5], "big"), "signature readable", bool(i[9]))
except ApduError as e:
    print(f"public key: status {e.sw:04X}")
