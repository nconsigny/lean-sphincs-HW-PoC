"""Read-only: which app is open, and the state of each account's key (app-leansphincs 0.12.0 or later).
Sends nothing that changes anything. usage: probe.py [accounts, 2 if not given]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "host"))
from ledger_hid import ApduError, Ledger
d = Ledger()
while d.dev.read(64, 100):
    print("(discarded a USB report left over from an earlier run)")
print("open app:", d.running_app())
print("version:", ".".join(map(str, d.apdu(0xE0, 3))))
for account in range(int(sys.argv[1]) if len(sys.argv) > 1 else 2):
    number = account.to_bytes(4, "big")
    i = d.apdu(0xE0, 10, data=number)
    print(f"account {account}: state {i[0]}, counter {int.from_bytes(i[1:5], 'big')}, signature readable {bool(i[9])}")
    try:
        print("  public key:", d.apdu(0xE0, 5, data=number).hex())
    except ApduError as e:
        print(f"  public key: status {e.sw:04X}")
