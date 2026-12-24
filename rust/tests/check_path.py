"""Cross-check the Ed25519 install parameter against the path in the linked application."""

import struct
import sys
import zlib
from pathlib import Path

profile, file = sys.argv[1:]
words, prefix_len = {
    "app-144": ((19539, 60, 345915949, 0), 3),
    "app": ((44, zlib.crc32(b"leanSPHINCS"), 0, 0, 0), 2),
}[profile]
path = tuple(i | 0x80000000 for i in words)
# Ledger install parameter 04 contains the Ed25519 mask and a big-endian prefix.
tlv = bytes([4, 2 + 4 * prefix_len, 4, prefix_len]) + struct.pack(
    f">{prefix_len}I", *path[:prefix_len]
)
device_path = struct.pack(f"<{len(path)}I", *path)
elf = Path(file).read_bytes()
if elf.count(tlv) != 1 or elf.count(device_path) != 1:
    raise SystemExit(f"{file} has inconsistent derivation metadata")
print(f"PASS {profile} install prefix matches m/" + "/".join(f"{i}'" for i in words))
