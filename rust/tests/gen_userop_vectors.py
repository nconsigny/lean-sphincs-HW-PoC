"""Writes lsf-shell/tests/userop_vectors.txt: user operations, their hash and their screens as this script
works them out (tests/userop_ref.py and the formatting below, written independently of the app), and
operations the app must refuse. One case a line: the bytes sent, then the hash and the screens joined by
'|', or REFUSED and why. A fixed generator: the file is the same at every run."""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from userop_ref import ENTRY_POINT_V09, batch, erc20_transfer, gas_word, user_op_hash, wire, word

rng = random.Random(8141)
MAGIC = bytes.fromhex("22e325a297439656")


def addr():
    return bytes(rng.randrange(256) for _ in range(20))


def ether(wei):
    whole, frac = divmod(wei, 10**18)
    s = str(whole)
    if frac:
        s += "." + f"{frac:018d}".rstrip("0")
    return s + " ETH"


def amount():
    return rng.choice([0, 1, 10**18, 15 * 10**17, 123456789, rng.randrange(2**64), rng.randrange(2**96)])


def make(calls, init=b"", pm=b"", chain=None, nonce=None):
    chain = rng.choice([1, 11155111, 31337, 2**64 - 1]) if chain is None else chain
    nonce = rng.choice([0, 1, 41, 2**64 - 1]) if nonce is None else nonce
    ver, call, pre = rng.randrange(1, 3_000_000), rng.randrange(1, 2_000_000), rng.randrange(1, 500_000)
    fee = rng.choice([1, 10**9, 2 * 10**9, 150 * 10**9])
    op = dict(sender=addr(), nonce=nonce, initCode=init, callData=batch(calls), accountGasLimits=gas_word(ver, call),
              preVerificationGas=pre, gasFees=gas_word(rng.randrange(fee + 1), fee), paymasterAndData=pm)
    screens = ["Account=0x" + op["sender"].hex()]
    for target, value, data in calls:
        if data:
            screens += ["Token=0x" + target.hex(), "Units=" + str(int.from_bytes(data[36:68], "big")),
                        "To=0x" + data[16:36].hex()]
        else:
            screens += ["Send=" + ether(value), "To=0x" + target.hex()]
    gas = ver + call + pre
    if pm:
        gas += int.from_bytes(pm[20:36], "big") + int.from_bytes(pm[36:52], "big")
    screens += ["Max fees=" + ether(gas * fee), "Chain ID=" + str(chain), "Nonce=" + str(nonce)]
    if init:
        screens.append("Deploys=New account")
    if pm:
        screens.append("Paymaster=0x" + pm[:20].hex())
    return chain, op, screens


def a_call():
    if rng.randrange(3):
        return (addr(), amount(), b"")
    return (addr(), 0, erc20_transfer(addr(), rng.choice([0, 1, 10**6, rng.randrange(2**96)])))


def some_bytes(n):
    return bytes(rng.randrange(256) for _ in range(n))


def paymaster():
    return addr() + gas_word(rng.randrange(200_000), rng.randrange(100_000)) + some_bytes(rng.randrange(40))


lines = []


def accept(chain, op, screens):
    # The accounts alternate, line by line: both signers, then leanSPHINCS alone.
    screens = screens + ["Signed by=" + ("ECDSA + leanSPHINCS" if len(lines) % 2 == 0 else "leanSPHINCS")]
    lines.append(f"{wire(chain, ENTRY_POINT_V09, op).hex()} {user_op_hash(chain, ENTRY_POINT_V09, op).hex()} " + "|".join(screens))


def refuse(raw, why):
    lines.append(f"{raw.hex()} REFUSED {why}")


# The operation of lean-account's own test (tests/userop_ref.py).
for n in range(160):
    calls = [a_call() for _ in range(rng.choice([1, 1, 1, 2, 3, 4]))]
    init = some_bytes(rng.choice([0, 0, 20, 300])) if n % 3 == 0 else b""
    if init[:2] == b"\x77\x02":
        init = b"\x00" + init[1:]
    pm = paymaster() if n % 4 == 0 else b""
    if pm.endswith(MAGIC):
        pm += b"\x00"
    accept(*make(calls, init, pm))

for n in range(40):
    chain, op, _ = make([a_call() for _ in range(rng.choice([1, 2]))])
    good = wire(chain, ENTRY_POINT_V09, op)
    cd = op["callData"]
    kind = n % 20
    if kind == 0:
        refuse(wire(chain, addr(), op), "another EntryPoint")
    elif kind == 1:
        refuse(good + b"\x00", "a byte after the operation")
    elif kind == 2:
        refuse(good[:-1], "cut short")
    elif kind == 3:
        refuse(b"\x02" + good[1:], "another version")
    elif kind == 4:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, nonce=1 << 64)), "a nonce key")
    elif kind == 5:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, initCode=b"\x77\x02" + some_bytes(21))), "an EIP-7702 initCode")
    elif kind == 6:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, paymasterAndData=paymaster() + some_bytes(12) + b"\x00\x04" + MAGIC)), "a paymaster signature")
    elif kind == 7:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, paymasterAndData=some_bytes(30))), "a paymaster field too short")
    elif kind == 8:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=b"")), "no call data")
    elif kind == 9:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=bytes.fromhex("b61d27f6") + cd[4:])), "another function")
    elif kind == 10:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=cd[:4] + b"\x02" + cd[5:])), "another execution mode")
    elif kind == 11:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=cd[:35] + b"\x01" + cd[36:])), "a mode with other bytes set")
    elif kind == 12:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=cd + bytes(32))), "bytes after the batch")
    elif kind == 13:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=batch([a_call() for _ in range(5)]))), "five calls")
    elif kind == 14:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=batch([]))), "no call")
    elif kind == 15:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=batch([(addr(), 1 << 96, b"")]))), "an amount of 2^96 wei")
    elif kind == 16:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=batch([(addr(), 0, b"\x12\x34\x56\x78" + bytes(64))]))), "a call that is not a transfer")
    elif kind == 17:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=batch([(addr(), 5, erc20_transfer(addr(), 9))]))), "a token transfer that also sends ETH")
    elif kind == 18:
        # The same batch with its array one word further and the offset saying so: valid ABI, not the one layout.
        body = cd[4 + 96:]
        length = int.from_bytes(cd[4 + 64:4 + 96], "big")
        moved = word(64) + bytes(32) + body[32:length]
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, callData=cd[:4 + 64] + word(len(moved)) + moved + bytes(-len(moved) % 32))), "an array at another offset")
    else:
        refuse(wire(chain, ENTRY_POINT_V09, dict(op, gasFees=gas_word(0, 1 << 100))), "fees that do not fit the screen")

out = Path(__file__).resolve().parents[1] / "lsf-shell/tests/userop_vectors.txt"
out.write_text("\n".join(lines) + "\n")
print(f"{len(lines)} cases -> {out}")
