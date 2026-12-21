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

# ---- the other requests of a lean-account (tests/lean_ref.py) ----
import datetime

import lean_ref as L

# The keys the test gives the app (lsf-shell/tests/userop.rs): an ECDSA owner address and a leanSPHINCS key.
OWNER, PK = bytes(range(0xA0, 0xB4)), bytes(range(0x10, 0x38))


def hybrid():
    return len(lines) % 2 == 0


def emit(raw, digest, screens):
    screens = screens + ["Signed by=" + ("ECDSA + leanSPHINCS" if hybrid() else "leanSPHINCS")]
    lines.append(f"{raw.hex()} {digest.hex()} " + "|".join(screens))


def a_list():
    """A list of signers: other keys, or the app's own (which the review names as such), or both."""
    kind = rng.randrange(7)
    ecdsa, ls = (L.ECDSA_VERIFIER, addr()), (L.LEAN_SPHINCS_VERIFIER, some_bytes(40))
    mine_e, mine_p = (L.ECDSA_VERIFIER, OWNER), (L.LEAN_SPHINCS_VERIFIER, PK)
    return [[ecdsa, ls], [ls], [ls, ecdsa], [ecdsa, ls, (L.LEAN_SPHINCS_VERIFIER, some_bytes(40))],
            [mine_p], [mine_e, mine_p], [mine_p, ls]][kind]


def list_screens(lst):
    kinds = ["ECDSA" if verifier == L.ECDSA_VERIFIER else "PQ" for verifier, _ in lst]
    out = [f"Signers after={len(lst)}: " + " + ".join(kinds)]
    for n, (verifier, key) in enumerate(lst, 1):
        if verifier == L.ECDSA_VERIFIER:
            out.append(f"Signer {n}=ECDSA, this device's key" if key == OWNER else f"Signer {n} ECDSA=0x" + key.hex())
        elif key == PK:
            out.append(f"Signer {n}=PQ, this device's key")
        else:
            out += [f"Signer {n} PQ 1/2=0x" + key[:20].hex(), f"Signer {n} PQ 2/2=0x" + key[20:].hex()]
    return out


def change_screens(lst, code):
    what = "New signers and code" if lst and code else "New signers" if lst else "New wallet code"
    return ["Account change=" + what] + (list_screens(lst) if lst else []) + (["New code=0x" + code.hex()] if code else [])


def op_screens(chain, op, body, fee_gas):
    out = ["Account=0x" + op["sender"].hex()] + body
    out += ["Max fees=" + ether(fee_gas), "Chain ID=" + str(chain), "Nonce=" + str(op["nonce"])]
    return out


def plain_op(call_data, sender=None):
    ver, call, pre, fee = rng.randrange(1, 10**6), rng.randrange(1, 10**6), rng.randrange(1, 10**5), rng.choice([1, 10**9])
    op = dict(sender=sender or addr(), nonce=rng.choice([0, 3, 2**40]), initCode=b"", callData=call_data,
              accountGasLimits=gas_word(ver, call), preVerificationGas=pre, gasFees=gas_word(0, fee), paymasterAndData=b"")
    return op, (ver + call + pre) * fee


for n in range(60):
    chain = rng.choice([1, 31337, 11155111])
    kind = n % 6
    if kind == 0:  # the installation of a wallet on the account of the app's keys
        factory, proxy, boot, code = addr(), some_bytes(32), addr(), addr()
        index = rng.choice([0, 1, 7, 2**40])
        deadline = rng.choice([0, 2_000_000_000, 1_766_275_200, 253_402_300_799, 951_782_400])
        account = L.account_address(factory, proxy, L.signers(OWNER if hybrid() else None, PK), index)
        when = datetime.datetime.fromtimestamp(deadline, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        emit(L.wire_install(chain, factory, proxy, index, boot, code, deadline),
             L.migration_hash(chain, account, boot, code, b"", deadline),
             ["Action=Install wallet code", "Your account=0x" + account.hex(), "Account index=" + str(index),
              "Wallet code=0x" + code.hex(), "Valid until=" + when, "Chain ID=" + str(chain)])
    elif kind == 1:  # the proof of possession of a list
        account, lst = addr(), a_list()
        emit(L.wire_prove(chain, account, lst), L.set_signers_hash(chain, account, lst),
             ["Action=Prove a signer list", "Account=0x" + account.hex()] + list_screens(lst) + ["Chain ID=" + str(chain)])
    elif kind == 2:  # a message of an application
        account, h = addr(), some_bytes(32)
        emit(L.wire_message(chain, account, h), L.message_hash(chain, account, h),
             ["Action=Sign a message hash", "Warning=Content not shown", "Account=0x" + account.hex(),
              "Hash 1/2=0x" + h[:16].hex(), "Hash 2/2=0x" + h[16:].hex(), "Chain ID=" + str(chain)])
    elif kind == 3:  # a user operation that changes the account itself
        sender, lst, code = addr(), a_list(), addr()
        which = rng.randrange(4)
        if which == 0:
            op, fee = plain_op(L.call_migrate(code), sender)
            body = change_screens(None, code)
        elif which == 1:
            op, fee = plain_op(L.call_set_signers_and_migrate(lst, code), sender)
            body = change_screens(lst, code)
        else:  # in a batch, to itself (by its address, or by the zero address), after a payment
            to, wei = addr(), amount()
            op, fee = plain_op(batch([(to, wei, b""), (sender if which == 2 else bytes(20), 0, L.call_set_signers(lst))]), sender)
            body = ["Send=" + ether(wei), "To=0x" + to.hex()] + change_screens(lst, None)
        emit(wire(chain, ENTRY_POINT_V09, op), user_op_hash(chain, ENTRY_POINT_V09, op), op_screens(chain, op, body, fee))
    else:  # a validation update, with an operation or with none
        lst, code, source, nonce, current = a_list(), addr(), addr(), rng.choice([0, 1, 9]), a_list()
        update, shown = [(code, change_screens(None, code)), (bytes(20) + L.next_and_no_proofs(lst), change_screens(lst, None)),
                         (code + L.next_and_no_proofs(lst), change_screens(lst, code))][n % 3]
        if kind == 4:
            to, wei = addr(), amount()
            op, fee = plain_op(batch([(to, wei, b"")]))
            body = ["Send=" + ether(wei), "To=0x" + to.hex()]
        else:
            op, fee = plain_op(b"")
            body = ["Call=None"]
        emit(L.wire_update(chain, ENTRY_POINT_V09, op, source, nonce, current, update),
             L.validation_update_hash(chain, op["sender"], source, nonce, current, user_op_hash(chain, ENTRY_POINT_V09, op), update),
             ["Action=Update, then operation"] + shown + op_screens(chain, op, body, fee))

# The operations of an EOA with an EIP-7702 delegation: with its setup, or after it.
for n in range(8):
    chain, delegate, lst = rng.choice([1, 31337]), addr(), a_list()
    to, wei = addr(), amount()
    setup = n % 2 == 0
    op, fee = plain_op(b"" if setup and n % 4 == 0 else batch([(to, wei, b"")]))
    op["initCode"] = L.MARKER_7702 + (L.call_initialize_sponsored(lst, some_bytes(65)) if setup else b"")
    body = ["Call=None"] if not op["callData"] else ["Send=" + ether(wei), "To=0x" + to.hex()]
    emit(L.wire_delegated(chain, ENTRY_POINT_V09, op, delegate), L.delegated_op_hash(chain, ENTRY_POINT_V09, op, delegate),
         ["Action=Operation of your EOA", "Runs the code=0x" + delegate.hex()]
         + (["Setup=Stores its signers"] + list_screens(lst) if setup else []) + op_screens(chain, op, body, fee))

eoa_op = plain_op(batch([(addr(), 1, b"")]))[0]
for init, why in ((L.MARKER_7702[:19] + b"\x01", "a marker with another byte set"),
                  (L.MARKER_7702 + L.call_initialize_sponsored(a_list(), some_bytes(64)), "a setup with an authorization of 64 bytes"),
                  (L.MARKER_7702 + L.call_initialize_sponsored([(addr(), some_bytes(20))], some_bytes(65)), "a setup with a signer of another verifier"),
                  (L.MARKER_7702 + bytes.fromhex("de10cfd6"), "a setup cut short"),
                  (b"", "no marker")):
    refuse(L.wire_delegated(1, ENTRY_POINT_V09, dict(eoa_op, initCode=init), addr()), "a delegated EOA: " + why)
refuse(L.wire_delegated(1, ENTRY_POINT_V09, dict(eoa_op, initCode=L.MARKER_7702), addr())[:-1], "a delegated EOA without its delegate")
refuse(L.wire_delegated(1, ENTRY_POINT_V09, dict(eoa_op, initCode=L.MARKER_7702, callData=b""), addr()), "a delegated EOA: no setup and no call")

# ---- frame transactions (tests/frame_ref.py) ----
import frame_ref as F


def own_proofs(extra=()):
    """The proof frames of the app's keys for this line's kind of account, and their screens."""
    frames, shown = [], []
    for kind, key in ([("e", OWNER)] if hybrid() else []) + [("p", PK)] + list(extra):
        if kind == "e":
            frames.append(F.ecdsa_proof(key))
            shown.append("ECDSA proof=0x" + key.hex())
        else:
            frames.append(F.leansphincs_proof(key))
            shown += ["PQ proof 1/2=0x" + key[:20].hex(), "PQ proof 2/2=0x" + key[20:].hex()]
    return frames, shown


def frame_tx(frames, shown, sender=None, fee=None, chain=None, nonce=None):
    sender = sender or addr()
    fee = 10**16 if fee is None else fee
    chain = rng.choice([1, 31337]) if chain is None else chain
    nonce = rng.choice([0, 7, 2**40]) if nonce is None else nonce
    payload = F.elided(chain, nonce, sender, frames, fee, rng.choice([0, 10**9]))
    screens = ["Action=Frame transaction", "Account=0x" + sender.hex()] + shown
    screens += ["Max fees=" + ether(fee), "Chain ID=" + str(chain), "Nonce=" + str(nonce)]
    return payload, screens


APPROVALS = {1: "Payment", 2: "Execution", 3: "Execution and payment"}
for n in range(24):
    sender, lst, code = addr(), a_list(), addr()
    extra = [("p", some_bytes(40))] if n % 5 == 0 else [("e", addr())] if n % 7 == 0 else []
    frames, shown = own_proofs(extra)
    scope = [3, 3, 2][n % 3]
    frames.append(F.frame(F.VERIFY, [b"", sender][n % 2], [b"", bytes.fromhex("4334241b")][n % 4 // 2], flags=scope))
    shown.append("Approves=" + APPROVALS[scope])
    if scope == 2:  # another account pays
        payer = addr()
        frames.append(F.frame(F.VERIFY, payer, some_bytes(rng.randrange(40)), flags=1))
        shown.append("Paid by=0x" + payer.hex())
    kind = n % 6
    if kind == 0:
        to, wei = addr(), amount()
        frames.append(F.frame(F.SENDER, to, b"", value=wei))
        shown += ["Send=" + ether(wei), "To=0x" + to.hex()]
    elif kind == 1:
        token, to, units = addr(), addr(), rng.randrange(2**80)
        frames.append(F.frame(F.SENDER, token, erc20_transfer(to, units), flags=4))
        to2, wei = addr(), amount()
        frames.append(F.frame(F.SENDER, to2, b"", value=wei))
        shown += ["Token=0x" + token.hex(), "Units=" + str(units), "To=0x" + to.hex(), "Send=" + ether(wei), "To=0x" + to2.hex()]
    elif kind == 2:
        frames.append(F.frame(F.SENDER, b"", F.call_set_signers(lst)))
        shown += change_screens(lst, None)
    elif kind == 3:
        frames.append(F.frame(F.SENDER, sender, L.call_migrate(code)))
        shown += change_screens(None, code)
    elif kind == 4:
        frames.append(F.frame(F.SENDER, b"", F.call_set_signers_and_migrate(lst, code)))
        shown += change_screens(lst, code)
    payload, screens = frame_tx(frames, shown, sender)
    emit(F.wire(payload), F.sig_hash_40(payload), screens)

# Frame transactions that are refused. (Each line's kind of account decides which proofs are the app's.)
def refused_frame(build, why):
    frames, _ = own_proofs()
    sender = addr()
    payload = build(frames, sender)
    refuse(F.wire(payload) if isinstance(payload, bytes) else F.wire(F.elided(1, 0, sender, payload, 10**16, 0)), "a frame transaction: " + why)


ok_verify = lambda sender: F.frame(F.VERIFY, b"", b"", flags=3)
pay = lambda: F.frame(F.SENDER, addr(), b"", value=5)
for build, why in (
    (lambda fr, s: [F.leansphincs_proof(some_bytes(40)), ok_verify(s), pay()], "without the device's own proof"),
    (lambda fr, s: fr + [ok_verify(s), F.frame(F.DEFAULT, addr(), b"")], "a DEFAULT frame"),
    (lambda fr, s: [ok_verify(s)] + fr + [pay()], "a proof after another frame"),
    (lambda fr, s: fr + [F.frame(F.VERIFY, b"", b"", flags=0), pay()], "an approval of nothing"),
    (lambda fr, s: fr + [F.frame(F.VERIFY, addr(), b"", flags=3), pay()], "another account that approves the execution"),
    (lambda fr, s: fr + [ok_verify(s), F.frame(F.SENDER, addr(), b"", flags=8)], "a reserved flag"),
    (lambda fr, s: fr + [ok_verify(s), F.frame(F.SENDER, addr(), bytes.fromhex("12345678"))], "a call that cannot be shown"),
    (lambda fr, s: fr + [ok_verify(s), F.frame(F.SENDER, b"", L.call_set_signers(a_list()))], "the user operation's change of signers"),
    (lambda fr, s: fr + [ok_verify(s), F.frame(F.SENDER, b"", L.call_migrate(addr()), value=1)], "a change of the account that sends ETH"),
    (lambda fr, s: fr + [F.elided_proof(F.LEANSPHINCS_VERIFIER, bytes([40, 40]) + some_bytes(40) + some_bytes(40), 6772), ok_verify(s)], "a claim over another message"),
    (lambda fr, s: fr + [F.elided_proof(F.SECP256K1_VERIFIER, bytes([32, 32]) + bytes(12) + addr() + bytes(32), 64), ok_verify(s)], "an ECDSA proof of 64 bytes"),
    (lambda fr, s: fr + [F.elided_proof(addr(), bytes([32, 32]) + some_bytes(32) + bytes(32), 65), ok_verify(s)], "a proof by another verifier"),
    (lambda fr, s: fr + [F.frame(F.PROOF, F.LEANSPHINCS_VERIFIER, bytes([40, 40]) + some_bytes(40) + bytes(40) + (6772).to_bytes(4, "big")), ok_verify(s)], "a proof frame without the flag of an elided proof"),
    (lambda fr, s: fr + [F.frame(F.PROOF, F.LEANSPHINCS_VERIFIER, [bytes([40, 40]) + some_bytes(40) + bytes(40), 6772], flags=0x40), ok_verify(s)], "a proof frame in the earlier draft's list form"),
    (lambda fr, s: fr + [F.frame(F.VERIFY, b"", b"", flags=0x43), pay()], "the flag of an elided proof on another frame"),
    (lambda fr, s: F.rlp([1, [b"\x01"], 0, s, fr + [ok_verify(s), pay()], [10**16, 0], []]), "a nonce key"),
    (lambda fr, s: F.rlp([1, [], 0, s, fr + [ok_verify(s), pay()], [10**16, 0], [some_bytes(32)]]), "a blob"),
    (lambda fr, s: F.rlp([1, [], 0, s, fr + [ok_verify(s), pay()], [10**16, 0, 1], []]), "a third fee"),
    (lambda fr, s: F.elided(1, 0, s, fr + [ok_verify(s), pay()], 10**16, 0) + b"\x00", "a byte after"),
    (lambda fr, s: F.elided(1, 0, s, fr + [ok_verify(s), pay()], 10**16, 0).replace(b"\x87\x23\x86\xf2\x6f\xc1\x00\x00", b"\x88\x00\x23\x86\xf2\x6f\xc1\x00\x00"), "an integer with a leading zero"),
    (lambda fr, s: F.elided(1, 0, s, fr + [ok_verify(s), pay()], 1 << 96, 0), "fees of 2^96 wei"),
):
    refused_frame(build, why)

# Refused.
sender, lst, code = addr(), a_list(), addr()
strange = [(addr(), some_bytes(20))]
enc = L.encode_signers(lst)
for raw, why in (
    (L.wire_install(1, addr(), some_bytes(32), 0, addr(), addr(), 1) + b"\0", "an installation with a byte after"),
    (L.wire_install(1, addr(), some_bytes(32), 2**64, addr(), addr(), 1), "an account index of 2^64"),
    (L.wire_install(1, addr(), some_bytes(32), 0, addr(), addr(), 1)[:-1], "an installation cut short"),
    (L.wire_prove(1, addr(), strange), "a signer of another verifier"),
    (L.wire_prove(1, addr(), [(L.LEAN_SPHINCS_VERIFIER, some_bytes(39))]), "a leanSPHINCS key of 39 bytes"),
    (L.wire_prove(1, addr(), [(L.ECDSA_VERIFIER, some_bytes(21))]), "an ECDSA key of 21 bytes"),
    (bytes([3]) + (1).to_bytes(8, "big") + addr() + bytes([0]), "an empty list"),
    (L.wire_prove(1, addr(), [(L.ECDSA_VERIFIER, addr())] * 5), "five signers"),
    (L.wire_message(1, addr(), some_bytes(32)) + b"\0", "a message with a byte after"),
    (bytes([8]) + bytes(60), "another kind of request"),
    (wire(1, ENTRY_POINT_V09, plain_op(L.call_migrate(code) + bytes(32))[0]), "a migration with setup data"),
    (wire(1, ENTRY_POINT_V09, plain_op(bytes.fromhex("c3fbb6fd") + word(code) + word(96) + word(0) + word(0))[0]), "a migration encoded another way"),
    (wire(1, ENTRY_POINT_V09, plain_op(batch([(sender, 1, L.call_set_signers(lst))]), sender)[0]), "a change of signers that sends ETH"),
    (wire(1, ENTRY_POINT_V09, plain_op(batch([(sender, 0, bytes.fromhex("d61d755f") + word(64) + word(64 + len(enc)) + enc + word(1) + word(32) + word(1) + bytes(32))]), sender)[0]), "a change of signers with a proof"),
    (wire(1, ENTRY_POINT_V09, plain_op(batch([(sender, 0, L.call_set_signers(strange))]), sender)[0]), "a change to a signer of another verifier"),
    (wire(1, ENTRY_POINT_V09, plain_op(batch([(sender, 0, L.call_migrate(code))]), sender)[0]), "a migration inside a batch"),
    (wire(1, ENTRY_POINT_V09, plain_op(batch([(addr(), 0, L.call_set_signers(lst))]), sender)[0]), "a change of signers sent to another contract"),
    (L.wire_update(1, ENTRY_POINT_V09, plain_op(b"")[0], addr(), 0, a_list(), bytes(20)), "an update that changes nothing"),
    (L.wire_update(1, ENTRY_POINT_V09, plain_op(b"")[0], addr(), 0, a_list(), code + b"\0"), "an update with a byte after the code"),
    (L.wire_update(1, ENTRY_POINT_V09, plain_op(b"")[0], addr(), 0, strange, code) + b"\0", "an update with a byte after"),
    (wire(1, ENTRY_POINT_V09, plain_op(b"")[0]), "an operation without a call and without an update"),
):
    refuse(raw, why)

out = Path(__file__).resolve().parents[1] / "lsf-shell/tests/userop_vectors.txt"
out.write_text("\n".join(lines) + "\n")
print(f"{len(lines)} cases -> {out}")
