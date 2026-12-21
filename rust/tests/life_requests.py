"""The requests of a lean-account's life, for the keys of a device or of the emulator: what is sent, the
digest that must come back, which signers sign, and what the review shows. The contracts are those of
lean-account's test of this life (test/Device.t.sol in a scratch copy of that repository, DeviceLifeTest run
with `forge test --isolate`, and test_device_7702), at the addresses forge gives them."""

from Crypto.Hash import keccak

import k1
import lean_ref as L
import userop_ref as U

CHAIN = 31337
FACTORY = bytes.fromhex("5991A2dF15A8F6A256D3Ec51E99254Cd3fb576A9")
PROXY_HASH = bytes.fromhex("713e0bc78ac9b346102709d2ea90a85521c4d0b3878f91b59306a95d60f73b92")
BOOTLOADER = bytes.fromhex("5B0091f49210e7B2A57B03dfE1AB9D08289d9294")
WALLET = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")
SECOND = bytes.fromhex("03A6a84cD762D9707A21605b548aaaB891562aAb")
RECIPIENT = bytes.fromhex("006217c47ffA5Eb3F3c92247ffFE22AD998242c5")
DEADLINE = 2_000_000_000
# test_device_7702 (not isolated): the EOA "alice" of lean-account's tests, its delegate and its paymaster.
EOA_KEY = int.from_bytes(keccak.new(digest_bits=256, data=b"alice").digest(), "big")
EOA = bytes.fromhex("328809Bc894f92807417D2dAD6b7C998c1aFdac6")
DELEGATE = bytes.fromhex("c7183455a4C133Ae270771860664b6B7ec320bB1")
PAYMASTER = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")


def x(b):
    return "0x" + b.hex()


def steps(owner, pk):
    """(name, bytes to send, digest, leanSPHINCS alone?, what the review shows), in the order of the life."""
    both, alone = L.signers(owner, pk), L.signers(None, pk)
    account = L.account_address(FACTORY, PROXY_HASH, both, 0)
    ep = U.ENTRY_POINT_V09
    pay = U.pay(account, 0, RECIPIENT, 1_500_000_000_000_000_000)
    rotate = dict(pay, nonce=1, callData=U.batch([(account, 0, L.call_set_signers(alone))]))
    pay2, pay3 = dict(pay, nonce=2), dict(pay, nonce=3)
    order = U.k(b"order")
    authorization = k1.sign(EOA_KEY, L.sponsored_setup_hash(CHAIN, EOA, DELEGATE, both))
    first = dict(sender=EOA, nonce=0, initCode=L.MARKER_7702 + L.call_initialize_sponsored(both, authorization), callData=b"",
                 accountGasLimits=U.gas_word(499_999, 250_000), preVerificationGas=450_000,
                 gasFees=U.gas_word(10**9, 2 * 10**9), paymasterAndData=PAYMASTER + U.gas_word(100_000, 0))
    h = lambda op: U.user_op_hash(CHAIN, ep, op)
    w = lambda op: U.wire(CHAIN, ep, op)
    out = [
        ("install", L.wire_install(CHAIN, FACTORY, PROXY_HASH, 0, BOOTLOADER, WALLET, DEADLINE),
         L.migration_hash(CHAIN, account, BOOTLOADER, WALLET, b"", DEADLINE), False,
         ["Action=Install wallet code", "Your account=" + x(account), "Account index=0", "Wallet code=" + x(WALLET),
          "Valid until=2033-05-18 03:33 UTC", "Chain ID=31337"]),
        ("pay", w(pay), h(pay), False, ["Account=" + x(account), "Send=1.5 ETH", "To=" + x(RECIPIENT), "Nonce=0"]),
        ("prove", L.wire_prove(CHAIN, account, alone), L.set_signers_hash(CHAIN, account, alone), True,
         ["Action=Prove new signers", "Account=" + x(account), "New PQ key 1/2=" + x(pk[:20]), "New PQ key 2/2=" + x(pk[20:])]),
        ("rotate", w(rotate), h(rotate), False,
         ["Account change=New signers", "New PQ key 1/2=" + x(pk[:20]), "New PQ key 2/2=" + x(pk[20:]), "Nonce=1"]),
        ("payAlone", w(pay2), h(pay2), True, ["Send=1.5 ETH", "Nonce=2"]),
        ("update", L.wire_update(CHAIN, ep, pay3, WALLET, 2, alone, SECOND),
         L.validation_update_hash(CHAIN, account, WALLET, 2, alone, h(pay3), SECOND), True,
         ["Action=Update, then operation", "Account change=New wallet code", "New code=" + x(SECOND), "Send=1.5 ETH", "Nonce=3"]),
        ("order", L.wire_message(CHAIN, account, order), L.message_hash(CHAIN, account, order), True,
         ["Action=Sign a message hash", "Warning=Content not shown", "Hash 1/2=" + x(order[:16]), "Hash 2/2=" + x(order[16:])]),
        ("eoa", L.wire_delegated(CHAIN, ep, first, DELEGATE), L.delegated_op_hash(CHAIN, ep, first, DELEGATE), False,
         ["Action=Operation of your EOA", "Runs the code=" + x(DELEGATE), "Setup=Stores its signers",
          "New ECDSA key=" + x(owner), "Account=" + x(EOA), "Call=None", "Paymaster=" + x(PAYMASTER)]),
    ]
    return account, authorization, out
