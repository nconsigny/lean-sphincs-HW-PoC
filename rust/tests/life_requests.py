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


# The contracts of lean-account's own tests, as above: the configuration when none is given.
FORGE = dict(chain=CHAIN, entryPoint=x(U.ENTRY_POINT_V09), factory=x(FACTORY), proxyHash=x(PROXY_HASH),
             bootloader=x(BOOTLOADER), wallet=x(WALLET), second=x(SECOND), recipient=x(RECIPIENT), deadline=DEADLINE,
             amountWei=1_500_000_000_000_000_000, verificationGas=1_500_000, callGas=1_000_000,
             preVerificationGas=150_000, maxFee=2 * 10**9, priorityFee=10**9, eoa=True)


def load(path):
    """A configuration from a file (rust/device/chain.py writes one for a live chain)."""
    import json
    return json.loads(open(path).read())


def ether(wei):
    whole, frac = divmod(wei, 10**18)
    return str(whole) + ("." + f"{frac:018d}".rstrip("0") if frac else "") + " ETH"


def date(seconds):
    import datetime
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def operations(cfg, account, alone_signers):
    """The four user operations of the life, by name: pay, rotate, payAlone, and the one of the update."""
    b = lambda name: bytes.fromhex(cfg[name][2:])
    pay = dict(sender=account, nonce=0, initCode=b"", callData=U.batch([(b("recipient"), cfg["amountWei"], b"")]),
               accountGasLimits=U.gas_word(cfg["verificationGas"], cfg["callGas"]),
               preVerificationGas=cfg["preVerificationGas"], gasFees=U.gas_word(cfg["priorityFee"], cfg["maxFee"]),
               paymasterAndData=b"")
    return dict(pay=pay, rotate=dict(pay, nonce=1, callData=U.batch([(account, 0, L.call_set_signers(alone_signers))])),
                payAlone=dict(pay, nonce=2), update=dict(pay, nonce=3))


def steps(owner, pk, cfg=None):
    """(name, bytes to send, digest, leanSPHINCS alone?, what the review shows), in the order of the life."""
    cfg = cfg or FORGE
    b = lambda name: bytes.fromhex(cfg[name][2:])
    chain, ep, wallet, second = cfg["chain"], b("entryPoint"), b("wallet"), b("second")
    both, alone = L.signers(owner, pk), L.signers(None, pk)
    account = L.account_address(b("factory"), b("proxyHash"), both, 0)
    ops = operations(cfg, account, alone)
    order = U.k(b"order")
    h = lambda op: U.user_op_hash(chain, ep, op)
    w = lambda op: U.wire(chain, ep, op)
    sent = ["Send=" + ether(cfg["amountWei"]), "To=" + cfg["recipient"].lower()]
    fees = "Max fees=" + ether((cfg["verificationGas"] + cfg["callGas"] + cfg["preVerificationGas"]) * cfg["maxFee"])
    where = "Chain ID=" + str(chain)
    out = [
        ("install", L.wire_install(chain, b("factory"), b("proxyHash"), 0, b("bootloader"), wallet, cfg["deadline"]),
         L.migration_hash(chain, account, b("bootloader"), wallet, b"", cfg["deadline"]), False,
         ["Action=Install wallet code", "Your account=" + x(account), "Account index=0", "Wallet code=" + x(wallet),
          "Valid until=" + date(cfg["deadline"]), where]),
        ("pay", w(ops["pay"]), h(ops["pay"]), False, ["Account=" + x(account)] + sent + [fees, where, "Nonce=0"]),
        ("prove", L.wire_prove(chain, account, alone), L.set_signers_hash(chain, account, alone), True,
         ["Action=Prove a signer list", "Account=" + x(account), "Signers after=1: PQ", "Signer 1=PQ, this device's key", where]),
        ("rotate", w(ops["rotate"]), h(ops["rotate"]), False,
         ["Account=" + x(account), "Account change=New signers", "Signers after=1: PQ", "Signer 1=PQ, this device's key",
          fees, where, "Nonce=1"]),
        ("payAlone", w(ops["payAlone"]), h(ops["payAlone"]), True, ["Account=" + x(account)] + sent + [where, "Nonce=2"]),
        ("update", L.wire_update(chain, ep, ops["update"], wallet, 2, alone, second),
         L.validation_update_hash(chain, account, wallet, 2, alone, h(ops["update"]), second), True,
         ["Action=Update, then operation", "Account change=New wallet code", "New code=" + x(second), "Account=" + x(account)]
         + sent + [where, "Nonce=3"]),
        ("order", L.wire_message(chain, account, order), L.message_hash(chain, account, order), True,
         ["Action=Sign a message hash", "Warning=Content not shown", "Account=" + x(account), "Hash 1/2=" + x(order[:16]),
          "Hash 2/2=" + x(order[16:]), where]),
    ]
    authorization = b""
    if cfg.get("eoa"):
        # An EOA of lean-account's tests that delegates to the wallet (test_device_7702): its own key signs the setup.
        authorization = k1.sign(EOA_KEY, L.sponsored_setup_hash(chain, EOA, DELEGATE, both))
        first = dict(sender=EOA, nonce=0, initCode=L.MARKER_7702 + L.call_initialize_sponsored(both, authorization),
                     callData=b"", accountGasLimits=U.gas_word(499_999, 250_000), preVerificationGas=450_000,
                     gasFees=U.gas_word(10**9, 2 * 10**9), paymasterAndData=PAYMASTER + U.gas_word(100_000, 0))
        out.append(("eoa", L.wire_delegated(chain, ep, first, DELEGATE), L.delegated_op_hash(chain, ep, first, DELEGATE), False,
                    ["Action=Operation of your EOA", "Runs the code=" + x(DELEGATE), "Setup=Stores its signers",
                     "Signers after=2: ECDSA + PQ", "Signer 1=ECDSA, this device's key", "Signer 2=PQ, this device's key",
                     "Account=" + x(EOA), "Call=None", "Paymaster=" + x(PAYMASTER)]))
    return account, authorization, out
