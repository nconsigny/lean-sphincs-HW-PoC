"""A user operation of ERC-4337 (EntryPoint v0.9) for a lean-account, written independently of the app:
its hash, the ERC-7821 call data of a batch, and the bytes the app is sent (doc/HYBRID.md)."""

from Crypto.Hash import keccak

ENTRY_POINT_V09 = bytes.fromhex("433709009B8330FDa32311DF1C2AFA402eD8D009")
BATCH_MODE = bytes([1]) + bytes(31)


def k(data):
    return keccak.new(digest_bits=256, data=data).digest()


def word(x):
    if isinstance(x, int):
        return x.to_bytes(32, "big")
    return bytes(32 - len(x)) + x  # an address, left-padded


DOMAIN_TYPE = k(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
OP_TYPE = k(
    b"PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,"
    b"uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
)


def user_op_hash(chain_id, entry_point, op):
    domain = k(DOMAIN_TYPE + k(b"ERC4337") + k(b"1") + word(chain_id) + word(entry_point))
    struct = k(
        OP_TYPE + word(op["sender"]) + word(op["nonce"]) + k(op["initCode"]) + k(op["callData"])
        + op["accountGasLimits"] + word(op["preVerificationGas"]) + op["gasFees"] + k(op["paymasterAndData"])
    )
    return k(b"\x19\x01" + domain + struct)


def _bytes(b):
    return word(len(b)) + b + bytes(-len(b) % 32)


def batch(calls):
    """execute(bytes32 mode, bytes executionData) with executionData = abi.encode((address,uint256,bytes)[])."""
    heads, tails, off = b"", b"", 32 * len(calls)
    for target, value, data in calls:
        item = word(target) + word(value) + word(96) + _bytes(data)
        heads += word(off)
        tails += item
        off += len(item)
    execution = word(32) + word(len(calls)) + heads + tails
    return bytes.fromhex("e9ae5c53") + BATCH_MODE + word(64) + _bytes(execution)


def erc20_transfer(to, amount):
    return bytes.fromhex("a9059cbb") + word(to) + word(amount)


def gas_word(high, low):
    return high.to_bytes(16, "big") + low.to_bytes(16, "big")


def wire(chain_id, entry_point, op):
    """What the host sends: version 1, the fixed fields, then the three byte strings, each after its length."""
    out = bytes([1]) + chain_id.to_bytes(8, "big") + entry_point + op["sender"] + word(op["nonce"])
    out += op["accountGasLimits"] + word(op["preVerificationGas"]) + op["gasFees"]
    for name in ("initCode", "callData", "paymasterAndData"):
        out += len(op[name]).to_bytes(2, "big") + op[name]
    return out


def pay(sender, nonce, to, wei):
    return dict(sender=sender, nonce=nonce, initCode=b"", callData=batch([(to, wei, b"")]),
                accountGasLimits=gas_word(1_500_000, 1_000_000), preVerificationGas=150_000,
                gasFees=gas_word(10**9, 2 * 10**9), paymasterAndData=b"")


if __name__ == "__main__":
    # The operation lean-account's own test prints (forge test --mc DeviceTest --mt test_emit) and its hash.
    op = pay(bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211"), 0,
             bytes.fromhex("006217c47ffA5Eb3F3c92247ffFE22AD998242c5"), 1_500_000_000_000_000_000)
    assert op["callData"].hex() == (
        "e9ae5c5301" + "00" * 31 + word(64).hex() + word(224).hex() + word(32).hex() + word(1).hex() + word(32).hex()
        + word(bytes.fromhex("006217c47ffA5Eb3F3c92247ffFE22AD998242c5")).hex() + word(1_500_000_000_000_000_000).hex()
        + word(96).hex() + word(0).hex()), op["callData"].hex()
    h = user_op_hash(31337, ENTRY_POINT_V09, op)
    assert h.hex() == "26c9e58323087dd1df491011a9bf2315ffafa39527cffa2cc46e7d1e8c1a18c3", h.hex()
    print("PASS userop_ref: the call data and the userOpHash of lean-account's test, wire", len(wire(31337, ENTRY_POINT_V09, op)), "bytes")
