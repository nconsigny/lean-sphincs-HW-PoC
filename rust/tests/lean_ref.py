"""The digests a lean-account asks its signers for, beyond a user operation, written independently of the
app (github.com/kassandraoftroy/lean-account at c7b41de): the account's address, the installation digest,
the proof of possession of a signer list, the validation update, an ERC-1271 message. And the bytes the app
is sent for each (doc/HYBRID.md)."""

from userop_ref import k, word

ECDSA_VERIFIER = bytes.fromhex("A4D8b5E9518Aa5969b713bc2d2F61aFA72857C7c")
LEAN_SPHINCS_VERIFIER = bytes.fromhex("8B65d154C18d2C7c6657D96aD402AEB2f4F79091")
DOMAIN_TYPE = k(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")


def _bytes(b):
    return word(len(b)) + b + bytes(-len(b) % 32)


def signers(owner, pk):
    """The default list (the ECDSA key, then leanSPHINCS), or leanSPHINCS alone when owner is None."""
    out = [(LEAN_SPHINCS_VERIFIER, pk)]
    return out if owner is None else [(ECDSA_VERIFIER, owner)] + out


def encode_signers(lst):
    """abi.encode of a Signer[] (address verifier, bytes key), without the leading offset."""
    heads, tails, off = b"", b"", 32 * len(lst)
    for verifier, key in lst:
        item = word(verifier) + word(64) + _bytes(key)
        heads += word(off)
        tails += item
        off += len(item)
    return word(len(lst)) + heads + tails


def account_address(factory, proxy_hash, lst, index):
    salt = k(word(64) + word(index) + encode_signers(lst))  # abi.encode(initial, deploymentNonce)
    return k(b"\xff" + factory + salt + proxy_hash)[12:]


def typed(name, chain, contract, struct_hash):
    domain = k(DOMAIN_TYPE + k(name) + k(b"1") + word(chain) + word(contract))
    return k(b"\x19\x01" + domain + struct_hash)


def migration_hash(chain, account, bootloader, implementation, init_data, deadline):
    t = k(b"Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)")
    return typed(b"Bootloader", chain, account,
                 k(t + word(bootloader) + word(implementation) + k(init_data) + word(deadline)))


def hash_signers(lst):
    t = k(b"Signer(address verifier,bytes key)")
    return k(b"".join(k(t + word(v) + k(key)) for v, key in lst))


def set_signers_hash(chain, account, lst):
    t = k(b"SetSigners(Signer[] signers)Signer(address verifier,bytes key)")
    return typed(b"LeanAccount", chain, account, k(t + hash_signers(lst)))


def validation_update_hash(chain, account, implementation, nonce, current, user_op_hash, update):
    t = k(b"ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)")
    state = k(word(implementation) + word(nonce) + word(96) + encode_signers(current))
    return typed(b"LeanAccount", chain, account, k(t + b"BL01" + bytes(28) + state + user_op_hash + k(update)))


def sponsored_setup_hash(chain, eoa, implementation, lst):
    """What the EOA's own key signs for its first, sponsored operation (EIP-7702)."""
    t = k(b"Initialize4337(address implementation,Signer[] signers)Signer(address verifier,bytes key)")
    return typed(b"LeanAccount", chain, eoa, k(t + word(implementation) + hash_signers(lst)))


def call_initialize_sponsored(lst, authorization):
    enc = encode_signers(lst)
    return bytes.fromhex("de10cfd6") + word(64) + word(64 + len(enc)) + enc + _bytes(authorization)


MARKER_7702 = bytes.fromhex("7702") + bytes(18)


def delegated_op_hash(chain, entry_point, op, delegate):
    """userOpHash of an EOA with an EIP-7702 delegation: the delegate in the place of the marker."""
    from userop_ref import user_op_hash
    assert op["initCode"][:20] == MARKER_7702
    return user_op_hash(chain, entry_point, dict(op, initCode=delegate + op["initCode"][20:]))


def wire_delegated(chain, entry_point, op, delegate):
    from userop_ref import wire
    return bytes([7]) + wire(chain, entry_point, op)[1:] + delegate


def message_hash(chain, account, h):
    return typed(b"LeanAccount", chain, account, k(k(b"AccountMessage(bytes32 hash)") + h))


def next_and_no_proofs(lst):
    """abi.encode(next, proofs) with an empty proofs array."""
    enc = encode_signers(lst)
    return word(64) + word(64 + len(enc)) + enc + word(0)


def call_set_signers(lst):
    return bytes.fromhex("d61d755f") + next_and_no_proofs(lst)


def call_migrate(target):
    return bytes.fromhex("c3fbb6fd") + word(target) + word(64) + word(0)


def call_set_signers_and_migrate(lst, target):
    enc = encode_signers(lst)
    return (bytes.fromhex("9f20f0bc") + word(128) + word(128 + len(enc)) + word(target) + word(160 + len(enc)) + enc
            + word(0) + word(0))


# ---- what the app is sent ----

def wire_install(chain, factory, proxy_hash, index, bootloader, implementation, deadline):
    return (bytes([2]) + chain.to_bytes(8, "big") + factory + proxy_hash + word(index) + bootloader + implementation
            + deadline.to_bytes(8, "big"))


def wire_signers(lst):
    return bytes([len(lst)]) + b"".join(v + bytes([len(key)]) + key for v, key in lst)


def wire_prove(chain, account, lst):
    return bytes([3]) + chain.to_bytes(8, "big") + account + wire_signers(lst)


def wire_update(chain, entry_point, op, source, nonce, current, update):
    from userop_ref import wire
    return (bytes([4]) + wire(chain, entry_point, op)[1:] + source + nonce.to_bytes(8, "big") + wire_signers(current)
            + len(update).to_bytes(2, "big") + update)


def wire_message(chain, account, h):
    return bytes([5]) + chain.to_bytes(8, "big") + account + h


if __name__ == "__main__":
    # The values lean-account's contracts print for the emulator's two keys (test/Device.t.sol, test_emit_digests,
    # in a scratch copy of that repository): the reference above gives the same.
    owner = bytes.fromhex("517e1f9dba1d15d9636d19ecf216fe9e3c21d596")
    pk = bytes.fromhex("f8f51be54fa2eab46034bf639d5b12eadd84394fc79d24ef176c7b29e2e50fc6e55bfd2986f9dcd1")
    factory = bytes.fromhex("F62849F9A0B5Bf2913b396098F7c7019b51A820a")
    proxy = bytes.fromhex("bb99b1e35d4476bc9286aeaf413cfd70f9a775f2ce1a68b972b7e64b8950f5dc")
    boot = bytes.fromhex("4f81992FCe2E1846dD528eC0102e6eE1f61ed3e2")
    impl = bytes.fromhex("c7183455a4C133Ae270771860664b6B7ec320bB1")
    live = bytes.fromhex("1d1499e622D69689cdf9004d05Ec547d650Ff211")
    both, alone = signers(owner, pk), signers(None, pk)
    account = account_address(factory, proxy, both, 0)
    assert account.hex() == "eb15f1300213afdc633932aae8ad7e9f0a6972f6", account.hex()
    assert account_address(factory, proxy, both, 7).hex() == "e39fc0600d493b9b383f8c83271c7dd76b40c54b"
    assert account_address(factory, proxy, alone, 0).hex() == "3a54b65cb9c416f770707d79dd4f2a1e0cea2ea8"
    assert migration_hash(31337, account, boot, impl, b"", 2000000000).hex() == \
        "f635d7a22b99dc25ea1ead163c8743590b2e53e1113f70dfefc724964cf95112"
    assert set_signers_hash(31337, live, alone).hex() == "91f5092e05224ceaca752e45feb407299b22fb325623ad99def0221031686ea4"
    assert message_hash(31337, live, k(b"order")).hex() == "77a1ac084b7869b7024a4d9446c014caeda0b09ad0bcfed1db0dff7e2b085af8"
    assert validation_update_hash(31337, live, impl, 0, both, k(b"userOpHash"), impl).hex() == \
        "3ce8bf886db42df95f552604c3a3fa072eca770deda4ed72a583ed29bd390cdd"
    # An EOA that delegates (test_device_7702): what its own key signs, and its first operation's hash.
    eoa = bytes.fromhex("328809Bc894f92807417D2dAD6b7C998c1aFdac6")
    assert sponsored_setup_hash(31337, eoa, impl, both).hex() == "bac2ef5919c68a899377b5acab3c1afe8206ef87afdea6d6e30f9793dc461587"
    print("PASS lean_ref: the account addresses and the five digests of lean-account's contracts")
