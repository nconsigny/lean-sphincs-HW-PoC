"""A frame transaction of EIP-8141 at ethereum/EIPs 9d3f9505, the revision hegota-devnet-1 pins, written
independently of the app: its RLP, the copy with the proofs left out that is hashed, and the 40-byte
signature hash (SHAKE256). `python tests/frame_ref.py VECTOR.json` checks it against the EIP's own vector
(assets/eip-8141/mixed-signatures.json at that revision)."""

import hashlib

from userop_ref import word

SECP256K1_VERIFIER = bytes(18) + bytes.fromhex("81a1")
LEANSPHINCS_VERIFIER = bytes(18) + bytes.fromhex("81a3")
DEFAULT, VERIFY, SENDER, PROOF = 0, 1, 2, 3


def rlp(x):
    if isinstance(x, int):
        x = x.to_bytes((x.bit_length() + 7) // 8, "big")
    if isinstance(x, (bytes, bytearray)):
        if len(x) == 1 and x[0] < 0x80:
            return bytes(x)
        return _len(len(x), 0x80) + bytes(x)
    body = b"".join(rlp(i) for i in x)
    return _len(len(body), 0xC0) + body


def _len(n, base):
    if n < 56:
        return bytes([base + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(b)]) + b


def frame(mode, target, data, flags=0, execution=30000, state=0, value=0):
    return [mode, flags, target, [execution, state], value, data]


ELIDED_FLAG = 0x40


def elided_proof(target, claim, proof_len, execution=30000):
    """A proof frame as it is hashed: the flag of an elided proof, and the claim followed by the proof's length."""
    return frame(PROOF, target, claim + proof_len.to_bytes(4, "big"), flags=ELIDED_FLAG, execution=execution)


def ecdsa_proof(owner):
    """A proof frame of the ECDSA key over the signature hash, its proof (65 bytes) left out."""
    return elided_proof(SECP256K1_VERIFIER, bytes([32, 32]) + bytes(12) + owner + bytes(32), 65, 3100)


def leansphincs_proof(pk):
    return elided_proof(LEANSPHINCS_VERIFIER, bytes([40, 40]) + pk + bytes(40), 6772, 23600)


def elided(chain, nonce, sender, frames, max_fee, priority):
    """The RLP that is hashed, after the type byte: [chain, [], nonce, sender, frames, [fees], []]."""
    return rlp([chain, [], nonce, sender, frames, [max_fee, priority], []])


def sig_hash_40(payload):
    return hashlib.shake_256(bytes([6]) + payload).digest(40)


def wire(payload):
    return bytes([6]) + payload


def call_set_signers(lst):
    from lean_ref import encode_signers
    return bytes.fromhex("2be7fe01") + word(32) + encode_signers(lst)


def call_set_signers_and_migrate(lst, target):
    from lean_ref import encode_signers
    enc = encode_signers(lst)
    return bytes.fromhex("9377651f") + word(96) + word(target) + word(96 + len(enc)) + enc + word(0)


if __name__ == "__main__":
    import json
    import sys
    v = json.load(open(sys.argv[1]))
    pre = bytes.fromhex(v["signingPreimage"][2:])
    # The vector's transaction, built again here from its fields.
    owner = bytes.fromhex("7e5f4552091a69125d5dfcb7b8c2659029395bdf")
    pk = bytes.fromhex(v["resolvedClaims"][1][6:86]) if "resolvedClaims" in v else None
    resolved = [bytes.fromhex(c[2:]) for c in v["resolvedClaims"]] if "resolvedClaims" in v else None
    pk = pk if resolved else bytes.fromhex("7738fcd7f59fb18e3bbc9fd651c118d08f24fa60061fe4e5792cf79cf3fd4b17397b1206a7a180c2")
    frames = [elided_proof(SECP256K1_VERIFIER, bytes([32, 32]) + bytes(12) + owner + bytes(32), 65, 0x0c1c),
              elided_proof(LEANSPHINCS_VERIFIER, bytes([40, 40]) + pk + bytes(40), 6772, 0x5c30),
              frame(VERIFY, b"", b"", flags=3, execution=0xea60),
              frame(SENDER, bytes.fromhex("33" * 20), bytes.fromhex("0102"), execution=0x7530)]
    payload = elided(1, 7, bytes.fromhex("11" * 20), frames, 0x0de0b6b3a7640000, 0x3b9aca00)
    assert bytes([6]) + payload == pre, "the preimage of the EIP's vector"
    assert sig_hash_40(payload).hex() == v["wideSigHash"][2:] and sig_hash_40(payload)[:32].hex() == v["sigHash"][2:]
    print("PASS frame_ref: the signing preimage and the 40-byte signature hash of the EIP's vector (9d3f9505)")
