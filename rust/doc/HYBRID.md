# Design: signing a user operation with ECDSA k1 and leanSPHINCS

State: 2026-12-21. Implemented in the `pr90` build for the lean-account of
github.com/kassandraoftroy/lean-account (commit `c7b41de`); sections 8 to 12 say what is in and what is not,
and section 11 what a Nano S Plus has signed on a test network. It follows the decisions of 2026-12-20: one app and one review produce both signatures;
the k1 key comes from a hardened derivation under a master key string of its own; the ERC-4337 user
operation comes first, the frame transaction later.

**Shown to work:** a user operation signed by the app in the emulator passes that repository's own
contracts, for a default account made of the app's two keys and for an account of its leanSPHINCS key
alone. The EntryPoint v0.9 runs the operation and the payment goes through (`tests/hybrid.py` writes the fixture; `test/Device.t.sol`, kept in a scratch copy of
that repository, runs it).

## Open points, with the default this design takes

| # | Point | Default taken |
|---|---|---|
| 1 | The master key string of the k1 key | `leanSPHINCS k1 seed` (19 ASCII bytes) |
| 2 | The 40-byte message leanSPHINCS signs for a user operation | `userOpHash` then eight zero bytes |
| 3 | A call the app cannot decode | Shown as "Unverified call" with the target, the value and the data's hash; refused unless a setting on the device allows it |
| 4 | Which EntryPoints | v0.9 at `0x433709009B8330FDa32311DF1C2AFA402eD8D009` only; any chain, the chain ID shown |
| 5 | The LSTX demonstration format | Removed from this build when the user operation is in |
| 6 | Account and index (rule 6 of the wallet document: index n + 1 after a restore) | Account 0, index 0 for both keys, as today |

Point 2 depends on lean-account, which still pins the 36-byte parameter set (hash then four zero bytes). The
app must sign what the account's verifier checks: lean-account moves first.

## 1. Keys

Two trees from the same recovery phrase, independent of each other and of the phrase's other keys:

| Key | Master key string | Path | Use of the 32 bytes |
|---|---|---|---|
| leanSPHINCS | `leanSPHINCS seed` | `m/44'/1272979177'/0'/0'/0'` | The scheme's seed S (unchanged) |
| ECDSA secp256k1 | `leanSPHINCS k1 seed` | `m/44'/1272979177'/0'/0'/0'` | The private scalar d |

- The derivation is the one of the wallet document: HMAC-SHA512, every step hardened, the child key taken as
  is. The OS computes it; the app declares one path prefix, `44'/1272979177'`, and needs no other.
- d must be between 1 and the order of the curve minus 1. Otherwise the app refuses (it does not retry): the
  chance is about 2^-128.
- The k1 key is never S, never an ancestor of an S, and no node of the leanSPHINCS tree gets a public key:
  the wallet document's rules hold as they are written. An ECDSA signature exposes the k1 public key, and with
  it, to a quantum computer, d. That gives nothing of the other tree.
- At start the app checks, as it does today for the first string, that the three derivations differ pairwise:
  the two strings and the OS's default. A firmware that ignores a string is refused.
- The k1 key has no extended public key: one key per account and index, nothing derived from it in public.
- The owner address is `keccak256(X ‖ Y)[12..32)` of this key. It is not the user's Ethereum address, and an
  ordinary Ethereum wallet cannot derive it. An EOA that migrates keeps its own key in the Ethereum app.

The wallet document is upstream's. It needs a companion text for the k1 key (the string, the validity rule,
that the two trees share a path shape), or lean-account's documentation carries it.

## 2. What is signed

    userOpHash = keccak256(0x1901 ‖ domainSeparator ‖ structHash)
    domainSeparator = keccak256(abi.encode(typeHash("EIP712Domain(string name,string version,uint256 chainId,
                      address verifyingContract)"), keccak256("ERC4337"), keccak256("1"), chainId, entryPoint))
    structHash = keccak256(abi.encode(PACKED_USEROP_TYPEHASH, sender, nonce, keccak256(initCode),
                 keccak256(callData), accountGasLimits, preVerificationGas, gasFees, hash(paymasterAndData)))

as EntryPoint v0.9 computes it. The app computes every hash itself from the fields the host sends. It never
signs a hash the host gives it.

| Signature | Message | Form |
|---|---|---|
| ECDSA | `userOpHash` | `r ‖ s ‖ v`, 65 bytes, s in the lower half, v 27 or 28, deterministic nonce (RFC 6979) |
| leanSPHINCS | `userOpHash ‖ 00 00 00 00 00 00 00 00` | 6,772 bytes |

The host assembles the account's `signature`: `0x0041 ‖ ECDSA ‖ 0x1a74 ‖ leanSPHINCS`.

Not supported at first, and refused: an `initCode` that marks an EIP-7702 account (the EntryPoint then hashes
something else), and a paymaster signature suffix.

## 3. What the user sees

One review. The fields are decoded on the device from the bytes that are hashed, so the screens and the
signatures are about the same thing.

| Screen | From |
|---|---|
| Account | `sender` |
| What it does | `callData`, decoded as below |
| Max fees | (the gas limits and `preVerificationGas`) x `maxFeePerGas`, in ETH |
| Network | `chainId` |
| Creates the account | Shown when `initCode` is not empty |
| Paymaster | Its address, when `paymasterAndData` is not empty |
| Nonce | `nonce` (key and sequence) |

`callData` the app decodes:

| Call | Shown as |
|---|---|
| `execute(target, value, "")` | Send `value` ETH to `target` |
| `execute(token, 0, transfer(to, amount))` | Token transfer: the token contract, `to`, the raw `amount` (the app knows no token's decimals) |
| `execute(sender, 0, removeSigner / addSigner / upgradeToAndCall ...)` | A warning screen naming the change: a signer removed or added, the account's code replaced |
| `executeBatch(calls)` | Each call as above, up to a fixed number; more is refused |
| Anything else | "Unverified call": target, value, the hash of the data (open point 3) |

## 4. Protocol

New commands next to the existing ones (which keep their numbers):

| Command | Does |
|---|---|
| Get the k1 address | Returns the 20-byte owner address; with P1 = 1 shows it on the device first |
| Sign a user operation | The fields in chunks: the fixed part (chain ID, EntryPoint, sender, nonce, gas fields), then `initCode`, `callData`, `paymasterAndData`, each with its length first |

`callData` can be longer than the app's buffer. The app hashes it as it arrives and keeps only what it needs
to display (the outer call, and the inner calls it decodes). A field longer than a fixed limit of what can be
displayed is still hashed whole; what is not decoded falls under "Unverified call".

After approval the answer is `userOpHash`, the ECDSA signature, and the length of the leanSPHINCS signature,
which the host then reads in chunks as today.

## 5. Consent, order and the counter

- The leanSPHINCS work starts when the review appears, as today. Nothing of either signature is readable
  before the approval of that hash.
- After approval: the ECDSA signature is computed (a few milliseconds), then the leanSPHINCS signature is
  completed, verified and counted. Both are released together, or neither: an error after the ECDSA
  signature was computed wipes it.
- One approval is one count of the leanSPHINCS key's lifetime, as today. The k1 key has no limit.
- A rejection, a lock or an error wipes d, S and all working values.

## 6. What it changes in the app

| Part | Change |
|---|---|
| `lsf-shell` | A user-operation parser and the EIP-712 hashing, with the randomised tests the LSTX parser has; the LSTX parser goes (open point 5) |
| `src/platform.rs`, the shim | The second derivation, the scalar check, the three-way difference test, ECDSA through the OS |
| The engine | Nothing: it signs a 40-byte message |
| Flash | The OS provides ECDSA and Keccak; a few KB for the parser and the screens |
| Tests | Vectors against lean-account's own contracts (a signature the device makes must pass `validateUserOp`); the emulator suites; a device session |

## 7. Not in this design

- The frame transaction of EIP-8141 (later; the same keys and the same review).
- More than one account or index, and the move to index n + 1 after a restore.
- Migrating an existing EOA with its own key as the ECDSA signer: that key stays in the Ethereum app.
- Token names and decimals, ENS names, contract metadata.

## 8. What is implemented (2026-12-21)

| Part | State |
|---|---|
| The k1 key: derivation under `leanSPHINCS k1 seed`, the scalar check, the three derivations pairwise different | In (`shim/lsf_platform.c`); the address equals the test's own derivation |
| `0B`: the k1 owner address | In. Not shown on the device yet (P1 = 1 is refused) |
| `0C`: a user operation in chunks, one review, both signatures | In |
| `0C` for an account with leanSPHINCS alone (no ECDSA signer) | In: P2 of the last chunk is `01` (it is `00` for both signers). The review says "Signed by: leanSPHINCS" or "Signed by: ECDSA + leanSPHINCS"; the answer is `userOpHash (32) | 1a74`, and the account's `signature` is `1a74 | leanSPHINCS signature`. The two kinds can be signed in any order: they use the same leanSPHINCS key and counter |
| The progress bar (`src/platform.rs`, `progress_bar`) | On every review in which leanSPHINCS signs: `06`, and `0C` in either kind |
| The hash | In (`lsf-shell/src/userop.rs`), equal to the EntryPoint's on lean-account's own test operation and on 160 generated ones |
| The message leanSPHINCS signs | The hash then eight zero bytes: what lean-account's verifier checks |
| The call data | lean-account executes ERC-7821 batches: `execute(bytes32 mode, bytes executionData)` in the atomic batch mode, with `abi.encode((address,uint256,bytes)[])`. Up to four calls, each a payment or an ERC-20 `transfer`, in the one layout a standard encoder writes |
| Everything else in the call data | Refused (`6A80`): there is no device setting yet, and the account's own calls (replace the signers, migrate) are not decoded |
| Other refusals | Another EntryPoint, a nonce key, an EIP-7702 `initCode`, a paymaster signature, an amount or a fee of 2^96 wei or more |
| The operation's size | At most 2,048 bytes, kept whole in RAM: it is not hashed as it arrives |
| The LSTX demonstration format | Still there (`06`): the two messages cannot be confused, one ends in `LST 01` and zeros, the other in eight zeros |

What the host sends for `0C`, in chunks of at most 255 bytes (P1 the chunk's number, P2 `80` when more
follows):

    01 | chain ID (8) | EntryPoint (20) | sender (20) | nonce (32) | accountGasLimits (32) |
    preVerificationGas (32) | gasFees (32) | len (2) initCode | len (2) callData | len (2) paymasterAndData

The answer after the approval: `userOpHash (32) | r | s | v (65) | 1a74`, then the leanSPHINCS signature
through `08` as before. The account's `signature` is `0041 | r | s | v | 1a74 | leanSPHINCS signature`.

Tests: `lsf-shell/tests/userop.rs` (vectors worked out by `tests/gen_userop_vectors.py`, every single-bit
change of accepted operations, random bytes), `tests/hybrid.py` in the emulator, the two commands in
`tests/apdu_fuzz.py`. Not done: a device session, the touch devices' review of an operation beyond the
random-APDU test, the validation-update signature (`BL01`), ERC-1271 messages, installation digests.

## 9. The other requests of a lean-account (2026-12-21)

`0C` takes five kinds of request, told apart by the first byte of what is sent. Each has one review and
gives the 32-byte digest, signed by ECDSA (when the account has both signers) and by leanSPHINCS over the
digest and eight zero bytes. The device computes every digest from the fields; it never signs a digest it
is given.

| First byte | Request | What follows | Digest |
|---|---|---|---|
| `01` | A user operation | Section 8 | `userOpHash` |
| `02` | The installation of a wallet | chain ID (8), factory (20), the proxy's init code hash (32), the account's index (32), bootloader (20), wallet code (20), deadline (8) | `Migrate`, domain "Bootloader" |
| `03` | The proof of possession of a list of signers | chain ID (8), account (20), the list | `SetSigners`, domain "LeanAccount" |
| `04` | A user operation with a validation update (`BL01`) | the operation as in `01`, the wallet code in use (20), the update nonce (8), the current list, the update after its length (2) | `ValidationUpdate`, domain "LeanAccount" |
| `05` | A message of an application (ERC-1271) | chain ID (8), account (20), the application's hash (32) | `AccountMessage`, domain "LeanAccount" |

A list is its count on one byte, then for each signer the verifier (20), the key's length on one byte, the
key.

- **The installation is of the device's own account.** The account is not sent. The device takes its two
  keys (or leanSPHINCS alone) under lean-account's two default verifiers as the initial signers, and works
  out the CREATE2 address the factory gives them at that index. The review shows it as "Your account", and
  the digest is of that account. The factory and the proxy's hash come from the host: with others the
  address is another, and a signature for it opens nothing else.
- **The account's own calls** in a user operation: `setSigners4337(next, [])` as a call of the account to
  itself inside a batch; `migrate(target, "")` and `setSignersAndMigrate4337(next, [], target, "")` as the
  whole call data. The review shows "Account change" and then the new signers (an ECDSA key as its address,
  a leanSPHINCS key in two halves) and the new code. The bytes must be the one encoding of what is shown.
- **Proofs are never inline.** A list is proved beforehand (`03`, then `proveSigners4337` by anyone) and
  adopted with an empty proof array: an inline leanSPHINCS proof would not fit the 2,048 bytes, nor the
  mempool's limit.
- **Only lean-account's two default verifiers** (`DefaultVerifiers.sol` at `c7b41de`) can be shown as
  signers. A list with another verifier is refused. No setup data (`initData`) is accepted.
- **A message is signed blind**: the review says "Sign a message hash" and "Content not shown", and shows
  the hash in two halves.
- A validation update with no call (`callData` empty) shows "Call: None".

**Shown to work** (`tests/lean.py`, then `test/Device.t.sol`, `DeviceLifeTest`, with `forge test
--isolate` in a scratch copy of that repository): the account of the app's two keys, at the address the
app computed, is installed by a relay with the app's signatures, pays, proves and adopts a list without
ECDSA, pays with leanSPHINCS alone, changes its wallet code in a validation update, and has an ERC-1271
message accepted. Every step runs through that repository's contracts.

## 10. Delegated EOAs and frame transactions (2026-12-21)

| First byte | Request | What follows | What is signed |
|---|---|---|---|
| `07` | A user operation of an EOA with an EIP-7702 delegation | the operation as in `01`, then the delegate (20) | `userOpHash` with the delegate in the place of the marker, as EntryPoint v0.9 computes it |
| `06` | A frame transaction (EIP-8141) | the RLP of the transaction as it is hashed, without its type byte | The 40-byte signature hash: leanSPHINCS signs all of it, ECDSA its first 32 bytes |

**A delegated EOA.** The operation's `initCode` is the 20-byte marker `7702 00..00`, alone or followed by
`initializeSponsored4337(signers, authorization)`: the EOA's first operation, which stores its signers. The
review shows the code the EOA runs and the signers it stores. The authorization is the EOA's own ECDSA
signature of that setup; that key is not the app's, and the device does not check the signature (the account
does). Shown to work: the first, sponsored operation of an EOA, signed by the app in the emulator, passes
lean-account's contracts, and the EOA then has the app's two keys as its signers.

**A frame transaction.** This follows EIP-8141 at ethereum/EIPs `9d3f9505`, the revision hegota-devnet-1
pins (160-bit leanSPHINCS, length-prefixed claims, the SHAKE256 signature hash of 40 bytes). That devnet was
not up on 2026-12-21, and the EIP can still change. (The app first followed pull request 12932 at
soispoke/EIPs `4cebdca`, which hashed a proof frame's data as the list `[claim, the proof's length]`.)

- The device is sent what is hashed: `[chain_id, [], nonce, sender, frames, [max_fee,
  max_priority_fee_per_gas], []]`, each PROOF frame in its elided form (the flag `0x40`, and for data the
  claim followed by the proof's length on 4 bytes). It reads the RLP strictly, shows the transaction, and
  computes `SHAKE256(06 | RLP)` on 40 bytes.
- Accepted: PROOF frames first, each of one of the two protocol verifiers (`0x81a1`, `0x81a3`) over the
  signature hash, with the device's own keys among them; VERIFY frames of the account itself
  (`verifyFrame()` or no data) with their approval shown, or of another account for the payment alone
  ("Paid by"); SENDER frames that are payments, ERC-20 transfers, or `setSigners(next)`, `migrate(target,
  "")`, `setSignersAndMigrate(next, target, "")` of the account to itself.
- Refused: a DEFAULT frame (so the first transaction of a fresh account, which deploys it), a claim over
  an explicit message (so the installation by claims and ERC-1271 by claims), a blob, any other call.
- The gas limits of the frames are not shown: the review shows the maximum total fee, which bounds them.
- The answer holds the first 32 bytes of the hash. The host puts the ECDSA signature into its proof frame
  as `v | r | s` with v 0 or 1 (the app answers `r | s | v` with v 27 or 28).

Tested: `tests/frame_ref.py` reproduces the EIP's own vector at that revision (the signing preimage and the
40-byte hash of `mixed-signatures.json`); the app's parser agrees with it on generated transactions; `tests/frame.py` signs
two transactions in the emulator, and each proof is what the draft's verifier functions accept. There is no
chain to run it on, and lean-account's own tests use a stand-in for the hash: this is as far as it can be
checked today.

Not done: the installation by native claims, `initData`, the first frame transaction of a fresh account,
other verifiers than lean-account's two defaults, `requireUpdateSuccess()` in a batch.

## 11. On a live chain: hegota-devnet-0 (2026-12-21)

hegota-devnet-0 (chain 705632405) has an EntryPoint v0.9, so the ERC-4337 path of section 9 runs there. Its
frame transactions verify the older leanSPHINCS (36-byte keys) under an older revision of EIP-8141, so
section 10's frame transaction cannot be tried on it.

lean-account at `c7b41de`, deployed with its own `script/Deploy.s.sol` (with `--gas-estimate-multiplier 1000`:
the chain charges new code by the byte, EIP-8037):

| Contract | Address |
|---|---|
| EcdsaVerifier | `0xA4D8b5E9518Aa5969b713bc2d2F61aFA72857C7c` |
| LeanSphincs | `0x3ba4F7B769d0853595Ac8F87dAAe56108693C91f` |
| LeanSphincsVerifier | `0x8B65d154C18d2C7c6657D96aD402AEB2f4F79091` |
| Frame helper | `0xB9a833174ae41396dA27837A7204ABf21F3161Ca` |
| UniversalAccountFactory | `0xA1B8052318C2f386FC9262b4bb24848cB7f2c92A` |
| LeanAccount (the bootloader) | `0x8B2DDc992abBd4bAD9CC44ba742E78DB584425bF` |
| LeanAccountWith4337 | `0x69fCD6B7a0489440A28132612815d0e1502F46d8` |
| A second LeanAccountWith4337 (`device/chain.py second`) | `0x0de691f3fdd9383c71a583d7d24edf06fd7a4572` |

The two verifiers are at the addresses the app shows signers for. `device/chain.py` writes the configuration
(`results/device/hegota-config.json`), `device/session.py --life --config` signs for it, and `chain.py
submit` sends the transactions.

With the emulator's keys (`results/device/hegota-emulator-fixture.json`), account
`0xf59e3c150a0ae1e0c93e93a0d19233505e902e81`: installed by relay (tx `0x266e1efc...5447328`), a payment by
both keys (`0x48b9ce4a...7c2b5739`), the list without ECDSA proved (`0xb2305982...4b801c61`) and adopted
(`0x51babd5f...f9e9bf3a`), a payment by leanSPHINCS alone (`0xbd28dd36...8db99630`), other wallet code in a
validation update (`0x28f59705...99ea3c57`), and `isValidSignature` answers `0x1626ba7e`. An operation used
about 0.5 to 0.6 million gas there.

**With the device's keys** (a Nano S Plus, `results/device/life-fixture-20261221-182823.json`), account
`0x431db3a3d345b377843a8cde052b758ed71563e9`, every signature made on the device after its review:

| Step | Transaction |
|---|---|
| Installation, relayed | `0x91ed7752dd26c4531d009da9ee3773650cb9229552a7a025658e781762279da6` |
| Payment by both keys | `0xfe0dbf5c0a16905093962debdad75023f6713a6249094d91229ab63fba87bd68` |
| The list without ECDSA, proved | `0xac74dd4f0292a7710df0fb8cd96ed025965d8d5e40df0b682ca6ea4e1d16c852` |
| That list adopted | `0xc293195d3fd267edab41e79f34bfbbd041370814bb39c0c6cecba9e7b2e2ca70` |
| Payment by leanSPHINCS alone | `0x492855c804ab629013c8d18f05a121ce5609ad494c528ebf0982ca3f5505bf71` |
| Other wallet code, in a validation update | `0xbd28699d0af68e5095701b974316e438b9bec0b67e671d9499300b0dfc3ccaf6` |

`isValidSignature` answers `0x1626ba7e` for the message. The public endpoint answers from nodes a block
apart: `chain.py submit` asks its checks again until they hold, and a run that stopped is run again from
where the chain is.

## 12. How a list of signers is shown (2026-12-21)

A change of signers replaces the whole list, so the review shows the list as it will be: first "Signers
after" with how many and of which kind ("1: PQ", "2: ECDSA + PQ"), then each signer. A key of the device is
named ("Signer 1: PQ, this device's key"); another ECDSA key is shown as its address ("Signer 1 ECDSA") and
another leanSPHINCS key, one key of 40 bytes, in its two halves ("Signer 2 PQ 1/2", "2/2"). Dropping ECDSA
from a default account therefore reads "Signers after: 1: PQ" and "Signer 1: PQ, this device's key".
