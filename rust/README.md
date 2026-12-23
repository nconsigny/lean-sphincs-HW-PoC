# leanSPHINCS 0.9.0 for Ledger devices

This directory contains two builds of one Rust application: `stand` for the Nano S Plus, and `pr90` for the Nano S Plus, Nano X, Stax and Flex. Both use the same Rust transaction parser, review screens and event loop. They link the C signer and optimized Thumb-2 Keccak through FFI. The build fixes the profile, so no host command can switch the scheme or path.

**Unaudited research code. Use it only with Speculos and public test phrases, or on a device set up with a throwaway recovery phrase.** Any crash of an unsigned app may wipe a device ([../legacy-p99r/SAFETY.md](../legacy-p99r/SAFETY.md)). Neither build is approved by Ledger.

Both builds clear-sign the [LSTX demonstration format](../doc/TRANSACTION.md) in LSX, which no chain accepts. **The `pr90` build also signs for real Ethereum accounts**: the user operations and the other requests of a [lean-account](https://github.com/kassandraoftroy/lean-account), by leanSPHINCS alone or with an ECDSA secp256k1 key ([doc/HYBRID.md](doc/HYBRID.md)). It has run on one Nano S Plus, and an account of that device has run on the test network hegota-devnet-0. The `stand` build and the Nano X, Stax and Flex builds have run in the emulator only.

| Profile | Upstream revision | Public key and message | Signature | Local limit | Fixed derivation path |
|---|---|---:|---:|---:|---|
| `stand` | lean-sphincs commit `898685d` | 36 bytes | 5,646 bytes | 287,700 | `m/19539'/60'/345915949'/0'` |
| `pr90` | lean-sphincs commit `1acb541` | 40 bytes | 6,772 bytes | 130,687 | `m/44'/1272979177'/0'/0'/0'` |

## Build and test

From the repository root, run the following commands.

```sh
rust/build.sh                          # Nano S Plus: stand and pr90
DEVICE=nanox rust/build.sh             # pr90 only; also DEVICE=stax and DEVICE=flex
ACTION=clippy rust/build.sh
rust/check.sh                          # every test that needs no device, on every build above
```

`rust/check.sh` runs, in this order: the shell crate's tests (the parser and the chunk reassembly on random
input), the storage policies under the sanitizers, power loss at every store write and damage to every page
(`rust/powerloss.sh`, about 6 minutes on 16 cores; `SKIP_POWERLOSS=1` leaves it out), then for each device the
review flow against the reference signer, random and malformed APDUs (`tests/apdu_fuzz.py`) and the deepest
stack (`tests/stack.py`). What these show and what they cannot is in [doc/SECURITY.md](doc/SECURITY.md); the
flash footprint and the ways to shrink it are in [doc/FLASH.md](doc/FLASH.md).

The ELFs are in `rust/out/lsf-stand.elf` and `rust/out/lsf-pr90.elf`. The test script records logs and SHA-256 checksums in the same directory. To run one case, use `rust/test.sh pr90 default` or `rust/test.sh stand second`. The tests use two public Speculos fixtures. No wallet or real recovery phrase is needed.

This setup uses the existing rootless builder in `env/builder-rust`, the SDK checkout at `.sdk` (override with `SDK26`), and the Speculos environment from `scripts/speculos-rootless.sh`. The tested versions are Ledger C SDK v26.6.4 at `d56084c`, Rust SDK 1.48.3, the Ledger nightly toolchain dated 2026-09-15 and Speculos 0.27.4. For a fresh builder, use the repository's OCI helper.

```sh
scripts/oci-pull.sh ledgerhq/ledger-app-builder/ledger-app-builder \
    sha256:ed0e669bd02ffe3078305f038ea003c6b280761d1643835332c11b5619a05b05 env/builder-rust
scripts/speculos-rootless.sh setup
```

The native checks require GCC with AddressSanitizer and UndefinedBehaviorSanitizer, Cargo and Clippy. The Rust app has its own build scripts.

## Key handling and consent

- The OS derives a 32-byte child key on demand with SLIP-0010 in Ed25519 mode and the master string `leanSPHINCS seed`. All path components are hardened. The app compares the custom and default derivations and refuses to use a firmware that returns the same result. It rejects zero output. It does not expose a seed, path override or host reset command.
- The `pr90` build implements `leanSPHINCS:160-v1` profile 10. Its Ed25519 install prefix is `44'/1272979177'`. The scheme number is the CRC-32 of the ASCII name `leanSPHINCS`. Account, change and key index are fixed at zero. The OS probe and key derivation both use all five hardened words. The signing frame remains `00 12` followed by `leanSPHINCS:160-v1`.
- This path and master string together are reserved for that scheme. Only the historical `stand` build uses a parameter-derived index. The ELF check verifies each build's install prefix and full path.
- **Compatibility**. The path change gives a different PR #90 key for the same phrase. Use a fresh emulator instance. The app checks the derived public material against the stored key and refuses a mismatch. It provides no migration or rotation. The lifetime counter and recovery limits below still apply.
- The Rust shim and engine clear temporary seed and PRF material. Persisted state includes public tree data, the public key, progress, counters, tags and checksums. The seed and PRF slots remain zero. Both builds reject incompatible storage and refuse key replacement. An interrupted creation can resume with consent.
- The host sends a complete LSTX in one or more chunks. The app parses and validates it, computes Keccak-256 using the OS and displays amount, recipient, fees, chain ID, nonce and the full memo. The message is the 32-byte digest followed by `4c535401`. For PR #90 I extended this domain word with four zero bytes to reach 40 bytes. This is a local LSTX convention. The upstream signature scheme specifies the message length.
- Each review tick advances a bounded slice until the engine reaches its approval barrier. The randomizer and top layer remain incomplete. Only explicit approval for the same message permits completion, verification, counter update and signature retrieval. Rejection aborts and wipes pending work. A detected lock cancels the operation and requires a fresh request.
- To limit secret-dependent work triggered by a host, at most two reviews per app session can precompute between released signatures. Further reviews wait for consent. A successful release restores the allowance. Restarting the app resets this in-memory allowance.

## Host protocol

Use CLA `E0`, short APDUs and big-endian integers. P1 and P2 default to zero. See [the emulator client](tests/review.py) for a complete example.

| INS | Operation |
|---|---|
| `03`, `04` | Read version and name respectively |
| `05` | Read the matching public key. Set P1 to 1 for on-device verification |
| `06` | Submit LSTX. P1 is the zero-based chunk index, P2 is 0x80 when more follows. After approval, receive the message and two-byte signature length |
| `08` | Read up to 240 bytes of the released signature at chunk P1 |
| `09` | Request creation or resumption of a key. The user must confirm |
| `0B` | `pr90` only: read the owner address of the ECDSA secp256k1 key of a hybrid account ([doc/HYBRID.md](doc/HYBRID.md)) |
| `0C` | `pr90` only: submit a request of a lean-account in chunks, as `06`: a user operation, an installation, a proof of signers, a validation update, a message, a frame transaction or the operation of a delegated EOA ([doc/HYBRID.md](doc/HYBRID.md), sections 9 and 10). P2 of the last chunk is 00 for an account with both signers and 01 for one with leanSPHINCS alone. After approval, receive its hash, the ECDSA signature (both signers only) and the two-byte length of the leanSPHINCS signature |
| `0A` | Read the key's state, in 13 bytes: state (1), signatures made (4), limit (4), flags (1), countermeasures (1), key creation in thousandths (2) |

The states of `0A` are 0 no key for the current recovery phrase (also when a stored key is of another phrase), 1 creation interrupted, 2 ready, 4 the store is damaged, 5 the seed cannot be obtained, 7 the counter is lost and the key has signed. Bit 3 of the flags says that a released signature can be read. The countermeasures are `31` for `pr90` and `3F` for `stand`.

There is no test command set. One request signs what the device cannot show, the hash of an ERC-1271 message, and its review says "Content not shown". Rejection returns `6985`. The SDK rejects a second command during transaction review with `6901`. The next signing request invalidates the previously released signature.

## Verification and release limits

The two C profiles share the sliced engine in `../ledger-app/src/crypto/lsf_dev.c`. The original primitives remain alongside it. PR #90 uses `engine/lsf.c` and `engine/lsf.h`. The native harness checks every store write, interruption and resume, wrong seeds, changed approval tokens and messages, cancellation, counter reload and foreign headers. A second harness (`tests/powerloss.c`) cuts key generation and signing at every write, leaves the page in seven states, and damages every page of a ready store. A third (`tests/tagfault.c`) injects faults against the top-layer tags of the `pr90` store.

The signature counter does not fall back. A counter slot that holds neither the expected older record nor an empty slot counts as one signature, so a damaged or half-written record can cost one count of the lifetime and never gives one back. An attacker who can rewrite the app's flash can still put an older store back. Speculos tests compare keys and signatures with the upstream Python implementations, verify the displayed fields, try early approval and repeated rejections, and reject altered signatures and messages. Speculos 0.27.4 cannot reload Rust NVRAM files, so power-cycle persistence is tested in the native harness.

Before any real use, confirm the custom master string and the permanent derivation prefix with Ledger on a disposable device. Recovering a key on a fresh installation restores the same signing key but **does not restore its lifetime counter**. A count per installation cannot enforce the scheme's lifetime limit across restores, updates or multiple devices.

The optimized primitive remains in place pending the firmware change or exception discussed with Ledger. The pre-approval computation and mixed Rust/C implementation still need security review. The `pr90` build runs in the emulator on the Nano X, Stax and Flex as well, with the touch review on the last two. Hardware behavior on every device, the submission manifest (the root one still describes the C app; `.github/workflows/rust_app.yml` is written and not yet run), registration and audit remain open.
