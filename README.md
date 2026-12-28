# leanSPHINCS: a post-quantum signer for Ethereum on Ledger devices

> **The app now lives in [nconsigny/app-leansphincs](https://github.com/nconsigny/app-leansphincs): review that one.** It
> is Rust, but for the Keccak assembly. The app in this repository is an older version, 0.9.0, with its signing engine in C.

A Ledger app that signs with [leanSPHINCS](https://github.com/ethereum/lean-sphincs), a hash-based signature that a
quantum computer is not known to break. It signs for a [lean-account](https://github.com/kassandraoftroy/lean-account),
by leanSPHINCS alone or together with an ECDSA secp256k1 key, in one review.

> **Unaudited research code, not approved by Ledger.** Any crash of an unsigned app may wipe a device
> ([legacy-p99r/SAFETY.md](legacy-p99r/SAFETY.md)). Load it only on a device set up with a throwaway recovery phrase.

This repository is where the app was developed. It keeps the device scripts, the records of the device sessions, and a
build with an older revision of the scheme (`app-144`) for the test network hegota-devnet-0.

The app as developed here is in [`rust/`](rust/README.md): a Rust application (screens, parsing, event loop) around a
signing engine in C and Thumb-2 assembly.

| | |
|---|---|
| Scheme | leanSPHINCS as in lean-sphincs commit `1acb541`: 40-byte key, 6,772-byte signature |
| Limit | 130,687 signatures a key. The device counts them; **a restore or a reinstall starts the count again at zero** |
| Keys | From the recovery phrase, at `m/44'/1272979177'/0'/0'/0'`, as in lean-sphincs' `wallet/key-derivation.md`. The phrase must have 24 words, which the app cannot check |
| Signs | ERC-4337 user operations, wallet installation, changes of signers and of code, ERC-1271 messages, EIP-7702 accounts, EIP-8141 frame transactions (a draft) |
| Time | About 17 s a signature on a Nano S Plus, done while you read the review; about 2 minutes to create the key, once |

## What has run where

| | |
|---|---|
| Nano S Plus | Key creation, signatures, a power cycle; an account of the device installed and used on the test network hegota-devnet-0 |
| Nano X, Stax, Flex | Emulator only |
| Frame transactions | Emulator only, against the EIP's test vector: no network that runs this revision was up on 2026-12-23 |

Results, the threat model and what is left open: [rust/doc/SECURITY.md](rust/doc/SECURITY.md). What is signed and what the
screens show: [rust/doc/HYBRID.md](rust/doc/HYBRID.md). Flash use: [rust/doc/FLASH.md](rust/doc/FLASH.md).

## Build and test

```sh
rust/build.sh                    # Nano S Plus; DEVICE=nanox, stax or flex for the others
rust/check.sh                    # every test that needs no device
```

The tools these need are in [rust/README.md](rust/README.md); loading and testing a device in
[rust/device/README.md](rust/device/README.md).

## The rest of the repository

| | |
|---|---|
| `rust/engine`, `tests/signer` | The signing engine the Rust app compiles, and its tests |
| `scripts` | The builder image and the emulator, without Docker or root |
| `doc` | [DESIGN.md](doc/DESIGN.md), the design of the engine; [TRANSACTION.md](doc/TRANSACTION.md), the demonstration format; [C-REFERENCE.md](doc/C-REFERENCE.md), the C app this one replaced, removed on 2026-12-23 and still in the history |
| `legacy-p99r` | The first proof of concept, with its device measurements and the safety record |
| `host`, `leanvm-pow`, `trezor`, `BENCHMARK.md`, `results` | The benchmark this repository is a fork of ([TomWambsgans/hardware-wallet-benchmark](https://github.com/TomWambsgans/hardware-wallet-benchmark)) |

## Licence

[MIT](LICENSE), except the parts that are not ours to license: [NOTICE.md](NOTICE.md). Some of them are compiled into the
app.
