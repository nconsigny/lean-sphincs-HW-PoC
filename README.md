# leanSPHINCS Ledger review builds

**[Rust 0.9.0](rust/README.md)** is the current implementation. Use `rust/build.sh` and `rust/check.sh`; the
binaries go to `rust/out/` (not in the repository). Its `pr90` build has run on one Nano S Plus with a throwaway
recovery phrase ([rust/doc/SECURITY.md](rust/doc/SECURITY.md), section 6). It is unaudited research code, not
approved by Ledger: never load it on a device that holds a real recovery phrase.

The sections below document the C 0.8.0 reference. Its manifest, CI workflows, `scripts/build.sh` and
`dist/` still target C. The Rust application uses SLIP-0010 and supports clear signing only.

---

# leanSPHINCS on a Ledger Nano S Plus

**Status: app 0.8.0 (the C app). It has not run on a device. No build of it is approved for loading**: `scripts/APPROVED-SHA256`
lists no build on purpose, so `scripts/load.sh` refuses every file of `dist/` before it touches a device. Every
result below comes from an emulator (Speculos, Unicorn, qemu) or from native builds of the signer; every time on a
device is a model, not a measurement.

A hardware-wallet signer for **leanSPHINCS**, a post-quantum, hash-based signature for Ethereum: SPHINCS+ (the FIPS
205 layout) with every hash Keccak-256, WOTS+C and FORS one-time keys and 18-byte hashes, on a Ledger Nano S Plus
(firmware 1.6.1, API level 26). The app implements the scheme of **lean-sphincs commit 898685d**, its "standard
users" profile. That commit's Python implementation is copied verbatim as `tests/signer/ref.py` and is the oracle of
every test here. lean-sphincs proves this profile at 143 bits for at most 287,700 signatures per key, which is the
app's lifetime limit (that proof is not checked here).

| | lean-sphincs commit 898685d, standard users' profile |
|---|---|
| structure | FORS under a 3-layer hypertree, heights 18, 5, 5 (top first), h = 28 |
| hash | Keccak-256 truncated to n = 18 bytes; secrets from SHAKE256 of the 32-byte seed |
| FORS / WOTS+C | 16 trees of height 10 / 36 chains of 16, target sum 340 |
| sizes | signature 5,646 bytes, public key 36 bytes (P ‖ root), message 36 bytes |
| signer profile | keeps the first 2^10 leaves of the top tree; rebuilds the two lower trees and the FORS trees for every signature; lifetime limit 287,700 signatures |

What 0.8.0 is, in one paragraph: the app now has the shape of Ledger's C app-boilerplate (a dispatcher, handlers,
NBGL screens, a manifest, Ragger tests, unit tests, fuzzing, CI workflows) and **signs while the user reviews**: the
device shows the standard review of a transaction and computes the signature in small slices while the review is on
screen. Nothing of the signature can be read, and nothing is written to flash, before the user approves; the last
part of the signature is computed only after the approval. The key's seed comes from the device's **recovery
phrase**. The design, which is the contract of this version, is [`doc/DESIGN.md`](doc/DESIGN.md); the commands are
[`doc/APDU.md`](doc/APDU.md), the transaction format [`doc/TRANSACTION.md`](doc/TRANSACTION.md), the changes
[`CHANGELOG.md`](CHANGELOG.md).

## Written in C, although Ledger asks for Rust: not decided

The app is written in C on Ledger's C boilerplate (its Makefile revision, because the device's API level 26 has no
CMake app module). **Ledger's documentation says that new apps should be written in Rust.** Whether this app stays
in C or becomes a Rust shell around the C and assembly signing engine is **not decided by the user** (decision U1
of `doc/DESIGN.md` 16, question L1 for Ledger). The C build is what exists today. Neither choice stops sideloading
on the user's own device; a submission to Ledger could be refused for the language, and for the app's own Keccak
permutation in assembly (requirement R44, question L2).

## Your key and your recovery phrase

- **The key comes back from your recovery phrase.** The app derives the scheme's 32-byte seed from the device's
  recovery phrase (and passphrase, if one is set): the SLIP-21 node of the label `LEANSPHINCS`, then one
  Keccak-256 that binds the scheme revision, the parameter set and a key index (`doc/DESIGN.md` 8.3). From that
  seed on, everything is lean-sphincs commit 898685d unchanged. On any device with this app at the same scheme
  revision and parameter set, the same recovery phrase and passphrase give the same key after one key generation
  (about 100 s by the model): the same public key, and the same signature for the same message. The seed is
  derived again for every operation and never stored.
- **The signature count does not come back, and neither do the first-use records.** They live only in the app's
  storage on this device, which an app update or a reinstall erases. After a restore the device counts from zero
  again: the limit of 287,700 signatures then holds per installation, not per key, and you (or your wallet) must
  keep track of how much the key has signed in all. The device's first signature under each top leaf is checked
  as any first use is, but no longer against what the earlier installation recorded.
- **A restore is not detected.** On a new or updated device the storage is empty, so a restored key reads as a key
  that has never signed, starts at 0 and signs. The device refuses for good a key that has signed and whose count
  is lost within one installation; it cannot see a count lost by a reinstall.
- Replacing the stored key by the key of another recovery phrase or passphrase erases its count (the device asks
  first: "Replace stored key", "Its signature count will be erased."). The count shown ("Signed here: N of 287700")
  and reported to the host is this installation's count since the key was last made here.
- A different scheme revision or parameter set gives a different key from the same phrase, on purpose.
- What the device's own OS does in stage 1 (the derivation call) is not shown by any test here: under Speculos the
  emulator computes BIP39 and SLIP-21 itself.

## What the device shows

- **Home**: "No key yet. Create it from your wallet.", or "leanSPHINCS final app is ready", or the state of a
  stored key (key generation not finished, a key of another recovery phrase, a lost counter). Settings: "Blind
  signing" (off by default). Info: version 0.8.0, developer "leanSPHINCS PoC" (the manifest has no author yet,
  decision U10), "Signed here".
- **Key generation** starts only from the host (GENERATE_KEY) and only after a consent on the device: "Create
  signing key", "Restorable from your recovery phrase.", "Its signature count is not.", then "Generating key n%".
  An interrupted key generation continues ("Finish key creation").
- **A transaction** ("LSTX version 1", a demonstration format of 55 to 510 bytes, `doc/TRANSACTION.md`): "Review
  transaction to send LSX", Amount, To, Max fees, Chain ID, Nonce, Memo (pages the device cuts itself), "Sign
  transaction" / "Reject transaction". The device derives the message m from the transaction itself.
- **A raw 36-byte message** (SIGN_HASH) only with the "Blind signing" setting on, after Ledger's "Blind signing
  ahead" warning, and never one of the class the device derives for transactions.
- **The public key** on request: "Verify leanSPHINCS public key", the 36 bytes in hexadecimal, Confirm / Cancel.

The golden snapshots of these screens are in `tests/standalone/snapshots/nanosp/` (120 images).

## Signing while you review

- When the last chunk of a transaction is in, the device checks that it can sign, shows the review and computes the
  signature in slices of about 500 permutations, one per tick of the 100 ms ticker, while the review is on screen
  (`doc/DESIGN.md` 7). Buttons stay responsive between slices.
- **Held back until the approval**: the randomizer R (the walk that finds it is run again after the approval and
  must land where the first did) and the top layer. Before the approval the engine stops at `LSF_WAIT` with neither
  in its buffer; what it does hold then is the 16 FORS secret values of the message under review (decision U4).
- **Released only after the approval and every check**: the verification of the whole signature, every fault
  check of the next section, the first-use record and the counter written and read back. **No flash write of a
  signature happens before the approval.** A rejection answers `0x6985` and leaves the storage byte for byte as it
  was (`test_sign_reject`, below).
- **The bound on computing before approval** (`doc/DESIGN.md` 7.7): between two released signatures, **at most two**
  signing requests compute before the approval. A third review in a row computes nothing until it is approved (the
  signature is the same; the progress screen after the approval is longer). The count starts again at 2 when the app
  starts and whenever a signature is released. With `make LSF_PRECOMPUTE=0` nothing is computed before any approval.
- **What still runs before every review shown, in every case**: the request is checked by the signature's own first
  step: the seed is derived and checked against the stored key (one permutation), and the signature is begun, two
  permutations with the secret key, the second on the host's message (the base of the randomizer). So "nothing is
  computed before approval" means nothing beyond these two permutations, once per review (decision U20).
- If the user approves at once, the whole signature runs behind "Signing n%" (about 24 s by the model, 27 s at a
  first use). If the review lasted longer than the computation (about 26 s by the model), the answer comes about
  0.3 s after the approval.
- A command sent while an answer is owed is refused by the SDK (`0x6901`); a host must not send while it waits
  (`doc/APDU.md` 2, rule 4). Under Speculos, a command sent during the last slice before the answer often got no reply,
  and was then not executed (`test_a_command_right_after_the_approval`: 25 of 40 tries over five runs of the
  package that wrote it, 4 of 8 in the last run); what a device does then is
  question L14.

## What it costs

Permutation counts are exact (the built app under emulation, equal to the native signer and to the formula of
`doc/DESIGN.md` 6.4). Seconds are **modelled**: `tests/emu/unicorn_app.py` counts the built app's instructions under
Unicorn (10,670.6 per permutation in signing, 10,421.6 in key generation, within 0.06% and 0.01% of 0.7.0's), and the
P99r app's measured device rate gives 16.31 to 16.69 ns an instruction.

| operation | Keccak-f permutations | modelled on the device |
|---|---|---|
| key generation | **568,025**, and 209 page writes | 96.6 to 98.8 s, plus about 0.5 s of writes (not modelled) |
| one signature, expected, under a top leaf that has signed | **135,066** | 23.5 to 24.1 s |
| one signature, expected, the first under a top leaf | **152,732** | 26.6 to 27.2 s |
| the same signature without the fault countermeasures | 77,057 | 13.4 to 13.7 s |
| after an approval given at `LSF_WAIT` (the review lasted long enough) | w + 1,385, expected **1,641** (w + 1,388 at a first use) | about 0.29 s, 1 or 2 page writes |
| the review that computes everything before the approval [model] | 257 slices of 500 (289 at a first use) | 25.7 s (28.9 s) of review |

w is the number of digests of the randomizer walk, 256 expected. Under Speculos the reviews of the tests reached
`LSF_WAIT` after 239 to 412 slices. The figures since 0.7.0: 3 permutations more a signature (the approval's
derivation of the randomizer's base, the seed check) and the walk run again after the approval (w + 2); key
generation 3 more (the counter record of 0).

Budgets of the builds of `dist/` (`dist/budget-device.txt`, `budget-test.txt`; stack by
`tests/emu/speculos_app_stack.py`):

| | default build | TEST build |
|---|---|---|
| flash | 152,654 of 409,600 bytes (code 63,312, storage 89,088) | 155,736 (code 66,296) |
| RAM for globals | 11,124 of 40,960 | 11,204 |
| deepest stack, emulated high-water mark | 3,964 | 4,012 |
| deepest stack, static estimate | 4,000 | 4,072 |

The OS's code that a device runs on the app's stack is in neither stack figure (Speculos runs it in host code).

## Fault countermeasures

In this profile one-time keys sign more than once (a kept top key about 281 times over the lifetime), so one
transient fault that makes such a key sign a second codeword, in a signature that still verifies, would be the
precondition of a forgery. Every countermeasure of 0.7.0 is kept, all on in every build of `dist/` (bit mask 0x3F
in GET_KEY_INFO): the FORS key computed twice, the bottom tree built twice, the middle tree built twice at a top
leaf's first signature, the counter searches run twice, a first-use record (tag) per top leaf in flash against
which every later signature under that leaf is compared, the top one-time key compared with its cached leaf, and
the whole signature verified before release. Each second computation derives its secrets again from the seed. A
signature is released only if every check bit is set; a failed check answers `0xB003`, releases nothing and does
not advance the counter.

**The two gaps that 0.7.0 documented are closed:**

- **A fault in the randomizer walk** (its base, a step, SK.prf in RAM) gave in 0.7.0 a valid signature under
  another randomizer, released. Now the walk is run a second time after the approval, from a base derived again,
  and must land where the first did (`LSF_CM_WALK_RECHECK`; 258 permutations expected, part of the w + 2 above).
  `tests/signer/faults.py` and the fault points 34 to 37 of `tests/emu/speculos_faults.sh` show each such fault
  refused.
- **An erased counter ring after signatures** restarted the count at zero in 0.7.0. Now key generation writes a
  counter record of 0, so "no record" means a damaged store: a ready key with no valid counter record is refused
  (key state 6 if it has no trace of a signature, which a key generation repairs; state 7, for good, if a tag shows
  it has signed). `tests/signer/check.py` and `slices.py` show both.

Also new in 0.8.0: the approval reaches the engine as a constant word together with the message, and is tested
before every write; a released signature can be read only if the read-back of its counter record succeeded; the
seed is never in the store of the default build (a store of apps 0.5.0 to 0.7.0, which kept a seed in clear, is no
key, and its header pages are zeroed).

**What stays open** (each is a statement of the design, not a test):

- Two faults: the same wrong value in both computations, or a wrong value with a skipped comparison. The second
  walk's comparison is redundant under single faults (each injected walk fault is refused by the verification or
  by the bound of the second walk), so no test here can show that comparison by itself.
- A persistent fault is not seen by computing twice; a fault during key generation can give, without an error,
  another key than the seed's (the kept subtree is computed once; `doc/DESIGN.md` 8.5). A wallet can compare the
  public key with the one the same phrase gives on another device.
- Rollback or rewriting of the flash (physical access), and a restore (above): not detected.
- A torn write of a tag page (a power cut inside one of the page writes) can make up to 16 top leaves refuse:
  availability, not security; not testable under Speculos.
- A damaged newest counter record lowers the count by one (the previous record counts).
- Side channels: nothing is done. This is why computing before approval is bounded.

## The repository

| path | what |
|---|---|
| `ledger-app/` | the app: `src/crypto` the signing engine (scheme layer `lsf.c`, device layer `lsf_dev.c`, the Thumb-2 Keccak), `src/transaction` the transaction parser, `src/apdu`, `src/handler`, `src/op` (the pending operation and its slices), `src/platform` (the seed, the store), `src/ui`; the Makefile |
| `ledger_app.toml` | the manifest Ledger's workflows read (no `[metadata]` table until the user gives an author and a contact, U10) |
| `doc/` | `DESIGN.md` (the design), `APDU.md`, `TRANSACTION.md` |
| `tests/signer/` | the native signer tests against `ref.py` (the reference) and `vectors.json` |
| `unit-tests/` | cmocka unit tests: the transaction library, the engine, the application shell |
| `fuzzing/` | libFuzzer targets of the transaction parser and of the split reception |
| `tests/application_client/`, `tests/standalone/` | the Python client and the Ragger functional tests with their snapshots |
| `tests/emu/` | the TEST-build suites under Speculos and Unicorn |
| `host/` | `bench.py` (the device session's measurements, rehearsed under Speculos), `ledger_hid.py` (what `scripts/load.sh` uses) |
| `scripts/` | `build.sh`, `setup-overlay.sh`, `in-rootfs-overlay.sh`, `check-enforcer.sh`, `check-default-flags.sh`, `speculos-rootless.sh`, the user's `load.sh` and `APPROVED-SHA256` |
| `dist/` | the builds of 0.8.0 (below), not approved for loading |
| `.github/workflows/` | CI (below) |
| `legacy-p99r/` | the device-measured proof of concept at an earlier parameter set (P99r), kept as history: 5,957 Keccak permutations per second while signing on a real Nano S Plus |
| `leanvm-pow/` | a separate leanVM proof-of-work benchmark with its own Ledger app. **It no longer builds**: by its Makefile, its Ledger app compiles `ledger-app/src/crypto/keccak_thumb2.S`, which this app no longer has (0.8.0 keeps the round constants in `keccak_rc.S`). Not built here (it also needs its Rust library); kept until the user decides |
| `trezor/` | the SPHINCS+ benchmark on a Trezor Safe 3 of the upstream benchmark. Its `build.sh` copies files that `ledger-app/src/crypto` no longer has: it does not build, as before this version |
| `BENCHMARK.md`, `results/`, `vectors/` | the upstream README and results: this repository is a fork of [TomWambsgans/hardware-wallet-benchmark](https://github.com/TomWambsgans/hardware-wallet-benchmark) |

No licence file: the licence is the user's choice (U11).

## Builds

```sh
scripts/setup-overlay.sh       # once: the writable layer of the builder image (ImageMagick, compiler-rt, ledgered 0.20.0)
scripts/build.sh               # dist/: the default and TEST builds, SHA256SUMS, BUILD-INFO.txt, budget-*.txt
scripts/build.sh fault         # the emulator's fault-injection build, into tests/emu/build/ (never dist/)
scripts/build.sh lifetime3     # a TEST build with a lifetime of 3 signatures, into tests/emu/build/
LSF_OUT_DIR=<dir> scripts/build.sh [fault|lifetime3]   # the same into <dir>
```

Every build runs in Ledger's builder image (pinned by digest) with the SDK pinned at v26.6.4, through an overlay so
that the shared image is never written. A plain `make -j` in `ledger-app/` with only `BOLOS_SDK` and `TARGET` set
builds the default build from a fresh clone, as Ledger's workflows do. `scripts/build.sh` gives the same bytes at
every run (checked: two rebuilds of `dist/`, the same files).

| file of `dist/` | build | |
|---|---|---|
| `leansphincs-final-device.{elf,apdu}` | default, "leanSPHINCS final" | the production shape: the seed from the recovery phrase (SLIP-21 label `LEANSPHINCS`), no test command, no U2F |
| `leansphincs-final-test.{elf,apdu}` | TEST, "leanSPHINCS final TEST" | CLA `0xE1`: the host gives the seed, signatures without a screen, statistics. **Never for a real key**: its label is `LEANSPHINCS-TEST`, and its keys are refused by every other build |

Other builds: `make LSF_SEED_SOURCE=flash` (a random seed kept in flash: a fallback and a test build, not the
intended one), `make LSF_PRECOMPUTE=0` (nothing computed before approval).

**Loading.** `scripts/load.sh test|device` and `scripts/APPROVED-SHA256` are the user's. The loader sends a file only
if its SHA-256 is both in `dist/SHA256SUMS` and in `scripts/APPROVED-SHA256`; that list is empty, so it refuses
both builds of `dist/` (run for this version, no device connected: "REFUSED ... is not in scripts/APPROVED-SHA256:
not loaded.", exit status 1, for `test` and for `device`). It also refuses any file with the fault injector. A
build would need the safety re-verification of `legacy-p99r/SAFETY.md` before anyone lists it.

## Tests and checks

What each suite checks is in `doc/DESIGN.md` 12. The last run of each on this tree (2026-12-11, the work tree
of these builds; emulation wall clock on a shared machine):

| suite | command | result | time |
|---|---|---|---|
| native signer tests, with the Thumb-2 part under qemu | `tests/signer/run.sh` | ALL PASS: 3,742 PASS lines, 0 FAIL, 89 mutants each make a test fail, `ref.py` byte for byte against lean-sphincs 898685d; without qemu and without the lean-sphincs repository, in a fresh clone (what CI runs): 3,191 PASS, 0 FAIL | 25 min 17 s; 21 min 57 s |
| unit tests (cmocka, ASan + UBSan) | `cmake -B <dir> -S unit-tests && cmake --build <dir> && ctest --test-dir <dir>`, in the builder image | 22 of 22 passed | 22 s |
| fuzzing | `fuzzing/`: `fuzz_tx_parser`, `fuzz_reassembly`, 60 s each | no crash: 8,614,918 and 10,237,433 runs | 2 x 61 s |
| functional tests (Ragger, Speculos) | `pytest tests/standalone --tb=short -v --device nanosp` | 46 passed, 1 skipped (the flash-seed row, another build); on the flash-seed build 1 passed, on the no-precompute build 1 passed | 4 min 7 s; 31 s; 14 s |
| TEST-build suite with the lifetime3 phase | `tests/emu/speculos_app.sh` | ALL PASS, 76 checks | 55 s |
| stores of apps 0.5.0, 0.6.0, 0.7.0 | `tests/emu/speculos_oldstore.sh` | ALL PASS, 180 checks | 125 s |
| fault points 1 to 41, also through the screen | `tests/emu/speculos_faults.sh` | ALL PASS, 137 checks | 134 s |
| the scheduler, the credit, the exact work after approval | `tests/emu/speculos_sched.sh` | ALL PASS, 63 checks | 39 s |
| instructions per permutation, modelled seconds | `tests/emu/unicorn_app.py --check-ipp` | ALL PASS, 7 checks; 10,670.6 and 10,421.6 instructions per permutation | 65 s |
| stack high-water mark | `tests/emu/speculos_app_stack.py <elf>` | 3,964 bytes (default build), 4,012 (TEST build), under the 6,000 of `doc/DESIGN.md` 11 | 25 s, 14 s |
| the device session's script, rehearsed | `tests/emu/speculos_bench.sh` (`host/bench.py --speculos`) | every check passed (key, 9 signatures verified and equal to the vectors, 4 reviews approved by the emulator's buttons) | 128 s |
| Ledger's guidelines enforcer, locally | `scripts/check-enforcer.sh` | manifest, icons, makefile, readme, changelog, scan (both builds) pass; `app_load_params` fails only for the missing record, passes with it (workflows at c45b162, and at v1 9c9caf6 with ledgered 0.23.0) | 10 s |
| the default build's flags | `scripts/check-default-flags.sh` | 17 PASS | 1 s |
| the workflows | `actionlint` 1.7.12 (with shellcheck 0.11.0), `yamllint` 1.38.0 | no finding | |

The suites of `tests/emu/` take `dist/` and `tests/emu/build/` by default (run `scripts/build.sh fault` and
`scripts/build.sh lifetime3` first), or the ELFs of `$LSF_OUT_DIR`. The functional tests need a venv made from
`tests/standalone/requirements.txt` (ragger 1.50.0, speculos 0.27.4, pinned: the snapshots depend on them) and
`qemu-arm-static` in `PATH` by an absolute path; `tests/standalone/README.md` has the commands.
`tests/signer/run.sh` and `tests/emu/speculos_oldstore.sh` build the apps 0.5.0 to 0.7.0 from this repository's
history and need a full clone.

### CI

`.github/workflows/` calls Ledger's reusable workflows (`LedgerHQ/ledger-app-workflows`, tag `v1`) as the C
boilerplate does, each with `sdk_reference: "v26.6.4"`, the SDK of the device's firmware: the guidelines enforcer;
the build and the functional tests of `tests/standalone` (default build only); the unit tests; clang-format on
`ledger-app/src`; CodeQL. `build_latest_sdk.yml` builds with the image's own, newer SDK, for information.
`signer_tests.yml` is this repository's own: `LSF_THUMB2=0 tests/signer/run.sh` and `scripts/check-default-flags.sh`
in Ledger's builder image.

**None of these workflows has run: they can only be proven green on GitHub.** What was run here is their commands:
the enforcer's scripts (`scripts/check-enforcer.sh`, with the scripts of ledger-app-workflows at c45b162 and again at
the tag `v1` of 2026-12-10, 9c9caf6, with ledgered 0.23.0, which that revision needs), the unit tests' plain CMake
branch with the workflow's coverage script, the functional tests, the signer tests in a fresh clone without the
lean-sphincs repository and without qemu. Known in advance: the enforcer's `app_load_params` check fails until
Ledger adds a record for this app to its database (the record to propose is in `doc/DESIGN.md` 13.2; against a
copy of the database with it, the check passes); the current SDK may not build an app made for API level 26; the
golden snapshots were made on this machine and may differ on GitHub's runners; CodeQL's findings exist only there.

## Verified here (under emulation)

- **The scheme and the signer**: the C signer gives the reference's keys and signatures byte for byte (3 keys, 12
  signatures and a long walk, `tests/signer/vectors.json`), natively, under ASan + UBSan and as Thumb-2 with the
  assembly Keccak under qemu, in one step and in slices of every budget from 1 to 5,000 (`tests/signer/run.sh`:
  `kat.py`, `check.py`, `slices.py`); 89 mutants of the signer each make a test fail (`mutants.py`).
- **Nothing held back is released early**: without an approval the engine stops at `LSF_WAIT`, with neither the
  randomizer nor the top layer in its buffer and nothing written; an abort in every phase writes nothing
  (`tests/signer/slices.py`, `unit-tests/engine`). The work after an approval at `LSF_WAIT` is w + 1,385 or w + 1,388
  permutations exactly, through the screen (`tests/emu/speculos_sched.sh`).
- **The bound of 7.7**: two rejected reviews compute, the third computes nothing until approved (0 slices, 2
  permutations), and a released signature gives the credit back (`speculos_sched.sh`, `unit-tests/app`).
- **The seed from a recovery phrase, end to end**: under Speculos with its default phrase, with another phrase and
  with a passphrase, the device's public key and signatures equal a host computation that shares no code with the
  app (BIP39 and SLIP-21 in Python, then `ref.py`), and the known answers of `doc/DESIGN.md` 8.3
  (`tests/standalone/test_seed_from_phrase.py`); the host's BIP39 and SLIP-21 against their published vectors.
- **The flows on the screen**: key generation (accepted, rejected, resumed, interrupted), the public key (confirmed,
  cancelled), a transaction approved after and before the computation (the same signature, equal to the
  reference's), rejected at both ends with the storage byte for byte unchanged, three rejections then an approval,
  the memo's pages, blind signing on and off, every refusal of `doc/APDU.md`, a second command during a review
  (`0x6901`), the flash-seed and no-precompute builds (`tests/standalone`, 120 golden snapshots compared pixel for
  pixel).
- **Faults**: all 41 fault points of the fault-injection build, through the test commands and through the screen:
  each refused, nothing to read, the count unchanged, and the same message then signs (`speculos_faults.sh`;
  natively `tests/signer/faults.py`, also in slices).
- **Storage**: restarts, a key generation resumed after a cut, a damaged header, the lifetime (a build of 3
  signatures), the stores of apps 0.5.0, 0.6.0 and 0.7.0 given to 0.8.0 (no key, their headers zeroed, a new key
  works) (`speculos_app.sh`, `speculos_oldstore.sh`, `tests/signer/oldstore.py`).
- **The shell**: the dispatcher, the operation state machine, the main loop, the lock during a signature and during
  a key generation (with fakes of the SDK), the seed derivation against its known answers (`unit-tests/app`); the
  transaction parser and the split reception (`unit-tests/tx`, the fuzz targets).
- **Ledger's checks that can run without Ledger**: manifest, icons, Makefile, README, changelog and the static
  analyzer (`make ENABLE_SDK_WERROR=1 scan-build`: no bug found, default and TEST builds) pass
  (`scripts/check-enforcer.sh`); `doc/APDU.md`, the handlers and the Python client name the same CLA, INS, P1, P2
  and status words (checked by a script for this release).

## Not verified

- **Anything on a device.** No build ran on a device, and no build is approved for loading. Every time above is a
  model.
- **What the emulator cannot show**: the device's **lock** (Speculos has none: the behaviour of `doc/DESIGN.md` 7.4
  is tested with fakes only); **whether the device's OS accepts the seed derivation call** with a curve mask that
  holds only SLIP-21 (under Speculos `DERIVE_PROBE` answers 0; question L3; no default build may be loaded before it
  is settled); **a reply lost when a command arrives during the last slice** (seen under Speculos, above; what the
  device does is L14); whether a short button press during a slice can be lost, what the device does with late
  ticks, the watchdog, the USB configuration without U2F, a power cut inside a page write.
- **The device's stage 1**: what the OS derives from a real recovery phrase. It can be checked only on a device set
  up with a throwaway phrase, never with the user's own.
- The lifetime limit 287,700 is lean-sphincs' proof, not checked here; that this signer is that scheme is what the
  tests argue, not a proof.
- The safety re-verification that the P99r builds had before approval (an APDU fuzz of the built app, the comparison
  with a device-proven build, whole-app emulation with exact memory windows): not done for 0.8.0.
- Side channels; two faults; the restore problem above.

## For the user's first device session (not done; only after an approval)

`legacy-p99r/SAFETY.md` applies in full: a throwaway recovery phrase only, and stop at the first abnormal sign.
`doc/DESIGN.md` 7.3 lists what the first session must establish, in order: that the app is found and answers; that
the OS accepts the derivation (`DERIVE_PROBE` of the TEST build); the tick rate and the latency at several slice
budgets (`SET_SLICE`, `GET_SCHED_STATS`); whether a tap is ever lost; what a lock does. `host/bench.py` does the
measurements (`--screen-sigs`, `--approve-after`); it was rehearsed under Speculos only.
