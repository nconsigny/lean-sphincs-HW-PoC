# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries up to 0.8.0 are of the C app, which 0.9.0 replaced; the files they name are at commit `142d702`.

## [0.9.0] - unreleased

The Rust app of `rust/`, with the scheme of lean-sphincs commit 1acb541 (40-byte key, 6,772-byte signature). Run on a
Nano S Plus with a throwaway recovery phrase; Nano X, Stax and Flex in the emulator only.

### Added

- The requests of a lean-account, signed by leanSPHINCS alone or with an ECDSA secp256k1 key (`rust/doc/HYBRID.md`)
- The key from the recovery phrase at `m/44'/1272979177'/0'/0'/0'`, as in lean-sphincs' `wallet/key-derivation.md`
- A progress bar on the review screens while the signature is computed

### Changed

- The signing engine moved from `ledger-app/src/crypto` to `rust/engine`. The builds are named `app` and `app-144`
  (`pr90` and `stand` before 2026-12-24), the parser crate `requests` (`lsf-shell`)

### Removed

- The C app, its tests, its builds and Ledger's CI workflows for it

## [0.8.0] - 2026-12-11

The full app of `doc/DESIGN.md`: Ledger's C app-boilerplate structure, "sign while the user reviews", the key's
seed from the device's recovery phrase, then lean-sphincs commit 898685d unchanged. `dist/` holds its builds. Not
run on a device; not approved for loading (`scripts/APPROVED-SHA256` lists no build). The language (C, or a Rust
shell around the C and assembly engine) is not decided yet (`doc/DESIGN.md` 16, U1).

### Added

- `ledger_app.toml` at the repository root (`build_directory = "./ledger-app/"`), checked with
  `ledger-manifest --check` of ledgered 0.20.0; no `[metadata]` table yet
- `scripts/in-rootfs-overlay.sh` and `scripts/setup-overlay.sh`: every command inside the builder
  image runs with a private writable layer (`env/full-app/overlay`)
- `scripts/build.sh` writes to `$LSF_OUT_DIR` in place of `dist/` when it is set
- `.clang-format`, `.yamllint.yml`, `.git-blame-ignore-revs`, `unit-tests/CMakeLists.txt` (cmocka)
- Signing engine: the slice rule of `lsf_dev_sign_step` (`LSF_WRITE_COST`, `LSF_RUN_OVER`, `LSF_ATOM_PRE`,
  `LSF_ATOM_POST`); `LSF_STATS`, which the default build leaves out with its fields of `lsf_dev_t`
- `tests/signer/slices.py`: a signature at every budget from 1 to 5,000 is the vector's, costs the same
  permutations, and no step passes the rule's bound; nine mutants of the slice rule and of the carried
  state (30 in all)
- `unit-tests/engine/`: the arithmetic of the slice rule, runs and whole sub-steps, the consistency test
  of a FORS tree's carried state
- Signing engine: the approval. `lsf_dev_sign_approve(d, token, m)` takes a constant word and the message;
  without it `lsf_dev_sign_step` ends in `LSF_WAIT`, with neither the randomizer nor the top layer in the
  buffer and nothing written. After it: `R_OPEN` (SK.prf and the randomizer's base derived again, the walk
  run again: `LSF_CM_WALK_RECHECK`, `LSF_CK_WALK`), the top key, the verification, the release gate, the
  two writes, each behind a test of the approval word. Check bits in two encodings; `LSF_CK_COUNTED`, set
  by the read-back of the counter record and required to read a signature; `lsf_dev_abort`, `lsf_dev_wipe`;
  `lsf_rand_add`; fault points 35 to 41
- `tests/signer/slices.py`: the approval at any time, `LSF_WAIT`, what is held back (for every vector), no
  write before the last sub-step, abort in every phase, the approval word and the check bits disturbed one
  at a time, the approval's token and message; `faults.py`: the faults of the walk, a skipped counter
  write, an approval word cleared inside the last sub-step; 18 more mutants (48 in all)
- `unit-tests/engine/test_engine_approval.c`: the check bits, `LSF_WAIT`, the approval, the walk run
  again, abort and wipe, the counted release, the reading of a signature
- The transaction "LSTX version 1" (`doc/TRANSACTION.md`): its parser and formatters
  (`ledger-app/src/transaction/`), the split reception of SIGN_TX's chunks (`ledger-app/src/apdu/reassembly.*`),
  their unit tests (`unit-tests/tx/`, with the document's cases written by `tx_cases.py`) and two fuzz targets
  (`fuzzing/`)
- `doc/APDU.md`: the commands of CLA `0xE0`, the test command set of CLA `0xE1`, every status word
- `unit-tests/app/`: the dispatcher, the operation state machine and its pump, the main loop, the seed, with
  fakes of the SDK and of the engine; `seed_kat.py`, the known answers of the seed from a recovery phrase

- The Python client of the app (`tests/application_client/`) and the functional tests under Ragger and Speculos
  (`tests/standalone/`, every row of `doc/DESIGN.md` 12.3, 120 golden snapshots of the Nano S Plus), among them
  "the seed from a recovery phrase, end to end" for two phrases and a passphrase
- `tests/emu/` for 0.8.0: `speculos_app.sh` (with a lifetime3 phase), `speculos_oldstore.sh` (the stores of apps
  0.5.0, 0.6.0 and 0.7.0), `speculos_faults.sh` (fault points 1 to 41, also through the screen), the new
  `speculos_sched.sh` (the scheduler, the credit, the exact work after approval) and `speculos_bench.sh`;
  `unicorn_app.py` and `speculos_app_stack.py` on the engine and the shell of 0.8.0; `host/bench.py` speaks CLA
  `0xE1`, `DERIVE_PROBE`, `GET_SCHED_STATS` and `SET_SLICE`
- `.github/workflows/`: Ledger's guidelines enforcer, the build and the functional tests, the unit tests, the lint
  and CodeQL through Ledger's reusable workflows, each at the device's SDK v26.6.4; an informative build with the
  current SDK; `signer_tests.yml` (the native signer tests and the default build's flags). Not run on GitHub yet
- `scripts/check-enforcer.sh` (the enforcer's checks run locally, one by one; `app_load_params` fails only for the
  missing database record, and passes against a copy with the record of `doc/DESIGN.md` 13.2) and
  `scripts/check-default-flags.sh` (no forbidden flag and the production switches in every compile command of the
  default build)

### Changed

- `dist/`: the builds of 0.8.0 (`scripts/build.sh`; a second rebuild gives the same bytes)
- `README.md` rewritten for 0.8.0: what was run and what was not, the costs, the gaps of 0.7.0 that are closed and
  what stays open, the recovery phrase and the signature count, the bound on computing before approval
- `doc/DESIGN.md` 2.1, 14.1 and 16 (U1): the language is not decided by the user (they said that C was the user's
  choice)
- `ledger-app/src` formatted once with `.clang-format`; both builds are byte for byte the same
- `ledger-app/Makefile` creates `glyphs/`, so that a fresh clone builds with a plain `make`
- Signing engine: a step runs sub-steps and honours its budget. The walk, the counter searches and their
  second runs stop at what is left of the budget; a FORS tree advances by leaves and keeps the SHAKE256
  state of its secrets call (208 bytes, secret, wiped at the end of its tree, by an error and by a new
  begin) in `lsf_dev_t` between two steps; one-time keys stay whole. Signatures and permutation counts
  are those of 0.7.0 for every budget. `lsf_dev_t` grows from 6,992 to 7,204 bytes with the statistics
  (7,164 without)
- `tests/signer/run.sh` builds its Thumb-2 parts through `scripts/in-rootfs-overlay.sh`
- Signing engine: a fault in the randomizer walk is refused (0.7.0 released a valid signature under
  another randomizer), and a release whose counter write was skipped is refused. A signature costs 2
  permutations and the walk's digests more: 135,065 expected under a top leaf that has signed, 152,731 at a
  first use; 1,641 (1,644) of them after the approval. `lsf_dev_t` is 7,220 bytes with the statistics
  (7,180 without)
- The application (`ledger-app/src/main.c`, still 0.7.0's) does not call the approval: built from this
  tree it releases no signature. The shell of 0.8.0 replaces it
- Signing engine, after a review of the two steps above: the counter in RAM is kept with its complement
  (`count_n`) and must agree with it before a counter record is made from it; a lower tree's leaf that
  the tree-hash state did not take, and a sub-step that answers "more" having done nothing, are refused
  (a disturbed state could make signing go on for ever); an approval word lost while the approval bit
  says it was given is refused at the head of `R_OPEN` (it gave `LSF_WAIT` for good). `lsf_dev_t` is
  7,224 bytes with the statistics (7,184 without)
- `tests/signer/faults.py --budget N`: every fault again in a signature made in steps (`run.sh`: 137,
  natively and under ASan+UBSan); five more mutants (53 in all), among them the test kind `faults-sliced`
- Signing engine: the seed comes with each operation. `lsf_dev_sign_begin(d, seed, m)` refuses a seed that
  does not derive the stored P (`LSF_ERR_SEED`), keeps it for the operation only (wiped by `LSF_OK`, an
  error, `lsf_dev_abort`, the end of a key generation) and derives SK.prf only inside the two derivations
  of the randomizer's base, in a local copy: SK.prf is never in `lsf_dev_t` nor in the store. New:
  `lsf_dev_seed_check`, `lsf_dev_stored_seed`, `lsf_dev_public_key`, `lsf_dev_keygen_resume`;
  `LSF_SEED_STORED` (0: the header's mode byte is `'S'` and it holds no seed). `lsf_dev_init` loads no
  secret, resumes nothing by itself, and zeroes the page of a header of format version 1, 2 or 3 (apps
  0.5.0 to 0.7.0: a seed in clear). Header format version 4: the field of SK.prf is zero. A signature costs
  1 permutation more: 135,066 expected under a top leaf that has signed, 152,732 at a first use
- `tests/signer`: the seed's rows in `slices.py`, `oldstore.py` with the stores of app 0.7.0 (git 93250f2,
  modes `'D'` and `'T'`), a build with `LSF_SEED_STORED=0` in `run.sh`, `scan_stub.c` (the engine under
  scan-build while `main.c` does not link); nine more mutants (62 in all); `unit-tests/engine/test_engine_seed.c`
- The application (`ledger-app/src/main.c`, 0.7.0's) no longer compiles against the engine's interface
  (`lsf_dev_sign_begin` takes the seed): from here to the shell of 0.8.0 the app does not build
- Signing engine: key generation by leaves under the slice rule (`LSF_ATOM_KEYGEN`, `LSF_KG_OVER`), its last
  unit in ten sub-steps whose progress is in RAM only; a power cut at any of its writes, or an abort, loses
  at most the page in progress or the last unit, which resume. Key generation writes a counter record of 0
  before its READY header (568,025 permutations and 209 page writes on an erased store). A READY key with no
  valid counter record no longer loads with its counter at 0 (0.7.0 did): `LSF_LOAD_RING`, or
  `LSF_LOAD_RING_SIGNED` when a tag of the key is valid; signing answers `LSF_ERR_STORE`, and a key
  generation of a key that has signed and lost its counter record ends with `LSF_ERR_STORE` before it writes
  anything more. `LSF_UNIT_MAX` is gone. `lsf_dev_t` is 7,240 bytes with the statistics (7,200 without)
- `tests/signer`: key generation at every kind of budget against a model of the rule, a power cut at every
  write of a key generation (`lsf_cli kgcut`), the counter record of 0, a lost counter in `check.py` and
  `slices.py` (the erased ring, "NOT DETECTED" until now, is refused), the record of 0 written wrong in
  `faults.py`, a 0.7.0 key that has not signed in `oldstore.py`; ten more mutants (72 in all);
  `unit-tests/engine/test_engine_keygen.c`
- `tests/signer/keccak_rc.py` (run by `run.sh`): the round constants of the device's Keccak-f and of the
  portable one against the definition of Keccak-f, and the table byte for byte that of app 0.7.0;
  `run.sh` compiles `keccak.c` for Thumb-2 with every warning an error
- Signing engine: `lsf_dev_sign_progress` and `lsf_dev_keygen_progress` (0 to 1,000, a function of the
  engine state); the `#error` of a device build that is not a TEST build unless every countermeasure is in,
  the lifetime is 287,700 and the fault injector is out; `LSF_TEST_HARNESS`, the marker of the tests'
  builds, which alone (with TEST builds) have `lsf_dev_reset`
- `tests/signer`: the release gate bit by bit, the read-backs of key generation's last unit, the wipe at
  `lsf_dev_keygen_begin`, the stack below the signer's calls (`lsf_cli stackpat`), the progress of both
  operations, the sizes the slice rule takes for key generation (budgets 570 and 1,105), every vector
  signature at the fixed budgets, vector keys 1 and 2 in steps, a key generation over every kind of old
  store, every 8-byte window of the seed and of SK.prf searched in the store, a TEST-mode build
  (`'T'`) in `run.sh`, a device build's `#error`; 17 more mutants (89 in all)
- Signing engine, after the checks of the end of WP1: `LSF_ERR_SEQUENCE` from a step wipes what an
  operation left in RAM (its seed among it), unless it is a released signature that can be read; sub-step 5
  of key generation's last unit hands its decision "the key has not signed" to sub-steps 6 to 8 in a word of
  mixed bits (`kg_check`), so that one disturbed progress number cannot clear the counter or the tags of a
  key that has signed; a stored page of leaves that fails its check at sub-step 4 puts the header back to
  that page, so that the resume computes it again (it ended with `LSF_ERR_STORE` for ever); the headers'
  sequence numbers are compared modulo 2^32; the begins copy the seed and the message before they wipe.
  `lsf_dev_t` is 7,244 bytes with the statistics (7,204 without)

- The application shell of 0.8.0 (`ledger-app/src` outside `crypto/`, `transaction/` and `apdu/reassembly.*`)
  replaces `ledger-app/src/main.c`: the app builds again (`scripts/build.sh`: the default, TEST, `fault` and
  `lifetime3` builds); the commands are in `doc/APDU.md`, its unit tests in `unit-tests/app/`
- The app's icon is `ledger-app/icons/leansphincs_14px.gif` (it was `pqbench_14px.gif`)
- After the checks of the transaction library and of the shell:
  - the memo of a transaction is shown in pages that the device cuts itself (three lines of at most 11
    characters, "Memo" or "Memo (i/n)", a line break never a space), no longer by the SDK's pager, which could
    show a line twice; a memo with a space first, last or after a space, or with 12 bytes in a row that leave no
    place for a line break, is refused (`0x6A80`): two different memos no longer have the same pages
    (`doc/TRANSACTION.md` sections 1 and 4)
  - the seed derivation refuses a key of 32 zero bytes answered with "success"; the key state takes a stored key
    for the current seed's only on the seed check's own "yes", and is established again at every command that
    depends on it (the seed can change at an unlock)
  - an APDU that does not parse, and a packet of a type the app does not receive, wipe a SIGN_TX reception in
    progress (rule 2); the test commands KEYGEN, SIGN and RESET wipe a released signature before their own
    checks (rule 5)
  - `ledger-app/Makefile` sets the curve and the SLIP-21 label with `override`: a make command line cannot give
    a TEST build the real label; `scripts/build.sh` reads the label back from every ELF, and its symbol checks
    fail when the symbols cannot be read

### Removed

- `ledger-app/src/main.c` (app 0.7.0's single source file of the shell: replaced by the shell of 0.8.0)
- `ledger-app/icons/pqbench_14px.gif`
- `ledger-app/ledger_app.toml` (replaced by the one at the root)
- `ledger-app/src/crypto/keccak_thumb2.S`, the first version of the Keccak-f permutation, which the app
  linked only for its table of round constants: the table is now `keccak_rc.S`, byte for byte; with it
  go `KECCAK_PERM=1`, `keccak_permute_variant`, `keccak256_oneblock16` and `keccak256_chain16`, which
  nothing called. `keccak_v2_thumb2.S` is unchanged

## [0.7.0] - 2026-12-09

### Changed

- The scheme of lean-sphincs commit 898685d, "standard users" profile: hypertree 18 + 5 + 5, FORS 16
  trees of height 10, n = 18 bytes, signatures of 5,646 bytes; store header format version 3

## [0.6.0] - 2026-12-09

### Changed

- Top layer of height 16 (hypertree 16 + 6 + 6)

## [0.5.0] - 2026-12-08

### Added

- Fault countermeasures (top tags, second computations, counter re-check) and their tests
