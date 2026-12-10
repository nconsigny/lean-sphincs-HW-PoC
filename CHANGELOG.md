# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
No version has been approved for loading on a device (`scripts/APPROVED-SHA256`).

## [Unreleased]

Work towards app 0.8.0, the full app of `doc/DESIGN.md`. The app itself is still 0.7.0.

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

### Changed

- `ledger-app/src` formatted once with `.clang-format`; both builds are byte for byte the same
- `ledger-app/Makefile` creates `glyphs/`, so that a fresh clone builds with a plain `make`
- Signing engine: a step runs sub-steps and honours its budget. The walk, the counter searches and their
  second runs stop at what is left of the budget; a FORS tree advances by leaves and keeps the SHAKE256
  state of its secrets call (208 bytes, secret, wiped at the end of its tree, by an error and by a new
  begin) in `lsf_dev_t` between two steps; one-time keys stay whole. Signatures and permutation counts
  are those of 0.7.0 for every budget. `lsf_dev_t` grows from 6,992 to 7,204 bytes with the statistics
  (7,164 without)
- `tests/signer/run.sh` builds its Thumb-2 parts through `scripts/in-rootfs-overlay.sh`

### Removed

- `ledger-app/ledger_app.toml` (replaced by the one at the root)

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
