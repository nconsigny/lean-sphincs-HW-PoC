# leanSPHINCS Ledger app: design of the full app with "sign while the user reviews"

Written 2026-12-08 against app 0.5.0; revised 2026-12-09 for **app 0.7.0** (branch `full-app`, base
`93250f2`; `ledger-app/` implements lean-sphincs commit 898685d, "standard users" profile: hypertree
18 + 5 + 5, FORS 16 trees of height 10, n = 18 bytes, signature 5,646 bytes); revised again on
2026-12-09 after three independent critiques. This document is the contract for the implementation:
each work package of section 15 can be done from it without talking to the others.

**Status of the design.** Nothing here has run on a device. No build is approved for loading:
`scripts/load.sh` and the approved-hash lists are the user's and are not touched by any work package.

**What the revision for 0.7.0 changed.** The first version assumed the scheme revision and parameters
of app 0.5.0. Against it, this version has: the sizes and costs of 0.7.0 everywhere; slices rebuilt
around 0.7.0's streamed secrets (a FORS tree is cut by leaves and carries its SHAKE256 state, one-time
keys stay whole); the held-back part changed from "top layer and FORS values" to "top layer and the
randomizer R", which the walk run a second time produces after approval (6.4); the two gaps that 0.7.0
documents closed (6.1); the store at header format version 4 (6.8, 10); key generation as a flow of
about 100 s (8); the budgets measured with NBGL (11); the tests kept working against the new engine
interface (12); the application version 0.8.0.

**What the critiques changed.** The critics' texts are the working note N6; what was not taken is in
the appendix at the end. Four findings were blocking. Each was checked again in the sources, three of
them by a run (section 0), and each holds:

1. *Key separation.* The seed taken from the recovery phrase was the bare SLIP-21 node, the same for
   every parameter set. It is now a hash of that node with the scheme revision, the parameter set and
   a key index (8.3): a build with other parameters makes another key.
2. *Computing without the user.* A host could start the secret-key computation as often as it liked.
   Now at most two signing operations compute before approval between two released signatures (7.7);
   the app no longer declares U2F, whose cancel packet the SDK hands to an app that owes an answer
   (3.4, 7.5); and a packet that does reach the app in that state never ends a review (7.5).
3. *A fresh clone did not build* with a plain `make`, which is what every workflow of Ledger runs. The
   Makefile now creates the `glyphs` directory (3.4).
4. *The manifest's placeholder metadata* stopped Ledger's manifest tool. The table is left out until
   the user gives the values (2.6, U10).

Also taken from the critiques: the approval reaches the engine as a constant word together with the
message (6.2, 6.6); a signature can be read only if the counter's read-back set its check bit (6.6);
when the device locks, the engine's secrets are wiped and the request is kept (7.4); a stored key of
another recovery phrase is not disclosed to the host (4.1, 8.5); a key whose counter is lost has a
defined end (8.2); one list of states serves sections 4.3, 6.5 and 7.2; the tests that could not run
as written were changed (12.3, 12.4); the compliance matrix is stricter (14.1).

**What the user's decision of 2026-12-09 changed** (U2, section 16). The seed is decided: the
scheme's one 32-byte seed, SK.seed, is fed from the device's recovery phrase (BIP39), and from SK.seed
on everything is lean-sphincs commit 898685d, unchanged. This was already the design's default; it is
now the intended build, and the flash-seed build is only a fallback and a test build. The two stages
are stated at the head of 8.3, the test that checks them end to end is in 12.3 and WP4, what a user
must know about recovery is at the head of 8.5 and on the consent screen (9.4). How stage 1 obtains
its bytes from the OS stays open, a question for Ledger (8.3, L3).

**What building the transaction library and the shell changed (2026-12-10).** Work packages WP2 and
WP3 are built, and five independent checks reviewed the result under the emulator. Where the code had
to depart from this document for a good reason, the text now says what the code does; where a check
found a defect, the code was changed. The last table of the appendix has one line for each. One
finding was of the blocking class: the review of a memo could show a line twice (the SDK's pager and
its drawing did not break a long text at the same places), and memos that differ only in spaces had
the same pages. The memo now has a rule for its spaces, and the device cuts it into lines and pages
itself (5.1, 9.5). Three things are new decisions for the user (U19 to U21, section 16).

## 0. Conventions and sources

| short | meaning |
|---|---|
| N1, N2, N3, N5 | the readers' notes on Ledger's requirements, the boilerplate, the SDK's event loop and the test tooling (2026-12-08; they do not depend on the scheme). Working notes of this design, kept outside this repository |
| N4 | the note that maps and measures app 0.7.0 (2026-12-09), kept with them |
| N6 | the three critiques of this design, verbatim (2026-12-09), kept with them |
| N7 | the note on the scheduler measured with the unchanged 0.7.0 engine under Speculos (2026-12-09), kept with them |
| R1 ... R73 | checklist items of N1 section 2 |
| SDK | `.sdk`, the clone `scripts/build.sh` makes: ledger-secure-sdk `d56084c` = tag `v26.6.4`, `API_LEVEL := 26` |
| BP | Ledger's app-boilerplate (a local clone); `BP` alone is HEAD `42861ce`; `BP@989a182` is the last revision with a Makefile only (v2.4.0); `a5af36e` is the last revision that still has the Makefile (CMake was added one commit earlier, the Makefile removed at `e41cde0`) |
| WF | Ledger's ledger-app-workflows at `c45b162` (a local clone) |
| DOCS | Ledger's device-app documentation as Markdown (a local copy) |
| IMG | the builder image unpacked at `env/builder` (ledger-app-builder-lite 5.4.6) |
| perm | one Keccak-f[1600] permutation. Modelled device rate **5,700 perms/s**, so 100 ms = 570 perms and 50 ms = 285; README.md:134-137 models 5,619 to 5,748 for the 0.7.0 binary. No device has run this app (README.md:14-17) |
| w | the number of digests the randomizer walk computes, one perm each. In the engine `u.s.attempts` counts the misses (`lsf_dev.c:695-717`), so **w = `u.s.attempts` + 1** = the reference's walk count + 1 (`tests/signer/check.py:186`), and the walk lands on R = R0 + (w - 1). Expected value 256: the index must fall under one of the 2^10 kept top leaves of 2^18 |

Tags on statements: **[read]** read in the source at the cited line (SDK, BP, WF and DOCS on 2026-12-08,
the lines quoted in sections 4 and 7 again on 2026-12-09; the app's code at 0.7.0 on 2026-12-09);
**[ran]** I ran it on 2026-12-09; **[N4 ran]**, **[N7 ran]**, **[N3 ran]**, **[N5 ran]**, **[N6 ran]** a
reader or a critic ran it (the note has the detail); **[inference]** a conclusion, not read or run;
**[estimate]** a number that nothing measured. Line numbers of `lsf.c`, `lsf.h`, `lsf_dev.c`,
`lsf_dev.h` (all in `ledger-app/src/crypto/`), `main.c` (`ledger-app/src/`) and README.md are those of
commit `93250f2`.

Things I established myself (files in `env/scratch-architect-070/` and `env/scratch-architect-rev2/`,
sub-directories of my own in the shared, git-ignored `env`; nothing in the work tree was changed,
nothing loadable is left there). The first four are from the revision for 0.7.0, the last five from
checking the critiques:

- **[ran]** `tests/emu/speculos_app.sh` on the 0.7.0 builds of `dist/`: ALL PASS, 41 PASS lines, 7
  emulator starts, **11.9 s** of wall clock. Under Speculos the app computes about 100 times faster
  than the device (562,000 to 642,000 perms/s, N7 section 1): the duration of functional tests is set
  by the 100 ms ticker and the emulator starts, not by the computation.
- **[ran]** `clang-format` 21.1.8 on the 0.7.0 sources: 1,232 diagnostics under the boilerplate's own
  style file, **195** with `ColumnLimit: 120`, bin-packing on and `AlignConsecutiveDeclarations: true`
  (the figures for 0.5.0 were 488 and 123).
- **[ran]** `make ENABLE_SDK_WERROR=1 scan-build` on a copy of `ledger-app/` at 0.7.0, default build and
  TEST build: "No bugs found", no warning. The one report of 0.5.0 (a shift in `lsf_treehash_push`,
  N5 8.5) is gone; the bound at `lsf.c:452-454` is the likely reason [inference].
- **[ran]** `model/model_design.py`: the slice schedule of section 6.3 computed from the unit costs of
  N4 (arithmetic, 5,700 perms/s, a slice period of max(100 ms, slice)). Its figures are marked
  **[model]** below; `tests/signer/slices.py` and the emulator must confirm them.
- **[ran]** A fresh `git clone` of `93250f2` and a plain `make -j` with only `BOLOS_SDK` and `TARGET`
  set, in the builder image: **make fails** (exit 2: the home icon cannot be written because
  `ledger-app/glyphs/` does not exist, then `main.c` does not compile). With the one line
  `$(shell mkdir -p glyphs)` before the SDK's include, the same build succeeds (`build-probe.log`).
- **[ran]** `ledger-manifest --check` of ledgered 0.20.0 on the manifest of 2.6 with placeholder
  metadata: `ValueError: Metadata 'contact = ...' should be an email address`, exit 1. Without the
  `[metadata]` table: exit 0.
- **[ran]** The enforcer's forbidden-flag dry run in that clone, as `WF scripts/check_makefile.sh:119-160`
  does it: its grep finds `legacy-p99r/ledger-app/src/main.c` first, and the dry run for that object
  prints a compile line with **our** flags (`-DAPPNAME="leanSPHINCS final"`, `-DLSF_TEST_MODE=0`).
- **[ran]** App 0.7.0 built with `DISABLE_STANDARD_U2F=1`, both builds: they link, no U2F symbol is in
  the ELF, and `tests/emu/speculos_app.sh` on them is ALL PASS (41 PASS lines). Speculos hands the
  app raw APDUs only, so this shows the build and the app's loop, nothing about USB on a device.
- **[ran]** The security critic's script on `tests/signer/ref.py`: with one seed and one profile byte,
  the target sums 340 and 330 give the same P and the same 36 chain starts of the top one-time key
  of leaf 0, which then signs one 18-byte value with two different digit strings.

---

## 1. Scope, non-goals, and what "full app" means here

### 1.1 Goal

Turn the proof of concept into an app shaped like Ledger's C boilerplate, which:

1. receives a transaction (or, behind a setting, a raw 36-byte message), shows the standard review,
   and **computes the signature in slices while the review is on screen**;
2. releases a signature only after the user's approval **and** every fault check, writes flash only
   after approval, and never holds a complete valid signature of an unapproved message;
3. builds with the pinned SDK for the user's Nano S Plus (firmware 1.6.1, API level 26), passes
   the checks of Ledger's guidelines enforcer that can pass without Ledger, and has functional
   tests (Ragger, snapshots), unit tests, native signer tests and a fuzz target;
4. keeps the scheme's outputs byte for byte (`tests/signer/vectors.json`: 3 keys, 12 signatures and
   the vector `long_walk`), every fault countermeasure of 0.7.0 (README.md:158-313: the five
   `LSF_CM_*`, second computations that derive their secrets anew, the surrogates and the root computed
   twice at key generation, the rule that key generation never clears the counter and tags of a key
   that has signed), **closes the two gaps 0.7.0 documents** (README.md:255-264 and 597-603; section
   6.1), and keeps the crash-safety rules (no fault under any host input or stored state, every input
   bounds-checked, no code run from RAM);
5. **takes its key from the user's recovery phrase** (decision U2, 2026-12-09), in two stages (8.3):
   stage 1, this app's, turns the recovery phrase (BIP39) into the scheme's 32-byte seed SK.seed;
   stage 2 turns SK.seed into every secret and the public key exactly as lean-sphincs commit 898685d
   does, unchanged. The key can be made again from the recovery phrase; its signature count cannot
   (8.5).

### 1.2 What "full app" means against the checklist

"Full app" here = scope **P** of N1 (the app we build now, sideloaded on the user's device) done
completely, plus everything of scope **S** (a submission to Ledger) that a repository can carry.
Section 14 gives the status of each of R1 to R73. In short:

- Met by this design: R2 to R11, R13, R15, R16, R18 to R23, R29 to R36, R40 to R43, R45, R47,
  R49 to R53, R55 to R58, R60 to R68, R71.
- Met in part, as far as possible without Ledger or the user: R1 and R14 (workflows present; green
  only on GitHub), R17 (no metadata until the user gives them, U10), R24 and R26 (the declaration is
  as narrow as the SDK allows, but the SDK adds "every BIP-32 path" to a SLIP-21 path, so the
  restriction rests on the curve mask alone, and whether the device accepts that mask is not
  established: L3), R28 (the signature is released only after approval, but computing starts before:
  question L4), R37, R38, R39, R46, R54, R69.
- Not met, knowingly: R12 (the database record is prepared; Ledger must merge it), R44 (the app's
  own Keccak permutation and the whole hash layer built on it), R72 (no licence chosen), R73,
  Ledger's statement that a new app is written in Rust (U1, L1), and the submission deliverables
  that need other devices, a wallet, a video or an audit (N1 section 4, rows 13, 15 to 23).

### 1.3 Non-goals of this round

- Devices other than the Nano S Plus. The code stays device-neutral (NBGL use cases only, icon
  macros per target), but no other device is listed in the manifest, built in CI or tested.
- A real Ethereum transaction format (ERC-4337, EIP-8141, EIP-712). The transaction of section 5 is
  a demonstration format in the boilerplate's spirit; the real one is the user's decision (U3).
- A Keccak through `cx_` calls and a Rust shell. The boundaries that make them possible are kept
  (sections 2.5 and 6.10); neither is built.
- Key generation started from the device menu (no host). It is started by an APDU and confirmed on
  the device (section 8).
- Several keys or accounts per recovery phrase, a backup of the counter and tags, swap, tokens,
  TLV, PKI, Bluetooth, NFC.
- Side-channel protection (as in 0.7.0: none, README.md:282).
- One-time keys cut inside (6.3, decision U14) and the verification cut in parts: fallbacks, not
  built.
- A second key under one recovery phrase: the seed derivation reserves an index for it (8.3), no
  command uses it.

---

## 2. Toolchain

### 2.1 Which boilerplate revision, and why

| item | followed | reason |
|---|---|---|
| build definition | the `Makefile` of `BP@989a182` (ends with `include $(BOLOS_SDK)/Makefile.standard_app`) | the user's device is on firmware 1.6.1 = API level 26; the CMake app module `cmake/LedgerApp.cmake` first appears in SDK v27.3.0 (API level 27) and no `API_LEVEL_26` revision has it (N2 0.2, N5 3.3 [N5 ran]); the enforcer accepts a Makefile app (`WF scripts/makefile_dump.py:400-420`) |
| source layout | BP HEAD (`src/app_main.c`, `src/apdu/dispatcher.*`, `src/handler/*`, `src/helper/*`, `src/ui/*`, `src/transaction/*`, `globals.h`, `types.h`, `constants.h`, `sw.h`) | reviewers find their way; HEAD's sources build with a Makefile on the pinned SDK (N2 0.1 [ran there]) |
| split reception | HEAD's idea (reassembly before the handler, `BP src/apdu/dispatcher.c:37-64`) with the three gaps closed: chunk index checked, buffer reset after the last chunk, nothing accepted while an answer is pending (section 4.4) | the code base's rule "every input bounds-checked" |
| tests | `BP@989a182` layout: `tests/application_client/`, `tests/standalone/` with `conftest.py`, `requirements.txt`, `snapshots/<device>/<test>/` | consistent tests at that revision (N5 4.3: 46/46 [N5 ran]) |
| unit tests | a standalone CMake project in `unit-tests/` on **cmocka** | DOCS `integration/requirements/development.md:78` names cmocka; cmocka is in IMG and needs no download and no Ruby; the CI's `reusable_unit_tests.yml` builds a plain CMake project (`:225`, `:241`) [read]. The boilerplate itself moved to Unity/CMock on 2026-10-23 (N5 section 5): a later switch is possible, not needed |

Ledger's statement that new apps must be written in Rust (`BP README.md:1-4`, DOCS
`getting-started.md:43`) is decision U1, which the user has not decided: the choice is between C on the C
boilerplate and a Rust shell around the C and assembly engine. This design is C, U1's default, and the C build is
what exists; it is not the user's choice.

### 2.2 Pins

| what | pin |
|---|---|
| builder image | `ledgerhq/ledger-app-builder/ledger-app-builder-lite@sha256:442b6fa0...0160` (`scripts/build.sh:20-21` [read]), unpacked at IMG |
| SDK | `d56084c98523794c7920ca5c5b55a703381ba680` (`scripts/build.sh:22` [read]) = `v26.6.4` |
| Speculos | 0.27.4 (`scripts/speculos-rootless.sh:26` [read]) |
| Ragger | 1.50.0, pinned in `tests/standalone/requirements.txt` together with `speculos==0.27.4` (the boilerplate does not pin; pixel-exact snapshots need it, N5 4.3) |
| clang-format | 21.1.8 (IMG) |

In GitHub CI the reusable workflows run in `...:latest` images (SDK v27.5.0 on 2026-12-08, N2 0.3). Our
workflow files pass `sdk_reference: "v26.6.4"` (input of `WF reusable_build.yml:55-64`, applied at
`:174-182` with `git fetch -apt && git checkout` [read]; the same input exists in the enforcer, unit
test and CodeQL workflows) so that CI builds what the device runs and what the snapshots were
made with. One extra build job without `sdk_reference` shows whether the app still builds with
Ledger's current SDK; it is informative (allowed to fail) until the device moves to API level 27.

### 2.3 Devices

- Now: `devices = ["nanos+"]`.
- Later, each with its own work: Nano X (28 KB of RAM, 256-byte flash pages against the store's
  512-byte pages, another secure element whose Keccak rate was never measured, a watchdog), Stax and
  Flex (touch flows, 36 KB, watchdog), Nano Gen5. At 0.5.0 the engine and both assembly files
  compiled for all six SDK targets and only icons were missing for the app to link; this was not
  re-run at 0.7.0, whose Keccak files are unchanged (N4 8.3 [inference]).

### 2.4 Build commands (rootless)

All commands inside the image go through an overlay wrapper so that the shared root filesystem is
never written (N5 section 2). Work package WP0 adds `scripts/in-rootfs-overlay.sh` (a copy of
`env/scratch-tooling/bin/in-rootfs-overlay.sh`) and `scripts/setup-overlay.sh`, which creates the
writable layer `env/full-app/overlay` (a new sub-directory of our own in the shared `env`) and
installs in it ImageMagick, `libclang-rt-21-dev` and `ledgered` 0.20.0, the three additions N5
needed (sections 2, 6, 8.4). `scripts/build.sh` and `scripts/setup-overlay.sh` also read `LSF_OVERLAY`
(default `env/full-app/overlay`), so that work packages running at the same time can each have a
layer of their own (WP0, part of the overlay change).

```sh
scripts/build.sh                 # default build and TEST build into dist/ (names unchanged, section 3.3)
scripts/build.sh fault           # the emulator's fault-injection build, never in dist/
scripts/build.sh lifetime3       # a TEST build with a lifetime of 3 signatures, emulator only, never in dist/
# what build.sh runs for one build (O = env/full-app/overlay, IMG as above):
scripts/in-rootfs-overlay.sh $IMG $O -b $ROOT:/work -b $(readlink -f .sdk):/sdk -w /work/ledger-app \
    -e BOLOS_SDK=/sdk -e TARGET=nanos2 -e PYTHONDONTWRITEBYTECODE=1 -- make APP_DIR=/work -j [VAR=value ...]
```

`APP_DIR=/work` stays: the SDK asks git for the top level (`SDK Makefile.rules:63-71` [read]) and
the work tree's `.git` is a file that points outside the bind mount.

### 2.5 What a later move to the CMake boilerplate needs

Not now. It needs the device on firmware 1.7.0 or later (API level 27) and SDK v27.3.0 or later.
From N2 8.5 (read there in v27.5.0 `cmake/LedgerApp.cmake`, not tried):

- the assembly files through `enable_language(ASM)` and `target_sources` (the module collects `*.c` only);
- `-O3` for `src/crypto` through `set_source_files_properties`;
- `CURVES` is required and **there is no SLIP-21 path argument**: with the seed source of section
  8.3 this is a blocker to raise with Ledger (question L10);
- stack protector and link-time optimisation are on by default there; link-time optimisation can
  hide the symbols that `scripts/build.sh`, `scripts/load.sh` and `tests/emu/unicorn_app.py` look
  for (N4 7 and 9.2), so it would need `DISABLE LINK_TIME_OPTIMIZATION`;
- one `NAME` per app: the TEST and FAULT names would need cache variables.

### 2.6 Manifest (`ledger_app.toml`, at the repository root)

```toml
[app]
build_directory = "./ledger-app/"
sdk = "C"
devices = ["nanos+"]

[use_cases]                      # development and tests only; Ledger's deployment never uses them
test          = "LSF_TEST_MODE=1"
fault         = "LSF_TEST_MODE=1 LSF_FAULT_HOOK=1"
lifetime3     = "LSF_TEST_MODE=1 LSF_LIFETIME=3"
flash_seed    = "LSF_SEED_SOURCE=flash"
no_precompute = "LSF_PRECOMPUTE=0"
stack         = "DEBUG_OS_STACK_CONSUMPTION=1"

[unit_tests]
directory = "./unit-tests/"

[pytest.standalone]
directory = "./tests/standalone/"
```

**There is no `[metadata]` table until the user gives an author and a contact address (U10).**
ledgered 0.20.0 refuses a contact that is not an e-mail address and stops with an exception, exit 1
[ran, section 0]; every reusable workflow parses the manifest first, so a placeholder there would
fail all of them (N6). Without the table the check passes [ran]. When the user answers U10, the two
lines `author` and `contact` are added and nothing else changes.

`ledger-app/ledger_app.toml` is deleted. IMG's `ledgered` 0.16.0 does not know `[metadata]` (N2
7.1): builds go through the overlay, which has 0.20.0. The SDK's `make <use_case>` targets are not
used by our scripts (they pass the make variables directly, as today).

---

## 3. Repository and source layout

### 3.1 Decision: the app stays in `ledger-app/`; the repository root is the "app repository"

- The manifest moves to the root with `build_directory = "./ledger-app/"` (R2). Ledger's tools
  resolve `<root>/<build_directory>/build/<target>/bin/app.elf` (N5 section 11.2).
- The Ledger-standard directories are added **at the root**, next to what exists: `tests/standalone/`,
  `tests/application_client/`, `unit-tests/`, `fuzzing/`, `doc/`, `.github/workflows/`, `CHANGELOG.md`,
  `.clang-format`. `tests/signer/` and `tests/emu/` stay where they are.
- `legacy-p99r/`, `leanvm-pow/`, `trezor/`, `host/`, `vectors/`, `results/` are not moved.

Why not move the app to the root or to its own repository now: `scripts/build.sh`, `scripts/load.sh`
(the user's), `tests/signer/run.sh`, `tests/emu/*` and `scripts/stack-estimate.py` all name
`ledger-app/`; `legacy-p99r/` must not change; and the build directory may legitimately differ from
the root.

**The enforcer's forbidden-flag check on this layout.** It takes "the first `*.c` with a `main(`"
found by `grep -r` from the root, outside `deps`, `tests` and `vendor` (`WF
scripts/check_makefile.sh:119-126` [read]), and this repository has three such programs
(`ledger-app`, `legacy-p99r/ledger-app`, `leanvm-pow/ledger/app`). The first version of this section
took that for a weakness; it is not one (N6). The SDK takes the git top level as the app's root
(`SDK Makefile.rules:63`) and has one pattern rule for every `.c` file under it (`SDK
Makefile.rules_generic:108`), so `make -C ./ledger-app/ --dry-run build/nanos2/obj/app/<any such
file>.o` prints a compile line with **our** Makefile's flags and defines, whichever file the grep
finds. [ran, section 0]: the grep found `legacy-p99r/ledger-app/src/main.c` and the dry run printed
`clang -c -fstack-usage -DAPPNAME="leanSPHINCS final" ... -DLSF_TEST_MODE=0 ...`. So the check tests
our build and R7 is met. `scripts/check-default-flags.sh` (WP6) runs the same test on
`ledger-app/src/app_main.c`, locally and in CI, as a second check. A repository with only this app
remains the clean answer for a submission (decision U7).

### 3.2 Tree after the change

```
ledger_app.toml  CHANGELOG.md  README.md  .clang-format  .gitignore  .git-blame-ignore-revs  .yamllint.yml
.github/workflows/{guidelines_enforcer,build_and_functional_tests,unit_tests,coding_style_checks,codeql_checks,signer_tests}.yml
doc/{DESIGN.md,APDU.md,TRANSACTION.md}
ledger-app/
  Makefile
  icons/leansphincs_14px.gif            new artwork, 14x14, 1 bit, no alpha (R10, R11)
  src/
    app_main.c                          app_main(): init, the two-mode loop, app_ticker_event_callback(), app_exit()
    globals.h  types.h  constants.h  sw.h
    apdu/dispatcher.{c,h}               CLA, INS, P1, P2, length checks; calls handlers
    apdu/reassembly.{c,h}               split reception (portable: no SDK include)
    handler/get_version.{c,h}  get_app_name.{c,h}  get_public_key.{c,h}  get_key_info.{c,h}
    handler/sign_tx.{c,h}  sign_hash.{c,h}  get_signature.{c,h}  generate_key.{c,h}
    handler/test_cmds.{c,h}             TEST builds only (CLA 0xE1): the PoC's command set
    helper/send_response.{c,h}          sw_of(): from an engine result to a status word (4.2)
    op/op.{c,h}                         the one pending operation: state machine and pump (the scheduler)
    platform/store.{c,h}                N_nvm_real; lsf_store_read / lsf_store_write (bounded); settings record
    platform/seed.{c,h}                 seed_get(), seed_new(), seed_kdf(), the derivation of 8.3: SLIP-21 or flash;
                                        key_state_refresh() and key_state_get() (8.4), which need the seed
    transaction/tx_types.h  deserialize.{c,h}  utils.{c,h}     portable parser and formatters, the memo's rule and
                                        its pages; MAX_TX_LEN
    ui/display.h  menu.h  menu_nbgl.c  nbgl_display_address.c  nbgl_display_transaction.c
    ui/nbgl_display_keygen.c  nbgl_progress.c  action/validate.{c,h}
    crypto/keccak.{c,h}  keccak_rc.S  keccak_v2_thumb2.S  lsf.{c,h}  lsf_dev.{c,h}     the engine (no SDK include)
tests/
  signer/        native tests of the engine (kept, extended)
  emu/           Speculos and Unicorn suites of the TEST and FAULT builds (kept, adapted)
  application_client/   Python client: command sender, transaction, response unpacker, reference glue
  standalone/    Ragger tests, conftest.py, requirements.txt, snapshots/nanosp/<test>/NNNNN.png
unit-tests/      CMakeLists.txt, tx/, engine/, app/
fuzzing/         CMakeLists.txt, fuzz_tx_parser.c, fuzz_reassembly.c, corpus/
scripts/         build.sh, in-rootfs-overlay.sh, setup-overlay.sh, check-enforcer.sh, check-default-flags.sh, (existing files)
dist/ host/ legacy-p99r/ leanvm-pow/ trezor/ vectors/ results/ BENCHMARK.md      unchanged places
```

`ledger-app/src/main.c` and `ledger-app/icons/pqbench_14px.gif` are removed.
`ledger-app/src/crypto/keccak_thumb2.S` (the first version of the permutation: the device build links
it only for the round-constant table `keccak_rc`, `keccak.c:16-21`, and never calls its code,
`ledger-app/Makefile:14-15` [read]) leaves the device build: the table moves, byte for byte, to
`keccak_rc.S`; the file itself moves to `tests/signer/legacy/` only if a test still needs it, else it
is deleted (the P99r copy stays in `legacy-p99r/`). As built (WP1): deleted; `keccak_rc.S` holds the
table byte for byte (`objcopy` and `cmp`), with `.type keccak_rc, %object` and `.size` around it; with
the file go `KECCAK_PERM=1` (any other value than 2 is an `#error`), `keccak_permute_variant`,
`keccak256_oneblock16` and `keccak256_chain16`, which only it implemented or used and nothing calls.
Other users of the deleted file, none of them a device build of this app and none edited by WP1:
`tests/emu/cycles.py:115` (its default path; WP5 gives it the P99r copy or `keccak_v2_thumb2.S`),
`leanvm-pow/ledger/app/Makefile:16` (it compiles `keccak.c` with `keccak_thumb2.S` and calls only
`keccak_setup`: it needs `keccak_rc.S` in its place; not built here, it needs its Rust library; WP6,
which owns the repository's documents and CI, makes the change or states that it builds no more), and
`trezor/build.sh:35` and `trezor/prodtest-build.patch:43` (already broken before WP1: they copy
`sphincs.c`, `hash.c` and the BLAKE2s and SHA-256 files, which `ledger-app/src/crypto` no longer has).

### 3.3 Names and versions

| build | make variables | `APPNAME` | file in `dist/` |
|---|---|---|---|
| default (production shape) | none | `"leanSPHINCS final"` | `leansphincs-final-device.{apdu,elf}` |
| TEST | `LSF_TEST_MODE=1` | `"leanSPHINCS final TEST"` | `leansphincs-final-test.{apdu,elf}` |
| FAULT (emulator only) | `LSF_TEST_MODE=1 LSF_FAULT_HOOK=1` | `"leanSPHINCS final FAULT"` | never: `tests/emu/build/`, or `$LSF_OUT_DIR` when it is set; the ELF only |
| LIFETIME3 (emulator only) | `LSF_TEST_MODE=1 LSF_LIFETIME=3` | `"leanSPHINCS final TEST"` | never: `tests/emu/build/`, or `$LSF_OUT_DIR` when it is set; the ELF only |

The names are those of 0.5.0 to 0.7.0 on purpose: the user's `scripts/load.sh` (lines 20-21, 29-30
[read]) names them and must not be edited. A shorter registered name (for example `leanSPHINCS`) is
decision U7. Version: **0.8.0** (0.6.0 and 0.7.0 exist; the app has not run on a device and is not
approved, so it stays below 1.0). `VARIANT_PARAM = COIN`, `VARIANT_VALUES = leansphincs` (R3, R4);
TEST, FAULT and LIFETIME3 are never variants.

### 3.4 `ledger-app/Makefile` (complete list of settings)

```make
include $(BOLOS_SDK)/Makefile.target
# 1: TEST build (CLA 0xE1, host seeds, statistics). Any value but 0 or 1: $(error)
LSF_TEST_MODE   ?= 0
# 1: the fault injector; needs LSF_TEST_MODE=1, else $(error). Any value but 0 or 1: $(error)
LSF_FAULT_HOOK  ?= 0
# slip21 or flash; any other value: $(error). Not used when LSF_TEST_MODE=1 (host seeds)
LSF_SEED_SOURCE ?= slip21
# 0: no slice before approval (section 7.7). Any value but 0 or 1: $(error)
LSF_PRECOMPUTE  ?= 1
# empty: the scheme's 287,700. A number: only with LSF_TEST_MODE=1, else $(error) (tests/emu, 12.4)
LSF_LIFETIME    ?=
# derived, not set by hand (override: a command line cannot set it): 1 when LSF_TEST_MODE=1 or
# LSF_SEED_SOURCE=flash, else 0
override LSF_SEED_STORED := <0|1>
KECCAK_PERM = 2
APPNAME (section 3.3)   APPVERSION_M/N/P = 0/8/0
APP_SOURCE_PATH += src
ICON_NANOSP = icons/leansphincs_14px.gif
# Nano targets only; generated at build time, git-ignored
ICON_HOME_NANO = glyphs/home_leansphincs_14px.gif
# the SDK's glyph rule writes ICON_HOME_NANO but does not create its directory
$(shell mkdir -p glyphs)
# the real label only in the build that derives the real key; TEST, FAULT and flash-seed builds: their own.
# Both with override: a make command line cannot change the curve or the label
override CURVE_APP_LOAD_PARAMS := slip21
ifeq ($(strip $(LSF_SEED_STORED)),0)
override PATH_SLIP21_APP_LOAD_PARAMS := "LEANSPHINCS"
else
override PATH_SLIP21_APP_LOAD_PARAMS := "LEANSPHINCS-TEST"
endif
VARIANT_PARAM = COIN
VARIANT_VALUES = leansphincs
ENABLE_NBGL_FOR_NANO_DEVICES = 1
ENABLE_STACK_PROTECTOR = 1
DISABLE_STANDARD_U2F = 1
DEFINES += LSF_TEST_MODE=$(LSF_TEST_MODE) LSF_FAULT_HOOK=$(LSF_FAULT_HOOK) LSF_SEED_STORED=$(LSF_SEED_STORED) \
           LSF_PRECOMPUTE=$(LSF_PRECOMPUTE) KECCAK_PERM=2
# and LSF_LIFETIME=$(LSF_LIFETIME) when it is set
CFLAGS += -fstack-usage
include $(BOLOS_SDK)/Makefile.standard_app
# as today, Makefile:52-54
$(CRYPTO_OBJ_DIR)/%.o: CFLAGS += -O3
```

- **Comments are on their own lines, and every test of a variable uses `$(strip ...)`.** A comment
  after a `?=` value leaves the spaces before `#` in the value, and `ifeq ($(LSF_SEED_SOURCE),slip21)`
  is then false for the default (N6).
- **`$(shell mkdir -p glyphs)`.** `.gitignore` ignores `ledger-app/glyphs/` and nothing there is
  tracked; the SDK's rule runs `mask_icon.py --output $(ICON_HOME_NANO)` without creating the
  directory (`SDK Makefile.glyphs:84-97` [read]); until now only `scripts/build.sh:36` created it. A
  fresh clone built with a plain `make`, which is what Ledger's reusable build, enforcer, scan,
  CodeQL and Ragger workflows do, failed [ran, section 0]. With this line it builds [ran]. WP0 adds
  the line; `.gitignore` and `scripts/build.sh:36` stay as they are.
- **No define of the default build may contain `DEBUG=1`, `DEBUG_OVER_USB=1`, `PRODUCTION_BUILD=0`
  or `DEBUG_OS_STACK_CONSUMPTION=1`** as a substring (`WF config/forbidden-flags.json`, R7).
- No string with a space goes through `DEFINES`: the SDK splits them on spaces and puts `-D` before
  each word (`SDK Makefile.rules_generic:217` [read]). The developer's name on the Info page is a C
  string constant, `APP_DEVELOPER` in `constants.h` (9.2), not a make variable.
- **`LSF_SEED_STORED`** is what the engine sees of the seed source: 1 when the header keeps the seed
  (TEST builds, whose seed is the host's, and `LSF_SEED_SOURCE=flash`), 0 for the SLIP-21 build. The
  engine's mode byte follows from it (6.8).
- **Load parameters.** Every build declares the curve `slip21` and one SLIP-21 label, also when the
  seed is kept in flash: with no curve declared the SDK would allow every curve (`SDK
  install_params.py:93-94`, N1 R26), which is more than the app needs. With `slip21` alone the mask
  has only the SLIP-21 bit (`:36, 78-79` [read]; mask `0x08`, [N6 ran]). **Only the default build
  (`LSF_SEED_STORED=0`) declares `LEANSPHINCS`; TEST, FAULT and flash-seed builds declare
  `LEANSPHINCS-TEST`**: the TEST and FAULT builds sign without a screen and take host seeds, and the
  flash-seed build never derives a node, so none of them may hold the right to derive the node the
  real key comes from (N6; for the flash-seed build, the check of 2026-12-09). The TEST build's one
  use of its label is the derivation probe of 4.5; the flash-seed build makes no use of it.
  **The curve and the label are set with `override`**, as `LSF_SEED_STORED` is: without it `make
  LSF_TEST_MODE=1 PATH_SLIP21_APP_LOAD_PARAMS=LEANSPHINCS` built a TEST app that declared the real
  label (found by a check of WP3 and run again: install parameters `08 8c 00 LEANSPHINCS 00`).
  `scripts/build.sh` also reads the label back from every ELF it makes (the tag 4 of the object
  `install_parameters` must be `08`, `0x80` + the path length, `00` and the build's own label, `00`)
  and fails otherwise. Under Speculos the OS's check of a SLIP-21 path is a prefix match (8.3): a
  build that declares `LEANSPHINCS` may derive `LEANSPHINCS-TEST`, the harmless direction, and a
  build that declares `LEANSPHINCS-TEST` was refused `LEANSPHINCS` [ran, WP3].
- **`scripts/build.sh` and the symbols.** Its checks of the ELF (no `g_lsf_fault` in a build of
  `dist/`; in the default build no `lsf_test_dispatch`, no `lsf_dev_reset`, no symbol with `u2f`) read
  the symbols once with `llvm-nm` and fail when that fails or when the list does not name `app_main`:
  a check that cannot read its input must not pass (found by a check of WP3: the first version did).
- `ENABLE_STACK_PROTECTOR = 1` as in the boilerplate (`BP@989a182 Makefile:140` [read]; the SDK's
  default is 0, `SDK Makefile.defines:100`). A failed canary calls `os_sched_exit(37)` (`SDK
  src/stack_protector.c:9-12` [read]): an exit, not a fault. If `tests/emu/unicorn_app.py` shows more
  than 1% more instructions per perm, `src/crypto` gets `-fno-stack-protector` through the same
  per-directory rule, with that reason in a comment (WP5 measures, section 15).
- **No link-time optimisation** (the boilerplate at `a5af36e` turns it on): the injector check greps
  the ELF for a symbol (`scripts/build.sh:48, 64`, `scripts/load.sh:45` [read]), the Unicorn harness
  looks symbols up, and `-fstack-usage` files feed `scripts/stack-estimate.py`.
- Flags: none, `0x000` on the Nano S Plus (R23). No Bluetooth, NFC, swap, TLV, PKI, app storage.
- No heap: `ENABLE_DYNAMIC_ALLOC` stays unset (`SDK Makefile.standard_app:64-66` [read]).
- **`DISABLE_STANDARD_U2F = 1`** (`SDK Makefile.standard_app:237-240` [read]): the app has no use for
  U2F, and with U2F declared the SDK hands a U2F cancel packet to an app that owes an answer
  (7.5). This is not the USB configuration the P99r app ran with on the device (that one declared
  U2F): the first item of the first device session is that the app is found and answers
  GET_VERSION (7.3). [ran, section 0]: 0.7.0 builds this way and passes the emulator suite.

---

## 4. APDU specification

Short APDUs, `CLA INS P1 P2 Lc data`; integers big-endian unless said otherwise; `‖` is
concatenation. WP3 writes `doc/APDU.md` from this section, the test commands of 4.5 included;
handlers, document and Python client must agree (R67).

### 4.1 Commands of every build (CLA `0xE0`)

| INS | name | P1 | P2 | data | answer data | deferred |
|---|---|---|---|---|---|---|
| `0x03` | GET_VERSION | 0 | 0 | none | major, minor, patch (3) = `00 08 00` | no |
| `0x04` | GET_APP_NAME | 0 | 0 | none | the name, ASCII | no |
| `0x05` | GET_PUBLIC_KEY | 0: silent; 1: show and confirm | 0 | none | P (18) ‖ root (18) | P1 = 1 |
| `0x06` | SIGN_TX | chunk index, 0 = first | `0x80` more, `0x00` last | bytes of the transaction (section 5.1) | not last: none. Last: m (36) ‖ signature length (2) = `0x160E` (5,646) | last chunk |
| `0x07` | SIGN_HASH | 0 | 0 | m (36) | m (36) ‖ signature length (2) | yes |
| `0x08` | GET_SIGNATURE | chunk i, 0 to 23 | 0 | none | signature bytes [240 i, min(240 i + 240, 5646)): 24 chunks, the last of 126 bytes (as `main.c:95-97`) | no |
| `0x09` | GENERATE_KEY | 0: no usable key yet; 1: destroy the stored key and make a new one (flash-seed builds only) | 0 | none | P (18) ‖ root (18) | yes |
| `0x0A` | GET_KEY_INFO | 0 | 0 | none | key state (1) ‖ signatures made (4) ‖ lifetime (4) = 287,700 ‖ flags (1) ‖ countermeasures (1) ‖ key generation per mille (2) | no |

- SIGN_TX (last chunk) and SIGN_HASH answer at once, with no screen, when the request cannot start:
  `0xB007`, `0xB00C`, `0xB001`, `0xB002`, a parse error, or `0xB00B`. SIGN_HASH with the blind-signing
  setting off also answers at once, `0xB00A`, and **then** shows the choice screen of 9.5 (R36): no
  answer is owed while that screen is up, the state is `OP_IDLE`, and a new command is handled
  normally.
- "Deferred": the handler returns without answering; the answer is sent when the operation ends
  (sections 6 and 7). Meanwhile the SDK itself answers any other APDU `0x6901`, locked or not
  (`SDK io_legacy/src/os_io_legacy.c:397-412` [read]); the app does not see them. With no answer
  owed, a locked device answers every APDU `0x5515` (`:414-424` [read]).
- GET_KEY_INFO. Key state as the host sees it: 0 no key for the current seed, 1 key generation
  interrupted, 2 ready, 4 damaged (a subtree page failed its check, or a header of another build
  mode), 5 the seed cannot be obtained, 6 no valid counter record and no tag of the key (a key
  generation repairs it, 8.2), 7 the counter is lost and the key has signed (it cannot sign again,
  8.2). **A stored key that belongs to another seed (another recovery phrase or passphrase) is
  reported as 0**, with a count of 0: the device shows that case on its own screen only (8.5); the
  value 3, which names it inside the app, is never sent. "Signatures made" is this installation's
  count (8.5), 0 unless the state is 2. "Key generation per mille" is 1,000 in state 2, the progress
  of the interrupted key generation in state 1, and 0 in every other state: the engine's number for
  a stored key of another seed would tell the host that a key is stored. The key state is looked at
  again at every command that depends on it (8.4). Flags: bit 0 TEST build, bit 1 seed kept in
  flash, bit 2 blind signing enabled, bit 3 a released signature can be read, bit 7 fault-injection
  build. Countermeasures: `LSF_CM_FLAGS` (`lsf_dev.h:233-235`, with the new bit `0x20` for the walk run
  twice: `0x3F` in every build of `dist/`; the FAULT build reports `0xBF`, because the engine sets bit
  `0x80` with the injector). Whether a production build should expose the counter is U9.
- The OS commands under CLA `0xB0` are answered by the SDK as in every app: `B0 01 00 00` (name and
  version) and `B0 A7 00 00` (exit; 6.7 row 13). The user's `scripts/load.sh` uses both.

### 4.2 Status words

| SW | name | when |
|---|---|---|
| `0x9000` | `SWO_SUCCESS` | |
| `0x6985` | `SWO_CONDITIONS_NOT_SATISFIED` | the user rejected on the device. Nothing else under CLA `0xE0` uses it (the test commands of 4.5 keep 0.7.0's use of it for "no key") |
| `0x6A86` | `SWO_INCORRECT_P1_P2` | wrong P1 or P2, chunk index out of order, a 256th chunk (P1 = 255) |
| `0x6A87` | `SWO_WRONG_DATA_LENGTH` | wrong Lc, an empty chunk with more to come, payload longer than 510 bytes, APDU not parsable |
| `0x6A80` | `SWO_INCORRECT_DATA` | the transaction does not parse (section 5.1): also an empty payload (an empty last chunk is accepted by the reception) and a memo that breaks the rule of its spaces; a formatter that refuses a parsed transaction (never a review with a part missing) |
| `0x6D00` | `SWO_INVALID_INS` | |
| `0x6E00` | `SWO_INVALID_CLA` | also CLA `0xE1` in a build that is not TEST |
| `0x6901` | `SWO_COMMAND_NOT_ACCEPTED` | sent by the SDK while an answer is owed |
| `0x5515` | `SWO_SEC_PIN_15` | sent by the SDK while the device is locked |
| `0xB001` | `SW_LIFETIME` | the key has made its 287,700 signatures (`lsf.h:53-55`) |
| `0xB002` | `SW_STORE` | a stored record failed its check (for a tag: that top leaf refuses for good), or the key has no valid counter record |
| `0xB003` | `SW_FAULT` | a fault check failed; nothing released, nothing written. Also the shell's own: the Keccak-256 of the payload failed (5.2), the message kept during the review does not agree with its complement (7.2), `LSF_OK` without a signature that can be read |
| `0xB004` | `SW_CEILING` | 2^24 attempts without success |
| `0xB005` | `SW_SEQUENCE` | nothing to read, no such operation, or a packet reached the app while it owed an answer (7.5) |
| `0xB006` | `SW_NOT_AVAILABLE` | a command that this build does not have (GENERATE_KEY in a TEST build; test-only data in another build) |
| `0xB007` | `SW_NO_KEY` | no usable key for the current seed: nothing stored, key generation not finished, a damaged key, or a stored key that belongs to another seed (0.5.0 to 0.7.0 use `0x6985`, `main.c:83`; N1 3.17) |
| `0xB008` | `SW_OVER_CAP` | TEST builds: a step budget over the cap |
| `0xB009` | `SW_KEY_EXISTS` | GENERATE_KEY while a usable key exists and replacement is not allowed |
| `0xB00A` | `SW_BLIND_DISABLED` | SIGN_HASH while the blind-signing setting is off |
| `0xB00B` | `SW_RESERVED_DOMAIN` | SIGN_HASH with an m of the device-derived class (section 5.3) |
| `0xB00C` | `SW_SEED` | the seed cannot be obtained: the derivation was refused or failed, or it answered a key of 32 zero bytes (8.3) |

`0xB001` to `0xB005` and `0xB008` keep their 0.7.0 meaning (`main.c:87-93`); `0xB006` widens the one
of `main.c:92`. All app words are in `0xB000` (`SDK include/errors.h:31` [read], R58).

**From an engine result to a status word** (one function, `sw_of(int r, op_req_e req)`, in
`helper/send_response.c`; the unit tests of `app` check every cell):

| engine result (6.2) | SIGN_TX, SIGN_HASH (`REQ_SIGN_TX`, `REQ_SIGN_HASH`; `REQ_PUBKEY` takes this column too, though no engine result reaches it) | GENERATE_KEY (`REQ_KEYGEN`) | test commands, CLA `0xE1` (`REQ_NONE`: they have no request of the screen; as `main.c:83-93`) |
|---|---|---|---|
| `LSF_ERR_NO_KEY` | `0xB007` | `0xB005` (the table of 8.2 has decided before: not expected) | `0x6985` |
| `LSF_ERR_LIFETIME` | `0xB001` | `0xB003` (not expected) | `0xB001` |
| `LSF_ERR_STORE` | `0xB002` | `0xB002` | `0xB002` |
| `LSF_ERR_FAULT` | `0xB003` | `0xB003` | `0xB003` |
| `LSF_ERR_CEILING` | `0xB004` | `0xB003` (not expected) | `0xB004` |
| `LSF_ERR_SEQUENCE` | `0xB005` | `0xB005` | `0xB005` |
| `LSF_ERR_SEED` | `0xB007`: the stored key is not this seed's | `0xB003`: the consent table excluded it, so a mismatch here is a fault | `0xB003` (the stored seed is used: not expected) |
| `seed_get()` or `seed_new()` false | `0xB00C` | `0xB00C` | does not occur |
| `LSF_WAIT` after approval, any other value | `0xB003` | `0xB003` | `0xB003` |

### 4.3 State machine seen by the host

The states are those of `op_state_e` (7.2). Section 6.5 gives each its screen, the engine underneath
and its exits; this is the host's view of the same list.

```
OP_IDLE --SIGN_TX chunk 0, more--> OP_RECEIVING --SIGN_TX chunk k, last--+
OP_IDLE --SIGN_TX chunk 0, last------------------------------------------+--> [parse, m, begin] --> a review state
OP_IDLE --SIGN_HASH------------------------------------------------------+
OP_IDLE --GET_PUBLIC_KEY, P1 = 1--> OP_PUBKEY_REVIEW          OP_IDLE --GENERATE_KEY--> OP_KEYGEN_CONSENT

An answer is owed in: OP_COMPUTING, OP_PREPARED, OP_DEFERRED, OP_FAILED_LATCHED (the review states of a
signature), OP_APPROVED, OP_FINISHING, OP_PUBKEY_REVIEW, OP_KEYGEN_CONSENT, OP_KEYGEN_RUNNING.
There every APDU gets 0x6901 from the SDK, until the device answers:
   signature       approved and every check passed: 9000 + m + length --> OP_RELEASING
                   rejected: 6985 --> OP_IDLE
                   error, also one found during the review and reported at the approval: its status word --> OP_IDLE
   public key      confirmed: 9000 + key --> OP_IDLE              cancelled: 6985 --> OP_IDLE
   key generation  done: 9000 + key --> OP_IDLE    refused on the device: 6985 --> OP_IDLE    error: its status word --> OP_IDLE

OP_RELEASING --GET_SIGNATURE i, GET_VERSION, GET_APP_NAME, GET_KEY_INFO, GET_PUBLIC_KEY with P1 = 0--> OP_RELEASING
OP_RELEASING --SIGN_TX chunk 0, SIGN_HASH, GENERATE_KEY, GET_PUBLIC_KEY with P1 = 1, a test command that starts an
               operation--> the signature is wiped, then as from OP_IDLE
```

### 4.4 Sequencing rules (enforced in `apdu/dispatcher.c` and `apdu/reassembly.c`; rule 2 also in `app_main.c`, rule 5 also in `handler/test_cmds.c`)

1. **Chunks.** P2 is `0x80` or `0x00`, else `0x6A86`. P1 = 0 always starts a new reception (it wipes
   the buffer). P1 = k > 0 is accepted only if a reception of the same INS is in progress and k is
   the next index, else `0x6A86` and the reception is wiped. Lc = 0 with P2 = more is `0x6A87`; an
   empty last chunk is accepted (an empty payload is then refused by the parser, `0x6A80`).
   The running total must stay at or under `MAX_TX_LEN` = 510, else `0x6A87` and the reception is
   wiped. At most 255 chunks, the indices 0 to 254: P1 = 255 is `0x6A86` and the reception is wiped.
   Every error wipes every byte of the reception's state (the unit test checks each byte). After the
   last chunk the reception is closed before the handler runs.
2. **A command other than the expected next chunk** while a reception is in progress wipes the
   reception, then is handled normally (N1 R51). So does what the dispatcher never sees: an APDU
   that does not parse (answered `0x6A87` by the loop) and, with no answer owed, a packet that is not
   an APDU of a type this build receives (`0x6901`, 7.5); the first version of the shell left the
   reception open in both cases (found by two checks). The OS commands under CLA `0xB0` are answered
   by the SDK before the app's code and do not wipe a reception: the app cannot see them.
3. **Nothing is computed with the secret key before the last chunk is in and the whole payload has
   parsed** (N1 R51, 3.7 condition 4).
4. **One operation at a time.** While an answer is owed the SDK refuses every APDU with `0x6901`.
   There is no host-side cancel: a review ends by the user's choice on the device and by nothing
   else. (The SDK exempts three U2F packet types from its refusal; the app does not declare U2F,
   and a packet that reaches it all the same does not end the review: 7.5.) **A host must not send
   a command while one is pending**: a command that arrives during the last slice before the
   answer got no reply at all in emulator runs, and was not executed (section 7.5). `doc/APDU.md`
   says so.
5. **GET_SIGNATURE** works only in `OP_RELEASING`: after the pending SIGN answer `0x9000` and until
   the next SIGN_TX first chunk, SIGN_HASH, GENERATE_KEY, GET_PUBLIC_KEY with P1 = 1, test command
   that starts an operation, or app exit. Each of these wipes the released signature before it does
   anything else, that is, before the command's own checks: also when it is then refused (for its
   P2 or its length, with `0xB009`, `0xB00A`, `0xB00B`, ...). The test commands that start an
   operation are KEYGEN and SIGN with P1 = 0, and RESET (4.5). Chunks can be read in any order and
   again (a lost answer need not burn a signature count). Outside `OP_RELEASING`: `0xB005`.
6. GET_VERSION, GET_APP_NAME, GET_KEY_INFO and GET_PUBLIC_KEY with P1 = 0 never change the signing
   state (except rule 2).
7. Everything the operation needs is copied out of `G_io_apdu_buffer` before the handler returns:
   that buffer is `G_io_tx_buffer` and the SDK writes its own refusals into it (`SDK
   io_legacy/include/os_io_legacy.h:46`, `os_io_legacy.c:404-407` [read], N3 a.1).

### 4.5 TEST builds: the PoC's command set under CLA `0xE1`

A TEST build (`LSF_TEST_MODE=1`, never the default, never a variant) has every command of 4.1
and, under **CLA `0xE1`**, the command set of 0.7.0 **bit for bit**: the same INS numbers, data,
answers and status words (`ledger-app/src/main.c:18-44, 83-93` [read]), so "no key" stays `0x6985`
there (`tests/emu/speculos_oldstore.py:49-50` checks it). The commands: `01` INFO (22 bytes: version,
the 11 parameter bytes of `main.c:326-327`, key status, count, flags, key-generation pages,
countermeasures), `02` KEYGEN (host seed, steps, budgets), `03` GET_PUBKEY, `04` SIGN (begin and steps
with a host budget), `05` GET_SIG, `06` GET_STATS, `08` NOP, `0A` RESET, `0B` FAULT (only with
`LSF_FAULT_HOOK=1`). Only the CLA moves: `tests/emu/speculos_app.py:41`, `host/bench.py:49` and the
other emulator scripts change one constant each for the protocol. `tests/emu/speculos_oldstore.py`
is the exception: it drives a TEST build of 0.7.0 from git (CLA `0xE0`) and the new one (`0xE1`), so
it takes the CLA per build instead of importing one constant (`:33`). Three additions:

- `0C` GET_SCHED_STATS: for the last operation driven by the screen: ticks seen, slices run and
  perms done before approval; ticks, slices and perms after approval; the largest slice in perms
  before and after approval (8 x 4 bytes). A slice is counted when a step of the engine did at least
  one perm (the call that answers `LSF_WAIT` is not one); the two perms of a signature's begin are
  in the perm counts (before approval when the request is checked, after it when the signature is
  begun again), not a slice; for a key generation everything is "after approval".
- `0D` SET_SLICE: data = review budget (4) ‖ finish budget (4), each 50 to 2,500 perms, else
  `0xB008`; RAM only. For the calibration of section 7.3 on a device without rebuilding.
- `0E` DERIVE_PROBE: one call of the SLIP-21 derivation of 8.3 for the TEST build's own label
  (`LEANSPHINCS-TEST`, 3.4); the output buffer `out64` is wiped at once; the answer is the call's result code (4
  bytes, big-endian) and nothing else; nothing is stored. P1 or P2 not 0: `0x6A86`; any data: `0x6700`,
  as in the rest of the test set. It tells whether the device's OS accepts a SLIP-21
  derivation under a curve mask that holds only the SLIP-21 bit, which nothing here could check
  (8.3). It is the second item of the first device session (7.3).

What differs from 0.7.0 behind the same bytes, all inside the handler: SIGN `04` passes the stored
seed to the begin and calls `lsf_dev_sign_approve()` right after it, with the token and the same m
(a headless, self-approved signature, for vectors, fault tests and timing; the engine has no entry
that skips approval); KEYGEN `02` with P1 = 1 after a restart calls `lsf_dev_keygen_resume()` with the
stored seed; INFO's flag byte gains bit `0x04` "no valid counter record" and its countermeasure byte
bit `0x20` (the walk run twice), so "every countermeasure" reads `0x3F`; the permutation counts in
the answers are those of the new engine (sections 6.4 and 8.1). GENERATE_KEY `E0 09` answers `0xB006`
after its P1, P2 and Lc checks (a TEST build never makes a key from a device secret, as today,
`main.c:242-248`); keys carry the mode byte `'T'` and are refused by every other build
(`lsf_dev.c:123, 167-169`). As built: KEYGEN with P1 = 1 after a restart, when the stored seed cannot
be read, answers `0xB002`; the permutation count of an APDU is taken before the key state is
refreshed (the refresh costs 4 perms of its own in a TEST build), so the counts stay those of 0.7.0
and of the native signer; KEYGEN and SIGN with P1 = 0, and RESET, wipe a released signature before
their own checks (rule 5 of 4.4; the first version wiped only when the command was accepted, found
by a check).

**What a production-shaped build does not contain**: CLA `0xE1`, host seeds, permutation counts in
answers, host budgets, `GET_STATS`, `RESET`, `NOP`, the derivation probe, the statistics fields
`perms_total` and `perms_phase` (section 6.9), the fault injector. `scripts/build.sh` fails if the
ELF of the default build contains the symbol `g_lsf_fault` (as today) or `lsf_test_dispatch` (new),
if it cannot read the symbols, or if a build's SLIP-21 label is not its own (3.4).
Backward compatibility with 0.7.0's CLA `0xE0` numbering is not kept: every script of this
repository that speaks it is changed with the app (decision U12).

---

## 5. What is signed

Everything in this section is the default assumption; the user decides (U3, U8).

### 5.1 SIGN_TX: the transaction "LSTX version 1"

A demonstration format with what a review must show: amount, destination, fees (R30).

| offset | bytes | field | rule |
|---|---|---|---|
| 0 | 1 | version | must be `0x01` |
| 1 | 8 | chain id | any |
| 9 | 8 | nonce | any |
| 17 | 20 | to | any 20 bytes |
| 37 | 8 | value | in units of 10^-9 LSX, the unit of this demonstration format |
| 45 | 8 | max fee | same unit |
| 53 | 2 | memo length L | 0 to 455 |
| 55 | L | memo | every byte 0x20 to 0x7E, and the rule of the spaces below |

- Total length 55 + L, at most `MAX_TX_LEN` = 510. The parser accepts a payload only if it is
  consumed exactly. Every field has one encoding (no varint): one displayed content, one byte string.
- **The memo's spaces** (added after the checks of WP2 and WP3; decision U19). "One displayed
  content, one byte string" did not hold for the memo as first specified: a space draws nothing, so
  a memo of one space and one of five had the same pages, pixel for pixel, with different m; a
  space at the start or at the end of a memo moved the centred line by about a pixel; and where a
  long memo was broken into lines nobody could tell whether a space stood at the break [the first
  two run under Speculos by a check]. The rule: **a space is accepted only where the screen shows
  it as a gap between two characters of one line.** The memo must not start with a space, must not
  end with one, and must not hold two in a row; and it must be possible to break it into lines of at
  most 11 bytes with no space at the start or at the end of a line (9.5): it must not hold 12 bytes
  in a row among which no two neighbours are both not spaces. With the first three conditions the
  last one is the same as "no 13 bytes in a row that alternate one character and one space"
  (`a b c d e f g`, `x = 1 + 2 + 3`; `a b c d e fg` is accepted). A memo that breaks the rule does
  not parse (`MEMO_ENCODING_ERROR`, `0x6A80`). `tx_memo_is_valid()` is the rule; the unit tests
  check it against a second statement of it for every string of up to 20 bytes over one letter and
  the space, and the fuzz target against a third.
- `transaction_deserialize(buffer_t *buf, transaction_t *tx)` returns a `parser_status_e` on the
  model of the boilerplate's (`BP src/transaction/deserialize.c:30-95`); any failure gives `0x6A80`.
  As built: `PARSING_OK` = 1, and one negative value for each field in the order of the table
  (`VERSION_PARSING_ERROR`, `VERSION_ERROR`, `CHAIN_ID_PARSING_ERROR`, `NONCE_PARSING_ERROR`,
  `TO_PARSING_ERROR`, `VALUE_PARSING_ERROR`, `FEE_PARSING_ERROR`, `MEMO_LENGTH_ERROR`,
  `MEMO_PARSING_ERROR`, `MEMO_ENCODING_ERROR`), `WRONG_LENGTH_ERROR` (over 510 bytes, checked first,
  or bytes after the memo) and `ARGUMENT_ERROR` (a NULL pointer, an offset past the size); the
  boilerplate's `TOKEN_ADDRESS_PARSING_ERROR` has no use here. After a failure the transaction is
  all zero. The parser and the formatters include no SDK header except `buffer.h` of
  `lib_standard_app`, as the boilerplate's do (R56), so that unit tests and the fuzz target compile
  them for the host.
- `transaction_t` holds the integers and, as the boilerplate's, two pointers into the parsed buffer
  (`to`, `memo`): they are valid until `rx_reset()`. SIGN_TX therefore formats the display strings
  and hashes the payload first, then wipes the reception (`handler/sign_tx.c`).
- `tx_types.h` also has `TX_VERSION`, `TX_ADDRESS_LEN`, `TX_FIXED_LEN` (55), `TX_MAX_MEMO_LEN` (455),
  `TX_DECIMALS` (9), the domain word of 5.2 (`TX_DOMAIN_WORD`, `TX_DOMAIN_WORD_LEN`) and
  `TX_STATIC_ASSERT` (a compile-time check that also works in gnu99, the device build's standard).
- The unit has a neutral name on purpose (N6): the format carries a chain id and belongs to no
  chain, so a ticker such as ETH would be a statement the device cannot check.
- Kinds not handled: everything else. `doc/TRANSACTION.md` (WP2) says so and gives test cases.

### 5.2 How m is derived (clear signing)

```
m[0..32)  = Keccak-256(T)            T = all payload bytes, from the version byte to the end of the memo
m[32..36) = 0x4C 0x53 0x54 0x01      "LST", format version 1: the domain word of LSTX version 1
```

- Keccak-256 of T is computed with the OS, `cx_keccak_256_hash` (`SDK lib_cxng/include/lcx_sha3.h:350-357`
  [read]), result checked, as the boilerplate does (`BP src/handler/sign_tx.c:108` at HEAD,
  line 143 at `BP@989a182`). As built, a failed hash answers `0xB003`, not the boilerplate's `0x6A80`:
  it is not the host's data that is wrong.
- On chain, for the EVM verifier of lean-sphincs commit 898685d, which README.md:539-552 runs on
  this app's signatures: `verify(P, root, m0, m1, sig)` with `m0` = Keccak-256(T) and `m1` = the
  domain word followed by 28 zero bytes. That is how `tests/signer/evm_check.py:161-163` splits a
  36-byte m [read].
- The scheme frames m itself: a 42-byte prefix that names the parameter set is hashed before m in
  the randomizer and in the digest (`lsf.c:12-16`, `lsf.h:69`). It is inside the engine and is not
  part of m.
- The host never supplies m in this command (R29). The answer returns m so that the client checks
  its own derivation.

### 5.3 SIGN_HASH: a raw m, blind signing

- Allowed only when the setting "Blind signing" is on (off by default, section 9.2). Off: answer
  `0xB00A` at once and show the "blind signing disabled" choice screen.
- **Reserved class.** An m with `m[32] == 0x4C` and `m[33] == 0x53` ("LS") is refused with `0xB00B`:
  every domain word the device derives itself, now and in later formats, starts with these two
  bytes. A blind-signed m can therefore never be the m of a clear-signable transaction (N1 3.6).
  The class is checked before the setting: such an m gets `0xB00B` also with the setting off, and
  no choice screen for a message that could never be blind-signed.
- The review is `nbgl_useCaseReviewBlindSigning` and shows all 36 bytes (section 9.5).

### 5.4 Public key display

GET_PUBLIC_KEY with P1 = 0 returns the 36-byte public key without a screen (allowed for keys on the
app's own path, N1 R39); without a usable key for the current seed it answers `0xB007` (also when
the stored key belongs to another seed, 8.5), and `0xB00C` when the seed cannot be obtained. With
P1 = 1 the command starts an operation (it wipes a released signature, rule 5 of 4.4): the device
shows the key with `nbgl_useCaseAddressReview`, `"0x"` and 72 hexadecimal characters, then Confirm
or Cancel; the key is returned only after Confirm (`0x6985` after Cancel). What the "address" of a
leanSPHINCS account is (the key, a hash of it, a contract address the device cannot compute) is
decision U8; the default shows the key itself.

---

## 6. The signing engine

The engine is `ledger-app/src/crypto/lsf.c` and `lsf_dev.c`. It keeps its rule: no SDK include, no
malloc; the platform gives `lsf_store_read` and `lsf_store_write` only (`lsf_dev.h:195-196`).
Honest signatures stay byte for byte those of 0.7.0 (`tests/signer/vectors.json`), and so does what
lean-sphincs' EVM verifier accepts (README.md:539-552). The engine is **stage 2** of the seed
structure (8.3): it is handed the 32-byte SK.seed and derives from it P, SK.prf, every secret and the
public key as lean-sphincs commit 898685d defines (`lsf_keys`, `lsf.c:294-303`; `lsf_secrets_init`,
`:261-264`), with nothing added. Where the 32 bytes come from (stage 1, the recovery phrase) is not
the engine's business: it lives in `src/platform/seed.c`, outside `src/crypto`.

How 0.7.0 signs, for reference (N4 1.2 [N4 ran], `lsf_dev.c:685-979` [read]): the begin (the randomizer
base R0, 1 perm); then units in this order: `GRIND` (the walk), `FORS` x 16, `FORS2` x 16, then for
layers 0 and 1 `COUNTER`, `RECHECK`, `TREE` x 32, `TREE2` x 32 (the middle tree's second build only at a
top leaf's first use, `lsf_dev.c:835-841`), then for the top layer `COUNTER`, `RECHECK`, `TOP`, `VERIFY`.
A step runs whole units until its budget is reached (`lsf_dev.c:995-1002`). Expected cost 134,807 perms
under a top leaf that has signed, 152,473 at a first use, 77,054 without the countermeasures
(README.md:89-94); 92.2% of the 134,807 is fixed, the walk (257 expected) and the six counter searches
(10,315) vary (N4 1.2).

### 6.1 Changes in one list (against 0.7.0)

1. **Approval gate**: a new result `LSF_WAIT`, a call `lsf_dev_sign_approve(d, token, m)` that takes a
   constant word and the message, and the approval as a required part of the release gate (6.6).
2. **The held-back cut** (6.4): before approval the buffer has neither the randomizer R nor the top
   layer's one-time signature and path. R is wiped where the walk ends and exists nowhere until, after
   approval, a new phase `R_OPEN` **runs the walk again**: SK.prf and R0 derived a second time from the
   seed (2 perms), then the w digests again (256 expected) up to the first index of a kept leaf. It
   must land after the same number of misses, on the same index and the same 16 FORS indices; only
   then does R enter the buffer.
3. **The randomizer-walk gap is closed** by item 2 (README.md:255-264; `tests/signer/faults.py:430-441`
   shows it as "NOT COVERED" at 0.7.0). A fault in R0, in a step R + 1, in SK.prf or in `u.s.attempts`
   makes the two walks land differently; a landing missed because one digest was disturbed makes
   the second walk land earlier; a false landing makes it walk past: each is refused (`LSF_ERR_FAULT`),
   and nothing is released under another randomizer. This is the second walk the README suggests (257
   perms expected there, 258 here with SK.prf derived again), placed after approval so that it also
   holds R back. It is a countermeasure with its flag, `LSF_CM_WALK_RECHECK`, and its check bit,
   `LSF_CK_WALK`. Deriving R0 again and adding `u.s.attempts`, without walking (2 perms, N4 4.3), would
   be enough for the held-back cut but would not see a missed landing: that is what the flag switched
   off does, for the tests.
4. **Slices** (6.3): the walk, the counter searches and their second runs are bounded by the budget
   left instead of 4,096; a FORS tree advances by leaves and **carries the SHAKE256 state of its secrets
   call (208 bytes, secret) across slices**; one-time keys stay whole (551 perms); key generation
   advances by leaves and its last unit by sub-steps (8.2).
5. **The counter-ring gap is closed** (README.md:597-603; `tests/signer/check.py:328-341` shows it as
   "NOT DETECTED" at 0.7.0): key generation writes a counter record of 0 (one page write and 3 perms: the
   record's check, its read-back, and its check again when the counter is read; only for a key that has
   not signed), and a READY key without any valid counter record does not load (status word `0xB002`).
   At 0.7.0 "no record" had to mean "0" (`lsf_dev.c:232-241, 429`). Such a key is repaired by a key
   generation only if no tag of it is valid either (`LSF_LOAD_RING`); with a valid tag it has signed
   and stays refused (`LSF_LOAD_RING_SIGNED`, 8.2). Still open, as before: a damaged newest record
   lowers the counter by one, the newest k records by k (k at most 31); a ring and tags that are all
   erased read, once the key is made again, as a key that never signed (8.2); a rollback of the flash
   is not detected.
6. **Every release is counted.** At 0.7.0 one skipped call returns `LSF_OK` without the counter write
   (`lsf_dev.c:970-974`: `ring_write` and its branch; N6). Now the read-back of the counter record sets
   a check bit, `LSF_CK_COUNTED`, and both `LSF_OK` and `lsf_dev_signature()` need it (6.6).
7. **No secret in flash by default**: the seed comes with each operation; the header (format version
   4, 6.8) stores the seed only when `LSF_SEED_STORED=1` and never SK.prf. SK.prf is in RAM only inside
   the two derivations of R0. At 0.7.0 the seed and SK.prf are in both header slots and in RAM from
   `lsf_dev_init` to exit (`lsf_dev.c:144-146, 410-412`).
8. `lsf_dev_abort()`, `lsf_dev_wipe()`, progress, statistics only under `LSF_STATS`.
9. Nothing to fix for the analyzer: `scan-build` reports no bug at 0.7.0 (section 0 [ran]); it stays
   an acceptance test.

### 6.2 The step interface (contract; WP1 implements it, WP3 calls it)

```c
/* lsf_dev.h: what changes against 0.7.0 (lsf_dev.h:173-286). What is not shown stays. */
#ifndef LSF_SEED_STORED          /* 1: the header keeps the seed (TEST and flash-seed builds, native tests) */
#define LSF_SEED_STORED 1        /* 0: never (the SLIP-21 build): the store holds no secret                 */
#endif
#ifndef LSF_STATS                /* 1: perms_total and perms_phase[] exist (TEST builds, native tests)      */
#define LSF_STATS LSF_TEST_MODE
#endif
/* In lsf_dev.c, in place of line 123. The header's mode byte (6.8): a build loads only headers of its own mode. */
#define MODE_BYTE ((uint8_t) (LSF_TEST_MODE ? 'T' : (LSF_SEED_STORED ? 'D' : 'S')))
LSF_STATIC_ASSERT(LSF_TEST_MODE == 0 || LSF_SEED_STORED == 1, a_test_build_keeps_its_host_seed);

enum { LSF_OK = 0, LSF_MORE = 1, LSF_WAIT = 2,
       LSF_ERR_NO_KEY = -1, LSF_ERR_LIFETIME = -2, LSF_ERR_STORE = -3, LSF_ERR_FAULT = -4,
       LSF_ERR_CEILING = -5, LSF_ERR_SEQUENCE = -6, LSF_ERR_SEED = -7 };
enum { LSF_LOAD_OK = 0, LSF_LOAD_MODE = 1, LSF_LOAD_TREE = 2,
       LSF_LOAD_RING = 3,          /* READY, no valid counter record, no valid tag of the key        */
       LSF_LOAD_RING_SIGNED = 4 }; /* READY, no valid counter record, a valid tag: it has signed     */

#ifndef LSF_CM_WALK_RECHECK           /* the randomizer walk run a second time, after approval (6.1)     */
#define LSF_CM_WALK_RECHECK 1         /* bit 0x20 of LSF_CM_FLAGS (lsf_dev.h:233-235)                    */
#endif
/* The builds of the tests' harnesses (tests/signer/lsf_cli.c natively and under qemu, unit-tests/engine) define
   LSF_TEST_HARNESS=1. Every other build is a device build; one that is not a TEST build does not compile unless
   every countermeasure is in, the lifetime is the scheme's and the fault injector is out (6.6): a build that
   forgets the marker gets the strict check. */
#ifndef LSF_TEST_HARNESS
#define LSF_TEST_HARNESS 0
#endif
#if !LSF_TEST_MODE && !LSF_TEST_HARNESS                                                                     \
    && (LSF_CM_TOP_TAGS != 1 || LSF_CM_DOUBLE_MIDDLE != 1 || LSF_CM_DOUBLE_BOTTOM != 1 || LSF_CM_DOUBLE_FORS != 1 \
        || LSF_CM_COUNTER_RECHECK != 1 || LSF_CM_WALK_RECHECK != 1 || LSF_LIFETIME != 287700u || LSF_FAULT_HOOK)
#error "a production build has every LSF_CM_* at 1, LSF_LIFETIME at 287,700 and no fault injector"
#endif
#define LSF_CK_APPROVED    0x80u        /* joins the LSF_CK_* of lsf_dev.h:227-231 (0x01 to 0x40)        */
#define LSF_CK_WALK        0x100u       /* the walk run again landed where the first did                 */
#define LSF_CK_COUNTED     0x200u       /* the counter record of this signature was read back            */
#define LSF_APPROVE_TOKEN  0x3CA5C35Au  /* what the caller passes to lsf_dev_sign_approve                */
#define LSF_APPROVED       0x5AC3963Cu  /* the approval word the engine keeps: mixed bits, another value */

/* A budget counts perms, and LSF_WRITE_COST for each page write ("units"). */
#define LSF_WRITE_COST    15u   /* a page write was measured at about 2.5 ms (README.md:140-142)         */
#define LSF_RUN_OVER      14u   /* a run passes its limit by at most this: its largest item is 14, the   */
                                /* 16th FORS tree's last leaf (its hash, its 10 nodes, the FORS key)    */
#define LSF_ATOM_PRE     556u   /* largest whole sub-step before approval: a lower-tree leaf, 5 nodes    */
#define LSF_ATOM_POST    865u   /* after approval: verification and commit at a first use, two writes    */
#define LSF_ATOM_KEYGEN  588u   /* key generation: a leaf, its page's check, the header's, two writes    */
#define LSF_KG_OVER       30u   /* a run of key generation's last unit: a page of tag records, a write   */

/* THE SLICE RULE, the same for lsf_dev_sign_step and lsf_dev_keygen_step. A call runs sub-steps (6.3,
   8.2) and counts what they do in `done` (units). A RUN (walk digests, counters, FORS leaves, the
   nodes, checks and records of key generation's tail) is given the limit
       budget > done ? budget - done : 1          (a saturating subtraction: it cannot wrap)
   and stops at it. A WHOLE sub-step (a one-time key, TOP, VERIFY, a leaf of key generation, the last
   unit's sub-steps 3, 7 and 10) is started only as the first sub-step of the call (nothing done yet in
   the call: done == 0), or if done + its size <= budget, its size being the largest of its kind: a
   lower-tree one-time key with its nodes LSF_ATOM_PRE (556), TOP 551, VERIFY LSF_ATOM_POST (865); in key
   generation a leaf 551, a page's 28th leaf with the page and the header LSF_ATOM_KEYGEN (588), and the
   last unit's sub-steps 3, 7 and 10: 39, 17 and 50 units (8.2). The call ends with LSF_MORE as soon as
   done >= budget or the next whole sub-step does not fit. A budget of 0 is taken as 1. A sub-step that
   answers "more" having changed nothing (a disturbed state) is refused (LSF_ERR_FAULT): no call runs
   for ever. Hence one call does at most
       max(budget + LSF_RUN_OVER, LSF_ATOM_PRE)    units before approval,
       max(budget + LSF_RUN_OVER, LSF_ATOM_POST)   units after approval,
       max(budget + LSF_KG_OVER,  LSF_ATOM_KEYGEN) units in key generation.
   No state of a secrets call is derived again when a run resumes: NOTHING COMPUTED, AND NO PERM COUNT,
   DEPENDS ON THE BUDGETS. The stack is scrubbed (LSF_SCRUB_BYTES) at the end of every call. */

/* Reads the header (format version 4), checks the 74 subtree pages, reads the counter. Loads P, the
   root and the surrogates; never a secret into RAM. A header slot that holds a header of version 1,
   2 or 3 (apps 0.5.0 to 0.7.0: it holds a seed and SK.prf) is zeroed, the page whole; such a store
   has no key. A READY key with no valid counter record is no key: the tags are then scanned (only
   then; at most 1,024 perms) and load_error is LSF_LOAD_RING if no tag of the key is valid,
   LSF_LOAD_RING_SIGNED if one is. An interrupted key generation is reported in key_status
   (LSF_KEY_KEYGEN); nothing resumes by itself. The application reads key_status, load_error, count
   and kg_pages from *d. */
void lsf_dev_init(lsf_dev_t *d);

/* Zeroes all of *d and scrubs the stack. No flash access. For app exit. */
void lsf_dev_wipe(lsf_dev_t *d);

/* Ends any operation: zeroes the signature buffer, the operation state (with the carried SHAKE256
   state of a FORS tree), the approval word, the seed and SK.prf; scrubs the stack; op = LSF_OP_NONE.
   Keeps what lsf_dev_init loaded and what is public: P, the root, the surrogates, key_status,
   kg_pages, count, load_error. Never writes flash. Callable in every state, also when nothing
   runs. A key generation aborted this way can be resumed (its pages are in flash). */
void lsf_dev_abort(lsf_dev_t *d);

/* LSF_OK if `seed` derives the stored P (1 perm); LSF_ERR_SEED if not; LSF_ERR_NO_KEY if there is
   no header (a header of this build: key_status READY or KEYGEN, or a key refused for its subtree or
   its counter, load_error LSF_LOAD_TREE, LSF_LOAD_RING or LSF_LOAD_RING_SIGNED). Keeps nothing of the
   seed. */
int lsf_dev_seed_check(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);

/* LSF_SEED_STORED builds: copies the stored seed (key ready or key generation interrupted) and
   returns true; lsf_dev_init keeps no secret, so the header slot it took is read and checked again
   (3 perms: the same sequence number, the same P). Otherwise false and out zeroed. */
bool lsf_dev_stored_seed(const lsf_dev_t *d, uint8_t out[LSF_SEED_BYTES]);

/* true and pk = P || root if a key is ready. */
bool lsf_dev_public_key(const lsf_dev_t *d, uint8_t pk[LSF_PK_BYTES]);

/* ---- key generation ---- */
/* Starts a new key from `seed`: derives P (1 perm), writes a header "key generation, 0 pages" (one
   flash write: the consent must come BEFORE this call), LSF_MORE. The stored key's counter and tags
   are not touched here (as lsf_dev.c:455-458); the last unit keeps them if they are this key's and
   show that it has signed (as lsf_dev.c:555-573). */
int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
/* Continues an interrupted key generation (key_status == LSF_KEY_KEYGEN), after a restart or after
   lsf_dev_abort: LSF_MORE, or LSF_ERR_SEED if `seed` does not derive the header's P, or
   LSF_ERR_SEQUENCE. No flash write. Its permutation is not counted in perms_total (the statistics stay
   those of the key generation). */
int lsf_dev_keygen_resume(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
/* One slice (the slice rule). LSF_MORE | LSF_OK | < 0. A call with a budget of 16,000 or more that
   starts at a page's first leaf completes that page (15,465 units), and one that starts the last
   unit ends it (at most 15,457 units: the 12,361 perms and 136 writes of 8.2 on an erased store,
   and up to 1,056 checks of records that claim to be the key's): a restart after every such call
   still makes progress. LSF_ERR_STORE, with nothing written after it, if the store shows that the
   key has signed but holds no valid counter record of it (8.2, sub-step 5). On LSF_OK and on an
   error the seed is wiped from RAM; on LSF_ERR_SEQUENCE too (as lsf_dev_sign_step). */
int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget);
/* 0 to 1000: the units done of the 571,160 of a key generation on an erased store (568,025 perms and
   209 writes): the begin, the pages done and the leaves of the page in progress, then the last unit's
   sub-steps, each weighted by its units and by its items done. 1000 when the key is ready; 0 when no
   key generation is in the store. Monotonic within one run (an abort loses the page in progress, or
   the last unit's sub-steps). A function of the engine state only; a disturbed progress number gives
   a value in range, never above 999 before the key is ready. */
uint32_t lsf_dev_keygen_progress(const lsf_dev_t *d);

/* ---- signing ---- */
/* Refuses without a ready key (LSF_ERR_NO_KEY; LSF_ERR_STORE when load_error is LSF_LOAD_RING or
   LSF_LOAD_RING_SIGNED), at the lifetime (LSF_ERR_LIFETIME), or if `seed` does not derive the stored
   P (LSF_ERR_SEED); a refusal changes nothing of an operation in progress (only the step clock
   g_lsf_perms is reset). Otherwise: does what lsf_dev_abort does, keeps the seed in RAM for the
   operation, derives SK.prf and the randomizer base (2 perms in all) and wipes SK.prf, LSF_MORE.
   Nothing is approved. No flash access. The seed and m are read before anything is wiped: they may
   point anywhere, also into *d (the same for lsf_dev_keygen_begin and lsf_dev_keygen_resume). */
int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES], const uint8_t m[LSF_MSG_BYTES]);
/* One slice (the slice rule), or one of:
     LSF_WAIT  everything that may run before approval is done and the signature is not approved.
               Calling again is a no-op (no perm) that returns LSF_WAIT again.
     LSF_OK    verified, every check passed, approved, tag and counter written and read back:
               the signature can be read. The seed and the working values are wiped from RAM.
     < 0       an error: everything of the operation is wiped (as lsf_dev_abort), nothing was
               released; flash was not written, except the case of 6.7 row 4. LSF_ERR_SEQUENCE (no
               signature in progress as op says) wipes whatever an operation left too, unless it is
               a released signature that can be read (the same for lsf_dev_keygen_step). */
int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget);
/* Records the user's approval of m: RAM only, no computation, no flash. LSF_OK if a signature is in
   progress, token == LSF_APPROVE_TOKEN and m equals, byte for byte, the m the begin was given: the
   approval word and LSF_CK_APPROVED are then set. LSF_ERR_SEQUENCE, with nothing changed, if no
   signature is in progress. In every other case (another token, another m) LSF_ERR_FAULT, and the
   operation is wiped as by lsf_dev_abort. Valid at any time between the begin and the end of the
   operation. */
int lsf_dev_sign_approve(lsf_dev_t *d, uint32_t token, const uint8_t m[LSF_MSG_BYTES]);
/* 0 to 1000, monotonic, 1000 only at LSF_OK (op == LSF_OP_SIG_READY and the signature can be read);
   a function of the engine state only: the walk, the FORS leaves, the counter searches, the leaves of
   the lower trees, the walk run again, TOP and VERIFY, each at its expected cost (a walk of 256
   digests, a search of 1,720 counters; 152,724 perms in all). A part that runs longer than expected
   holds its value until it ends; a part that is not run (the middle tree's second build under a tag)
   is passed over. 0 when no signature is in progress. */
uint32_t lsf_dev_sign_progress(const lsf_dev_t *d);
/* The 5,646 bytes if op == LSF_OP_SIG_READY, the approval word is intact, and the check bits, which
   must be consistent with their complement, hold LSF_CK_APPROVED and LSF_CK_COUNTED; else NULL. */
const uint8_t *lsf_dev_signature(const lsf_dev_t *d);

/* Erases the key, the subtree, the counter and the tags. Compiled only in TEST builds and in the
   tests' harnesses (LSF_TEST_HARNESS). */
#if LSF_TEST_MODE || LSF_TEST_HARNESS
void lsf_dev_reset(lsf_dev_t *d);
#endif
```

Layout rules for `lsf_dev_t` (`lsf_dev.h:237-270`), because `tests/emu/unicorn_app.py:35-37` reads it by
offset: `lsf_key_t` keeps its layout (seed 32, P 18, SK.prf 32, root 18: P and the root at offsets 32
and 82); the fields up to `perms_phase[9]` keep their order (the total at 260, the phases at 264); every
new field comes after them or inside `u.s`. After them: the approval word `approved`; `count_n`, the
complement of `count`, set with it (a counter record is made from `count` only if the two agree, 6.6);
key generation's progress, in RAM only: `kg_leaf` (the leaf of the page in progress, or of sub-step 1),
`kg_sub` (the last unit's sub-step), `kg_item` (the item of a run), `kg_flags` (what sub-step 5 found)
and `kg_check` (sub-step 5's count of items read, then its decision word, 8.2). Inside `u.s`: the FORS
secrets state `fs` and its "in progress" flag `fors_on`, the complement of the check bits `checks_n`,
the second walk's count of misses `attempts2`, and `walk2_on` (R_OPEN has derived its base again and
the second walk goes on). `key.seed` is zero outside an operation and `key.prf` is always zero (SK.prf
lives only in a local copy inside its two derivations). `G_dev` grows from 6,992 bytes to **7,244**
with the statistics and 7,204 without (measured natively, `lsf_cli build`; the estimate was 7,240).

### 6.3 Slices

A slice is one call of `lsf_dev_sign_step` or `lsf_dev_keygen_step`. Its length is a number of
perms because an app has no clock (N3 a.2).

**Why 0.7.0's units cannot stay** (N7 2.2 [N7 ran], with the unchanged engine behind a review): no budget
below 2,186 is honoured while FORS runs. The largest units are a FORS tree (2,183 or 2,186 perms, 383
ms), a run of 4,096 counters (719 ms, `lsf_dev.c:768, 797-798`), a lower-tree leaf (551 to 556, 97 to 98
ms) and a page of key generation (15,435, 2.71 s). **Why the cut of the first design cannot stay
either**: it grouped 7 FORS leaves or 7 chains "that share one derivation call"; at 0.7.0 the 1,024
secrets of a FORS tree come from one SHAKE256 call of 136 perms read as a stream, and the 36 chain
starts of a one-time key from one call of 5 (`lsf.h:14-16, 231-253`, `lsf.c:216-290` [read]). A cut inside
either must carry the call's state, which is secret (`lsf.h:246-248`); deriving it again on resume would
cost up to 135 perms and make the perm counts depend on the budgets (N4 3.1).

| phase | sub-step | kind | perms | carried across a slice boundary | change against 0.7.0 |
|---|---|---|---|---|---|
| the begin (in the handler) | SK.prf from the seed, P compared, R0 | | 2 | | the key derivation is new (1 perm); SK.prf is wiped after R0 |
| `GRIND` (randomizer walk) | the w digests | run | 1 each; the landing also reads the tag: 2 | R, `u.s.attempts` (there today); the digest context is rebuilt at no perm | loop bound `min(limit, LSF_GRIND_UNIT)` at `lsf_dev.c:695`; at the landing R is **not** copied into the buffer (`lsf_dev.c:698` goes) and `u.s.R` is wiped |
| `FORS`, `FORS2` | leaves of the current tree | run | a leaf 1 to 12 (its hash, the nodes it completes, a squeeze when a 136-byte block is used up; the first leaf also the absorb); the 16th tree's last leaf also the FORS key (3). A tree 2,183 (2,186) | `u.s.th` (232 bytes, there today) and **`u.s.fs`, the tree's `lsf_secrets_t` (208 bytes, secret)** | `fors_tree` (`lsf_dev.c:618-651`) becomes start / run / end (below) |
| `COUNTER`, `RECHECK` | counters | run | 1 each | `counter`, `counter2`, `x`, `x2` (there today) | limit `min(limit, 4096)` at `lsf_dev.c:768, 797-798` |
| `TREE`, `TREE2` | a one-time key and the 0 to 5 nodes it completes | whole | 551 to 556 | `u.s.th` (there today) | none |
| (`LSF_WAIT` here without approval) | | | | | new |
| `R_OPEN` | SK.prf and R0 derived again (2: a sub-step of its own, so a call can end between it and the first digest; it passes a limit by at most 1), then the w digests of the walk again, in runs; at the landing the comparison with the first walk and R into the buffer | run | 2 + w: 258 expected | the second walk's R (in `u.s.R`, wiped at its landing), its count of misses `attempts2` and `walk2_on` | new |
| `TOP` | the top one-time key, the cached leaf, the path | whole | 551 | | approval tested at its head |
| `VERIFY` | verification (829), tag, gate, the two writes | whole | 832 or 835, and 1 or 2 page writes | | approval tested (6.6) |

The FORS tree, resumable (static functions of `lsf_dev.c`; WP1):

- **start** (when `u.s.fors_on` is 0): the tree's own secrets call, `lsf_fors_secrets(&d->u.s.fs, ...)`
  (1 perm), `lsf_treehash_init`, `fors_on = 1`. Every tree of both computations makes this call from
  the seed: no state is ever copied from one tree or one computation to another (README.md:185-192);
  the fault points keep their places (`fault_absorb_at` before tree 0's call, `fault_secrets_at` before
  its first squeeze, the leaf fault at j = s ^ 1: `lsf_dev.c:627-644`).
- **run** (limit in perms): first a consistency test that costs nothing, of six conditions:
  `th.height == LSF_A`, `th.next < 1024`, `fs.left == (1024 - th.next) * 18`, `fs.pos` where the
  stream stands after `th.next` secrets (`(18 th.next - 1) mod 136 + 1`, 0 at the first), `th.base ==
  c` (this tree) and `th.target` the leaf this tree opens; else `LSF_ERR_FAULT` (a disturbed state
  never reads a wrong secret into a tree). Then leaves from `th.next` on, each as `lsf_dev.c:637-645`
  does today, until the limit is reached or the tree is complete. The node template is rebuilt at
  the start of each run (`lsf_tpl_init`, no perm: `lsf.c:90-94, 110-120`); the leaf's secret and hash
  are wiped before the run returns.
- **end** (the 1,024th leaf): the root is copied, `lsf_secrets_next` has wiped the state with the
  last secret (`lsf.c:286-288`) and the engine wipes it again, `fors_on = 0`, the next tree. After
  the 16th: the FORS key, and in `FORS2` the comparison (`lsf_dev.c:729-739, 751-761`).

`u.s.fs` gives every secret of its tree, also those already read (`lsf.h:246-248`). Until now such a
state never left the stack of one unit; now it sits in `lsf_dev_t` between slices, for up to the
whole review. It is inside the operation union, so `fail()` (`lsf_dev.c:671-675`), `lsf_dev_abort`,
`lsf_dev_wipe`, every error and `LSF_OK` wipe it with the rest. The seed, from which that state is
one perm away, is in RAM for the same time: the exposure is of the same kind, and section 6.4 states
its limit.

**One-time keys stay whole** (decision U14). A key is 551 perms: 96.7 ms at 5,700/s, 98.1 ms at
5,619/s. It fits "about 100 ms" without margin and never fits 50 ms. Cutting it by chains (15 to 17
perms a chain) would carry 552 bytes: a second secret SHAKE256 state (208), the public-key sponge
(340) and an index (N4 3.1). The ticker is 100 ms, so a slice shorter than that only makes the device
wait (7.3); what a slower device than the model costs is slices a little over 100 ms in the tree
phases, which lower the tick rate and nothing else. The cut by chains remains a fallback (U14 b);
its design is in N4 section 3, and it is not built.

The verification stays one sub-step of 146 ms: it runs after approval, behind a progress screen.
Its natural parts are 180, 212, 212 and 225 perms (digest and FORS, then one layer each, N4 1.2), for
the devices that have a watchdog.

What a slice costs besides its perms: the template set-up of a run (about a fifth of a perm
[estimate: the figure measured at 0.5.0, not measured again]) and the stack scrub of 3,072 bytes,
once per call.

### 6.4 The exact held-back cut

**Before approval** the engine computes: at the begin SK.prf and R0; the walk; the 16 FORS trees and
their second computation; for layers 0 and 1 the counter search, its second run, the tree and its
second build (middle tree: only when the top leaf has no tag); the top layer's counter search and
its second run. Then `lsf_dev_sign_step` returns `LSF_WAIT`. At that point the 5,646-byte buffer
holds bytes 18 to 4,673: the 16 FORS openings (3,168 bytes), the complete parts of layers 0 and 1
(742 each) and the top layer's 4-byte counter. It does **not** hold:

- **R** (bytes 0 to 17). The walk's `u.s.R` is wiped at the landing; only `u.s.attempts`, the index
  and the FORS indices stay. R exists nowhere in RAM until `R_OPEN` walks to it again.
- **the top layer's 36 chain values and 18 path nodes** (bytes 4,674 to 5,645: 10 siblings from the
  kept subtree, 8 surrogates; `lsf.h:89-96`).

and the signature has not been verified. **After approval**, in this order: `R_OPEN`, `TOP`, `VERIFY`
with the two flash writes.

**Why R, and not only the top layer as first agreed** (N4 4.2 [N4 ran: 200 signatures of one key, 19
pairs on one top leaf]). The hypertree part of a signature depends on the index only, and the top
layer on the top leaf only: two signatures under one top leaf have bytes 4,670 to 5,645 identical, and
the lower part of one followed by the top part of the other verifies. For a top leaf that has signed,
the host already has the top layer. Holding back only the top layer therefore keeps "no complete
valid signature of an unapproved message" for the first signature under each top leaf: 1,024 of a
key's 287,700 signatures, 0.36% (README.md:123-125). What depends on the message and on the secret key
is R (R0 is a hash of SK.prf and the message) and the 16 FORS secret values.

| what is held back besides the verification and the commit | perms after approval when the review outlasted the computation | covers |
|---|---|---|
| the top layer only (first agreed) | 1,383 (1,386 at a first use) | 0.36% of a key's signatures |
| the top layer and the 16 FORS secret values (the first design's choice) | 1,383 + 1,093 expected, at most + 2,176: secret s of a tree is reached after 1 + floor((18 s + 17) / 136) perms of its call (N4 4.1), not after 1 as at 0.5.0 | every signature |
| **the top layer and R (this design)** | **1,641 expected (1,644)**: 258 for the walk run again, 551, 832 (835). With R only derived again and not walked to: 1,385 (1,388) | every signature; and the walk run again closes the walk gap |
| the top layer, R and the 16 FORS secret values (option (d) of U4) | 2,734 expected (2,737): the row above and 1,093 | every signature; and no FORS secret value is in the buffer before approval |

Without R the buffer is not a signature of anything: a verifier needs an R whose digest gives the
same 16 FORS indices and the same index, 188 bits fixed by a 144-bit value, so in practice the one R;
finding it without SK.prf is a search over R, 144 bits [inference; the security review reached the
same count, N6]. Decision U4; the other rows remain possible with the same interface.

**What the buffer does hold before approval** (N6). The 16 FORS secret values of the unapproved
message are in it (the first 18 bytes of each opening, at bytes 18 + 198 c), with their paths and
the two lower layers. That is not a signature and cannot be completed without R. But it is a FORS
opening that the lifetime counter has not counted: if the pre-approval buffer leaked, by a way
that left the rest of RAM alone, the leak would weigh on the key like one more signed message.
With the credit of 7.7 at most two such openings are computed between two released signatures,
so even if every one of them leaked, the key's FORS trees would have been opened for at most
three times the messages the counter shows; what that would cost is estimated in 8.5. Holding
the FORS values back as well (the last row of the table) removes the question for 1,093 more
perms after approval. It is not the default: nothing leaves the device before approval, and a
leak of RAM that spares the seed is not a case this design otherwise distinguishes.

Limit to state plainly: the property is about what the device has computed and holds, not about
what it could compute. The seed is in RAM during the whole operation, and with it everything; a
full disclosure of RAM is outside what this protects.

**Costs after the change** (arithmetic from N4 1.2; `tests/signer/costs.py` must confirm): every
signature gains the key derivation at the begin (1), the second derivation (2) and the walk again
(256 expected): expected **135,066** under a top leaf that has signed, **152,732** at a first use; 77,057
without the countermeasures (the second walk is one of them; 77,056.5 as `costs.py` prints it). Before approval 133,425 (151,088);
after approval, when the review outlasted the computation, **1,641 perms expected** (first use 1,644),
about 0.29 s, and 1 or 2 page writes; a walk of w digests makes it w + 1,385 (w + 1,388 at a first
use), which is `u.s.attempts` + 1,386 (1,389). N7 measured the same shape without the second walk,
the unchanged engine held at `LSF_PH_TOP`: one slice of 1,383 or 1,386
perms and the answer 0.24 s after the double press. The expected totals hard-coded in README.md:89-94,
`tests/emu/unicorn_app.py:31-32` and `host/bench.py:54-55` change accordingly (the per-phase constants
of `tests/emu/speculos_faults.py:54` do not), and the byte "every countermeasure" becomes `0x3F`
(`tests/emu/speculos_app.py:44`, `host/bench.py:56`). In the statistics of TEST builds the new perms
are counted in the walk's column, so the nine columns keep their order and the walk's column becomes
2 w + 5 (today w + 2, `tests/signer/check.py:186-199`).

### 6.5 State diagram

One list of states serves the host's view (4.3), this section and the pump (7.2): `op_state_e` of
`src/op/op.h`. "Abort" is not a state: it is `op_wipe()`, which every state can take (6.7).
`OP_RECEIVING` is derived, not stored: `op_state()` reports it while the stored state is `OP_IDLE`
and a SIGN_TX reception is in progress (`rx_active`), so that the state and the reception cannot
disagree and rule 2 of 4.4 needs no transition.

| state | on screen | answer owed | engine underneath | on a tick | left by |
|---|---|---|---|---|---|
| `OP_IDLE` | home; or a status screen that returns to it; or the blind-signing choice of 9.5 | no | no operation | nothing | a command |
| `OP_RECEIVING` | home | no | untouched | nothing | the last chunk (parse, m, begin: a review state, or a status word and `OP_IDLE`); any other command (rule 2 of 4.4) |
| `OP_COMPUTING` | the review | yes | `op = SIGN`, steps return `LSF_MORE`; the seed is in RAM | one slice, review budget | `LSF_WAIT`: `OP_PREPARED`. An engine error: `OP_FAILED_LATCHED`. Lock: `OP_DEFERRED`. The user's choice |
| `OP_PREPARED` | the review | yes | `op = SIGN`, at `LSF_WAIT`; the seed is in RAM | nothing | lock: `OP_DEFERRED`. The user's choice |
| `OP_DEFERRED` | the review | yes | no operation, no secret in RAM (7.7) | nothing | the user's choice |
| `OP_FAILED_LATCHED` | the review, the public key or the consent, unchanged | yes | no operation (wiped); a status word is kept | nothing | the user's choice: approve gives the kept status word and a failure screen, reject gives `0x6985` |
| `OP_APPROVED` | "Signing" | yes | none yet, or `op = SIGN` not yet approved | when unlocked: the begin if the engine holds no signature, `lsf_dev_sign_approve`, then `OP_FINISHING` and its slice in the same turn | an error: its status word, `OP_IDLE` |
| `OP_FINISHING` | "Signing n%" | yes | approved; steps return `LSF_MORE` | one slice, finish budget | `LSF_OK`: the answer `0x9000`, `OP_RELEASING`. An error: its status word, `OP_IDLE`. Lock: `OP_APPROVED` |
| `OP_RELEASING` | "Transaction signed", then home | no | `op = SIG_READY` | nothing | a command that starts an operation or a reception (the signature is wiped first, rule 5 of 4.4); exit |
| `OP_PUBKEY_REVIEW` | the public key | yes | no operation (a released signature was wiped when the review started) | nothing | the user's choice |
| `OP_KEYGEN_CONSENT` | the consent | yes | no operation | nothing | the user's choice |
| `OP_KEYGEN_RUNNING` | "Generating key n%" | yes | `op = KEYGEN`, or none before the first slice and after a lock | when unlocked: the begin or the resume if the engine holds no key generation, then one slice | `LSF_OK`: the answer, `OP_IDLE`. An error: its status word, `OP_IDLE` |

```
                  last chunk parsed, begin OK
 OP_IDLE / OP_RECEIVING ---------------------------> OP_COMPUTING ----LSF_WAIT----> OP_PREPARED
        |                                               |      \                         |
        | begin OK, but no credit                engine |       \ lock                   | lock
        | or LSF_PRECOMPUTE=0 (7.7)               error |        v                       v
        +-----------------------------------------------|----> OP_DEFERRED <-------------+
                                                        v
                                                 OP_FAILED_LATCHED

 in each of these four review states:   reject  --> wipe, 0x6985 --> OP_IDLE
                                        approve --> OP_APPROVED   (from OP_FAILED_LATCHED: the kept status word --> OP_IDLE)

 OP_APPROVED --unlocked: begin if needed, approve--> OP_FINISHING --LSF_OK, answer 0x9000--> OP_RELEASING --> OP_IDLE
      ^                                                   |                                  (next operation, or exit)
      +------------- lock: the engine is wiped -----------+       an error in either: its status word --> OP_IDLE
```

The public-key and key-generation states are in the table; their flows are 5.4 and 8.2.

**Abort from every state.** `op_wipe()` is reached from every state that holds something: by the
user's rejection (the four review states, the public key, the consent), by an error of the engine
(latched during a review, at once behind a progress screen), by an unexpected packet behind a
progress screen (7.5), and by `app_exit()`. A lock, and an unexpected packet while a choice is on
screen, wipe the engine but keep the request (`OP_DEFERRED`, `OP_APPROVED`, `OP_FAILED_LATCHED`).
Section 6.7 lists each trigger and its outcome.

### 6.6 Checks, release gate, order of flash writes

During the computation, as in 0.7.0 (`lsf_dev.c:755-759, 797-804, 877-880`): each second computation
that agrees sets its bit (`LSF_CK_FORS`, `LSF_CK_BOTTOM`, `LSF_CK_MIDDLE`, `LSF_CK_COUNTER0` shifted
by the layer). New: the bits are kept twice, `checks` and its complement `checks_n`, set together by
one helper; a gate first requires `checks ^ checks_n == 0xFFFFFFFF`. Reason: the bits now sit in RAM
for the whole review instead of milliseconds (N4 4.4).

The approval is two values set only by `lsf_dev_sign_approve()`: the word `approved` =
`LSF_APPROVED` and the check bit `LSF_CK_APPROVED`.

In this order (any failure wipes everything and writes nothing):

| # | where | test |
|---|---|---|
| 0 | `lsf_dev_sign_approve(d, token, m)`, at any time after the begin | `token == LSF_APPROVE_TOKEN` and `m` equal to the operation's `u.s.m`, all 36 bytes; then the approval word and `LSF_CK_APPROVED` are set. The word is made from the token, `token ^ (LSF_APPROVE_TOKEN ^ LSF_APPROVED)`, which is `LSF_APPROVED` for the right token: were the test skipped, another token would leave another word. Otherwise `LSF_ERR_FAULT` and the operation is wiped |
| 1 | head of `R_OPEN`, at each of its runs | `approved == LSF_APPROVED`, else return `LSF_WAIT`; but a word that is not intact while the approval bit is set in either encoding, or once the second walk has begun (`walk2_on`), is a disturbed one: `LSF_ERR_FAULT`. The layer is the top one; the check bits are consistent, and every bit of the pre-approval set is there: FORS, BOTTOM, COUNTER0 to 2, and MIDDLE if the tag read at the end of the walk was empty |
| 2 | `R_OPEN` | SK.prf derived again from the seed; the P of that derivation equals the stored P, else `LSF_ERR_FAULT`; R0 again; SK.prf wiped. Then the walk again, at most `u.s.attempts` + 1 digests: it must land exactly at the digest of number `u.s.attempts` + 1 (the same w), with the index and the 16 FORS indices of the first walk, else `LSF_ERR_FAULT`. Then `LSF_CK_WALK`, R into the buffer, `u.s.R` wiped. (With `LSF_CM_WALK_RECHECK=0`, tests only: R = R0 + `u.s.attempts`, big-endian, modulo 2^144, as `lsf_rand_next`, `lsf.c:502-509`) |
| 3 | head of `TOP` | approval word again; the bounds of today (`lsf_dev.c:889-891`); the early stop of today if the RAM copy of the tag disagrees (`lsf_dev.c:895-898`) |
| 4 | `TOP` | the top one-time key equals the cached leaf (`lsf_dev.c:900-905`): sets `LSF_CK_TOP_LEAF` |
| 5 | head of `VERIFY` | approval word again |
| 6 | `VERIFY` | `lsf_verify_top` of the finished signature under (P, root) (`lsf_dev.c:927-929`). An R that is not the one the signature was built for fails here too: its digest gives other indices |
| 7 | | `count` consistent with its complement `count_n` (it sits in RAM for the whole session; the counter record is made from it), then `count < LSF_LIFETIME` (`lsf_dev.c:930-932`) |
| 8 | | the tag record read from flash now (`lsf_dev.c:940-943`); damaged: `LSF_ERR_STORE` |
| 9 | | tag valid: the verifier's top message and the signature's top counter equal the tag (`lsf_dev.c:944-947`). Tag empty: `LSF_CK_MIDDLE` joins the required bits (`:949`) |
| 10 | **the release gate** | `checks` consistent with `checks_n`, `(checks & need) == need` with `need` = the bits of 0.7.0 (`lsf_dev.c:678-680, 951-953`), `LSF_CK_WALK` **and `LSF_CK_APPROVED`**, and `approved == LSF_APPROVED`. (The word's test here cannot be told from those of rows 11 and 12: a word lost after row 5 is refused by them with the same outcome. Its mutant is the gate without the approval *bit*, `slices.py`, "gate") |
| 11 | first flash write | tag empty: approval word tested again, then the tag written and read back (`tag_write`, `lsf_dev.c:956-958`) |
| 12 | second flash write | approval word tested again, `count` against `count_n` again, then the counter record `count + 1` written and read back (`ring_write`, `lsf_dev.c:970-972`). **The read-back that agrees sets `LSF_CK_COUNTED`**, inside the function that compares it; `count++` (with `count_n`). `ring_write` is the signature's only: the record is built and written by `ring_put`, which has no check bit and which key generation's record of 0 also uses |
| 13 | | `LSF_CK_COUNTED` is set and the check bits are consistent, else `LSF_ERR_FAULT`. The seed and the working values wiped (the approval word and the check bits stay for row 14); `op = LSF_OP_SIG_READY`; `LSF_OK` |
| 14 | reading | `lsf_dev_signature()` returns the buffer only if `op == LSF_OP_SIG_READY`, `approved == LSF_APPROVED`, and the check bits, consistent with their complement, hold `LSF_CK_APPROVED` and `LSF_CK_COUNTED` |

So a signature is released only with the user's approval **and** every fault check, and one
skipped branch or one flipped bit is not enough to pass: the approval is tested at seven places
(rows 1, 3, 5, 10, 11, 12 and 14), it is held in two encodings, and it enters the engine only as a
32-bit constant together with the message (row 0).

**Where that guarantee starts.** The SDK hands the user's choice to the app as a `bool`
(`nbgl_choiceCallback_t`, `SDK lib_nbgl/include/nbgl_use_case.h:143` [read]). The app's callback tests
it twice and stores one of two constant words whose every bit differs (7.2); the pump passes the
stored word itself to `lsf_dev_sign_approve` as the token, with the m it displayed. So from the
stored word on, neither a skipped branch nor a wrong case taken in the pump's dispatch approves a
signature the user rejected: a rejection's word is not the token. A fault on the `bool` itself,
inside the SDK or the OS, is outside what the app can check. The first design carried the choice as
a `bool` and a small enumeration up to the engine (N6).

**Every release is counted.** Rows 13 and 14 need the bit that only the counter's read-back sets.
At 0.7.0 a skipped call of `ring_write` together with its branch gave `LSF_OK` and a readable
signature with the counter one short (`lsf_dev.c:970-974`; N6).

This remains protection against one transient fault, as in 0.7.0 (README.md:253-284); it is not a
hardened implementation.

The order of the two writes and of their read-backs is that of 0.7.0, and both stay after the
verification and the gate (N4 1.4 [N4 ran: first use, the tag at perm 148,800 of 148,803, then the
counter]). `tests/signer/faults.py` numbers them (write 1 the tag, write 2 the counter, lines 327-357)
and stays valid.

On top of the engine, the application releases nothing while the device is locked (section 7.4).

**Countermeasures kept, unchanged in what they compute**: verification before release; the cached
leaf comparison; the top-layer tags with their fail-closed records; the middle tree built twice at
a first use; the bottom tree and the FORS key computed twice, from secrets derived again; the counter
searches run twice; at key generation the surrogates and the root computed twice, and the counter
and tags of a key that has signed kept. **Added**: the randomizer walk run twice (item 3 of 6.1), the
counter record of 0 (item 5), the counted release (item 6). A production build refuses to compile
(`#error`, `lsf_dev.h`, 6.2) unless every `LSF_CM_*` is 1, `LSF_LIFETIME` is 287,700 (`lsf.h:53-55`) and
the fault injector is out; only TEST builds and the tests' harnesses may change them (N4 9.1). The
engine cannot tell a device build from a native test by an SDK include, so the harnesses carry the marker
`LSF_TEST_HARNESS=1` (`tests/signer/run.sh`, `mutants.py`, `unit-tests/engine`) and every build without
it is a device build: one that forgets the marker gets the strict check. `run.sh` compiles `lsf_dev.c`
without the marker with each countermeasure off, `LSF_LIFETIME=3` and the injector (each must fail by
that `#error`) and with its defaults (it must compile, without `lsf_dev_reset`).

### 6.7 Abort, power cuts, and the tag and counter

Nothing is written to flash before the release gate (rows 11 and 12 are the only writes of a
signature, as in 0.7.0). Hence:

| # | event | flash afterwards | released | then |
|---|---|---|---|---|
| 1 | Reject, at any page, in any of the four review states | unchanged | nothing; answer `0x6985` | the same message signs again with the same bytes; the top leaf's tag stays as it was (empty stays empty); the counter does not move (N7 2.1 [N7 ran]: 2 → 2, 3 → 3) |
| 2 | error before approval (a second computation disagrees, a damaged tag found at the end of the walk, 2^24 attempts) | unchanged | nothing | the engine wipes at once; the application reports it only when the user chooses (section 7.6) |
| 3 | error after approval, before the tag write (the approval's token or message, the walk run again, verification, cached leaf, tag comparison, gate, lifetime) | unchanged | nothing; `0xB003`, `0xB002` or `0xB001` | as row 1 |
| 4 | the counter write fails its read-back after a tag was written | the tag stays; it holds a value that passed every check | nothing; `0xB002` | the message signs later under that tag |
| 5 | power cut during the review, or after approval before the tag write | unchanged | nothing | as row 1 |
| 6 | power cut after the tag write, before the counter write | tag present, counter unchanged | nothing | as row 4 (tested today by `LSF_FP_CUT_AFTER_TAG`, `lsf_dev.c:959-961`, in `tests/signer/faults.py` and in `tests/emu/speculos_faults.py`) |
| 7 | power cut inside the tag page write | up to 16 records of that page may fail their check | nothing | those top leaves refuse for good (`0xB002`): availability, not security (README.md:274-278) |
| 8 | power cut inside the counter write | the previous record counts | nothing | the message signs again |
| 9 | power cut or disconnect after the counter write, before the host has read all 24 chunks | counter advanced | lost with RAM | signing again gives the same bytes and uses one more of the 287,700 |
| 10 | a packet reaches the application while it owes an answer (not expected: 7.5) | unchanged | nothing | the engine is wiped at once. With a choice on screen the failure is latched (`0xB005`) and the screen stays until the user chooses; behind a progress screen the operation ends at once with `0xB005`. Never back to home by the host's doing |
| 11 | the device locks (7.4) | unchanged | nothing | the engine is wiped; the request is kept. A signature is computed again from its begin after the approval; a key generation resumes from its last page once the device is unlocked |
| 12 | exit through `app_exit()`: Quit from home, an I/O error, an exception, which the SDK's `standalone_app_main` catches before it calls `app_exit()` (`SDK lib_standard_app/main.c:68-102` [read]) | unchanged | nothing more | `app_exit()` is ours (the SDK's is weak, `main.c:40`; ours is `NORETURN`, as `main_std_app.h:8` declares): `lsf_dev_wipe()` and the application context zeroed, then `os_sched_exit(-1)` (0.7.0 exits without wiping, `main.c:149-151, 448-451`) |
| 13 | the app ends without `app_exit()`: the stack canary (`os_sched_exit(37)`, `SDK src/stack_protector.c:9-12`), a `LEDGER_ASSERT` (`SDK src/ledger_assert.c:109-112`), or a host's `B0 A7 00 00`, which the SDK answers itself and follows with `os_sched_exit(-1)` (`os_io_legacy.c:426-453`, `SDK io/src/os_io_default_apdu.c:293-299` [read]) | unchanged | nothing more | RAM is not wiped by us. The host's exit command is refused with `0x6901` while an answer is owed (that refusal comes first, `os_io_legacy.c:400-411`), and outside a pending operation no secret is in RAM (a released signature is public): that path skips nothing that matters. The canary and an assertion can fire with the seed in RAM; whether the OS clears an app's RAM at exit is question L13 |

**What is wiped when.**

| moment | wiped |
|---|---|
| Reject, any error, rows 10 and 11 | engine: the signature buffer, the operation state (m, R, digits, roots, the tag copy, check bits, the tree-hash state, **the carried SHAKE256 state of a FORS tree**), the approval word, the seed and SK.prf, 3 KB of stack. Application, except at row 11, where the request is kept: the received bytes, the parsed transaction, the display strings, m, the choice word |
| the landing of each walk (before approval, and in `R_OPEN`) | `u.s.R` |
| the end of each derivation of R0 (the begin, `R_OPEN`) | SK.prf |
| the end of each FORS tree | its SHAKE256 state |
| the start of an operation that may not compute before approval (7.7) | the engine, right after the begin has checked the request |
| `LSF_OK` | at once: the seed and the working values of the operation. The signature, the approval word and the check bits stay until the signature is discarded |
| `LSF_ERR_SEQUENCE` from a step (no operation of its kind as `op` and `key_status` say: a wrong call, or a disturbed `op`) | as an error: everything an operation left in RAM, its seed among it, unless it is a released signature that can be read |
| next SIGN_TX first chunk, SIGN_HASH, GENERATE_KEY, GET_PUBLIC_KEY with P1 = 1, or exit | the released signature |
| end or abort of key generation, `lsf_dev_keygen_begin` | the seed, the page buffer, the progress words; the begin also wipes a signature in progress, with the carried state of its FORS tree (which lies beyond the page buffer) |
| the handler or pump turn that obtained the seed | its local copy and the SLIP-21 node, with `explicit_bzero`, before it returns |

### 6.8 Header format version 4

Version 2 was app 0.6.0's and version 3 is 0.7.0's (`lsf_dev.c:84-122`). Version 4 keeps version 3's
272 bytes and offsets, so the store's tests keep their offsets (`tests/signer/check.py:32-33`):

```
0 magic "LSF1" | 4 version 4 | 5 mode | 6 status | 7 0 | 8 seq | 12 kg_pages | 16 scheme word 0x898685D6
| 20 seed (32) | 52 P (18) | 70 zero (32) | 102 root (18) | 120 surrogates (8 x 18) | 264 check (8) | 272
```

- Mode byte: `'T'` (TEST), `'D'` (a device-generated seed kept in flash) or `'S'` (SLIP-21): the
  `MODE_BYTE` of 6.2, which follows from `LSF_TEST_MODE` and `LSF_SEED_STORED` (0.7.0 knows `'T'` and
  `'D'` only, `lsf_dev.c:123`). A build loads only headers of its own mode, as today (`:167-169`).
- The seed field is the seed when `LSF_SEED_STORED=1` and zero otherwise. **The field at 70, SK.prf
  until 0.7.0, is always zero**: SK.prf is derived from the seed when needed (1 perm).
- P, the root and the 8 surrogates stay: they are public (the surrogates are the last 144 bytes of
  every signature, `lsf_dev.c:910`).
- The static assertion of `lsf_dev.c:119-122` is kept with `HDR_VERSION == 4u`: the version stands
  for the scheme revision and every parameter, and now also for "a ready key has a counter record".
- What changes meaning with the version: a READY header promises a counter record. That is why an
  unused key of 0.7.0 (no record) must not be loaded as it is.
- The newer of the two slots is the one whose sequence number is ahead of the other's modulo 2^32 (the
  difference is in 1 to 2^31 - 1): the number wraps after 2^32 header writes, and a READY header written
  with the number 0 after one of 0xFFFFFFFF is the newer (`slices.py` tests it from a header numbered
  0xFFFFFFFE). 0.7.0 compared the numbers as integers.

### 6.9 Statistics and test hooks

`perms_total`, `perms_phase[]` (`lsf_dev.h:247-248`) and their updates exist only with `LSF_STATS=1`
(`tests/signer/run.sh` passes `-DLSF_STATS=1`; the app's TEST builds get it from `LSF_TEST_MODE`).
`g_lsf_perms` stays in every build, unexposed: it is the step loop's clock (`lsf_dev.c:990, 1002`).
`LSF_SLICE` (60,000, `lsf_dev.h:179`) remains as the step of the TEST build's commands only; `LSF_UNIT_MAX`
and its assertion (`lsf_dev.h:180-181`) go, replaced by the constants of 6.2 with assertions of their own
(removed in WP1's fourth step; `main.c` still names it, and does not build anyway until WP3).
`LSF_GRIND_UNIT` (`lsf_dev.h:182-189`) stays as the cap of one run of the walk, with its test option.

The fault injector (`LSF_FAULT_HOOK`) keeps its 34 points (numbers 1 to 34) at the same logical places
(`lsf_dev.h:135-168`: wrong leaves, skipped counters, the stop after a tag write, the top path, the
squeeze and the absorb of each kind of secrets call, second computations left out, the walk); the
counters of `lsf.c:226-230, 280-284` count calls, not slices, so a cut tree changes nothing. Changes:
point 34 (`LSF_FP_WALK`, the base of the first walk disturbed) is now refused; seven new points must
be refused too (41 in all): 35 `LSF_FP_WALK_MISS` (the first walk's landing is skipped once, so that
it lands at the next kept randomizer: a signature that verifies), 36 `LSF_FP_WALK2` (the base of the
second walk disturbed), 37 `LSF_FP_SKIP_WALK2` (the walk is not run again: the gate must refuse), 38
`LSF_FP_SKIP_COUNT` (the counter write and its branch are skipped: row 13 of 6.6 must refuse, the
counter unchanged), and three that clear the approval word inside the last sub-step, where no test
that acts between two steps can reach (N6): 39 `LSF_FP_UNAPPROVE_VERIFY` (after the test of row 5:
the gate must refuse, nothing written), 40 `LSF_FP_UNAPPROVE_GATE` (after the gate: row 11 at a first
use, row 12 otherwise, must refuse before its write), 41 `LSF_FP_UNAPPROVE_TAG` (after the tag write:
row 12 must refuse; the tag stays, as in row 4 of 6.7). Point 41 sits after the tag block whether or not
a tag was written, so that it exists at a later use too (there it has point 40's effect). With every
`LSF_CM_*` off, point 35 is released, as the other faults of that variant are; point 36 is still refused
(R is derived again and the verification is not an option), and point 37 does nothing in that build (no
second walk to skip); points 38 to 41 are refused in every variant (the approval and the counted release
are not options). The two blocks that arm points 15 to 18 and 24 to 27 in `TREE` and `TREE2` are compiled
only with the injector (`#if LSF_FAULT_HOOK`), so that the default build's object is the one of the
sources without any use of the injector (the SDK's clang otherwise kept an empty block that changed one
`ldrd` into two `ldr`).

### 6.10 The two fallback switches

- **Compute only after approval**: `LSF_PRECOMPUTE=0` (application level, section 7.7). Built and tested.
- **Keccak through the OS**: not built. The boundary is the hash layer of `lsf.c`: the templates
  (`lsf_tpl_init`, `tpl_run` under `lsf_th1`, `lsf_th2`, the encodings and the digest), `lsf_chain`,
  `lsf_sponge_*`, the secrets stream (`xof_begin`, `xof_read`, `lsf.c:216-253`) and `lsf_digest_init`;
  everything above it is scheme code. It cannot sit behind `keccak.h`, as N1 suggested: the OS has no
  bare permutation [inference from `SDK lib_cxng/include/lcx_sha3.h`], and the secrets stream would
  need an incremental SHAKE256 output from the OS [not checked in the SDK]. Modelled cost about 200 s
  a signature (N1 3.2).

---

## 7. The scheduler

### 7.1 Mechanism: one slice per ticker event, run from the app's own loop (N3 M4)

Demonstrated twice under Speculos 0.27.4:

- N3 section h [N3 ran], with synthetic work: with 100 ms slices the app computed 92 to 100% of the
  time, a screen change came 44 to 57 ms (median) after a button release, a second APDU got `0x6901`,
  and with the ticker paused 7 ticks gave exactly 7 slices.
- N7 [N7 ran], with **the unchanged 0.7.0 engine** behind `nbgl_useCaseReview`: in all 12 approved runs
  (first use and later uses; approval at once, after 10 s, after 30 s; budgets 300 to 2,500) the
  signature equals the vector byte for byte; a second APDU during the review, during the finish and
  during key generation got `0x6901` in every case; a rejection answered `0x6985` and the counter did
  not move; held at the top layer, the engine stopped after exactly the slices the model predicts (87,
  or 103 at a first use, at budget 600) and finished in one slice after approval.

Real functions: the SDK's `io_event` calls the weak `app_ticker_event_callback()` on every ticker
event (`SDK lib_standard_app/io.c:59-60, 74-77` [read]); `io_legacy_apdu_rx(1)` takes exactly one
packet and sends button and ticker events to `io_event` (`SDK io_legacy/src/os_io_legacy.c:356-385`
[read]); `io_recv_command()` is the only place that starts the I/O (`io.c:95-103` [read]).

```c
/* src/app_main.c */
static volatile bool G_tick;
void app_ticker_event_callback(void) { G_tick = true; }       /* nothing else */

void app_main(void) {
    command_t cmd;
    keccak_setup();
    op_init();                          /* no operation; the credit of 7.7 */
    lsf_dev_init(&G_dev);
    key_state_refresh();                /* section 8.4: seed_get, lsf_dev_seed_check, wipe */
    io_init();
    ui_menu_main();
    for (;;) {
        if (!op_busy()) {                                       /* no answer owed */
            int len = io_recv_command();
            if (len < 0) { app_exit(); }
            if (rx_kind() == RX_EVENT) { continue; }            /* see 7.5 */
            if (rx_kind() != RX_APDU) { rx_reset(); io_send_sw(SWO_COMMAND_NOT_ACCEPTED); continue; }
            if (!apdu_parser(&cmd, G_io_apdu_buffer, len)) { rx_reset(); io_send_sw(SWO_WRONG_DATA_LENGTH); continue; }
            if (apdu_dispatcher(&cmd) < 0) { app_exit(); }
            G_tick = false;                                     /* a tick seen while idle is not a slice */
            continue;
        }
        if (io_legacy_apdu_rx(1) > 0 && rx_kind() != RX_EVENT) { /* one event; see 7.5 */
            op_unexpected_packet();
            continue;
        }
        if (G_tick || op_choice_pending()) {
            G_tick = false;
            op_pump();                                          /* at most one slice */
        }
    }
}
```

As built, against the first version of this loop: `op_init()` takes the place of `store_init()` (the
settings are read from NVM when they are needed and never kept in RAM, so there is nothing to
initialise; the credit of 7.7 must be 2 at start); `G_tick` is cleared after a dispatched command,
so that a tick seen while idle is not the first slice of the operation that command started (N ticks
give exactly N slices); the two `rx_reset()` apply rule 2 of 4.4 to what the dispatcher never sees;
every `io_send_*` that returns a negative value ends in `app_exit()`; a TEST build calls `op_tick()`
for each tick seen while an answer is owed (the statistics of 4.5).

Rules:

- **NBGL callbacks only record the choice and change the screen** (`op_user_choice(word)`, then
  `nbgl_useCaseSpinner` on approval). No signing work, no flash write, no answer and no change of
  state inside a callback. The only flash write in a callback is the settings toggle, as in the
  boilerplate (`BP src/ui/menu_nbgl.c:97-131`), which cannot be reached while an operation is pending.
- `op_pump()` runs in the main loop, outside every callback: this is where slices, the answer and
  the status screens happen. A choice is served at once (`op_choice_pending()`), not at the next
  tick, as N7's variant did.
- Every operation with a deferred answer uses this loop: SIGN_TX, SIGN_HASH, GENERATE_KEY and
  GET_PUBLIC_KEY with P1 = 1. There is one pending operation at most.
- `app_exit()` is the app's own (6.7 row 12): it wipes (`op_wipe`, `lsf_dev_wipe`, the application
  context), then calls `os_sched_exit(-1)`; it does not return. It keeps the SDK's weak version's
  `#ifndef USE_OS_IO_STACK os_io_stop()` before the exit, which compiles to nothing in this build.

### 7.2 `op` module (contract; WP3)

```c
/* src/op/op.h */
typedef enum { OP_IDLE = 0, OP_RECEIVING, OP_COMPUTING, OP_PREPARED, OP_DEFERRED, OP_FAILED_LATCHED,
               OP_APPROVED, OP_FINISHING, OP_RELEASING,
               OP_PUBKEY_REVIEW, OP_KEYGEN_CONSENT, OP_KEYGEN_RUNNING } op_state_e;      /* section 6.5 */
typedef enum { REQ_NONE = 0, REQ_SIGN_TX, REQ_SIGN_HASH, REQ_PUBKEY, REQ_KEYGEN } op_req_e;
typedef enum { KG_NEW = 0, KG_RESUME, KG_REPLACE_STORED, KG_DESTROY } keygen_kind_e;     /* section 8.2 */

/* The user's choice, as the callbacks store it: two constants whose every bit differs. */
#define OP_CHOICE_NONE     0u
#define OP_CHOICE_APPROVE  LSF_APPROVE_TOKEN            /* 0x3CA5C35A */
#define OP_CHOICE_REJECT   (~LSF_APPROVE_TOKEN)         /* 0xC35A3CA5 */
/* Signing operations that may compute before approval between two released signatures (7.7). */
#define OP_PRECOMPUTE_CREDIT 2u

bool op_busy(void);                 /* an answer is owed: every state but OP_IDLE, OP_RECEIVING, OP_RELEASING */
bool op_choice_pending(void);       /* the choice word is not OP_CHOICE_NONE and the pump has not taken it */
/* Starts a signature of m. Wipes a released signature. seed_get(), lsf_dev_sign_begin(), the local
   seed wiped. On an error sends its status word (4.2) and returns it; the state is OP_IDLE. On
   success no answer is sent and SWO_SUCCESS is returned; the state is OP_COMPUTING if this
   operation may compute before approval (LSF_PRECOMPUTE is 1 and the credit is not 0: the credit
   then loses 1), else lsf_dev_abort() is called and the state is OP_DEFERRED (7.7). */
uint16_t op_sign_start(op_req_e req, const uint8_t m[LSF_MSG_BYTES]);
void op_pubkey_start(void);                 /* wipes a released signature; OP_PUBKEY_REVIEW        */
void op_keygen_start(keygen_kind_e kind);   /* wipes a released signature; OP_KEYGEN_CONSENT       */
void op_user_choice(uint32_t choice);       /* from NBGL callbacks: stores the word, nothing else  */
void op_pump(void);                         /* from app_main only                                  */
void op_unexpected_packet(void);            /* section 7.5                                         */
void op_wipe(void);                         /* lsf_dev_abort + application context + the choice word; no I/O; OP_IDLE */
/* As built, also: */
void       op_init(void);                   /* at start: no operation, the credit of 7.7 at 2      */
op_state_e op_state(void);                  /* the state; OP_RECEIVING is derived (6.5)            */
extern op_ctx_t G_op;                       /* state, request, keygen kind, progress bucket, the latched status
                                               word, the choice word, the credit, m and its complement */
/* TEST builds: op_sched_stats(), op_set_slices(review, finish), op_tick() (4.5). */
```

As built, five points where the module does more than the lines above say, each a check added and
none removed:

- **`op_user_choice` stores a word only while a choice is on screen and none is stored**; a second
  word can only turn the stored one into a rejection. Behind a spinner the word is the engine's
  token and must not be overwritten.
- **`op_sign_start` looks at the key state first** (`key_state_get()`, 8.4): `0xB007` for the states
  0, 1, 3 and 4, `0xB00C` for 5, `0xB002` for 6 and 7; then `seed_get()`; then the begin. Without
  the first step a build that keeps its seed would answer `0xB00C` without a key, where 4.2 wants
  `0xB007`.
- **m is kept with its complement** (`G_op.m`, `G_op.m_n`), and the two must agree before the engine
  is begun again or told of the approval, else `0xB003`. In `OP_DEFERRED` the engine holds no copy
  of m, so its own comparison at the approval is of the stored m with itself: one disturbed bit of
  `G_op.m` during the review would otherwise be signed (and returned as the m of the answer).
- **A release needs a signature that can be read**: after `LSF_OK`, `lsf_dev_signature()` must not be
  `NULL`, else `0xB003` and no `OP_RELEASING`.
- "The engine holds no signature in progress" is `G_dev.op != LSF_OP_SIGN`, a public field of the
  engine's state. The engine's interface (6.2) needed nothing more.

A callback is `void review_choice(bool confirm)` (the SDK's type). It tests `confirm` twice and
calls `op_user_choice(OP_CHOICE_APPROVE)` or `op_user_choice(OP_CHOICE_REJECT)`.

`op_pump()`, in this order:

1. **The lock.** The device is "locked" when `os_perso_is_pin_set() == BOLOS_TRUE &&
   os_global_pin_is_validated() != BOLOS_TRUE`, the SDK's own test (`os_io_legacy.c:414-415` [read]).
   If it is locked and the engine holds an operation: `lsf_dev_abort()`; `OP_COMPUTING` and
   `OP_PREPARED` become `OP_DEFERRED`, `OP_FINISHING` becomes `OP_APPROVED`, `OP_KEYGEN_RUNNING` stays
   (7.4).
2. **A recorded choice**, by state (second column). A word that is not `OP_CHOICE_APPROVE` is a
   rejection, whatever its value. A rejection is served whether the device is locked or not. An
   approval is served only once the device is unlocked: until then it stays recorded, and nothing
   is sent for it (also for a latched failure and for the public key).
3. **Otherwise the state's work**, only while the device is unlocked (third column).

| state | a recorded choice | the state's work, unlocked |
|---|---|---|
| `OP_COMPUTING` | approve: `OP_APPROVED`, and that state's work in the same turn. Reject: `op_wipe()`; `io_send_sw(SWO_CONDITIONS_NOT_SATISFIED)`; the "rejected" status of the request kind; `OP_IDLE` | `r = lsf_dev_sign_step(&G_dev, SCHED_SLICE_REVIEW)`; `LSF_WAIT`: `OP_PREPARED`; `r < 0`: `OP_FAILED_LATCHED` with the status word kept (the engine has wiped itself) |
| `OP_PREPARED`, `OP_DEFERRED` | as `OP_COMPUTING` | nothing |
| `OP_FAILED_LATCHED` | approve: `op_wipe()`, the kept status word, the failure screen of the request kind ("Signing failed", "Key generation failed", or the home screen for a public key), `OP_IDLE`. Reject: as `OP_COMPUTING` | nothing |
| `OP_APPROVED` | none can arrive (a spinner has no button); the word stays `OP_CHOICE_APPROVE`: it is the token | if the engine holds no signature in progress (a deferred operation, or one wiped by a lock): `seed_get()`, `lsf_dev_sign_begin(&G_dev, seed, G_op.m)`, the local seed wiped. Then `lsf_dev_sign_approve(&G_dev, G_op.choice, G_op.m)`, which must return `LSF_OK`. Then `OP_FINISHING` and its slice in the same turn. Any error: `op_wipe()`, its status word, "Signing failed", `OP_IDLE` |
| `OP_FINISHING` | none | `r = lsf_dev_sign_step(&G_dev, SCHED_SLICE_FINISH)`; `LSF_MORE`: update the progress text when the 10% bucket of `lsf_dev_sign_progress()` changes; `LSF_OK`: `io_send_response_pointer(m ‖ length, 38, SWO_SUCCESS)`, the credit set back to `OP_PRECOMPUTE_CREDIT`, the choice word cleared, `nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_SIGNED or STATUS_TYPE_MESSAGE_SIGNED, ui_menu_main)`, `OP_RELEASING`; `LSF_WAIT` (cannot happen) or `r < 0`: `op_wipe()`, its status word, "Signing failed", `OP_IDLE` |
| `OP_PUBKEY_REVIEW` | approve: send P ‖ root, `nbgl_useCaseReviewStatus(STATUS_TYPE_ADDRESS_VERIFIED, ui_menu_main)`, `OP_IDLE`. Reject: `0x6985`, `STATUS_TYPE_ADDRESS_REJECTED`, `OP_IDLE` | nothing |
| `OP_KEYGEN_CONSENT` | approve: the spinner "Generating key", `OP_KEYGEN_RUNNING`, the choice word cleared. Reject: `0x6985`, home, `OP_IDLE` | nothing |
| `OP_KEYGEN_RUNNING` | none | section 8.2, step 4 |

The token is therefore tested twice on its way: by the pump, which enters `OP_APPROVED` only for the
word `OP_CHOICE_APPROVE`, and by the engine, which is handed the stored word itself and compares it
and the message (6.6 row 0).

### 7.3 Slice lengths and what to expect

`constants.h` (perms; tunable; a TEST build can change the first two at run time, section 4.5):

| constant | value | a slice is then |
|---|---|---|
| `SCHED_SLICE_REVIEW` | 500 | a run of 500 to 514 perms (88 to 90 ms at 5,700/s) in the walk, the FORS trees and the counter searches; one one-time key, 551 to 556 perms (97 to 98 ms), in the tree phases |
| `SCHED_SLICE_FINISH` | 1,700 | up to 1,714 units (0.30 s); chosen so that what is expected after `LSF_WAIT` (the walk again, the top key, the verification: 1,641 or 1,644 perms and 1 or 2 writes) is one slice. A walk of more than 282 digests (w > 282), a third of the messages, makes it two |
| `SCHED_SLICE_KEYGEN` | 1,150 | two leaves of key generation, 1,102 perms (193 ms) |

**During the review** (decision U16).

- With the units of 0.7.0 the budget was not honoured: N7 measured, over 12 s reviews at budgets 300 to
  1,200, a median of 120 to 139 ms and a worst of 354 to 391 ms from a button release to the new
  screen, and its model gives a worst of 736 ms (a 101-perm counter tail and a run of 4,096).
- With the sub-steps of 6.3 [model]: no slice before approval is longer than 556 perms (98 ms); the
  app computes 91% of the time; a press at a random moment waits 42 ms on average for the slice in
  progress, 98 ms at most, plus the redraw. The expected pre-approval work, 133,425 perms under a top
  leaf that has signed, is 257 slices: **25.7 s of review**; at a first use 151,088 perms, 289 slices,
  **28.9 s**. A shorter review leaves the rest for the progress screen. For comparison [model]: a
  budget of 285 (50 ms runs) gives 38.0 and 41.2 s at 62 to 64% duty, because the ticker is 100 ms and
  a shorter slice only makes the app wait (N3 a.2); 550 gives 24.4 and 27.6 s with every slice near
  98 ms and no margin for a device slower than the model.
- The ticker is 100 ms and Speculos keeps at most one pending tick (N3 h): a slice over 100 ms loses
  ticks, which slows tick-counted timers and nothing else. What the device does with late ticks is
  not known (L11).

**After approval** nothing reacts to buttons, so slices are about 0.3 s and the app computes all the
time; ticks then come at about 3 per second. The finish budget changes the number of ticks and of
progress updates, not the time (N7 2.3 [N7 ran]: 1,200 against 2,500).

**Time to the answer** (N7 2.3 [N7 ran]: the emulator slowed to 5,700 perms/s; the vector message,
138,817 perms, 156,483 at a first use; the engine of 0.7.0, to which this design adds the second walk,
about 0.05 s; budget 600 with 0.7.0's units, which compute at full duty):

| approval | answer after approval | in total |
|---|---|---|
| at once (about 2.5 s to click through) | 22.0 to 22.2 s; first use 25.5 s | 24.5 to 24.7 s; 28.0 s |
| after 10 s of review | 11.7 to 11.8 s | 24.2 to 24.3 s |
| after 30 s of review | **0.24 s** | 31.0 to 31.2 s |

For the expected signature of this design the worst case (everything behind "Signing n%": an
approval at once, or an operation that computed nothing before approval, 7.7) is 135,066 perms,
23.7 s, or 152,732, 26.8 s, at 5,700/s; 23.5 to 24.0 s and 26.6 to 27.2 s over the README's range of
rates. The best case is 1,641 or 1,644 perms expected (w + 1,385, or w + 1,388 at a first use):
about 0.29 s and 1 or 2 page writes.

**None of this is measured on a device.** First device session (the user's, with a TEST build once
approved; `DERIVE_PROBE`, `SET_SLICE` and `GET_SCHED_STATS` exist for it), in this order:

1. the app is found by the host and answers GET_VERSION: the USB configuration without U2F (3.4)
   has not run on the device;
2. `DERIVE_PROBE` (4.5): does the OS accept a SLIP-21 derivation under a curve mask that holds only
   the SLIP-21 bit? If not, 8.3 names what to try next, and no default build is loaded before that
   is settled;
3. the tick rate and the latency at review budgets 400, 500, 550; the tick rate after approval at
   1,000 and 1,700;
4. **whether a tap shorter than a busy slice is ever lost** (Speculos queues every button event and
   delivers it when the slice ends, N7 2.4; the Nano S Plus reads its buttons on the secure element
   and what the OS keeps between two receive calls is not in the SDK, N3 a.3);
5. whether late ticks are merged; the cost of a spinner update;
6. what a lock during the review, during the progress screen and during key generation does (7.4).

The constants are then set from that. The first time a default build is loaded, GET_KEY_INFO must
not report key state 5 before any key is made.

### 7.4 Auto-lock and PIN

From the SDK source (N3 a.3, read there; Speculos has no lock screen): while the OS owns the screen
the app's NBGL handlers are skipped, its drawing is dropped, APDUs get `0x5515`, and the app's loop
keeps running. When the OS gives the screen back, the app's screen is redrawn from its object tree.

Decision (U6), changed after the critiques: **when the device locks, the engine's secrets are wiped
and the request is kept.** `lsf_dev_abort()` zeroes the seed, the carried SHAKE256 state, the buffer
with its FORS values and every working value, so nothing derived from the recovery phrase stays in
RAM while the device is locked (DOCS `integration/requirements/cryptography.md:51-57`: a derived
secret is erased when it is not used any more; N1 R42, R43). What is kept is public: the
transaction, m, the request kind, and the user's choice if it was made.

- Lock during a review (`OP_COMPUTING`, `OP_PREPARED`): the state becomes `OP_DEFERRED`. After the
  unlock the review is on screen again; the precomputation is lost; the signature is computed after
  the approval (7.7).
- Lock after the approval (`OP_FINISHING`): back to `OP_APPROVED`. Once the device is unlocked the
  pump begins the signature again, approves it with the kept choice word and m, and finishes it. A
  slice is never cut, so the commit of 6.6 is either whole or not started when the lock is seen.
- Lock during key generation: the engine is aborted; once the device is unlocked the pump obtains
  the seed again and calls `lsf_dev_keygen_resume()`. At most the page in progress is lost (2.7 s).
- While the device is locked no slice runs, no seed is derived and no approval is taken (the
  derivation needs the PIN validated, N3 section f). A rejection recorded just before the lock is
  still answered.
- A key generation can end while the device is locked (a packet reaches the app behind the
  progress screen, 7.5; or its last slice was running when the lock came). The key state is then
  not refreshed, because the refresh derives the seed: the build that derives its seed records key
  state 5, and the next command, which can only come unlocked, refreshes it (8.4). Found by the
  review at the end of WP3; the first version derived the seed there.

Cost: a user whose device locks during a long review waits up to 27 s after approving instead of
0.3 s. The first design paused and kept everything in RAM; that, and ending the operation with an
error at the lock, each remain one changed line of step 1 of the pump (U6). Whether a signer may
keep a derived seed in RAM while the device is locked, and what drives auto-lock, is question L6.
None of this can be shown under Speculos (9.7): the unit test of the pump with a fake PIN state
covers the transitions, and the first device session looks at the behaviour.

### 7.5 A new APDU during a pending operation, and USB

- A new APDU: answered `0x6901` by the SDK; the operation is untouched (N3: 24 of 24 cases; N7: every
  case with the real engine running).
- **A reply lost at the very end** (N7 section 6 [N7 ran], unexplained): a command sent 0.1 to 0.15 s
  after approval, while the last slice (0.24 s there) was running, got no reply at all, neither `0x6901`
  nor its data, in 2 of 2 runs; the SIGN answer arrived, the app stayed alive and a later command was
  answered. The same command sent earlier in the finish got `0x6901`. Read in the SDK today: once the
  app has answered, the latch is released (`os_io_legacy.c:516-529`) and a packet received afterwards
  is handed to the app as a normal command (`:413-491`), so the SDK's code alone does not explain a
  loss; whether Speculos' transport or the OS side drops the packet is not established. Consequences:
  rule 4 of 4.4 for hosts; nothing the app does depends on it (no state is taken from a command that
  was not answered); a test covers "a command right after approval" (12.3) and WP4 reports where the
  reply is lost, with the throw-away app of N3 as the minimal case.
  **Reproduced on the shell of 0.8.0** by a check of WP3 [ran], with the ticker paused, the
  signature approved at once, and at each tick a command sent from a second thread 0 to 3 ms after
  the tick, so that it races the slice: when it raced the last slice it got no reply in 3 of 6
  tries with GET_VERSION and in 5 of 10 with GET_PUBLIC_KEY, P1 = 1. Each time the SIGN answer came
  and equalled the reference, **and the lost command was not run by the app**: no public-key review
  appeared and the released signature stayed readable, which a GET_PUBLIC_KEY with P1 = 1 that
  reached the dispatcher would have wiped (rule 5). The next command was answered. So the packet is
  dropped before the app's code, in the SDK's reception or in the emulator's transport. With the
  ticker running, a command sent 0 to 300 ms after an approval whose answer came in the same turn
  got its reply in 12 of 12 tries. Run again on the builds after the checks, with the command
  sent 0 to 9 ms after the request for the tick (24 tries, GET_VERSION and GET_PUBLIC_KEY with
  P1 = 1 in turn): 5 were refused `0x6901` (they came before the slice), 4 were handled after the
  answer as normal commands, and **15 got no reply and were not executed** (delays of 1 to 8 ms: the
  packet came while the last slice ran); each time the SIGN answer came, the signature was
  readable and verified, and the next command was answered. What a device does is not known (L14).
- **Packets the SDK does not refuse.** Three packet types skip the `0x6901` refusal: U2F cancel, U2F
  raw and U2F CBOR (`os_io_legacy.c:400-403` [read]). With U2F declared, which is the standard app's
  default and what 0.7.0 does, the SDK's USB class hands a `CTAPHID_CANCEL` to the application
  whenever the protocol version is 2, and `HAVE_IO_U2F` sets 2 (`SDK
  lib_stusb/src/usbd_ledger_hid_u2f.c:718-741`, `os_io_legacy.c:292, 481-485` [read]; CBOR needs
  `HAVE_FIDO2`, `:296-300`). A host could so reach the app while it owes an answer; the first
  design answered that by wiping the operation and going home, which made it a host-side cancel and
  a way to restart the computation at will (N6). Two changes:
  1. **The app does not declare U2F** (`DISABLE_STANDARD_U2F = 1`, 3.4). The class mask the app
     gives the OS then has no U2F interface (`os_io_legacy.c:280-301` [read]), so nothing should
     produce those packet types [inference: with `USE_OS_IO_STACK` the USB classes run in the OS,
     whose code is not in the SDK; question L15]. [ran, section 0]: 0.7.0 builds this way and passes
     the emulator suite, which says nothing about USB.
  2. **`op_unexpected_packet()` never ends a review.** It wipes the engine at once
     (`lsf_dev_abort()`). If a choice is on screen (the four review states of a signature,
     `OP_PUBKEY_REVIEW`, `OP_KEYGEN_CONSENT`), the state becomes `OP_FAILED_LATCHED` with `0xB005`:
     the screen stays and the one owed answer is sent at the user's choice. If a progress screen is
     up (`OP_APPROVED`, `OP_FINISHING`, `OP_KEYGEN_RUNNING`), the operation ends now: `op_wipe()`,
     `0xB005`, the failure screen. Those three states were entered by the user's approval, so a host
     cannot loop through them alone. The packet itself gets no answer of its own: the app owes one
     answer and sends one. (The SDK has by then replaced the pending command's packet type with the
     new one, `os_io_legacy.c:413`, so the answer leaves with that type.)
- `io_legacy_apdu_rx` can also return a positive value without any APDU: an inter-task event that
  the SDK does not handle keeps its length as the result (`SDK io/src/os_io_seph_ux.c:128-181`,
  called at `os_io_legacy.c:368-370` [read]). `rx_kind()` therefore classifies what was received by
  its packet type, `G_io_rx_buffer[0]` (`SDK io/include/os_io.h:34-59` [read]): `RX_EVENT` for
  `OS_IO_PACKET_TYPE_SE_EVT` and `OS_IO_PACKET_TYPE_SEPH`; `RX_APDU` for the three APDU types this
  build can receive (`OS_IO_PACKET_TYPE_RAW_APDU`, which is what Speculos sends, `_USB_HID_APDU` and
  `_USB_WEBUSB_APDU`); `RX_OTHER` for anything else. With no answer owed, an `RX_OTHER` packet is
  answered `0x6901` and not parsed (the SDK has armed its latch for it, `os_io_legacy.c:459-464`, and
  only an answer releases it); stale bytes are never taken for a command.
- USB disconnect: on a Nano S Plus it is a power cut (no battery): rows 5 to 9 of section 6.7. An
  `io_send_*` that returns a negative value ends the app through `app_exit()`.
- Host side: the SIGN exchange can last minutes (the review). `ledgerblue` and Ragger wait long
  enough (N3 section c); our Python client sets no short timeout.

### 7.6 Nothing depends on progress before the user's choice

Before approval or rejection the device sends no byte and shows no screen that depends on the
computation: the review pages are the same whether the engine is at 1%, waiting, or not computing
at all (7.7), and an error found early is latched (`OP_FAILED_LATCHED`) and reported at the user's
choice (approve: its status word and "Signing failed"; reject: `0x6985`). Two consequences: golden
snapshots are stable (R65), and condition 1 of N1 3.7 holds exactly. Errors that need no computation
(no key, lifetime, seed, a missing counter record) are answered before any screen.

**What a host can still observe.** The SDK sends its `0x6901` refusals between two slices, so the
delay of a refusal (up to 98 ms while a slice runs, none in `OP_PREPARED`, `OP_DEFERRED` and
`OP_FAILED_LATCHED`) tells a probing host roughly when the engine stopped: the length of the walk
plus the counter searches, or that an error is latched, or that nothing is being computed. The
counters and the randomizer are in the signature, and the security review of this design found
nothing secret in that timing (N6). It is accepted and written in `doc/APDU.md`; slices of dummy
work to hide it are not built.

### 7.7 When nothing is computed before approval

Three cases share one path. The review is on screen in `OP_DEFERRED`; the engine holds no operation
and no secret; after the approval the pump begins the signature again and everything runs behind
"Signing n%" (23.7 s expected, 26.8 s at a first use, 7.3). The states, the code after the approval
and the signature bytes are the same as with precomputation; the begin runs twice, once to check
the request before the review and once to sign (2 perms more).

**What still runs before every review, in every case of this section** (stated plainly after a
check of WP3: "nothing is computed before approval" is not literal). The request is checked by the
signature's own first step, so that the engine's checks are used and not a copy of them in the
shell: the key state of 8.4 (in the build that derives its seed: the derivation, and one perm in
`lsf_dev_seed_check`, which derives P and SK.prf from the seed and compares P), then
`lsf_dev_sign_begin`: a counter record, a ready key, its lifetime, the seed against P (the key
derivation again, 1 perm), and the randomizer's base Keccak-256(SK.prf ‖ P ‖ frame ‖ m) (1 perm). **Two perms with the secret key, the second on the host's m, run once for every review that
is shown, whatever the credit and also with `LSF_PRECOMPUTE=0`**; then, in the cases below,
`lsf_dev_abort()` wipes what they left before the review appears [ran: a deferred review in the
TEST build shows 2 perms and no slice before approval]. The cap of this section bounds the
slices, not these two perms. Leaving the begin for after the approval, with a check before the
review that does not take m, is decision U20.

1. **`LSF_PRECOMPUTE=0`**, a build variable: never a slice before approval. It is the closest reading
   of DOCS `integration/requirements/security.md:76` that this design builds (with the two perms of
   the paragraph above), kept in case Ledger or an auditor refuses the precomputation (question L4),
   and it is a test configuration.
2. **The credit is used up.** A RAM counter, `G_op.credit`, is `OP_PRECOMPUTE_CREDIT` = 2 when the
   app starts and again whenever a signature is released. Every signing operation that enters
   `OP_COMPUTING` takes 1 from it; at 0, operations start in `OP_DEFERRED`.
3. **The device locked** during the review or after the approval (7.4).

**Why the credit** (N6, blocking). Before approval the engine makes about 129 SHAKE256 calls that
absorb the seed, 161 at a first use (32 FORS trees, 96 or 128 one-time keys, the key derivation;
`lsf.c:216-238, 266-272`), and runs the chains on secret values, all for a message the host chose,
on a Keccak with no protection against side channels (1.3), for a key that now comes from the
recovery phrase. That is exactly what a host gains from computing before approval: the device works
with the secret key on the host's message before anyone has agreed. A review ends only by the
user's choice, so a host alone gets one such run; with a user who rejects, one per rejection. The
credit bounds it: **at most two signing operations compute before approval between two released
signatures.** After two rejections in a row the third review computes nothing until it is approved;
an honest user never notices, a hostile host gains nothing more. The credit is RAM and starts again
at 2 with the app; starting the app is the user's act on the device (whether a host can start an
app without a confirmation on the device was not checked on this firmware: part of L13).

Decision U5 has the stricter choices: no precomputation at all (case 1 as the default), or the
first slice only after the first button press on the review, so that a host alone gets no run and
the review loses the time to the first press.

---

## 8. Key generation as a user flow

### 8.1 Cost

At 0.7.0: 568,022 perms and 208 page writes on an erased store, 97 to 99 s modelled (README.md:91,
126-133, 140-142): 36 pages of 28 leaves (15,435 perms each) and a last unit of 12,358 (N4 section 2
[N4 ran]). With the counter record of 0: **568,025 perms and 209 page writes** [arithmetic]. N7 ran the
0.7.0 key generation behind a spinner: 98.4 s on the slowed emulator, the public key equal to the
vector, but one event handled every 2.71 s, because a page is one unit. With leaves as sub-steps and
`SCHED_SLICE_KEYGEN` = 1,150 a slice is two leaves (193 ms): about 520 slices, about 100 s [model:
568,025 perms at 5,700/s are 99.7 s; the writes add about 0.5 s].

### 8.2 Flow

Started by GENERATE_KEY, never by itself and never without a confirmation on the device (R47).
The consent comes before `lsf_dev_keygen_begin`, which writes a header at once (`lsf_dev.c:461`).

| key state (section 8.4) | P1 = 0 | P1 = 1 |
|---|---|---|
| none; damaged; no counter record and no tag (state 6) | consent "new" | `0x6A86` |
| key generation interrupted, for the current seed | consent "resume" | `0x6A86` |
| a stored key, ready or interrupted, that belongs to another seed | consent "replace stored" | `0x6A86` |
| ready | `0xB009` | flash-seed build: consent "destroy and replace". SLIP-21 build: `0xB009` (the same seed gives the same key with the same counter and tags, which key generation keeps, `lsf_dev.c:555-573`: 100 s for nothing) |
| the counter is lost and the key has signed (state 7) | `0xB002`, no consent: making the key again cannot give it a counter | flash-seed build: consent "destroy and replace" (a new random key). SLIP-21 build: `0xB002` |
| the seed cannot be obtained | `0xB00C` | `0xB00C` |
| TEST build | `0xB006` | `0xB006` |

1. The handler checks the table, calls `op_keygen_start(kind)`, shows the consent with
   `nbgl_useCaseChoice` (section 9.4) and returns without answering: `OP_KEYGEN_CONSENT`.
2. Reject: `0x6985`, home. Nothing was written.
3. Accept: the spinner "Generating key", `OP_KEYGEN_RUNNING`.
4. `OP_KEYGEN_RUNNING`, at each tick while the device is unlocked. If the engine holds no key
   generation (the first tick, or the first after a lock, 7.4): the seed is obtained (`seed_new()`
   for the first start of a flash-seed build's new key, `seed_get()` in every other case), then
   `lsf_dev_keygen_begin()` at the first start of the kinds "new", "replace stored" and "destroy and
   replace", or `lsf_dev_keygen_resume()` for the kind "resume" and for every restart after a lock;
   the local seed is wiped. Then one `lsf_dev_keygen_step(&G_dev, SCHED_SLICE_KEYGEN)`; the text
   "Generating key n%" is updated every 5% (about every 5 s) from `lsf_dev_keygen_progress()` (6.2: the
   units done of the 571,160 of a key generation, read from the engine state).
5. `LSF_OK`: answer `0x9000` with P ‖ root, `nbgl_useCaseStatus("Key ready", true, ui_menu_main)`,
   key state refreshed. An error: its status word and "Key generation failed". If the device is
   locked at that moment, the build that derives its seed records key state 5 in place of the
   refresh, and the next command refreshes it (7.4, 8.4).

As built, two details of the table. A TEST build checks P1, P2 and Lc first (`0x6A86`, `0x6A87`),
then answers `0xB006`. In the flash-seed build, key state 6 (no counter record and no tag) leads
through "new" to a **new random key**, not to the stored one again: the engine gives the stored
seed only for a key that is ready or being made (`lsf_dev_stored_seed`).

There is no cancel once it runs (a spinner has no button). Unplugging is the cancel.

**Resumability.** As in 0.7.0 the header is rewritten after each page of 28 leaves (36 pages), so a
power cut loses one page of work at most (2.7 s); the last unit is repeated whole after a cut
(`lsf_dev.c:547, 555-562`). After a restart the home screen says that key generation is not finished;
the host sends GENERATE_KEY again and the user confirms "resume". In the SLIP-21 build the header
holds no seed: the resume obtains it again and `lsf_dev_keygen_resume` refuses a seed that does not
derive the header's P.

**Slices in the engine** (WP1). A page advances leaf by leaf: 551 perms each, the leaf number within
the page in RAM, the page buffer `u.page` is RAM already; the 28th leaf also seals and writes the page
and the header (7 perms, two writes), as `lsf_dev.c:535-543`. The last unit (`lsf_dev.c:545-579`,
`keygen_top` 470-519) runs in sub-steps whose progress is RAM only, in this order:

| # | sub-step | kind | perms | page writes |
|---|---|---|---|---|
| 1 | leaves 1,008 to 1,023 | whole, each | 551 | |
| 2 | the 1,023 nodes above the leaves; a page sealed and written when it is full | run | 1 a node, 4 a page | 37 |
| 3 | the last page sealed; the surrogates and the root, then both again, compared (`lsf_dev.c:504-518`) | whole (39 units) | 4 + 20 | 1 |
| 4 | the 74 pages read back and checked. A page of leaves (0 to 35) that fails: the header is put back to that page (KEYGEN, "p pages done"; 3 perms and a write) and `LSF_ERR_STORE`, so that the resume computes it, and the pages after it, again (it is written nowhere else; a page of the last unit is written again when the unit is repeated) | run | 4 a page | |
| 5 | `key_has_signed` (`lsf_dev.c:367-382`): the 32 ring slots, then, **only if no record above 0 was found**, the 1,024 tag kinds until one is a valid tag of the key (as 0.7.0's `key_has_signed` stops); a check only for a record that claims to be this key's. **If the key has signed and the ring holds no valid record of it: `LSF_ERR_STORE`, and nothing more is written.** If it has not signed, the decision is a word of mixed bits, `kg_check`: the count of items read, turned into `LSF_KG_CLEAR` only when it is all 1,056 | run | 0 on an erased store; at most 1,056 | |
| 6 | only if the key has not signed (`kg_check == LSF_KG_CLEAR`, else `LSF_ERR_FAULT`): the 32 ring pages cleared | run | 0 | 32 |
| 7 | only then (the same test): **the counter record of 0** written and read back | whole (17 units) | 2 | 1 |
| 8 | only then (the same test): the 64 pages of empty tag records built and written | run | 16 a page | 64 |
| 9 | only then: the 1,024 records read back | run | 1 a record | |
| 10 | the counter read from the ring, where a valid record is now certain (**a ring without a valid record of the key: `LSF_ERR_STORE`, and no READY header**), then the READY header | whole (50 units: up to 32 record checks, the header, a write) | 3, and 1 for each record of the key in the ring (1 for a new key) | 1 |

In all 12,361 perms and 136 page writes on an erased store (0.7.0: 12,358 and 135); 10,374 perms
when a key that has signed is made again (N4 section 2 [N4 ran]: sub-steps 6 to 9 are skipped, the
ring is read). In units, at most 12,361 + 136 x 15 + 1,056 = 15,457. Every sub-step can be repeated.
A last unit repeated after its sub-step 7 (the record of 0 is then in the ring) costs 1 perm more,
12,362: the repeated sub-step 5 checks that record (measured at every stop of a key generation in
steps of 40, 1,140 stops). The record test of sub-step 10 refuses again what sub-step 5 refuses: it
is a second line (each of the two has a mutant only with the other, 12.1). The slice rule takes a
leaf of a page as 551 units and a page's 28th leaf as 588 (`LSF_ATOM_KEYGEN`); the sizes of the last
unit's whole sub-steps are 551, 39, 17 and 50. A step's guard against a sub-step that makes no
progress compares the five progress words (`kg_pages`, `kg_leaf`, `kg_sub`, `kg_item`, `kg_flags`)
and the units: sub-step 5 costs nothing on an erased store.
Power cuts are as in 0.7.0 (README.md:219-244): a cut before the READY header repeats the unit from
sub-step 1; for a key that has not signed a ring and tags half written are cleared and written
again (a counter record of 0 is not "has signed": the test of `lsf_dev.c:368` is count different
from 0); for a key that has signed nothing but recomputed pages and the header is written.

**An existing key.** Its counter and tags are untouched until the last unit; its header slots are
overwritten by the new key's first two header writes. So a replacement that is cut after its first
page has destroyed the old header (as in 0.7.0) but not yet its counter and tags. The consent screens
of the two replacing cases say what is lost.

**A key whose counter record is lost** (a READY header, and every record of the ring damaged or
erased). `lsf_dev_init` then looks at the tags, in this case only (at most 1,024 perms, 0.18 s):

- **No tag of the key is valid** (key state 6, `LSF_LOAD_RING`). Nothing in the store shows that the
  key has signed. GENERATE_KEY offers "new"; making the key again gives it a record of 0. This is
  what remains of the gap: a ring and tags that are all lost read as a key that never signed, as at
  0.7.0 (README.md:231-233).
- **A tag of the key is valid** (key state 7, `LSF_LOAD_RING_SIGNED`). The key has signed an unknown
  number of times. It is refused for good, on purpose: SIGN answers `0xB002`, GENERATE_KEY answers
  `0xB002` without a consent, and the home screen says so (9.1). The engine is closed in itself as
  well: a key generation that reaches sub-step 5 with a key that has signed and no valid record ends
  with `LSF_ERR_STORE` before any ring, tag or READY write. The first version of this design offered
  "new" here, computed for 100 s and announced a key that could not sign (N6). With the SLIP-21 seed
  the user then needs another passphrase for another key (8.5); what else could be offered is
  decision U18.

### 8.3 The seed: two stages, behind one function

**Decided by the user on 2026-12-09 (U2): "combine both".** The key comes from the recovery phrase,
and the scheme is lean-sphincs commit 898685d unchanged. The boundary between the two is one value of
32 bytes, the scheme's seed SK.seed:

| stage | from, to | whose | exactly |
|---|---|---|---|
| **1** | the recovery phrase (the BIP39 words, and the passphrase if the user has set one) to the 32-byte SK.seed | **this app's** (`src/platform/seed.c`); the scheme says nothing about it | (i) the OS: the BIP39 seed, 64 bytes = PBKDF2-HMAC-SHA512(password = words, salt = "mnemonic" ‖ passphrase, 2,048 rounds), both strings UTF-8 and NFKD-normalised as BIP39 specifies; the app never sees it. (ii) the OS: the SLIP-21 node of the label `LEANSPHINCS` (master = HMAC-SHA512(key "Symmetric key seed", BIP39 seed); **node** = HMAC-SHA512(key = master[0..32), 0x00 ‖ "LEANSPHINCS"), 64 bytes; the SLIP-21 **key** k = node[32..64)); the call below writes k as the first 32 bytes of its 64-byte output buffer `out64`, so k = out64[0..32) [N3 ran: equal to a host computation under Speculos]. (iii) the app: SK.seed = Keccak-256 of the 114 bytes of `seed_kdf` below, in which k is the last field. In this section "node" is always the HMAC output and `out64` the call's buffer |
| **2** | SK.seed to P, SK.prf, every secret, the public key P ‖ root and every signature | **lean-sphincs commit 898685d, unchanged**: `ledger-app/src/crypto`, reference `tests/signer/ref.py` | P ‖ SK.prf = SHAKE256("leanSPHINCS" ‖ six zero bytes ‖ b ‖ ADRS(0, 0, KEYS) ‖ SK.seed), 50 bytes read (`lsf.c:294-303`, `ref.py:210-214`); every secret = SHAKE256(P ‖ ADRS ‖ SK.seed), one call per batch (`lsf.c:261-264`, `ref.py:100-102`). Nothing is added or changed inside the scheme |

**What makes "exactly" checkable.** Given the same 32 bytes, the app and `tests/signer/ref.py` give
the same public key and the same signatures, byte for byte. For seeds given by the host this is what
`tests/signer/vectors.json` checks, natively (12.1) and through the TEST build (12.4). For the seed
that stage 1 produces, the test is **"the seed from a recovery phrase, end to end"** of 12.3 (WP4):
Speculos is started with a known recovery phrase; a host script that shares no code with `seed.c`
recomputes stage 1 from the words (Python's `hashlib` and `hmac` for BIP39 and SLIP-21, the
Keccak-256 of `ref.py` for `seed_kdf`); `ref.py` does stage 2; the device's public key and
signatures must equal the host's. What no test here can show is the real OS's stage 1 (Speculos
computes BIP39, in Python, and SLIP-21 itself: `speculos/main.py:351-357` of Speculos 0.27.4 turns
`--seed` into the BIP39 seed with the `mnemonic` package, empty passphrase, or takes it as `hex:`): on a device, stage 1 can be checked only on a device set up with a
throwaway test phrase, never with the user's own phrase, which must not be typed into a computer.

The rest of this section is stage 1 and the one function that hides it from the engine.

```c
/* src/platform/seed.h */
/* The 32-byte SK.seed for an operation on the stored key. false: out is zeroed.
     LSF_SEED_SOURCE=slip21: os_derive_bip32_with_seed_no_throw(HDW_SLIP21, CX_CURVE_SECP256K1,
                             path, 1 + strlen(label), out64, NULL, NULL, 0), result checked;
                             path = unsigned int path[max(16, path_len)], zeroed, holding 0x00 ‖ label;
                             out64[0..32) = the SLIP-21 key k = node[32..64), refused if its 32 bytes
                             are all zero; out = seed_kdf(k, index 0); out64 wiped.
     LSF_SEED_SOURCE=flash, TEST builds: lsf_dev_stored_seed(&G_dev, out).                              */
bool seed_get(uint8_t out[LSF_SEED_BYTES]);
/* Stage 1's last step: the Keccak-256 of the 114 bytes below. false, and out zeroed, if the hash fails. */
bool seed_kdf(const uint8_t k[32], uint32_t index, uint8_t out[LSF_SEED_BYTES]);
/* The seed of a NEW key. slip21: as seed_get. flash: cx_rng_no_throw(out, 32), which returns
   nothing (SDK lib_cxng/include/lcx_rng.h:79); false if the 32 bytes are all zero (a generator
   that did not run). TEST builds: false (the host gives the seed through CLA 0xE1). */
bool seed_new(uint8_t out[LSF_SEED_BYTES]);
/* TEST builds only: one SLIP-21 derivation for the build's own label; out64 is wiped; returns
   the call's result code (4.5, DERIVE_PROBE). */
uint32_t seed_probe(void);
```

**The derivation of the SLIP-21 build** (`seed_kdf`, in `src/platform/seed.c`):

```
SK.seed = Keccak-256(  "LSF-SEED-KDF-001"                                      16 bytes, ASCII
                     ‖ LSF_SCHEME_ID, big-endian                                4   0x898685D6: the scheme revision
                     ‖ lsf_frame()                                             42   0x00, 0x28 and the 40-character
                                                                                    context string of the parameter set,
                                                                                    "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340"
                                                                                    (lsf.c:12-16)
                     ‖ LSF_N, LSF_HTOP, LSF_H1, LSF_H0, LSF_K, LSF_A, LSF_V,
                       LSF_CHAIN, LSF_T >> 8, LSF_T & 0xFF, LSF_KEPT_B,
                       LSF_MSG_BYTES, LSF_SEED_BYTES, LSF_PRF_BYTES, 0, 0      16   from the build's macros (lsf.h:33-48):
                                                                                    18 18 5 5 16 10 36 16 1 84 10 36 32 32 0 0
                     ‖ key index, big-endian                                    4   0 in this round
                     ‖ k )                                                     32   the SLIP-21 key = node[32..64)
                                                                                    = out64[0..32); 114 bytes in all: one block
```

computed with the OS (`cx_keccak_256_hash`, result checked), the input wiped afterwards.

**A key k of 32 zero bytes is refused** (`seed_get` returns false, `0xB00C`; added after two checks
of WP3). `out64` is zeroed before the call and the SDK's wrapper starts from "success" (`SDK
include/os_seed.h:89` [read]), so a call that returned success without writing, or was skipped,
left 32 zero bytes, and the app made the key of SK.seed = Keccak-256(the 82 bytes below ‖ 32 zero
bytes), `9d3fd688...5319`: a key anyone can compute [a check ran it with a fake call]. No OS was
seen to answer so; the flash-seed build already refused 32 zero bytes of the generator.

The first 82 bytes are fixed for this scheme revision and parameter set. In hexadecimal, one field
per line, then all 82 bytes in one line:

```
tag              4c53462d534545442d4b44462d303031
scheme word      898685d6
frame            00286c65616e535048494e43533a6e31383a68352e352e31383a6b313661313077313676333654333430
parameters       12120505100a241001540a2420200000
key index        00000000
all 82 bytes     4c53462d534545442d4b44462d303031898685d600286c65616e535048494e43533a6e31383a68352e352e31383a6b31366131307731367633365433343012120505100a241001540a242020000000000000
```

Then k, 32 bytes.

**The vectors the implementation must reproduce** (8.3, stage 1 then stage 2; profile b = 10). They
were computed twice on 2026-12-09, by a checker's script and by the architect's, written
independently: Python's `hashlib` and `hmac` (and `unicodedata` for NFKD) for stage 1, the Keccak-256
of `tests/signer/ref.py` (the checker: of `pycryptodome`) for `seed_kdf`, and `tests/signer/ref.py`
for stage 2; both gave the same bytes [ran]. The SLIP-21 key of the first phrase also
equals what Speculos returned for the label (N3 [N3 ran]), and the same code gives BIP39's vector
for "abandon" eleven times and "about" with the passphrase `TREZOR`, and SLIP-0021's master key for
"all" twelve times (`dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756`) [ran].

| | Speculos' default phrase, no passphrase (its `--seed` default) | "all" twelve times, no passphrase | Speculos' default phrase, passphrase `TREZOR` |
|---|---|---|---|
| words | `glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin` | `all all all all all all all all all all all all` | as the first column |
| BIP39 seed (64) | `b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564` | `c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8` | `d47553a2c95101d758a95e70b152fe812bd2e85a6446bf5a098fc95d8e8a59c87326de495d9fccce1d45d78c8d1635ccb7731cc769e8a02119c04cfd3deaa938` |
| label | `LEANSPHINCS` | `LEANSPHINCS` | `LEANSPHINCS` |
| k = node[32..64) | `d088c568499bbbca295bca0a134e22a869edb3c42c6a8aa499d1d3c7727c3548` | `cb8ee882a8e5d7bb16476d1722be37afe6d5c1466746cf3b8f395336a75fbfee` | `6d185253e3a91238a34e2546af0a515f723090ef290d9657e80af683a9a8c684` |
| SK.seed | `481bb1ac5b775d7494a4286fb430fe5eb0c66933f8a22ae58bf9b76240e5b1bc` | `cf0aec6c179d48aed1abcaa96f198fdd97ab0a65a93df38fdf28d94145fd0940` | `376df2e57c595f95e86c49fdcc0c0510dcf5d4213a06cba5772620fb3f4ff18a` |
| public key P ‖ root (36) | `8c088d8ece09ab03c8188d3189da52702d05e26dce145709c6087c6436f18179daf255a6` | `bf50de867a6fae060c6d79f7322219f6eb7f97445bb9f916989e01a821df32b0963b2786` | `4ec553fc27f2bbf9b7a6a162a1f5946bd7b613158965da544570a3ff62915046eba43e6a` |

For the first column, the signature by `ref.sign` of m = the bytes 0, 1, ..., 35 is 5,646 bytes,
SHA-256 `33e0852bf8463bdb0ce85b0c11bcfff6d3b85eaee1ea83aa3f9657595a2b8427`, and `ref.verify` accepts
it [ran]. Hashing the wrong half, node[0..32), gives SK.seed `706ecbdb...8ac3` and another key [a
checker ran]: the reason this section keeps "node", `out64` and k apart. These are the known answers
of 12.2 (`seed_kdf`) and 12.3 (end to end; its second phrase is "all" twelve times).

Why (N6, blocking; [ran] with the reference, section 0). The scheme's key derivation hashes the
profile byte and the seed, and nothing else of the parameter set (`lsf.c:294-303`; every secret is
then SHAKE256 of P, an address and the seed, `:261-272`). The same seed under another target sum,
for example, gives the same P, the same one-time keys and the same root, and those keys then sign
other digit strings for the values they have already signed. `lsf_dev.c:99-105` names this hazard for
the store, and the header's version stops it there. But a SLIP-21 node is the same after every app
update, and the update erases the store. At 0.7.0 this could not happen: the seed was random per
installation. With the derivation above, a build of another scheme revision or with any other
parameter derives another seed, hence another key: **a key never survives a change of the scheme
revision or of the parameter set**, by construction and whatever happens to the store.

- The first 11 parameter bytes are those the INFO command reports (`main.c:326-327`); all 14 come
  from the macros, so a changed parameter changes the seed without anyone remembering to. A static
  assertion in `seed.c` fixes the layout (114 bytes) and repeats the values of the assertion at
  `lsf_dev.c:119-122`, so that a build with other parameters stops there until its author has looked
  at this derivation.
- The key index is reserved for a second key under one recovery phrase. It is 0 in this round and
  no command sets it (8.5).
- The client mirrors the derivation (`slip21_seed()`, WP4), and `unit-tests/app` holds a known
  answer; the functional tests compare the device's public key and signatures with the host's,
  starting from the recovery phrase (12.3, "the seed from a recovery phrase, end to end"), which
  checks both stages under Speculos.
- **The derivation is permanent from the first real key on**: the label, the tag, the layout and
  the hash. Changing any of them changes every key (U2, L3).

| | SLIP-21 from the recovery phrase (**decided, U2: the intended build**) | device random generator, kept in flash (**fallback and test build only**) |
|---|---|---|
| secret in flash | none (header mode `'S'`, `LSF_SEED_STORED=0`) | the seed, unencrypted, in the header (mode `'D'`), as in 0.7.0 (`lsf_dev.c:144`) but without SK.prf |
| Ledger's rule "a secret derived from the seed is never stored" (DOCS `integration/requirements/cryptography.md:51-57`) | met | does not apply (nothing is derived), but the documentation's model is "recover from the recovery phrase" (N1 3.4) |
| after an app update or reinstall (flash data is erased, DOCS `integration/design-guidelines/info-settings.md:59`) | the same key again after one key generation, if the scheme revision and the parameters are the same; counter and tags restart empty (8.5) | the key is gone for good |
| what it asks of the device | the label `"LEANSPHINCS"` in the load parameters; the derivation needs the PIN validated | nothing |

SLIP-21 details, all from N3 (f) F2 [N3 ran under Speculos]: the path is the label preceded by a
zero byte, `path_len` = 1 + strlen(label) bytes (12 for `LEANSPHINCS`, 17 for `LEANSPHINCS-TEST`;
`include/os_seed.h:32-35`: "the pathLength is the number of chars including the starting \0 byte"),
in a zeroed `unsigned int path[16]`, the prototype's type (`include/os_seed.h:79-86`; the same as
`uint32_t` on the Arm toolchain and on the x86 host). The OS reads it as words; an unaligned or
short buffer is a known way to freeze a device (`app-bitcoin-new src/crypto.c:283-315` as cited
there). **The buffer is at least max(16, `path_len`) words**: the syscall's `PLENGTH(4 * pathLength)`
(`include/os_seed.h:22, 47` [read]) makes the OS check 4 x `path_len` bytes of it, 48 for
`LEANSPHINCS` but 68 for `LEANSPHINCS-TEST`, more than the 64 of `path[16]`; so 16 words in the
default build and 17 in the builds that declare the TEST label. The first 32 bytes of `out64` are
the SLIP-21 key k. A label outside the load parameters is refused, **but under Speculos the test is
a prefix match on the declared label** [ran, WP3, and read in Speculos 0.27.4's `os_bip32.c`: a
`memcmp` over the declared label's length]: the default build, which declares `LEANSPHINCS`, could
derive `LEANSPHINCS-TEST`; a build that declares `LEANSPHINCS-TEST` was refused `LEANSPHINCS`
(`0x4215`). So the property of 3.4 holds there. If a device matches the same way, two things must
hold for good: **no build or app that is trusted less declares a label that is a prefix of
`LEANSPHINCS`** (it could derive the real node), and no label that starts with `LEANSPHINCS` is used
for anything the default build must not be able to derive. Today both hold: the only other label
is `LEANSPHINCS-TEST`. What a device does is not established (L3).

**Name.** "The SLIP-21 build" in this document means the default build, the one whose seed comes
from the recovery phrase through mechanism A below. Were mechanism C adopted, that build would keep
its role under the name "the recovery-phrase build"; nothing else in it changes.

**Not established: whether the device's OS accepts this call.** The app passes `CX_CURVE_SECP256K1`
as the curve argument of a SLIP-21 derivation while its curve mask holds only the SLIP-21 bit. It
works under Speculos, which checks less than a device may: for a SLIP-21 derivation it ignores the
curve argument, needs the mask bit `0x08`, matches the label as a prefix and does not check the
length the firewall checks [read in Speculos 0.27.4's source by WP3 and a check]; every app in
Ledger's database that has a SLIP-21 path also declares `secp256k1` [N6 ran], and Ledger's
documentation lists four curves, `slip21` not among them (DOCS `references/app-permissions.md:96`
[read]). The second item of the first device session
is the probe of 4.5. If the OS refuses: the other calls to try are those of the list below, in its
order; until one works, the default build cannot make a key (`0xB00C` to every request), and the
flash-seed build is the fallback, which gives up recovery from the phrase and so is not what the
user decided (U2). Asking Ledger is question L3.

**Stage 1's mechanism: what is open.** The user decided that SK.seed comes from the BIP39 setup; they
did not choose how the 32 bytes leave the OS, and nothing here establishes which call the device
accepts. The candidates the SDK offers, with what each needs:

| | call (SDK) | declaration (load parameters) | established | assessment |
|---|---|---|---|---|
| A (the design's choice) | `os_derive_bip32_with_seed_no_throw(HDW_SLIP21, CX_CURVE_SECP256K1, path, 12, out64, NULL, NULL, 0)` (`include/os_seed.h:29-36, 79-116` [read]): the SLIP-21 node of one label, then `seed_kdf` | `CURVE_APP_LOAD_PARAMS = slip21`, `PATH_SLIP21_APP_LOAD_PARAMS = "LEANSPHINCS"`: mask `0x08` (`install_params.py:36, 78-79` [read]) | under Speculos [N3 ran]. On a device: not established (the paragraph above) | kept. SLIP-21 is the standard for a symmetric secret from the recovery phrase, and the right it asks for is one node, no curve key |
| B | `sys_hdkey_derive(HDKEY_DERIVE_MODE_SLIP21, ...)` (`include/os_hdkey.h:41-50, 86-95` [read]), which returns an error code (`0x550B` "PIN must be validated", `0x4215` "Forbidden derivation", `:74-85`) | the same; the authorisation is `HDKEY_DERIVE_AUTH_SLIP21`, the same bit `0x08` (`:27-36`) | nothing. **Speculos 0.27.4 does not implement it** [ran, WP3, in a scratch build that was not kept]: with `path_len` 12 (bytes) the call answers `0x4213` (not implemented: its path check counts bytes and passes, then no SLIP-21 case exists); with 3 or 4 (words) `0x4215` (forbidden); the private key is zero each time. **Still open: the unit of `path_len` on a device.** The header says only "Each index is a 32-bit value" and "Path buffer length" (`include/os_hdkey.h:61-63`) | the same node as A, so the same key [inference: the same mode]; the call to try if A is refused, with `path_len` in bytes first (the only unit that passes Speculos' path check) |
| C | `os_derive_bip32_no_throw(CX_CURVE_SECP256K1, path, len, priv, NULL)` (`include/os_seed.h:135-144` [read]) on a hardened path of the app's own (or `HDW_ED25519_SLIP10` with ed25519, hardened only); the 32 private-key bytes take the node's place in `seed_kdf` | `CURVE_APP_LOAD_PARAMS = secp256k1` (or `ed25519`) and `PATH_APP_LOAD_PARAMS` = an app-specific hardened prefix that conflicts with no other app's (DOCS `references/app-permissions.md:76-96, 125` [read]) | the declaration and the call every curve app uses, so the most likely to be accepted [inference]; not run here | a wider right than A (the app could derive curve keys under its prefix) and **another key than A**: a choice to make before the first real key, never after. A third value of `LSF_SEED_SOURCE`, not built in this round; WP3 adds it only if A and B are refused |
| D | `os_derive_eip2333_no_throw` (`include/os_seed.h:171`, curve `bls12381g1`, `install_params.py:37`); or a seed key of the app's own in `os_derive_bip32_with_seed_no_throw` (`:38-54`: another HMAC key than BIP-32's, hence another master) | a curve right in each case | not run | nothing gained over C; not proposed |
| not a candidate | the master seed itself (`APPLICATION_FLAG_DERIVE_MASTER`, `include/appflags.h:7`) | an application flag | | far more than the app needs: it is the root of every other app's keys |

Whichever call is used, stage 2 is the same, and the end-to-end test of 12.3 changes only in the
host's recomputation of stage 1. The order to try on the first device session is A, then B; C needs
another build with other load parameters (and another database record, 13.2), so it waits for
Ledger's answer to L3. The flash-seed build is the last resort.

The device build made by `scripts/build.sh` requests a derivation right for the first time: the
user will see it when loading. With the curve mask restricted to SLIP-21 the app cannot derive any
BIP-32 key [inference from `SDK install_params.py:68-94`]; the SDK itself adds "every BIP-32 path" to
the path list of an app that declares only a SLIP-21 path (`:134-142` [read]), so that restriction
rests on the mask alone.

### 8.4 Key state at start

`lsf_dev_init` no longer loads a secret into RAM (0.7.0 loads the seed and SK.prf, `lsf_dev.c:410-412`).
`key_state_refresh()` (in `platform/seed.c`, because it needs the seed; start of the app and after
key generation): `lsf_dev_init` has read the header; if a header exists, `seed_get()` and
`lsf_dev_seed_check()` tell "ready" or "interrupted" from "belongs to another seed" (another
recovery phrase or passphrase); the seed is wiped at once.
The states, as the app names them: 0 none, 1 interrupted, 2 ready, 3 another seed, 4 damaged, 5 the
seed cannot be obtained, 6 no counter record and no tag, 7 counter lost and the key has signed. The
result selects the home text (9.1), the GENERATE_KEY table (8.2), what GET_KEY_INFO reports (4.1:
state 3 is sent as 0) and the status word of a signing request (`0xB007`, `0xB00C`, `0xB002`). A
stored key of another seed is state 3 whatever the condition of its counter: `lsf_dev_init` keeps P
and the root in RAM also when it refuses the key for its counter, so the seed can be compared.
`lsf_dev_sign_begin` checks the seed against P again at every signature. `lsf_dev_init` costs 302 to
334 perms, 53 to 59 ms, before the first screen (N4 section 2 [N4 ran]); in states 6 and 7 the tag
scan adds up to 1,024.

As built:

- **From the store**: `LSF_LOAD_RING` is state 6, `LSF_LOAD_RING_SIGNED` 7, `LSF_LOAD_TREE` 4,
  `LSF_LOAD_MODE` (a header of another build mode) 4 with no seed check, because no P is loaded for
  it; a ready key 2, a key generation in progress 1, anything else 0.
- **The seed check and its answers.** The state from the store stands only when
  `lsf_dev_seed_check` answers `LSF_OK`. `LSF_ERR_SEED` gives state 3. `seed_get()` false gives
  state 5. **Any other answer gives state 5 too** (after a check of WP3: the first version took
  every answer but `LSF_ERR_SEED` for "this seed's key", so a disturbed answer would have let
  GET_PUBLIC_KEY give out a key of another recovery phrase). The engine has no other answer for a
  loaded header, so such an answer establishes nothing about whose key is stored: state 5 shows no
  key, signs nothing, offers no consent, and is looked at again at the next command. State 0 was
  not chosen for it: it would offer the consent "new" over a stored key that may be another
  seed's, and would stand until the app restarts.
- **The builds that keep the seed** (TEST, flash) check it only for a key that is ready or being
  made, because the engine gives the stored seed only then; for states 4, 6 and 7 the state from
  the store stands (a stored seed cannot belong to another key). A ready key whose stored seed
  cannot be read is state 5.
- **`key_state_get()` is what the commands read** (GET_PUBLIC_KEY, GET_KEY_INFO, GENERATE_KEY, the
  start of a signature). In the build that derives its seed it refreshes the state first, **at every
  call** (after a check of WP3): the seed the OS derives from can change while the app runs, when a
  passphrase is attached to a PIN and the device is unlocked with it, and nothing tells the app. A
  state computed at start would then let GET_PUBLIC_KEY with P1 = 0 give the host the stored key of
  the other passphrase, which 8.5 keeps from it; GET_KEY_INFO would report its count, and
  GENERATE_KEY would offer "resume" for it. The cost is one derivation, one Keccak-256 and one perm
  for each of these commands [not measured on a device]; commands reach the app only while the
  device is unlocked. In the builds that keep the seed nothing can change under the app, and only
  state 5 is looked at again. Whether an unlock can change the seed under a running app was not
  run: Speculos has no lock.
- **After a key generation that ends while the device is locked**, the build that derives its seed
  records state 5 and derives nothing (7.4); the next command refreshes it.
- **The home text is drawn from the state as it was when the home screen was last drawn.** A state
  that a command has refreshed since (5 to 2 after a derivation that failed once; 2 to 3 after an
  unlock under another passphrase) shows on the home screen only when it is drawn again, at the
  end of the next operation. The answers to the host, the consent of GENERATE_KEY and every
  refusal follow the refreshed state. Not changed in this round (WP4's snapshots would show it).

### 8.5 The lifetime counter and the restore problem, stated honestly

**What a user must know, in their terms** (the README of 0.8.0 says it in these words, WP6):

- **The key comes back from your recovery phrase.** On any device with this app at the same scheme
  revision (lean-sphincs commit 898685d) and the same parameter set, the same recovery phrase and
  passphrase give the same key after one key generation (about 100 s [model, 8.1], which the
  consent screen rounds up to "about 2 minutes"): the same public key, and the
  same signature for the same message. The key itself needs no backup besides the recovery phrase.
- **The signature count does not come back, and neither do the first-use records.** They live only
  in the app's storage on this device, which an app update or reinstall erases. After a restore the
  device counts from zero again, and the key's limit of 287,700 signatures then applies to each
  installation, not to the key: the user, or the wallet, must keep track of how much the key has
  signed in all. The device's first signature under each top leaf is checked as any first use is,
  but no longer against what the earlier installation recorded.
- **What the design does about it**: it says so on the consent screen of a new key (9.4) and here;
  it shows and reports the count as "signed here" (the Info page, GET_KEY_INFO); it refuses for good
  a key that has signed and whose count is lost on this device (8.2, U18); it does not restore a
  count. A counter floor given at restore, an authenticated export of the count, and a second key
  under the same phrase are mitigations for later (the last item of this section). **A restore is
  not detected**: on a new or updated device the store is empty, so the restored key reads as a key
  that never signed, starts at 0 and signs; the refusal above covers only a count lost within one
  installation.
- **A different scheme revision or parameter set gives a different key** from the same recovery
  phrase (8.3), on purpose.

The details:

- The key is good for 287,700 signatures, the bound lean-sphincs proves for this profile (README.md:
  584-589; the proof is not checked here). The counter and the 1,024 first-use tags live in app flash.
  **App flash is erased by every app update or reinstall**, and no mechanism that keeps it is
  documented (N1 3.9; question L7).
- With a seed from the recovery phrase, the key comes back after an update or on another device,
  **but the counter restarts at zero and the tags restart empty**. The lifetime bound then holds per
  installation, not per key: this is the price of the seed source the user decided (U2). The top layer's
  records start again: the first signature under each top leaf after a restore is protected by the
  double computation of the middle tree, as any first use is, but no longer by the comparison with
  what an earlier installation recorded. One transient fault is still caught; a fault that disturbs
  both computations alike, which the old tag would have caught, is not. Signing is deterministic, so
  without a fault a restored device signs exactly what the old one signed.
- **How much "per installation" costs** is not in the scheme's proof. The security review's own
  estimate of the FORS term alone (N6 [N6 ran]; an estimate, not lean-sphincs' proof) is about
  2^-146 per forgery attempt at 287,700 signed messages, 2^-140 at twice that, 2^-134 at four times
  and 2^-123.5 at ten times: two installations used in full cost about 6 bits, four about 12, ten
  about 22.
- Within one installation, making the same key again (the same seed, the same store) keeps its
  counter and tags since 0.7.0 (`lsf_dev.c:555-573`). **Replacing the stored key by the key of another
  recovery phrase or passphrase erases them** (8.2, "replace stored"): a user who alternates between
  two passphrases restarts each key's counter and tags at every switch, inside one installation. The
  consent says that the count is erased. The store holds one key; a second store would be another
  88 KB of flash and is not in this round.
- The count the device shows (Info page, "Signed here: N of 287700") and reports (GET_KEY_INFO) is
  therefore the count **of this installation since the key was last made here**. It understates the
  key's use after a restore or a switch.
- Two devices restored from one phrase each count on their own.
- **A fault during key generation can make another key.** The seed is in RAM for the whole key
  generation (about 100 s) in one copy, and P, the root and the surrogates after sub-step 3 too; the
  kept subtree is computed once (README.md: "a fault there gives a consistent other key"). One
  disturbed bit there gives, without an error, a READY key with another public key, under which the
  device's signatures verify (the independent check found it for 32 of 32 flips of the seed at page
  35). Such a key does not come back from the recovery phrase: a restore makes the honest key. Not
  closed in this round: comparing the seed's P and the root again before the READY header (9 perms)
  would see a fault that lasts to the end, but not one in a page of leaves already written, which only
  a second computation of the subtree (568,000 perms) would see. The host receives the public key at
  the end of key generation (8.2, step 5); a wallet can compare it with the one the same recovery
  phrase gives on another device before it registers it.
- One key per recovery phrase: when its lifetime is reached, or its counter is lost after it has
  signed (8.2), there is no second key without another phrase or passphrase. The derivation has a
  key index for that (8.3); no command uses it in this round.
- A key does not survive a change of the scheme revision or of the parameter set (8.3): an app
  update that changes either gives a new key, and the on-chain account must be told.
- **A passphrase and the host.** The app can tell that the stored key belongs to another seed. It
  does not tell the host: GET_KEY_INFO and the status words answer as if there were no key (4.1,
  4.2), so a host learns nothing about other passphrases without the user. The device's own
  screens do say it (the home text, the consent "replace stored"), because replacing a stored key
  without a warning would erase a count silently. Someone who holds the unlocked device can
  therefore see that a key of another phrase or passphrase is stored.
- With a random seed in flash none of this arises, because the key itself does not survive an
  update: the on-chain account would have to change its key at every app update.
- Mitigations for the user to weigh, none in this round: a counter floor given by the wallet at
  restore; an export of counter and tags authenticated by the device; the key index.

---

## 9. UI flows (Nano S Plus; the same calls serve the other families later)

Only SDK use cases, unchanged (`SDK lib_nbgl/include/nbgl_use_case.h:465-597`, implemented for Nano in
`lib_nbgl/src/nbgl_use_case_nanos.c` at the cited lines [read]). On Stax, Flex and Gen5 the same
calls draw touch pages with "Hold to sign" (N2 3.2); nothing specific to them is written in this
round except the icon macros of `ui/display.h`, and nothing of theirs is tested. Tag-value arrays and info lists
are filled in RAM at run time; no pointer is kept in `const` data without `PIC()` (N3 a.3 met a
crash under Speculos from exactly that).

### 9.1 Home

`nbgl_useCaseHomeAndSettings(APPNAME, &ICON_APP_HOME, tagline, INIT_HOME_PAGE, &settingContents, &infoList, NULL, app_quit)` (`:2622`).

| key state | tagline |
|---|---|
| ready (2) | `NULL` (the SDK's default text) |
| ready, at its lifetime | "Key used up:\nno signature left." |
| none (0), damaged (4), no counter record and no tag (6) | "No key yet.\nCreate it from\nyour wallet." |
| interrupted (1) | "Key generation\nnot finished." |
| another seed (3) | "Stored key is for\nanother recovery\nphrase." |
| the seed cannot be obtained (5) | "Key unavailable:\nno access to the\nrecovery phrase." |
| counter lost, the key has signed (7) | "Key cannot sign:\nits counter is lost." |
| TEST build | "TEST BUILD\nnot for real keys" (FAULT build: "FAULT INJECTION\nemulator only", as today) |

The numbers are the key states of 8.4. `app_quit` calls `app_exit()`: wipe, then `os_sched_exit(-1)`.

### 9.2 Settings and info

- Settings: one switch, "Blind signing" / "Enable blind signing\nof raw messages", off by default,
  stored in the settings record (section 10.2). Toggled directly in `controls_callback`, as the
  boilerplate's first switch (`BP src/ui/menu_nbgl.c:97-110`).
- Info: "Version" = `APPVERSION`; "Developer" = `APP_DEVELOPER`, a C string constant of `constants.h`
  ("leanSPHINCS PoC" until the user answers U10); "Signed here" = "N of 287700" (or "no key"): the
  count of this installation, which is why it is not called the key's (8.5). Settings come before
  the info; no radio buttons (R40).

### 9.3 Public key verification

`nbgl_useCaseAddressReview(g_pubkey_hex, NULL, &ICON_APP, "Verify leanSPHINCS\npublic key", NULL, review_choice)`
(`:2900`); then `nbgl_useCaseReviewStatus(STATUS_TYPE_ADDRESS_VERIFIED or STATUS_TYPE_ADDRESS_REJECTED,
ui_menu_main)` (`:2987`). The status wording is the SDK's ("Address verified").

### 9.4 Key generation

Consent: `nbgl_useCaseChoice(&ICON_APP, message, subMessage, confirmText, "Cancel", keygen_choice)` (`:3248`).

| case | message | subMessage | confirmText |
|---|---|---|---|
| new (seed from the recovery phrase) | "Create signing key" | "Restorable from your\nrecovery phrase.\n\nIts signature count\nis not." (two pages) | "Create key" |
| new (flash-seed build) | "Create signing key" | "Not restorable from\nyour recovery phrase." | "Create key" |
| resume | "Finish key creation" | "Continues where it\nstopped." | "Continue" |
| replace stored (another seed) | "Replace stored key" | "The stored key is for\nanother recovery\nphrase.\nIts signature count\nwill be erased." (two pages) | "Replace key" |
| destroy and replace (flash seed) | "Destroy current key" | "A new key replaces it.\nThe current key\ncannot be recovered." | "Destroy and replace" |

These are the texts as built. The words are those first written here; the line breaks are set for
the Nano S Plus, where a page of the choice holds the message as its title and three lines of about
21 characters [seen under Speculos]: "signature count is not." and "another recovery phrase." are
wider than a line. "new" and "replace stored" take two pages, and the SDK shortens the title on
them ("Create ...ey (1/2)"); the empty line of "new" puts what comes back on the first page and
what does not on the second. **"Takes about 2 minutes." is not shown, in either build**: the line
is one character wider than the screen's, and a page of its own was not added (the fallback this
section already named; whether to add that page is decision U21). The progress screen shows the
time passing.

Progress: `nbgl_useCaseSpinner("Generating key\nNN%")` (`:3226`), redrawn when the 5% bucket changes,
from two alternating static buffers (the Aleo app's way, N3 section d). With leaves as sub-steps a
bucket is about 5 s; N7 saw the text change every 8 to 11 s in 10% steps with page units. End:
`nbgl_useCaseStatus("Key ready", true, ui_menu_main)` or `nbgl_useCaseStatus("Key generation failed",
false, ui_menu_main)` (`:2962`). The recovery sentence is what a user must know before the first key
(8.5). Whether a Nano S Plus shows these pages exactly as Speculos does was not checked on a device.

### 9.5 Transaction and message review

SIGN_TX: `nbgl_useCaseReview(TYPE_TRANSACTION, &pairList, &ICON_APP, "Review transaction\nto send LSX", NULL, NULL, review_choice)` (`:2709`).

| tag | value |
|---|---|
| "Amount" | `tx_format_amount(value)`: the digits of `format_fpu64_trimmed(value, 9)`, and " LSX" (the demonstration unit, 5.1) |
| "To" | "0x" and 40 hexadecimal characters, lowercase |
| "Max fees" | `tx_format_amount(max_fee)` |
| "Chain ID" | decimal (`tx_format_u64`) |
| "Nonce" | decimal (`tx_format_u64`) |
| "Memo", or "Memo (1/n)" to "Memo (n/n)" | the memo, one pair for each of its pages, only when its length is not 0 |

The formatters are the transaction library's own (portable, unit-tested and fuzzed; the fuzz target
checks that the amount has the digits of the SDK's `format_fpu64_trimmed` and the integers those of
`format_u64`). The SDK's `format_fpu64` does not write the NUL after the decimals when the value has
more digits than decimals, so it is not called on a buffer that was not zeroed.

**The memo's pages are cut by the device, not by the SDK** (after the blocking finding of the
checks of WP2 and WP3). Handed whole to `nbgl_useCaseReview` as one pair, a memo of several pages
was shown wrongly in some cases: the page starts come from `nbgl_getTextMaxLenInNbLines` (`SDK
lib_nbgl/src/nbgl_step.c:155-171, 248-256` [read]) and the drawing wraps the same text by itself;
when a line break at a space is followed by a word longer than a line the two differ by one line,
and the last line of a page is shown again as the first of the next. [ran by a check and again
here: the 60-byte memo `_AAbcbAb//cbAbc/bAc/Abbcb c_c/Ab_A __/c_AA//cAAcA_/Ab/cbbcA_` was whole on
its first page and its last line was page 2; a 54-byte memo and another of 69 bytes, with different
m, read the same across their pages.] Both functions are the OS's on a device and Speculos' shared
library here, so what a device does is not established (L16). Now `tx_format_memo_pages()` of the
transaction library cuts the memo:

- a line is at most 11 characters: 11 of the widest glyph of the Nano's text font (10 pixels: `@`,
  `M`, `W`, `m` in the SDK's font table) fit the 114 pixels of a line, so that neither the pager nor
  the drawing ever has to break a line;
- a line is the longest that ends at the memo's end or between two bytes that are not spaces: no
  line starts or ends with a space, nothing is added and nothing dropped, and **a line break is
  never a space**. The lines read one after another are the memo, byte for byte, and with the rule
  of 5.1 every space is drawn as a gap inside a line: two different memos never have the same lines.
  The price is that words are cut where a line is full ("rent for De", "cember");
- a page is three lines (the last may have fewer), one pair of the review: its lines separated by
  `\n` in the value, its title "Memo" when there is one page and "Memo (i/n)" otherwise. Each value
  fits one page, so the SDK's pager never cuts a memo. 42 lines on 14 pages for 455 bytes without a
  space; at most 75 lines on 25 pages (`ab c d e f g` over and over: a line of one character, then
  eleven bytes that alternate).

[ran under Speculos on the default build, after the change: the 8 accepted cases of
`doc/TRANSACTION.md`, the memos of the checks, 33 times each of the 94 characters that are not the
space (eleven of each glyph on a line), and 300 random memos: 355 reviews walked, 734 memo pages,
1,906 lines. In every review the lines drawn, as the emulator's text events give them, are the
lines the rule gives and, put together, the memo; no page has more than three lines; the 65 memos
that break the rule of 5.1 were answered `0x6A80` with no review.] The destination,
the hash of a message and the public key hold no space and stay one pair each, wrapped and paged
by the SDK; they were shown exactly in every run of the checks.

Every field of the payload is shown or is a constant (the version): nothing signed is hidden
(R29). On a Nano the review ends with the SDK's "Sign transaction" and "Reject transaction" pages,
each a double press (N3 a.4); the default wording is kept (`finishTitle` is `NULL`), which is also
what Ragger's scenarios look for (N5 4.4). N7 navigated such a review (four pairs, one a value of 72
hexadecimal characters over several pages) while real slices ran. A screen is redrawn between two
slices, never inside one: a press waits for the end of the slice in progress, 98 ms at most by the
model of 7.3.

SIGN_HASH with the setting on: `nbgl_useCaseReviewBlindSigning(TYPE_MESSAGE, &pairList, &ICON_APP,
"Review message", NULL, NULL, NULL, review_choice)` (`:2833`; the SDK adds the "Blind signing ahead"
warning). Pairs: "Hash" = "0x" and the 64 hexadecimal characters of m[0..32); "Domain" = "0x" and
the 8 characters of m[32..36). All 36 bytes, no truncation. Seen under Speculos, and the SDK's
doing: the warning is followed by a page that reads "Reject transaction" although the review is a
message's (`displayWarningStep` takes that page from `getLastPageInfo`, which reads an operation
type that the review sets only later, `SDK lib_nbgl/src/nbgl_use_case_nanos.c:1152-1218, 2298-2328`
[read]); the review's own last page reads "Reject message". On its second page the blind-signing
choice below has its title shortened by the SDK ("This me...r-signed"), and the public key's pages
are titled "Address". None of it is the app's code; WP4's snapshots must expect it (L17).

SIGN_HASH with the setting off: answer `0xB00A`, then `nbgl_useCaseChoice(&ICON_APP_WARNING, "This
message cannot\nbe clear-signed", "Enable blind signing\nin the settings to\nsign it.", "Go to
settings", "Reject message", blind_disabled_choice)`; "Go to settings" opens the settings page
(`nbgl_useCaseHomeAndSettings` with `initSettingPage` 0), the other choice the home screen. This is
how Ledger's Ethereum app is remembered to do it [inference: not read]; DOCS
`integration/design-guidelines/transactions.md:206-210` only show the screen.

### 9.6 Signing progress and the end

- Approval: `review_choice(confirm)` tests `confirm` twice, then calls
  `op_user_choice(OP_CHOICE_APPROVE)` and `nbgl_useCaseSpinner("Signing")`, or
  `op_user_choice(OP_CHOICE_REJECT)` (7.2).
- In `OP_FINISHING`: `nbgl_useCaseSpinner("Signing\nNN%")` when the 10% bucket of
  `lsf_dev_sign_progress()` changes (N7 saw 9 updates in a finish of 22 s). The text comes from the
  engine's state, not from a count of slices.
- Success, **after** the answer is sent: `nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_SIGNED,
  ui_menu_main)` or `STATUS_TYPE_MESSAGE_SIGNED` (about 3 s or any button). The "signed" screen can
  only appear after release (R34).
- Rejection: `STATUS_TYPE_TRANSACTION_REJECTED` or `STATUS_TYPE_MESSAGE_REJECTED`.
- Error: `nbgl_useCaseStatus("Signing failed", false, ui_menu_main)`.

### 9.7 What cannot be tested here

The lock screen and auto-lock (Speculos has none); **lost taps** (Speculos queues every button event:
in N7's test three presses inside one unit of 0.72 s were all handled, in order, when it ended; the
device may not), the tick rate under load and the cost of a redraw on the device; flash write times
(Speculos writes with a memory copy); the code of the OS's side of NBGL on the app's stack (11); the
watchdog of other devices; alignment faults (Speculos does not reproduce them, DOCS
`references/framework.md:91`); every touch device (not targeted now); whether up to 27 s of "Signing
n%" is acceptable to Ledger's reviewers (question L9); whether a device loses a reply as the
emulator does in 7.5 (there the packet is dropped before the app and is not executed); whether
the OS accepts the SLIP-21 derivation of 8.3 (Speculos does, and checks less: 8.3), and what the
OS's USB stack delivers to an app that does not declare U2F (L15); whether an unlock can change
the seed under a running app (8.4); how the device's own text functions count and break lines
(9.5: the memo no longer depends on it, the destination, the hash and the public key still use
the SDK's pager, L16); whether the consent pages of 9.4 look on a device as they do here.

---

## 10. Storage

### 10.1 Layout

One NVM object, so that the engine's store stays at offset 0 of the NVM image
(`tests/emu/speculos_app.py:119` and `tests/emu/speculos_faults.py:51, 99` rely on it):

```c
typedef struct {
    uint8_t store[LSF_STORE_BYTES];   /* 88,064 bytes, 172 pages (lsf_dev.h:13-22, 88-92):                     */
                                      /*   0, 512 the two header slots; 1,024 the kept subtree, 74 pages;      */
                                      /*   38,912 the counter ring, 32 pages; 55,296 the tags, 64 pages        */
    uint8_t settings[LSF_PAGE];       /* offset 88,064: the settings record                                    */
    uint8_t guard[LSF_PAGE];          /* never written: Speculos refuses a write that ends at the end of NVM   */
} app_nvm_t;                          /* 89,088 bytes, 174 pages of 512 (0.7.0: 88,576, main.c:112-116)        */
const app_nvm_t N_nvm_real;
```

`lsf_store_read` and `lsf_store_write` keep the bounds of `main.c:122-145` (inside the store, one
page at most, a bad request does nothing). The settings accessors have the same kind of bound on
their own page. As built there is one check for every access (`nvm_range_ok`: the region inside the
object and before the guard page, one page at most, no addition that can wrap), and the settings
are read from NVM each time they are needed. Speculos writes its `main_nvram.bin` only up to the
last byte the app wrote (10,240 bytes after 18 pages of a key generation, 88,064 with a whole key,
88,072 with the settings record), which is enough for `--load-nvram`.

### 10.2 Versioning

- Engine store: header format version 4 (section 6.8). The pages of the subtree, the ring records
  and the tag records keep their formats (`lsf_dev.c:184-195, 205-252, 262-339`): they are bound to
  the key's P and root by their checks, not to the header's version.
- Settings record: `'L' 'S' 'F' 'P'`, version (1), blind signing (1 byte: `0xB5` = enabled, anything
  else = disabled), 2 zero bytes. A record with another magic or version, an erased page (zeros or
  `0xFF`) or a torn write reads as "disabled": fail closed. It is rewritten at the next toggle. As
  built the two last bytes must be zero as well for the record to read "enabled".

### 10.3 A store written by 0.7.0 or earlier: a clean break, with one carry-over (decision U15)

- A header of version 1, 2 or 3 is never loaded; `hdr_read` already takes another version for no
  header (`lsf_dev.c:159-161`). An app update erases NVM anyway (section 8.5), so on a device there is
  nothing to migrate as far as is known. If such a header is nevertheless found, its slot is zeroed
  at start, because it holds a seed and SK.prf, and the app has no key. In practice this serves
  emulator images; it is kept because it is one page write against a seed left in clear.
- The ring and the tags are bound to the key, so the rule of 0.7.0 carries them over by itself: if
  the same seed makes the key again under 0.8.0 (only a TEST build with the same host seed can), a
  key that has signed keeps its counter and its tags, and a key that has not signed gets its record
  of 0. Scheme and parameters are the same, so the counter and the tags mean the same.
- Why version 3 headers are not read as keys: a READY header of 0.7.0 does not promise a counter
  record, so an unused 0.7.0 key and a 0.7.0 key whose ring was erased look alike. That is the gap
  being closed.
- Tests: `tests/signer/oldstore.py` and `tests/emu/speculos_oldstore.sh` add the store of 0.7.0 (built
  from git `93250f2`, as they build 0.5.0 and 0.6.0 today): no key, nothing signed, no fault, both
  header pages zero afterwards; a key generation over it gives the vectors; with the same seed, the
  counter and the tags of the 0.7.0 key are kept. `oldstore.py` also gives a 0.7.0 store of mode
  `'D'` (the 0.7.0 signer built natively without `LSF_TEST_MODE`) to an engine built as the SLIP-21
  build (`LSF_SEED_STORED=0`): no key, both header pages zero afterwards. As built (WP1): each old app's
  three stores (a key that has signed, a key generation begun over it, a key just made) go through
  those checks, and a key generation of vector key 1 over each of them gives its key, counter 0 and its
  first vector signature; every old store goes to the default engine, to the one under ASan+UBSan and
  qemu and to the `LSF_SEED_STORED=0` engine, and a 0.7.0 `'T'` store to the default one.
  `speculos_oldstore.sh` is WP5's.
- **Open, for the user** (found by the checks of WP1): a build that keeps no seed (`'S'`) zeroes the
  headers of versions 1 to 3 only. Given a valid version-4 header of another mode that holds a seed
  (`'D'`, `'T'`), it reports `LSF_LOAD_MODE` and writes nothing, so that seed stays in clear until the
  second header write of a new key generation; a version-3 header with one bit of its magic or of its
  version byte wrong is not recognised as old and is not zeroed either. On a device an installation
  erases NVM, so neither case should be reachable there [inference]. Zeroing, in an `'S'` build,
  every header slot that is not a valid header of its own mode and whose seed field is not zero would
  close both (one page write); it is not done until decided.

### 10.4 Wear and torn writes

Against **200,000 erase cycles a page**, Ledger's own figure for the ST33K1M5 and the ST45M (given to
the user), counting one erase per page write (README.md:377-380): a counter page is written 8,991 times
over a key's life (287,700 / 32; 4.5%), and once more at key generation; a tag page 17 times per key;
a header page 19 times and a subtree page once per key generation; the settings page once per
toggle. Headers are written alternately in two slots; the counter is a ring whose newest valid
record counts; a tag that fails its check refuses its leaf. A torn write of a tag page can make up
to 16 top leaves refuse (README.md:274-278). `nvm_write` is assumed not atomic; what it guarantees
across a power cut and the real page size (512 in `SDK target/nanos2/script.ld:32`, 64 in the
documentation) are question L8. On a Nano X (256-byte pages) one store page is two flash pages: the
reasoning must be redone there.

Signer state is not put in the SDK's app storage (`ENABLE_APP_STORAGE`): if the OS ever restores
it, the counter and tags would roll back (N3 section e).

---

## 11. Budgets on the Nano S Plus

| | app 0.7.0 (measured, `dist/budget-test.txt`, `budget-device.txt`) | 0.7.0's engine with an NBGL review, a spinner and the scheduler (N7 2.6 [N7 ran]) | this design [estimate] |
|---|---|---|---|
| RAM, globals | 8,448 of 40,960 (`G_dev` 6,992) | 8,916 (256 of them a measurement block) | about 10.5 to 11 KB |
| left for the stack | 32,508 | 32,040 | about 30 KB |
| deepest stack | 4,088 test build, 4,072 device build, by the static estimate and by the emulated high-water mark (README.md:369-373); 3,072 of it the scrub pad | 4,104 by the static estimate and by the measured high-water mark; 27,936 bytes of the stack area never touched | about 4.2 KB |
| flash | 131,653 of 409,600: code 42,816, NVM 88,576 | 136,758: code 47,884, NVM 88,576 | about 150 to 160 KB: code 60 to 70 KB, NVM 89,088 |

Where the estimate comes from: the engine about 7,240 bytes (6.2); the SDK's three I/O buffers 818
and NBGL's state on the app's side about 412, both already in 0.7.0, which links NBGL for its home
screen (N7 2.6); the round constants 192; and what the shell adds: the reception buffer 510, the
parsed transaction with the memo's display string about 520, the other display strings (an address,
two amounts, the public key, a hash, two progress texts) about 330, pairs, lists, the operation
context and the settings about 300. The boilerplate's whole shell is 27 to 28 KB of code (N4 8.2, not
re-read). There is no heap (3.4).

Stack: the engine is called from the main loop, the shallowest point, and NBGL calls are not
nested with it: `app_main` > `op_pump` > `lsf_dev_keygen_step` (832) > the scrub pad (3,072); without
the pad the deepest callee path is 1,912 bytes below `lsf_dev_sign_step` (`dist/budget-test.txt`).
Limit of the measurement: Speculos runs the OS's side of NBGL and the syscalls in host code, so code
of the OS that a device runs on the app's stack is in neither figure (N7 2.6 [inference]).

To be measured by WP3 and WP5: `scripts/elf-budget.py`, `scripts/stack-estimate.py`,
`tests/emu/speculos_app_stack.py`, and Ragger's `--get-stack-consumption` on the `stack` use case
(N5 4.7). **Acceptance: globals at or under 13,000 bytes, deepest stack at or under 6,000.**

**As built (WP3, after its checks; `scripts/build.sh`'s budget files, nothing measured on a
device).**

| | default build | TEST build |
|---|---|---|
| flash | 152,654 of 409,600: code 63,312, NVM 89,088, install parameters 78 | 155,736: code 66,296, NVM 89,088, install parameters 88 |
| RAM, globals | 11,124 of 40,960; 29,832 left for the stack | 11,204; 29,752 left |
| deepest stack, static estimate | 4,000: `main` > `standalone_app_main` > `app_main` > `op_pump` (64) > `lsf_dev_keygen_step` (736) > `lsf_stack_scrub` (3,088) > the canary's exit path | 4,072: ... > `apdu_dispatcher` > `lsf_test_dispatch` (112) > `lsf_dev_keygen_step` > the scrub |
| deepest stack, emulated high-water mark (the method of `tests/emu/speculos_app_stack.py`) [ran on these builds] | 3,964 after a whole key generation, public key reviews, signatures, a rejection and SIGN_HASH | 4,012 after a key generation and signatures through CLA `0xE1` and one through the screen |

The globals are at the top of the estimate above. Before the memo's pages (9.5) they were 10,340;
the pages added 784 bytes: 530 for the lines in place of one string of 456, 25 page titles of 13
bytes, and 30 pairs of 16 bytes in place of 6. The largest are `G_dev` 7,204 (7,244 with the statistics), the reception buffer 520, the
memo's pages 530, the SDK's three I/O buffers 818, the pairs 480, the titles 325. With the stack
protector the scrub's frame is 3,088 bytes.

If RAM is short (not expected here: about 25 KB stay unused; it matters for the Nano X's 28 KB):
memo limit 455 to 128 (about 650 bytes); one progress buffer instead of two; the scrub pad sized to
the measured high-water mark; statistics off (40 bytes, already so in the default build).

---

## 12. Tests

### 12.1 Native signer tests (`tests/signer/`, kept and extended; WP1)

`tests/signer/run.sh` keeps all it does (`run.sh:1-62` [read]): the scheme layer alone on known
answers and against `ref.py`; the vectors byte for byte (3 keys, 12 signatures, `long_walk`) natively
and under ASan and UBSan; the stores of apps 0.5.0 and 0.6.0; `LSF_LIFETIME=3`; `LSF_GRIND_UNIT=8`;
fault injection and its three variants; the 21 mutants; and the same as Thumb-2 with the assembly
Keccak under qemu. Baseline on the unchanged tree, without the qemu part: 876 PASS lines, 0 FAIL, 5
min 4 s (N4, last section [N4 ran]).

What each existing test needs (from N4 7, checked against the files):

| test | depends on | with the new engine |
|---|---|---|
| the vectors (`check.py` through `lsf_cli.c:142-150`) | begin, steps until not `LSF_MORE`, `lsf_dev_signature` | `lsf_cli`'s `sign` passes the stored seed and approves right after the begin: the old command keeps its meaning. The bytes do not depend on the slicing |
| `check.py`'s step counts with one unit a step (186-199, 391-405) | 0.7.0's units | rewritten: at budget 1 a step is one sub-step, and their number is computed from the reference's walk and counters (2 w walk digests, 2 x 16 x 1,024 FORS leaves, twice each counter search, 96 or 128 one-time keys, the top key, the verification) |
| `check.py`, the signature of 4 steps of 60,000 (371-382) | `LSF_SLICE`, the total 189,678 | the total grows by 3 and by the walk run again, still 4 steps |
| `check.py`, key generation with the state re-read after every step | a step = at least a page | budget 16,000 (the contract of `lsf_dev_keygen_step`) |
| `check.py:328-341`, the ring erased | "NOT DETECTED" | flips: no key (`LSF_LOAD_RING`, or `LSF_LOAD_RING_SIGNED` when a tag of the key is present), `sign` refused in both; with the ring put back, the counter is back |
| `faults.py`: every point, `wfault`, the variants | `fault N`, write 1 = the tag, write 2 = the counter (327-357) | unchanged; its last check (430-441) flips: the disturbed walk is refused, nothing released, the counter unchanged, the same message then signs with the honest R. Points 35 to 41 are added (6.9). In the variant with every `LSF_CM_*` off, point 34 is still refused (R is derived again and the verification is not an option), point 35 is released, and points 38 to 41 are refused as in every variant |
| `mutants.py`, 21 mutants | exact source text (`mutants.py:30-117`); each old text must occur once or the script stops | **every anchor is updated in the same change that moves its text**; what each mutant takes out stays the same; a mutant is never weakened to make it apply. Ten new mutants, below |
| `oldstore.py` | apps 0.5.0 and 0.6.0 from git | adds 0.7.0, in TEST mode and in mode `'D'` (10.3) |
| `kat.py`, `lsf_kat.c` | the public functions of `lsf.c` | unchanged; one known answer added: R0 + n against n times `lsf_rand_next` |
| `costs.py` | nine phase columns, the totals | the totals of 6.4 and 8.1 |
| `evm_check.py` | signatures only | unchanged |

`lsf_cli.c` gains the commands `signb M BUDGET` (begin and steps until `LSF_WAIT`; prints the steps
and the largest), `approve [TOKEN [M]]` (the right token and message unless others are given),
`abort`, `finish BUDGET`, `sigbuf` (the buffer, also when not released), `storesum` (a hash of the
store), `opzero` (1 if the buffer, the operation state, the seed, SK.prf and the approval word are
all zero), `ramfind HEX` (1 if these bytes occur anywhere in `lsf_dev_t`) and `flip NAME` (one bit of
`approved`, `checks`, `checks_n` or the carried FORS state). As built (WP1) it has more: `sbegin M
[SEED]` (`self`: the message and seed of the signature in progress, as pointers into `*d`), `sstep
BUDGET [COUNT [PHASE]]`, `state`, `snap` and `restore` (a copy of the store), `build` (the size of
`lsf_dev_t`, `LSF_STATS`, `LSF_GRIND_UNIT`, `LSF_SEED_STORED` and the header's mode byte), `signr`,
`keygenr` (a budget drawn for every step), the optional WHEN of `sign`/`signr` (approve after N steps
or at `LSF_WAIT`), `wipe`, `kgbegin`, `kgresume`, `kgstep BUDGET [SUB]`, `kgstate`, `kgcut` (a power
cut at the N-th write), `seed`, `seedcheck`, `storedseed`, `storefind`, `setw` (a counter word),
`sprog` and `kgprog` (the progress functions, read after every step: lowered, largest before the end,
value at `LSF_WAIT`), `stackpat`, `stackhits`, `stackplant` (the stack below the harness's calls
searched right after each step, and its control), and `flip` with `fors`, `left`, `pos`, `next`,
`height`, `sp`, `approved`, `checks`, `checks_n`, `ckboth` (both encodings), `count`, `op`, `status`,
`kgleaf`, `kgsub`, `kgitem`, `kgflags`, `kgcheck`. `storesum` is FNV-1a, not a cryptographic hash: a
sum made with the signer's sponge would move the permutation count the harness reads; `opzero` also
covers key generation's progress words. Every build of `lsf_cli` defines `LSF_TEST_HARNESS=1` (6.6).
New script `tests/signer/slices.py`:

| test | passes when |
|---|---|
| budgets | budgets 0, 1, 12, 285, 500, 556, 570, 1,700, 60,000, 2^31, 2^32 - 1 and a random budget per step each give the vectors byte for byte and the same perm totals, in total and in each of the nine phases, at a first and at a later signature, approved before the first step, at a step drawn and at `LSF_WAIT`; every budget from 1 to 5,000 (`--sweep`); outside `--quick`, each of the 12 vector signatures at the fixed budgets and at one drawn budget per step. Key generation: budgets 0, 1, 12, 285, 500, 556, 570, 588, 1,105, 1,150, 1,700, 15,465, 16,000, 60,000, one step, and drawn budgets give vector key 0 (`--quick`: 570, 1,105 and 16,000, where the sizes 39 and 588 of the rule decide a step); keys 1 and 2 at 570 |
| slice bound | no step before approval does more than max(budget + 14, 556) units, none after more than max(budget + 14, 865), none of key generation more than max(budget + 30, 588); the number of steps and the largest of each class are those of a model of the rule written from the reference's walk and counters (and from 8.2 for key generation); a key-generation step of budget 16,000 from a page's first leaf does 15,465 units, and one from the start of the last unit at most 15,457 |
| wait | without approval the steps end in `LSF_WAIT`, never `LSF_OK`; `lsf_dev_signature` is NULL |
| held back | at `LSF_WAIT` bytes 0 to 17 and 4,674 to 5,645 of the buffer are zero, R is nowhere in `lsf_dev_t` (`ramfind`), and the rest of the buffer equals the vector |
| no write | the store is unchanged between the begin and `LSF_WAIT`, and after an abort |
| abort | after `abort` in each phase, also in the middle of a FORS tree, `opzero` is 1; the same message then signs to the vector |
| approval timing | approval before the first step, at a random step and at `LSF_WAIT` give the same bytes |
| gate | with the approval word, the approval bit, `checks` or `checks_n` disturbed one at a time at `LSF_WAIT`, no signature is released and no flash is written; each bit the gate asks for taken out of both encodings where only the gate is left to ask for it (FORS, BOTTOM, MIDDLE at a first use and COUNTER0 to 2 before `TOP`; `TOP_LEAF` and `WALK` before `VERIFY`; `APPROVED`): refused; with the approval word or `LSF_CK_COUNTED` disturbed after `LSF_OK`, `lsf_dev_signature` is NULL |
| approve | `lsf_dev_sign_approve` with another token, or with an m that differs in one bit: `LSF_ERR_FAULT`, `opzero` is 1, no flash written; with no signature in progress: `LSF_ERR_SEQUENCE` |
| carried state | one bit of the carried FORS state flipped in the first or in the second computation: refused (`LSF_ERR_FAULT`), nothing released; `lsf_dev_keygen_begin` over a signature stopped inside a FORS tree wipes it |
| seed | a wrong seed is refused at begin (`LSF_ERR_SEED`); with `LSF_SEED_STORED=0` the store never contains the seed or SK.prf, and in a build that keeps the seed it is only in the headers' seed fields (every 8-byte window of both searched in the whole store); SK.prf is not in `lsf_dev_t` between the begin and `R_OPEN`; the header's mode byte is the build's (`'T'`, `'D'`, `'S'`) |
| sequence | `LSF_ERR_SEQUENCE` from a step whose `op` or `key_status` is disturbed wipes the operation and its seed; a begin given pointers into `*d` (the message and the seed in progress) signs that message |
| stack | right after each step, the 16 KB below the harness's calls hold no 8 bytes of any randomizer of the walk (in the walk and in the walk run again, steps of 1) nor of the first 64 secrets of FORS tree 0 (steps of 137); the control, bytes the harness leaves there, is found. (x86-64 and qemu's Thumb-2 frames; not under ASan, whose frames are larger than the 3,072 bytes the scrub covers: a randomizer is left 3.8 KB down there. The device's frames are read from the `.su` files) |
| progress | `lsf_dev_sign_progress` never lower after a step, below 1,000 until `LSF_OK`, 1,000 at it, the same value at `LSF_WAIT` for every budget; `lsf_dev_keygen_progress` likewise, and after each page the value this test computes from the units |
| key generation | budgets as above give the vector keys; a restart after every step of 16,000 (`lsf_dev_init` then `lsf_dev_keygen_resume`) too; the counter record of 0 is there; making again a key that has signed keeps its ring and tags byte for byte; a power cut at every write (lost, landed or torn) resumes to the same store; a write of a page of leaves, of a page of nodes or of a tag page lost or with one bit wrong ends in `LSF_ERR_STORE` with no READY header and resumes to the key; a stored page of leaves damaged after the 36 pages puts the header back to that page and resumes to the key; a header numbered 0xFFFFFFFE resumes to a READY header numbered 0 that the store read again takes; one bit of the progress words of a key that has signed (sub-step 5 made 6 or 7, its item made 1,024, sub-step 4 made 8, the decision word) never writes over its ring and tags |
| counter lost | the ring erased and no tag: `LSF_LOAD_RING`, and a key generation gives the key a record of 0. The ring erased with a tag present: `LSF_LOAD_RING_SIGNED`, `sign` refused, and a key generation ends with `LSF_ERR_STORE` at sub-step 5 with the ring, the tags and both header slots as they were at the start of that sub-step (no READY header) |

New mutants, each of which must make the named test fail: R copied into the buffer where the walk ends
(`slices`, "held back"); `R_OPEN` taking a kept copy of the first walk's R instead of walking again
(`faults`, point 34); the walk not run again, R0 + `u.s.attempts` taken and the check bit set
(`faults`, point 35); the gate without the approval bit (`slices`, "gate": the approval bit taken out
of both encodings; a word lost after row 5 is refused by rows 11 and 12 with the same outcome, so the
word's test at the gate has no mutant of its own, 6.6); row 11 without its approval test (`faults`,
point 40 at a first use: the store must be unchanged); row 12 without its approval test (`faults`,
point 41, and point 40 at a later use: the counter must be unchanged); rows 13 and 14 without
`LSF_CK_COUNTED` (`faults`, point 38); `lsf_dev_sign_approve` without its test of the token and of m
(`slices`, "approve"); an abort that leaves the carried FORS state (`slices`, "abort"); no record read
as 0 (`check`, the erased ring). `mutants.py` gains the test kinds `slices`, `faults-sliced`
(`faults.py --budget 137`: every fault again in a signature made in steps) and `slices-noseed`
(`slices.py --quick` on the `LSF_SEED_STORED=0` build). The first design had one mutant "the gate
without the approval"; it could survive, because the tests on either side of the gate stop a
signature too (N6): hence one mutant per test, each with the disturbance that only that test stops.

**As built (WP1): 89 mutants** (21 of 0.7.0, the 10 above, and 58 more, each failing a check about
what it takes out): the bounds of every run of the slice rule (the walk, the walk run again, FORS
leaves, counters and their second runs, the nodes and tag pages of key generation) and its fit test
(signing and key generation, the sizes 588 and 39 of key generation); the carried FORS state derived
again, not tested, left by an error, a begin or an abort; R not wiped at the landing; `R_OPEN` without
its approval test or its check bits; `TOP` and `VERIFY` without theirs; the signature readable
without the approval; the check bits in one encoding; `LSF_OK` leaving the working values; each bit of
the gate (bottom, middle, counter 0 to 2, top leaf); the counter in one encoding; a lower tree's leaf
not taken, a sub-step without progress, a lost approval word that waits; the begin without its seed
check, the wipes leaving the seed, `LSF_OK` leaving the seed, SK.prf kept by the begin, the seed
loaded by `lsf_dev_init`, old headers not zeroed, the resume without its seed check, the seed stored
in every build, the end of key generation leaving the seed (and only the seed); key generation without
the record of 0, the tags not scanned at load, sub-step 5's refusal late (the record test before the
READY header refuses a sub-step later) and both refusals missing, the progress words not wiped, the
header written before its page, the pages and the tag records not read back, a bad page of leaves not
redone, the decision word of sub-step 5 not asked for; `lsf_dev_keygen_begin` keeping the operation;
no stack scrub; `LSF_ERR_SEQUENCE` leaving the operation; the header's sequence number compared as an
integer; a begin that wipes before it copies its message.

`tests/signer/run.sh` as built also runs: the engine compiled as a device build (no
`LSF_TEST_HARNESS`): it compiles with its defaults and has no `lsf_dev_reset`, and with each
countermeasure off, `LSF_LIFETIME=3` or the injector it stops at the `#error` of 6.6; a build without
`LSF_STATS` (`slices.py --quick`); `LSF_SEED_STORED=0` (`check.py --quick`, `slices.py --quick`, the
old stores); `LSF_TEST_MODE=1` (header mode `'T'`: `check.py --quick`, `slices.py --quick`);
`slices.py --quick` under ASan+UBSan, with `LSF_GRIND_UNIT=8`, in each fault variant (the off
variant built with `-DLSF_CM_WALK_RECHECK=0` too) and under qemu; `faults.py --budget 137` natively and
under ASan+UBSan; `keccak_rc.py`; `keccak.c` compiled for Thumb-2 with every warning an error.

`tests/signer/costs.py` gives the new totals (sections 6.4 and 8.1).

### 12.2 Unit tests (`unit-tests/`, cmocka; WP2, WP1, WP3)

Host build, `-Wall -Wextra -Werror -g -O0 --coverage -fsanitize=address,undefined -fno-sanitize-recover=all
-fno-omit-frame-pointer` (without `-fno-sanitize-recover=all` UBSan prints its report and the test still
passes). The engine's tests define `LSF_TEST_HARNESS=1` (6.6).

| directory | owner | what |
|---|---|---|
| `unit-tests/tx/` | WP2 | `transaction_deserialize`: every field, each boundary (memo 0, 1, 455, 456; total 55, 510, 511), wrong version, non-printable memo, short and trailing bytes; the formatters; split reception: order, repeated and skipped index, bad P2, empty chunk, overflow, reset by chunk 0. As built also: the 255-chunk limit, another INS, NULL arguments, and **every byte of the reception's state zero after each error** (the test compiles `reassembly.c` into itself to see the static state; before, a reception that forgot to wipe its buffer passed every test: a check of WP2 showed it with a mutant); **the memo's rule** (5.1) against a second statement of it for every string of up to 20 bytes over one letter and the space, its refusals through the parser; **the memo's pages** (9.5): exact texts, every property of the layout (the bytes in order and nothing else, lines of 1 to 11 characters with no space at either end, each line the longest allowed, pages of 3 lines) for every such string, for 20,000 pseudo-random memos and for the worst case of 75 lines, the exact size needed and one byte less; the cases of `doc/TRANSACTION.md` (`tx_cases.py`, which states the rule and the layout a third time in Python) with their m and their pages |
| `unit-tests/engine/` | WP1 | the slice rule (runs stop at their limit, a whole sub-step does not start when it does not fit, **a `done` above the budget gives the limit 1 and never a wrapped value**); abort and wipe; the gate helpers and the two encodings of the check bits; the FORS state's consistency test; as built also the approval and `R_OPEN`, the seed, key generation's sub-steps and their disturbed progress words, sub-step 5's decision word, the headers' sequence numbers, and both progress functions (monotonic, in range under disturbed words) |
| `unit-tests/app/` | WP3 | the dispatcher (every INS: bad CLA, INS, P1, P2, Lc); `op` with a fake engine and fake I/O and NBGL: each transition of 6.5 and 7.2, the latched failure, reject at each state; **the choice word**: a word that is neither constant is a rejection, and the token and m handed to the fake engine are the stored ones; **the lock**: no slice, no begin and no release while the fake says "locked", the engine aborted and the request kept, the signature begun again and the key generation resumed after the unlock; **the credit**: the third start in a row computes no slice until an approval completes, and a released signature restores it; **the unexpected packet**: from no state does it lead to home without the user's choice or approval; `rx_kind`: an event, each of the three APDU types, any other type (answered `0x6901`, not parsed); `app_exit` wipes, also when reached from the exception path; the seed derivation of 8.3 (`seed_kdf`, stage 1's last step) against the known answer of 8.3: the SLIP-21 key k of Speculos' default recovery phrase in, SK.seed out, both produced by `unit-tests/app/seed_kat.py` (Python's `hashlib` and `hmac` and the Keccak-256 of `tests/signer/ref.py`, no code of `seed.c`; it prints the two values, which are written in the test and must equal those of 8.3); `seed_get()` with a fake derivation call: the path words, `path_len` 12, the curve and mode arguments, `out64` wiped, and every failure of the call giving `false` and a zeroed seed; m derivation against a known answer; every cell of the table of 4.2; SIGN_HASH's two refusals; the GENERATE_KEY table with every key state; the home text of every key state; the settings record (erased, torn, other version). As built also: the lock at the end of a key generation (no seed derived, state 5); and, after the checks of WP3: a key of 32 zero bytes answered with success, written or not (refused, nothing hashed); every answer of the seed check that is neither "this seed" nor "another seed" (state 5); **the seed changing while the app runs** (`key_state_get`: the stored key is then not given out, not counted, not offered for "resume"); rule 2 in the main loop (an APDU that does not parse, a packet of another type); rule 5 for the test commands that are then refused; the review's pairs of each case of `doc/TRANSACTION.md` with the memo's pages, and their wipe |

WP0 writes the top-level `unit-tests/CMakeLists.txt`, which adds each sub-directory that exists; each
package owns its sub-directory, fakes included (`unit-tests/app/fakes/` for I/O, NBGL, OS and the
engine). `unit-tests/tx` and `unit-tests/app` compile files of the SDK's `lib_standard_app` (`buffer.c`
and what it calls, `parser.c`, `format.c`) and take `include/status_words.h`: the SDK is
`-DBOLOS_SDK=<dir>`, else the environment's `BOLOS_SDK`, which Ledger's builder image sets (in the
overlay it is the image's `/opt/nanosplus-secure-sdk`, whose files used here are byte for byte those
of the pinned SDK [WP2 compared them]). `unit-tests/app` is built four times, as the default build,
the build without precomputation, the flash-seed build and the TEST build have the shell, and
`test_seed` three times. The fake `cx_keccak_256_hash_iovec` uses the engine's sponge, and so does the fake
`cx_keccak_256_hash` that `seed_kdf` calls in the host build (`unit-tests/app/fakes/`:
`lsf_sponge_init`, `lsf_sponge_absorb`, then `lsf_sponge_final` with the Keccak padding byte `0x01`,
`ledger-app/src/crypto/lsf.c:18, 147-197`). The fakes are checked by the known answer itself, which
the host computes with `ref.py`, not with the engine.

### 12.3 Functional tests (`tests/standalone/`, Ragger and Speculos; WP4)

On the **default build** (what CI builds), key from Speculos' default recovery phrase through
SLIP-21 and the derivation of 8.3. The client computes the same seed on the host and runs
`tests/signer/ref.py` on it, so the public key and **every signature are checked byte for byte**,
and with `ref.verify`. This checks the two stages of 8.3 together: stage 1 (recovery phrase to
SK.seed) by the client's own computation, stage 2 (SK.seed to keys and signatures) by the reference.

**Time.** The app runs one slice per tick and Ragger's navigator pauses the ticker (N3 section g, N5
4.5). The client therefore has `run_ticks(backend, n)` (pause, n single ticks, resume) and
`slices_to_wait(walk, counters, first_use)`, the slice rule applied to what the reference says about
the message: 257 slices for the expected signature, 289 at a first use, at the review budget of 500
[model]. Under Speculos a slice of 500 perms takes about a millisecond (N7 section 1), so a
signature's ticks take seconds, and a key generation's 520 too.

**The key is made once.** Ragger starts one Speculos per test (N5 4.2), and a key generation is
about 520 ticks. A session fixture runs the key-generation test first, with `--save-nvram`, and
keeps the resulting `main_nvram.bin`; every later test that needs a key starts its Speculos with
`--load-nvram` on a copy of that file, through the fixture `additional_speculos_arguments` (N5 4.7
[N5 ran]). The file name is fixed per current directory, so each test runs in a directory of its
own under pytest's temporary path. The virtual environment is `env/full-app/venv-ragger`, made from
`tests/standalone/requirements.txt` (a new sub-directory of our own in the shared `env`).

**Navigation.** Spinner and progress screens are never in a snapshot, and no test waits for a
spinner's text: after an approval at `LSF_WAIT` the pump finishes in the same loop turn and the
spinner is never published by the emulator (N6). The client's helper `review_then(choice)` walks
the review with `navigate_until_text_and_compare` up to the SDK's "Sign transaction" or "Reject
transaction" page, comparing every review page with the golden files, presses both buttons with
`screen_change_after_last_instruction=False` (ragger 1.50.0 `navigator/navigator.py:449` [read]), and
takes no picture of what follows. The end of a flow is checked by the answer and by the home
screen's text.

| test | flow |
|---|---|
| menu | home without key, home with key, settings (toggle on and off), info with the count |
| version, name, key info, errors | every command: wrong CLA, INS, P1, P2, Lc; GET_SIGNATURE with nothing to read; SIGN before a key (`0xB007`) |
| key generation | consent accepted: spinner, "Key ready", the key equals the reference; consent rejected: `0x6985`, still no key, NVM image unchanged; a second GENERATE_KEY: `0xB009` |
| **the seed from a recovery phrase, end to end** (8.3) | for Speculos' default phrase and a second known phrase, "all" twelve times, each written in the test file (never a user's): the host recomputes stage 1 from the words with `slip21_seed()` (BIP39 by PBKDF2-HMAC-SHA512 and SLIP-21 by HMAC-SHA512 from Python's `hashlib` and `hmac`, `seed_kdf` with the Keccak-256 of `ref.py`; no Ledger library and no code shared with `seed.c`), and stage 2 with `ref.keygen` and `ref.sign`; the device's public key after GENERATE_KEY, and one SIGN_TX signature, equal the host's byte for byte. The test file also holds, for the default phrase, the 32-byte SLIP-21 key, SK.seed and P ‖ root as known answers, so that a change in either stage on either side shows which stage moved. `unit-tests/app` checks `seed_kdf` against the same SK.seed. **A third case, with a passphrase**: Speculos takes no passphrase with a mnemonic (`speculos/main.py:351-357`), so it is started with `--seed hex:` and the 64-byte BIP39 seed of the default words with the passphrase `TREZOR`, computed by the test; the device's key equals the host's for `slip21_seed(default words, passphrase="TREZOR")` and differs from the key without passphrase (the vectors of 8.3) |
| key generation resumed | Speculos stopped after some ticks with `--save-nvram`, restarted with `--load-nvram`: home says not finished, GENERATE_KEY shows "resume", the key equals the reference |
| public key | silent; shown and confirmed; shown and cancelled |
| **sign, approve after the computation** | review appears; `run_ticks(slices_to_wait + 5)`; `review_then(approve)`; ticks until the answer; signature = reference; the count is 1. (That only the held-back part was left is shown on the TEST build by `speculos_sched.sh`, 12.4, which can count perms; the default build cannot) |
| **sign, approve before the computation** | `review_then(approve)` as early as the navigator allows (it sends a few ticks of its own, so a few slices have run); then ticks until the answer; **same signature bytes**; the review pages are compared with the same golden files as the previous test. The same test on the `no_precompute` build (local) covers "everything after approval" exactly |
| sign, reject | at the first page and at the last page, before and after `slices_to_wait` ticks; `0x6985`; NVM image equal before and after (`--save-nvram`); the count unchanged; the same transaction then signs to the reference |
| sign, first use then again | two messages under one top leaf (found with the reference's walk): both equal the reference; the count is 2 |
| three rejections, then an approval | three SIGN_TX rejected in a row, a fourth approved: every answer as expected and the fourth signature = reference. (That the third and the fourth computed nothing before approval is shown on the TEST build, 12.4) |
| second command during a review | a GET_VERSION sent while the review is on screen, and one during the finish, get `0x6901`; the operation then completes normally |
| a command right after approval | at `LSF_WAIT`, the approving press and a GET_VERSION are sent back to back: the host must get the SIGN answer, and for the command either its answer or `0x6901`. A missing reply (7.5) is reported with where it is lost, and the test then records it as a known behaviour of the emulator or of the SDK. To meet the loss the test must race the last slice: the ticker paused, the signature approved at once, and at each tick the command sent from a second thread a few milliseconds after the tick (7.5); it then also checks that a lost command was not executed |
| transaction limits | memo empty, memo 455 bytes in 3 chunks, chunk order violated, 511 bytes, bad version, bad memo byte, a memo that breaks the rule of its spaces |
| **the memo on the screen** | for each case of `doc/TRANSACTION.md` and for random memos that keep the rule: the review is walked, and the lines of the memo's pages as the emulator's events give them, put together, must be the memo byte for byte; no line starts or ends with a space; each page has at most three lines. A comparison of text, not only golden pictures: the pictures of a wrong page look as plausible as those of a right one (9.5) |
| blind signing | setting off: `0xB00A` and the choice screen (both choices; a GET_VERSION while it is up is answered); setting on: the SDK's warning dismissed (its second page reads "Reject transaction", the SDK's doing, 9.5), then `review_then(approve)`, signature = reference; reserved domain: `0xB00B`, also with the setting off; reject |
| read-out | chunks out of order and twice; after a new SIGN_TX first chunk the old signature is gone (`0xB005`); after a GET_PUBLIC_KEY with P1 = 1 too; after one with P1 = 0 it is still there |
| another recovery phrase | Speculos started with `--seed` and a second mnemonic on the NVM image of the first: the home text says the stored key is for another phrase; GET_KEY_INFO reports state 0 and a count of 0; GET_PUBLIC_KEY and SIGN_TX answer `0xB007`; GENERATE_KEY shows "replace stored"; accepted, the key equals the reference for the second mnemonic and the count is 0 |
| key states on the home screen | NVM images prepared by the test (one page of the subtree damaged; the ring erased; the ring erased with a tag present; an interrupted key generation): each home text of 9.1, GET_KEY_INFO's state, and for the ring erased with a tag present GENERATE_KEY = `0xB002` |
| flash-seed build (local only) | on the `flash_seed` build: key generation; a signature that `ref.verify` accepts under the returned public key; the key is the same after a restart; GENERATE_KEY with P1 = 1 shows "destroy and replace" and gives another key |

Not reachable through the screen of any build, and covered by the unit tests of `app` with a fake
engine: "Key generation failed" (a TEST build, the only one with the fault injector, refuses
GENERATE_KEY), and the home texts "Key used up" and "Key unavailable" (a TEST build shows its own
home text). "Signing failed" through the screen and a lifetime of 3 are in 12.4.

Snapshots: `tests/standalone/snapshots/nanosp/<test>/NNNNN.png`, made with `--golden_run`, reviewed
by eye, committed.

**Lock**: cannot be shown under Speculos (section 9.7); it is covered by the unit test of the pump
with a fake PIN state and by the device session.

`tests/standalone/conftest.py` carries the ten-line replacement of Ragger's project-root search
(N5 4.6): our work tree is a git worktree, whose `.git` is a file. It is harmless on GitHub.

### 12.4 Speculos and Unicorn suites of the TEST builds (`tests/emu/`; WP5)

Kept, moved to CLA `0xE1` and to the new counts:

- `speculos_app.sh`: the vectors through APDUs, key generation resumed after a restart, key and counter
  after a restart, the READY header damaged, refusals, a signature of 4 computing APDUs, `long_walk`.
  Its "device build" phases move to 12.3. With leaves as sub-steps an APDU of key generation at the
  step of 60,000 ends in the middle of a page: the per-APDU counts (today 61,744, then 61,740) and the
  restart phase are adapted, and a restart loses the page in progress, as on a device.
- `speculos_oldstore.sh`: adds the 0.7.0 test build from git (10.3). `speculos_oldstore.py` takes the
  CLA per build: `0xE0` for the builds made from git, `0xE1` for the new one (4.5).
- `speculos_faults.sh` on the FAULT build: every injected fault refused through the APDUs, tags across
  a restart, a stop after a tag write, damaged records; point 34 now refused; points 35 to 41 added.
  New, **a failure through the screen**: one fault armed with `E1 0B`, then a SIGN_TX (CLA `0xE0`)
  reviewed and approved with the emulator's buttons: the answer is `0xB003`, the screen says "Signing
  failed" (read through the emulator's events), nothing can be read; the same with a rejection:
  `0x6985`.
- `speculos_app_stack.py`, and `unicorn_app.py` (instructions per perm, another load address): the
  totals of `unicorn_app.py:31-32`; the offsets of `:35-37` stay valid by the layout rule of 6.2.
- New, `speculos_sched.sh`: the scheduler in the TEST build with the ticker paused. A SIGN_TX is
  reviewed through the emulator's buttons; `GET_SCHED_STATS` afterwards must show one slice per tick
  sent, `slices_to_wait` slices before `LSF_WAIT` and none after it until approval, no slice over the
  bound of 6.2, and **after an approval at `LSF_WAIT` exactly w + 1,385 perms (w + 1,388 at a first
  use) in at most 2 slices**, w being the walk's digests as the reference gives them (section 0; the
  test's messages have w under 1,000);
  the same with `SET_SLICE` at 285 and at 550. **The credit** (7.7): three SIGN_TX rejected in a row
  show slices before the rejection for the first two and none for the third; a fourth, approved,
  shows no slice before approval and the whole signature after it; the next one computes before
  approval again.
- New, a phase of `speculos_app.sh` on the build `lifetime3` (`scripts/build.sh lifetime3`, a TEST
  build with `LSF_LIFETIME=3`, emulator only): key made and three signatures through CLA `0xE1`; then
  a SIGN_TX through CLA `0xE0` answers `0xB001` before any screen, and GET_KEY_INFO reports 3 of 3.

That a signature begun and not approved writes nothing is shown natively (12.1, "no write") and
through the screen (12.3, reject).

### 12.5 Fuzzing (`fuzzing/`; WP2)

libFuzzer with ASan and UBSan, the boilerplate's layout (`BP fuzzing/`): `fuzz_tx_parser.c`
(`transaction_deserialize` and, on success, every formatter) and `fuzz_reassembly.c` (a byte string
read as a sequence of P1, P2, Lc, data into `rx_push`). As built each target also checks what the
code promises and aborts at the first difference: the parser target that an accepted payload
serializes back to its bytes, that its memo keeps the rule of 5.1 (stated again in the target), that
each formatter needs exactly its text's length, that the amount and the integers have the SDK's
digits, and every property of the memo's pages; the reception target a model of rule 1 of 4.4,
with the INS of each chunk taken from bit 0 of its P2 byte, so that a chunk of another INS arrives
in the middle of a reception (after a check of WP2: the first version never did). The seeds in
`fuzzing/corpus/` are written by `unit-tests/tx/tx_cases.py`. Like the unit tests, the targets need
`BOLOS_SDK` for `lib_standard_app`. Acceptance here: 60 s each without a
finding, in the overlay (which has compiler-rt, N5 section 6). ClusterFuzzLite in CI is left out of
this round (the workflow needs Docker images we cannot try here).

### 12.6 Where each runs

| suite | here | GitHub CI |
|---|---|---|
| native signer tests | `tests/signer/run.sh` (the qemu part needs `env/arch` and IMG; about 5 minutes without it) | `signer_tests.yml` (our own job: gcc, Python; without the qemu part) |
| unit tests | in the overlay (which sets `BOLOS_SDK`): `cmake -B unit-tests/build -S unit-tests && cmake --build unit-tests/build && ctest --test-dir unit-tests/build --output-on-failure`. `unit-tests/build/` is ignored by git; a `build/` at the repository root is not | `reusable_unit_tests.yml` (its plain CMake branch, `:225, 241`); its environment must give `BOLOS_SDK` |
| functional tests | `PATH=env/arch/root/usr/bin:env/full-app/venv-ragger/bin:$PATH PYTHONDONTWRITEBYTECODE=1 pytest tests/standalone --tb=short -v --device nanosp`; the venv `env/full-app/venv-ragger` is made from `tests/standalone/requirements.txt` | `reusable_ragger_tests.yml`, `test_dir: tests/standalone` |
| TEST-build suites | `tests/emu/speculos_app.sh`, `speculos_oldstore.sh`, `speculos_faults.sh`, `speculos_sched.sh`, `unicorn_app.py` (the first took 11.9 s at 0.7.0, section 0) | not in CI in this round |
| fuzzing | overlay | not in CI in this round |
| scan-build, enforcer checks | `scripts/check-enforcer.sh` (section 13.2) | the enforcer workflow |
| CodeQL | no | `reusable_codeql_checks.yml` |

---

## 13. CI and repository hygiene

### 13.1 Workflows (`.github/workflows/`, all calling `LedgerHQ/ledger-app-workflows/...@v1`)

| file | calls | inputs |
|---|---|---|
| `guidelines_enforcer.yml` | `reusable_guidelines_enforcer.yml` | `sdk_reference: "v26.6.4"` |
| `build_and_functional_tests.yml` | `reusable_build.yml`, then `reusable_ragger_tests.yml`; a second, non-blocking build without `sdk_reference` | `upload_app_binaries_artifact: "app_leansphincs_binaries"`, `sdk_reference: "v26.6.4"`; `download_app_binaries_artifact` the same name, `test_dir: "tests/standalone"`, the golden-run switch as in `BP@989a182` |
| `unit_tests.yml` | `reusable_unit_tests.yml` | defaults (`use_cmake_ut_framework` false) |
| `coding_style_checks.yml` | `reusable_lint.yml` | `source: "./ledger-app/src"` |
| `codeql_checks.yml` | `reusable_codeql_checks.yml` | `sdk_reference: "v26.6.4"` |
| `signer_tests.yml` | our own steps | `LSF_THUMB2=0 tests/signer/run.sh` (it needs a full clone for the old stores, README.md:400-404: `fetch-depth: 0`); `scripts/check-default-flags.sh` |

Left out: swap tests, ClusterFuzzLite, documentation generation, spelling, Python client checks,
release, the two AI-assistant workflows of the boilerplate (all optional, N2 section 6).

Other files of `BP@989a182`, each taken or declined: `.git-blame-ignore-revs` taken (WP0: it names the
commit of the one-time reformat, added once that commit exists); `.yamllint.yml` taken (WP0; WP6 runs
`yamllint` on the workflows); `APP_SPECIFICATION.md` declined (`doc/APDU.md` and `doc/TRANSACTION.md`
are the specification); `ENABLE_NBGL_QRCODE` declined (there is no address to show as a code, U8);
`.pre-commit-config.yaml` and `.markdownlint.jsonc` declined (optional); the agent-instructions
submodule is decision U17.

### 13.2 What the enforcer needs, and the local run

`scripts/check-enforcer.sh` (WP6) copies the files that `git ls-files -co --exclude-standard` lists
to a scratch directory (so the links `env`, `.sdk` and `.venv`, which are ignored, are not followed:
the enforcer's own `grep -R` would walk into them, `WF scripts/check_makefile.sh:94`), makes the copy
a git repository with a made-up `origin` that is never contacted (`WF scripts/check_all.sh:98` needs
one), builds it with a plain `make`, and runs `check_all.sh`, through the overlay wrapper only (never
`scripts/in-rootfs.sh`, which creates mount points in the shared image), against local clones of the
workflows and of `LedgerHQ/ledger-app-database` (N5 8.2 has the recipe), once with the real database (the
`app_load_params` check must then fail with "Missing 'leansphincs' definition", which is the
expected state) and once with a copy to which our record is added.

| check | what we provide |
|---|---|
| manifest | root `ledger_app.toml`; `VARIANT_PARAM`, `VARIANT_VALUES` |
| icons | `icons/leansphincs_14px.gif`: 14x14, 1 bit, pure black and white, no alpha, a name without "boilerplate" |
| app_load_params | the record below; green only after Ledger merges it |
| makefile | `Makefile.standard_app` included; names; no `HAVE_BOLOS_UX` in any Makefile of the repository; no forbidden flag (our own deterministic check as well). Now that the app has no `main.c`, the enforcer's grep for an entry point (3.1) took `legacy-p99r/ledger-app/src/main.c` in a check's run; the dry run still printed this app's flags, so the check passed for the right build, but which file it takes depends on the order of the directories on the runner: `scripts/check-default-flags.sh` on `src/app_main.c`'s compile line stays the check to rely on (WP6) |
| readme | root `README.md` rewritten for 0.8.0, no heading with "boilerplate" |
| changelog | root `CHANGELOG.md`, changed with every version change |
| scan | `make ENABLE_SDK_WERROR=1 scan-build`: zero warnings under `-Werror`, zero analyzer reports. True of 0.7.0 today for both builds (section 0 [ran]); it must stay true of every package |

The record to propose to `LedgerHQ/ledger-app-database` (question L3 first):

```json
"leansphincs": { "appName": "leanSPHINCS final", "appFlags": {"nanos2": "0x000"},
                 "curve": ["slip21"], "path": [null], "path_slip21": "LEANSPHINCS" }
```

The shape is that of the existing records [read on 2026-12-08 from the clone in
`env/scratch-tooling/ledger-app-database`]: for example `bitcoin_recovery` has `"curve":
["secp256k1"], "path": [null], "path_slip21": "LEDGER-Wallet policy"`. **No record declares the
curve `slip21` today**: the five records with a SLIP-21 path all declare `secp256k1`. We do not copy
that, because with a SLIP-21 path and no BIP-32 path the SDK adds an empty path that allows every
BIP-32 path (`SDK install_params.py:134-142` [read], N1 R27), and `secp256k1` would then let the app
derive any such key. Whether Ledger registers `slip21` as a curve is part of question L3. [N6 ran]:
against the real database the check reports the missing definition; against a copy with this
record it passes.

### 13.3 Lint

Our own `.clang-format`: the boilerplate's file (`BP .clang-format`) with `ColumnLimit: 120`,
`BinPackArguments: true`, `BinPackParameters: true`, `AlignConsecutiveDeclarations: true`, tuned by
WP0 to need the fewest changes in the existing files (195 diagnostics at 0.7.0 with these four
changes, 1,232 with the boilerplate's own file, section 0 [ran]). WP0 added three settings:
`BreakBeforeBinaryOperators: NonAssignment` (the existing style), `AllowShortFunctionsOnASingleLine:
Empty`, and `Macros: LSF_STATIC_ASSERT(c, n)=_Static_assert(c, n)` (so that `LSF_K * LSF_A` in an
assertion is not formatted as a pointer declaration): 167 diagnostics at 0.7.0. `AlignTrailingComments:
Leave` needs fewer changes but breaks the alignment of the trailing comments in `lsf_dev.h`'s structs. WP0 then reformats `ledger-app/src`
once, with nothing else in that change, and shows that `ledger-app/build/nanos2/bin/app.hex` is byte
for byte the same before and after for both builds; `.git-blame-ignore-revs` then names that commit.
Because `tests/signer/mutants.py` finds its places by exact source text, the same change updates the
anchors the reformat moves, if any (it moved none: all 21 texts still occurred once), and
`tests/signer/run.sh` with the mutants must pass after it.

### 13.4 Only verifiable on GitHub

That the workflows run and are green; CodeQL's findings; that the current image builds SDK
`v26.6.4` after the checkout, and the build with its own SDK;
the `app_load_params` check against the real database; snapshot stability on GitHub's runners.

---

## 14. Compliance matrix and questions for Ledger

### 14.1 Each requirement of N1

| R | requirement (short) | status | reason |
|---|---|---|---|
| R1 | enforcer workflow integrated and green | partly | file present; green needs R12 and GitHub |
| R2 | manifest at the root | met | 2.6 |
| R3 | `listvariants` | met | 3.3 |
| R4 | names not the boilerplate's | met | 3.3 |
| R5 | standard Makefile | met | 3.4 |
| R6 | no `HAVE_BOLOS_UX` | met | none in the three Makefiles (N1) |
| R7 | no forbidden flag | met | our build has none; Ledger's dry run prints our build's flags whichever entry file its grep finds (3.1 [ran]); our own check as well |
| R8 | README | met | 13.2 |
| R9 | changelog | met | 13.2 |
| R10, R11 | icon size and format | met for the Nano S Plus | 13.2; to be confirmed by `check_icons.sh` |
| R12 | registered in the app database | not met | needs Ledger; record prepared |
| R13 | scan-build clean | met at 0.7.0 [ran], kept by plan | section 0; acceptance test of WP1 and WP3 |
| R14 | build workflow green on every listed device | partly | one device; GitHub only |
| R15, R16 | test directory in the manifest; tests for each listed device | met | 2.6, 12.3 |
| R17 | metadata | partly | no `[metadata]` table until the user gives author and contact (U10): a placeholder stops Ledger's tools (2.6) |
| R18 | boilerplate Makefile template | met | deviations listed in 3.4 |
| R19 | no warning, no deprecated call | met by plan | `-Werror`; `os_derive_bip32_with_seed_no_throw` |
| R20 | position independence | met by rule | 9 |
| R21 | no unaligned typed access | met by rule; not testable under Speculos | 8.3, 9.7 |
| R22 | formatting, lint | met | 13.3 |
| R23 | minimal flags | met | `0x000` |
| R24 | paths restricted | partly | one SLIP-21 label and the curve mask `slip21`. The SDK adds "every BIP-32 path" to a declaration that has only a SLIP-21 path (`SDK install_params.py:134-142`), so the restriction rests on the mask, and the device's acceptance of that mask is not established (8.3, L3) |
| R25 | chain id under `44'/60'` | does not apply | no BIP-32 derivation |
| R26 | curves restricted | partly | `slip21` only; the name is accepted by the SDK's tool but absent from the documentation's list of curves (DOCS `references/app-permissions.md:96`) and from every record of the app database (L3) |
| R28 | approval before signing | partly | nothing is released, written or complete before approval, but computing with the secret key starts before, for at most two operations between two released signatures (7.7, L4); `LSF_PRECOMPUTE=0` meets the letter |
| R29 | signature only for what was shown | met | 5.2, 9.5 |
| R30 | amount, destination, fees | met | 9.5 |
| R31 to R34 | review structure, intent, fields, signing page | met | 9.5, 9.6 |
| R35 | loader from 1 s | met | 9.6 |
| R36 | blind signing behind a setting, warnings | met | 5.3, 9.5 |
| R37 | no signing of what may be a transaction hash | partly | SIGN_HASH signs an opaque m, behind the setting and outside the device-derived class; what a contract makes of such an m is not the device's to know |
| R38 | messages; scroll icon for untyped ones | partly | the app icon is used on Nano, as the boilerplate does |
| R39 | address verification flow | partly | the public key is shown with the standard flow; "address" is undefined (U8) |
| R40 | home, info, settings | met | 9.1, 9.2 |
| R41 | no streamed review | met | payload at most 510 bytes, held in RAM |
| R42 | no derived secret stored | met in the default build | 6.8: SK.seed is derived from the recovery phrase at each operation (U2, decided) and never stored; the flash-seed build, a fallback and test build only, stores a random seed by definition |
| R43 | secrets wiped on every path | met by design | 6.7, with the carried FORS state; wiped at a lock too (7.4). Not wiped by us when the SDK ends the app without `app_exit` (6.7 row 13, L13) |
| R44 | no own primitive | not met | the app's own Keccak-f permutation in assembly **and the whole hash layer built on it**: Keccak-256, the SHAKE256 stream of the secrets, the tweaked hashes (6.10, L2). Only the transaction hash and the seed derivation use the OS |
| R45 | `_no_throw` only, results checked | met | |
| R46 | best effort against faults and side channels | partly | the fault countermeasures of 0.7.0 with its two documented gaps closed and every release counted (6.1, 6.6); nothing against side channels, which is why computing before approval is bounded (7.7) |
| R47 | host cannot manipulate keys; explicit state machine | met | 8.2, 6.5 |
| R48 | data cached on the host | does not apply | |
| R49 to R53 | untrusted APDUs, bounds, chunk rules, state cleared, fail closed | met by design | 4.4, 6.7 |
| R54 | no float, recursion, malloc; no byte loops | partly | the engine keeps its own copy loops (it includes no libc beyond `string.h`); new code follows the rule |
| R55 | fits RAM | met | 11: 8.9 KB measured with NBGL, about 11 KB estimated, of 40 KB |
| R56 | five steps separated; portable parser | met | 3.2, 5.1 |
| R57 | style | by review | |
| R58 | status word ranges | met | 4.2 |
| R60, R61 | `N_` storage, wear | met | 10 |
| R62 | flash data lost on update | handled, not solved | 8.5 |
| R63 to R66 | functional tests, flows, snapshots, client | met by plan | 12.3 |
| R67 | code, document and tests agree | checked by WP6 | `doc/APDU.md` covers both command sets |
| R68 | unit tests, fuzzing | met by plan | 12.2, 12.5 |
| R69 | CodeQL | partly | workflow present; results only on GitHub |
| R71 | APDU document | met | `doc/APDU.md` |
| R72 | open-source licence | not met | the user's choice (U11) |
| R73 | agent instructions as a submodule | not done | decision U17 |
| (no number) | a new app is written in Rust (DOCS `getting-started.md:43`, `BP README.md:1-4`) | not met | C, U1's default; U1 (C, or a Rust shell around the C and assembly engine) is not decided by the user; question L1. With R44, a reason Ledger could refuse a submission; neither stops sideloading |

(R27, R59 and R70 are facts, used in sections 8.3, 4.1 and 9.7.)

### 14.2 Questions that remain for Ledger

| # | question |
|---|---|
| L1 | Is a new app in C on the C boilerplate accepted, or must it be Rust? |
| L2 | Is an app-shipped Keccak-f[1600] in assembly accepted (7 times faster than the OS call), or will the OS expose a fast permutation? |
| L3 | The key must come from the recovery phrase (decided, U2): the app needs 32 bytes derived from the device's BIP39 seed, which it then hashes into the scheme's seed (8.3). For a scheme without elliptic curves: is `CURVE_APP_LOAD_PARAMS = slip21` with one `PATH_SLIP21_APP_LOAD_PARAMS` label the intended declaration; which label; which curve argument must the derivation call then pass (the app passes `CX_CURVE_SECP256K1`), or is `sys_hdkey_derive` the call to use; does the app database accept such a record? If SLIP-21 is not the way: is a hardened BIP-32 (or SLIP-10 ed25519) path of the app's own, whose private key the app hashes, acceptable instead, and under which prefix (candidates A to C of 8.3)? |
| L4 | Is computing with the secret key before approval acceptable if nothing is released, nothing is written, and the signature stays incomplete (no randomizer, no top layer, not verified) until approval? What a host gains is one run of the secret-key computation on its own message per review the user ends, at most two between two released signatures (7.7): is that acceptable for a key from the recovery phrase on a Keccak without side-channel protection? |
| L5 | The longest time an app may stay away from the event loop (here about 100 ms during a review, 250 ms behind a progress screen), and the watchdog period on each device; is there any watchdog on the Nano S Plus? |
| L6 | May an app keep computing, or keep a derived seed in RAM, while the device is locked? What drives auto-lock? |
| L7 | Does anything keep app data across an app update (the SDK's app storage?), on which devices and up to what size (89 KB here); what should a counter-limited key do after a restore? |
| L8 | Answered in part: 200,000 erase cycles a page on the ST33K1M5 and the ST45M. Still open: what does `nvm_write` guarantee across a power cut; is the flash page 64 bytes or 512 (256 on the Nano X)? |
| L9 | Is a review during which the device precomputes, followed by up to 27 s of progress screen when the user approves at once, acceptable on a Nano? |
| L10 | Will the CMake `ledger_app()` get a SLIP-21 path argument and take assembly sources? |
| L11 | Does a non-NULL timeout of `os_io_rx_evt` give a non-blocking poll; are late ticks merged; is a press shorter than the app's busy time (up to 100 ms here) delivered as two events? |
| L12 | Which SDK must CI use for a device on API level 26 while the builder image is on level 27? |
| L13 | Does the OS clear an app's RAM when the app exits, also when the SDK ends it itself (a host's `B0 A7`, a failed stack canary, an assertion)? Can a host start an app without a confirmation on the device? |
| L14 | If a command arrives while the app is computing and the app then answers the pending command, is the new command always delivered to the app afterwards? (Under Speculos, when it arrived during the last slice, it got no reply in half or more of the tries and was not executed: dropped before the app, 7.5.) |
| L15 | With `DISABLE_STANDARD_U2F = 1` (no U2F interface in the class mask the app gives the OS), can the OS's USB stack still hand a U2F cancel, raw or CBOR packet to the app? Which packet types can reach an app that owes an answer? |
| L16 | On a Nano, a long value of a review with spaces in it can be shown wrongly: `nbgl_getTextMaxLenInNbLines`, which gives the start of the next page, and the drawing's own wrap differ by a line when a break at a space is followed by a word longer than a line, and a line is then shown twice (9.5; seen under Speculos' shared library of API level 26). Does the device's OS do the same? This app no longer hands such a text to the pager; other apps may |
| L17 | `nbgl_useCaseReviewBlindSigning(TYPE_MESSAGE, ...)` on a Nano shows "Reject transaction" on the page after the "Blind signing ahead" warning (9.5). Intended? |
| L18 | Is a SLIP-21 path authorised by a prefix match on the declared label, as Speculos does it (8.3)? Can the seed an app derives from change while the app runs, when a passphrase is attached to a PIN and the device is unlocked with it (8.4)? |

---

## 15. Work packages

Order: WP0, then WP1 and WP2 in parallel, then WP3, then WP4 and WP5 in parallel, then WP6. No
file is owned by two packages except where "after" is written. Nothing is loaded on a device;
`scripts/load.sh`, `scripts/APPROVED-SHA256`, `host/ledger_hid.py` (which `scripts/load.sh` imports,
lines 90-120) and `legacy-p99r/` are never edited. Each package ends with `LSF_THUMB2=0
tests/signer/run.sh` passing.

Packages that run in parallel must not share build outputs (`ledger-app/build/`, `ledger-app/bin/`,
`tests/emu/build/`, `tests/signer/build/`): each works in its own git worktree or copy, or they run
one after the other. `dist/` is tracked: `scripts/build.sh` writes to `$LSF_OUT_DIR` when it is set
(WP0 adds this) and every package before WP6 sets it to a scratch directory; only WP6 rebuilds `dist/`.

**From the end of WP1 to the end of WP3 the app does not build**: `ledger-app/src/main.c` calls the
0.7.0 interface, and it is WP3 that replaces it. `dist/` keeps the 0.7.0 builds meanwhile. In that
interval the engine's tests are the native suite with its Thumb-2 part under qemu; WP3's smoke test
and WP5's suites bring the built app back.

### WP0. Foundation

- **Owns**: `.clang-format`; `.git-blame-ignore-revs`; `.yamllint.yml`; `ledger_app.toml` (root;
  deletes `ledger-app/ledger_app.toml`); `CHANGELOG.md`; `.gitignore`; `scripts/in-rootfs-overlay.sh`,
  `scripts/setup-overlay.sh`; `scripts/build.sh` (two changes only: the overlay wrapper, and
  `LSF_OUT_DIR` in place of `dist/` when set; with what they need: `LSF_OVERLAY`, `-e
  PYTHONDONTWRITEBYTECODE=1`, and budget files that name the ELF without a machine path when
  `LSF_OUT_DIR` is outside the repository); `unit-tests/CMakeLists.txt`; the one-time reformat of
  `ledger-app/src/**`, and in `tests/signer/mutants.py` the anchors that the reformat moves; in
  `ledger-app/Makefile` one line, `$(shell mkdir -p glyphs)` before the SDK's include (3.4). It
  changes nothing else in the Makefile or the sources: the app it leaves is 0.7.0, reformatted, and
  it builds from a fresh clone.
- **Contract**: section 2.4, 2.6 (no `[metadata]` table), 13.3. `unit-tests/CMakeLists.txt` adds `tx`,
  `engine`, `app` when they exist, links cmocka, sets the flags of 12.2.
- **Acceptance**: `scripts/setup-overlay.sh` then `scripts/build.sh` succeed; after the reformat
  `app.hex` of both builds is byte for byte what it was (`sha256sum` before and after in the
  report); `clang-format --dry-run --Werror` on `ledger-app/src` is clean in the overlay;
  `ledger-manifest --check . ledger_app.toml` passes with ledgered 0.20.0; **a fresh `git clone` of
  the package's tree builds with a plain `make -j` in `ledger-app/`, with only `BOLOS_SDK` and
  `TARGET` set and without `scripts/build.sh`** (in the overlay); `tests/signer/run.sh` with the
  mutants passes; `tests/emu/speculos_app.sh` on the scratch builds is ALL PASS.

### WP1. Engine and native tests (after WP0)

- **Owns**: `ledger-app/src/crypto/**`; `tests/signer/**`; `unit-tests/engine/**`.
- **Contract**: sections 6.1 to 6.9 and 8.2 ("Slices in the engine", "A key whose counter record is
  lost"); the header of 6.2 is the interface, word for word. Done in five steps, in this order, each
  a change of its own that ends with `tests/signer/run.sh` passing (mutant anchors updated in the
  step that moves them):
  1. **Sub-steps of signing**: the slice rule with its saturating limit, the bounded runs, the
     resumable FORS tree with its carried state, `LSF_STATS`. No approval yet. Signatures and every
     perm total as at 0.7.0 (134,807 expected; `costs.py` unchanged), for every budget.
  2. **Approval and the held-back cut**: `LSF_WAIT`, `lsf_dev_sign_approve` with its token and
     message, `R_OPEN` with the walk run again (`LSF_CM_WALK_RECHECK`, `LSF_CK_WALK`), the two
     encodings of the check bits, the gate, `LSF_CK_COUNTED`, `lsf_dev_abort`, `lsf_dev_wipe`; fault
     point 34 refused, points 35 to 41 added. Totals + 258 expected (+ 2 without the
     countermeasures).
  3. **The seed with each operation and the header of version 4**: the begin takes the seed, SK.prf
     is never stored and lives in RAM only inside the two derivations, `lsf_dev_init` loads no
     secret and zeroes older headers, the mode byte `'S'`, `lsf_dev_seed_check`,
     `lsf_dev_stored_seed`, `lsf_dev_keygen_resume`; `oldstore.py` with 0.7.0. Totals + 1 (135,066;
     152,732; 77,057).
  4. **Key generation by leaves, its last unit in sub-steps, the counter record of 0**,
     `LSF_LOAD_RING` and `LSF_LOAD_RING_SIGNED`, the refusal of sub-step 5; the erased-ring check
     flips. 568,025 perms, 209 page writes.
  5. The first Keccak version out of the device's sources (3.2): `keccak_rc.S` with the table byte
     for byte, `keccak_v2_thumb2.S` untouched.

  None of the five named `lsf_dev_sign_progress`, `lsf_dev_keygen_progress` (6.2) and the production
  `#error` (6.6); they were done at the end of WP1, after its checks, with the marker
  `LSF_TEST_HARNESS` and `lsf_dev_reset` in TEST and harness builds only. Step 2 (the approval) is
  where sign progress belongs, step 4 (key generation) keygen progress.
- **Acceptance**: `tests/signer/run.sh` with the qemu part: all PASS, vectors unchanged, the mutants
  (31 named here; 89 as built, 12.1) each failing its test; `tests/signer/slices.py`: every row of 12.1; `costs.py` prints the totals of
  6.4 and 8.1 (or the report says why not); unit tests of `engine` pass under ASan and UBSan; no SDK
  include in `src/crypto` (`grep -n '#include "os\|cx\.h\|nbgl' ledger-app/src/crypto/*` is empty);
  **scan-build on the engine**: the app does not link in this interval, so the check runs in a
  scratch copy of the tree in which `ledger-app/src/main.c` is replaced by
  `tests/signer/scan_stub.c` (owned by this package: about 20 lines that call each entry of 6.2
  once, `lsf_dev_reset` in the TEST build only, and give the two store functions; never part of a
  device build); `make ENABLE_SDK_WERROR=1 scan-build` for `nanos2` there must end with "No bugs found",
  in the default and in the TEST build.

### WP2. Transaction library, unit tests, fuzzing (after WP0; parallel with WP1)

- **Owns**: `ledger-app/src/transaction/**` (with `MAX_TX_LEN` in `transaction/tx_types.h`);
  `ledger-app/src/apdu/reassembly.{c,h}`; `unit-tests/tx/**`; `fuzzing/**`; `doc/TRANSACTION.md`.
- **Contract**: section 5.1; rule 1 of 4.4;
  ```c
  /* transaction/tx_types.h */
  #define MAX_TX_LEN 510u
  /* apdu/reassembly.h (no SDK include) */
  typedef enum { RX_MORE = 0, RX_COMPLETE, RX_ERR_P1P2, RX_ERR_LENGTH } rx_status_e;
  void rx_reset(void);                       /* wipes the buffer */
  bool rx_active(uint8_t ins);               /* a reception of this INS is in progress */
  /* One chunk. RX_COMPLETE: *out and *out_len give the whole payload (valid until rx_reset) and the
     reception is closed. Any error has already wiped the reception. */
  rx_status_e rx_push(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, uint8_t lc,
                      const uint8_t **out, size_t *out_len);
  /* transaction/deserialize.h */
  parser_status_e transaction_deserialize(buffer_t *buf, transaction_t *tx);
  /* transaction/utils.h: each returns false if the destination is too small */
  bool tx_format_amount(uint64_t v, char *dst, size_t dst_len);   /* trimmed, 9 decimals, " LSX" */
  bool tx_format_address(const uint8_t to[20], char *dst, size_t dst_len);   /* lowercase */
  bool tx_format_memo(const uint8_t *memo, size_t len, char *dst, size_t dst_len);
  /* as built, also: */
  bool tx_format_u64(uint64_t v, char *dst, size_t dst_len);      /* decimal: chain id, nonce (9.5) */
  bool tx_memo_is_printable(const uint8_t *memo, size_t len);     /* every byte 0x20 to 0x7E */
  bool tx_memo_is_valid(const uint8_t *memo, size_t len);         /* the memo's rule (5.1) */
  /* the memo's pages (9.5): *pages strings in dst, each NUL-terminated, lines separated by '\n' */
  bool tx_format_memo_pages(const uint8_t *memo, size_t len, char *dst, size_t dst_len, size_t *pages);
  ```
  As built, `rx_push` also answers `RX_ERR_LENGTH` (and wipes) when `out` or `out_len` is `NULL`, or
  `data` is `NULL` with `lc` not 0; each formatter leaves an empty string when it returns false.
- **Acceptance**: unit tests of `tx` pass under ASan and UBSan, with every boundary of 12.2; both
  fuzz targets run 60 s in the overlay without a finding; `doc/TRANSACTION.md` has the table of 5.1,
  the derivation of 5.2 and at least six test cases with their bytes, their m and their screens' text.

### WP3. Application shell (after WP1 and WP2)

- **Owns**: `ledger-app/Makefile`; `ledger-app/icons/**`; everything in `ledger-app/src/` outside
  `crypto/`, `transaction/` and `apdu/reassembly.*`; removes `src/main.c`; `scripts/build.sh` (after
  WP0: the builds default, TEST, `fault` and `lifetime3`, the two symbol checks, the text of
  BUILD-INFO); `scripts/elf-budget.py` and `scripts/stack-estimate.py` (if the new layout needs a
  change); `unit-tests/app/**`; `doc/APDU.md`.
- **Contract**: sections 3.4, 4, 5.2 to 5.4, 6.5, 7, 8.2 to 8.4, 9, 10. `doc/APDU.md` documents both
  command sets, CLA `0xE0` and the test set under `0xE1`.
- **Acceptance**: `scripts/build.sh`, `scripts/build.sh fault` and `scripts/build.sh lifetime3`
  succeed; the default ELF contains neither `g_lsf_fault`, `lsf_test_dispatch` nor `lsf_dev_reset`,
  and no function or object symbol with `u2f` in its name (two file entries remain, of SDK sources
  that compile to empty objects, as in 0.7.0; `llvm-nm`, which the script reads, does not list
  them); each ELF declares its own SLIP-21 label and no other (3.4); no device build defines
  `LSF_TEST_HARNESS` (the TEST,
  `fault` and `lifetime3` builds pass the `#error` of 6.6 as TEST builds); `make ENABLE_SDK_WERROR=1 scan-build` for `nanos2` ends with "No bugs
  found" for the default and the TEST build; unit tests of `app` pass, every row of 12.2;
  `scripts/elf-budget.py` and `scripts/stack-estimate.py` within section 11; smoke runs under
  Speculos with the REST API: the default build shows its home screen and GET_VERSION answers
  `00 08 00`; the TEST build makes vector key 0 and signs its first message through CLA `0xE1`, byte
  for byte the vector; `clang-format` clean; the compile line of `src/app_main.c` in the default
  build has none of the four forbidden strings; a default build with a parameter changed in a
  scratch copy (`LSF_T` 340 to 330) does not build: the static assertions of `lsf.h` (the perm
  counts of verification and key generation, in every object) and of `lsf_dev.c` (the header's
  parameter set, and two perm counts) stop it, and with those four taken out of the scratch copy,
  the one of `seed.c` does, alone [ran, four times]; `unit-tests/app/seed_kat.py`
  prints the known answer of 8.3 (k and SK.seed) for Speculos' default phrase; in a scratch build
  under Speculos, mechanism B of 8.3 (`sys_hdkey_derive`) is run once with `path_len` in bytes and
  once in words, and the report says which gives the node of A, or that Speculos does not implement
  the call (the build is not kept).

### WP4. Python client, functional tests, snapshots (after WP3)

- **Owns**: `tests/application_client/**`; `tests/standalone/**`.
- **Contract**: sections 4 and 12.3; `LeanSphincsCommandSender` with one method per command (the
  deferred ones as context managers around `backend.exchange_async`), `Transaction.serialize()`,
  `derive_m()`, `slip21_seed(mnemonic, label, index=0, passphrase="")` (stage 1 of 8.3 from the words:
  BIP39, NFKD-normalised with `unicodedata`, and the SLIP-21 node with `hashlib` and `hmac` only,
  then `seed_kdf` with the Keccak-256 of
  `tests/signer/ref.py`; no Ledger library, no code shared with `seed.c`), `expected_public_key()`, `expected_signature(m)`
  through `tests/signer/ref.py`, `run_ticks(backend, n)`, `slices_to_wait(...)`, `review_then(choice)`,
  the session fixture that makes the key once (12.3); no raw hexadecimal payload in a test (R66).
- **Acceptance**: `pytest tests/standalone --device nanosp` passes twice in a row on the default
  build without `--golden_run`; the two "approve" tests give the same signature and use the same
  golden files; the reject test shows equal NVM images; the public key the device makes equals
  `expected_public_key()` (which checks the device's seed derivation against the client's); **the
  test "the seed from a recovery phrase, end to end" passes for both phrases and for the case with a
  passphrase, its known answers (SLIP-21 key, SK.seed, P ‖ root) equal the vectors of 8.3, and its
  SK.seed equals the known answer of `seed_kdf` in `unit-tests/app` (WP3)**; `slip21_seed()`'s two
  standard parts are checked against the published vectors, written in the test file: BIP39's
  English vectors (passphrase `TREZOR`) for the 64-byte seed, and SLIP-0021's vector (mnemonic
  "all" twelve times) for the master node and its children; the
  result of "a command right after approval" is in the report, with where a missing reply is lost
  if one is; the flash-seed row passes on its build; the whole run takes under 10 minutes here.

### WP5. TEST-build suites and host tools (after WP3; parallel with WP4)

- **Owns**: `tests/emu/**`; `host/bench.py`; and, only if its measurement asks for it, the one
  per-directory line of `ledger-app/Makefile` that takes the stack protector off `src/crypto` (after
  WP3, section 3.4).
- **Contract**: sections 4.5, 12.4; the totals of 6.4 and 8.1; `host/bench.py` reads GET_SCHED_STATS,
  can set slice budgets and send DERIVE_PROBE, and stays a script the user runs (nothing here talks
  to a device). `host/ledger_hid.py` is not changed: the user's `scripts/load.sh` calls its
  `Ledger().running_app()`, `quit_app()`, `device_version()` and `open_app()`.
- **Acceptance**: `tests/emu/speculos_app.sh` (with its `lifetime3` phase), `speculos_oldstore.sh`,
  `speculos_faults.sh` (with the failure through the screen) and `speculos_sched.sh` (with the exact
  perms after approval and the credit) all PASS; `unicorn_app.py` reports instructions per perm
  within 1% of 0.7.0's 10,664 in signing and 10,421 in key generation (README.md:134-135; else the
  Makefile line above); `speculos_app_stack.py` high-water mark within section 11; `host/bench.py
  --speculos PORT` rehearsal passes.

### WP6. CI, documents, enforcer run (after WP4 and WP5)

- **Owns**: `.github/workflows/**`; `README.md`; `CHANGELOG.md` (after WP0);
  `scripts/check-enforcer.sh`, `scripts/check-default-flags.sh`; `dist/` (rebuilt by `scripts/build.sh`).
- **Contract**: section 13; README for 0.8.0: what was run and what was not, the new costs, the
  gaps closed and what stays open, section 8.5 in plain words, the bound of 7.7, and that no build
  is approved for loading. The scheme is named there as in this document: lean-sphincs commit
  898685d, no link.
- **Acceptance**: `scripts/check-enforcer.sh`: manifest, icons, makefile, readme, changelog and scan
  pass; `app_load_params` fails only for the missing database record and passes against the copy
  with our record; `scripts/check-default-flags.sh` passes; **a fresh `git clone` of the final tree
  builds with a plain `make -j`** as in WP0; `actionlint` and `yamllint` clean on the workflows (N5
  section 7); `doc/APDU.md`, the handlers and the Python client name the same CLA, INS, P1, P2 and
  status words (a script or a table in the report); every test suite of 12.6 "here" column passes
  once more on the final tree; `scripts/APPROVED-SHA256` is still empty; no tracked file names the
  scheme by a link (a grep in the report).

---

## 16. Decisions for the user

Each has a default that the implementation takes if there is no answer. U4, U5 and U13 to U16 were
new or changed in the revision for 0.7.0; U2 to U6, U10 and U12 changed after the critiques, and
U17 and U18 are new. **U2 was decided by the user on 2026-12-09** (below the table); the others are
not decided yet, and their defaults stand. U19 to U21 were added on 2026-12-10, after the checks of
the transaction library and of the shell; each has the default that is built.

| # | decision | options | recommended | default |
|---|---|---|---|---|
| U1 | Language | (a) C on the Makefile boilerplate; (b) a Rust shell around the C and assembly engine | (a), and ask Ledger (L1): Ledger writes that new apps must be in Rust, which a submission would meet as a refusal | (a), built; **not decided by the user** |
| U2 | Seed source | **Decided by the user on 2026-12-09: (a)**, "combine both": the scheme's 32-byte seed is fed from the recovery phrase (stage 1, this app's), and everything from it is lean-sphincs commit 898685d unchanged (stage 2), 8.3. Ruled out as the intended build: (b) device random generator kept in app flash | (a). **Its price (8.5)**: the lifetime bound of 287,700 then holds per installation, not per key, and the count shown is this installation's; the label and the derivation are permanent from the first real key on. Still open: the mechanism of stage 1 (below the table) | (a) with mechanism A of 8.3; (b) stays buildable and tested (`LSF_SEED_SOURCE=flash`) only as the test build and the last-resort fallback if the device refuses every mechanism of stage 1 |
| U3 | What is signed | (a) the demonstration transaction of 5.1 and a raw m behind the blind-signing setting; (b) a real format (ERC-4337 user operation, EIP-8141 frame transaction, EIP-712) now; (c) as (a) without SIGN_HASH: no blind signing, no setting, two status words fewer | (a) now, (b) as the next step: an audit needs a real protocol | (a) |
| U4 | Held-back part, besides the verification and the commit | (a) the top layer and the 16 FORS secret values: 1,093 more perms expected after approval (0.19 s), up to 2,176; (b) the top layer only, as first agreed: keeps the promise for 0.36% of a key's signatures; (c) the top layer and the randomizer R, which the walk run again produces after approval: 258 perms expected (0.05 s); (d) as (c) and the FORS secret values too: 2,734 perms expected after approval (0.48 s) | (c): every signature is covered, and the same 258 perms close the walk gap. What (c) leaves in RAM before approval is in 6.4: the 16 FORS secret values of the unapproved message; (d) removes them for 0.19 s more | (c) |
| U5 | Computing before approval | (a) yes, bounded: at most two signing operations compute before approval between two released signatures (7.7); (b) only after approval (`LSF_PRECOMPUTE=0`): 23.7 to 26.8 s of progress after every approval; (c) as (a), but the first slice only after the first button press on the review: a host alone then gets no run | (a), and ask Ledger (L4). What a host gains under (a): the device computes with the secret key on the host's message before anyone has agreed, once per review the user ends, at most twice in a row | (a) |
| U6 | Device locked during an operation | (a) pause and keep everything in RAM; (b) wipe the engine's secrets, keep the request, compute again after the unlock (7.4); (c) end the operation with an error | (b): nothing derived from the recovery phrase stays in RAM while locked; the cost is up to 27 s after an approval that follows a lock. (a) only if Ledger says it is acceptable (L6) | (b) |
| U7 | Name, version and repository | (a) keep "leanSPHINCS final", version 0.8.0, `dist/` names and this repository; (b) a new name and a repository with only this app (the user's `scripts/load.sh` then needs the user's edit) | (a) now; (b) before a submission | (a) |
| U8 | What the device shows as "address" | (a) the 36-byte public key; (b) a hash of it; (c) an account address given by the wallet (not verifiable by the device) | (a) | (a) |
| U9 | Counter visible to the host (GET_KEY_INFO) and on the Info page | (a) yes; (b) on the device only | (a): a wallet can warn before the lifetime. It is this installation's count (8.5) | (a) |
| U10 | Manifest metadata, and the developer's name on the Info page | author and contact e-mail | the user's | **no `[metadata]` table** (a placeholder stops Ledger's tools, 2.6); the Info page says "leanSPHINCS PoC"; WP6 lists both as open |
| U11 | Licence | an open-source licence for the app, and the status of files inherited from the upstream benchmark | the user's | no licence file is added; R72 stays open |
| U12 | TEST build | (a) keeps the PoC's commands bit for bit under CLA `0xE1`, with self-approved signatures, for vectors, faults and timing; 0.7.0's numbering under CLA `0xE0` is given up, and every script of this repository moves with it; (b) no headless signing at all | (a): the device timing session and the emulator suites need it; such keys are refused by every other build | (a) |
| U13 | The two gaps 0.7.0 documents | (a) close both as designed: the counter record of 0 (one page write and 3 perms at key generation) and the walk run twice (258 perms expected a signature, after approval); (b) for the walk, only derive R0 again and add the misses (2 perms): a wrong base, step or SK.prf is refused, but a landing missed by one disturbed digest is still released, valid, under a later randomizer; (c) leave them as in 0.7.0 | (a) | (a) |
| U14 | One-time keys in slices | (a) whole: 551 perms, slices of 97 to 98 ms in the tree phases, nothing carried; (b) cut by chains: slices as short as wanted, 552 more bytes of state with a second secret SHAKE256 state | (a); (b) if the device proves slower than the model | (a) |
| U15 | The store of 0.7.0 | (a) a clean break: header format version 4, older headers are no key and are zeroed, the counter and tags of a key made again from the same seed are kept; (b) keep version 3 and load 0.7.0 keys: an unused key and a key with an erased ring cannot be told apart | (a) | (a) |
| U16 | Review slice | (a) 500 perms: 88 to 98 ms a slice, 25.7 s of review for the whole precomputation (28.9 s at a first use); (b) 285 perms: 50 ms runs but still 97 ms for a one-time key, 38.0 s (41.2 s); (c) 550: every slice near 98 ms, 24.4 s (27.6 s), no margin | (a), to be set after the first device session | (a) |
| U17 | Ledger's agent instructions as a git submodule (R73) | (a) not added; (b) added as the boilerplate has it | (a) now: it only matters for a submission, and a submodule is one more thing a public repository pulls | (a) |
| U18 | A key whose counter is lost after it has signed (8.2) | (a) refused for good; (b) the user may give a counter floor on the device (a wallet proposes it), and the key signs on from there | (a): fails closed. With the seed from the recovery phrase (U2) it leaves the recovery phrase without a usable key until a key index or (b) exists | (a) |
| U19 | The memo of a transaction on the screen (5.1, 9.5) | (a) as built: spaces only between two characters, the device cuts lines of at most 11 characters, never at a space, so that the lines are the memo byte for byte; words are cut where a line is full, and a memo with 13 bytes that alternate a character and a space is refused; (b) lines broken at spaces, as a reader expects, and memos with a word over 11 bytes refused: a line break is then always one space; (c) a memo of one line only (11 bytes); (d) no memo in this demonstration format | (a): it refuses the fewest memos among the choices under which two memos never look the same | (a) |
| U20 | The check of a signing request before its review (7.7) | (a) as built: the signature's begin, which runs 2 perms with the secret key, the second on the host's m, once for every review shown, in every build; (b) a check that does not take m (the key state, the count in RAM against the lifetime, the seed against P: 1 perm), and the begin only after the approval: "nothing with the host's message before approval" then holds to the letter with `LSF_PRECOMPUTE=0` and under a used-up credit, at the price of a second place that knows the engine's refusals | (a) while precomputation is the default (U5 a): the two perms are little beside it. (b) if U5 becomes (b) | (a) |
| U21 | The time on the consent of a new key (9.4) | (a) as built: not shown ("Takes about 2 minutes." is a character wider than a line of the Nano S Plus, and the consent is already two pages); (b) a third page for it; (c) a shorter wording on the second page | (a) or (c) | (a) |

**U2, decided on 2026-12-09.** The user's words, in order: "The seed should be derived exactly as the
lean-sphincs", then, correcting a first reading of that sentence as "no derivation from the recovery
phrase": "No no it should feed the scheme 32 byte random seed in the BIP39 setup we want to combine
both". What it means:

- **Combine both.** The scheme's one 32-byte seed, SK.seed, which the scheme takes as a random seed,
  is fed from the device's BIP39 setup: it is derived from the recovery phrase (stage 1), not drawn
  from the random generator and kept in flash. The key can therefore be made again from the recovery
  phrase.
- **From SK.seed on, exactly lean-sphincs commit 898685d** (stage 2): P and SK.prf, every secret,
  the public key and every signature as the scheme defines them, nothing changed or added inside it.
  Given the same 32 bytes the app and `tests/signer/ref.py` agree byte for byte; the test of 12.3
  "the seed from a recovery phrase, end to end" checks it for the seed stage 1 produces.
- **What it rules out**: the flash-seed build (option b, what 0.7.0 does) as the intended build. It
  stays, as this document already had it, for tests and as the last resort if no mechanism of stage 1
  works on the device.
- **What stays open: the mechanism of stage 1**, that is, which OS call turns the BIP39 setup into
  the 32 bytes that `seed_kdf` hashes. The user did not choose one. The candidates are in 8.3: A, the
  SLIP-21 node of the label `LEANSPHINCS` through `os_derive_bip32_with_seed_no_throw` (the design's
  choice, run under Speculos, not established on a device); B, the same node through
  `sys_hdkey_derive`; C, a hardened BIP-32 or SLIP-10 path of the app's own whose private key is
  hashed (a wider right, another key). The choice stays A, to be confirmed with Ledger (L3) and by
  the probe of the first device session (4.5, 7.3). Whichever is used must be fixed before the first
  real key: changing it changes the key.

---

## Appendix. Critiques not adopted

The three critiques are N6. All four blocking findings were adopted (see the head of this
document). These non-blocking points were not taken, or were taken in another form:

| point (critic) | what was done instead, and why |
|---|---|
| Hold back the 16 FORS secret values as well as R (security, 1, first fix) | Not the default. It costs a new phase after approval and 1,093 perms expected (0.19 s, up to 0.38 s) on every signature, and option (c) already meets what was agreed: no complete valid signature of an unapproved message. The critic's second fix was taken: 6.4 and U4 now say what the buffer holds before approval, and U4 has the option (d) |
| At a lock, latch a failure and answer it at the user's next choice (security, 4) | The secrets are wiped at the lock, as asked, but the request is kept and the signature is computed again after the approval (7.4). A lock during a long review then costs time, not a failed signature. One behaviour for every build, not a different one for the flash-seed and TEST builds |
| Start the first slice only after the first button press (security, blocking 2, optional part) | Offered as U5 (c), not the default: the flow agreed with the user starts computing when the last chunk is in. The credit of 7.7 bounds what a host gets without it |
| Run dummy slices so that the delay of a `0x6901` tells nothing (security, 7, second fix) | Not built. The first fix was taken: 7.6 states what the delay tells and that nothing secret was found in it |
| Recompute the top layer's digits at the head of `TOP` (security, 9) | Not taken. A disturbed digit string makes the top key sign another codeword in RAM; the verification refuses it and the engine wipes it, so nothing leaves the device, and no tag or counter is written. It would matter only to someone who can also read RAM, where the seed is |
| Give `op_state_e` constants at a large Hamming distance (security, 2, part) | Not needed once the choice itself is a constant word that the pump passes to the engine as the token: a wrong case taken in the dispatch cannot produce the token (6.6, 7.2). The rest of that point was taken |
| Always run the first finishing slice at the next tick, so that the spinner is published (SDK, 5, second fix) | Not taken: it would add up to 100 ms to the best case on the device for a property of the emulator. The first fix was taken: no test waits for a spinner (12.3) |
| Define `HAVE_BOLOS_NO_DEFAULT_APDU` so that a host cannot end the app (completeness, 14, second fix) | Not taken: the user's `scripts/load.sh` needs `B0 01` and `B0 A7`. The first fix was taken: 6.7 row 13 says that this exit skips the app's wipe and why that loses nothing |
| A FAULT build driven by Ragger for the failure screens (completeness, 13) | Done in `tests/emu` instead (12.4): the FAULT build never goes to CI, and that suite already owns it. "Key generation failed" stays a unit test: the only build with the injector refuses GENERATE_KEY |
| Drop SIGN_HASH and the blind-signing setting (completeness, 18.2) | Kept: this design was asked to specify the blind-signing command and its setting. Dropping it is option (c) of U3 |
| Do not zero headers of versions 1 to 3 (completeness, 18.3) | Kept: such a header holds a seed and SK.prf in clear, and zeroing it is one page write. On a device an update has erased the store anyway, so this serves emulator images, as 10.3 now says |
| Separate decisions for the SLIP-21 label and for giving up the old CLA `0xE0` numbering (completeness, 19) | Folded into U2 and U12, where they belong; the lost counter got its own decision (U18). Since U2 was decided (2026-12-09), the label belongs to U2's still-open part, the mechanism of stage 1 (8.3, L3) |
| Re-measure the template set-up cost (completeness, 20.1) | Marked as an estimate carried from 0.5.0 (6.3); WP1's `costs.py` does not depend on it |
| "The known cost of 3.1 is real" (completeness, under "checked and fine") | Contradicted by a run of the SDK critic and by mine (section 0): the enforcer's dry run prints our build's flags whichever file its grep finds. 3.1 and R7 now say so |

**Checks of the seed decision (2026-12-09).** Two checkers reviewed the edit that recorded U2 ("combine
both"); neither found a blocking issue, and both recomputed stage 1. Their non-blocking points were
taken: one name per byte string in 8.3 (`node` for the HMAC output, `out64` for the call's buffer, k
for the key), the 82-byte prefix and the vectors written out, NFKD, a restore stated as undetected,
the label conditional in the Makefile, `path_len` = 1 + strlen(label), the open unit of `path_len`
for mechanism B, "Speculos computes BIP39 and SLIP-21", the source of the unit test's known answer
and the fake Keccak-256, the published BIP39 and SLIP-0021 vectors and a passphrase case in the tests.
Taken in another form or not taken:

| point (checker) | what was done instead, and why |
|---|---|
| Give the flash-seed build a label of its own, for example `LEANSPHINCS-FLASH` (derivation, 4) | It takes `LEANSPHINCS-TEST`, the label TEST and FAULT builds already declare (3.4). The point is that it must not hold `LEANSPHINCS`, which both labels meet; a third label would be a third database record to explain, for a build that derives no node at all |
| Rename "the SLIP-21 build" everywhere to "the recovery-phrase build" (consistency, 5) | One definition in 8.3 instead ("Name."): the name is right for mechanism A, the design's choice, and a rename across 3.4, 6.8, 8.2 and 10.3 would touch many lines for a mechanism (C) that is not built in this round |
| Make "about 100 s" (8.5) and "about 2 minutes" (consent, 9.4) the same (consistency, 6) | Both kept, and 8.5 says why: 100 s is the model's figure (8.1) and the screen rounds it up, so that a user is not told less time than it may take on a slower run |

**Changes made to match the implementation of WP0 and WP1 (2026-12-10).** The packages declared where
they had to depart from this document, and four independent checks of the result found more. Where the
code was right, the text above now says what it does; where it was not, the code was changed (marked
"code"). One line each:

| where | what the text now says | why |
|---|---|---|
| 2.4, 15 WP0 | `LSF_OVERLAY` selects the writable layer; `build.sh`'s changes include `PYTHONDONTWRITEBYTECODE` and machine-free budget files | parallel packages each need a layer; `LSF_OUT_DIR` outside the repository needs the budget files' paths |
| 3.2 | what left with `keccak_thumb2.S` (`KECCAK_PERM=1`, three dead functions), `.type`/`.size` in `keccak_rc.S`, the four other users of the file and their owners | only that file implemented or used them; the table's bytes are unchanged |
| 6.2 slice rule | "the first sub-step of the call" is `done == 0`; "its size" is the largest of its kind, with the sizes of key generation (551, 588, 39, 17, 50); a sub-step without progress is refused | the model of 7.3 and the bound need the largest; key generation's sub-step 5 can cost 0 units; a disturbed state could loop for ever (found by the mid-way check) |
| 6.2 `LSF_RUN_OVER` | its largest item is 14 (13 measured) | the bound is the largest item, not one less |
| 6.2 layout | `count_n`, `kg_leaf`, `kg_sub`, `kg_item`, `kg_flags`, `kg_check`, `walk2_on`; 7,244 bytes (7,204 without statistics) | the counter in two encodings, key generation's progress in RAM, sub-step 5's decision word (code), R_OPEN's own sub-step |
| 6.2 progress functions | their definitions as built: units, expected costs (a walk of 256, a search of 1,720), 1,000 when ready or at `LSF_OK`, clamped under disturbed words (code) | no step of 15 had them: done at the end of WP1, before WP3 needs them |
| 6.2 `lsf_dev_seed_check`, `lsf_dev_stored_seed`, `lsf_dev_keygen_resume`, refused begin | "no header" defined; the stored seed read again (3 perms); the resume's perm outside `perms_total`; a refusal resets only the step clock | `lsf_dev_init` keeps no secret; the statistics stay those of key generation |
| 6.2, 6.7 `LSF_ERR_SEQUENCE` | a step's `LSF_ERR_SEQUENCE` wipes what an operation left, unless a released signature can be read (code) | a disturbed `op` or `key_status` left the seed in RAM until the next abort or begin |
| 6.2 begins | the seed and m may point into `*d`: copied before the wipe (code) | a begin given the message in progress signed 36 zero bytes (closed, but wrong) |
| 6.2, 6.6 `#error`, `LSF_TEST_HARNESS`, `lsf_dev_reset` | the harnesses carry the marker; every other non-TEST build gets the `#error`; `lsf_dev_reset` only in TEST and harness builds (code) | the engine cannot tell a device from a native test without an SDK include; a marker on the tests' side fails closed |
| 6.3 | the consistency test has six conditions; `R_OPEN`'s derivation is a sub-step of its own | three more conditions cost nothing and are stricter; a call can end between the derivation and the first digest |
| 6.6 rows 0, 1, 7, 10, 12 | the word made from the token; a lost word with the approval bit set, or once the second walk began, is `LSF_ERR_FAULT`; `count_n`; the gate's word test covered by rows 11 and 12; `ring_put` and `ring_write` | a skipped comparison leaves another word; a lost word waited for good (mid-way check); one bit of `count` could write another record (mid-way check); the gate's word test has no observable effect of its own |
| 6.8 | sequence numbers compared modulo 2^32 (code) | a header numbered 0xFFFFFFFE made the READY header lose to the older one at every restart |
| 6.9 | point 41 after the tag block; the off variant's points 36 and 37; the injector's blocks in `TREE`, `TREE2` only with the hook (code) | point 41 exists without a tag; the default object is now that of the sources without the injector |
| 8.2 sub-steps 4, 5, 10 | a bad page of leaves puts the header back (code); the short-circuit of 0.7.0; the decision word (code); the counter read before the READY header, refused without a record; the sizes; +1 perm when repeated after sub-step 7; the progress guard | a bad stored page made every resume fail; one bit of a progress word could clear the counter or the tags of a key that has signed; no READY header without a record; measured |
| 8.5 | a fault during key generation can make another key, not the recovery phrase's | the seed and the subtree are in RAM once for 100 s; a check before the READY header would not see a fault in a page already written |
| 10.3 | the old stores as tested; a version-4 header of another mode, or a damaged version-3 one, is left in place by an `'S'` build: open | for the user to decide (not reachable on a device if installing erases NVM) |
| 12.1 | the `lsf_cli` commands, the test kinds, the rows and the 89 mutants as built; the gate's approval as a `slices` mutant; the stages `run.sh` adds | the checks asked for the gate bit by bit, the read-backs, the wipes, the stack, the budgets of every vector, the T build, the 8-byte windows |
| 12.2 | `-fno-sanitize-recover=all -fno-omit-frame-pointer`; what `unit-tests/engine` covers | without the first a UBSan report does not fail the test |
| 13.3 | the three settings WP0 added; the reformat moved no anchor | the existing style; `a * b` in an assertion |
| 15 WP1 | the progress functions and the `#error` assigned; the mutants and scan-build as built | they were in none of the five steps |
| 15 WP3 | `lsf_dev_reset` absent from the default ELF; no device build defines `LSF_TEST_HARNESS` | the marker is the tests' |

**Changes made to match the implementation of WP2 and WP3 (2026-12-10).** The two packages declared
where they departed from this document, and five independent checks of the result (the flows and
the protocol, the security of the shell, the seed, the transaction library, the contract and the
builds) found 23 points, one of them of the blocking class (the memo). Where the code was right the
text above now says what it does; where it was not, the code was changed (marked "code") and a test
was added that fails on the old code. Nothing ran on a device.

| where | what the text now says | why |
|---|---|---|
| 5.1, 9.5, 11, 12.2, 12.3, 15 WP2, U19 | the memo's rule for its spaces; the memo cut by the device into lines of at most 11 characters and pages of 3 lines, one pair a page, a line break never a space; `tx_memo_is_valid`, `tx_format_memo_pages`; the test "the memo on the screen" for WP4 (code) | blocking finding: the SDK's pager showed a line of a long memo twice (its page starts and the drawing's wrap differ), and memos that differ in spaces had the same pages |
| 4.2, 8.3, 12.2 | a key of 32 zero bytes from the SLIP-21 call is refused, `0xB00C` (code) | a call that returned success without writing gave the key of a public seed (two checks) |
| 8.4, 12.2 | the state from the store stands only on the seed check's `LSF_OK`; any answer but that and `LSF_ERR_SEED` is state 5 (code) | every answer but `LSF_ERR_SEED` was taken for "this seed's key" |
| 4.1, 8.4, 9.7, 12.2, L18 | `key_state_get()` refreshes the key state at every command that depends on it, in the build that derives its seed (code); the home text can lag | a seed that changes at an unlock would have let GET_PUBLIC_KEY give out the stored key of another passphrase (inferred by a check, not run: no lock under Speculos) |
| 4.4 rule 2, 7.1 | an APDU that does not parse and a packet of another type wipe a reception (code); the OS's `0xB0` commands do not | rule 2 was applied by the dispatcher only (two checks) |
| 4.4 rule 5, 4.5 | the test commands KEYGEN, SIGN (P1 = 0) and RESET wipe a released signature before their own checks (code) | they wiped only when accepted |
| 3.4, 4.5, 15 WP3 | the curve and the SLIP-21 label set with `override`; `scripts/build.sh` reads the label back from each ELF and fails when it cannot read the symbols (code) | a make command line gave a TEST build the real label; the symbol checks passed when `llvm-nm` failed |
| 12.2, 12.5 | the reception's state checked byte by byte after each error; the reception's fuzz target sends chunks of another INS (code, tests only) | a reception that did not wipe its buffer passed every test; a branch the fuzzer never took |
| 7.7, U20 | 2 perms with the secret key, the second on the host's m, run before every review, in every build; `LSF_PRECOMPUTE=0` is no longer called the reading "that leaves no room for doubt" | the text said "nothing is computed before approval" and the begin ran all the same (as designed) |
| 7.5, 4.4 rule 4, 12.3, L14 | the lost reply reproduced on the shell: the packet is dropped before the app and is not executed; how a test must race the last slice | a check ran it (3 of 6 and 5 of 10 tries) |
| 9.5, 12.3, L17 | the SDK's wording seen under Speculos: "Reject transaction" after the blind-signing warning of a message, the shortened title, "Address" | not the app's code; the snapshots must expect it |
| 8.3, 3.4, L18 | under Speculos a SLIP-21 label is matched as a prefix; what must then hold for the real label; what Speculos checks of the call | observed by WP3 and a check; the first text said "a label outside the load parameters is refused" |
| 8.3 | mechanism B: Speculos does not implement it (`0x4213` with bytes, `0x4215` with words) | WP3 ran it |
| 8.3 | the path buffer is at least max(16, `path_len`) words: 17 for the TEST label | the OS's firewall checks 4 x `path_len` bytes, 68 for `LEANSPHINCS-TEST` |
| 8.3 | `seed_kdf`'s prototype in `seed.h` | the unit tests call it |
| 3.2, 8.4 | `key_state_refresh` and `key_state_get` in `platform/seed.c`; the state by store condition; the builds that keep the seed check it only for a ready or interrupted key; a header of another mode is state 4 without a seed check | they need the seed and are unit-tested there; the engine gives the stored seed only then; no P is loaded for another mode |
| 7.4, 8.2, 8.4 | a key generation that ends while the device is locked records state 5 and derives nothing (code, at the end of WP3) | 7.4: no seed is derived while locked |
| 7.1 | `op_init()` in place of `store_init()`; `G_tick` cleared after a dispatched command; `app_exit` as built | the settings are never cached; a tick seen while idle was a slice of the next operation |
| 7.2, 4.2 | `op_init`, `op_state`, `G_op`, the TEST hooks; the choice word stored only while a choice is on screen; an approval not served while locked; the key state before the seed in `op_sign_start`; m kept with its complement; a release needs a readable signature; "no signature in progress" is `G_dev.op != LSF_OP_SIGN` | each adds a check or states one that 7.2 left open; in `OP_DEFERRED` the engine holds no m to compare with |
| 6.5 | `OP_RECEIVING` is derived from the reception | the state and the reception cannot then disagree |
| 4.1 | GET_KEY_INFO's per mille is 0 outside states 1 and 2; the FAULT build's countermeasure byte is `0xBF` | a stored key of another seed is not disclosed through it; the engine sets bit `0x80` with the injector |
| 4.2 | `sw_of`'s request values by column; a failed Keccak-256 of the payload is `0xB003`; a formatter's refusal `0x6A80`; `0x6A86` for a 256th chunk; an empty last chunk accepted, an empty payload `0x6A80` | 7.2 has no request value for the test set; not the host's data; 4.4 named no status word |
| 4.4 rule 5 | applied before the command's own checks | "before it does anything else" |
| 4.5 | GET_SCHED_STATS's counting; DERIVE_PROBE's bytes and refusals; KEYGEN P1 = 1 without a readable stored seed `0xB002`; the per-APDU count taken before the key state refresh; GENERATE_KEY's parameter checks before `0xB006` | 4.5 gave the fields only; the counts stay those of 0.7.0 |
| 5.1, 15 WP2 | `parser_status_e` as built; `transaction_t`'s pointers valid until `rx_reset()`; the constants of `tx_types.h`; `tx_format_u64`; `rx_push`'s refusal of NULL arguments | 5.1 said "as in the boilerplate"; every displayed field comes from unit-tested, fuzzed code |
| 5.2, 5.3 | a failed hash is `0xB003`; the reserved class is checked before the setting | not the host's data; no choice screen for a message that could never be blind-signed |
| 8.2 | a TEST build checks P1, P2, Lc before `0xB006`; the flash-seed build makes a new random key from state 6 | the engine gives the stored seed only for a ready or interrupted key |
| 9.4, U21 | the consent texts with the line breaks that fit; "Takes about 2 minutes." not shown | a page of the Nano S Plus holds three lines of about 21 characters (Speculos) |
| 9.5 | the address in lowercase; the transaction library's own formatters in place of `format_fpu64_trimmed` | 9.5 gave no case; the SDK's function leaves a string unterminated in one case |
| 10.1, 10.2 | one bound check for every NVM access; Speculos' image ends at the last byte written; the settings record needs its two zero bytes | as built; stricter, fails closed |
| 3.3 | the FAULT and LIFETIME3 builds go to `$LSF_OUT_DIR` when it is set; the ELF only | every build before the release goes to a scratch directory |
| 3.4 | the three switches refuse values other than 0 and 1; `LSF_SEED_STORED` with `override` | a mistyped value must not build |
| 11 | the budgets as built | measured by the build's own tools |
| 12.2, 12.5, 12.6 | `BOLOS_SDK` for the unit tests and the fuzz targets; the build directory `unit-tests/build`; what the tests cover as built | the parser needs `lib_standard_app`; a `build/` at the root is not ignored |
| 13.2 | which file the enforcer's entry-point grep takes now | the app has no `main.c` any more |
| 15 WP3 | "no function or object symbol with u2f"; which assertions stop a build with `LSF_T` 330 | two file entries of empty SDK objects remain; five assertions fire, `seed.c`'s alone once the other four are out |
