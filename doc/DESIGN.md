# leanSPHINCS Ledger app: design of the Rust app with "sign while the user reviews"

Written 2026-12-08 against app 0.5.0; revised 2026-12-09 for app 0.7.0 and after three independent
critiques; revised 2026-12-10 after the app was built in C as 0.8.0; **revised 2026-12-11 into the
design of the Rust app, version 0.9.0** (branch `rust-app`, made from branch `full-app` at `d931aef`,
the commit of the C app 0.8.0), and again the same day after three independent critiques of that
revision. The app implements lean-sphincs commit 898685d, "standard users"
profile: hypertree 18 + 5 + 5, FORS 16 trees of height 10, n = 18 bytes, signature 5,646 bytes. This
document is the contract for the implementation: each work package of section 15 can be done from it
without talking to the others.

**Status of the design.** Nothing here has run on a device. No build is approved for loading:
`scripts/load.sh` and the approved-hash lists are the user's and are not touched by any work package.

**The two decisions of the user of 2026-12-11** (section 16 has their words):

- **U1, the language: Rust.** The app is a Rust app on Ledger's Rust boilerplate and Rust SDK. It is
  a Rust shell and a Rust transaction library around **the existing signing engine, which stays C and
  Thumb-2 assembly, byte for byte as it was verified** (`ledger-app/src/crypto`), called through FFI.
  The engine is not rewritten. The C shell and the C transaction library of app 0.8.0, with their
  tests, are the reference whose behaviour the Rust app must match (1.4).
- **U2, the seed: SLIP-0010, "ed25519 mode", with the master key string `leanSPHINCS seed`.** The
  root is HMAC-SHA512(key = "leanSPHINCS seed", data = the device's BIP39 seed); every child is
  hardened and is the hash output taken as is; the scheme's 32-byte seed SK.seed is the key of the
  app's path, taken as is (8.3). The SLIP-21 node and the Keccak-256 step of the earlier design are
  dropped. What kept another parameter set from the same key was that hash; it is now a hardened
  index of the path that names the scheme revision and the parameter set, computed by the compiler
  from the engine's own header, and the path is still the user's to choose (U22).

**Is it feasible? Yes, as far as an emulator can show; nothing is established on the device.** The
mechanism of each part the two decisions need was run on 2026-12-11 under Speculos 0.27.4, at the API
level of the user's device (26), with the unchanged engine (N8, N9, N11 and the architect's own runs,
section 0); what was not yet run in Rust is listed after the four points:

1. *The toolchain.* The newest Rust SDK (`ledger_device_sdk` 1.48.3) builds for the Nano S Plus
   against the C SDK of firmware 1.6.1 (v26.6.4, API level 26) in Ledger's builder image, and the
   result runs [N8 ran]. The API level is set by the C SDK checkout the build points at; Ledger's
   image and Ledger's CI build at level 27, so the build for this device is our own pinned build
   (2.2).
2. *The engine behind FFI.* Compiled by the crate's build script with the C app's own flags, the
   engine gives the vectors byte for byte, at 10,690 instructions a permutation against the C app's
   10,671 [N11 ran].
3. *Slices during a review.* With the review drawn by the raw NBGL call and the app's own event
   loop, one slice runs per ticker event while the answer is owed; nothing can be read before the
   approval; after an approval at the hold exactly w + 1,385 permutations remain (w + 1,388 at a
   first use): 107 checks of 107 [N11 ran, and again on the architect's build]. **The Rust SDK's own
   review wrappers cannot do this**: they wait in the SDK's loop, and the app ran 0 slices in 60
   ticks [N11 ran]. The design therefore uses the raw calls for every screen (9), which the SDK
   allows (its `sys` feature) and Ledger's rules neither allow nor forbid (L1).
4. *The derivation.* Under Speculos the OS call gives exactly SLIP-0010's "ed25519 mode" with the
   custom master key string, for three recovery phrases [N8, N9 ran]; inside the Rust app, through a
   C shim around the SDK's no-throw wrapper, the derived seed makes the key and the signature of the
   vectors of 8.3, and every refusal of the emulated OS comes back as a code with the app alive
   [spike ran, rev ran].

**Not yet run in Rust, by anyone** (the first-run risks of RP3, each with its acceptance test in
15): key generation in slices through the loop (the experiments ran it in one blocking command);
`lsf_os_slip10_distinct` and the probe of 4.5 (their two derivations were run one by one); the raw
calls for the consent, the public-key review and the blind-signing review (the transaction review,
the spinner, the status screens and the home screen were run); the seed lent through `with_seed` and
wiped with `zeroize` (the experiments cleared a local array); the app's own panic handler; the fault
build. Nothing in the notes suggests any of them behaves differently from what was run.

What no run here can show, in the order in which it can stop the plan: (a) **whether the device's
OS honours a master key string of the app's own** in this mode: no published Ledger app passes one
[N9 ran: 48 repositories], Ledger's documentation does not mention it, and only a device session
with a throwaway phrase can tell (the probe of 4.5; the fallback is in 8.3); (b) whether Ledger
registers the path's prefix (L3d); (c) taps, ticks, the lock and the USB behaviour on the device,
as before (7.3), and whether a derivation the device's OS refuses comes back as a code, as under
Speculos, or ends the app (L3h); (d) whether Ledger accepts a Rust app whose engine is C and
assembly and whose screens use the raw calls (L1). None of these changes the mechanism; (a) and (b)
can change the key every user gets, so they come before the first real key.

**What the critiques of the Rust revision changed (2026-12-11).** Three critics read the revision
(their texts are in N6; the appendix has what was not taken and one line for each change). Three
findings were blocking, and each held when checked against the sources:

1. *Key separation was by convention.* The index s of the path was a literal of the library crate,
   checked against that crate's own copies of the parameters; nothing tied it to the engine's. Now
   the compiler computes s from the constants it reads in the engine's header, the app compares the
   engine's frame with that context before any derivation, and the build script compares the path
   the app will ask for with the one it declares (8.3). A scratch copy with another target sum in
   the engine no longer builds [rev ran].
2. *Ledger's own build and scan could not build the app.* The build script found the C SDK only
   through `LEDGER_SDK_PATH`, which Ledger's CI does not set. It now resolves the SDK as Ledger's
   Rust SDK does (3.4) [rev ran: the scan fails without that, passes with it].
3. *The first library work package could not be built as written.* Its files needed types and logic
   of later packages. The order and the ownership of 15.2 are rewritten: a skeleton of the library
   crate, with every shared type, comes first.

Also taken: in a Rust app the stack protector of the C code compared against 0, because the SDK's
start code never fills the guard word: the shim fills it (6.11) [N6 ran, rev ran]; every exit that
code of the app runs now wipes the whole stack below it, not 3 KB (6.11); the TEST builds' master
key string has the length of the real one, so that the probe cannot fail for its length (4.5); the
compiler's warnings are errors for the engine and the shim, where the experiments had silenced them
without meaning to (3.4); five open points became decisions with a default (U26 to U30).

**What the revision for 0.7.0 changed.** The first version assumed the scheme revision and parameters
of app 0.5.0. Against it, this version has: the sizes and costs of 0.7.0 everywhere; slices rebuilt
around 0.7.0's streamed secrets (a FORS tree is cut by leaves and carries its SHAKE256 state, one-time
keys stay whole); the held-back part changed from "top layer and FORS values" to "top layer and the
randomizer R", which the walk run a second time produces after approval (6.4); the two gaps that 0.7.0
documents closed (6.1); the store at header format version 4 (6.8, 10); key generation as a flow of
about 100 s (8); the budgets measured with NBGL (11); the tests kept working against the new engine
interface (12).

**What the critiques changed.** The critics' texts are the working note N6; what was not taken is in
the appendix at the end. Four findings were blocking; two of them concerned the C build alone (a fresh
clone that did not build with a plain `make`, placeholder metadata in the manifest) and are history.
The two that still shape the design:

1. *Key separation.* The seed taken from the recovery phrase was the same for every parameter set. A
   build with other parameters must make another key: since 2026-12-11 by a hardened index of the
   derivation path that is computed from the scheme revision and the parameter set (8.3).
2. *Computing without the user.* A host could start the secret-key computation as often as it liked.
   Now at most two signing operations compute before approval between two released signatures (7.7),
   and nothing a host sends ends a review (7.5).

Also taken from the critiques: the approval reaches the engine as a constant word together with the
message (6.2, 6.6); a signature can be read only if the counter's read-back set its check bit (6.6);
when the device locks, the engine's secrets are wiped and the request is kept (7.4); a stored key of
another recovery phrase is not disclosed to the host (4.1, 8.5); a key whose counter is lost has a
defined end (8.2); one list of states serves sections 4.3, 6.5 and 7.2; the compliance matrix is
stricter (14.1).

**What the user's decision of 2026-12-09 changed** (U2, first part). The scheme's one 32-byte seed,
SK.seed, is fed from the device's recovery phrase (BIP39), and from SK.seed on everything is
lean-sphincs commit 898685d, unchanged. The flash-seed build is only a fallback and a test build.
What a user must know about recovery is at the head of 8.5 and on the consent screen (9.4).

**What building the app in C changed (2026-12-10).** All seven work packages of the C design were
built, as app 0.8.0, and independent checks reviewed the result under the emulator. Where the code
had to depart from this document for a good reason, the text says what the code does; where a check
found a defect, the code was changed. One finding was of the blocking class: the review of a memo
could show a line twice, and memos that differ only in spaces had the same pages; the memo has a rule
for its spaces and the device cuts it into lines and pages itself (5.1, 9.5). The engine of that work
is the engine of this design; the shell's behaviour, rule by rule, is what the Rust shell must
reproduce (7.2, 12.2).

**What the decisions of 2026-12-11 changed in this document** (before the critiques above). Sections 1 (scope, the version, what
the C app becomes), 2 (toolchain), 3 (layout, features), 4.6 (every change of the protocol), 6.11
(the FFI contract), 7.1, 7.2 and 7.5 (the scheduler on the Rust SDK), 8.3 (the seed), 9 (how the
screens are drawn), 10.1 (the NVM object), 11 (budgets as measured), 12.2, 12.5 and 12.6 (tests in
Rust), 13 (CI), 14 (the Rust requirement, the questions for Ledger), 15 (the work packages) and 16
(U1 and U2 decided; U22 to U25 new). What the decisions do not touch is kept: what is signed (5), the
engine and its interface (6.1 to 6.10), the approval and the held-back cut, the order of checks and
writes, the store's layout, the countermeasures, the flows and their texts, the cap on computing
before approval (7.7). The last table of the appendix lists the changes.

## 0. Conventions and sources

| short | meaning |
|---|---|
| N1, N2, N3, N5 | the readers' notes on Ledger's requirements, the C boilerplate, the C SDK's event loop and the test tooling (2026-12-08). Working notes of this design, kept outside this repository |
| N4 | the note that maps and measures app 0.7.0 (2026-12-09), kept with them |
| N6 | the critiques of this design, verbatim: three of the C design (2026-12-09), two checks of the seed decision of that day, and three of the Rust revision (2026-12-11), kept with them |
| N7 | the note on the scheduler measured with the unchanged 0.7.0 engine under Speculos, C shell (2026-12-09), kept with them |
| N8 | the note on Ledger's Rust platform for this device: boilerplate, SDK, builder image, API level, what Ledger checks (2026-12-11), kept with them |
| N9 | the note on the SLIP-0010 derivation: the specification, the vectors, the OS call under Speculos, the path (2026-12-11), kept with them |
| N10 | the note on what the Rust app must reproduce of the C shell, and which tests carry over (2026-12-11), kept with them |
| N11 | the note on the Rust scheduler experiment: a Rust shell around the unchanged engine under Speculos and Unicorn (2026-12-11), kept with them |
| R1 ... R73 | checklist items of N1 section 2 |
| WP0 ... WP6 | the seven work packages in which the C app 0.8.0 was built (15.1) |
| RP0 ... RP6 | the work packages of the Rust app (15.2) |
| SDK | Ledger's C SDK, ledger-secure-sdk `d56084c` = tag `v26.6.4`, `API_LEVEL := 26`: what firmware 1.6.1 of the Nano S Plus runs. `.sdk` is the clone `scripts/build.sh` makes for the C builds (no tags); the Rust build needs a clone **with its tag** (2.2) |
| RSDK | Ledger's Rust SDK, ledger-device-rust-sdk at `3399fed`: the crates `ledger_device_sdk` 1.48.3 and `ledger_secure_sdk_sys` 1.20.1 ("the sys crate"). File names below are relative to the crate named |
| BPR | Ledger's app-boilerplate-rust at `6b6fc7d` (crate version 1.11.0) |
| BP | Ledger's C app-boilerplate (the C app 0.8.0 followed `BP@989a182`) |
| CL | cargo-ledger 1.18.0, the cargo sub-command of the builder image |
| WF | Ledger's ledger-app-workflows at `c45b162` (a local clone) |
| AIR | Ledger's rules for app code, ledger-app-ai-instructions at `4f0c065`: `instructions/RUST.instructions.md`, `instructions/EMBEDDED.instructions.md` |
| DOCS | Ledger's device-app documentation as Markdown (a local copy) |
| IMGR | the builder image with the Rust toolchain, `ledgerhq/ledger-app-builder/ledger-app-builder@sha256:ed0e669bd02ffe3078305f038ea003c6b280761d1643835332c11b5619a05b05` (tag 5.9.3), unpacked at `env/builder-rust` |
| IMG | the lite builder image (C toolchain only, ledger-app-builder-lite 5.4.6) unpacked at `env/builder`: used by the engine's C checks and by the C reference build |
| the C app 0.8.0 | this repository at commit `d931aef`: the C shell, the C transaction library and their tests |
| the shim | `ledger-app/shim/lsf_platform.c`: the only C file of the app outside the engine (6.11) |
| perm | one Keccak-f[1600] permutation. Modelled device rate **5,700 perms/s**, so 100 ms = 570 perms and 50 ms = 285; README.md of 0.7.0 models 5,619 to 5,748. No device has run this app |
| w | the number of digests the randomizer walk computes, one perm each. In the engine `u.s.attempts` counts the misses, so **w = `u.s.attempts` + 1** = the reference's walk count + 1 (`tests/signer/check.py`), and the walk lands on R = R0 + (w - 1). Expected value 256: the index must fall under one of the 2^10 kept top leaves of 2^18 |

Tags on statements: **[read]** read in the source at the cited line; **[ran]** the architect ran it on
2026-12-09 (the C design); **[spike ran]** the architect ran it on 2026-12-11 (below); **[N3 ran]**,
**[N4 ran]**, **[N5 ran]**, **[N6 ran]**, **[N7 ran]**, **[N8 ran]**, **[N9 ran]**, **[N10 ran]**,
**[N11 ran]** a reader, a critic or an engineer ran it (the note has the detail; N6 has two rounds:
[N6 ran] is a run of a critic of the C design where the text is about the C work, and of a critic
of the Rust revision where it is about the Rust app); **[rev ran]** the architect ran it on
2026-12-11 after the critiques of the Rust revision (the second list below); **[N8 read]** and the
like: read there; **[inference]** a conclusion, not read or run; **[estimate]** a number that nothing
measured; **[model]** arithmetic from measured unit costs. Line numbers of `lsf.c`, `lsf.h`, `lsf_dev.c`,
`lsf_dev.h`, `main.c` and README.md in the sections kept from the C design (5, 6, 8, 10, 12.1) are
those of commit `93250f2` (app 0.7.0), which those sections describe the changes against; where a
line of the engine as built is meant, the text says "as built". Line numbers of the C shell are those
of `d931aef`.

**What the architect ran on 2026-12-11** (the spike: files in `env/scratch-rust-architect/`, a
sub-directory of the architect's own in the shared, git-ignored `env`; nothing in the work tree was
changed by it, and nothing was built for or loaded on a device). The spike is the app of N11's
experiment with three additions: a C shim that holds the engine's state as a C global, wraps the
derivation in the SDK's no-throw function and owns a try context around the Rust loop; the home
screen through the raw NBGL call; a dependency-free library crate beside the app crate. Built in IMGR
with `cargo ledger build nanosplus`, `LEDGER_SDK_PATH` at a tagged v26.6.4 clone: `ledger.api_level`
26.

- **[spike ran]** *The derivation in the Rust app.* `lsf_os_slip10` of the shim, which calls
  `os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, CX_CURVE_Ed25519, path, n, raw64, NULL,
  "leanSPHINCS seed", 16)`, at the default path m/19539'/60'/345915949'/0', for the three recovery
  phrases of 8.3 (Speculos started with `--seed hex:` and the BIP39 seed): the key equals a host
  model written with Python's `hashlib` and `hmac` and the vectors of 8.3; with a NULL key the OS
  gives the key of the standard string "ed25519 seed", another key. 18, 15 and 15 checks, all PASS.
- **[spike ran]** *From the derived seed to the key and a signature.* One command derives the seed
  and makes the key with the engine: the public key equals the vector of 8.3 for each of the three
  phrases; for Speculos' default phrase the signature of m = the bytes 0 to 35 has the SHA-256 of
  8.3; the engine refuses the seed of another path for the stored key (`LSF_ERR_SEED`).
- **[spike ran]** *Refusals as codes.* A path the build does not declare (the TEST prefix, another
  parameter set's index, m/44'/60'/0'/0'/0', a path shorter than the declared prefix) comes back as
  `0x4215`; an unhardened last index as `0x0001`; the empty path as `0x4212`; each with a zeroed key,
  and the app answers the next command. With the throwing syscall the same refusals end a Rust app
  [N8 ran].
- **[spike ran]** *The guard.* A syscall that throws on purpose (a refused path through the throwing
  call) lands in the shim's own `CATCH_ALL`, which wipes the engine's RAM and exits: Speculos logs
  the shim's exit status (81), not the status 1 of the SDK's `c_main`.
- **[spike ran]** *The scheduler is not disturbed by any of it.* N11's paused-ticker suite, unchanged,
  on the spike: 107 PASS, 0 FAIL, on each of four builds (the heap of 8,192 and of 2,048 bytes, before
  and after the raw home screen).
- **[spike ran]** *The home screen without the SDK's wrapper.* `sys::nbgl_useCaseHomeAndSettings` with
  the app's statics: the pages "app is ready", "App settings", "App info", "Quit app"; the switch
  toggled from its callback writes the settings record of 10.2 (`4c53465001b50000`, then
  `4c53465001000000`); Quit runs the app's own callback and the app's own exit (status 82, after the
  wipe), not the SDK's. 9 checks, all PASS.
- **[spike ran]** *Sizes.* Flash 153,161 of 409,600 bytes (code 60,928); RAM globals 10,576 bytes
  with a heap of 2,048 (16,720 with the SDK's default heap of 8,192); 30,380 bytes left for the
  stack, of which the deepest path used 4,668 (the paint method; 4,756 before the SDK's home wrapper
  was taken out). Install parameters read back from the ELF: curve mask `0x04`, one path
  `03 80004c53 8000003c 949e422d`.
- **[spike ran]** *The NVM object under a symbol.* `nvm_data!` passes attributes on: with
  `#[unsafe(export_name = "N_lsf_nvm")]` the ELF has the object `N_lsf_nvm`, 89,088 bytes, at
  `_nvm_data_start`; its offset in the image Speculos saves (`_nvram_data` to `_envram_data`, 91,648
  bytes) is 2,048, after `.rodata`.
- **[spike ran]** *Two crates.* A dependency-free `no_std` library crate as a path dependency of the
  app crate builds and links with `cargo ledger build`; its tests run on the host with plain
  `cargo test` (cargo 1.100.0 of the sandbox, and the image's nightly). `cargo ledger build nanosplus
  -- --locked` fails when `Cargo.lock` would change and passes when it would not. `cargo fmt --all --
  --check` and `cargo ledger clippy nanosplus -- -- -Dwarnings` pass on the spike (rc 0, 0), with
  `LEDGER_SDK_PATH` set: without it the spike's build script stopped (below).
- **[spike ran]** *U2F.* `LEDGER_SDK_EXTRA_CFLAGS=-UHAVE_IO_U2F` with the sys crate rebuilt gives a
  byte-identical ELF: that variable does not take the U2F class out (7.5).
- **[spike ran]** *The numbers of 8.3.* The index s, the masters, the keys and chain codes of the
  table of 8.3 recomputed with a third script (`hashlib`, `hmac`, pycryptodome's Keccak-256): equal
  to N9's; the same code gives SLIP-0010's published test vector 1 for ed25519.

**What the architect ran on 2026-12-11 after the critiques** (files in `env/scratch-rust-architect-rev/`,
a copy of the spike in a sub-directory of its own; nothing in the work tree was changed, nothing was
built for or loaded on a device, and the load scripts the build writes were emptied). The copy has
the changes this revision makes to the mechanism, so that none of them is only on paper:

- **[rev ran]** *The index s computed by the compiler.* A `const fn` Keccak-256, the context string
  and s as functions of the parameters, in the dependency-free crate (no `unsafe`): on the host its
  tests give the known answers of Keccak-256, the context `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`
  from the nine numbers, s = `0x149E422D` and, for T = 330, `0x60B2F641`. In the app crate a `const`
  item computes s from the constants bindgen reads in the engine's header and builds the path from
  it; the running app reports the words `80004c53 8000003c 949e422d 80000000`, and the ELF has no
  code of the hash (it runs in the compiler only).
- **[rev ran]** *Another parameter in the engine stops the build.* A copy with `LSF_T` 330 in
  `lsf.h`: the engine's own assertions stop it first, at three places (the cost of a verification in
  `lsf.h`, `LSF_ATOM_POST` in `lsf_dev.h`, the progress total in `lsf_dev.c`) besides the header's;
  with those four changed as the engine's author would, and nothing else, `cargo ledger build` fails
  with two errors, the parameter pin and the pin of s. With the two pins changed and the engine's
  frame left at T340, the build passes, the app reports the path word `e0b2f641` and "the frame is
  not this context", and refuses to derive. With the frame changed too, the app asks for its
  computed path and the emulated OS refuses it (`0x4215`), because `Cargo.toml` still declares the
  old prefix; read from that ELF, the exported path words and the declared prefix differ, which is
  the comparison of 2.4.
- **[rev ran]** *Ledger's scan without `LEDGER_SDK_PATH`.* `cargo ledger clippy nanosplus -- --
  -Dwarnings` in IMGR with the variable unset: rc 101, "`LEDGER_SDK_PATH: NotPresent`" from the
  spike's build script; with the fallback to `NANOSP_SDK`: rc 0. `cargo ledger build nanosplus` the
  same way: rc 0, `ledger.api_level` 27, `ledger.sdk_version` v27.5.1, and that ELF derives the key of
  the vector. With the variable set: API level 26, clippy rc 0.
- **[rev ran]** *The compiler's warnings.* The experiments' compiler commands for the engine carried
  `-w`: the `cc` crate adds it when told `warnings(false)`, and it silences every warning. With
  `warnings(true)` and `-Werror` the three C files of the engine, its two assembly files and the
  shim compile without a warning, against SDK v26.6.4 and v27.5.1 (clang of IMGR).
- **[rev ran]** *The stack protector's guard word.* In the spike's ELF the entry point is `_start`,
  which goes to `c_main`; `__wrap___stack_chk_init` is linked right behind it and nothing branches to
  it; `__stack_chk_guard` is an object of `.bss` [read in the ELF's symbols and disassembly]. With a
  function of the shim that fills the word from the OS's generator, called first in `sample_main`,
  the running app reports a guard word that is not 0, another one at each of four starts (`6296bffa`,
  `270760ac`, `116fc55d`, `8ddc642d`). `cx_rng_no_throw` returns nothing at API level 26.
- **[rev ran]** *The shim as this revision specifies it.* The path and the master key string copied
  to RAM before the OS call; the engine's state and then the whole stack below wiped on the app's
  exits; the destination of `nvm_write` taken through the SDK's mutable accessor. On that build: the
  derivation suite of the spike for the three phrases, 18, 15 and 15 checks; the home screen suite,
  9; N11's paused-ticker suite, 107 of 107; the exits through the guard (status 81) and through Quit
  (82) still end in the app's code. Flash 153,673 bytes (512 more than the spike, with two more test
  commands), RAM globals 10,576 and the stack 30,380, unchanged; deepest stack 4,668.
- **[rev ran]** *The TEST string of 16 bytes.* A build that declares the TEST prefix and passes
  "leanSPHINCS test": the key at m/19539'/1'/345915949'/0' equals the host's (`2ab3b952...36200be3`),
  a NULL seed key gives the key of the standard string (`0df946ad...1b1e94e6`), the real path and its
  account 1 are refused (`0x4215`), and so is the undeclared sibling m/19539'/2'/345915949'/0', the
  refusal case of the probe.
- **[rev ran]** *The numbers of 8.3 again*, with a script of the architect's that shares no code with
  the notes' or the critics' (`hashlib`, `hmac`, `unicodedata`; the scheme id read from `lsf.h`, the
  context from `tests/signer/ref.py`; stage 2 by `ref.py`): every value of the table, the new TEST
  row and the probe's hashes; Keccak-256 by pycryptodome and by `ref.py`'s own sponge. The same code
  equals SLIP-0010's published test vectors 1 and 2 for ed25519 (24 values) and BIP39's published
  vectors (288 seeds).
- **[rev ran]** *What the build leaves.* The ELF sections `ledger.api_level`, `ledger.sdk_version`,
  `ledger.sdk_hash`, `ledger.target` and `ledger.app_name` each end with a newline (`26\n`,
  `v26.6.4\n`); beside the ELF, the `.hex` and the `.apdu` there is a `.sha256` file, which holds what
  ledgerblue prints as "Application full hash" (CL `src/utils.rs:176-190` [read]), not the SHA-256
  of the ELF file.

Kept from the architect's runs of 2026-12-09, because the design still uses them:

- **[ran]** `tests/emu/speculos_app.sh` on the 0.7.0 builds: ALL PASS in 11.9 s. Under Speculos the
  app computes about 100 times faster than the device (562,000 to 642,000 perms/s, N7 section 1): the
  duration of functional tests is set by the 100 ms ticker and the emulator starts.
- **[ran]** `make ENABLE_SDK_WERROR=1 scan-build` on the engine: "No bugs found" (it stays a check of
  the engine, 13.3).
- **[ran]** `model/model_design.py`: the slice schedule of section 6.3 computed from the unit costs of
  N4. Its figures are marked **[model]**; `tests/signer/slices.py` and the emulator confirmed them
  (12.1, N11).
- **[ran]** The security critic's script on `tests/signer/ref.py`: with one seed and one profile byte,
  the target sums 340 and 330 give the same P and the same 36 chain starts of the top one-time key
  of leaf 0, which then signs one 18-byte value with two different digit strings. N9 ran it again on
  the seed of the default path (8.3).

---

## 1. Scope, non-goals, and what "full app" means here

### 1.1 Goal

Turn the proof of concept into **a Rust app on Ledger's Rust boilerplate and Rust SDK, around the
existing C and assembly signing engine**, which:

1. receives a transaction (or, behind a setting, a raw 36-byte message), shows the standard review,
   and **computes the signature in slices while the review is on screen**;
2. releases a signature only after the user's approval **and** every fault check, writes flash only
   after approval, and never holds a complete valid signature of an unapproved message;
3. builds with the pinned toolchain for the user's Nano S Plus (firmware 1.6.1, API level 26), passes
   the checks of Ledger's guidelines enforcer for a Rust app that can pass without Ledger, and has
   functional tests (Ragger, snapshots), unit tests on the host (`cargo test`), the engine's native
   tests and fuzz targets;
4. keeps the scheme's outputs byte for byte (`tests/signer/vectors.json`: 3 keys, 12 signatures and
   the vector `long_walk`), every fault countermeasure of the engine (6.1, 6.6: the six `LSF_CM_*`,
   second computations that derive their secrets anew, the surrogates and the root computed twice at
   key generation, the counted release, the rule that key generation never clears the counter and
   tags of a key that has signed), and the crash-safety rules: no fault under any host input or
   stored state, every input bounds-checked, no code run from RAM, **no panic on any input** (in a
   Rust app a panic is an exit, 6.11);
5. **takes its key from the user's recovery phrase** (decision U2), in two stages (8.3): stage 1,
   the OS's SLIP-0010 derivation in "ed25519 mode" under the master key string `leanSPHINCS seed`,
   turns the recovery phrase (BIP39) into the scheme's 32-byte seed SK.seed; stage 2 turns SK.seed
   into every secret and the public key exactly as lean-sphincs commit 898685d does, unchanged. The
   key can be made again from the recovery phrase; its signature count cannot (8.5).

### 1.2 What "follows Ledger's boilerplate and documentation" means now

Ledger writes that a new app is written in Rust (`BP README.md:1-4`, DOCS `getting-started.md:43`,
DOCS `integration/how-to/app-boilerplate.md`). The app follows the Rust boilerplate (BPR) in what a
reviewer and Ledger's tools look at, and departs from it where "sign while the user reviews" or the
engine forces it; every departure is listed here and argued where it is designed.

| taken from the Rust boilerplate | where |
|---|---|
| the build: `cargo ledger build nanosplus`, `Cargo.toml` with `[package.metadata.ledger]`, `rust-toolchain.toml`, `.cargo/config.toml` (size optimisation, link-time optimisation, `build-std`), `ledger_app.toml` with `sdk = "Rust"` | 2, 3.4 |
| `ledger_device_sdk` with the features `io_new` and `nano_nbgl`; one `Comm`; the entry `sample_main`; status words as a Rust enum; one handler per instruction | 3.2, 4.2 |
| the tests' layout: `tests/application_client/`, `tests/standalone/` with snapshots | 12.3 |
| the workflows: the guidelines enforcer, build, Ragger tests, lint | 13.1 |

| departure | why | where |
|---|---|---|
| the signing engine is C and Thumb-2 assembly, compiled by the crate's build script and called through FFI; one more C file, the shim, wraps the derivation and owns the engine's state | U1 as decided: the engine is finished and verified (3,742 checks, 89 mutants), and its assembly permutation is what makes a signature take 24 s and not minutes; AIR says nothing about C or assembly inside a Rust app (L1) | 3.2, 6.11 |
| every screen is drawn with the raw NBGL use cases (`ledger_device_sdk::sys`), not with the SDK's `Nbgl*` wrappers | every review wrapper of the SDK waits in the SDK's own loop until the user has chosen; no code of the app runs meanwhile [N11 ran: 0 slices in 60 ticks] | 7.1, 9 |
| the main loop is the app's own loop on `Comm::next_event()`, not the boilerplate's `next_command()` | the pump runs on ticker events | 7.1 |
| the instruction is not decoded with `TryFrom<ApduHeader>`; one dispatch function keeps the C order of checks | two rules must act before the P1, P2 and length refusals (rules 2 and 5 of 4.4) | 4.4 |
| the settings and the store are the app's own NVM object, not the SDK's `AtomicStorage` | the store's layout belongs to the engine (88 KB; an `AtomicStorage` keeps two copies), and the settings record reads "off" for anything but its one valid form | 10 |
| a library crate beside the app crate holds everything that needs neither the SDK nor the engine | so that the shell's logic and the transaction library are tested on the host with `cargo test`; BPR has no unit tests in `src/` [N8 read] | 3.2, 12.2 |
| the release build is our own pinned build, not the artefact of Ledger's CI | Ledger's reusable build runs in the `latest` image (C SDK v27.5.1, API level 27) after `cargo update ledger_device_sdk` (`WF reusable_build.yml:145, 189-212` [read]); the user's device is on API level 26 | 2.2, 13 |

"Full app" = scope **P** of N1 (the app we build now, sideloaded on the user's device) done
completely, plus everything of scope **S** (a submission to Ledger) that a repository can carry.
Section 14 gives the status of each of R1 to R73 and of Ledger's Rust rules. In short:

- Met by this design: R2, R4, R6 to R11, R13 (for the engine, by our own check), R15, R16, R18 to
  R23, R26, R29 to R36, R40 to R43, R45, R47, R49 to R53, R55 to R58, R60 to R68, R71, and Ledger's
  statement that a new app is written in Rust. R3 and R5 are requirements of the Makefile build,
  which `Cargo.toml` and `cargo ledger build` replace.
- Met in part, as far as possible without Ledger or the user: R1 and R14 (workflows present; green
  only on GitHub, and Ledger's own build is at API level 27), R17 (no metadata until the user gives
  them, U10), R24 (one hardened prefix of the app's own; whether Ledger registers it is L3d), R28
  (the signature is released only after approval, but computing starts before: L4), R37, R38, R39,
  R46, R54.
- Not met, knowingly: R12 (the database record is prepared; Ledger must merge it), R44 (the app's
  own Keccak permutation and the whole hash layer built on it, now also against AIR's "use the SDK's
  cryptographic primitives"), R69 (Ledger's CodeQL workflow has no branch for a Rust app), R72 (no
  licence chosen), R73, and the submission deliverables that need other devices, a wallet, a video
  or an audit (N1 section 4, rows 13, 15 to 23).

### 1.3 Non-goals of this round

- Devices other than the Nano S Plus. The code stays device-neutral where it costs nothing (NBGL use
  cases only), but no other device is listed in the manifest, built in CI or tested.
- A real Ethereum transaction format (ERC-4337, EIP-8141, EIP-712). The transaction of section 5 is
  a demonstration format in the boilerplate's spirit; the real one is the user's decision (U3).
- The engine in Rust, and a Keccak through `cx_` calls. The engine is kept as it is (U1); the
  boundary that would let either be tried later is the engine's interface (6.2, 6.10).
- Key generation started from the device menu (no host). It is started by an APDU and confirmed on
  the device (section 8).
- Several keys per recovery phrase in one installation, a backup of the counter and tags, swap,
  tokens, TLV, PKI, Bluetooth, NFC. The derivation path has an account index (8.3); no command sets
  it in this round (U23).
- Side-channel protection (as in 0.7.0: none).
- One-time keys cut inside (6.3, decision U14) and the verification cut in parts: fallbacks, not
  built.
- A non-blocking review in Ledger's Rust SDK (it would remove the raw NBGL calls): asked of Ledger
  (L19), not built here.

### 1.4 The version, and what the C app 0.8.0 becomes

- **The Rust app is version 0.9.0.** 0.8.0 is the C app (`d931aef`); the app has not run on a device
  and is not approved, so it stays below 1.0. GET_VERSION answers `00 09 00`; the Info page and
  `tests/emu/lsf_emu.py` follow. The names of 3.3 do not change (the user's `scripts/load.sh` names
  them).
- **The engine is kept where it is and as it is**: `ledger-app/src/crypto/` (three C files, two
  assembly files, three headers), with `tests/signer/` and `unit-tests/engine/`. No byte of it
  changes in this round, comments included: two of its comments still say "the SLIP-21 build" for
  the build that stores no seed (`lsf_dev.c:170`, `lsf_dev.h:113`, as built); they are listed as
  stale wording and left for the next change of the engine, because `tests/signer/mutants.py` finds
  its places by the exact text. The same words stand in four comments of the engine's tests
  (`tests/signer/run.sh:69, 260, 330`, `unit-tests/engine/CMakeLists.txt:26` [read]); these are not
  engine sources and anchor no mutant: RP6 rewrites them as "the build that derives its seed".
- **The C shell and the C transaction library are the reference, in place, until the Rust app has
  passed** (`ledger-app/Makefile`, `ledger-app/src/` outside `crypto/`, `unit-tests/app`,
  `unit-tests/tx`, `fuzzing/`, `scripts/build.sh`). During the work they are not changed, they are
  not in the manifest, they are never built into `dist/`, and they stay buildable
  (`LSF_OUT_DIR=<scratch> scripts/build.sh`) so that the Rust code can be compared with them: the
  shell's rules are ported test by test (12.2), and the Rust transaction library is run against the
  C one on random inputs (12.5). They derive the seed the old way and are not brought to the new
  derivation: a reference for behaviour, not an app to load. The Rust crate lives in the same
  directory, `ledger-app/`: cargo reads no `.c` file it is not told to compile, the C build reads
  nothing outside `src/` and its `Makefile`, and the shim is outside `src/` for that reason (3.2).
  Two files of the reference's surroundings are touched before its removal, each under a condition
  that keeps the reference as it is: the case generator `unit-tests/tx/tx_cases.py` gains one output
  (15.2, RP1: every file it wrote before stays byte for byte), and `dist/BUILD-INFO.txt` gains one
  line (below).
- **When the Rust app has passed every suite of 12.6, the last work package removes the C shell,
  its tests and its scripts in one commit** (15, RP6). The history keeps them at `d931aef`. Keeping
  them in the tree under another directory instead is decision U24.
- **`dist/` holds the C builds of 0.8.0 until the last work package rebuilds it as 0.9.0** with the
  pinned Rust build. Neither is approved; `scripts/APPROVED-SHA256` stays empty. Those C builds
  derive the seed the withdrawn way, under the very file names the user's `scripts/load.sh` loads:
  so that nobody reads them as the app of this design, the first work package adds one line to
  `dist/BUILD-INFO.txt` and to `CHANGELOG.md` ("the builds of 0.8.0 in `dist/` use a seed derivation
  withdrawn on 2026-12-11; they are not to be approved or loaded"). `dist/SHA256SUMS` lists the four
  `.apdu` and `.elf` files only [read], so that line changes no listed hash.
- **`scripts/build.sh` stays a name that works.** The user's `scripts/load.sh`, which is never
  edited, tells its reader to "run scripts/build.sh" (its lines 33, 38, 56 and 58 [read]). Until the
  removal it is the C reference build; in the removal commit it becomes three lines that run
  `scripts/build-rust.sh` with the same arguments.
- `leanvm-pow/ledger/app` does not build since 0.8.0: its Makefile names `keccak_thumb2.S`, which
  left with `KECCAK_PERM=1` (`leanvm-pow/ledger/app/Makefile:16` [read]). It is outside this app;
  RP6 says so in `README.md` and `CHANGELOG.md` and changes nothing there.
- The Python client, the functional tests, the emulator suites and the host tools are kept and
  adapted (12.3, 12.4). `legacy-p99r/` is history and is never changed.

---

## 2. Toolchain

### 2.1 Which boilerplate and which SDK, and why

| item | followed | reason |
|---|---|---|
| build definition | BPR at `6b6fc7d`: `Cargo.toml`, `rust-toolchain.toml`, `.cargo/config.toml`, built with `cargo ledger build nanosplus` (CL) | the Rust boilerplate is what Ledger asks of a new app (U1). CL builds for the built-in triple `thumbv8m.main-none-eabi` with `-Crelocation-model=ropi-rwpi`, the linker wrapper `link_wrap.sh`, the two link scripts and `--cfg ledger_device="nanosplus"`; a plain `cargo build` or a `RUSTFLAGS` override is refused by the SDK's build scripts (RSDK sys `build.rs:776-812` [N8 read]) |
| Rust SDK | `ledger_device_sdk` **1.48.3** with `ledger_secure_sdk_sys` 1.20.1, features `io_new`, `nano_nbgl` and `sys` | the latest release, which Ledger's check requires (`WF scripts/check_rust_sdk.sh:39-48` [read]); it builds and runs against the C SDK of API level 26 [N8 ran, N11 ran]. `io_new` is the I/O module of the boilerplate; `nano_nbgl` gives NBGL on a Nano; `sys` re-exports the raw bindings (RSDK `ledger_device_sdk/Cargo.toml` [read]), which the screens (9), the store (10.1) and the lock test (7.4) need |
| C SDK under it | tag `v26.6.4` (`d56084c`), **selected by the environment variable `LEDGER_SDK_PATH`** | the API level of a Rust app is that of the C SDK checkout the sys crate is pointed at: its build script takes `LEDGER_SDK_PATH`, else `NANOSP_SDK`, and reads `API_LEVEL` from that checkout's `Makefile.defines` into the ELF section `ledger.api_level` (RSDK sys `build.rs:250-258, 1036-1047` [N8 read, read]). It is not a crate feature and not a crate version. The same crates built without the variable in IMGR declare API level 27 [N8 ran, rev ran]. The app's own build script, which needs the same checkout for the shim, resolves it the same way (3.4) |
| source layout | BPR's (`src/main.rs`, `src/handlers/`, `src/app_ui/`, `src/settings.rs`) for the app crate, adapted (3.2) | reviewers find their way |
| split reception | the C app's (4.4, rule 1), ported; not BPR's `Chunks` (`BPR src/main.rs:151-172`: a growing vector, other rules, an unchecked addition) | every input bounds-checked; fixed buffer |
| functional tests | the C app's Python client and Ragger tests, kept (12.3) | they speak the protocol, not the language |
| unit tests | `cargo test` on the host for the library crate; cmocka stays for the engine (`unit-tests/engine`) and for the shim | BPR has no unit tests; the SDK's own test runner needs Speculos inside the image, which IMGR does not have (N8 2.5) |

### 2.2 Pins

| what | pin |
|---|---|
| builder image | IMGR: `ledgerhq/ledger-app-builder/ledger-app-builder@sha256:ed0e669bd02ffe3078305f038ea003c6b280761d1643835332c11b5619a05b05` (tag 5.9.3, `latest` on 2026-12-11; 1.4 GB compressed, 3.7 GB unpacked [N8 ran]). It has `nightly-2026-09-15` (rustc 1.100.0-nightly), cargo-ledger 1.18.0, clang 21, the Arm GCC sysroot, ledgerblue 0.1.58, ledgered 0.23.0; no Speculos |
| Rust toolchain | `rust-toolchain.toml`: `channel = "nightly-2026-09-15"`. It must equal the image's `RUSTUP_TOOLCHAIN`, or Ledger's check fails (`WF scripts/check_rust_sdk.sh:20-37` [read]). Nightly is required: `build-std` rebuilds `core` and `alloc` |
| crates | `Cargo.lock`, committed; the build passes `--locked` (a lock file that would change stops the build [spike ran]). `ledger_device_sdk = "1.48.3"`: a plain requirement, as the boilerplate has it, so that Ledger's reusable build can run its `cargo update ledger_device_sdk` (`WF reusable_build.yml:195` [read]) and dependabot edits the lock file alone; **what pins our build is the lock file with `--locked`**, not the requirement |
| C SDK | a clone of ledger-secure-sdk **at the tag** `v26.6.4`, commit `d56084c98523794c7920ca5c5b55a703381ba680`, in `env/rust-app/sdk-v26.6.4`. The clone `.sdk` of the C builds has no tag, and the sys crate then writes git's error message into `ledger.sdk_version` (sys `build.rs:1010-1030`; [N8 ran]: "fatal: No names found, cannot describe anything.") |
| the engine's C flags | `scripts/engine-cflags.txt`, checked in: the flag list of the C app's own compile command for `src/crypto`, and `-Werror` (3.4). The build compares what the compiler was given with it |
| Speculos | 0.27.4 (`scripts/speculos-rootless.sh`); it runs the Rust ELFs and takes the shared library of the ELF's API level [N8 ran] |
| Ragger | 1.50.0, pinned in `tests/standalone/requirements.txt` with `speculos==0.27.4` |
| the engine's C checks | IMG (lite): clang-format 21.1.8, scan-build, cmocka; as for the C app |

**What cannot be pinned our way in Ledger's CI.** The reusable build runs in the image `...:latest`
(today API level 27), ignores its `sdk_reference` input for a Rust app, and runs `cargo update
ledger_device_sdk` before building (`WF reusable_build.yml:55-58, 145, 189-212` [read]); the enforcer
requires the latest crate (`check_rust_sdk.sh`; BPR itself, locked at 1.48.0, fails it today [N8
ran]). So Ledger's CI builds this source at API level 27 with whatever crate is newest: useful as a
check that the app still builds there (it does today: N11's experiment builds at both levels and
passes its 107 checks at both [N11 ran]), not the binary for firmware 1.6.1. **The binary of `dist/`
is made by `scripts/build-rust.sh` and by nothing else**; our own CI job runs the same pinned build
(13.1). Ledger's environment sets `NANOSP_SDK` and no `LEDGER_SDK_PATH` (IMGR's image
configuration [read]): the app builds there because its build script falls back as the sys crate
does (3.4); only `scripts/build-rust.sh` refuses to run without `LEDGER_SDK_PATH`. When the user's device moves to firmware 1.7.0 or later (API level 27 in the C SDK's
`api_levels.json` [N8 read]), the pin moves to the image's own SDK and the two builds become one.
Each release of the SDK crate forces a bump (the enforcer's rule), and each bump is a rebuild and a
re-run of every suite: question L12.

### 2.3 Devices

- Now: `devices = ["nanos+"]`.
- Later, each with its own work: Nano X (28 KB of RAM, 256-byte flash pages against the store's
  512-byte pages, another secure element whose Keccak rate was never measured, a watchdog), Stax and
  Flex (touch flows, 36 KB, watchdog), Nano Gen5. The engine's assembly was compiled for all six
  targets of the C SDK at 0.5.0 (N4 8.3); nothing of that was tried with the Rust SDK.

### 2.4 Build commands (rootless)

Every command inside an image goes through `scripts/in-rootfs-overlay.sh`, so that the shared root
filesystem is never written. `scripts/build-rust.sh` (RP0) does the whole build; what it runs for one
build, with R = the repository, E = `env/rust-app` (a new sub-directory of our own in the shared
`env`: the overlay `E/overlay`, the cargo cache `E/cargo-home`, the tagged SDK clone
`E/sdk-v26.6.4`):

```sh
scripts/oci-pull.sh ledgerhq/ledger-app-builder/ledger-app-builder \
    sha256:ed0e669bd02ffe3078305f038ea003c6b280761d1643835332c11b5619a05b05 env/builder-rust   # once
git clone -q --depth 1 --branch v26.6.4 https://github.com/LedgerHQ/ledger-secure-sdk E/sdk-v26.6.4   # once
git -C E/sdk-v26.6.4 describe --tags --exact-match    # must print v26.6.4; rev-parse HEAD must be d56084c9...
scripts/in-rootfs-overlay.sh env/builder-rust E/overlay -b R:/work -b E/sdk-v26.6.4:/sdk26 -b E/cargo-home:/cargo \
    -w /work/ledger-app -e CARGO_HOME=/cargo -e LEDGER_SDK_PATH=/sdk26 -e CC_ENABLE_DEBUG_OUTPUT=1 \
    -- cargo ledger build nanosplus -- --locked [--features <one build feature of 3.3>]
```

[N8 ran, N11 ran, spike ran, N6 ran, rev ran: this command with the paths of their scratch
directories; 4 to 16 s a build.] The output is `ledger-app/target/nanosplus/release/leansphincs` (the
ELF), with a `.hex`, an `.apdu` and a `.sha256` beside it: the `.apdu` is the offline load script,
made by `python3 -m ledgerblue.loadApp ... --offline` (CL `src/utils.rs:146-165` [read]) as the C
SDK's Makefile makes `bin/app.apdu` (`SDK Makefile.rules_generic:181` [read]); it is the file the
user's `scripts/load.sh` would send. The `.sha256` holds the line ledgerblue prints as "Application
full hash" for that load (CL `src/utils.rs:176-190` [read]); it is not the SHA-256 of the ELF file
[rev ran: the two differ].

```sh
scripts/build-rust.sh                 # default build and TEST build into dist/ (LSF_OUT_DIR: into that directory)
scripts/build-rust.sh fault           # the emulator's fault-injection build, never in dist/
scripts/build-rust.sh lifetime3       # a TEST build with a lifetime of 3 signatures, emulator only, never in dist/
scripts/build-rust.sh flash_seed      # the fallback build that keeps a random seed in flash, never in dist/
scripts/build-rust.sh no_precompute   # the default build without a slice before approval, never in dist/
```

**What `scripts/build-rust.sh` checks on every ELF it makes, and fails on** (each check fails when its
input cannot be read: the lesson of the C build script):

1. the ELF sections `ledger.api_level` = `26`, `ledger.sdk_version` = `v26.6.4`, `ledger.sdk_hash` =
   `d56084c9...`, `ledger.target` = `nanos2`, `ledger.app_name` = the build's name (3.3). Each
   section's text ends with one newline [rev ran]: the comparison takes exactly one off and then
   compares the whole string;
2. **the path** (3.4, 8.3): the install parameters (the object `install_parameters`), tag 4, hold the
   curve mask `0x04` (ed25519 alone) and exactly one path of three words; the object `LSF_PATH` (16
   bytes, the four words the app asks the OS for, computed by the compiler from the engine's header)
   starts with those three words and ends with `0x80000000`; its second word is `0x8000003C` in the
   default and the no-precompute build and `0x80000001` in every other; and its third word is
   `0x80000000` + s, with s computed in the script itself by the formula of 8.3 (a Python step: the
   scheme id read from `ledger-app/src/crypto/lsf.h`, the context from `tests/signer/ref.py`, the
   Keccak-256 of `ref.py`). No literal of s is in the script [rev ran: the reading of `LSF_PATH` and
   of the install parameters from an ELF, on a build where they agree and on one where they do not];
3. the symbols (read once; the list must name `sample_main`, `lsf_dev_sign_step`, `lsf_guard_seed`
   and `lsf_wipe_all`): the default build has no `g_lsf_fault`, no `lsf_test_dispatch`, no
   `lsf_dev_reset`, no `lsf_os_slip10_probe`; a TEST build has `lsf_test_dispatch` and no
   `g_lsf_fault`; the fault build has `g_lsf_fault`. `__stack_chk_guard` lies between `_bss` and
   `_ebss`, and the disassembly of `sample_main` branches to `lsf_guard_seed` before it branches to
   `lsf_guard_run` (6.11);
4. the engine's and the shim's compiler commands, as the build script printed them
   (`CC_ENABLE_DEBUG_OUTPUT=1`): the flags are those of `scripts/engine-cflags.txt`, the defines are
   those of the build's features (3.4), no command defines `LSF_TEST_HARNESS`, and **no command
   carries `-w`** (3.4);
5. the budgets of section 11, written to `budget-*.txt` by `scripts/elf-budget-rust.py`;
6. **who can reach a panic** (3.4): the functions of the ELF that branch to one of `core`'s panic
   entry points or to the app's panic handler are written to `panic-callers-*.txt`; the script
   fails if one of them belongs to the app's two crates and is not in `scripts/panic-allow.txt`, a
   list kept by hand in which every entry names the broken invariant it stands for [not built yet:
   RP3 writes it against the first complete ELF; a function that link-time optimisation has merged
   into its caller is listed under the caller's name];
7. the `.hex` is deleted; an `.apdu` is kept only as `leansphincs-final-device.apdu` and
   `leansphincs-final-test.apdu` of the default and TEST builds (the two files `scripts/load.sh`
   names); every other load script is deleted. The content of the `.sha256` of those two builds is
   written into `dist/BUILD-INFO.txt` as "application hash (ledgerblue)", and the file is deleted
   (it is expected to be the identifier a device shows when the app is loaded [inference: not
   checked on a device]). Nothing is loaded by this script, and nothing can be loaded without the
   user's `scripts/APPROVED-SHA256`.

The ELFs are reproducible: N11 built each of its three twice and got the same SHA-256 [N11 ran]. The
`.apdu` is not (ledgerblue draws a key for it at each build, as for the C app [inference from the
build's own output, "Generated random root public key"]); `dist/SHA256SUMS` lists what was built.

The C reference build stays `scripts/build.sh` (IMG, make), into a scratch directory only (1.4),
with its own `scripts/elf-budget.py`; both go with the C shell.

### 2.5 The manifest (`ledger_app.toml`, at the repository root)

```toml
[app]
build_directory = "./ledger-app/"
sdk = "Rust"
devices = ["nanos+"]

[pytest.standalone]
directory = "./tests/standalone/"
```

`ledger-manifest --check` accepts a Rust manifest of this shape and `--output-sdk` prints `rust` [N8
ran, on BPR's]. The C manifest's `[use_cases]` (make variables) and `[unit_tests]` (a CMake project)
go: the builds are cargo features (3.3), which Ledger's reusable build takes through its `features`
input (`WF reusable_build.yml:189-212` [read]), and the unit tests are run by our own job (13.1).
**There is no `[metadata]` table until the user gives an author and a contact address (U10)**: the
manifest tool refuses a contact that is not an e-mail address and stops [ran, 2026-12-09, ledgered
0.20.0]; without the table the check passes.

---

## 3. Repository and source layout

### 3.1 Decision: two crates; the app crate in `ledger-app/`; the engine where it is

- **The app crate is `ledger-app/`** (the manifest's `build_directory`, as for the C app): package
  `leansphincs`, a `no_std` binary. It holds everything that touches the SDK, the OS or the engine:
  the entry and the loop, the FFI, the store, the OS derivation, the raw NBGL screens. All `unsafe`
  of the app is here, in four modules (6.11).
- **The library crate is `shell/`** at the repository root: package `lsf-shell`, `no_std`, **no
  dependency at all**, `#![forbid(unsafe_code)]`. It holds everything that needs neither the SDK nor
  the engine's C: the transaction library, the reception, the status words, the dispatch, the
  operation state machine and its pump, the key state, the settings record's format, the path's
  fixed words and the function that computes its index s (8.3), every text. It reaches the device
  through traits (7.2) that the app crate implements and that fakes implement in the tests. It is a path dependency of the app crate (`lsf-shell = {
  path = "../shell" }`), built and linked by `cargo ledger build`, and tested on the host with plain
  `cargo test` [spike ran: both].
- **The engine stays in `ledger-app/src/crypto/`**, compiled in place by the app crate's build
  script (3.4). `tests/signer/`, `unit-tests/engine/` and every script that names that path keep
  working.
- **The shim is `ledger-app/shim/`**, outside `src/`: it is C that includes SDK headers, the engine
  includes none, and the C reference build compiles every `.c` file under `src/` (1.4).
- **One more crate exists only while the C reference does: `shell/difftest/`**, a host-only test
  crate that compiles the C transaction library and compares it with the Rust one (12.5). It is not
  a member of anything the device build reads; the library crate does not know it.
- The repository root stays the "app repository": `ledger_app.toml`, `tests/standalone/`,
  `tests/application_client/`, `doc/`, `.github/workflows/`, `CHANGELOG.md`. `legacy-p99r/`,
  `leanvm-pow/`, `trezor/`, `host/`, `vectors/`, `results/` are not moved.

Why two crates and not one: a binary crate that depends on `ledger_device_sdk` cannot be built for
the host (the sys crate's build script wants a device and a C SDK), so nothing in it can be run by
`cargo test`. BPR lives with that and has no unit tests. The C shell has 41 of them in its default
configuration (N10 4.3), and they found defects the emulator suites did not see (N10 section 7);
the rules they test (7.2) are what protects a key, so they must stay runnable in seconds.

Why the app crate shares its directory with the C reference for the time of the work: nothing that
exists moves, so the reference keeps building and its tests keep running unchanged; when it is
removed (RP6) the directory holds the Rust app and its engine and nothing else.

### 3.2 Tree after the change

```
ledger_app.toml  CHANGELOG.md  README.md  .clang-format (the engine's)  .gitignore  .yamllint.yml
.github/workflows/{guidelines_enforcer,build_and_functional_tests,unit_tests,coding_style_checks,engine_checks}.yml
doc/{DESIGN.md,APDU.md,TRANSACTION.md}
ledger-app/                             the app crate
  Cargo.toml  Cargo.lock  clippy.toml  rust-toolchain.toml  .cargo/config.toml
  build.rs                              compiles the engine and the shim, binds the engine's header, makes the home glyph (3.4)
  icons/leansphincs_14px.gif            the C app's artwork, 14x14, 1 bit; beside it the 14x14 mask of the home glyph (9)
  shim/lsf_platform.{c,h}               G_dev; lsf_guard_seed, lsf_guard_run, lsf_wipe_all (6.11); lsf_os_slip10,
                                        lsf_os_slip10_distinct, lsf_os_slip10_probe (8.3)
  src/main.rs                           sample_main, the loop (7.1), the app's exit and panic handler
  src/engine.rs                         the engine behind one safe type; implements shell's Engine (6.11); the path
                                        index s computed from the engine's header, its pins, LSF_PATH (8.3)
  src/store.rs                          the NVM object; lsf_store_read / lsf_store_write; the settings page (10.1)
  src/seed_os.rs                        implements shell's SeedSource on the shim, the stored seed and the generator (8.3)
  src/io.rs                             implements shell's Io on Comm; the lock test (7.4); the Keccak-256 of a payload
  src/ui.rs                             the raw NBGL calls, their statics, the callbacks; implements shell's Ui (9)
  src/test_cmds.rs                      TEST builds only: lsf_test_dispatch, the exported entry of the test command set
  src/crypto/keccak.{c,h}  keccak_rc.S  keccak_v2_thumb2.S  lsf.{c,h}  lsf_dev.{c,h}     the engine, unchanged
shell/                                  the library crate lsf-shell (no_std, no dependency, no unsafe)
  Cargo.toml
  src/lib.rs
  src/platform.rs                       the traits Engine, SeedSource, Io, Ui, Settings and their types (7.2)
  Cargo.toml  clippy.toml               (3.4)
  src/lib.rs                            declares every module below, and nothing else
  src/platform.rs                       every type two modules share, and the traits Engine, SeedSource, Io, Ui,
                                        Settings (7.2)
  src/seed.rs                           the master key strings, the path's fixed words, and as const fn: Keccak-256
                                        of one block, the context string and the index s of a parameter set (8.3)
  src/sw.rs                             the status words; sw_of (4.2)
  src/apdu.rs                           instructions decoded and checked: two pure functions (4.4)
  src/reassembly.rs                     split reception, rule 1 of 4.4
  src/transaction/{mod,parse,format,memo}.rs      LSTX version 1, the formatters, the memo's rule and pages (5.1, 9.5)
  src/choice.rs                         the rule of the choice word, one pure function (7.2)
  src/op.rs                             the one pending operation: the dispatch with rules 2, 5, 6 of 4.4, states,
                                        credit, lock, pump (7.2)
  src/keystate.rs                       the key state and its refresh (8.4); the GENERATE_KEY table (8.2)
  src/settings.rs                       the settings record's format (10.2)
  src/text.rs                           the home taglines, the consent texts, the progress texts (9)
  src/handlers/{mod,version,app_name,public_key,sign_tx,sign_hash,signature,generate_key,key_info}.rs
                                        one per instruction of CLA 0xE0 (4.1)
  src/test_cmds.rs                      feature test_cmds only: the PoC's command set under CLA 0xE1 (4.5)
  tests/                                host tests (12.2); fakes/ for the operation's tests; tx_cases.rs, generated
  fuzz/                                 cargo-fuzz targets (12.5)
  difftest/                             until RP6: a host-only crate of its own, the C transaction library against
                                        the Rust one (12.5)
tests/
  signer/        native tests of the engine (kept); scan_stub.c and its Makefile for the engine's scan (13.3)
  emu/           Speculos and Unicorn suites of the TEST and FAULT builds (kept, adapted)
  application_client/   Python client (kept, adapted)
  standalone/    Ragger tests, snapshots (kept, adapted)
unit-tests/      CMakeLists.txt, engine/ (kept), shim/ (new: the shim against fake SDK headers of its own)
scripts/         build-rust.sh, build.sh (after RP6: three lines that run build-rust.sh, 1.4), engine-cflags.txt,
                 elf-budget-rust.py, panic-allow.txt, check-enforcer.sh, check-engine.sh, in-rootfs-overlay.sh,
                 setup-overlay.sh, oci-pull.sh, speculos-rootless.sh, (the user's load.sh, APPROVED-SHA256)
dist/ host/ legacy-p99r/ leanvm-pow/ trezor/ vectors/ results/ BENCHMARK.md      unchanged places
```

Until RP6 the tree also has the C reference: `ledger-app/Makefile`, `ledger-app/src/` outside
`crypto/` (`app_main.c`, `apdu/`, `handler/`, `helper/`, `op/`, `platform/`, `transaction/`, `ui/`,
the headers), `unit-tests/app/`, `unit-tests/tx/`, `fuzzing/`, `scripts/build.sh` as the C build,
`scripts/elf-budget.py`, `scripts/check-default-flags.sh`, `scripts/stack-estimate.py`, and
`shell/difftest/`.

### 3.3 Names, versions and builds

The package is `leansphincs` (the ELF's file name; Ledger's check wants a name that is not the
boilerplate's, `WF scripts/cargo_metadata_dump.py` [N8 read]), version `0.9.0`. The app's name on the
device comes from `[package.metadata.ledger]`.

| build | cargo features | name on the device | declared path (3.4) | file |
|---|---|---|---|---|
| default (production shape) | none | `leanSPHINCS final` | the real prefix | `dist/leansphincs-final-device.{apdu,elf}` |
| TEST | `test_build` | `leanSPHINCS final TEST` | the TEST prefix | `dist/leansphincs-final-test.{apdu,elf}` |
| FAULT (emulator only) | `fault_build` | `leanSPHINCS final FAULT` | the TEST prefix | never in `dist/`: `tests/emu/build/`, or `$LSF_OUT_DIR`; the ELF only |
| LIFETIME3 (emulator only) | `lifetime3` | `leanSPHINCS final TEST` | the TEST prefix | as FAULT |
| flash-seed (fallback, 8.3) | `flash_seed` | `leanSPHINCS final` | the TEST prefix | as FAULT |
| no-precompute (7.7) | `no_precompute` | `leanSPHINCS final` | the real prefix | as FAULT |

The names are those of 0.5.0 to 0.8.0 on purpose: the user's `scripts/load.sh` names the two files of
`dist/` and the two app names, and must not be edited. A shorter registered name is decision U7;
whether the flash-seed build stays in the Rust app is decision U30.

### 3.4 `ledger-app/Cargo.toml`, `.cargo/config.toml` and `build.rs` (complete list of settings)

```toml
[package]
name = "leansphincs"
version = "0.9.0"
edition = "2021"

[dependencies]
ledger_device_sdk = { version = "1.48.3", features = ["io_new", "nano_nbgl", "sys"] }   # pinned by Cargo.lock (2.2)
lsf-shell = { path = "../shell" }
zeroize = { version = "1", default-features = false }     # already a dependency of the SDK [N11 read]

[build-dependencies]
cc = "1.2"
bindgen = "0.72.1"            # the version the sys crate uses [N11 ran]
gif = "0.14"                  # the home glyph, as BPR's build.rs (BPR's versions)
png = "0.18"

[features]
default = []
test_cmds = ["lsf-shell/test_cmds"]   # internal: the test command set, host seeds, statistics. Never named on a command line
fault_hook = []               # internal: the engine's fault injector
test_build = ["test_cmds", "ledger_device_sdk/variant_0"]
fault_build = ["test_cmds", "fault_hook", "ledger_device_sdk/variant_1"]
lifetime3 = ["test_build"]
flash_seed = ["ledger_device_sdk/variant_2"]
no_precompute = []

[package.metadata.ledger]
name = "leanSPHINCS final"
curve = ["ed25519"]
flags = "0"
path = ["19539'/60'/345915949'"]                       # the real prefix: section 8.3, decision U22
nanosplus = { icon = "icons/leansphincs_14px.gif" }

[package.metadata.ledger.variants.0]                   # TEST, LIFETIME3
name = "leanSPHINCS final TEST"
path = ["19539'/1'/345915949'"]                        # the TEST prefix
[package.metadata.ledger.variants.1]                   # FAULT
name = "leanSPHINCS final FAULT"
path = ["19539'/1'/345915949'"]
[package.metadata.ledger.variants.2]                   # flash-seed: the default name, the TEST prefix
path = ["19539'/1'/345915949'"]

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(ledger_device, values("apex_p", "stax", "flex", "nanox", "nanosplus"))'] }
[lints.clippy]                # on top of -Dwarnings: the ways a Rust app panics on input (shell/Cargo.toml has the same)
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
unreachable = "deny"
todo = "deny"
unimplemented = "deny"
indexing_slicing = "deny"
string_slice = "deny"
arithmetic_side_effects = "deny"
disallowed_methods = "deny"   # clippy.toml: the slice methods that panic on a length
missing_panics_doc = "deny"
```

```toml
# shell/Cargo.toml (complete)
[package]
name = "lsf-shell"
version = "0.9.0"
edition = "2021"

[dependencies]                # none, and none may be added: the device build links this crate

[features]
test_cmds = []                # the test command set of 4.5; never a default

[lints.rust]
unsafe_code = "forbid"
[lints.clippy]                # the same eleven lines as ledger-app/Cargo.toml
```

```toml
# ledger-app/clippy.toml and shell/clippy.toml (the same file)
disallowed-methods = [
    "slice::copy_from_slice", "slice::clone_from_slice", "slice::split_at", "slice::split_at_mut",
    "slice::swap_with_slice", "slice::copy_within", "slice::rotate_left", "slice::rotate_right",
    "slice::chunks", "slice::chunks_exact", "slice::windows", "slice::swap",
]
check-private-items = true    # missing_panics_doc also for functions that are not public
```

[rev ran: this lint set and this list with clippy 0.1.100 on a small crate: `copy_from_slice`,
`split_at`, `swap`, `rotate_left`, `windows`, `chunks`, an index, a string slice, an addition,
`unwrap`, `unreachable!`, and an `assert!` in a function without a `# Panics` section are each an
error; for a function that is not public, the last one only with `check-private-items`. Not yet run
with the image's clippy on the device build: RP0 does.] The lints stop the ways of
panicking that have a name; a method that is not in the list passes them. So two more lines hold:
`scripts/build-rust.sh` lists who can reach a panic in the ELF itself (2.4, check 6), and in the two
crates an `assert!` exists only in a `const` item, where it stops the build and leaves no code.
`missing_panics_doc` is also Ledger's rule that a function that can panic says so in a `# Panics`
section (AIR `RUST.instructions.md:15` [read]).

```toml
# ledger-app/.cargo/config.toml
[profile.release]
opt-level = 'z'
lto = true
[unstable]
build-std = ["core", "alloc"]
build-std-features = ["compiler-builtins-mem"]
[env]
HEAP_SIZE = "2048"            # the smallest the SDK accepts on this device (sys build.rs:655-701 [N8 read])
```

- **The install parameters come from `[package.metadata.ledger]`** and from nowhere else: the SDK's
  build script reads `name`, `flags`, `curve`, `path` and the icon, overlays the one selected variant
  (a key the variant defines wins, the rest is inherited; two variants at once, or a variant without
  its table, stop the build), and hands them to the C SDK's `install_params.py` (RSDK
  `ledger_device_sdk/build.rs:58-90, 134-213, 438-452` [read]). No environment variable and no
  cargo flag can change the curve or the path. `curve` and `path` are required; with no curve the C
  tool would allow every curve (`SDK install_params.py:93-94` [read]).
- **The curve is `ed25519` alone and the path is one hardened prefix of the app's own** (8.3): the
  mask is `0x04` [spike ran: tag 4 = `04 03 80004c53 8000003c 949e422d`]. The app derives no
  ed25519 key; the curve name is how the OS's permission for a SLIP-0010 "ed25519 mode" derivation is
  written (L3e).
- **The path written here is a declaration, not what the app derives at.** The words the app passes
  to the OS are computed by the compiler from the engine's header (8.3, `LSF_PATH`); the metadata
  cannot be computed, because cargo reads it as text. If the two disagree, the OS refuses the app
  its own path (under Speculos, `0x4215` [rev ran]) and `scripts/build-rust.sh` fails (2.4, check
  2): a wrong declaration can make an app that derives nothing, never one that derives another
  build's key.
- **Only the default and the no-precompute build declare the real prefix.** TEST, FAULT and LIFETIME3
  builds sign without a screen and take host seeds; the flash-seed build derives nothing; none of
  them may hold the right to derive the real key. They declare the TEST prefix, which is not a
  prefix of the real one and does not contain it. Under Speculos the OS matches a path word by word
  against the declared prefixes: a build that declares the TEST prefix is refused the real path, and
  the build that declares the real one is refused the TEST path (`0x4215`) [N9 ran, spike ran].
  What a device does is L3c.
- **The library crate has one feature, `test_cmds`** (the test command set is not even compiled into
  the default build's library). Everything else a build changes in the shell's logic reaches it as
  a constant of the platform (`Platform::BUILD`, 7.2: precomputation, whether the seed is stored,
  TEST, FAULT), so that one test binary on the host runs every rule under every build.
- **A build's features and its metadata cannot disagree**: `test_cmds` and `fault_hook` are enabled
  only through `test_build`, `fault_build` and `lifetime3`, each of which selects a variant.
  `src/main.rs` refuses the other combinations with `compile_error!`: `test_cmds` without exactly
  one of `test_build` and `fault_build`; `fault_hook` without `fault_build`; `lifetime3` with
  `fault_build`; `flash_seed` with `test_cmds`; `no_precompute` with any of the others. `build.rs`
  refuses the same sets (it reads `CARGO_FEATURE_*`), so the engine is never compiled for a set the
  shell refuses. A variant feature named alone on a command line gives the TEST name and the TEST
  prefix to production code: an app that cannot derive its key (`0xB00C`), the harmless direction.
  `scripts/build-rust.sh` reads the name, the install parameters and the symbols back from every ELF
  (2.4).
- **`build.rs` compiles the engine** with the `cc` crate, `clang`, `no_default_flags(true)`,
  `warnings(true)` and the flag list of `scripts/engine-cflags.txt`: the flags of the C app's own
  compile command for `src/crypto/lsf_dev.c` (the C SDK's set for the device, which is also the list
  the sys crate uses for the C SDK's files, then `-O3`), and then `-Werror`:
  `--sysroot=/usr/lib/arm-none-eabi -Oz -g0 -fomit-frame-pointer -momit-leaf-frame-pointer -fno-common
  -std=gnu99 -Wall -Wextra -Wvla -Wundef -Wshadow -fdata-sections -ffunction-sections -funsigned-char
  -fshort-enums -mno-unaligned-access -fropi -fno-jump-tables -fstack-protector-strong -msoft-float
  -frwpi --target=arm-none-eabi -mcpu=cortex-m35p+nodsp -mlittle-endian -mthumb -O3 -Werror`, and
  `-fstack-usage`; the two assembly files with `--target=arm-none-eabi -fstack-protector-strong
  -Wno-unused-command-line-argument -mcpu=cortex-m35p+nodsp -mlittle-endian -mthumb -Werror` (the C
  app's assembler command, which has that one `-Wno-` for flags an assembly file does not use)
  [N11 ran: these commands without `-Werror`; the vectors byte for byte; instructions per perm
  within 0.2% of the C app's]. Without `no_default_flags` the `cc` crate adds an optimisation level
  and a target of its own (N11 2.7). **`warnings(true)`, not `false`**: with `false` the crate passes
  `-w`, which silences every warning; the experiments' commands had it [rev ran: read in their build
  logs]. With `true` it passes `-Wall -Wextra` once more, which the list has already. A warning in
  the engine or in the shim then stops the build (Ledger's audit list asks for a build without
  warnings and without silencing flags, DOCS `submission-process/deliverables/security-audit.md:230`
  [read]); the unchanged engine and the shim have none under these flags [rev ran]. Neither
  `-Werror` nor the absence of `-w` changes the code the compiler makes.
- **The engine's defines follow from the features and from nothing else**: `KECCAK_PERM=2` always;
  `LSF_TEST_MODE` = 1 with `test_cmds`, else 0; `LSF_FAULT_HOOK` = 1 with `fault_hook`, else 0;
  `LSF_SEED_STORED` = 1 with `test_cmds` or `flash_seed`, else 0; `LSF_LIFETIME=3` with `lifetime3`
  only. **Never `LSF_TEST_HARNESS`**: every build of the app is a device build for the engine, and
  one that is not a TEST build does not compile unless every countermeasure is in, the lifetime is
  the scheme's and the injector is out (the `#error` of 6.2).
- **`build.rs` binds the engine's header** with bindgen: `lsf_dev.h` and `keccak.h`, with
  `-fshort-enums -funsigned-char`, the same `-D` values as the compile, and layout assertions: the
  whole `lsf_dev_t` (7,204 bytes, alignment 4; 7,244 with the statistics), the 14 `lsf_dev_*`
  functions, `lsf_frame`, `keccak_setup`, the `LSF_*` constants with their macros evaluated,
  `g_lsf_perms` [N11 ran; rev ran with `lsf_frame`]. Among the constants are the scheme's parameters
  as the engine's header has them (`LSF_SCHEME_ID`, `LSF_N`, `LSF_H0`, `LSF_H1`, `LSF_HTOP`, `LSF_K`,
  `LSF_A`, `LSF_V`, `LSF_CHAIN`, `LSF_T`, `LSF_KEPT_B`, each a `u32` [read in the generated file]):
  the path index is computed from these (8.3).
- **`build.rs` compiles the shim** with the same flags without `-O3`, the include directories
  `include`, `lib_cxng/include` and `target/nanos2/include` of the C SDK, and the `HAVE_*` words of
  that SDK's `Makefile.conf.cx`, as the sys crate takes them [spike ran].
- **`build.rs` finds the C SDK exactly as the sys crate does**: the directory `LEDGER_SDK_PATH`
  names, else the one `NANOSP_SDK` names, else it stops with a message that names both (RSDK sys
  `build.rs:250-258`, `ledger_device_sdk/build.rs:363-375` [read]); it prints
  `cargo:rerun-if-env-changed` for both. The shim is so compiled against the same checkout as the
  SDK crate, whatever the environment. In Ledger's image and CI only `NANOSP_SDK` is set: with the
  spike's build script, which asked for `LEDGER_SDK_PATH` alone, Ledger's scan and Ledger's build
  stopped before compiling anything (rc 101); with the fallback both pass, at API level 27 [N6 ran,
  rev ran]. The refusal of a build without `LEDGER_SDK_PATH` is `scripts/build-rust.sh`'s, and only
  its (2.4).
- **No initialised writable data, anywhere.** The link script refuses a `.data` section that is not
  empty ([N11 ran]: one `AtomicU32::new(5)` gives `rust-lld: error: .data section must be empty`, sys
  `link.ld`). Every static of both crates starts as zeros, and so does every global of the engine
  and of the shim (the engine's do [N10 ran]). Strings and tables that NBGL points to are constants
  (`.rodata`, which the SDK relocates at start) or statics filled at run time.
- **Statics that are not zero are constants.** A `static` without interior mutability whose value
  is not zero is read-only data (`.rodata`): `LSF_PATH`, the texts, the tables [rev ran: `LSF_PATH`
  is an `R` symbol of the ELF].
- **Forbidden strings.** No `debug = true` in `Cargo.toml` or `.cargo/config.toml`, no `DEBUG=1`,
  `DEBUG_OVER_USB=1`, `PRODUCTION_BUILD=0` or `DEBUG_OS_STACK_CONSUMPTION=1` in either or in
  `RUSTFLAGS` (`WF config/forbidden-flags.json`, `scripts/check_makefile.sh:102-116` [N8 read]; R7).
- **Link-time optimisation is on**, as in BPR. It does not cross into the C objects, and the symbols
  the checks and the harnesses look for stay: the engine's functions and globals, `G_dev`,
  `nvm_write`, `sample_main`, `lsf_store_read`, `lsf_store_write`, `_stack`, `_estack`,
  `install_parameters` [spike ran: all in the symbol table of the ELF], the shim's functions and
  `LSF_PATH` [rev ran]. Rust functions keep a name
  only if they are exported: `lsf_test_dispatch` is `#[no_mangle]` and `#[inline(never)]`, so that
  "this ELF has the test commands" stays a symbol.
- Flags: none, `0x000` on the Nano S Plus (R23). No Bluetooth, NFC, swap, TLV, PKI, app storage.
- **A heap of 2,048 bytes is linked and the app allocates nothing.** The SDK's NBGL module needs a
  global allocator to link (RSDK `nbgl.rs:11-13` [N11 read]), and 2,048 bytes is the least the build
  accepts. Neither crate of the app names `alloc`.
- **The U2F and WebUSB classes are declared, by the SDK** (7.5): the C app had switched U2F off; the
  Rust SDK has no switch for it.

### 3.5 What stays impossible by construction

| what must not exist | what prevents it |
|---|---|
| a default build with the test commands, host seeds, the probe, the fault injector or `lsf_dev_reset` | `#[cfg(feature = "test_cmds")]` on the module; `LSF_TEST_MODE` around the probe in the shim; the engine's `#error` (6.2); the symbol checks of `scripts/build-rust.sh`; `scripts/load.sh` refuses a file that contains `g_lsf_fault` |
| a TEST, FAULT, LIFETIME3 or flash-seed build that can derive the real key | their variant's path (the OS refuses the real path, under Speculos); the install parameters read back from the ELF |
| a build of another scheme revision or parameter set that derives this build's SK.seed | the path word s is computed by the compiler from the constants bindgen reads in the engine's own header, so it follows the engine's parameters without anyone changing it; the app compares the engine's frame with the context s was computed from before any derivation; a pin stops the build until its author has looked at the declared path (8.3) [rev ran: each of the three]. Under Speculos the OS also refuses the other build this build's path, because the declared prefix contains s |
| a signature read before the approval, or released without it | the engine (6.6); the SDK refuses every APDU while the answer is owed (7.5) |
| the engine compiled with other flags or defines than the verified ones | `no_default_flags`, the checked-in list, the comparison of 2.4, the Unicorn check of instructions per perm (12.4) |
| a panic or a fault on a host's input | the lints above, `forbid(unsafe_code)` in the library crate, the tests and fuzz targets of 12 |
| a load of any build | nothing in the tree loads; `scripts/APPROVED-SHA256` is the user's and empty |

---

## 4. APDU specification

Short APDUs, `CLA INS P1 P2 Lc data`; integers big-endian unless said otherwise; `‖` is
concatenation. `doc/APDU.md` was written from this section for the C app 0.8.0, the test commands of
4.5 included, and is kept; RP3 amends it with the differences of 4.6. Handlers, document and Python
client must agree (R67). The names of states and functions in 4.3 and 4.5 are the C app's, which the
document and the tests use; 7.2 has their Rust form.

### 4.1 Commands of every build (CLA `0xE0`)

| INS | name | P1 | P2 | data | answer data | deferred |
|---|---|---|---|---|---|---|
| `0x03` | GET_VERSION | 0 | 0 | none | major, minor, patch (3) = `00 09 00` | no |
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
  (sections 6 and 7). Meanwhile the SDK itself answers any other APDU `0x6901` (RSDK
  `io_new.rs:296-339` [read]; [N11 ran]); the app does not see them. Two exceptions, the SDK's own:
  `B0 01` is served, and while the device is locked the SDK's decoder answers every APDU `0x5515`,
  with or without an answer owed (4.6 rows 5 and 6).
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
| `0x6A87` | `SWO_WRONG_DATA_LENGTH` | wrong Lc, an empty chunk with more to come, payload longer than 510 bytes, data longer than 255 bytes (4.6 row 4) |
| `0x6A80` | `SWO_INCORRECT_DATA` | the transaction does not parse (section 5.1): also an empty payload (an empty last chunk is accepted by the reception) and a memo that breaks the rule of its spaces; a formatter that refuses a parsed transaction (never a review with a part missing) |
| `0x6D00` | `SWO_INVALID_INS` | |
| `0x6E00` | `SWO_INVALID_CLA` | also CLA `0xE1` in a build that is not TEST |
| `0x6901` | `SWO_COMMAND_NOT_ACCEPTED` | sent by the SDK while an answer is owed |
| `0x5515` | `SWO_SEC_PIN_15` | sent by the SDK while the device is locked |
| `0x6E03` | (the SDK's `BadLen`) | sent by the SDK for an APDU that does not parse (4.6 row 3) |
| `0xE000` | (the SDK's `Panic`) | sent by the panic handler before the app exits (4.6 row 8); never caused by an input |
| `0xB001` | `SW_LIFETIME` | the key has made its 287,700 signatures (`lsf.h:53-55`) |
| `0xB002` | `SW_STORE` | a stored record failed its check (for a tag: that top leaf refuses for good), or the key has no valid counter record |
| `0xB003` | `SW_FAULT` | a fault check failed; nothing released, nothing written. Also the shell's own: the Keccak-256 of the payload failed (5.2), the message kept during the review does not agree with its complement (7.2), `LSF_OK` without a signature that can be read |
| `0xB004` | `SW_CEILING` | 2^24 attempts without success |
| `0xB005` | `SW_SEQUENCE` | nothing to read, no such operation |
| `0xB006` | `SW_NOT_AVAILABLE` | a command that this build does not have (GENERATE_KEY in a TEST build; test-only data in another build) |
| `0xB007` | `SW_NO_KEY` | no usable key for the current seed: nothing stored, key generation not finished, a damaged key, or a stored key that belongs to another seed (0.5.0 to 0.7.0 use `0x6985`, `main.c:83`; N1 3.17) |
| `0xB008` | `SW_OVER_CAP` | TEST builds: a step budget over the cap |
| `0xB009` | `SW_KEY_EXISTS` | GENERATE_KEY while a usable key exists and replacement is not allowed |
| `0xB00A` | `SW_BLIND_DISABLED` | SIGN_HASH while the blind-signing setting is off |
| `0xB00B` | `SW_RESERVED_DOMAIN` | SIGN_HASH with an m of the device-derived class (section 5.3) |
| `0xB00C` | `SW_SEED` | the seed cannot be obtained: the derivation was refused or failed, or it answered a key of 32 zero bytes, or the engine's frame is not the context the path was computed from (a defect of the build, 8.3); at GENERATE_KEY also: the OS gives the same key without the master key string (8.3) |

`0xB001` to `0xB005` and `0xB008` keep their 0.7.0 meaning (`main.c:87-93`); `0xB006` widens the one
of `main.c:92`. All app words are in `0xB000` (`SDK include/errors.h:31` [read], R58).

**From an engine result to a status word** (one function, `sw_of(r: Step, req: Req) -> Sw`, in
`shell/src/sw.rs`, with a `match` that names every value; a host test checks every cell; `Step`,
`Req` and `Sw` are types of `shell/src/platform.rs`, 7.2):

| engine result (6.2) | SIGN_TX, SIGN_HASH (`Req::SignTx`, `Req::SignHash`; `Req::Pubkey` takes this column too, though no engine result reaches it) | GENERATE_KEY (`Req::Keygen`) | test commands, CLA `0xE1` (`Req::None`: they have no request of the screen; as `main.c:83-93` of 0.7.0) |
|---|---|---|---|
| `LSF_ERR_NO_KEY` | `0xB007` | `0xB005` (the table of 8.2 has decided before: not expected) | `0x6985` |
| `LSF_ERR_LIFETIME` | `0xB001` | `0xB003` (not expected) | `0xB001` |
| `LSF_ERR_STORE` | `0xB002` | `0xB002` | `0xB002` |
| `LSF_ERR_FAULT` | `0xB003` | `0xB003` | `0xB003` |
| `LSF_ERR_CEILING` | `0xB004` | `0xB003` (not expected) | `0xB004` |
| `LSF_ERR_SEQUENCE` | `0xB005` | `0xB005` | `0xB005` |
| `LSF_ERR_SEED` | `0xB007`: the stored key is not this seed's | `0xB003`: the consent table excluded it, so a mismatch here is a fault | `0xB003` (the stored seed is used: not expected) |
| the seed source fails (`SeedError`, 7.2) | `0xB00C` | `0xB00C` | does not occur |
| a result that is none of the engine's ten values | `0xB003` | `0xB003` | `0xB003` |
| `LSF_WAIT` after approval, any other value | `0xB003` | `0xB003` | `0xB003` |

### 4.3 State machine seen by the host

The states are those of `State` (7.2), in the C app's spelling. Section 6.5 gives each its screen, the engine underneath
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

### 4.4 Sequencing rules (enforced in `shell/src/op.rs`, `apdu.rs` and `reassembly.rs`; rule 5 also in the test command set)

**Who does what.** `apdu.rs` has no state: two pure functions. `pre(header, build)` reads CLA, INS and
P1 and says what rules 2 and 5 need to know before any check of the command itself: whether it is a
later chunk of SIGN_TX, and whether it starts an operation. `decode(header, data length, build)`
makes the command's own checks in the C app's order (class, instruction, P1, P2, length) and gives
the command or its status word. `reassembly.rs` holds the reception (rule 1). **`Op::command` is the
dispatch**: data longer than 255 bytes (4.6 row 4); then `pre`, and with it rule 2 (the reception)
and rule 5 (a released signature); then `decode`; then the handler. So the two wipes act before the
refusals, as in the C app.

```rust
// shell/src/apdu.rs (RP1): no state, no trait, nothing but the header and the build's constants
pub enum Cmd { GetVersion, GetAppName, GetPublicKey { show: bool }, SignTx { index: u8, more: bool }, SignHash,
               GetSignature { chunk: u8 }, GenerateKey { destroy: bool }, GetKeyInfo,
               #[cfg(feature = "test_cmds")] Test(TestCmd) }             // TestCmd: one variant for each INS of 4.5
pub struct Pre { pub later_chunk: bool,        // SIGN_TX with P1 > 0: the only command that may continue a reception
                 pub starts_operation: bool }  // SIGN_TX with P1 = 0, SIGN_HASH, GENERATE_KEY, GET_PUBLIC_KEY with
                                               // P1 = 1, and under CLA 0xE1: KEYGEN and SIGN with P1 = 0, RESET
pub fn pre(h: ApduHeader, build: Build) -> Pre;
pub fn decode(h: ApduHeader, data_len: usize, build: Build) -> Result<Cmd, Sw>;
```

1. **Chunks.** P2 is `0x80` or `0x00`, else `0x6A86`. P1 = 0 always starts a new reception (it wipes
   the buffer). P1 = k > 0 is accepted only if a reception of the same INS is in progress and k is
   the next index, else `0x6A86` and the reception is wiped. Lc = 0 with P2 = more is `0x6A87`; an
   empty last chunk is accepted (an empty payload is then refused by the parser, `0x6A80`).
   The running total must stay at or under `MAX_TX_LEN` = 510, else `0x6A87` and the reception is
   wiped. At most 255 chunks, the indices 0 to 254: P1 = 255 is `0x6A86` and the reception is wiped.
   Every error wipes every byte of the reception's state (the unit test checks each byte). After the
   last chunk the reception is closed before the handler runs.
2. **A command other than the expected next chunk** while a reception is in progress wipes the
   reception, then is handled normally (N1 R51); so does a command whose data is longer than 255
   bytes. What the app never sees does not wipe a reception, because the Rust SDK answers or drops
   it before the app's code: the OS commands under CLA `0xB0`, an APDU that does not parse
   (`0x6E03`), a packet of another type. In the C app the last two did wipe it (4.6 rows 3 and 7);
   in Rust the reception then ends at the next command the app does see, or by rule 1.
3. **Nothing is computed with the secret key before the last chunk is in and the whole payload has
   parsed** (N1 R51, 3.7 condition 4).
4. **One operation at a time.** While an answer is owed the SDK refuses every APDU with `0x6901`.
   There is no host-side cancel: a review ends by the user's choice on the device and by nothing
   else. (Nothing a host sends reaches the app while an answer is owed: 7.5.) **A host must not send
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
7. Everything the operation needs is copied out of the `Command` before the next event: `Comm` has
   one buffer, which the next event and the SDK's own refusals overwrite. The borrow checker
   enforces it (7.1).

### 4.5 TEST builds: the PoC's command set under CLA `0xE1`

A TEST build (the features `test_build`, `fault_build` or `lifetime3` of 3.3; never the default) has every command of 4.1
and, under **CLA `0xE1`**, the command set of 0.7.0 **bit for bit**: the same INS numbers, data,
answers and status words (`ledger-app/src/main.c:18-44, 83-93` [read]), so "no key" stays `0x6985`
there (`tests/emu/speculos_oldstore.py:49-50` checks it). The commands: `01` INFO (22 bytes: version,
the 11 parameter bytes of `main.c:326-327`, key status, count, flags, key-generation pages,
countermeasures), `02` KEYGEN (host seed, steps, budgets), `03` GET_PUBKEY, `04` SIGN (begin and steps
with a host budget), `05` GET_SIG, `06` GET_STATS, `08` NOP, `0A` RESET, `0B` FAULT (only in the
FAULT build). Only the CLA moves: `tests/emu/speculos_app.py:41`, `host/bench.py:49` and the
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
- `0E` DERIVE_PROBE, P1 = 0: two derivations at the TEST build's own path,
  m/19539'/1'/345915949'/0' (8.3), made in the shim: the first under the TEST string "leanSPHINCS
  test" (**16 bytes, the length of the real string**, so that an OS that limited the length of a
  seed key would treat the two alike), the second with a NULL seed key (the OS's standard string).
  The answer is 41 bytes: the result code of the first (4, big-endian) ‖ the result code of the
  second (4) ‖ flags (1) ‖ the Keccak-256 of the first key (32; zeros if the first failed). Flags:
  bit 0, both succeeded and the two keys differ, that is, **the OS does not ignore a master key
  string of the app's own**; bit 1, the first call wrote something into bytes 32 to 63 of the OS's
  buffer. Both keys are wiped in the shim; nothing is stored. The hash lets a host that knows the
  throwaway phrase of the test device check that the OS computed exactly the k of 8.3, which also
  shows that the string was used whole and unchanged; it is a value of the TEST path under the TEST
  string, from which nothing real derives. Under Speculos the answer is two codes of 0, flags `01`,
  and the hash of 8.3's TEST row (`fdae7c6e...03b18ce4` for Speculos' default phrase). On a device it
  answers questions L3a and L3b: it is the second item of the first device session (7.3).
  **P1 = 1, the refusal case**: one derivation that the OS must refuse, under the TEST string at
  m/19539'/2'/345915949'/0', a hardened sibling that no build declares and from which nothing
  derives. The answer is 5 bytes: the result code (4) ‖ 1 if the output is 32 zero bytes, else 0;
  the output is wiped. Under Speculos: `00004215 01` [rev ran: that path, that code, a zeroed key,
  the app alive]. On a device it answers question L3h: whether a refused derivation comes back as a
  code or ends the app (an exit, in that case, not a fault; the session then knows).
  P1 above 1 or P2 not 0: `0x6A86`; any data: `0x6700`, as in the rest of the test set. (In the C
  app 0.8.0 this command made one derivation of the earlier mechanism and answered its result code
  alone: 4.6 row 2.)

In the FAULT build `0B` FAULT also takes two points of the shell's own besides the engine's 41
(6.9): **101** flips one bit of the message the shell keeps for the review, and **102** one bit of
its complement, each once, when the next approval is served (7.2, P12). They exist because that
comparison is the only thing that binds an approval to the message when the engine holds no
operation, and only a run of the device binary shows that the optimiser left it in (12.4).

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
`perms_total` and `perms_phase` (section 6.9), the fault injector. `scripts/build-rust.sh` fails if
the ELF of the default build contains the symbol `g_lsf_fault`, `lsf_test_dispatch`,
`lsf_os_slip10_probe` or `lsf_dev_reset`, if it cannot read the symbols, or if a build's declared
path is not its own (2.4, 3.4).
Backward compatibility with 0.7.0's CLA `0xE0` numbering is not kept: every script of this
repository that speaks it is changed with the app (decision U12).

### 4.6 What changes against the protocol of the C app 0.8.0, and why

The protocol of `doc/APDU.md` is kept wherever the two decisions allow it, so that the Python client,
the functional tests, the emulator suites and `host/bench.py` carry over. **No command takes a
derivation path**: the app builds its one path itself (8.3), so a host can never ask it to derive
anywhere else; an account index in GENERATE_KEY is decision U23, not in this round. Every difference
a host can see:

| # | what | C app 0.8.0 | Rust app 0.9.0 | why |
|---|---|---|---|---|
| 1 | GET_VERSION | `00 08 00` | `00 09 00` | the version (1.4) |
| 2 | `E1 0E` DERIVE_PROBE (TEST builds) | one SLIP-21 derivation; answer: its result code (4 bytes) | P1 = 0: two SLIP-0010 derivations at the TEST path, answer 41 bytes; P1 = 1: one derivation the OS must refuse, answer 5 bytes (4.5) | U2; the probe now answers on a device whether the OS uses a master key string of the app's own, and whether a refusal is a code (8.3) |
| 3 | an APDU that does not parse (a length byte that disagrees with the bytes received, fewer than 4 bytes) | answered `0x6A87` by the app; a reception in progress is wiped (rule 2) | answered `0x6E03` by the SDK before the app sees anything (RSDK `io_new.rs:296-339, 421-427`, `io_new/event.rs:184-216` [N10 read]); a reception in progress is not wiped | the Rust SDK decodes and answers; the app cannot take that over. The next command that is not the expected chunk still wipes the reception |
| 4 | an APDU in the extended-length form | does not parse: `0x6A87` | parsed by the SDK (`io_new/event.rs:210-216` [N10 read]); the app's dispatch answers `0x6A87` to any command whose data is longer than 255 bytes, before anything else, and wipes a reception | the short form stays the only protocol |
| 5 | `B0 01 00 00` (the OS's "name and version") while an answer is owed | `0x6901` | answered, name and version (`io_new.rs:304-317` [N11 ran]) | the Rust SDK serves it in flight; it changes nothing of the operation |
| 6 | an APDU while the device is locked **and** an answer is owed | `0x6901` (the refusal for a pending answer comes first) | `0x5515` (the decoder's lock test comes first, `io_new/event.rs:58-68` [N10 read]; no lock under Speculos) | the Rust SDK's order |
| 7 | a packet that is neither an event nor an APDU of a known type | with no answer owed: `0x6901`; with one owed: the operation is wiped (7.5 of the C design) | dropped by the SDK's decoder, no answer, the app sees nothing (`io_new/event.rs:49-73` [N11 read]) | the Rust SDK filters; such a packet can no longer reach the app at all (7.5) |
| 8 | the app ends on a broken invariant | does not occur (C has no panic) | the SDK's panic handler answers `0xE000`, then the app exits (RSDK `lib.rs:58-71` [N8 read]); ours wipes the engine first (6.11) | a Rust panic is an orderly exit, never a fault. No input may cause one (3.4, 12) |
| 9 | `0xB00C` `SW_SEED` | the derivation was refused or failed, or it answered 32 zero bytes | the same, and: at GENERATE_KEY, the OS gives the same key with and without the master key string (8.3) | a key is never made under a string the OS ignores |
| 10 | the U2F and WebUSB USB classes | U2F not declared | both declared, by the SDK (7.5) | no switch in the Rust SDK; L15 |
| 11 | `E1 0B` FAULT (FAULT build) | P1 = a point 1 to 41 | also 101 and 102, the shell's two points (4.5) | a test of the device binary for the one check the engine cannot make (7.2, P12) |

Nothing else changes: the instructions, their P1, P2 and data, their answers, every other status
word, the test set under CLA `0xE1` bit for bit, the 24 chunks of a signature. `doc/APDU.md` gets
rows 1 to 11 (RP3).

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
- **In the Rust app the parser, the formatters and the memo's pages are the library crate's
  `transaction` module** (RP1), a port of the C library at `d931aef`: the same checks in the same
  order, one error for each status of the C parser below, the same strings byte for byte. The C
  names in this section and in 9.5 are the reference's; `doc/TRANSACTION.md` and its cases do not
  change, and the Rust code is run against the C code on random inputs (12.5).
- **The Rust form** (the contract of RP1; no SDK type, no dependency): `transaction::parse(payload:
  &[u8]) -> Result<Transaction<'_>, ParserStatus>`. `ParserStatus` is an enum with one variant for
  each error status of the C parser below, in the same order and with the same numbers
  (`#[repr(i8)]`), so that the differential test compares them as integers; `Transaction` holds the
  integers and two slices of the payload (`to`, `memo`), which the borrow checker keeps valid for as
  long as the reception's buffer is not reset: the rule the C code states in a comment. A failed
  parse returns no transaction at all. The constants of `tx_types.h` are constants of the module
  (`TX_VERSION`, `TX_ADDRESS_LEN`, `TX_FIXED_LEN` 55, `TX_MAX_MEMO_LEN` 455, `TX_DECIMALS` 9,
  `TX_DOMAIN_WORD`); `memo::is_valid` is `tx_memo_is_valid`, `memo::pages` is
  `tx_format_memo_pages`, and each formatter writes into a caller's buffer and returns the length
  or an error, never a string it allocated. **The three items that follow describe the C reference**,
  which the port must equal.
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

- Keccak-256 of T is computed with the OS, through the SDK's `hash::sha3::Keccak256` (RSDK
  `hash/sha3.rs:8-14`, over `cx_keccak_init_no_throw` and `cx_hash_no_throw` [N8 read]), result
  checked. A failed hash answers `0xB003`, not the boilerplate's `0x6A80`: it is not the host's data
  that is wrong.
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

**The engine is not changed by the decisions of 2026-12-11.** Sections 6.1 to 6.10 are the C
design's, as built by the C work package WP1 and verified (3,742 checks, 89 mutants); they describe
the changes that work made against app 0.7.0, and "the application" in them is whatever calls the
engine. Section 6.11 is the contract under which the Rust app calls it.

The engine is `ledger-app/src/crypto/lsf.c` and `lsf_dev.c`. It keeps its rule: no SDK include, no
malloc; the platform gives `lsf_store_read` and `lsf_store_write` only (`lsf_dev.h:195-196`).
Honest signatures stay byte for byte those of 0.7.0 (`tests/signer/vectors.json`), and so does what
lean-sphincs' EVM verifier accepts (README.md:539-552). The engine is **stage 2** of the seed
structure (8.3): it is handed the 32-byte SK.seed and derives from it P, SK.prf, every secret and the
public key as lean-sphincs commit 898685d defines (`lsf_keys`, `lsf.c:294-303`; `lsf_secrets_init`,
`:261-264`), with nothing added. Where the 32 bytes come from (stage 1, the recovery phrase) is not
the engine's business: it lives in the app crate's `seed_os.rs` and in the shim, outside `src/crypto`.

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

### 6.2 The step interface (contract; implemented by the C work package WP1; the app crate calls it through 6.11)

```c
/* lsf_dev.h: what changes against 0.7.0 (lsf_dev.h:173-286). What is not shown stays. */
#ifndef LSF_SEED_STORED          /* 1: the header keeps the seed (TEST and flash-seed builds, native tests) */
#define LSF_SEED_STORED 1        /* 0: never (the build that derives its seed): the store holds no secret   */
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

One list of states serves the host's view (4.3), this section and the pump (7.2): the library
crate's `State`, written here in the C app's spelling (`OP_IDLE` is `State::Idle`, and so on).
"Abort" is not a state: it is `Op::wipe` (the C app's `op_wipe()`), which every state can take (6.7).
`OP_RECEIVING` is derived, not stored: `Op::state()` reports it while the stored state is `OP_IDLE`
and a SIGN_TX reception is in progress, so that the state and the reception cannot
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
        | or build no_precompute (7.7)            error |        v                       v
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

**Abort from every state.** `Op::wipe` is reached from every state that holds something: by the
user's rejection (the four review states, the public key, the consent), by an error of the engine
(latched during a review, at once behind a progress screen), and by `app_exit` (7.1). A lock wipes the
engine but keeps the request (`OP_DEFERRED`, `OP_APPROVED`). Nothing a host sends wipes anything
(7.5). Section 6.7 lists each trigger and its outcome.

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
| 10 | a command or any other packet from the host while the app owes an answer | unchanged | nothing | nothing happens to the operation: the SDK answers an APDU `0x6901` and drops any other packet before the app's code (7.5). In the C app a packet that reached the app wiped the engine; in the Rust app none can reach it |
| 11 | the device locks (7.4) | unchanged | nothing | the engine is wiped; the request is kept. A signature is computed again from its begin after the approval; a key generation resumes from its last page once the device is unlocked |
| 12 | an exit that code of the app runs: Quit from the home screen (the app's own callback, 9.1), an answer that cannot be sent, a panic (the app's own handler), an OS exception (the shim's try context around the loop) | unchanged | nothing more | everything is wiped first: the shim's `lsf_wipe_all()` zeroes the engine's state (`lsf_dev_wipe(&G_dev)`) and then every byte of the stack below itself, down to the stack's lowest byte; then the exit (6.11) [spike ran: Quit and an exception each end in the app's code; rev ran: the same with the whole stack wiped]. The Rust SDK's own ways out of these would not wipe: its home wrapper's quit callback and its panic handler exit at once, and an exception lands in its `c_main` (N11 2.7) |
| 13 | the app ends without code of ours: the stack canary of the engine or of the shim (`os_sched_exit(37)`, `SDK src/stack_protector.c:9-12`), or a host's `B0 A7 00 00`, which the SDK answers `0x9000` and follows with its own exit (RSDK `io_new/bolos.rs:74-77` [N11 ran]) | unchanged | nothing more | RAM is not wiped by us. The host's exit command is refused with `0x6901` while an answer is owed [N11 ran], and outside a pending operation no secret is in RAM (a released signature is public): that path skips nothing that matters. The canary can fire with the seed in RAM; whether the OS clears an app's RAM at exit is question L13. The canary compares against a random word only because the shim fills it (6.11) |
| 14 | the Rust SDK's own flash writes at start, before any code of the app: when the app runs at another flash address than at its last run (the first start after a load; later only if the OS moves the app), `link_pass_nvram` writes a 4-byte marker "in progress", then the pages of `.rodata` with their pointers moved, then the marker with the new address (RSDK sys `src/c/src.c:222-279` [read]; [N6 ran]: 5 `nvm_write` calls before `sample_main` in an emulated start at another address) | the store is not written: the marker is on a flash page of its own behind the app's NVM object, and `.rodata` is before it (sys `link.ld:58-103` [read]; the object is a whole number of pages) | nothing | **a power cut inside that pass can leave an app that never starts again**: the marker then reads "in progress" and the SDK ends the app at every start (`os_sched_exit(1)`: an exit, not a fault). The app must be loaded again, which erases the store: the key comes back from the recovery phrase and the count and the tags restart (8.5). The C app wrote no flash at start. It is the behaviour of every Rust app; when a device moves an installed app, and whether the marker's write is atomic, is L22 |

**What is wiped when.**

| moment | wiped |
|---|---|
| Reject, any error, row 11 | engine: the signature buffer, the operation state (m, R, digits, roots, the tag copy, check bits, the tree-hash state, **the carried SHAKE256 state of a FORS tree**), the approval word, the seed and SK.prf, 3 KB of stack. Application, except at row 11, where the request is kept: the received bytes, the parsed transaction, the display strings, m, the choice word |
| the landing of each walk (before approval, and in `R_OPEN`) | `u.s.R` |
| the end of each derivation of R0 (the begin, `R_OPEN`) | SK.prf |
| the end of each FORS tree | its SHAKE256 state |
| the start of an operation that may not compute before approval (7.7) | the engine, right after the begin has checked the request |
| `LSF_OK` | at once: the seed and the working values of the operation. The signature, the approval word and the check bits stay until the signature is discarded |
| `LSF_ERR_SEQUENCE` from a step (no operation of its kind as `op` and `key_status` say: a wrong call, or a disturbed `op`) | as an error: everything an operation left in RAM, its seed among it, unless it is a released signature that can be read |
| next SIGN_TX first chunk, SIGN_HASH, GENERATE_KEY, GET_PUBLIC_KEY with P1 = 1, or exit | the released signature |
| end or abort of key generation, `lsf_dev_keygen_begin` | the seed, the page buffer, the progress words; the begin also wipes a signature in progress, with the carried state of its FORS tree (which lies beyond the page buffer) |
| `with_seed` (6.11, 8.3), at every use of the seed | the seed's array, with `zeroize`; in the shim the 64-byte buffer of the OS call, with `explicit_bzero`; each before its function returns |
| every exit of row 12 | the engine's whole state, and the whole stack below the shim's `lsf_wipe_all` (6.11) |

### 6.8 Header format version 4

Version 2 was app 0.6.0's and version 3 is 0.7.0's (`lsf_dev.c:84-122`). Version 4 keeps version 3's
272 bytes and offsets, so the store's tests keep their offsets (`tests/signer/check.py:32-33`):

```
0 magic "LSF1" | 4 version 4 | 5 mode | 6 status | 7 0 | 8 seq | 12 kg_pages | 16 scheme word 0x898685D6
| 20 seed (32) | 52 P (18) | 70 zero (32) | 102 root (18) | 120 surrogates (8 x 18) | 264 check (8) | 272
```

- Mode byte: `'T'` (TEST), `'D'` (a device-generated seed kept in flash) or `'S'` (the seed is
  derived at each operation and never stored; the letter comes from the earlier design and stays,
  because it is the store's format): the `MODE_BYTE` of 6.2, which follows from `LSF_TEST_MODE` and
  `LSF_SEED_STORED` (0.7.0 knows `'T'` and `'D'` only, `lsf_dev.c:123`). A build loads only headers of
  its own mode, as today (`:167-169`).
- The header has no field for the derivation path and needs none (8.3, 10.1).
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
(removed in WP1's fourth step).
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

- **Compute only after approval**: the build `no_precompute` (application level, section 7.7;
  `LSF_PRECOMPUTE=0` in the C app, where it was built and tested).
- **Keccak through the OS**: not built. The boundary is the hash layer of `lsf.c`: the templates
  (`lsf_tpl_init`, `tpl_run` under `lsf_th1`, `lsf_th2`, the encodings and the digest), `lsf_chain`,
  `lsf_sponge_*`, the secrets stream (`xof_begin`, `xof_read`, `lsf.c:216-253`) and `lsf_digest_init`;
  everything above it is scheme code. It cannot sit behind `keccak.h`, as N1 suggested: the OS has no
  bare permutation [inference from `SDK lib_cxng/include/lcx_sha3.h`], and the secrets stream would
  need an incremental SHAKE256 output from the OS [not checked in the SDK]. Modelled cost about 200 s
  a signature (N1 3.2).

### 6.11 The FFI contract: the engine inside a Rust app

The engine is compiled and linked as section 3.4 says and called from the app crate only, through
one module, `src/engine.rs`. [N11 ran] the whole arrangement with the unchanged engine; [spike ran]
it again with the state as a C global and the guard; [rev ran] it a third time with the shim as this
section now has it (the guard word, the copies to RAM, the wipe of the whole stack).

**Who owns what.**

| thing | owner | Rust's access | wiped by |
|---|---|---|---|
| the engine's state `lsf_dev_t G_dev` (7,204 bytes; 7,244 in TEST builds), with the seed during an operation, the carried SHAKE256 state, the signature buffer | **the shim**: one C global, of the engine's own type and size, zero at start | a raw pointer (`&raw mut G_dev`) passed to the engine's functions; five public fields read between two engine calls (`op`, `key_status`, `load_error`, `count`, `kg_pages`; in TEST builds also `perms_total`, `perms_phase`). Never a Rust reference to it, never a copy or a move of it | the engine (`lsf_dev_abort`, `lsf_dev_wipe`, every error, `LSF_OK`: 6.7) |
| `g_lsf_perms`, `g_lsf_fault` (FAULT build) | the engine | `read_volatile` / `write_volatile` through `&raw`, as bindgen declares them (`static mut`: addressed through the static base, as the C code does [N11 ran, for the reads of `g_lsf_perms`; no experiment built the fault variant, so the write of `g_lsf_fault` is by the same rule and not yet run]) | not secret |
| the round constants in RAM | the engine (`keccak_setup()`, called once, first) | none | not secret |
| the NVM object | `src/store.rs` (10.1) | `lsf_store_read`, `lsf_store_write`, the settings accessors | not secret in the default build (6.8) |
| SK.seed outside the engine | `src/seed_os.rs`: one 32-byte array in one function's frame | handed to the engine by pointer for the length of one call | that function, with `zeroize`, before it returns, on every path |
| the 64-byte buffer of the OS call | the shim (`lsf_os_slip10`), on its own frame | none: Rust never sees it | the shim, `explicit_bzero`, on every path |
| m, the transaction, the display strings, the choice word, the credit | the library crate's `Op` and the app crate's `ui` statics | plain Rust | `Op::wipe` (public data) |

**The calls.** `src/engine.rs` has one zero-sized type, `Dev`, made once in `sample_main`; its
methods are the engine's functions (6.2), each a single `unsafe` call with a `SAFETY` comment, and
it implements the library crate's trait `Engine` (7.2). The engine's result codes are C `int`
constants (bindgen gives them the type `c_schar` under `-fshort-enums`, the functions return
`c_int`); `Dev` converts once, into the library crate's `enum Step { Ok, More, Wait, Err(EngineError)
}`, and **any value that is not one of the ten known codes becomes `Err(EngineError::Fault)`**: a Rust
`enum` is never made from a C value by a cast. `lsf_dev_signature()` returns a pointer into `G_dev`:
`Dev::signature_chunk(i, out)` copies the 240 (or 126) bytes out at once and keeps no slice.
Compile-time assertions pin what the shell relies on: `LSF_SEED_BYTES` 32, `LSF_MSG_BYTES` 36,
`LSF_PK_BYTES` 36, `LSF_SIG_BYTES` 5,646, `LSF_PAGE` 512, `LSF_STORE_BYTES` 88,064, `LSF_OK` 0,
`LSF_MORE` 1, `LSF_WAIT` 2, `LSF_APPROVE_TOKEN` `0x3CA5C35A`, the size and alignment of `lsf_dev_t`.
**The scheme's parameters are not pinned against copies: they are used.** `engine.rs` computes the
path index from the constants bindgen read in the engine's header, and pins the result and the
parameters of this release (8.3 has the items); `Dev::setup` compares the engine's frame
(`lsf_frame()`, 42 bytes) with the context those constants give, and its answer is what lets the
seed source derive at all.

**What Rust gives the engine.** Two functions, `#[no_mangle] pub unsafe extern "C"`, with the
prototypes of `lsf_dev.h`: `lsf_store_read(off, dst, len)` and `lsf_store_write(off, src, len)`.
Their rules (10.1 has the bounds):

- they never panic: no slice is built from a pointer of the engine, no index that can fail, checked
  arithmetic only; a request outside the store does nothing (a read fills `dst` with zeros, as the C
  platform's);
- **`src` may be NULL: the engine writes zeros that way** (`lsf_dev.c`, as built: six call sites). The
  pointer goes to `nvm_write` as it is, as the C platform passed it;
- `dst` and `src` point into the engine's own buffers, often inside `G_dev`: the functions touch them
  through `core::ptr::copy_nonoverlapping` and `write_bytes` only. Because Rust holds no reference
  to `G_dev`, an engine call that re-enters Rust through them breaks no aliasing rule;
- the NVM object's address is taken through the SDK's accessors, which relocate: for a read
  `NVMData::get_ref`, and **for the destination of a write `NVMData::get_mut`**, reached through
  `&raw mut NVM` and turned into a raw pointer at once (`(*(&raw mut NVM)).get_mut().as_mut_ptr()`),
  so that the pointer handed to `nvm_write` was not made from a shared reference and no Rust
  reference to the object is alive across the syscall (RSDK `ledger_device_sdk/src/lib.rs:285-315`
  [read]). The write is the raw `sys::nvm_write`. Position independence was checked under Unicorn
  with the flash at another address [N11 ran, with `get_ref` for both]; the key, the signature and
  the settings record through `get_mut` [rev ran]. Both accessors panic if the static is not in
  `.nvm_data`, which the build checks instead (10.1): the two functions that call them carry a
  `# Panics` section, and the panic check of 2.4 lists them.

Nothing else: the engine needs `memcpy` and `memset`, which resolve to Rust's `compiler_builtins`
(`build-std-features = ["compiler-builtins-mem"]`) [N11 ran: the source of the 0.2% difference in
instructions per perm].

**Panics and unwinding at the boundary.** The device build does not unwind: a panic calls the
handler the app names with `set_panic!` (RSDK `lib.rs:91-101` [N8 read]), which does not return, so
nothing unwinds into or out of C. The app names its own handler: **wipe the engine (`lsf_dev_wipe(&G_dev)`), then the SDK's
`exiting_panic`**, which answers `0xE000` and exits; the wipe is `lsf_wipe_all()` (below). The SDK itself can panic on the app's path: an
I/O error in `Comm::next_event` (`io_new.rs:276`, an `unwrap`), a changed stack canary word (sys
`src/seph.rs:34-37`) [N11 read]; both then go through our handler. The store functions and the NBGL
callbacks, which C calls, contain no operation that can panic (the lints of 3.4 are denied there
too). In the host tests the library crate never crosses FFI.

**OS exceptions.** A syscall that throws does not return: the C SDK's `os_longjmp` jumps to the
innermost try context. In a Rust app that is the one of the SDK's `c_main`, which then just returns
and the app exits with status 1: no code of the app runs [N8 ran, N11 read: sys `src/c/src.c:342-393`].
Two measures, both in the shim, both run [spike ran]:

1. **The derivation never throws into Rust.** `lsf_os_slip10` calls the SDK's
   `os_derive_bip32_with_seed_no_throw`, whose own `TRY` catches the OS's refusal and returns its
   code (8.3). This is the only syscall of the app that the OS refuses for reasons outside the app's
   code (the path's permission, the PIN).
2. **A try context of the app's own around the loop.** `sample_main` calls `lsf_guard_run(app_body)`;
   the shim runs the Rust loop inside `BEGIN_TRY { TRY { body(); } CATCH_ALL {} FINALLY {} } END_TRY`,
   then `lsf_wipe_all()` and `os_sched_exit`. An exception from any other syscall (an NBGL
   call, `nvm_write`, the SDK's I/O) so lands in code of ours that wipes before the exit,
   as the C app's `app_exit` did after the C SDK's `CATCH_OTHER` (6.7 row 12). The jump crosses the
   Rust frames of the loop without running anything in them. That is sound here because those
   frames hold nothing that a destructor must release: the app has no heap object, no lock and no
   `Drop` type on that path. The SDK's own design already makes this jump for every exception; the
   guard only puts the wipe on its way.

**The wipe at an exit: `lsf_wipe_all()`.** One function of the shim, called by the guard, by
`app_exit` and by the panic handler: `lsf_dev_wipe(&G_dev)`, then zeros from the stack's lowest byte
(the link script's `_stack`) up to 64 bytes below its own frame, written through a volatile pointer.
It has no canary of its own (its frame is the edge of what it zeroes) and is never inlined. The
first version of this design relied on the scrub that ends `lsf_dev_wipe`, 3,072 bytes below the
caller; by this section's own numbers the engine's deepest dead frames lie up to about 3.5 KB below
the guard's frame (about 900 bytes of loop frames, an entry frame of up to 736, 1,928 below it), so
remnants of a step that an exception cut could have stayed (N6). Now nothing below the exit's frame
survives it: the seed's 32-byte array, which is the one secret outside `G_dev` and exists only for
the length of one engine call, and whatever a cut step left. What is above that frame is the
guard's and `c_main`'s own, which hold no secret. The C app did not wipe its stack on these paths;
whether the OS clears an app's RAM at exit is L13 [rev ran: the exits through the guard and through
Quit, with the wipe, end with the app's own status].

**Moves and copies of secrets in Rust.** A Rust value is copied whenever it is moved, returned or
captured, and the old bytes stay where they were. So the seed is never a value that travels:

- `seed_os::with_seed(|seed: &[u8; 32]| ...)` is the only way the shell gets it: the array is a
  local of that one `#[inline(never)]` function, filled in place by the shim (or by
  `lsf_dev_stored_seed`, or by the generator), lent to the closure by reference, and wiped with
  `zeroize` (volatile writes) before the function returns, whatever the closure answered;
- no `Option<[u8; 32]>`, no `Result` that carries it, no struct field, no `Vec`, no return by value;
  the closure passes the pointer to the engine and does nothing else with it;
- the engine copies what it keeps into `G_dev.key.seed` and wipes it at the end of the operation;
- the 32 zero bytes test (8.3) reads the array in place.

**The stack scrub's assumption.** Every entry point of the engine ends with `lsf_stack_scrub()`, which
zeroes 3,072 bytes below its own frame (a frame of 3,088 with the stack protector). It assumes that
whatever the entry point's callees left lies in those bytes, and that those bytes exist. Both hold
from Rust: the frame sizes clang reports for the engine in the Rust build are those of the C app's
budget file (`lsf_dev_keygen_step` 736, `lsf_dev_sign_step` 600, the deepest path below an entry
point 1,928 bytes), the only new callees are the two store functions (24-byte frames) [N11 ran], and
30,380 bytes of stack are there [spike ran], with about 900 bytes of Rust and SDK frames above the
engine [N11 ran]. The scrub does not cover the caller's frames: that is what the rule above is for.

**The stack protector.** The engine and the shim are compiled with `-fstack-protector-strong`; their
check calls `__wrap___stack_chk_fail`, the C SDK's function, which exits the app
(`os_sched_exit(37)`): an exit, not a fault, and without our wipe, as in the C app (6.7 row 13).
**What it compares against is not as in the C app.** A C app is entered through
`__stack_chk_init`, which draws four random bytes into the guard word and then goes to `main` (`SDK
src/stack_protector_init.S`, `target/common.ld:28-46` [read]). The Rust SDK's link script has no
entry directive and keeps no order for that function: a Rust app is entered at `_start`, which
calls `c_main`; the initialiser is linked and never reached, and the guard word is the C library's
object in `.bss`, which the start code sets to 0 [read in the spike's ELF: the entry address, the
symbols, no branch to the initialiser; N6 ran it under Unicorn from the entry to `sample_main`: no
random bytes drawn, the word written once, with 0]. A canary of 0 does not see an overrun that
writes zeros, and zeros are what the engine's wipes write. So the shim has `lsf_guard_seed()`: it
fills `__stack_chk_guard` with four bytes of `cx_rng_no_throw` (which returns nothing at API level
26 [rev ran]) and has no canary of its own (`no_stack_protector`), because it changes the word
every other frame is checked against. **It is the first thing `sample_main` does**: no protected
frame that returns exists yet, since `sample_main` never returns (7.1). [N6 ran, rev ran: the guard
word is then not 0 and differs from start to start; every suite passes; no exit 37.]
`scripts/build-rust.sh` checks the call and where the word lies (2.4, check 3), and the Unicorn
harness reads the word after an emulated start (12.4). The C files of the SDK itself are compiled
with the same option and, in every Rust app, checked against 0 until that call: L21.

**Re-entrancy.** NBGL's callbacks are C calling Rust from inside `Comm::next_event()` (7.1). They
write atomics and may draw a screen; they never call the engine, never touch `Comm`, and never read
or write the library crate's `Op`. The engine is called from the loop's own code only, and it makes
no event call, so no callback can run while the engine runs [N11 ran: 0 in every run].

**Where `unsafe` is.** Four modules of the app crate, and nowhere else: `engine.rs` (the engine's
calls, the reads of `G_dev`'s public fields), `store.rs` (the two `extern "C"` functions, the NVM
address, `nvm_write`), `seed_os.rs` (the shim's derivation functions, the generator), `ui.rs` (the
raw NBGL calls, the statics they point into, the callbacks), plus the lines of `main.rs` that call
the shim's `lsf_guard_seed`, `lsf_guard_run` and `lsf_wipe_all`, read the lock state and exit. Every
`unsafe` block has a `SAFETY` comment, every `unsafe fn` a `# Safety` section and every function
that can panic a `# Panics` section (AIR `RUST.instructions.md:5, 15`; the lint
`missing_panics_doc`, 3.4). The library crate forbids `unsafe`.

---

## 7. The scheduler

### 7.1 Mechanism: one slice per ticker event, run from the app's own loop

Demonstrated under Speculos 0.27.4, three times with a C shell and now with a Rust shell:

- N3 section h [N3 ran], with synthetic work, and N7 [N7 ran], with the 0.7.0 engine behind
  `nbgl_useCaseReview` in C: the mechanism of the C app 0.8.0.
- **N11 [N11 ran], with a Rust shell on RSDK 1.48.3 around the unchanged engine of this design.**
  With the ticker paused and every tick sent by the test: N ticks give exactly N calls of
  `lsf_dev_sign_step`, a button event gives none; the calls before `LSF_WAIT` and the largest slice
  are those of the model of the slice rule (298 and 266 calls at budget 500 for a first and a later
  use, 377 and 345 at 300, 135 and 119 at 1,200; largest slice 556, 556 and 1,204 perms); nothing
  runs after `LSF_WAIT`; after an approval at `LSF_WAIT` exactly w + 1,388 perms at a first use and
  w + 1,385 at a later one, in 1 or 2 calls; the total is the cost model's in every approved case;
  every signature equals the vector. At the user's choice `lsf_dev_signature()` is NULL, bytes 0 to
  17 and 4,674 to 5,645 of the buffer are zero and the approval word is 0. 107 checks of 107, on
  builds at API level 26 and 27, and on the architect's spike [spike ran].
- **The control** [N11 ran]: the same review through the SDK's `NbglReview::show`. It returns only
  when the user has chosen (`ux_sync_wait`, RSDK `nbgl.rs:152-161`); 60 ticks were sent meanwhile,
  the app saw none and ran no slice; all 139,225 perms ran after the approval. The SDK has no hook
  there (the polling function is private to the crate). So no `Nbgl*` wrapper of the SDK is used for
  a screen of an operation; the raw calls are (9).

Real functions. `Comm::next_event()` returns `Event::Command`, `Event::Button`, `Event::Ticker` or
`Event::Internal` (RSDK `io_new.rs:127-141, 368-386`). Before it returns a ticker it has called
`ux_process_ticker_event()`, and before a button `ux_process_button_event()` (`io_new/event.rs:90-117`
[N11 read]): **NBGL's callbacks run inside `next_event`**, on the main stack. A command is handed to
the app only when no answer is owed: `hand_over` sets `apdu_in_progress` (`io_new.rs:342-346`), and
only a reply clears it (`:545-558`).

```rust
// ledger-app/src/main.rs (the loop; `op` is the library crate's Op over the app crate's platform types)
#[no_mangle]
extern "C" fn sample_main(_arg0: u32) {
    // SAFETY: the guard word first, before any frame with a canary that returns exists; app_body is the app;
    // lsf_guard_run does not return (6.11).
    unsafe {
        lsf_guard_seed();
        lsf_guard_run(app_body)
    };
}

unsafe extern "C" fn app_body() {
    let comm = init_comm(&COMM);                  // no set_expected_cla: the dispatch checks the class (4.2)
    let mut p = Platform::new(comm);              // Dev, Store, SeedOs, Ui, the lock test: the traits of 7.2
    p.engine.setup();                             // keccak_setup(), lsf_dev_init(&G_dev), the frame against the
                                                  // context of the path (8.3): a mismatch disables the seed source
    let mut op = Op::new();                       // no operation; the credit of 7.7 at 2
    op.key_state_refresh(&mut p);                 // section 8.4
    p.ui.home(op.home_text(&p));
    loop {
        let owed = op.busy();
        let tick = match p.io.comm.next_event() {
            Event::Command(cmd) => {
                let (hdr, data) = copy_out(&cmd);     // the header and the data, into the app's buffer (rule 7 of 4.4)
                drop(cmd);                            // the answer stays owed: only a reply clears apdu_in_progress
                op.command(&mut p, hdr, data);        // dispatch; answers at once unless the operation is deferred
                continue;                             // a tick seen while idle is not a slice
            }
            Event::Ticker => true,
            Event::Button(_) | Event::Internal => false,   // buttons (NBGL has them already), the SDK's own answers
        };
        if owed && (tick || p.ui.choice_pending()) {
            if tick { op.tick(); }                    // TEST builds: the statistics of 4.5
            op.pump(&mut p);                          // at most one slice; a choice is served at once
        }
        if p.ui.take_quit() { app_exit(&mut op, &mut p); }      // Quit from the home screen (9.1)
        if !op.busy() && p.ui.take_home() { p.ui.home(op.home_text(&p)); }
    }
}
```

Rules:

- **NBGL callbacks only record and may change the screen**: they store the choice word (an
  `AtomicU32`) or set a flag (`AtomicBool`: "show the home screen", "quit"), and on an approval they
  call `sys::nbgl_useCaseSpinner`. No signing work, no answer, no change of the operation's state.
  The only flash write in a callback is the settings switch (9.2), which cannot be reached while an
  operation is pending.
- `Op::pump` runs in the loop, outside every callback: this is where slices, the answer and the
  status screens happen. A choice is served at once (`choice_pending()`), not at the next tick.
- **The request is copied out of the `Command` before the next event.** `Comm` has one buffer, which
  the next event overwrites; the borrow checker enforces the rule (a `Command` borrows the `Comm`, so
  `next_event` cannot be called while one is held) [N11]. Dropping the `Command` without a reply is
  how the answer stays owed; it has no destructor.
- **The one owed answer** is sent with `comm.begin_response().extend(data)?.send(Reply(sw))`
  (`io_new.rs:253-255, 531-558`), which leaves on the transport of the command in flight. `Comm::send`
  is not used: it unwraps the result of the I/O (`:258-261`), a panic on an I/O error. An answer that
  cannot be sent ends the app through `app_exit`.
- Every operation with a deferred answer uses this loop: SIGN_TX, SIGN_HASH, GENERATE_KEY and
  GET_PUBLIC_KEY with P1 = 1. There is one pending operation at most.
- `app_exit` is the app's own: `Op::wipe`, the shim's `lsf_wipe_all()`, then `exit_app(0)` (the SDK's
  function over `os_sched_exit`). It is reached from Quit on the home screen and from an answer that
  cannot be sent. The panic handler and the guard call `lsf_wipe_all()` themselves (6.11).
- The `match` on the event names every variant this device has (`Command`, `Ticker`, `Button`,
  `Internal`: RSDK `io_new.rs:127-141` [read]); there is no `_` arm, so a variant a later SDK adds
  stops the build instead of being ignored (AIR `EMBEDDED.instructions.md:26` [read]).

### 7.2 The `op` module and the platform traits (contract; RP0 writes `platform.rs` first, RP2 implements the module against fakes, RP3 gives it the device)

The operation state machine is the C app's (`ledger-app/src/op/op.c` at `d931aef`), rule for rule;
it moves into the library crate as safe Rust, generic over what it needs from the device. The
traits are the boundary between the two crates and between the work packages. **Every type that two
modules or two packages share is in `platform.rs`**, which the first step of RP0 writes whole from
this section, before any other package starts (15.2): the engine's results, the requests, the
states, the key states, the status word type, the build's constants and the traits.

```rust
// shell/src/platform.rs
pub struct Sw(pub u16);                                            // a status word; the named ones are in sw.rs (4.2)
pub struct ApduHeader { pub cla: u8, pub ins: u8, pub p1: u8, pub p2: u8 }
pub enum State { Idle, Receiving, Computing, Prepared, Deferred, FailedLatched, Approved, Finishing,
                 Releasing, PubkeyReview, KeygenConsent, KeygenRunning }         // section 6.5
pub enum Req { None, SignTx, SignHash, Pubkey, Keygen }
pub enum KeygenKind { New, Resume, ReplaceStored, Destroy }                      // section 8.2
pub enum KeyState { None = 0, Interrupted = 1, Ready = 2, OtherSeed = 3, Damaged = 4, NoSeed = 5,
                    NoCounter = 6, CounterLost = 7 }                             // section 8.4
pub struct Build { pub test: bool, pub fault: bool, pub seed_stored: bool, pub precompute: bool }

pub enum Step { Ok, More, Wait, Err(EngineError) }                 // the engine's results (6.2)
pub enum EngineError { NoKey, Lifetime, Store, Fault, Ceiling, Sequence, Seed }
pub enum EngineOp { None, Sign, SigReady, Keygen }                 // the engine's `op` field
pub enum KeyStatus { None, Keygen, Ready }                         // its `key_status`
pub enum Load { Ok, Mode, Tree, Ring, RingSigned }                 // its `load_error`

pub trait Engine {                                                 // ledger-app/src/engine.rs: Dev (6.11)
    fn op(&self) -> EngineOp;            fn key_status(&self) -> KeyStatus;   fn load_error(&self) -> Load;
    fn count(&self) -> u32;              fn kg_pages(&self) -> u32;
    fn abort(&mut self);                 fn wipe(&mut self);
    fn seed_check(&mut self, seed: &[u8; 32]) -> Step;
    fn public_key(&self, pk: &mut [u8; 36]) -> bool;
    fn keygen_begin(&mut self, seed: &[u8; 32]) -> Step;
    fn keygen_resume(&mut self, seed: &[u8; 32]) -> Step;
    fn keygen_step(&mut self, budget: u32) -> Step;                fn keygen_progress(&self) -> u32;
    fn sign_begin(&mut self, seed: &[u8; 32], m: &[u8; 36]) -> Step;
    fn sign_step(&mut self, budget: u32) -> Step;
    fn sign_approve(&mut self, token: u32, m: &[u8; 36]) -> Step;
    fn sign_progress(&self) -> u32;
    fn signature_chunk(&self, index: u8, out: &mut [u8; 240]) -> Option<usize>;   // None: nothing can be read
}

pub enum SeedError { Refused(u32), Zero, StringIgnored, NotStored, Generator, Frame }   // each is 0xB00C to the host (4.2)
pub trait SeedSource {                                             // ledger-app/src/seed_os.rs (8.3)
    /// SK.seed of an operation on the stored key, lent to `f`; wiped before this returns (6.11).
    fn with_seed(&mut self, f: &mut dyn FnMut(&[u8; 32]) -> Step) -> Result<Step, SeedError>;
    /// Before the consent of every key generation that will call with_new_seed ("new", "replace stored"): in the
    /// build that derives its seed, the check that the OS does not ignore the master key string (8.3); nothing in
    /// the others.
    fn check_new(&mut self) -> Result<(), SeedError>;
    /// The seed of a NEW key: as with_seed in the build that derives it; the generator in the flash-seed
    /// build; an error in TEST builds.
    fn with_new_seed(&mut self, f: &mut dyn FnMut(&[u8; 32]) -> Step) -> Result<Step, SeedError>;
}

pub trait Io {                                                     // ledger-app/src/io.rs
    fn reply(&mut self, data: &[u8], sw: Sw) -> Result<(), IoError>;   // the one answer of a command
    fn locked(&self) -> bool;                                      // 7.4
    fn keccak256(&mut self, data: &[u8], out: &mut [u8; 32]) -> bool;  // the OS's, for m (5.2)
}

pub trait Ui {                                                     // ledger-app/src/ui.rs (9)
    fn home(&mut self, text: HomeText);
    fn review_tx(&mut self, tx: &ReviewPairs);       fn review_hash(&mut self, m: &[u8; 36]);
    fn review_pubkey(&mut self, pk: &[u8; 36]);      fn consent(&mut self, kind: KeygenKind, stored: bool);
    fn blind_disabled(&mut self);
    fn spinner(&mut self, text: Progress);           // "Signing", "Signing n%", "Generating key n%"
    fn status(&mut self, s: Status);                 // signed, rejected, verified, "Key ready", the failures
    fn choice(&self) -> u32;                         // the word a callback stored; 0: none
    fn clear_choice(&mut self);
}

pub trait Settings {                                               // ledger-app/src/store.rs (10.2)
    fn blind_signing(&self) -> bool;                 // read from NVM at each call, never cached
}
```

```rust
// shell/src/choice.rs
/// The user's choice, as the callbacks store it: two constants whose every bit differs.
pub const CHOICE_NONE: u32 = 0;
pub const CHOICE_APPROVE: u32 = 0x3CA5_C35A;        // the engine's LSF_APPROVE_TOKEN (asserted in engine.rs)
pub const CHOICE_REJECT: u32 = !CHOICE_APPROVE;     // 0xC35A3CA5
/// The word to store when a choice callback runs (P3 to P5): `stored` is the word now, `armed` says that a choice
/// is on screen, `confirm` is what the user chose. Not armed: `stored`, unchanged. Armed, nothing stored and
/// confirm: CHOICE_APPROVE. Armed otherwise: CHOICE_REJECT.
pub const fn record(stored: u32, armed: bool, confirm: bool) -> u32;
```

```rust
// shell/src/op.rs
/// Signing operations that may compute before approval between two released signatures (7.7).
pub const PRECOMPUTE_CREDIT: u32 = 2;
pub const SCHED_SLICE_REVIEW: u32 = 500;       // 7.3; a TEST build can change the first two at run time (4.5)
pub const SCHED_SLICE_FINISH: u32 = 1_700;
pub const SCHED_SLICE_KEYGEN: u32 = 1_150;

impl Op {
    pub fn new() -> Op;                              // no operation, the credit at 2
    pub fn state(&self) -> State;                    // Receiving is derived from the reception (6.5)
    pub fn busy(&self) -> bool;                      // an answer is owed: every state but Idle, Receiving, Releasing
    pub fn command<P: Platform>(&mut self, p: &mut P, header: ApduHeader, data: &[u8]);   // the dispatch of 4
    pub fn pump<P: Platform>(&mut self, p: &mut P);  // from the loop only: at most one slice
    pub fn wipe<P: Platform>(&mut self, p: &mut P);  // engine.abort() + the reception + the context + the choice; no I/O; Idle
    pub fn key_state_refresh<P: Platform>(&mut self, p: &mut P);                 // 8.4
    pub fn home_text<P: Platform>(&self, p: &P) -> HomeText;                     // 9.1
    pub fn tick(&mut self);                          // TEST builds: the statistics of 4.5
}
```

The states are written `OP_IDLE`, `OP_COMPUTING` and so on in sections 4, 6 and 8: the C app's
spelling, which `doc/APDU.md` and the tests use; `OP_COMPUTING` is `State::Computing`. `Platform`
(a trait of `platform.rs`) groups the five traits (`type Engine`, `type Seed`, ...) and one constant,
`const BUILD: Build`: what the cargo features of 3.3 mean to the shell's logic. The app crate hands
the pump one platform and the tests others, one for each build. The words a callback may store are
written by `ui.rs` into an `AtomicU32`; `Ui::choice` reads it.

**The rules the module keeps**, each a host test with a fake engine and a fake platform before the C
shell is removed (12.2). P1 to P22 are N10's numbering of the C shell's rules, with the lines of
`op.c` they come from:

- **P1, P2.** `Receiving` is never stored: it is reported while the stored state is `Idle` and a
  SIGN_TX reception is active. An answer is owed exactly in every state but `Idle`, `Receiving`,
  `Releasing`.
- **P3, P4, P5. The choice word.** A callback gets the user's choice as a `bool`
  (`nbgl_choiceCallback_t`); it reads it twice through a volatile copy and stores `CHOICE_APPROVE`
  or `CHOICE_REJECT`. A word is stored only while a choice is on screen (`Computing`, `Prepared`,
  `Deferred`, `FailedLatched`, `PubkeyReview`, `KeygenConsent`) and none is stored; a second word
  can only turn the stored one into a rejection. Behind a spinner the word is the engine's token and
  is not overwritten. A choice is pending when a choice state has a word that is not 0; the loop
  serves it at once. A word that is not `CHOICE_APPROVE` is a rejection, whatever its value.
  **Who keeps the rule.** In the C app it was `op_user_choice`, which read the operation's state
  (`op.c:320-328`). A Rust callback may not touch `Op` (6.11), so the rule is split in two parts
  that each have a test. The decision is `choice::record`, a pure function of the library crate
  with a host test of every case. "A choice is on screen" is an `AtomicBool` of `ui.rs`, `ARMED`: set
  by the four calls that put a choice up (`review_tx`, `review_hash`, `review_pubkey`, `consent`),
  after the choice word is cleared; cleared by every call that puts another screen up (`spinner`,
  `status`, `home`, `blind_disabled`). A callback does exactly this: read `confirm` twice; `new =
  record(CHOICE, ARMED, confirm)`; store `new`; and if it stored an approval, clear `ARMED` and call
  the spinner. So a callback that runs twice, or once more behind the spinner, cannot change a
  stored approval into anything, and cannot make one where a rejection stands. The pump, on its
  side, takes a word only in a state that has a choice (the table below). [not run: the experiments'
  callback stored the word without this rule; the function has its host tests in RP2, the callbacks
  their emulator test in RP3.]
- **P6.** One pump call runs at most one engine slice, only on a tick or a pending choice; N ticks
  give exactly N slices.
- **P7, P8. The pump's order**: (1) the lock (7.4): if the device is locked and the engine holds an
  operation, `engine.abort()`; `Computing` and `Prepared` become `Deferred`, `Finishing` becomes
  `Approved`, `KeygenRunning` stays; (2) a recorded choice, by state (the table below): a rejection
  is served locked or not, an approval only unlocked; (3) otherwise the state's work, only unlocked.
- **P12. m is kept with its complement** (`m`, `m_n`), and the two must agree before the engine is
  begun again or told of the approval, else `0xB003`. In `Deferred` the engine holds no copy of m, so
  its own comparison at the approval is of the stored m with itself: **this comparison is then the
  only thing that binds the approval to the message that was shown.** A compiler that sees both
  arrays written together could take the comparison for always true and drop it. So both are read
  through `core::hint::black_box` before they are compared (safe Rust, no code of its own), and the
  device binary is tested: in the FAULT build the points 101 and 102 of `E1 0B` (4.5) flip one bit
  of `m` or of `m_n` when the next approval is served, and the suite of 12.4 expects `0xB003` and
  nothing to read, from a review in `Deferred`. Without the comparison that run would release a
  signature of a message that was not shown. [N6 ran a model of the loop: rustc 1.100.0 kept the
  comparison at every optimisation level with link-time optimisation; the app itself is not built
  yet.]
- **P14. A release needs a signature that can be read**: after `Step::Ok`, `signature_chunk(0, ..)`
  must not be `None`, else `0xB003` and no `Releasing`.
- **P15. `sign_start` looks at the key state first** (8.4): `0xB007` for the states 0, 1, 3 and 4,
  `0xB00C` for 5, `0xB002` for 6 and 7; then the seed; then the begin; an error answers at once.
  On success m with its complement is kept, and the state is `Computing` if this operation may
  compute before approval (the build has precomputation and the credit is 1 or 2: the credit then
  loses 1), else `engine.abort()` and `Deferred` (7.7).
- **P16.** The credit is 2 at start and after every release; a value outside 1 and 2 counts as 0.
- **P20.** `wipe` = `engine.abort()` + the reception reset + the display strings wiped + the context
  cleared, the credit kept.
- **P22.** An answer that cannot be sent (`Io::reply` fails) ends the app through `app_exit`.
- **P19 and P21 have no counterpart in Rust**: a packet that is not an APDU never reaches the app, and
  an APDU that does not parse is answered by the SDK (4.6 rows 3 and 7, 7.5). `Event::Internal` while
  an answer is owed is ignored: it also stands for plain USB events and for the SDK's own answers,
  and must not end or disturb an operation.
- **`Op::command` is the dispatch** (4.4): the 255-byte rule, `apdu::pre` with rules 2 and 5,
  `apdu::decode`, then the handler of `handlers/`. A handler is a function of `Op` and the platform:
  it answers at once, or sets the state of a deferred operation and returns.

The pump, by state:

| state | a recorded choice | the state's work, unlocked |
|---|---|---|
| `Computing` | approve: `Approved`, and that state's work in the same turn. Reject: `wipe`; the answer `0x6985`; the "rejected" status of the request kind; `Idle` | `engine.sign_step(SCHED_SLICE_REVIEW)`; `Wait`: `Prepared`; an error: `engine.abort()`, `FailedLatched` with its status word kept (the first one stands) |
| `Prepared`, `Deferred` | as `Computing` | nothing |
| `FailedLatched` | approve: `wipe`, the kept status word (never `0x9000`: that becomes `0xB003`), the failure screen of the request kind, `Idle`. Reject: as `Computing` | nothing |
| `Approved` | none can arrive (a spinner has no button); the word stays `CHOICE_APPROVE`: it is the token | m against its complement; if `engine.op()` is not `Sign` (a deferred operation, or one wiped by a lock): the seed, `engine.sign_begin(seed, m)`. Then `engine.sign_approve(stored word, m)`, which must answer `Ok`. Then `Finishing` and its slice in the same turn. Any error: `wipe`, its status word, "Signing failed", `Idle` |
| `Finishing` | none | `engine.sign_step(SCHED_SLICE_FINISH)`; `More`: the progress text when the 10% bucket of `sign_progress()` changes; `Ok`: the answer m ‖ `16 0E` with `0x9000`, the credit back to 2, the choice word cleared, **then** the "signed" status, `Releasing`; anything else: `wipe`, its status word, "Signing failed", `Idle` |
| `PubkeyReview` | approve: the answer P ‖ root (`0xB007` if there is none), "Address verified", `Idle`. Reject: `0x6985`, "Address rejected", `Idle` | nothing |
| `KeygenConsent` | approve: the spinner "Generating key", `KeygenRunning`, the choice word cleared. Reject: `0x6985`, home, `Idle` | nothing |
| `KeygenRunning` | none | section 8.2, step 4 |

The token is therefore tested twice on its way: by the pump, which enters `Approved` only for the
word `CHOICE_APPROVE`, and by the engine, which is handed the stored word itself and compares it and
the message (6.6 row 0).

### 7.3 Slice lengths and what to expect

Constants of `shell/src/op.rs` (perms; tunable; a TEST build can change the first two at run time, section 4.5).
They are the C app's values; N11 ran the Rust shell at 300, 500 and 1,200 and found the calls and the
largest slices of the model at each.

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
- **In the Rust shell** [N11 ran; emulator timings, with the engine padded to about 5,900 perms/s on a
  shared machine]: at budget 500 a press waited 40 ms at the median and 88 ms at most for the new
  screen, 9.97 ticks a second were handled, each ran one slice, the largest of 505 perms in the run
  phases (556 in the tree phases); after a review of 34 s the answer came 0.30 s after the approval
  (1,792 perms in 2 calls). At 300: 9 and 51 ms; at 1,200: 82 and 198 ms and 5 ticks a second. The
  counts and the ordering transfer to the device; the milliseconds do not.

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

1. the app is found by the host and answers GET_VERSION: no Rust app of ours has run on the device
   (the SDK's USB classes: 7.5; the SDK's flash writes at a first start: 6.7 row 14);
2. `DERIVE_PROBE` with P1 = 0 (4.5), on a device set up with a throwaway phrase: do both
   derivations succeed, does the master key string change the key, is the key's hash the one the
   host computes from the phrase? If not, 8.3 says what follows, and no default build is loaded
   before that is settled;
3. `DERIVE_PROBE` with P1 = 1: does a derivation the OS refuses come back as a code, with the app
   alive, as under Speculos (L3h)? If the app ends instead, that is an exit and the session notes
   it: the design does not depend on the answer (the default build asks only for its own path), but
   what 8.3 says about refusals then holds for the emulator alone;
4. the tick rate and the latency at review budgets 400, 500, 550; the tick rate after approval at
   1,000 and 1,700;
5. **whether a tap shorter than a busy slice is ever lost** (Speculos queues every button event and
   delivers it when the slice ends, N7 2.4; the Nano S Plus reads its buttons on the secure element
   and what the OS keeps between two receive calls is not in the SDK, N3 a.3);
6. whether late ticks are merged; the cost of a spinner update;
7. what a lock during the review, during the progress screen and during key generation does (7.4),
   and **whether the app's loop sees the lock at all** (`GET_SCHED_STATS` after a review during
   which the device was locked and unlocked: ticks counted while locked, and no slice): 7.4 and
   option (b) of U29 rest on it;
8. **the default build, still on the throwaway phrase** (once the user has approved it for that):
   GET_KEY_INFO must not report key state 5 before any key is made; GENERATE_KEY; the public key
   must equal what the host computes from the throwaway phrase by 8.3, and one signature the
   reference's. **This is the only test of the real master key string and of the real path on a
   device**: the probe runs under the TEST string at the TEST path.

The constants are then set from that. No real recovery phrase meets a default build before item 8
has passed and Ledger has answered L3.

### 7.4 Auto-lock and PIN

From the SDK source (N3 a.3, read there; Speculos has no lock screen): while the OS owns the screen
the app's NBGL handlers are skipped, its drawing is dropped, APDUs get `0x5515` (in a Rust app from
the SDK's decoder, RSDK `io_new/event.rs:58-68`), and the app's loop keeps running. When the OS
gives the screen back, the app's screen is redrawn from its object tree. The app's own test of
"locked" is the one the Rust SDK's decoder makes (`:77-82` [N10 read]): `sys::os_perso_is_pin_set()
== BOLOS_TRUE && sys::os_global_pin_is_validated() != BOLOS_TRUE`, both in the bindings [spike: in
the build's bindings].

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
- A key generation can end while the device is locked (its last slice was running when the lock
  came). The key state is then
  not refreshed, because the refresh derives the seed: the build that derives its seed records key
  state 5, and the next command, which can only come unlocked, refreshes it (8.4). Found by the
  review at the end of the C shell's work; its first version derived the seed there.

Cost: a user whose device locks during a long review waits up to 27 s after approving instead of
0.3 s. The first design paused and kept everything in RAM; that, and ending the operation with an
error at the lock, each remain one changed line of step 1 of the pump (U6). Whether a signer may
keep a derived seed in RAM while the device is locked, and what drives auto-lock, is question L6.
None of this can be shown under Speculos (9.7): the unit test of the pump with a fake PIN state
covers the transitions, and the first device session looks at the behaviour.

### 7.5 A new APDU during a pending operation, and USB

- **A new APDU: answered `0x6901` by the SDK; the operation is untouched and the app sees nothing.**
  While `apdu_in_progress` is set, `recv_filtered_event` answers every APDU itself and returns "an
  event that was handled" (RSDK `io_new.rs:296-339` [read]). [N11 ran]: GET_VERSION, GET_SIGNATURE, a
  second SIGN, an APDU of another class and a malformed APDU sent during a review each got `0x6901`;
  between the approval and the answer, GET_VERSION and GET_SIGNATURE did (the other three kinds were
  not sent there; the SDK's code makes no difference between the two moments); no command was
  handed to the app while an answer was owed (its counter stayed 0); the signature then completed
  with the same slice counts, byte for byte the vector. Two exceptions, both the SDK's: `B0 01` is answered (name and version) and the
  state of the command in flight restored; while the device is locked the decoder answers `0x5515`
  to every APDU (4.6 rows 5 and 6).
- **A reply lost at the very end, in both shells** (unexplained). In the C shell a command sent
  while the last slice before the answer ran got no reply at all and was not executed (N7 section 6;
  25 of 40 tries in the checks of 0.8.0). [N11 ran] the same in the Rust shell: with the last slice
  padded to about 0.55 s and a GET_VERSION sent 0.05 to 0.40 s after the approval, 6 of 6 tries: the
  host received the SIGN answer and nothing else, the lost command was not executed, the next
  command was answered, the signature was the vector's. A command that arrives between two slices
  gets `0x6901`. The loss now shows with two different app-side I/O stacks (the C SDK's and the Rust
  SDK's `io_new`), so the packet is dropped below both: in Speculos' transport or in the OS side it
  emulates [inference]. Consequences, unchanged: rule 4 of 4.4 for hosts; nothing the app does
  depends on it (no state is taken from a command that was not answered); a test covers "a command
  right after approval" (12.3). What a device does is not known (L14).
- **Packets that are not APDUs never reach the app.** The Rust SDK's decoder hands the app four
  packet types as APDUs and drops everything else that is not an event (`io_new/event.rs:49-73`
  [N11 read]). The C design's worry was a U2F cancel packet, which the C SDK hands to an app that
  owes an answer; the first C design answered it by wiping the operation, which made it a host-side
  cancel (N6), and the C app 0.8.0 answered by not declaring U2F and by never ending a review for a
  packet (`op_unexpected_packet`). In Rust that function has nothing to do and does not exist: no
  host packet of any kind ends, wipes or restarts an operation.
- **U2F and WebUSB are declared, and the app cannot change that.** The Rust SDK's defines for the
  Nano S Plus include `HAVE_IO_U2F` and `HAVE_WEBUSB` (sys `devices/nanosplus/c_sdk_build_nanosplus.defines`),
  and its start code puts both classes in the USB class mask (sys `src/c/src.c:317-325` [read]); only
  the debug-over-USB feature takes them out (sys `build.rs:300-308`). [spike ran]: passing
  `-UHAVE_IO_U2F` through `LEDGER_SDK_EXTRA_CFLAGS` changes nothing (a byte-identical ELF). This is
  the USB configuration of every Rust app and of the P99r PoC that ran on the user's device, not the
  one of the C app 0.8.0. What U2F traffic does on a device to an app that owes an answer is read in
  the decoder only, not seen (L15).
- USB disconnect: on a Nano S Plus it is a power cut (no battery): rows 5 to 9 of section 6.7. An
  answer that cannot be sent ends the app through `app_exit`; an I/O error inside `next_event` is a
  panic of the SDK and ends it through our panic handler (6.11).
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
is shown, whatever the credit and also in the build `no_precompute`**; then, in the cases below,
`lsf_dev_abort()` wipes what they left before the review appears [ran: a deferred review in the
TEST build shows 2 perms and no slice before approval]. The cap of this section bounds the
slices, not these two perms. Leaving the begin for after the approval, with a check before the
review that does not take m, is decision U20.

1. **The build `no_precompute`** (3.3; `LSF_PRECOMPUTE=0` in the C app): never a slice before
   approval. It is the closest reading
   of DOCS `integration/requirements/security.md:76` that this design builds (with the two perms of
   the paragraph above), kept in case Ledger or an auditor refuses the precomputation (question L4),
   and it is a test configuration.
2. **The credit is used up.** A RAM counter of `Op` is `PRECOMPUTE_CREDIT` = 2 when the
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

**What the credit does not bound: the key state's refresh** (N6, of the Rust revision; inherited
from the C shell). In the build that derives its seed, GET_KEY_INFO, GET_PUBLIC_KEY and GENERATE_KEY
each look at the key state again (8.4): the OS derives SK.seed, and `lsf_dev_seed_check` runs one
permutation of the same unprotected Keccak on it, with a fixed input, silently and as often as a
host sends one of these commands. It is one permutation and not a signature's 133,000, and its
input never changes, so a host cannot choose what the key is mixed with; but it can repeat the same
secret computation without limit and without the user, which the sentence "at most two signing
operations" above does not say. The refresh at every command was added on purpose (the seed can
change under a running app when the device is unlocked with a PIN that has a passphrase attached,
8.4); looking at the key state only at start and after the app has seen the device locked would
bound the repetition to one per unlock, at the price of relying on the app seeing every lock, which
no emulator shows. This design keeps the refresh at every command and makes the choice a decision
(U29); the device session's item 7 is what would allow the other.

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
| ready | `0xB009` | flash-seed build: consent "destroy and replace". The build that derives its seed: `0xB009` (the same seed gives the same key with the same counter and tags, which key generation keeps, `lsf_dev.c:555-573`: 100 s for nothing) |
| the counter is lost and the key has signed (state 7) | `0xB002`, no consent: making the key again cannot give it a counter | flash-seed build: consent "destroy and replace" (a new random key). The build that derives its seed: `0xB002` |
| the seed cannot be obtained; or the consent would be "new" or "replace stored" and the OS ignores the master key string (`check_new`, 8.3) | `0xB00C` | `0xB00C` |
| TEST build | `0xB006` | `0xB006` |

1. The handler checks the table. **Before the consent of every kind that will take a new seed, "new"
   and "replace stored"** (the two for which step 4 calls `with_new_seed`), it asks the seed source
   `check_new` (8.3), and answers `0xB00C` with no screen if that fails; not for "resume", whose
   seed must be the one that made the header's P, and not for "destroy and replace", which derives
   nothing. It then shows the consent with `nbgl_useCaseChoice` (section 9.4) and returns without
   answering: `OP_KEYGEN_CONSENT`.
2. Reject: `0x6985`, home. Nothing was written.
3. Accept: the spinner "Generating key", `OP_KEYGEN_RUNNING`.
4. `OP_KEYGEN_RUNNING`, at each tick while the device is unlocked. If the engine holds no key
   generation (the first tick, or the first after a lock, 7.4): the seed is lent by the seed source
   (7.2, 8.3) for one call of the engine: `with_new_seed` and `lsf_dev_keygen_begin()` at the first
   start of the kinds "new", "replace stored" and "destroy and replace"; `with_seed` and
   `lsf_dev_keygen_resume()` for the kind "resume" and for every restart after a lock; the seed's
   array is wiped when the call returns. Then one `lsf_dev_keygen_step(&G_dev, SCHED_SLICE_KEYGEN)`; the text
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
the host sends GENERATE_KEY again and the user confirms "resume". In the build that derives its seed
the header holds no seed: the resume derives it again and `lsf_dev_keygen_resume` refuses a seed that
does not derive the header's P.

**Slices in the engine** (as built). A page advances leaf by leaf: 551 perms each, the leaf number within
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
  "new" here, computed for 100 s and announced a key that could not sign (N6). With the seed from the
  recovery phrase the user then needs another passphrase for another key, or another account of the
  path once a command can choose one (8.5, U23); what else could be offered is decision U18.

### 8.3 The seed: two stages, behind one function

**Decided by the user** (U2; section 16 has the words): on 2026-12-09 "combine both", the key comes
from the recovery phrase and the scheme is lean-sphincs commit 898685d unchanged; on 2026-12-11 the
mechanism of stage 1: **SLIP-0010, "ed25519 mode", with the master key string `leanSPHINCS seed`**.
"ed25519 mode" is SLIP-0010's name for the derivation in which a child key is the hash output taken
as it is; no ed25519 key and no curve arithmetic is involved. The boundary between the two stages is
one value of 32 bytes, the scheme's seed SK.seed.

| stage | from, to | whose | exactly |
|---|---|---|---|
| **1** | the recovery phrase (the BIP39 words, and the passphrase if the user has set one) to the 32-byte SK.seed | **the OS's**, asked by this app (`ledger-app/src/seed_os.rs` and the shim); the scheme says nothing about it | the specification below |
| **2** | SK.seed to P, SK.prf, every secret, the public key P ‖ root and every signature | **lean-sphincs commit 898685d, unchanged**: `ledger-app/src/crypto`, reference `tests/signer/ref.py` | P ‖ SK.prf = SHAKE256("leanSPHINCS" ‖ six zero bytes ‖ b ‖ ADRS(0, 0, KEYS) ‖ SK.seed), 50 bytes read, profile b = 10; every secret = SHAKE256(P ‖ ADRS ‖ SK.seed), one call per batch. Nothing is added or changed inside the scheme |

**Stage 1, so that two engineers compute the same bytes.**

```
S     = the device's BIP39 seed, 64 bytes
        = PBKDF2-HMAC-SHA512(password = UTF-8(NFKD(words)), salt = UTF-8("mnemonic" ‖ NFKD(passphrase)),
                             2,048 iterations)                      computed by the OS; the app never sees it
root    I   = HMAC-SHA512(key = MKS, data = S)                      MKS = "leanSPHINCS seed": the 16 ASCII bytes
        k_m = I[0..32),  c_m = I[32..64)                            6c 65 61 6e 53 50 48 49 4e 43 53 20 73 65 65 64,
                                                                    no terminator, no length prefix; no test, no retry
child   for each index i of the path, in order; i is hardened: 2^31 <= i < 2^32, anything else is a failure
        I   = HMAC-SHA512(key = c_parent, data = 0x00 ‖ k_parent ‖ ser32(i))      ser32: 4 bytes, big-endian; 37 bytes
        k_i = I[0..32)  taken as is,  c_i = I[32..64)               no addition, no reduction modulo a curve order
SK.seed = k of the last index of the path, the 32 bytes taken as is
path    m / 19539' / 60' / s' / a'          the default; a = 0 in this round          (decision U22)
        s = 345915949                       the index of this scheme revision and parameter set (below)
        the four words 0x80004C53 0x8000003C 0x949E422D 0x80000000
```

This is SLIP-0010 (the public standard, `slip-0010.md` of satoshilabs/slips) with one thing replaced,
the "Curve" string of its master key generation: the steps 1 to 3 of that generation and the ed25519
case of step 4 ("the last step always succeeds since every 32-byte sequence ... is a valid private
key"), the hardened case of its private child key derivation, where for ed25519 "The returned child
key k_i is I_L", and its rule that an unhardened index fails in this mode [N9 read: `slip-0010.md:75-89,
111-118`]. The "regular" mode, which the user set aside, is the one of secp256k1: child = (hash
output + parent key) modulo the curve order, with a retry for the rare invalid result.

Three remarks that matter for the bytes:

- **A zero byte after the string changes nothing.** HMAC pads a key shorter than its block with
  zeros, so the 17 bytes of the C literal with its terminator give the same root as the 16 [N9 ran,
  under Speculos; rev ran, on the host]. The app passes 16. A test string must therefore differ from
  the real one by more than trailing zeros; "leanSPHINCS test", the TEST builds' string, has the
  same 16 bytes of length and other letters at the end.
- **One departure from "taken as is": a k of 32 zero bytes is refused.** It is a valid SLIP-0010 key,
  and the user's words say that every 32-byte result is valid. The app refuses it all the same
  (below), not as a judgement on the key but as the sign of a call that did not run; an honest
  derivation gives it with probability 2^-256, and no vector changes. It is listed for the user to
  confirm (U28).
- The passphrase is BIP39's, handled by the OS: another passphrase is another S, hence another key.

**The call.** An app never sees S: the OS derives. The call is the C SDK's

```c
os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10 /* 1 */, CX_CURVE_Ed25519 /* 0x71 */,
                                   path, 4, raw64, NULL /* no chain code */, "leanSPHINCS seed", 16)
```

(`SDK include/os_seed.h:27-28, 38-52, 79-116` [read]: the mode; the syscall, whose comment names "the
custom provided seed_key for the sha512 hmac"; the wrapper, which catches the OS's exception, returns
its code and zeroes the 64 bytes on a failure). k is `raw64[0..32)`. It is made from the shim, in C,
for two reasons: the wrapper is a `static inline` function, which the Rust bindings do not have, and
the SDK's Rust function for this mode, `Ed25519::derive_from_path_slip10`, passes no seed key, returns
no error and uses the throwing syscall (RSDK `ecc/edwards.rs:438-457` [N8 read]), so that a refusal
ends the app [N8 ran].

```c
/* ledger-app/shim/lsf_platform.h (the derivation; 6.11 has lsf_guard_seed, lsf_guard_run and lsf_wipe_all) */
#define LSF_SHIM_PATH_MAX 5u    /* words of a path */
#define LSF_SHIM_KEY_MAX  32u   /* bytes of a master key string */
/* SK.seed of `path` under the master key string `key`: 0 and out = k, or a code and out zeroed. The path (n
   words) and the key (key_len bytes; NULL: the OS's standard string) are copied to the shim's own stack first: the
   OS is handed RAM addresses only. 0xFFFFFFFD, without any call, if n or key_len is over its limit. The 64-byte
   buffer of the call is the shim's own, zeroed before the call and wiped after it on every path; out is zeroed
   before anything else. */
uint32_t lsf_os_slip10(const uint32_t *path, uint32_t n, const uint8_t *key, uint32_t key_len, uint8_t out[32]);
/* 0 if the derivation at `path` succeeds both with `key` and with a NULL key (the OS's standard string) AND the
   two keys differ; the code if either fails; 0xFFFFFFFF if the two keys are equal (the OS ignored `key`).
   Both keys are wiped inside; neither leaves the shim. */
uint32_t lsf_os_slip10_distinct(const uint32_t *path, uint32_t n, const uint8_t *key, uint32_t key_len);
/* TEST builds only (LSF_TEST_MODE): the probe of 4.5 with P1 = 0. Both derivations as above; out41 = code of the
   first (4, big-endian) || code of the second (4) || flags (1) || Keccak-256(k of the first) (32), the hash by the
   OS. (The probe's P1 = 1 is one call of lsf_os_slip10 from seed_os.rs.) */
void lsf_os_slip10_probe(const uint32_t *path, uint32_t n, const uint8_t *key, uint32_t key_len, uint8_t out41[41]);
```

```rust
// ledger-app/src/seed_os.rs: implements shell's SeedSource (7.2). In the default build:
//   every function: if Dev::setup found the engine's frame different from the path's context (below):
//                   Err(Frame), and nothing is derived.
//   with_seed:      one [u8; 32] in this function's frame; lsf_os_slip10(&LSF_PATH, 4, MKS, 16, &mut seed);
//                   a code that is not 0 -> Refused(code); 32 zero bytes -> Zero; else f(&seed); seed.zeroize()
//                   on every path (6.11).
//   check_new:      lsf_os_slip10_distinct(&LSF_PATH, 4, MKS, 16): 0xFFFFFFFF -> StringIgnored, another code that
//                   is not 0 -> Refused(code). Called by GENERATE_KEY before the consent of "new" and of "replace
//                   stored" (8.2).
//   with_new_seed:  as with_seed.
// flash_seed:  with_seed = the engine's lsf_dev_stored_seed; with_new_seed = ledger_device_sdk::random::rand_bytes,
//              refused if the 32 bytes are all zero (Generator); check_new does nothing. TEST builds: with_seed =
//              the stored seed; with_new_seed fails (the host gives the seed through CLA 0xE1).
```

Why the copies to RAM: the syscall's declaration says that the OS checks the path and the seed key as
buffers of the caller (`os_seed.h:38-52`: `PLENGTH(4 * pathLength)`, `PLENGTH(seed_key_length)`), and
nothing run here shows what a device's memory check does with a pointer into the app's flash, where
a Rust constant lives; Speculos has no such check. Twenty bytes of copy remove the question [rev ran:
the derivation suite on the shim that copies].

- **Under Speculos, every refusal is a status word, never an exit**: every `SeedError` is `0xB00C` to
  the host (4.2). [spike ran, rev ran]: an undeclared path `0x4215`, an unhardened index `0x0001`,
  an empty path `0x4212`, each as a code, with a zeroed key and the app alive. The app's path is a
  constant of four hardened words, so none of these can come from a host; the OS can still refuse
  for its own reasons (the PIN not validated, N3 section f). **Whether a device's OS refuses by an
  exception that the SDK's wrapper catches, as the emulator does, or ends the app, is not
  established** (L3h; the probe's P1 = 1 tells, 7.3). If it ended the app, a refusal would be an
  exit without our wipe at a moment when no secret of ours is in RAM (the derivation comes before
  the engine is given anything).
- **A key k of 32 zero bytes is refused.** The buffer is zeroed before the call and the wrapper
  starts from "success", so a call that returned success without writing, or was skipped by a fault,
  would leave 32 zero bytes: the key of a seed anyone knows. (Found by two checks of the C shell;
  kept.)
- **A key is never made under the standard string's root** (`check_new`; decision U25). If an OS
  ignored the seed key in this mode it would derive, at the app's path, the key of the standard
  string "ed25519 seed": still a secret of this path, but not the user's derivation, and a later OS
  that honoured the string would then give every user another key. The check costs one more
  derivation at GENERATE_KEY, in the shim, before the consent is shown, and nothing at a
  signature. Under Speculos the two keys differ [N8, N9, spike ran]. **What the check does not
  see**: an OS that changes the string in another way (cuts it, say) gives a key that differs from
  the standard string's and passes. That an OS uses the 16 bytes whole is shown by comparing a key
  with the host's computation, which the app cannot do: the probe does it for the TEST string, and
  item 8 of the device session for the real one (7.3). Whether a device's OS honours the string is
  the open point of this section.
- The path is the constant `LSF_PATH` (below), four words; the shim hands the OS a copy in RAM.

**The path, and how another parameter set gets another seed.**

The scheme's own key derivation hashes the profile byte and the seed, and nothing else of the
parameter set. The same SK.seed under another target sum, for example, gives the same P, the same
one-time keys and the same root, and those keys then sign other digit strings for values they have
already signed. [N9 ran] it on the seed of the default path: with T = 340 and T = 330 the public key
is the same, a one-time key signs digit sums 340 and 330 under one one-time public key, 30 of 36
chains are revealed at different positions, and the lowest revealed positions sum to 258, below 340.
The store's header stops this inside one installation (its version stands for the parameter set,
6.8); but a key from the recovery phrase is the same after every app update, and the update erases
the store. Until 2026-12-11 a Keccak-256 over the scheme revision and the parameters, applied to the
derived bytes, kept two builds apart; the user's decision takes SK.seed as the child key itself, so
the separation moves into the path, inside the user's mechanism:

```
s = BE32( Keccak-256( "leanSPHINCS path" ‖ BE32(LSF_SCHEME_ID) ‖ CONTEXT )[0..4) )  AND  0x7FFFFFFF
    "leanSPHINCS path"   16 ASCII bytes
    LSF_SCHEME_ID        0x898685D6: the scheme revision (the engine's constant, 6.8)
    CONTEXT              the 40-byte context string of the parameter set, the one the scheme frames every message
                         with: "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340"
    the 60 bytes         6c65616e535048494e43532070617468 898685d6
                         6c65616e535048494e43533a6e31383a68352e352e31383a6b313661313077313676333654333430
    Keccak-256           149e422dcc943b430229fc3c3bd50c30fd3f1835efa6b4bacc576f6d93ca87d9
    s                    0x149E422D = 345,915,949          the path word 0x949E422D
```

[N9 ran: two Keccak implementations; spike ran: a third; rev ran: pycryptodome's, `ref.py`'s own
sponge, and the Rust `const fn` below.] For the context with T = 330 the index is `0x60B2F641` =
1,622,341,185, and SK.seed for Speculos' default phrase is `12b4bc6a...012125fc` instead of
`2e06b483...92b3967a` [N9 ran, rev ran]. So **a key never survives a change of the scheme revision
or of the parameter set**, whatever happens to the store.

**How the app gets s: the compiler computes it from the engine's own header.** The first Rust design
wrote s as a literal of the library crate and checked it against that crate's own copies of the
parameters. Nothing tied those copies to the engine: an engine with another target sum would have
kept the old path, and with it the old SK.seed, with every assertion and every test passing (N6:
the blocking finding). The C shell had not had that hole: it built its binding from the engine's
macros. The Rust app now does the same, with nothing to remember:

1. **The function** is the library crate's (`shell/src/seed.rs`; `const fn`, no dependency, no
   `unsafe`). `context(n, h0, h1, htop, k, a, w, v, t) -> [u8; 40]` writes the string from the nine
   numbers, each in decimal without a leading zero: `leanSPHINCS:n`, n, `:h`, h0, `.`, h1, `.`,
   htop, `:k`, k, `a`, a, `w`, w, `v`, v, `T`, t; it stops the build for a set whose string is not
   exactly 40 bytes. `param_index(scheme_id, &context) -> u32` is the formula above, over a
   Keccak-256 of one block written as a `const fn`. Host tests: Keccak-256 of the empty string and
   of "abc", the context of this set against the literal, s = `0x149E422D`, and `0x60B2F641` for
   T = 330 [rev ran]. The module's other items are constants: `MKS` = `b"leanSPHINCS seed"`,
   `MKS_TEST` = `b"leanSPHINCS test"` (each a `&[u8; 16]`), `PURPOSE` = `0x8000_4C53`, `COIN_REAL` =
   `0x8000_003C`, `COIN_TEST` = `0x8000_0001`, and `REFUSED_COIN` = `0x8000_0002` for the probe's
   refusal case (4.5).
2. **The numbers are the engine's.** In `ledger-app/src/engine.rs`, with the `LSF_*` that bindgen
   read in `ledger-app/src/crypto/lsf.h` at this very build (3.4):

   ```rust
   pub const CONTEXT: [u8; 40] =
       seed::context(LSF_N, LSF_H0, LSF_H1, LSF_HTOP, LSF_K, LSF_A, LSF_CHAIN, LSF_V, LSF_T);
   pub const PARAM_INDEX: u32 = seed::param_index(LSF_SCHEME_ID, &CONTEXT);
   /// The four words the app asks the OS for. COIN is seed::COIN_REAL (60') in the default and the no-precompute
   /// build, seed::COIN_TEST (1') in the builds of the TEST prefix (3.3).
   #[used]
   #[unsafe(export_name = "LSF_PATH")]
   pub static LSF_PATH: [u32; 4] = [seed::PURPOSE, COIN, 0x8000_0000 | PARAM_INDEX, 0x8000_0000];
   ```

   The hash runs in the compiler; the ELF holds the four words and no code of it [rev ran]. An
   engine with another scheme id or another of the nine numbers gives another third word without
   anyone changing a line of Rust [rev ran: `e0b2f641` for T = 330].
3. **The frame is the engine's too, and is compared.** What the scheme hashes before every message is
   not those macros but a constant array of `lsf.c`, the frame: `0x00`, `0x28`, then the 40 bytes of
   the context (`lsf.c:14-16`, `lsf_frame()`). An engine whose macros and frame disagree is broken,
   and the signer's tests see it; but nothing at compile time does. So `Dev::setup` compares the 42
   bytes of `lsf_frame()` with `0x00 0x28` and `CONTEXT`, once, at start; if they differ, the seed
   source answers `SeedError::Frame` to every call for as long as the app runs: no key is derived,
   made or used, and the host sees `0xB00C` (key state 5). A TEST build refuses its probe the same
   way [rev ran: an engine with the macros at T = 330 and the frame at T340 reports the mismatch and
   refuses to derive].
4. **Two pins make its author look**, both `const` assertions of `engine.rs`: the list of the
   engine's own header assertion (`lsf_dev.c:164-168` as built: `LSF_SCHEME_ID == 0x898685D6`,
   `LSF_N == 18`, `LSF_HTOP == 18`, `LSF_H1 == 5`, `LSF_H0 == 5`, `LSF_K == 16`, `LSF_A == 10`,
   `LSF_V == 36`, `LSF_CHAIN == 16`, `LSF_T == 340`, `LSF_KEPT_B == 10`, `LSF_MSG_BYTES == 36`,
   `LSF_SEED_BYTES == 32`, `LSF_PRF_BYTES == 32`, and `LSF_FRAME_BYTES == 42`), and `PARAM_INDEX ==
   0x149E_422D`. They are not what keeps two parameter sets apart (items 2 and 3 are); they stop
   the build of a changed engine until someone has changed the declared path of `Cargo.toml` and
   the database record (13.2), which no compiler can compute. [rev ran: a copy with `LSF_T` 330 in
   the engine, and the engine's own assertions brought in line, fails the Rust build at both pins.]
5. **The declaration is checked against it.** The prefix in `Cargo.toml` is text (3.4). If it is
   not the first three words of `LSF_PATH`, the app asks for a path it did not declare: the OS
   refuses (under Speculos, `0x4215` [rev ran]) and the app derives nothing; and
   `scripts/build-rust.sh` fails on that ELF (2.4, check 2), where s is also computed a third time,
   in Python, from `lsf.h` and `tests/signer/ref.py`.
6. **The host's model computes s as well.** The Python client takes the context from
   `tests/signer/ref.py` (`CONTEXT`, which the signer's tests keep equal to the engine's frame) and
   the scheme id from `lsf.h`, and applies the formula (12.3); it holds 345915949 as the known
   answer of this release. A stale path on the host side can therefore not hide a stale path on the
   device side.

- **What is by construction and what is by check.** That the path follows the engine's parameters is
  by construction (item 2). That the frame is those parameters' context is checked by the running
  app before any derivation, and fails closed (item 3). That the declared prefix is that path is
  checked by the build script and, under Speculos, enforced by the OS; a wrong declaration makes an
  app that cannot derive, never one that derives another set's key (item 5).
- Under Speculos the OS enforces the separation too, because the declared prefix ends with s: a
  build of other parameters is refused this build's path [spike ran: `0x4215` for the T = 330
  index]. What a device's OS does with a prefix is L3c.
- s is 31 bits of a hash: two parameter sets collide with probability 2^-31 a pair. The pin of
  item 4 holds the pair (parameters, s) of each release, so a collision with an earlier release
  would be seen by comparing two constants; a small registered number in place of the hash is the
  alternative C' below.
- The profile byte b is not in s: the scheme's key derivation binds it already [N6 ran: the same
  seed gives another P for b = 18].

| | path | declared prefix | for | against |
|---|---|---|---|---|
| A | m/44'/60'/a'/0'/0' | `44'/60'` | Ethereum's coin type in the familiar shape | shares Ethereum's subtree: the OS gives ed25519 on `44'/60'` to any app that declares it, and the master key string is no protection against such an app (the OS does not check it, below). No parameter separation |
| B | m/19539'/60'/a' | `19539'/60'` | a subtree of the app's own; short | no parameter separation: the hazard above is back with the second parameter set |
| **C (default)** | **m/19539'/60'/s'/a'** | **`19539'/60'/345915949'`** | a subtree of the app's own (19539 = `0x4C53`, "LS": not a registered coin type [N9 read: SLIP-0044]); 60 names Ethereum (SLIP-0044); **s names the scheme revision and the parameter set**; a is the account, 0 in this round | the purpose 19539' is not registered anywhere (L3d); a new parameter set is a new database record |
| C' | m/19539'/60'/n'/a' with a small registered n (1 for this set) | `19539'/60'/1'` | a readable path, no hash, no collision | n is a table that someone must keep; never reusing an n is discipline, not arithmetic |
| D | m/1280525907'/s'/a' (`0x4C534653`, "LSFS") | `1280525907'/345915949'` | shorter; no coin type | as C without the Ethereum index; run under Speculos with that purpose [N8 ran] |

The choice is the user's (U22); the default is C, and the vectors below are C's. Rejected for good:
the root itself (an empty path needs the OS's "derive master" right, which is the root of every
app's keys), and any unhardened index (the mode refuses it).

**"The tree of keys" and the one key slot.** The root can have many children; the app's store holds
one key of 88 KB, and a key takes about 100 s to make. In this round the slot is bound to the path
of the build: a = 0, no command carries a path or an index, and the store's header records nothing
about the path. It does not need to: another path gives another SK.seed, which the engine's seed
check tells from the stored key's (`lsf_dev_seed_check`: key state 3, "another seed", 8.4). Letting
the host choose a in GENERATE_KEY, with the choice recorded in the app's NVM before key generation
starts, and more than one slot, are decision U23.

**What the other builds derive.**

| build | master key string | path | declared prefix | derives |
|---|---|---|---|---|
| default, no-precompute | "leanSPHINCS seed" (16 bytes) | m/19539'/60'/s'/0' | `19539'/60'/345915949'` | SK.seed, at every operation on the key (8.4) |
| TEST, FAULT, LIFETIME3 | "leanSPHINCS test" (16 bytes: `6c 65 61 6e 53 50 48 49 4e 43 53 20 74 65 73 74`) | m/19539'/1'/s'/0' | `19539'/1'/345915949'` (coin type 1: test networks) | nothing for a key (the host gives the seed); only the probe of 4.5, which also asks once for m/19539'/2'/s'/0' in order to be refused |
| flash-seed | none | none | the TEST prefix (a prefix must be declared: 3.4) | nothing; its seed is 32 bytes of the OS's generator, kept in the store |

Under Speculos a TEST build cannot derive the real SK.seed: the OS refuses it the real path [N9 ran,
N6 ran with the builds' own variants, rev ran: a build that declares only the TEST prefix is refused
the real path and its account 1, `0x4215`]. The other string is a second barrier in the app's code
only: the OS does not look at the string [N9 read and ran: with the real string at the TEST path the
OS answers]. The TEST string was 21 bytes in the first Rust design; it is 16 now so that the probe
exercises a string of the real one's length (4.5).

**What the master key string does and does not do.** It makes the app's tree of keys its own: the
same path under "ed25519 seed" is another key [spike ran]. It is **not a permission**: under Speculos
the OS's check of a derivation is the curve and a word-by-word prefix match of the path against the
app's install parameters, and nothing else (Speculos 0.27.4 `src/bolos/os_bip32.c:93-179` [N9 read]);
the install parameters cannot name a string. Another app that Ledger let declare `ed25519` on this
prefix could pass this string and derive this key. The isolation is the prefix and its registration
in Ledger's app database (13.2, L3c, L3d), as for every app.

**The vectors the implementation must reproduce** (stage 1 then stage 2; profile b = 10). Computed
by N9's script (Python's `hashlib`, `hmac`, `unicodedata`; `tests/signer/ref.py` for stage 2), by
the architect's for the spike (keys and chain codes), by each of the three critics', one of them
from this section alone (N6), and **recomputed for this revision by a script that shares no code
with any of those** [rev ran: every cell below]. N9's, one critic's and the revision's code pass
SLIP-0010's published test vectors 1 and 2 for ed25519 with the standard string, and N9's and the
revision's also BIP39's published vectors. The public keys of
the default path are also what the engine made, inside the Rust app, from the seed the emulated OS
derived, for all three phrases [spike ran, rev ran]; the TEST row's first key is what the emulated OS
gave a build that declares the TEST prefix [rev ran].

| | Speculos' default phrase, no passphrase | "all" twelve times, no passphrase | Speculos' default phrase, passphrase `TREZOR` |
|---|---|---|---|
| words | `glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin` | `all all all all all all all all all all all all` | as the first column |
| BIP39 seed S (64) | `b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564` | `c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8` | `d47553a2c95101d758a95e70b152fe812bd2e85a6446bf5a098fc95d8e8a59c87326de495d9fccce1d45d78c8d1635ccb7731cc769e8a02119c04cfd3deaa938` |
| root k_m | `8de8f0a4b4401ac563607815975538d7effba49ef5a03a91f8697c712e9df91d` | `495fff370f2facd224599c3aa568d07de34d91f1ad0cd92b054273c6dd725f24` | `d21b772d23dc5da7f27557d4c5c63ffb81e9fd6b5695b8d9bb08ecc5ce2ea89b` |
| root c_m | `3720f1eff4f61045c58d902642ffcc9d28194f15d49d0fa842ade370bf70fd76` | `e8326a7259bc8144342bd05298c0c2fdc62dd64ebc493cc1e51fddd16e1e5b78` | `6a084d0a23d3ed93d336c6564f6339dbc023469b40973717b2c276948a6c732d` |
| **SK.seed** = k of m/19539'/60'/345915949'/0' | `2e06b48357783500cc14c2f1548dc59973050edf545c3e618701db0a92b3967a` | `1cf1a0d7255eca38b9bcea28628ac3e9cbe3085d37ea39d11cf461976de71936` | `d430fd2d636ba93a99d68521b7ed654d93cd80011823faf1b67d621a5db5b23a` |
| its chain code | `f1b09f4a4877e61c064706ef3aac55273bde51d509c786655c0d10939ba6e1e4` | `9acf4d9a3edff6790a178cdb585481f7f313b785963151f19763ec71778f4912` | `96fa159d96cec66c70b3f879c6ca03bb2fa5ec0e601353ef39e514fb043225a4` |
| **public key P ‖ root** (36) | `957a0df0705a2496597f5920b08aa4c3d6b95a128c3150aa6ea0959cbb8d0f2a3dbbd3b0` | `fb948cdd50dccb3dda098c65886eefc160220262baff121015ba4eeace3d8e4547997dda` | `05848f2053ef34df1eefba8b9d6c0ce7e73e13708312287dcb25551dde1a5471af35f21d` |
| account 1: k of m/19539'/60'/345915949'/1' | `e8c96613f5daf22d8ac004519d4bca6adb66436235a948bf6213b67d9a9a42f3` | `97cfca790a789c63bb9807bbef452638887f39720bacc5af5ddd46c9bc1b8024` | `7f9a40ccd7d92935bf41d35eb88b3a1460dab234f23cab6ee6ebde42a3db7556` |
| its public key [N9 ran] | `3a993a3e4f60f7db4f63aa05864cfa6e2dbf50020590a6eace516f54aded7adfda3cb2c5` | `b5464317c246ddc0befd8838fb0bf8b9bcceaa9368757d81d95b06b6418faf3094b9b74c` | `f5bb06cec19e220bca67e99a2fb74328912c524621f021f9b502da7b6d65bae92fcfbbac` |
| TEST builds: k of m/19539'/1'/345915949'/0' under "leanSPHINCS test" | `2ab3b952d8cf00aa198693cb7ba6ebdf159068fc85b22e73581a033e36200be3` | `f58b43f8027560d52d98d56905e3a949e4e437ab410b658f262141b9929568d0` | `3c1052682ff7ce23f5fae17ca29a3e934cdc9a5403c0f8ea32477760add8d989` |
| its Keccak-256: the last 32 bytes of the probe's answer (4.5) | `fdae7c6ec1037d3b7c41db1235fa391522bdea184aac684dcc5bb03d03b18ce4` | `5f3eea1fb91778fcb18b19c750dc1d02e741fd00a6c1bce453d13582dd294388` | `740ad4ca44f261dca3ab23f65086d9f1a31f698f1406befa176ab130bb7901bd` |
| the probe's second key: k of that path under "ed25519 seed" (a NULL seed key); it must differ from the first | `0df946adaecdabe10303564a637f375e1d7aa3d0cad099eea6dcfd241b1e94e6` | `28c6cd52043c962268ffa1362370684ed432f488bd7cf6d56900f34cfb799b6c` | `4def994e6c05969268d0fe96d6905e67c07f1ba35f10d4e48bf682e481cca4c7` |
| not ours: k of the default path under the standard string "ed25519 seed" (a NULL seed key) | `39d004039dad1441298adb01a26789c013c5b7c9710f1f2a8dbce797939aa79b` | `a0a9e25d63eaeaecd95a92bdf7cfe249c880cf6314e4013e0ceacbd77764a0a9` | `7ad0a14d2ae481166314df5cd7735eb91b1f0687ed52243344ac4f78fa70c77b` |

For the first column, the signature by `ref.sign` of m = the bytes 0, 1, ..., 35 under the default
path's key is 5,646 bytes, SHA-256 `85ee35115dd26c99eb9428e12c5e0c59c991bdafb49ae64a457ca9001198d8f8`,
and `ref.verify` accepts it [N9 ran, N6 ran, rev ran]; the spike's engine made the same bytes [spike
ran, rev ran]. These are the known answers of 12.2 (the path and s), 12.3 (end to end) and 12.4
(`tests/emu/lsf_emu.py`, the probe).

**What makes "exactly" checkable.** Given the same 32 bytes, the app and `tests/signer/ref.py` give
the same public key and the same signatures, byte for byte: for seeds given by the host this is what
`tests/signer/vectors.json` checks, natively (12.1) and through the TEST build (12.4). For the seed
that stage 1 produces, the test is **"the seed from a recovery phrase, end to end"** of 12.3: Speculos
is started with a known recovery phrase; a host script that shares no code with the app recomputes
stage 1 from the words; `ref.py` does stage 2; the device's public key and signatures must equal the
host's. What no test here can show is the real OS's stage 1: Speculos computes BIP39 and the
derivation itself, in its own code. On a device, stage 1 can be checked only on a device set up with
a throwaway test phrase, never with the user's own phrase, which must not be typed into a computer.

**Not established: whether the device's OS does what Speculos does.** Speculos is a
re-implementation. What is not known of BOLOS on the Nano S Plus at firmware 1.6.1: whether it
honours a seed key that is not one of the standard strings in this mode (the SDK's comment on the
syscall is the only text of Ledger's that suggests it; the documentation never mentions a custom
seed key, SLIP-0010 or this mode [N9 read]; of 48 public Ledger apps searched, every one that passes
a seed key passes "ed25519 seed", and none a string of its own [N9 ran]); whether it limits or
changes a seed key; whether it writes 32 or 64 bytes and where k is; how it matches a path against
the declared prefixes; **whether a derivation it refuses throws an exception the SDK's wrapper
catches, as the emulator's does, or ends the app**; what its memory check accepts as the addresses of
the path and of the seed key (the shim hands it RAM for both). So:

1. **The first device session runs the probe of 4.5 as soon as the app is seen to answer** (7.3), on a
   device with a throwaway phrase, with the TEST build: it says whether the two derivations succeed, whether the
   custom string changes the key, whether bytes 32 to 63 are written, and gives Keccak-256(k), which
   the host compares with its own computation from the throwaway phrase: that answers "does the OS
   compute exactly SLIP-0010 with this string" for that firmware and for a string of 16 bytes. With
   P1 = 1 it says whether a refusal is a code.
2. **No default build is loaded before that is settled; the first default build meets the throwaway
   phrase** (7.3, item 8): its public key must be the one the host computes from that phrase with the
   real string at the real path. Only that run tests the real string and the real path on a device.
   The path is confirmed with Ledger before the first real key (L3): the string, the purpose, the
   coin type, the formula of s and the account index are **permanent from the first real key on**;
   changing any of them changes every key.
3. **If the OS refuses or ignores the string**: the default build cannot make a key (`0xB00C` at
   GENERATE_KEY, by the check above), and nothing is lost. What can then be offered to the user,
   none of it built in this round: the same derivation under the standard string "ed25519 seed" at
   the app's own path (the same code with a NULL seed key; another root than the user's words say,
   so it needs the user's decision); or the flash-seed build, which gives up recovery from the
   phrase and so is not what the user decided (whether that build stays in the Rust app at all is
   U30).

| | derived from the recovery phrase (**decided, U2: the intended build**) | device random generator, kept in flash (**fallback and test build only**) |
|---|---|---|
| secret in flash | none (header mode `'S'`, `LSF_SEED_STORED=0`) | the seed, unencrypted, in the header (mode `'D'`), without SK.prf |
| Ledger's rule "a secret derived from the seed is never stored" (DOCS `integration/requirements/cryptography.md:51-57`) | met | does not apply (nothing is derived), but the documentation's model is "recover from the recovery phrase" (N1 3.4) |
| after an app update or reinstall (flash data is erased, DOCS `integration/design-guidelines/info-settings.md:59`) | the same key again after one key generation, if the scheme revision and the parameters are the same; counter and tags restart empty (8.5) | the key is gone for good |
| what it asks of the device | the curve `ed25519` and one hardened prefix in the install parameters; the derivation needs the PIN validated | a prefix it never uses |

The device build made by `scripts/build-rust.sh` requests a derivation right: the user will see it
when loading. With the curve mask `0x04` and the one prefix, the app can derive nothing outside
m/19539'/60'/345915949'/... (under Speculos; L3c).

### 8.4 Key state at start

`lsf_dev_init` no longer loads a secret into RAM (0.7.0 loads the seed and SK.prf, `lsf_dev.c:410-412`).
`key_state_refresh` (the library crate's `keystate.rs`; at the start of the app and after key
generation): `lsf_dev_init` has read the header; if a header exists, the seed is lent by `with_seed`
to `lsf_dev_seed_check()`, which tells "ready" or "interrupted" from "belongs to another seed"
(another recovery phrase or passphrase, or another path); the seed is wiped at once.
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
  `lsf_dev_seed_check` answers `LSF_OK`. `LSF_ERR_SEED` gives state 3. A seed source that fails
  gives state 5. **Any other answer gives state 5 too** (after a check of WP3: the first version took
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
  GENERATE_KEY would offer "resume" for it. The cost is one derivation by the OS (the root and four
  children: five HMAC-SHA512) and one perm for each of these commands [not measured on a
  device]; commands reach the app only while the
  device is unlocked. In the builds that keep the seed nothing can change under the app, and only
  state 5 is looked at again. Whether an unlock can change the seed under a running app was not
  run: Speculos has no lock. **Its price**: a host can make the device repeat that derivation and
  that one permutation on SK.seed as often as it sends such a command, without the user (7.7).
  Decision U29 has the alternative: the state looked at again only when it is 5, at start, after a
  key generation, and at the first command after the loop has seen the device locked (the loop
  tests the lock at every event, 7.4, and would set one flag); it is one line of `keystate.rs`, and
  it rests on the app seeing every lock, which the device session must show first (7.3, item 7).
- **After a key generation that ends while the device is locked**, the build that derives its seed
  records state 5 and derives nothing (7.4); the next command refreshes it.
- **The home text is drawn from the state as it was when the home screen was last drawn.** A state
  that a command has refreshed since (5 to 2 after a derivation that failed once; 2 to 3 after an
  unlock under another passphrase) shows on the home screen only when it is drawn again, at the
  end of the next operation. The answers to the host, the consent of GENERATE_KEY and every
  refusal follow the refreshed state. Not changed in this round (the snapshots would show it).

### 8.5 The lifetime counter and the restore problem, stated honestly

**What a user must know, in their terms** (the README says it in these words, RP6):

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
  phrase (8.3), on purpose: its index is part of the derivation path.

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
  closed in this round, because it is the engine's and the engine is not changed (decision U26):
  comparing the seed's P and the root again before the READY header (9 perms)
  would see a fault that lasts to the end, but not one in a page of leaves already written, which only
  a second computation of the subtree (568,000 perms) would see. The host receives the public key at
  the end of key generation (8.2, step 5); a wallet can compare it with the one the same recovery
  phrase gives on another device before it registers it.
- One key per recovery phrase: when its lifetime is reached, or its counter is lost after it has
  signed (8.2), there is no second key without another phrase or passphrase. The path has an
  account index for that (8.3); no command sets it in this round (U23).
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
  restore; an export of counter and tags authenticated by the device; the account index of the path.

---

## 9. UI flows (Nano S Plus; the same calls serve the other families later)

Every screen is one of the C SDK's NBGL use cases, unchanged (`SDK
lib_nbgl/include/nbgl_use_case.h:465-597`, implemented for Nano in `lib_nbgl/src/nbgl_use_case_nanos.c`
at the cited lines [read]): **the same calls with the same texts as the C app 0.8.0**, made from Rust
through the raw bindings (`ledger_device_sdk::sys`) in one module, `ledger-app/src/ui.rs`. None of the
Rust SDK's `Nbgl*` wrappers is used:

| flow | raw call | why not the SDK's wrapper |
|---|---|---|
| home, settings, info, Quit (9.1, 9.2) | `sys::nbgl_useCaseHomeAndSettings` | `NbglHomeAndSettings` keeps its switches in an `AtomicStorage` of its own (one byte a switch, 0 or 1), which would lose the settings record's "anything else reads off" (10.2), and its Quit exits without the app's wipe (RSDK `nbgl/nbgl_home_and_settings.rs:19-22, 271-273` [N10 read]) |
| transaction review (9.5) | `sys::nbgl_useCaseReview` | `NbglReview::show` returns only at the user's choice; no slice runs meanwhile (7.1 [N11 ran]) |
| message review (9.5) | `sys::nbgl_useCaseReviewBlindSigning` | as above |
| public key (9.3) | `sys::nbgl_useCaseAddressReview` | `NbglAddressReview` waits in the same way |
| consent (9.4), "blind signing disabled" (9.5) | `sys::nbgl_useCaseChoice` | `NbglChoice` waits in the same way |
| progress (9.4, 9.6) | `sys::nbgl_useCaseSpinner` | `NbglSpinner` does not wait, but allocates its text; one module, no allocation |
| the end of a flow (9.3, 9.4, 9.6) | `sys::nbgl_useCaseReviewStatus`, `sys::nbgl_useCaseStatus` | `NbglReviewStatus` and `NbglStatus` wait |

[N11 ran: the review, the spinner and the status screens this way, with slices running; spike ran:
the home screen, its settings switch and its Quit.] All of these are in the bindings of the build at
API level 26, and the prototypes of the calls N11 used are the same in C SDK v26.6.4 and v27.5.1
[N11 read]. Rules of the module:

- What NBGL keeps a pointer to lives in statics of `ui.rs` (the pairs, the lists, the display
  strings, the progress texts, the icon), which start as zeros (3.4) and are **written before the
  call and not again while the screen is up**. Fixed texts are C string constants (`c"..."`).
- The callbacks are `unsafe extern "C" fn`: they store the choice word or set a flag, and on an
  approval they call the spinner (7.1). `ui_menu_main`, where the calls below name it, is the
  callback that asks for the home screen: in Rust a flag that the loop serves.
- **The choice callbacks follow the rule of 7.2 (P3 to P5) and nothing else**: `review_choice` and
  `keygen_choice` read `confirm` twice, ask the library crate's `choice::record` with the stored
  word and the flag `ARMED`, and store what it answers. `ARMED` is set by the calls that put a
  choice on screen (`review_tx`, `review_hash`, `review_pubkey`, `consent`) and cleared by every
  call that puts up anything else. `blind_disabled_choice` (9.5) has its own callback, which sets
  the "settings" or the "home" flag and never the choice word.
- **The names in the calls below are the C app's**, kept so that each call can be laid beside the
  reference. In `ui.rs`: `APPNAME` is the constant `APP_NAME`, a C string that is the build's name
  of 3.3 (the same three texts as the metadata's; `scripts/build-rust.sh` compares the ELF's
  `ledger.app_name`); `ICON_APP` is a `nbgl_icon_details_t` static filled from the icon
  `icons/leansphincs_14px.gif`, embedded with the SDK's `include_gif!`; `ICON_APP_HOME` the same
  for the home glyph that `build.rs` makes from that icon and a 14x14 mask, as BPR's build script
  does (`BPR build.rs` [read]; the experiments embedded a ready-made glyph of that kind with
  `include_gif!` [N11 ran, spike ran]; making it in the build script is BPR's code and not yet run
  here); `ICON_APP_WARNING` is the C SDK's `sys::C_icon_warning` [read: in the bindings of the build
  at API level 26]; `g_pubkey_hex`, `pairList`, `settingContents`, `infoList` and the progress
  buffers are the statics of the first rule.
- The texts are the library crate's (`shell/src/text.rs`) and the transaction library's: the same
  bytes as the C app's, so that the golden snapshots of the C app stay the reference (12.3).

On Stax, Flex and Gen5 the same calls draw touch pages with "Hold to sign" (N2 3.2); nothing specific
to them is written in this round, and nothing of theirs is tested.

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

The numbers are the key states of 8.4. `app_quit` is the app's own callback: it sets a flag, and
the loop then runs `app_exit` (the wipe, then the exit: 7.1) [spike ran].

### 9.2 Settings and info

- Settings: one switch, "Blind signing" / "Enable blind signing\nof raw messages", off by default,
  stored in the settings record (section 10.2). Toggled directly in the content callback, as the C
  boilerplate's first switch (`BP src/ui/menu_nbgl.c:97-110`): the only flash write in a callback
  [spike ran: the record written from the callback in Rust, read back, toggled again].
- Info: "Version" = the package's version; "Developer" = a constant of `shell/src/text.rs`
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

The formatters are the transaction library's own (portable, unit-tested and fuzzed). The C fuzz
target checked that the amount has the digits of the C SDK's `format_fpu64_trimmed` and the integers
those of `format_u64`; the Rust one checks them against an independent formatter (12.5).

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
are titled "Address". None of it is the app's code; the snapshots expect it (L17).

SIGN_HASH with the setting off: answer `0xB00A`, then `nbgl_useCaseChoice(&ICON_APP_WARNING, "This
message cannot\nbe clear-signed", "Enable blind signing\nin the settings to\nsign it.", "Go to
settings", "Reject message", blind_disabled_choice)`; "Go to settings" opens the settings page
(`nbgl_useCaseHomeAndSettings` with `initSettingPage` 0), the other choice the home screen. This is
how Ledger's Ethereum app is remembered to do it [inference: not read]; DOCS
`integration/design-guidelines/transactions.md:206-210` only show the screen.

### 9.6 Signing progress and the end

- Approval: the callback reads `confirm` twice, then stores what `choice::record` answers: for an
  approval `CHOICE_APPROVE`, and it calls `nbgl_useCaseSpinner("Signing")`; else `CHOICE_REJECT`
  (7.2, P3 to P5).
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
the OS honours the master key string of 8.3 and matches a path as Speculos does (8.3, L3), and what
U2F traffic does to an app that owes an answer (L15); whether an unlock can change
the seed under a running app (8.4); how the device's own text functions count and break lines
(9.5: the memo no longer depends on it, the destination, the hash and the public key still use
the SDK's pager, L16); whether the consent pages of 9.4 look on a device as they do here.

---

## 10. Storage

### 10.1 Layout

One NVM object, the C app's, declared in Rust (`ledger-app/src/store.rs`):

```rust
pub const STORE_BYTES: usize = 88_064;      // LSF_STORE_BYTES, 172 pages of 512: 0, 512 the two header slots;
                                            //   1,024 the kept subtree, 74 pages; 38,912 the counter ring, 32 pages;
                                            //   55,296 the tags, 64 pages
pub const NVM_BYTES: usize = STORE_BYTES + 2 * 512;     // + the settings page at 88,064 + a guard page: 89,088 bytes

ledger_device_sdk::nvm_data! {
    #[unsafe(export_name = "N_lsf_nvm")]    // a stable symbol: the tests find the store through it
    static mut NVM: [u8; NVM_BYTES] = [0u8; NVM_BYTES];
}
```

- **The layout inside the object is the engine's and does not change**: the store at offset 0, the
  settings record on the page after it, a guard page that is never written (Speculos refuses a write
  that ends at the end of NVM). The store's formats and its protocol (which page is written when,
  the read-backs, the two header slots) are the engine's C code; Rust only moves bytes. Behind the
  object, on the next flash page, the link script puts the Rust SDK's own 4-byte marker (6.7 row
  14): the object is a whole number of pages (174), so no write of the SDK shares a page with the
  store or with the settings record.
- **The SDK's storage types are not used.** `AtomicStorage` keeps two copies (176 KB for the store)
  and `SafeStorage` a validity flag of its own (RSDK `nvm.rs` [N8 read]); the engine has its own
  protection (6.8, 10.4). `nvm_data!` only places the static in the section `.nvm_data` and wraps it
  in `NVMData`, whose accessor gives the address the app runs at.
- **`lsf_store_read` and `lsf_store_write`** (6.11) keep the bounds of the C platform: one check for
  every access, `len <= 512 && off <= STORE_BYTES && len <= STORE_BYTES - off`, with no addition that
  can wrap; a read that fails it fills `dst` with zeros, except that a read of more than a page
  leaves `dst` untouched (as 0.7.0); a write that fails it does nothing. The settings accessors have
  the same kind of bound on their own page; nothing can address the guard page. The write is
  `sys::nvm_write`, with the engine's source pointer as it is (NULL writes zeros) and a destination
  taken through the SDK's mutable accessor (6.11). [N11 ran: the engine's whole key generation and
  its signatures through these two functions in Rust, 209 page writes, the vectors byte for byte,
  also with the flash relocated; rev ran: the same key and signature with the destination through
  `get_mut`.]
- **Where the object is in an NVM image.** In the C app the object opened the app's mutable flash, so
  the store was at offset 0 of the image Speculos saves and loads (`--save-nvram`, `--load-nvram`). In
  a Rust ELF that image is everything from `_nvram_data` to `_envram_data`, and it starts with
  `.rodata`, which the SDK relocates in flash at start, then `.nvm_data` (sys `link.ld:43-110`
  [N10 read]). [spike ran]: the image is 91,648 bytes and `N_lsf_nvm` is at offset 2,048, the first
  object of `.nvm_data`. Two consequences for the tests (12.3, 12.4): **the store's offset is read
  from the ELF** (`N_lsf_nvm` minus `_nvram_data`), never assumed; and **an image is never loaded
  into another ELF whole**: its first bytes are the other build's `.rodata` [inference from the link
  script; not run]. A test that needs one build's store under another build (the old stores of
  0.5.0 to 0.7.0, the TEST build's key under the default build) copies the 89,088 bytes of the store
  into an image that the target ELF saved itself. `scripts/build-rust.sh` fails if an ELF has no
  `N_lsf_nvm`, if its size is not 89,088, or if it is not at `_nvm_data_start`.
- **The header records nothing about the derivation path.** It does not need to (8.3): the header's
  mode byte says whether a seed is stored (`'S'`: never), P is in it, and a seed derived at another
  path fails the engine's seed check against that P. If an account index is ever chosen by the host
  (U23), the path is recorded by the app, on the settings page, before key generation starts; the
  engine's header stays as it is.

Signer state is not put in the SDK's app storage (the Rust SDK's `app_storage` feature, "kept by the
OS across app updates", RSDK `ledger_device_sdk/Cargo.toml` [read]): if the OS ever restores it, the
counter and tags would roll back (N3 section e). Whether it could carry a counter floor across an
update is part of L7.

### 10.2 Versioning

- Engine store: header format version 4 (section 6.8). The pages of the subtree, the ring records
  and the tag records keep their formats (`lsf_dev.c:184-195, 205-252, 262-339`): they are bound to
  the key's P and root by their checks, not to the header's version.
- Settings record: `'L' 'S' 'F' 'P'`, version (1), blind signing (1 byte: `0xB5` = enabled, anything
  else = disabled), 2 zero bytes. A record with another magic or version, an erased page (zeros or
  `0xFF`) or a torn write reads as "disabled": fail closed. It is rewritten at the next toggle. As
  built the two last bytes must be zero as well for the record to read "enabled".

### 10.3 A store written by 0.7.0 or earlier: a clean break, with one carry-over (decision U15); a store of the C app 0.8.0

- A header of version 1, 2 or 3 is never loaded; `hdr_read` already takes another version for no
  header (`lsf_dev.c:159-161`). An app update erases NVM anyway (section 8.5), so on a device there is
  nothing to migrate as far as is known. If such a header is nevertheless found, its slot is zeroed
  at start, because it holds a seed and SK.prf, and the app has no key. In practice this serves
  emulator images; it is kept because it is one page write against a seed left in clear.
- The ring and the tags are bound to the key, so the rule of 0.7.0 carries them over by itself: if
  the same seed makes the key again under 0.8.0 or 0.9.0 (only a TEST build with the same host seed can), a
  key that has signed keeps its counter and its tags, and a key that has not signed gets its record
  of 0. Scheme and parameters are the same, so the counter and the tags mean the same.
- Why version 3 headers are not read as keys: a READY header of 0.7.0 does not promise a counter
  record, so an unused 0.7.0 key and a 0.7.0 key whose ring was erased look alike. That is the gap
  being closed.
- Tests: `tests/signer/oldstore.py` and `tests/emu/speculos_oldstore.sh` add the store of 0.7.0 (built
  from git `93250f2`, as they build 0.5.0 and 0.6.0 today): no key, nothing signed, no fault, both
  header pages zero afterwards; a key generation over it gives the vectors; with the same seed, the
  counter and the tags of the 0.7.0 key are kept. `oldstore.py` also gives a 0.7.0 store of mode
  `'D'` (the 0.7.0 signer built natively without `LSF_TEST_MODE`) to an engine built as the build
  that stores no seed (`LSF_SEED_STORED=0`): no key, both header pages zero afterwards. As built (WP1): each old app's
  three stores (a key that has signed, a key generation begun over it, a key just made) go through
  those checks, and a key generation of vector key 1 over each of them gives its key, counter 0 and its
  first vector signature; every old store goes to the default engine, to the one under ASan+UBSan and
  qemu and to the `LSF_SEED_STORED=0` engine, and a 0.7.0 `'T'` store to the default one.
  `speculos_oldstore.sh` is the emulator suite's (12.4): there an old store is copied into an image
  of the Rust build at the store's offset (10.1).
- **A store written by the C app 0.8.0.** Its header is of this format (version 4), so the Rust app
  loads it. A default build's store (mode `'S'`) holds the key of the withdrawn derivation: the same
  recovery phrase now gives another SK.seed, the engine's seed check says so, and the key state
  becomes 3. The home screen then reads "Stored key is for another recovery phrase", which is not
  the reason here; GET_KEY_INFO reports 0, as for any stored key that is not this seed's, and
  GENERATE_KEY offers "replace stored", which erases that key's count. No device has such a store:
  the C app 0.8.0 was never approved or loaded, and loading an app erases its flash (8.5); the case
  exists for emulator images, and the text is not changed for it. A TEST build's store (mode `'T'`,
  host seeds) loads as the key it is and signs the vectors. `speculos_oldstore` covers both, with
  the stores of builds made from `d931aef` (12.4).
- **Open, for the user** (decision U27; found by the checks of WP1): a build that keeps no seed (`'S'`) zeroes the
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
documentation) are question L8. **One writer is not the app's**: the Rust SDK's start code rewrites
the pages of `.rodata` and a marker on a page of its own when the app has moved in flash, before
any code of the app (6.7 row 14). It never writes a page of the store; but a power cut inside it
can leave an app that ends at every start until it is loaded again, and loading erases the store.
The wear of it is a few page writes at each move of the app. On a Nano X (256-byte pages) one store page is two flash pages: the
reasoning must be redone there.

---

## 11. Budgets on the Nano S Plus

Measured on the builds named; nothing is measured on a device. `scripts/elf-budget-rust.py` reads the
ELF (the C build's `scripts/elf-budget.py` stays what it is until the C shell leaves); the stack's high-water mark is read by painting the unused stack at start and reading the
lowest overwritten byte through a test command (N11's method).

| | the C app 0.8.0, default build (`dist/budget-device.txt`) | N11's Rust experiment, heap 2,048 [N11 ran] | the architect's spike, heap 2,048 [spike ran] | limit for the Rust app (acceptance, RP3) |
|---|---|---|---|---|
| flash | 152,654 of 409,600: code 63,312, NVM 89,088, install parameters 78 | 153,665: code and constants 61,952 (the engine about 32,000 of them); "NVM data" 91,136, which in a Rust ELF is `.rodata` (1,536) and `.nvm_data` | 153,161: code and constants 60,928; "NVM data" 91,648 (`.rodata` 2,048, then `.nvm_data` with the object of 89,088); install parameters 73 | **180,000** |
| RAM, globals | 11,124 of 40,960, no heap | 10,472, of which heap 2,048 (16,616 with the SDK's default heap of 8,192) | 10,576, of which heap 2,048 (16,720 with 8,192) | **14,500**, heap included |
| left for the stack | 29,832 | 30,484 | 30,380 | at least 26,400 |
| deepest stack | 4,000 by the static estimate, 3,964 by the emulated high-water mark | 4,708 (high-water mark): `c_main` about 72, the loop's frame 808, `lsf_dev_keygen_step` 736, `lsf_stack_scrub` 3,088 | 4,668 (4,756 with the SDK's home wrapper) | **6,000** (high-water mark) |

The build of the revision's runs (section 0: the spike with the shim of 6.11 and two more test
commands) has flash 153,673, RAM globals 10,576, 30,380 for the stack and a deepest stack of 4,668
[rev ran]: the guard word's call, the copies to RAM and the wipe of the whole stack cost 512 bytes
of flash and nothing else that these figures show.

What the Rust builds are: a shell with a review of four fields, a home screen, test commands and
instruments, around the whole engine; **not** the transaction library, the reception, the memo's
pages, the handlers or the key-state logic. The largest objects of RAM there: `G_dev` 7,204 (7,244
with the statistics), the heap 2,048, the SDK's `Comm` 296, NBGL's state on the app's side about
400, the round constants 192, the UI's statics about 200 [N11 ran].

What the real shell adds [estimate, from the C app's objects, which the Rust shell has in the same
sizes]: the reception buffer 520, the memo's pages 530, their titles 325, the review's pairs 480, the
other display strings about 330, the operation's context about 100: about 2,300 bytes of statics,
so **about 12,900 bytes of globals**. Flash [estimate]: outside the engine the C app has about 31 KB
of code, shell and SDK together (63,312 less the engine's 32,000), and the Rust experiment about 30
KB with almost no shell; the C shell's logic written again in Rust is taken at 10 to 20 KB: **about
165 to 175 KB** of 409,600. The limits of the last column leave a margin over both estimates and are
not targets.

Rules that keep the budget meaningful:

- **Buffers of more than 64 bytes are statics of one module each** (`.bss`), not locals of the loop
  or of a handler: the reception buffer, the display strings, the pairs. The loop's own frame then
  stays near the experiment's (808 bytes there, with the whole shell inlined into it), the stack
  figure stays comparable with the C app's, and the engine's own scrub at the end of each call
  (3,072 bytes below the caller) still reaches what a step left under a small loop frame; the wipe
  at an exit covers the whole stack whatever the frames are (6.11). RP3 reports the loop's frame
  size from the disassembly.
- **The heap is 2,048 bytes and unused by the app** (3.4).
- **The engine needs 3,088 bytes of stack below each of its entry points** (6.11): they are inside the
  6,000 of the limit, and more than 20,000 bytes stay free below that.
- Limit of the measurement: Speculos runs the syscalls and the OS's side of NBGL in host code, so
  code of the OS that a device runs on the app's stack is in no figure [N7, N11: inference]. The C
  app's static estimate (`scripts/stack-estimate.py`, from clang's `.su` files) has no counterpart
  for Rust frames; `-fstack-usage` still gives the engine's frames, which are those of the C app's
  budget file [N11 ran].

If RAM is short (not expected: about 26 KB stay unused; it matters for the Nano X's 28 KB): memo limit
455 to 128 (about 650 bytes); one progress buffer instead of two; the scrub pad sized to the measured
high-water mark.

---

## 12. Tests

### 12.1 Native signer tests (`tests/signer/`; kept as built, unchanged in this round but for three comments, 1.4)

The engine's own suite needs nothing from the shell and nothing from Rust: it builds the engine
natively and for Thumb-2 under qemu. It is the proof that the engine in the Rust app is the verified
one only together with two checks that the bytes and the flags did not move: `git diff` on
`ledger-app/src/crypto` is empty, and the compiler commands of the app's build equal the checked-in
list (2.4). The rest of this section is the C design's text, as built: 3,742 checks with the qemu
part, 89 mutants.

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

### 12.2 Unit tests

Three places, by what is tested.

| where | owner | what |
|---|---|---|
| `unit-tests/engine/` (cmocka, host build under ASan and UBSan, `LSF_TEST_HARNESS=1`) | kept as built | the slice rule (runs stop at their limit, a whole sub-step does not start when it does not fit, a `done` above the budget gives the limit 1 and never a wrapped value); abort and wipe; the gate helpers and the two encodings of the check bits; the FORS state's consistency test; the approval and `R_OPEN`; the seed; key generation's sub-steps and their disturbed progress words; the headers' sequence numbers; both progress functions |
| `unit-tests/shim/` (cmocka, host build, new) | RP0 | `ledger-app/shim/lsf_platform.c` compiled against fake SDK headers **of its own** (`unit-tests/shim/fakes/`: copies of the few files of the C shell's `unit-tests/app/fakes/` that it needs, so that nothing here leaves with the C shell). **Only what an emulator cannot observe**, since the emulator runs show the rest: what the OS is handed (`lsf_os_slip10` passes the mode 1, the curve `0x71`, the path words and their count, the key's bytes and its length, all at addresses of the shim's own stack; a 64-byte buffer that is zero before the call); that it copies bytes 0 to 31 and nothing else; that the 64-byte buffer, the copy of the path and the copy of the key are zero after the call on every path (the fake records their addresses and the test reads them back), and the output is zero for each failure and for a path or a key over its limit; `lsf_os_slip10_distinct`: 0 only when both calls succeed and the keys differ, `0xFFFFFFFF` when they are equal, both keys wiped; `lsf_wipe_all`: a pattern planted below the caller is gone, the bytes above the caller are untouched; `lsf_guard_run`: a body that returns and a body that throws both end in the wipe and the exit; `lsf_guard_seed` writes the generator's four bytes to the guard word |
| `shell/` (`cargo test` on the host, no SDK, no emulator) | RP0 (`seed.rs`), RP1, RP2 | below |

**The library crate's tests** replace the C shell's `unit-tests/tx` and `unit-tests/app`. Each rule
those suites checked is ported before the C shell is removed, and RP1 and RP2 each report the list
of the C tests with the Rust test that took each one's place.

- *The transaction library* (RP1): `parse`: every field, each boundary (memo 0, 1, 455, 456; total 55,
  510, 511), every version byte, every memo byte at three places, every prefix of a 62-byte and of a
  510-byte payload, bytes after the memo; the statuses in the C order; a failed parse leaves nothing
  of the payload in the result. The formatters: exact texts, the exact size needed and one byte
  less. **The memo's rule** (5.1) against a second statement of it for every string of up to 20 bytes
  over one letter and the space (2,097,151 strings). **The memo's pages** (9.5): every property of
  the layout for those strings, for 20,000 pseudo-random memos and for the worst case of 75 lines.
  **The cases of `doc/TRANSACTION.md`**: `unit-tests/tx/tx_cases.py`, which states the format, the
  rule and the layout in Python, gains a Rust output (`shell/tests/tx_cases.rs`, a generated table)
  beside the C header, the document's section and the fuzz seeds; its `--check` fails when any of
  them is stale. (RP6 moves the generator to `shell/tests/` with the C library's removal and drops
  its C output.) The 8 accepted cases with their bytes, their m and their review text and the 15
  refused payloads are the acceptance of the port.
- *The reception* (RP1): order, repeated and skipped index, bad P2, an empty chunk, overflow, reset
  by chunk 0, the 255-chunk limit, another instruction in the middle, and **every byte of the
  reception's state zero after each error** (a test-only accessor).
- *The decoding and the status words* (RP1; pure functions, no fake): `apdu::decode` for every
  instruction with a bad class, instruction, P1, P2 and length, in every build's constants;
  `apdu::pre` for every header (256 x 256 x 256 values of CLA, INS and P1: which are later chunks,
  which start an operation); every cell of the table of 4.2.
- *The dispatch* (RP2, with the fakes): data longer than 255 bytes; rule 2 and rule 5 acting before
  the refusals (also for GENERATE_KEY and for the test commands that are then refused); rule 6.
- *The operation* (RP2), with a fake engine, a fake seed source, a fake I/O and a fake UI: P1 to P22
  of 7.2 (without P19 and P21); each transition of 6.5; the latched failure; reject at each state;
  **the choice word** (`choice::record` for every combination of a stored word out of none, approve,
  reject and a disturbed value, armed or not, confirm or not: 16 cases; in the pump, a word that is
  neither constant is a rejection, and the token and m handed to the fake engine are the stored
  ones); **m against its complement** (one bit of either flipped before the approval is served, in
  `Computing`, `Prepared` and `Deferred`: `0xB003`, the fake engine is not begun and not told of an
  approval); **the lock** (no slice, no begin and no release while the fake
  says "locked"; the engine aborted and the request kept; the signature begun again and the key
  generation resumed after the unlock; a key generation that ends while locked records state 5 and
  derives nothing); **the credit** (the third start in a row computes no slice until an approval
  completes; a released signature restores it; a disturbed credit counts as 0); m against its
  complement; a release without a readable signature; `Io::reply` failing.
- *The key state* (RP2): every row of 8.4; any answer of the seed check that is neither "this seed"
  nor "another seed" is state 5; **the seed changing while the app runs** (the stored key is then not
  given out, not counted, not offered for "resume"); the GENERATE_KEY table of 8.2 with every key
  state and every build; **`check_new` is asked before the consent of "new" and of "replace stored",
  and not for "resume" or "destroy and replace"**, and a failing one gives `0xB00C` with no consent;
  the home text of every key state; SIGN_HASH's two refusals in their order; the settings record
  (erased, torn, another version, its two zero bytes).
- *The index and the strings* (RP0, first step, with `seed.rs`): Keccak-256 of one block against the
  known answers of the empty string, of "abc" and of a 135-byte input; `context` of this parameter
  set against the 40-byte literal, and of a set whose numbers have other widths; `param_index` =
  `0x149E422D` for this set, `0x60B2F641` for T = 330, and another value for another scheme id; the
  two strings, their 16 bytes and their lengths; the fixed words of the path.
- *The seed's policy* (RP2, with a fake seed source): every `SeedError` maps to `0xB00C`, `Frame`
  among them; 32 zero bytes are refused; a new key is refused when the fake says the string is
  ignored; in every case the fake sees its buffer wiped afterwards.
- *Mutants.* The 70 hand mutants of the C shell (its rules taken out one at a time) are applied to
  the Rust code, by hand or with a mutation tool if one runs in the sandbox: each must make a test
  fail. A mutant that survives is a missing test.

The rules are run under each build's constants (`Platform::BUILD` of the default, the no-precompute,
the flash-seed and the TEST build) in one test binary, where the C suite was built four times; the
test command set's own tests need `cargo test --features test_cmds`.

What the host tests cannot see, and where it is seen instead: the app crate's four `unsafe` modules
(the emulator suites of 12.3 and 12.4, the Unicorn harness, the shim's cmocka tests); whether the
comparison of m with its complement is still in the device binary after the optimiser (the FAULT
build's points 101 and 102, 12.4); the choice callbacks (RP3's emulator test); the real lock (the
device session).

### 12.3 Functional tests (`tests/standalone/`, Ragger and Speculos; kept, adapted by RP4)

The 47 tests and the Python client of the C app 0.8.0 speak the protocol and look at the screens;
they are the acceptance tests of the Rust app. On the **default build** of `scripts/build-rust.sh`
(the pinned build, which our CI job makes too), key from Speculos' default recovery phrase through
the derivation of 8.3. The client computes the same seed on the host and runs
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
| version, name, key info, errors | every command: wrong CLA, INS, P1, P2, Lc; GET_SIGNATURE with nothing to read; SIGN before a key (`0xB007`). The four APDUs that do not parse are answered `0x6E03` by the SDK, where the C app answered `0x6A87` (4.6 row 3) |
| key generation | consent accepted: spinner, "Key ready", the key equals the reference; consent rejected: `0x6985`, still no key, NVM image unchanged; a second GENERATE_KEY: `0xB009` |
| **the seed from a recovery phrase, end to end** (8.3) | for Speculos' default phrase and a second known phrase, "all" twelve times, each written in the test file (never a user's): the host recomputes stage 1 from the words with `slip10_seed()` (BIP39 by PBKDF2-HMAC-SHA512 with NFKD, then the root and the four hardened children by HMAC-SHA512, from Python's `hashlib`, `hmac` and `unicodedata`; no Ledger library and no code shared with the app; **the index s of the path computed by the formula of 8.3 from `tests/signer/ref.py`'s context and the scheme id read in `lsf.h`**, with 345915949 as the known answer of this release), and stage 2 with `ref.keygen` and `ref.sign`; the device's public key after GENERATE_KEY, and one SIGN_TX signature, equal the host's byte for byte. The test file also holds, for each phrase, the root (k_m, c_m), SK.seed and P ‖ root of the table of 8.3 as known answers, so that a change in either stage on either side shows which stage moved; and it checks `slip10_seed()` itself against SLIP-0010's published test vectors 1 and 2 for ed25519 (under the standard string "ed25519 seed") and BIP39's published vectors. **A third case, with a passphrase**: Speculos takes no passphrase with a mnemonic, so it is started with `--seed hex:` and the 64-byte BIP39 seed of the default words with the passphrase `TREZOR`, computed by the test; the device's key equals the host's and differs from the key without passphrase (the third column of the table). **Negative controls on the host**: the same path under "ed25519 seed", and the next account, give other keys than the device's |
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
| key states on the home screen | NVM images prepared by the test, the store found in the image by the ELF's symbol (10.1) (one page of the subtree damaged; the ring erased; the ring erased with a tag present; an interrupted key generation): each home text of 9.1, GET_KEY_INFO's state, and for the ring erased with a tag present GENERATE_KEY = `0xB002` |
| flash-seed build (local only) | on the `flash_seed` build: key generation; a signature that `ref.verify` accepts under the returned public key; the key is the same after a restart; GENERATE_KEY with P1 = 1 shows "destroy and replace" and gives another key |

Not reachable through the screen of any build, and covered by the library crate's host tests with
a fake engine (12.2): "Key generation failed" (a TEST build, the only one with the fault injector, refuses
GENERATE_KEY), and the home texts "Key used up" and "Key unavailable" (a TEST build shows its own
home text). "Signing failed" through the screen and a lifetime of 3 are in 12.4.

Snapshots: `tests/standalone/snapshots/nanosp/<test>/NNNNN.png`, made with `--golden_run`, reviewed
by eye, committed.

**Lock**: cannot be shown under Speculos (section 9.7); it is covered by the unit test of the pump
with a fake PIN state and by the device session.

`tests/standalone/conftest.py` carries the ten-line replacement of Ragger's project-root search
(N5 4.6): our work tree is a git worktree, whose `.git` is a file. It is harmless on GitHub.

**What the suite needs from the Rust build, and what RP4 adapts** (N10 section 4; none of it weakens
a check):

- *The ELF.* `find_application(root / "ledger-app", "nanos2", "rust")`: Ragger reads the package
  name from `Cargo.toml` and takes `target/nanosplus/release/leansphincs` (ragger 1.50.0
  `utils/misc.py` [N10 read]).
- *Stage 1 wherever it is recomputed*: the client's `slip21_seed()` becomes `slip10_seed()`, with
  the path's index computed, never copied (8.3, item 6); the known answers become those of 8.3.
- *The four malformed APDUs* (`0x6E03`), and nothing else of the protocol: `B0 01` in flight and the
  packets of other types are not sent by any test.
- *NVM images*: the store's offset from the ELF (`N_lsf_nvm` minus `_nvram_data`); images are saved
  and loaded for one ELF only (10.1).
- *Snapshots.* The Rust app makes the same NBGL calls with the same strings on the same C SDK, so
  the 120 golden images of 0.8.0 are expected to stand, except those of the Info page (the version)
  [inference]. RP4 regenerates with `--golden_run`, looks at every image, and reports each that
  changed: a difference that is not the version is explained or is a defect.
- *Ragger's fixed ports* (5000, 5001) collide between two runs at once: one run at a time (a finding
  of the checks of 0.8.0).

### 12.4 Speculos and Unicorn suites of the TEST builds (`tests/emu/`; kept, adapted by RP5)

Kept as built for 0.8.0 (the test set under CLA `0xE1`, the counts of 6.4 and 8.1). They drive the
TEST, FAULT and LIFETIME3 builds through the protocol and the emulator's REST API, and are the
acceptance tests of the Rust builds: every key and signature against the reference, every perm count
against the cost model, the slice bounds, the held-back part, the credit, the 41 fault points.

- `speculos_app.sh`: the vectors through APDUs, key generation resumed after a restart, key and counter
  after a restart, the READY header damaged, refusals, a signature of 4 computing APDUs, `long_walk`.
  Its "device build" phases move to 12.3. With leaves as sub-steps an APDU of key generation at the
  step of 60,000 ends in the middle of a page: the per-APDU counts (today 61,744, then 61,740) and the
  restart phase are adapted, and a restart loses the page in progress, as on a device.
- `speculos_oldstore.sh`: adds the 0.7.0 test build from git (10.3). `speculos_oldstore.py` takes the
  CLA per build: `0xE0` for the builds made from git, `0xE1` for the new one (4.5). **New with the
  Rust app, the stores of the C app 0.8.0** (10.3), from the builds `scripts/build.sh` makes at
  `d931aef`: the default build's store (`'S'`) under the Rust default build is key state 3 on the
  home screen, GET_KEY_INFO reports state 0 and a count of 0, SIGN_TX answers `0xB007`, and
  GENERATE_KEY shows "replace stored"; the TEST build's store (`'T'`) under the Rust TEST build is
  a ready key that signs its vectors with its counter kept.
- `speculos_faults.sh` on the FAULT build: every injected fault refused through the APDUs, tags across
  a restart, a stop after a tag write, damaged records; point 34 now refused; points 35 to 41 added.
  New, **a failure through the screen**: one fault armed with `E1 0B`, then a SIGN_TX (CLA `0xE0`)
  reviewed and approved with the emulator's buttons: the answer is `0xB003`, the screen says "Signing
  failed" (read through the emulator's events), nothing can be read; the same with a rejection:
  `0x6985`. New with the Rust app, **the shell's two points** (4.5, 7.2 P12): two SIGN_TX are
  rejected, so that the third review is in `OP_DEFERRED` (7.7); point 101 is armed and the third is
  approved: `0xB003`, "Signing failed", nothing to read, the counter unchanged; the same with point
  102; the control, the same three reviews with nothing armed, releases the reference's signature.
- `speculos_app_stack.py`, and `unicorn_app.py` (instructions per perm, another load address): the
  totals of `unicorn_app.py:31-32`; the offsets of `:35-37` stay valid by the layout rule of 6.2.
- `speculos_sched.sh` (kept as built for 0.8.0, adapted): the scheduler in the TEST build with the ticker paused. A SIGN_TX is
  reviewed through the emulator's buttons; `GET_SCHED_STATS` afterwards must show one slice per tick
  sent, `slices_to_wait` slices before `LSF_WAIT` and none after it until approval, no slice over the
  bound of 6.2, and **after an approval at `LSF_WAIT` exactly w + 1,385 perms (w + 1,388 at a first
  use) in at most 2 slices**, w being the walk's digests as the reference gives them (section 0; the
  test's messages have w under 1,000);
  the same with `SET_SLICE` at 285 and at 550. **The credit** (7.7): three SIGN_TX rejected in a row
  show slices before the rejection for the first two and none for the third; a fourth, approved,
  shows no slice before approval and the whole signature after it; the next one computes before
  approval again.
- A phase of `speculos_app.sh` on the build `lifetime3` (`scripts/build-rust.sh lifetime3`, a TEST
  build with `LSF_LIFETIME=3`, emulator only): key made and three signatures through CLA `0xE1`; then
  a SIGN_TX through CLA `0xE0` answers `0xB001` before any screen, and GET_KEY_INFO reports 3 of 3.

That a signature begun and not approved writes nothing is shown natively (12.1, "no write") and
through the screen (12.3, reject).

**What RP5 adapts**:

- *The ELFs*: `$LSF_OUT_DIR/leansphincs-final-{test,device,fault,lifetime3}.elf`, as today, made by
  `scripts/build-rust.sh`.
- *The store in an image* (10.1): `speculos_app.py` (the header slots), `speculos_faults.py`,
  `speculos_oldstore.*` and the phase of `speculos_app.sh` that runs the default build on the TEST
  build's store find the store by the ELF's symbol, and copy a store from another build into an
  image of the target ELF; they never load a foreign image whole.
- *The default build's expected key* in `tests/emu/lsf_emu.py` (`PK_SPECULOS`, `SK_SEED_SPECULOS`):
  `957a0df0...3dbbd3b0` and `2e06b483...92b3967a` (8.3); `VERSION` 0.9.0.
- *The probe*: the checks of `E1 0E` read the 41 bytes of 4.5 and expect, under Speculos, two codes
  of 0, flags `01` and the hash of the TEST row of 8.3 (`fdae7c6e...03b18ce4` with the default
  phrase; with `--seed hex:` of the two other columns, theirs); with P1 = 1, `00004215 01`.
- *The Unicorn harness*: the three changes N11 made (two flash segments in the Rust ELF, the state's
  symbol, the test dispatcher's entry); its `--check-ipp` criterion stays "within 1% of the C app's
  10,671 and 10,422 instructions per perm" (N11 measured 10,690 and 10,416). **New, a start phase**:
  the ELF is run from its entry point to the call of `lsf_guard_run`, with the generator's syscall
  answered by the harness; the word at `__stack_chk_guard` must then be the harness's four bytes and
  not 0 (6.11; the critic's script of N6 is the model), and, with the flash mapped at another
  address, the writes of the SDK's start code must stay outside the store's pages (6.7 row 14).
- `speculos_bench.sh` (the rehearsal of `host/bench.py` under the emulator) is kept and adapted with
  `host/bench.py`.
- **Four checks that the review of the C suites found missing**, added before the C shell's unit
  tests, which had caught these, are gone: the host step budget of `E1 04` (the number of APDUs at
  the largest budget); `E0 09` in the list of commands that wipe a released signature (rule 5 of
  4.4); after a rejection through the screen, `E1 04` with P1 = 1 answers `0xB005` (the engine was
  wiped); in `speculos_oldstore`, the ring pages after a key generation over an old store.
- The suites' log checks match on words, not on file paths (a path with "abort" in it matched: a
  finding of the same review).

### 12.5 Fuzzing (`shell/fuzz/`; RP1)

`cargo fuzz` (libFuzzer; nightly is already the toolchain) on the library crate, with the oracles of
the C targets: `fuzz_tx_parser` (an accepted payload serializes back to its bytes; its memo keeps the
rule of 5.1, stated again in the target; each formatter needs exactly its text's length; the amount
and the integers have the digits of an independent formatter written with `u128` arithmetic; every
property of the memo's pages) and `fuzz_reassembly` (a byte string read as a sequence of P1, P2, Lc,
data and an instruction bit, against a model of rule 1 of 4.4, so that a chunk of another instruction
arrives in the middle of a reception). The seeds are those `tx_cases.py` writes.

**Differential, while the C library exists**: a host test feeds the same bytes to the C transaction
library (`ledger-app/src/transaction`, `apdu/reassembly.c`) and to the Rust one, and compares the
status and every string: one million pseudo-random payloads and chunk sequences, and the fuzz
corpus. **It is a crate of its own, `shell/difftest/`**, host only: its build script compiles the C
files with the `cc` crate against `lib_standard_app` of the C SDK (the C parser includes that
library's `buffer.h`; the directory comes from `BOLOS_SDK`, as for the C unit tests), and it depends
on `lsf-shell` by path. The library crate itself gets no build script and no dependency from it
(cargo has no build script for one test, and a build script of `lsf-shell` would also run in the
device build): `cargo tree` on `shell/` still prints one line. It is removed with the C library
(RP6), after it has passed.

Acceptance here: 60 s of each fuzz target without a finding, in the overlay of IMGR. The image has
no `cargo-fuzz` and no `cargo-audit` (cargo-ledger is the only cargo sub-command installed [read]),
but its nightly has the sanitizer runtimes for the host [N6 read]; RP1 installs `cargo-fuzz` into
its overlay (`cargo install cargo-fuzz`, with the network) and says so in its report. The sandbox's own cargo is a stable one and cannot build
libFuzzer targets. If `cargo fuzz` cannot be installed, the report says so and the differential
test and the exhaustive tests of 12.2 stand in. ClusterFuzzLite in CI is left out of this round.

### 12.6 Where each runs

| suite | here | GitHub CI |
|---|---|---|
| native signer tests | `tests/signer/run.sh` (the qemu part needs `env/arch` and IMG; about 5 minutes without it) | `engine_checks.yml` (our own job: gcc, Python; without the qemu part) |
| the engine's and the shim's unit tests | in the overlay of IMG: `cmake -B unit-tests/build -S unit-tests && cmake --build unit-tests/build && ctest --test-dir unit-tests/build --output-on-failure` | `engine_checks.yml` |
| the engine's format and scan | `scripts/check-engine.sh` (13.3) | `engine_checks.yml` |
| the library crate's tests | `cargo test --manifest-path shell/Cargo.toml`, run from the repository root with the sandbox's cargo or in IMGR | `unit_tests.yml` (our own job) |
| the differential test (until RP6) | `BOLOS_SDK=.sdk cargo test --release --manifest-path shell/difftest/Cargo.toml`, from the repository root | not in CI in this round |
| fuzzing | overlay of IMGR, with `cargo-fuzz` installed in it | not in CI in this round |
| the dependencies' advisories | `cargo audit` on `ledger-app/Cargo.lock`, in the overlay of IMGR with `cargo-audit` installed in it (it needs the network for the advisory database) | `unit_tests.yml` |
| the pinned builds and their checks | `scripts/build-rust.sh` and its variants | `build_and_functional_tests.yml`, our pinned job |
| functional tests | `pytest tests/standalone --tb=short -v --device nanosp`, with the virtual environment made from `tests/standalone/requirements.txt` and `PYTHONDONTWRITEBYTECODE=1`, on the default build of `scripts/build-rust.sh` | `reusable_ragger_tests.yml` on the pinned build's artefact |
| TEST-build suites | `tests/emu/speculos_app.sh`, `speculos_oldstore.sh`, `speculos_faults.sh`, `speculos_sched.sh`, `speculos_bench.sh`, `unicorn_app.py` | not in CI in this round |
| lint | `cargo fmt --all -- --check` and `cargo ledger clippy nanosplus -- -- -Dwarnings` in IMGR, for the default and the TEST feature set, **with `LEDGER_SDK_PATH` set and again with it unset** (Ledger's environment, 3.4); `cargo clippy --manifest-path shell/Cargo.toml --all-targets -- -Dwarnings` on the host | `reusable_lint.yml`; the enforcer's "scan" |
| enforcer checks | `scripts/check-enforcer.sh` (13.2) | the enforcer workflow |

`cargo test` is run from the repository root on purpose: cargo reads its configuration from the
directory it is started in, and `ledger-app/.cargo/config.toml` (the device's `build-std`) must not
apply to a host build.

---

## 13. CI and repository hygiene

### 13.1 Workflows (`.github/workflows/`)

| file | calls | what |
|---|---|---|
| `guidelines_enforcer.yml` | `LedgerHQ/ledger-app-workflows/.github/workflows/reusable_guidelines_enforcer.yml@v1` | Ledger's checks for a Rust app (13.2) |
| `build_and_functional_tests.yml` | (1) **our pinned build**: a job in the container `ledger-app-builder@sha256:ed0e669b...05b05` that clones the C SDK at the tag `v26.6.4`, runs `cargo ledger build nanosplus -- --locked` with `LEDGER_SDK_PATH` set, runs the ELF checks of `scripts/build-rust.sh` (2.4) and uploads the ELF in the layout the Ragger workflow expects (`nanosplus/release/leansphincs`); (2) `reusable_ragger_tests.yml@v1` on that artefact, `test_dir: "tests/standalone"`; (3) `reusable_build.yml@v1` with `builder: ledger-app-builder`: Ledger's own build, at the image's API level with the newest crate, **informative** (allowed to fail, reported) | the binary under test is the one for the device's firmware; Ledger's build shows whether the source still builds where Ledger builds it |
| `unit_tests.yml` | our own steps | `cargo test` of the library crate (default and `--features test_cmds`), run from the repository root; `cargo clippy` of it on the host; **`cargo audit`** on `ledger-app/Cargo.lock` (the step installs `cargo-audit`: Ledger asks that a Rust app's dependencies be checked with it, DOCS `submission-process/deliverables/security-audit.md:131`, AIR `RUST.instructions.md:4` [read], and no reusable workflow of Ledger's runs it). The library crate has no dependency and so no lock file to audit |
| `coding_style_checks.yml` | `reusable_lint.yml@v1` | `source: "./ledger-app/src ./shell/src"`: for a Rust app it runs `cargo fmt --all -- --check` (`WF reusable_lint.yml:75-82` [N8 read]) |
| `engine_checks.yml` | our own steps | everything Ledger's workflows do not do for C inside a Rust app: `LSF_THUMB2=0 tests/signer/run.sh` (it needs a full clone for the old stores: `fetch-depth: 0`), the cmocka tests of `unit-tests/`, `scripts/check-engine.sh` |

Each caller sets `permissions:` (BPR's do; the C branch's did not: a finding of its checks). Left
out: swap tests, ClusterFuzzLite, documentation generation, spelling, release, the boilerplate's
workflows for an AI assistant, and **CodeQL**: Ledger's reusable CodeQL workflow has no branch for a
Rust app [read: no mention of Rust or cargo in `WF reusable_codeql_checks.yml`] and builds with
`make`. `.github/dependabot.yml` for `ledger_device_sdk`, as BPR has it, is added: Ledger's check
wants the newest crate, and each bump must go through `scripts/build-rust.sh` and every suite before
it is merged (2.2). Ledger's own build (job 3 of the second row) and Ledger's scan run without
`LEDGER_SDK_PATH`; they build the app because its build script falls back to the image's SDK (3.4).

**What is C-specific and goes with the C shell (RP6)**: `codeql_checks.yml`; the C form of
`build_and_functional_tests.yml` and `build_latest_sdk.yml` (their `sdk_reference` input does not
apply to a Rust app); the clang-format lint of `ledger-app/src` as a whole (the engine keeps its
own, 13.3); `scripts/check-default-flags.sh` (a dry run of `make`); the Makefile checks of the
enforcer. `signer_tests.yml` becomes `engine_checks.yml`.

### 13.2 What the enforcer needs, and the local run

For a Rust app the enforcer's steps are (`WF scripts/check_all.sh`, `check_rust_sdk.sh`,
`check_makefile.sh`, `cargo_metadata_dump.py`, the `_check_*.yml` files [N8 read]):

| check | what we provide | here |
|---|---|---|
| manifest | root `ledger_app.toml`, `sdk = "Rust"`, a `Cargo.toml` in the build directory | passes [N8 ran on BPR's shape] |
| icons | `icons/leansphincs_14px.gif`: 14x14, 1 bit, no alpha | as for the C app |
| app_load_params | the record below; green only after Ledger merges it | fails for the missing record, passes against a copy with it |
| names and flags (the Rust form of the Makefile check) | package name `leansphincs`, app name `leanSPHINCS final`; no forbidden string in `Cargo.toml`, `.cargo/config.toml`, `RUSTFLAGS` (3.4) | passes by construction; RP6 runs it |
| readme, changelog | root `README.md` rewritten for 0.9.0; `CHANGELOG.md` with the 0.9.0 entry | |
| "scan" = `check_rust_sdk.sh`, then `cargo ledger clippy nanosplus -- -- -Dwarnings` | `rust-toolchain.toml` equal to the image's toolchain; `ledger_device_sdk` at the newest release; no clippy warning; **a build script that finds the C SDK without `LEDGER_SDK_PATH`**, which Ledger's scan does not set (`WF scripts/check_all.sh:205-211, 288-305` [read]; the image has `NANOSP_SDK` only) | with the variable set, clippy and the format check pass on N11's experiment and on the spike [N11 ran, spike ran]. With it unset, as Ledger runs it: rc 101 on the spike, whose build script asked for that variable alone; rc 0 with the fallback of 3.4 [N6 ran, rev ran]. `check_rust_sdk.sh` needs the registry |

`scripts/check-enforcer.sh` (RP6, rewritten) copies the files that `git ls-files -co
--exclude-standard` lists to a scratch directory, makes the copy a git repository with a made-up
`origin` that is never contacted, and runs `check_all.sh` there in IMGR through the overlay wrapper,
once against Ledger's app database as it is and once against a copy to which our record is added.
It builds with the image's own C SDK (API level 27), as Ledger's CI does, and says so in its
output. **Each step that analyses something must show that it did**: the first version of this script
had a second scan that could not fail because it found the first one's build directory and analysed
nothing (a blocking finding of the checks of 0.8.0). In the new script every analysis runs in a
directory of its own and the script fails if the tool's log does not name the files it should have
looked at.

The record to propose to `LedgerHQ/ledger-app-database` (question L3 first):

```json
"leansphincs": { "appName": "leanSPHINCS final", "appFlags": {"nanos2": "0x000"},
                 "curve": ["ed25519"], "path": ["19539'/60'/345915949'"] }
```

One hardened prefix of the app's own, one curve, no SLIP-21 path. Several apps in the database
declare `ed25519` on a prefix of their own (`44'/501'`, `44'/637'`, `44'/397'`, `44'/148'` [N9 read
in those apps' build files]); none declares a purpose outside 44' that we have seen, which is why
the prefix is a question for Ledger and not only a record.

### 13.3 Lint, and the engine's own checks

- **Rust**: `cargo fmt --all -- --check` (it also formats the path dependency `shell/`) and `cargo
  ledger clippy nanosplus -- -- -Dwarnings` with the lints of 3.4, for the default feature set and
  for `test_build`; `cargo clippy --manifest-path shell/Cargo.toml --all-targets -- -Dwarnings` on
  the host. `cargo audit` on `ledger-app/Cargo.lock` (AIR `RUST.instructions.md:4`): a step of
  `unit_tests.yml` (13.1), and run once here by RP6 in the overlay of IMGR, where `cargo install
  cargo-audit` puts it (the image has neither it nor `cargo-fuzz` [read]).
- **The engine and the shim (C)**: `scripts/check-engine.sh` (RP6), in the overlay of IMG:
  `clang-format --dry-run --Werror` with the repository's `.clang-format` (the C app's, kept for
  these files); and **scan-build of the engine**, which Ledger's workflow no longer runs (its "scan"
  for a Rust app is clippy): a scratch copy with `tests/signer/scan_stub.c` (the 20 lines that call
  each entry of 6.2 once and give the two store functions) and a small Makefile on the C SDK's
  `Makefile.standard_app`, `make ENABLE_SDK_WERROR=1 scan-build` for the default and for the TEST
  defines, each in its own directory, "No bugs found" required, and the analyzer's log must name
  `lsf.c`, `lsf_dev.c` and `keccak.c`.
- **The flags of the engine**: `scripts/build-rust.sh` compares the compiler commands of every build
  with `scripts/engine-cflags.txt` (2.4); the Unicorn harness's instructions per perm (12.4) is the
  second check that the engine in the ELF is the one that was verified.

### 13.4 Only verifiable on GitHub

That the workflows run and are green; that our pinned job's artefact is accepted by Ledger's Ragger
workflow; the `app_load_params` check against the real database; `check_rust_sdk.sh` on the day's
newest crate; snapshot stability on GitHub's runners; what Ledger's own build (API level 27, newest
crate) does with the source on a given day.

---

## 14. Compliance matrix and questions for Ledger

### 14.1 Each requirement of N1

N1's checklist was written for a C app; a row whose requirement is about the Makefile build says
what stands in its place for a Rust app.

| R | requirement (short) | status | reason |
|---|---|---|---|
| R1 | enforcer workflow integrated and green | partly | file present; green needs R12 and GitHub |
| R2 | manifest at the root | met | 2.5 |
| R3 | `listvariants` | does not apply as such | a Makefile target of the C build; for a Rust app Ledger's tools take the variant from the package name, `leansphincs` (3.3) |
| R4 | names not the boilerplate's | met | 3.3 |
| R5 | standard Makefile | replaced | for a Rust app: `Cargo.toml` with `[package.metadata.ledger]`, built by `cargo ledger build` (3.4) |
| R6 | no `HAVE_BOLOS_UX` | met | the Rust app has no Makefile; none of the repository's other Makefiles has it (N1) |
| R7 | no forbidden flag | met | no forbidden string in `Cargo.toml`, `.cargo/config.toml` or `RUSTFLAGS`, which is where Ledger's check looks for a Rust app (3.4) |
| R8 | README | met | 13.2 |
| R9 | changelog | met | 13.2 |
| R10, R11 | icon size and format | met for the Nano S Plus | 13.2; to be confirmed by `check_icons.sh` |
| R12 | registered in the app database | not met | needs Ledger; record prepared |
| R13 | scan-build clean | met for the engine, by our own check | Ledger's "scan" for a Rust app is clippy, which must pass; scan-build of the C engine is run by `scripts/check-engine.sh` (13.3) |
| R14 | build workflow green on every listed device | partly | one device; GitHub only; Ledger's own build is at API level 27 with the newest crate, ours is the pinned one (2.2) |
| R15, R16 | test directory in the manifest; tests for each listed device | met | 2.5, 12.3 |
| R17 | metadata | partly | no `[metadata]` table until the user gives author and contact (U10): a placeholder stops Ledger's tools (2.5) |
| R18 | the boilerplate's build template | met | the Rust boilerplate's files; every departure is in the table of 1.2 |
| R19 | no warning, no deprecated call | met by plan | clippy with `-Dwarnings`; the engine and the shim compiled with `-Werror` and without the `-w` the experiments carried (3.4) [rev ran: no warning]; one flag of the C app's assembler command silences a warning about unused flags, and is kept because it is that command's; the derivation goes through the SDK's no-throw wrapper (which wraps a deprecated syscall under the SDK's own pragma) |
| R20 | position independence | met by rule and by run | the target's `ropi-rwpi` model, no initialised data (3.4); the Unicorn harness runs the app at another address (12.4) |
| R21 | no unaligned typed access | met by rule; not testable under Speculos | 8.3, 9.7 |
| R22 | formatting, lint | met | `cargo fmt`, clippy; clang-format for the engine and the shim (13.3) |
| R23 | minimal flags | met | `0x000` |
| R24 | paths restricted | partly | one hardened prefix of the app's own, `19539'/60'/345915949'`, which the OS enforces under Speculos; whether Ledger registers it is L3d |
| R25 | chain id under `44'/60'` | does not apply | the path is not under `44'/60'` (with alternative A of 8.3 it would be) |
| R26 | curves restricted | met | `ed25519` alone, a documented curve (DOCS `references/app-permissions.md:96`); whether it is the right declaration for a derivation that makes no ed25519 key is L3e |
| R28 | approval before signing | partly | nothing is released, written or complete before approval, but computing with the secret key starts before, for at most two operations between two released signatures (7.7, L4); the build `no_precompute` meets the letter |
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
| R43 | secrets wiped on every path | met by design | 6.7, with the carried FORS state; wiped at a lock too (7.4). On a panic, an OS exception, Quit and a failed answer, the app's own handler, try context and exit wipe the engine's state and the whole stack below (6.11). Not wiped by us on the two exits of 6.7 row 13 (L13) |
| R44 | no own primitive | not met | the app's own Keccak-f permutation in assembly **and the whole hash layer built on it**: Keccak-256, the SHAKE256 stream of the secrets, the tweaked hashes (6.10, L2). Only the transaction hash and the seed derivation use the OS |
| R45 | `_no_throw` only, results checked | met for the app's own calls | the derivation through `os_derive_bip32_with_seed_no_throw`, the hash through the SDK's `_no_throw` functions; the calls inside Ledger's Rust SDK are Ledger's |
| R46 | best effort against faults and side channels | partly | the fault countermeasures of 0.7.0 with its two documented gaps closed and every release counted (6.1, 6.6); nothing against side channels, which is why computing before approval is bounded (7.7) |
| R47 | host cannot manipulate keys; explicit state machine | met | 8.2, 6.5 |
| R48 | data cached on the host | does not apply | |
| R49 to R53 | untrusted APDUs, bounds, chunk rules, state cleared, fail closed | met by design | 4.4, 6.7; what the Rust SDK answers before the app (an APDU that does not parse) no longer clears a reception: 4.6 row 3 |
| R54 | no float, recursion, malloc; no byte loops | partly | the engine keeps its own copy loops (it includes no libc beyond `string.h`); a heap of 2,048 bytes is linked because the SDK's NBGL module needs an allocator, and the app allocates nothing (3.4) |
| R55 | fits RAM | met | 11: 10.6 KB of globals measured on the spike, about 12.9 KB estimated for the app, of 40 KB |
| R56 | five steps separated; portable parser | met | 3.2, 5.1 |
| R57 | style | by review | |
| R58 | status word ranges | met | 4.2 |
| R60, R61 | `N_` storage, wear | met | 10 |
| R62 | flash data lost on update | handled, not solved | 8.5 |
| R63 to R66 | functional tests, flows, snapshots, client | met for the C app 0.8.0; kept and adapted | 12.3 |
| R67 | code, document and tests agree | checked by RP6 | `doc/APDU.md` covers both command sets |
| R68 | unit tests, fuzzing | met by plan | 12.2, 12.5 |
| R69 | CodeQL | not met | Ledger's reusable CodeQL workflow has no branch for a Rust app (13.1) |
| R71 | APDU document | met | `doc/APDU.md` |
| R72 | open-source licence | not met | the user's choice (U11) |
| R73 | agent instructions as a submodule | not done | decision U17 |
| (no number) | a new app is written in Rust (DOCS `getting-started.md:43`, `BP README.md:1-4`) | met | decided by the user (U1). The engine stays C and assembly, and the screens use the raw NBGL calls: whether Ledger accepts that shape is L1 |

(R27, R59 and R70 are facts, used in sections 8.3, 4.1 and 9.7.)

### 14.2 Ledger's rules for Rust app code (AIR), each with its status

| rule (AIR `RUST.instructions.md`, `EMBEDDED.instructions.md` [N8 read]) | status | where |
|---|---|---|
| `unsafe` only when required; every block justified in a comment; every `unsafe fn` with a `# Safety` section | met by rule: four modules of the app crate, none in the library crate | 6.11 |
| panic only on a broken invariant, never on input; errors as status words | met by rule; by lints (the eleven of 3.4, with the list of slice methods that panic on a length); by the build's list of who can reach a panic in the ELF (2.4, check 6); and by the tests and fuzz targets | 3.4, 12 |
| every function that can panic has a `# Panics` section | met by lint (`missing_panics_doc`) | 3.4, 6.11 |
| a `match` lists every valid value; `_ =>` only for errors | met by rule: the loop's `match` on the event names every variant; the engine's result codes and the instructions: an unknown value is an error | 7.1, 6.11, 4.2 |
| test utilities are kept out of the production app (the audit list names `#[cfg(test)]`, DOCS `submission-process/deliverables/security-audit.md:175-180` [read]) | met in another form: the host tests are under `#[cfg(test)]` and in `tests/`; the test command set is a cargo feature, `test_cmds`, because it must exist in a device binary, the TEST build, which is another app with another name and another path prefix. The default build does not compile it, and its ELF is checked for the symbols (2.4, 3.5) | 3.4, 4.5 |
| the app compiles without errors or warnings, none silenced by a flag (the same list, line 230) | met by plan: R19 above | 3.4 |
| `cargo fmt --check` and clippy without warnings; no unexplained `#[allow]` | met [N11 ran, spike ran, on the experiments]; the generated bindings carry the one `#[allow]`, with its reason | 13.3 |
| `cargo audit` the dependencies | a step of our `unit_tests.yml`; run locally by RP6 | 13.1, 13.3 |
| least-privilege flags, paths restricted to the prefixes needed, curves restricted | met: flags 0, one hardened prefix, one curve | 3.4 |
| fail closed | by rule; the engine's result codes: an unknown value is a fault; a build whose engine and path disagree derives nothing (8.3) | 6.11, 4.2, 8.3 |
| no recursion, no floats | met | |
| zeroise secrets; never write them to NVM, export or show them | met in the default build; the seed is wiped by `zeroize`, the OS call's buffer by `explicit_bzero` | 6.11, 8.3 |
| use the SDK's cryptographic primitives, never reimplement them | **not met**, as R44: the engine's own Keccak permutation and hash layer. The transaction's hash and the derivation are the OS's | 6.10, L2 |
| heap: `HEAP_SIZE`, 8,192 by default | 2,048, unused by the app | 3.4 |
| (nothing in AIR is about C or assembly inside a Rust app, or about the raw NBGL calls) | open | L1 |

### 14.3 Questions that remain for Ledger

L1, L3, L12 and L15 are restated for the decisions of 2026-12-11; L10 and L18 are withdrawn; L19 to
L22 are new (L21, L22 and the parts (h) and (i) of L3 after the critiques of the Rust revision). The
numbers of the others are kept, because the sections above cite them.

| # | question |
|---|---|
| L1 | The app is in Rust, as asked of a new app. Is a Rust app whose signing engine is C and Thumb-2 assembly, compiled by the crate's build script and called through FFI, acceptable for review? And one that draws its reviews with the raw `nbgl_useCase*` calls of the SDK's `sys` feature and runs its own loop on `Comm::next_event()`, because it computes while the review is displayed? |
| L2 | Is an app-shipped Keccak-f[1600] in assembly accepted (7 times faster than the OS call), or will the OS expose a fast permutation? |
| L3 | The derivation (8.3): the key's 32-byte seed is the OS's SLIP-0010 "ed25519 mode" child key at a hardened path of the app's own, under the master key string "leanSPHINCS seed". **(a)** Does BOLOS on the Nano S Plus (firmware 1.6.1, API level 26) honour a seed key that is not one of the standard strings in `os_perso_derive_node_with_seed_key(HDW_ED25519_SLIP10, CX_CURVE_Ed25519, ...)`? Is a seed key restricted, length-limited or reserved, and is its handling part of the API's stability? **(b)** In that mode, does the OS write 32 or 64 bytes of the private-key buffer, and is the key bytes 0 to 31? **(c)** Is the permission of a derivation the curve and a prefix match of the path against the install parameters, and nothing else, so that any app allowed `ed25519` on our prefix could derive our key with our string? **(d)** Will Ledger register the purpose 19539' with coin type 60' and the scheme index, `19539'/60'/345915949'`, as this app's subtree, or does it require another form (44'/60' is the Ethereum app's)? **(e)** Is declaring `ed25519` right for a derivation whose result is not an ed25519 key but the seed of a hash-based scheme? Does a store that holds only public nodes meet "a secret derived from the seed is never stored"? **(f)** Can the seed an app derives from change while the app runs, when a passphrase is attached to a PIN and the device is unlocked with it (8.4)? **(g)** "Never roll your own derivation schemes" (DOCS `integration/requirements/cryptography.md:87-89`): the derivation is the OS's SLIP-0010 with a string of the app's own, and the app hashes nothing itself. Acceptable? **(h)** When the OS refuses a derivation (a path outside the declared prefixes, an unhardened index in this mode, the PIN not validated), does it throw an exception that `os_derive_bip32_with_seed_no_throw` catches and returns as a code, as Speculos does, or can it end the app? **(i)** Does the OS's memory check accept the path and the seed key at addresses in the app's flash? (The app hands it copies in RAM.) |
| L4 | Is computing with the secret key before approval acceptable if nothing is released, nothing is written, and the signature stays incomplete (no randomizer, no top layer, not verified) until approval? What a host gains is one run of the secret-key computation on its own message per review the user ends, at most two between two released signatures (7.7): is that acceptable for a key from the recovery phrase on a Keccak without side-channel protection? Apart from that, and without the user, each GET_KEY_INFO, GET_PUBLIC_KEY and GENERATE_KEY makes the OS derive the seed and the app run one permutation on it with a fixed input (7.7, U29): acceptable? |
| L5 | The longest time an app may stay away from the event loop (here about 100 ms during a review, 300 ms behind a progress screen), and the watchdog period on each device; is there any watchdog on the Nano S Plus? |
| L6 | May an app keep computing, or keep a derived seed in RAM, while the device is locked? What drives auto-lock? |
| L7 | Does anything keep app data across an app update (the SDK's app storage, which the Rust SDK describes as "kept by the OS across app updates"?), on which devices and up to what size (89 KB here); what should a counter-limited key do after a restore? |
| L8 | Answered in part: 200,000 erase cycles a page on the ST33K1M5 and the ST45M. Still open: what does `nvm_write` guarantee across a power cut; is the flash page 64 bytes or 512 (256 on the Nano X)? |
| L9 | Is a review during which the device precomputes, followed by up to 27 s of progress screen when the user approves at once, acceptable on a Nano? |
| L10 | Withdrawn (it was about the C boilerplate's CMake build). |
| L11 | Are late ticker events merged; is a press shorter than the app's busy time (up to 100 ms here) delivered as two events? |
| L12 | How should a Rust app for a device on API level 26 be built and checked? The reusable build runs in the `latest` image (API level 27), ignores `sdk_reference` for a Rust app and updates the SDK crate; the enforcer requires the newest crate. We build for the device with `LEDGER_SDK_PATH` at the tag v26.6.4 in the image pinned by digest (2.2): is that the intended way, and which artefact would Ledger sign for firmware 1.6.1? |
| L13 | Does the OS clear an app's RAM when the app exits? In the Rust SDK the quit APDU (`B0 A7`), a failed stack canary and an OS exception that is not caught end the app without any code of the app; we add a try context and a panic handler of our own for the wipe (6.11). Can a host start an app without a confirmation on the device? |
| L14 | If a command arrives while the app is computing and the app then answers the pending command, is the new command always delivered to the app afterwards? (Under Speculos, when it arrived during the last slice, it got no reply and was not executed, with the C SDK's I/O and with the Rust SDK's: 7.5.) |
| L15 | The Rust SDK declares the U2F and WebUSB USB classes for the Nano S Plus, with no supported switch. Can a Rust app leave them undeclared without running its own I/O stack? Which packet types can reach an app that owes an answer, and is every one of them dropped before the app, as the Rust decoder's source says? |
| L16 | On a Nano, a long value of a review with spaces in it can be shown wrongly: `nbgl_getTextMaxLenInNbLines`, which gives the start of the next page, and the drawing's own wrap differ by a line when a break at a space is followed by a word longer than a line, and a line is then shown twice (9.5; seen under Speculos' shared library of API level 26). Does the device's OS do the same? This app no longer hands such a text to the pager; other apps may |
| L17 | `nbgl_useCaseReviewBlindSigning(TYPE_MESSAGE, ...)` on a Nano shows "Reject transaction" on the page after the "Blind signing ahead" warning (9.5). Intended? |
| L18 | Withdrawn: its two parts are L3c and L3f. |
| L19 | Would Ledger take a non-blocking review in the Rust SDK (a `show_and_return` with a choice callback, as `NbglHomeAndSettings` and `NbglConfirm` have), or a tick hook in the wrappers' wait loop? Either would remove this app's raw NBGL calls. |
| L20 | In a Rust app an OS exception jumps over the Rust frames to the try context of the SDK's `c_main`. Is a try context of the app's own around its loop, in C, an accepted way to run a wipe before the exit (6.11)? What does an I/O reset do to an app that owes an answer on firmware 1.6.1? |
| L21 | In a Rust app the stack protector's guard word of C code stays 0: the Rust SDK wraps `__stack_chk_init` in its link options, but its link script has no entry directive for it and its start code never calls it, so the C SDK's own files, compiled with `-fstack-protector-strong`, are checked against 0 (seen in an ELF built with `ledger_device_sdk` 1.48.3 for the Nano S Plus; 6.11). Intended? This app fills the word itself, from the OS's generator, as the first thing it does: is that the right place, and does anything of the SDK rely on the word being 0? |
| L22 | A Rust app rewrites pages of its own flash at start when it runs at another address than at its last run (`link_pass_nvram`), and ends for good at every later start if that pass was cut ("the fix would be reinstalling the app"), which for this app erases a counter that the user's key depends on (6.7 row 14, 8.5). When does the OS move an installed app (only at loading, or also when another app is removed or updated)? Is the 4-byte marker's `nvm_write` atomic across a power cut? Can an app ask not to be moved? |

---

## 15. Work packages

### 15.1 What the seven work packages of the C app became

All seven were built (app 0.8.0, `d931aef`). WP0 to WP3 were independently verified; WP4 to WP6
passed their own acceptance, and their independent verification was interrupted by the decisions of
2026-12-11 (two of four checks had finished; their findings are taken into the packages below).

| C work package | what it produced | in the Rust design |
|---|---|---|
| WP0, foundation | the overlay scripts, the unit-test project, `.clang-format`, the manifest, the reformat | **kept** for the engine (`scripts/in-rootfs-overlay.sh`, `scripts/setup-overlay.sh`, `scripts/oci-pull.sh`, `.clang-format`, `unit-tests/CMakeLists.txt`); the manifest and the build script are **replaced** (RP0) |
| WP1, the signing engine | `ledger-app/src/crypto` (C and Thumb-2 assembly, interface `lsf_dev.h`), `tests/signer` (3,742 checks, 89 mutants), `unit-tests/engine` | **kept as it is, byte for byte**: it is the engine of the Rust app (6) |
| WP2, the transaction library | `ledger-app/src/transaction`, `apdu/reassembly`, `unit-tests/tx`, `fuzzing/`, `doc/TRANSACTION.md` | the code and its tests are the **reference**, then **replaced** by the library crate (RP1); `doc/TRANSACTION.md` and the case generator `tx_cases.py` are **kept** as the one source of the cases |
| WP3, the application shell | `app_main.c`, `op/`, `handler/`, `platform/`, `ui/`, `unit-tests/app`, `doc/APDU.md`, `scripts/build.sh` | the code and its tests are the **reference**, then **replaced**: the decoding by RP1, the dispatch and the logic by RP2 (both in the library crate), the device side by the app crate (RP0, RP3); `doc/APDU.md` is **kept** and amended (4.6); the name `scripts/build.sh` is kept for the new build (1.4) |
| WP4, the Python client and the Ragger tests | `tests/application_client`, `tests/standalone` with golden snapshots | **kept**, adapted (RP4) |
| WP5, the emulator suites of the TEST builds | `tests/emu`, `host/bench.py` | **kept**, adapted (RP5) |
| WP6, CI, README, `dist/` | the workflows, `README.md`, `scripts/check-enforcer.sh`, `scripts/check-default-flags.sh`, `dist/` as 0.8.0 | **replaced** (RP6). Its two blocking findings are requirements of RP6: a check that analyses must show that it analysed (13.2), and the README must say exactly which fault tests go through the screen (RP6's contract) |

### 15.2 The work packages of the Rust app

**Order.** RP0 has two steps. Its first step, the skeleton of the library crate, is committed before
anything else starts: it is a few hundred lines, and every other package builds on its types. Then
RP0's second step and RP1 run in parallel; RP2 after RP1; RP3 after RP0 and RP2; RP4 and RP5 in
parallel after RP3; RP6 last. Every package needs only what an earlier one has committed:

| package | needs | gives the later ones |
|---|---|---|
| RP0, step 1 | this document | the library crate that compiles: `platform.rs` (every shared type, the traits), `seed.rs`, every module declared |
| RP0, step 2 | step 1 | the app crate that builds and links the engine; the shim; `engine.rs` and `store.rs`; the pinned build script |
| RP1 | RP0 step 1 | the transaction library, the reception, `apdu::pre` and `apdu::decode`, `sw_of` |
| RP2 | RP1 | `Op` with the dispatch and the pump, the key state, the handlers, the test command set |
| RP3 | RP0, RP2 | the app: the six builds |
| RP4, RP5 | RP3 | the suites passing on the Rust builds |
| RP6 | RP4, RP5 | CI, the documents, the removal of the C shell, `dist/` |

Rules for all of them:

- No file is owned by two packages except where "after" is written. **`shell/src/lib.rs` and
  `shell/src/handlers/mod.rs` are written once, by the skeleton, with every module declared; no later
  package edits them**: a package fills the files that are its own.
- **`apdu.rs` decodes and `Op::command` dispatches** (4.4): RP1's two functions are pure and are
  tested without any fake; everything that needs the operation's state, the engine or the key state
  is RP2's.
- Each package's fakes are its own: RP1 needs none; RP2's are `shell/tests/fakes/`; the shim's are
  `unit-tests/shim/fakes/`.
- Nothing is loaded on a device; `scripts/load.sh`, `scripts/APPROVED-SHA256`, `host/ledger_hid.py`
  and `legacy-p99r/` are never edited. **No package changes a byte under `ledger-app/src/crypto/`**
  (`git diff --stat d931aef -- ledger-app/src/crypto` is empty at the end of each), and each ends
  with `LSF_THUMB2=0 tests/signer/run.sh` passing.
- Until RP6 no package changes or removes a file of the C reference (1.4), and every build goes to a
  scratch directory (`LSF_OUT_DIR`); only RP6 writes the binaries of `dist/`. Two exceptions, each
  under its condition: RP1 adds one output to `unit-tests/tx/tx_cases.py` (the files it wrote
  before must come out byte for byte: `git diff` shows the C header, the document's section and
  the fuzz seeds unchanged, and the C unit tests pass); RP0 adds one line of text to
  `dist/BUILD-INFO.txt` (1.4; `dist/SHA256SUMS` does not list that file).
- Packages that run in parallel work in their own git worktree or copy, with their own overlay
  (`LSF_OVERLAY`) and cargo cache.

### RP0. Foundation: the library crate's skeleton; then the app crate, the engine linked, the shim, the pinned build

**Step 1, first and alone: the skeleton.**

- **Owns**: `shell/Cargo.toml`, `shell/clippy.toml`; `shell/src/lib.rs`; `shell/src/platform.rs`,
  complete (7.2, word for word: `Sw`, `ApduHeader`, `State`, `Req`, `KeygenKind`, `KeyState`,
  `Build`, `Step`, `EngineError`, `EngineOp`, `KeyStatus`, `Load`, `SeedError`, the five traits,
  `Platform`); `shell/src/seed.rs`, complete, with its tests (8.3: the two strings, the fixed words,
  `context`, `param_index`); `shell/src/handlers/mod.rs`; and, for every other module of 3.2, a
  file that holds its module comment and nothing else.
- **Contract**: 3.4 (the manifest, the lints), 7.2, 8.3.
- **Acceptance**: `cargo test --manifest-path shell/Cargo.toml` passes with the item "the index and
  the strings" of 12.2; `cargo clippy --manifest-path shell/Cargo.toml --all-targets -- -Dwarnings`
  passes with the lints of 3.4; `cargo tree` prints one line; `unsafe_code` is forbidden. The types
  of `platform.rs` are frozen by this commit: a later package that needs one changed says so and
  the change is made here, not in its own files.

**Step 2 (parallel with RP1).**

- **Owns**: `ledger_app.toml`; `ledger-app/Cargo.toml`, `Cargo.lock`, `clippy.toml`,
  `rust-toolchain.toml`, `.cargo/config.toml`, `build.rs`, the icon's mask; `ledger-app/shim/**`;
  `ledger-app/src/engine.rs` and `src/store.rs`; `ledger-app/src/main.rs` as a skeleton, which RP3
  replaces: the guard, the loop, the home screen, GET_VERSION and, in TEST builds under CLA `0xE1`,
  `02` KEYGEN and `04` SIGN with P1 = 0 as one blocking command each (the engine driven with a host
  seed, as N11's experiment did, with the data and the answers of 4.5 as far as a blocking handler
  keeps them), `03` GET_PUBKEY, `05` GET_SIG, and `0E` DERIVE_PROBE whole, with both values of P1;
  `scripts/build-rust.sh` (the default and the TEST build; checks 1 to 5 and 7 of 2.4),
  `scripts/engine-cflags.txt`, `scripts/elf-budget-rust.py`; `unit-tests/shim/**` and its line in `unit-tests/CMakeLists.txt`;
  `.gitignore` (cargo's `target/` directories, `env/rust-app/`); the entry 0.9.0 of `CHANGELOG.md`
  and the line of `dist/BUILD-INFO.txt` (1.4).
- **Contract**: sections 2, 3, 6.11, 10.1, and of 8.3 the shim's functions and the items 2 to 5 of
  "how the app gets s".
- **Acceptance** (all in this sandbox):
  - *The pinned build.* `scripts/build-rust.sh` makes the default and the TEST build and each of its
    checks passes; a build with `LEDGER_SDK_PATH` unset, and one with an untagged SDK clone, are
    refused by the script; each ELF rebuilt gives the same SHA-256; the engine's and the shim's
    compiler commands equal `scripts/engine-cflags.txt`, and none carries `-w`.
  - *Ledger's environment.* In IMGR with `LEDGER_SDK_PATH` unset, `cargo ledger build nanosplus` and
    `cargo ledger clippy nanosplus -- -- -Dwarnings` pass (API level 27, the image's SDK).
  - *The path follows the engine.* In a scratch copy, `LSF_T` is made 330 in `lsf.h` and the engine's
    own assertions are brought in line (four places: section 0): the Rust build must fail at both pins.
    With the two pins changed as well, the build passes, the third word of `LSF_PATH` in the ELF is
    `e0b2f641`, check 2 of `scripts/build-rust.sh` fails (the declared prefix is the old one), and
    under Speculos the probe answers `0xB00C` (`SeedError::Frame`: the engine's frame is still T340).
  - *Under Speculos.* The default build shows its home screen and answers GET_VERSION `00 09 00`; the
    TEST skeleton makes vector key 0 and its first vector signature byte for byte; with `--seed hex:`
    of each of the three phrases of 8.3, the probe answers two codes of 0, flags `01` and that
    column's hash of the table of 8.3, and with P1 = 1 `00004215 01`.
  - *Refusals and the guard, on a scratch copy.* Two more commands, the spike's (a derivation at a
    path the host gives; a syscall that throws on purpose), are added in a copy and kept as a patch
    with the package's report, never committed: an undeclared path, an unhardened index and the
    empty path each come back as a code with a zeroed key and the app alive; the exception ends in
    the guard (its exit status in the emulator's log), after the wipe.
  - *Under Unicorn*, with a copy of the harness in the package's scratch directory that has N11's
    three changes (the file in `tests/emu` is RP5's): the engine inside the TEST ELF, loaded at
    another address, gives the vectors, 568,025 perms and 209 page writes for the key, and
    instructions per perm within 1% of the C app's 10,671 in signing and 10,422 in key generation;
    run from its entry point, the ELF has filled the guard word before `lsf_guard_run` (12.4).
  - `unit-tests/shim` passes under ASan and UBSan. `cargo fmt --all -- --check` and `cargo ledger
    clippy nanosplus -- -- -Dwarnings` pass for the default set and for `test_build`, with the
    lints and the method list of 3.4 as the image's clippy takes them. The C reference still builds
    (`LSF_OUT_DIR=<scratch> scripts/build.sh`) and `tests/signer/run.sh` passes.

### RP1. The library crate: transaction, reception, decoding, status words (after RP0's first step; parallel with its second)

- **Owns**: `shell/src/sw.rs`, `apdu.rs`, `reassembly.rs`, `transaction/**`, `handlers/version.rs`
  and `handlers/app_name.rs` (the two commands that need nothing but the build's constants);
  `shell/tests/tx_*.rs`, `rx_*.rs`, `apdu_*.rs`, `sw_*.rs`; `shell/fuzz/**`; `shell/difftest/**`; in
  `unit-tests/tx/tx_cases.py` the Rust output, and the generated `shell/tests/tx_cases.rs`.
- **Contract**: sections 4.1 (GET_VERSION, GET_APP_NAME), 4.2, 4.4 (rule 1; `pre` and `decode`, with
  the checks of every command of 4.1 and 4.5 in the C order), 5, 9.5 (the pairs and the memo's pages
  as data: titles, lines, pages). The C library at `d931aef` is the reference for every status and
  every string. Everything it needs from another module is a type of `platform.rs`.
- **Acceptance**: `cargo test --manifest-path shell/Cargo.toml` passes, with every item of 12.2 under
  "the transaction library", "the reception" and "the decoding and the status words"; `tx_cases.py
  --check` passes with the Rust output, and its other outputs are byte for byte what they were; the
  differential test of 12.5 passes on one million inputs and on the corpus; both fuzz targets run
  60 s without a finding, with `cargo-fuzz` installed in the package's overlay (or the report says
  why they could not run); `cargo clippy --all-targets -- -Dwarnings` passes with the lints of 3.4;
  the library crate has no dependency and no `unsafe` (`cargo tree` on `shell/` prints one line);
  the report lists every C test of `unit-tests/tx` with the Rust test in its place.

### RP2. The library crate: the dispatch, the operation, the key state, the seed's policy (after RP1)

- **Owns**: `shell/src/op.rs`, `choice.rs`, `keystate.rs`, `settings.rs`, `text.rs`,
  `handlers/public_key.rs`, `sign_tx.rs`, `sign_hash.rs`, `signature.rs`, `generate_key.rs` and
  `key_info.rs`, `shell/src/test_cmds.rs` (feature `test_cmds`); `shell/tests/dispatch_*.rs`,
  `op_*.rs`, `choice_*.rs`, `keystate_*.rs`, `seedpolicy_*.rs`, `shell/tests/fakes/**`.
- **Contract**: sections 4.1 (the six other commands), 4.3, 4.4 (the dispatch: the 255-byte rule,
  rules 2, 5 and 6), 4.5, 6.5, 7.2 to 7.4, 7.6, 7.7, 8.2, 8.3 (the policy of `with_seed`,
  `check_new` and `with_new_seed`), 8.4, 9 (every text, as data), 10.2. `ledger-app/src/op/op.c`,
  `platform/seed.c` (its key-state part), `handler/*.c` and `ui/*.c` at `d931aef` are the reference
  for behaviour; the test set under CLA `0xE1` is that of `handler/test_cmds.c`, bit for bit, with
  the changes of 4.5.
- **Acceptance**: every item of 12.2 under "the dispatch", "the operation", "the key state" and "the
  seed's policy" is a passing test; the 70 mutants of the C shell applied to the Rust code each fail
  a test (the report has the list, and for each mutant that does not apply, why), and so do three
  new ones: `choice::record` answering an approval where a word is stored, the pump without its
  comparison of m with its complement, and `check_new` not asked for "replace stored"; the report
  lists every C test of `unit-tests/app` with the Rust test in its place, and names the two rules
  that have no counterpart (P19, P21); `cargo clippy` as RP1.

### RP3. The app crate: the device side (after RP0 and RP2)

- **Owns**: `ledger-app/src/main.rs`, `engine.rs`, `store.rs` (after RP0), `seed_os.rs`, `io.rs`,
  `ui.rs`, `test_cmds.rs`; `ledger-app/build.rs` and `Cargo.toml` (after RP0: the features of 3.3);
  `scripts/build-rust.sh` (after RP0: the four other builds, check 6); `scripts/elf-budget-rust.py`
  (after RP0: the limits of 11 for the whole app); `scripts/panic-allow.txt`; `doc/APDU.md` (the
  rows of 4.6, the probe).
- **Contract**: sections 3.3 to 3.5, 4.5, 4.6, 6.11, 7.1, 7.4, 7.5, 8.3 (`seed_os.rs`), 9, 10, 11.
  The texts of 9 are the C app's, character for character.
- **Acceptance**: the six builds of 3.3 pass `scripts/build-rust.sh`; each combination of features
  that 3.4 forbids fails to compile (a list in the report); the ELF checks of 2.4, with the install
  parameters and `LSF_PATH` of each build read back, and the list of who can reach a panic with
  every entry of `scripts/panic-allow.txt` explained. Under Speculos, with the REST API: the default
  build's home screen for each key state that can be prepared; a key generation and a SIGN_TX
  through the screen whose key and signature equal the reference's for the seed of 8.3 (the known
  answers of the table); the TEST build makes vector key 0 and signs its first message through CLA
  `0xE1`, byte for byte. **The scheduler, with the ticker paused** (N11's suite, pointed at the TEST
  build's `GET_SCHED_STATS`): N ticks give N slices; the slices before `LSF_WAIT` and the largest
  slice are the model's at budgets 300, 500 and 1,200; nothing after `LSF_WAIT`; w + 1,385 (w +
  1,388) perms after an approval there; `0x6901` for a second command during the review and during
  the finish; a rejection writes nothing. **What no experiment ran in Rust** (the head of this
  document), each now run: key generation in slices through the loop (one slice a tick, about 520
  of them, the key equal to the reference's, a stop and a resume in between); the consent, the
  public-key review and the blind-signing review through the raw calls, each approved and
  rejected; button presses sent right after an approval and right after a rejection change neither
  answer (7.2, P3 to P5); the seed's array is zero after `with_seed` returns, read under Unicorn or
  through a scratch command; a scratch build with a panic on purpose answers `0xE000` and exits
  after the wipe (its status in the emulator's log); the FAULT build links and `E1 0B` arms a
  point. The settings switch writes the record of 10.2 and survives a restart; Quit ends in the
  app's exit, after the wipe. The budgets of 11 within their limits, with the loop's frame size in
  the report. `cargo fmt` and clippy pass for the default set and for `test_build`, with
  `LEDGER_SDK_PATH` set and unset; `unsafe` occurs in the four modules of 6.11 and in the marked
  lines of `main.rs` only (a grep in the report), each with its comment.

### RP4. Python client, functional tests, snapshots (after RP3)

- **Owns**: `tests/application_client/**`; `tests/standalone/**`.
- **Contract**: sections 4, 8.3 and 12.3. In the client, `slip21_seed()` becomes `slip10_seed(mnemonic,
  path=DEFAULT_PATH, key=b"leanSPHINCS seed", passphrase="")` (BIP39 with `unicodedata`, the
  derivation with `hashlib` and `hmac` only; no Ledger library, no code shared with the app), and
  `DEFAULT_PATH` is built from `param_index()`, the formula of 8.3 over `tests/signer/ref.py`'s
  context and the scheme id read in `ledger-app/src/crypto/lsf.h`; `find_application(..., "rust")`
  on `ledger-app/`; the store's offset from the ELF (10.1).
- **Acceptance**: `pytest tests/standalone --device nanosp` passes twice in a row on the default
  build of `scripts/build-rust.sh` without `--golden_run`; the test "the seed from a recovery phrase,
  end to end" passes for both phrases and for the case with a passphrase, and its known answers (s,
  the root, SK.seed, P ‖ root) equal the table of 8.3; `slip10_seed()` is checked against SLIP-0010's
  published test vectors 1 and 2 for ed25519 (with the standard string) and BIP39's published
  vectors, written in the test file; the two "approve" tests give the same signature and use the
  same golden files; the reject test shows equal stores; the four malformed-APDU cases expect
  `0x6E03` (4.6); every regenerated snapshot was looked at, and the report lists which images
  changed against 0.8.0 and why (the version on the Info page is expected; any other difference is
  explained or is a defect); the result of "a command right after approval" is in the report; the
  whole run takes under 10 minutes here.

### RP5. TEST-build suites and host tools (after RP3; parallel with RP4)

- **Owns**: `tests/emu/**`; `host/bench.py`.
- **Contract**: sections 4.5, 10.1, 10.3, 12.4; the totals of 6.4 and 8.1. `host/bench.py` reads the
  probe's two answers and prints, for a device session, whether the OS uses the string, whether the
  key's hash is the host's, and whether a refusal came back as a code (8.3); it stays a script the
  user runs. `host/ledger_hid.py` is not changed.
- **Acceptance**: `speculos_app.sh` (with its `lifetime3` phase), `speculos_oldstore.sh` (with the
  stores of the C app 0.8.0), `speculos_faults.sh` (with the failure through the screen and the
  shell's points 101 and 102), `speculos_sched.sh` (the exact perms after approval, the credit) and
  `speculos_bench.sh` all PASS on the Rust builds, with the store located by its symbol and foreign
  stores spliced (10.1); the probe's checks expect the values of 8.3 for the three phrases and the
  refusal case; the four checks the C branch's review found missing are in and pass (12.4);
  `unicorn_app.py --check-ipp` within 1% of the C app's figures, and its start phase passes (the
  guard word; the start code's writes outside the store); `speculos_app_stack.py` within section
  11; `host/bench.py --speculos PORT` rehearsal passes; the PASS counts of each suite against the C
  app's (76, 180, 137, 63) are in the report, with every difference explained.

### RP6. CI, documents, the enforcer run, the C shell's removal, `dist/` (after RP4 and RP5)

- **Owns**: `.github/workflows/**`, `.github/dependabot.yml`; `README.md`; `CHANGELOG.md` (after
  RP0); `scripts/check-enforcer.sh` (rewritten), `scripts/check-engine.sh`, `tests/signer/scan/`
  (the stub's Makefile); the four stale comments of 1.4 in `tests/signer/run.sh` and
  `unit-tests/engine/CMakeLists.txt`; the removal of the C reference (the list of 3.2, with
  `shell/difftest/`) in one commit of its own, in which `unit-tests/tx/tx_cases.py` moves to
  `shell/tests/tx_cases.py` without its C output and `scripts/build.sh` becomes the three lines
  that run `scripts/build-rust.sh` (1.4); `dist/` (rebuilt by `scripts/build-rust.sh`).
- **Contract**: sections 1.4, 13. README for 0.9.0: what the app is (a Rust shell and library around
  a C and assembly engine), what was run and what was not, the derivation and the path in plain
  words with the sentence that both are permanent from the first real key on, section 8.5 in plain
  words, the bound of 7.7 and what it does not bound, **the fault tests said exactly** (all 41
  points of the engine through the test commands of CLA `0xE1`; the points 1, 11, 35, 36, 38, 39
  and 41 also through the screen; the shell's points 101 and 102 through the screen), the "Not
  verified" list with the key-generation fault that gives another key, the flash rollback and the
  SDK's flash writes at start (6.7 row 14), that `scripts/load.sh`'s messages name
  `scripts/build.sh`, which now runs `scripts/build-rust.sh`, that `leanvm-pow/ledger/app` does not
  build since 0.8.0, and that no build is approved for loading. The scheme is named there as in
  this document: lean-sphincs commit 898685d, no link.
- **Acceptance**: every suite of 12.6's "here" column passes on the tree **before** the removal
  commit and again after it (without the differential test, which goes with the C library);
  `cargo audit` on `ledger-app/Cargo.lock`, run in the overlay of IMGR, reports no advisory, or the
  report says which and why it does not apply; `scripts/check-enforcer.sh`: manifest, icons, names
  and flags, readme, changelog and clippy pass, `app_load_params` fails only for the missing
  database record and passes against the copy with our record, and each analysis step shows what it
  analysed; `scripts/check-engine.sh` passes and fails when a file of the engine is given a
  formatting error or a planted analyzer finding (both tried, in a scratch copy); a fresh `git
  clone` of the final tree builds with `scripts/build-rust.sh` and with `scripts/build.sh`;
  `actionlint` and `yamllint` clean on the workflows; `doc/APDU.md`, the handlers and the Python
  client name the same CLA, INS, P1, P2 and status words (a script or a table in the report);
  `scripts/APPROVED-SHA256` is still empty; no tracked file names the scheme by a link, holds a path
  of the build machine or names a product of an AI assistant (greps in the report).

---

## 16. Decisions for the user

Each has a default that the implementation takes if there is no answer. **U1 and U2 are decided by
the user** (their words are below the table). U22 to U25 are new with the Rust design, and U26 to
U30 were added after its critiques: points the text had left open without a row (U26, U27), one
place where the design departs from the letter of the user's words (U28), and two choices the
critics asked to be put to the user (U29, U30). U19 to U21 were added on 2026-12-10, after the checks
of the C shell, and each has the default that was built. The others are not decided, and their
defaults stand.

| # | decision | options | recommended | default |
|---|---|---|---|---|
| U1 | Language | **Decided by the user on 2026-12-11: Rust.** The app is a Rust app on Ledger's Rust boilerplate and SDK | decided. The shape of this design, stated to the user and not contradicted: a Rust shell and library around the existing C and assembly engine, which is not rewritten. Whether Ledger accepts that shape is L1 | Rust, as decided |
| U2 | Seed source and derivation | **Decided by the user.** 2026-12-09: the scheme's 32-byte seed is fed from the recovery phrase ("combine both"), and everything from it is lean-sphincs commit 898685d unchanged. 2026-12-11: the mechanism: SLIP-0010 "ed25519 mode" under the master key string "leanSPHINCS seed"; SK.seed is the child key of the app's path, taken as is (8.3). Ruled out as the intended build: a device random seed kept in app flash | decided. **Its price (8.5)**: the lifetime bound of 287,700 then holds per installation, not per key, and the count shown is this installation's; the string and the path are permanent from the first real key on. Still open: the path (U22), and whether the device's OS honours the string (8.3, L3a). One departure from the letter of "every 32-byte result is valid": a derived key of 32 zero bytes is refused, as the sign of an OS call that did not run (U28) | as decided; the flash-seed build stays buildable and tested (`flash_seed`) only as a test build and as the last resort (U30) |
| U3 | What is signed | (a) the demonstration transaction of 5.1 and a raw m behind the blind-signing setting; (b) a real format (ERC-4337 user operation, EIP-8141 frame transaction, EIP-712) now; (c) as (a) without SIGN_HASH: no blind signing, no setting, two status words fewer | (a) now, (b) as the next step: an audit needs a real protocol | (a) |
| U4 | Held-back part, besides the verification and the commit | (a) the top layer and the 16 FORS secret values: 1,093 more perms expected after approval (0.19 s), up to 2,176; (b) the top layer only, as first agreed: keeps the promise for 0.36% of a key's signatures; (c) the top layer and the randomizer R, which the walk run again produces after approval: 258 perms expected (0.05 s); (d) as (c) and the FORS secret values too: 2,734 perms expected after approval (0.48 s) | (c): every signature is covered, and the same 258 perms close the walk gap. What (c) leaves in RAM before approval is in 6.4: the 16 FORS secret values of the unapproved message; (d) removes them for 0.19 s more | (c) |
| U5 | Computing before approval | (a) yes, bounded: at most two signing operations compute before approval between two released signatures (7.7); (b) only after approval (the build `no_precompute`): 23.7 to 26.8 s of progress after every approval; (c) as (a), but the first slice only after the first button press on the review: a host alone then gets no run | (a), and ask Ledger (L4). What a host gains under (a): the device computes with the secret key on the host's message before anyone has agreed, once per review the user ends, at most twice in a row | (a) |
| U6 | Device locked during an operation | (a) pause and keep everything in RAM; (b) wipe the engine's secrets, keep the request, compute again after the unlock (7.4); (c) end the operation with an error | (b): nothing derived from the recovery phrase stays in RAM while locked; the cost is up to 27 s after an approval that follows a lock. (a) only if Ledger says it is acceptable (L6) | (b) |
| U7 | Name, version and repository | (a) keep "leanSPHINCS final", version 0.9.0 for the Rust app, `dist/` names and this repository; (b) a new name and a repository with only this app (the user's `scripts/load.sh` then needs the user's edit) | (a) now; (b) before a submission | (a) |
| U8 | What the device shows as "address" | (a) the 36-byte public key; (b) a hash of it; (c) an account address given by the wallet (not verifiable by the device) | (a) | (a) |
| U9 | Counter visible to the host (GET_KEY_INFO) and on the Info page | (a) yes; (b) on the device only | (a): a wallet can warn before the lifetime. It is this installation's count (8.5) | (a) |
| U10 | Manifest metadata, and the developer's name on the Info page | author and contact e-mail | the user's | **no `[metadata]` table** (a placeholder stops Ledger's tools, 2.5); the Info page says "leanSPHINCS PoC"; RP6's README lists both as open |
| U11 | Licence | an open-source licence for the app, and the status of files inherited from the upstream benchmark | the user's | no licence file is added; R72 stays open |
| U12 | TEST build | (a) keeps the PoC's commands bit for bit under CLA `0xE1`, with self-approved signatures, for vectors, faults and timing; 0.7.0's numbering under CLA `0xE0` is given up, and every script of this repository moves with it; (b) no headless signing at all | (a): the device timing session and the emulator suites need it; such keys are refused by every other build | (a) |
| U13 | The two gaps 0.7.0 documents | (a) close both as designed: the counter record of 0 (one page write and 3 perms at key generation) and the walk run twice (258 perms expected a signature, after approval); (b) for the walk, only derive R0 again and add the misses (2 perms): a wrong base, step or SK.prf is refused, but a landing missed by one disturbed digest is still released, valid, under a later randomizer; (c) leave them as in 0.7.0 | (a) | (a) |
| U14 | One-time keys in slices | (a) whole: 551 perms, slices of 97 to 98 ms in the tree phases, nothing carried; (b) cut by chains: slices as short as wanted, 552 more bytes of state with a second secret SHAKE256 state | (a); (b) if the device proves slower than the model | (a) |
| U15 | The store of 0.7.0 | (a) a clean break: header format version 4, older headers are no key and are zeroed, the counter and tags of a key made again from the same seed are kept; (b) keep version 3 and load 0.7.0 keys: an unused key and a key with an erased ring cannot be told apart | (a) | (a) |
| U16 | Review slice | (a) 500 perms: 88 to 98 ms a slice, 25.7 s of review for the whole precomputation (28.9 s at a first use); (b) 285 perms: 50 ms runs but still 97 ms for a one-time key, 38.0 s (41.2 s); (c) 550: every slice near 98 ms, 24.4 s (27.6 s), no margin | (a), to be set after the first device session | (a) |
| U17 | Ledger's agent instructions as a git submodule (R73) | (a) not added; (b) added as the Rust boilerplate has it | (a) now: it only matters for a submission, and a submodule is one more thing a public repository pulls | (a) |
| U18 | A key whose counter is lost after it has signed (8.2) | (a) refused for good; (b) the user may give a counter floor on the device (a wallet proposes it), and the key signs on from there | (a): fails closed. With the seed from the recovery phrase (U2) it leaves the recovery phrase without a usable key until an account index (U23) or (b) exists | (a) |
| U19 | The memo of a transaction on the screen (5.1, 9.5) | (a) as built: spaces only between two characters, the device cuts lines of at most 11 characters, never at a space, so that the lines are the memo byte for byte; words are cut where a line is full, and a memo with 13 bytes that alternate a character and a space is refused; (b) lines broken at spaces, as a reader expects, and memos with a word over 11 bytes refused: a line break is then always one space; (c) a memo of one line only (11 bytes); (d) no memo in this demonstration format | (a): it refuses the fewest memos among the choices under which two memos never look the same | (a) |
| U20 | The check of a signing request before its review (7.7) | (a) as built: the signature's begin, which runs 2 perms with the secret key, the second on the host's m, once for every review shown, in every build; (b) a check that does not take m (the key state, the count in RAM against the lifetime, the seed against P: 1 perm), and the begin only after the approval: "nothing with the host's message before approval" then holds to the letter in the build `no_precompute` and under a used-up credit, at the price of a second place that knows the engine's refusals | (a) while precomputation is the default (U5 a): the two perms are little beside it. (b) if U5 becomes (b) | (a) |
| U21 | The time on the consent of a new key (9.4) | (a) as built: not shown ("Takes about 2 minutes." is a character wider than a line of the Nano S Plus, and the consent is already two pages); (b) a third page for it; (c) a shorter wording on the second page | (a) or (c) | (a) |
| U22 | The derivation path (8.3) | (A) m/44'/60'/a'/0'/0'; (B) m/19539'/60'/a'; (C) m/19539'/60'/s'/a', s = 345915949 computed from the scheme revision and the parameter set; (C') as C with a small registered number in place of s; (D) m/1280525907'/s'/a' | (C): a subtree of the app's own, Ethereum named, and another parameter set derives another seed, which the hash that U2 removed used to give. That holds by construction for the path the app asks for (the compiler computes s from the engine's header) and by a check that fails closed for the engine's frame and for the declared prefix (8.3). To confirm with Ledger (L3d) **before the first real key: the path is permanent from then on** | (C), with the account a = 0 |
| U23 | The keys of the tree and the key slot (8.3) | (a) one slot, bound to the build's path, account 0; no command carries a path; (b) one slot, the account chosen by the host in GENERATE_KEY and recorded in the app's NVM before key generation starts: changing the account makes the key again (about 100 s) and restarts the count of the key it replaces; (c) two or three slots of 88 KB each (the flash allows it by the estimate of 11) | (a) now; (b) when a wallet needs a second account. (b) makes the per-installation count of 8.5 worse: each change of account restarts a count | (a) |
| U24 | The C shell after the Rust app has passed (1.4) | (a) removed from the tree in one commit; the history keeps it at `d931aef`; (b) kept in the tree under `reference/`, outside every build, with its tests | (a): a public app repository with two shells invites the wrong one to be read, built or reviewed. The engine, which is the C that matters, stays | (a) |
| U25 | A key on an OS that ignores the master key string (8.3) | (a) refused: GENERATE_KEY answers `0xB00C` when the OS gives the same key with and without the string; (b) allowed, relying on the probe of the device session alone | (a): one more derivation at key generation, and a key is then never made under the standard string's root, on any firmware. It does not see an OS that alters the string in another way: that the 16 bytes are used whole is shown only by comparing a key with the host's, on a device with a throwaway phrase (7.3, items 2 and 8) | (a) |
| U26 | A fault during key generation that makes another key (8.5) | (a) as now: not detected; the README says so, and a wallet can compare the public key with the one the same phrase gives elsewhere; (b) P and the root computed again from the seed before the READY header (9 perms): sees a fault that lasts to the end, not one in a page of leaves already written; (c) the kept subtree computed twice (568,000 perms more: a key generation of about 200 s) | (b) at the next change of the engine: it is cheap and it is the engine's to do, and the engine is not changed in this round. (c) only if a key that is wrong without a sign is judged worse than twice the time | (a) |
| U27 | A header of another build mode that holds a seed, found by the build that stores none (10.3) | (a) left in place until the second header write of the next key generation, as built; (b) every header slot that is not a valid header of the build's own mode and whose seed field is not zero is zeroed at start (one page write) | (b) at the next change of the engine. On a device a load erases the store, so the case is an emulator's [inference] | (a) |
| U28 | A derived key of 32 zero bytes (8.3) | (a) refused, `0xB00C`: it is what a call that returned success without writing, or was skipped by a fault, leaves in the zeroed buffer; an honest derivation gives it with probability 2^-256; (b) taken as is, to the letter of SLIP-0010 and of "every 32-byte result is valid" | (a): the only value refused, for a reason that is about the call and not about the key; no vector changes | (a) |
| U29 | When the key state is looked at again in the build that derives its seed (7.7, 8.4) | (a) at every command that depends on it, as the C shell does: a host can make the device derive SK.seed and run one permutation on it as often as it sends GET_KEY_INFO, GET_PUBLIC_KEY or GENERATE_KEY, without the user; (b) at start, after a key generation, when the state is 5, and at the first such command after the app has seen the device locked: one per unlock, and it relies on the app seeing every lock | (b) once the device session has shown that the app's loop sees the lock (7.3, item 7); until then (a), whose failure costs nothing but that repetition, while a lock that (b) missed would let GET_PUBLIC_KEY give out the stored key of another passphrase | (a) |
| U30 | The flash-seed build in the Rust app (3.3, 8.3) | (a) kept: a cargo feature and a metadata variant, the generator's branch of `with_new_seed`, GENERATE_KEY with P1 = 1, the consent "destroy and replace", one local functional test; it is the last resort if the device's OS does not take the string; (b) dropped from the Rust app: the TEST build covers a stored seed, and a build with a random seed can be made again from the history if it is ever wanted | (a) until the probe has answered on a device; then (b), unless the answer is no. It is not the build the user decided for, and it is the largest part of this design that neither decision needs | (a) |

**U1, decided on 2026-12-11.** The user's words: "OK let's go with rust it is now mandatory for new
projects." What it means: the app is a Rust app on Ledger's Rust boilerplate and Rust SDK. The
working assumption, stated to the user and not contradicted, is the shape of this design: a Rust
shell and a Rust transaction library around the existing C and assembly signing engine, called
through FFI; the engine is not rewritten. The C shell, the C transaction library and their tests are
the reference the Rust app must match, and leave the tree when it has (1.4, U24).

**U2, decided in two steps.** On 2026-12-09, in the user's words and in their order: "The seed should
be derived exactly as the lean-sphincs", then, correcting a first reading of that sentence as "no
derivation from the recovery phrase": "No no it should feed the scheme 32 byte random seed in the
BIP39 setup we want to combine both". On 2026-12-11, the mechanism: "for the leanSPHINCS derivation
let's do root = HMAC-SHA512("leanSPHINCS seed", seed) for the tree of keys and we use the ed25519
mode in "ed25519 mode" (no ed25519 involved here it's just a naming convention): child = hash output,
taken as is. It is pure hashing, hardened steps only, and every 32-byte result is valid. The regular
mode is "secp256k1 mode": child = (hash output + parent key) mod the curve order, with a retry rule
for the rare invalid result. It carries elliptic-curve bookkeeping even when every step is hardened.
As described in the SLIP-10 standard". What it means:

- **Combine both.** The scheme's one 32-byte seed, SK.seed, which the scheme takes as a random seed,
  is fed from the device's BIP39 setup: it is derived from the recovery phrase (stage 1), not drawn
  from the random generator and kept in flash. The key can therefore be made again from the recovery
  phrase.
- **Stage 1 is SLIP-0010 in "ed25519 mode" with the master key string "leanSPHINCS seed"** (8.3):
  the root is HMAC-SHA512 of the device's BIP39 seed under that string; every step is hardened; a
  child key is the hash output taken as is; SK.seed is the key of the app's path, taken as is. The
  earlier mechanism of this document (the SLIP-21 node of a label, then a Keccak-256 that bound the
  scheme revision and the parameter set) is dropped, both parts.
- **From SK.seed on, exactly lean-sphincs commit 898685d** (stage 2): nothing changed or added inside
  the scheme. Given the same 32 bytes the app and `tests/signer/ref.py` agree byte for byte; the test
  of 12.3 "the seed from a recovery phrase, end to end" checks it for the seed stage 1 produces.
- **What it rules out**: the flash-seed build as the intended build. It stays for tests and as a
  last resort.
- **What the user did not decide, and this design proposes with a default**: the path, that is,
  which hardened indices (U22: the default is m/19539'/60'/345915949'/0', whose third index names
  the scheme revision and the parameter set, so that another parameter set derives another seed now
  that the hash is gone); how many keys of the tree the app holds and who chooses the account (U23);
  whether a key may be made on an OS that ignores the string (U25: no).
- **What only a device and Ledger can settle**: whether the OS of the Nano S Plus honours a master
  key string of the app's own (the probe of 4.5, at the start of the first device session), and
  whether Ledger registers the prefix (L3). Both come before the first real key: from then on the
  string and the path are permanent.

---

## Appendix. Critiques not adopted

N6 holds two rounds of critiques: three of the C design (2026-12-09), which this first part is about,
and three of the Rust revision (2026-12-11), which the last part of this appendix is about. Of the
first round all four blocking findings were adopted (see the head of this document). These
non-blocking points of it were not taken, or were taken in another form:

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
| Separate decisions for the derivation's label and for giving up the old CLA `0xE0` numbering (completeness, 19) | Folded into U2 and U12, where they belong; the lost counter got its own decision (U18). The label went with the mechanism it belonged to (2026-12-11) |
| Re-measure the template set-up cost (completeness, 20.1) | Marked as an estimate carried from 0.5.0 (6.3); WP1's `costs.py` does not depend on it |

**Checks of the seed decision of 2026-12-09.** Two checkers reviewed the edit that recorded "combine
both" and recomputed the derivation of that day. Their points concerned the mechanism that the
decision of 2026-12-11 replaced, and went with it. What carried over is in the text: one name for
each byte string of 8.3 (S, k, c, SK.seed), the vectors written out, NFKD, a restore stated as not
detected (8.5), the published vectors and a case with a passphrase in the tests (12.3), and "about
100 s" (the model's figure, 8.1) beside "about 2 minutes" (what a screen would say, rounded up so
that a user is not told less time than it may take).

**The two tables below are the record of the C work (2026-12-10).** Their section numbers are those of
the C design; where a section was rewritten on 2026-12-11 the row is history, and WP0 to WP6 are the
C work packages (15.1).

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
| 4.2, 8.3, 12.2 | a derived key of 32 zero bytes is refused, `0xB00C` (code) | a call that returned success without writing gave the key of a public seed (two checks) |
| 8.4, 12.2 | the state from the store stands only on the seed check's `LSF_OK`; any answer but that and `LSF_ERR_SEED` is state 5 (code) | every answer but `LSF_ERR_SEED` was taken for "this seed's key" |
| 4.1, 8.4, 9.7, 12.2, L3f | `key_state_get()` refreshes the key state at every command that depends on it, in the build that derives its seed (code); the home text can lag | a seed that changes at an unlock would have let GET_PUBLIC_KEY give out the stored key of another passphrase (inferred by a check, not run: no lock under Speculos) |
| 4.4 rule 2, 7.1 | an APDU that does not parse and a packet of another type wipe a reception (code); the OS's `0xB0` commands do not | rule 2 was applied by the dispatcher only (two checks) |
| 4.4 rule 5, 4.5 | the test commands KEYGEN, SIGN (P1 = 0) and RESET wipe a released signature before their own checks (code) | they wiped only when accepted |
| 3.4, 4.5, 15 WP3 | the load parameters cannot be changed from a command line; the build script reads them back from each ELF and fails when it cannot read the symbols (code) | a make command line gave a TEST build the real key's declaration; the symbol checks passed when `llvm-nm` failed |
| 12.2, 12.5 | the reception's state checked byte by byte after each error; the reception's fuzz target sends chunks of another INS (code, tests only) | a reception that did not wipe its buffer passed every test; a branch the fuzzer never took |
| 7.7, U20 | 2 perms with the secret key, the second on the host's m, run before every review, in every build; `LSF_PRECOMPUTE=0` is no longer called the reading "that leaves no room for doubt" | the text said "nothing is computed before approval" and the begin ran all the same (as designed) |
| 7.5, 4.4 rule 4, 12.3, L14 | the lost reply reproduced on the shell: the packet is dropped before the app and is not executed; how a test must race the last slice | a check ran it (3 of 6 and 5 of 10 tries) |
| 9.5, 12.3, L17 | the SDK's wording seen under Speculos: "Reject transaction" after the blind-signing warning of a message, the shortened title, "Address" | not the app's code; the snapshots must expect it |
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
| 15 WP3 | "no function or object symbol with u2f" in the C default build | two file entries of empty SDK objects remained |

**Changes made for the decisions of 2026-12-11 (Rust; the SLIP-0010 derivation).** Four engineers
explored the ground the same day (N8 to N11), and the architect ran a spike on top of their work
(section 0). One line for each thing that changed; what is not listed was kept.

| where | what the text now says | why |
|---|---|---|
| head, 1 | the app is a Rust shell and library around the unchanged C and assembly engine; feasibility as run under the emulator; version 0.9.0; the C app 0.8.0 is the reference, in place, until the Rust app has passed | U1 |
| 2 | the Rust boilerplate and SDK 1.48.3; the API level comes from the C SDK checkout (`LEDGER_SDK_PATH`, a tagged clone of v26.6.4); the image by digest, the nightly, `Cargo.lock`; our own pinned build, because Ledger's CI builds at API level 27 with the newest crate | N8 |
| 3 | two crates (the app crate in `ledger-app/`, the library crate `shell/`); the engine compiled in place by `build.rs` with the C app's flags; the shim; cargo features and metadata variants for the builds; what stays impossible | N10, N11, the spike |
| 4.5, 4.6 | the probe redefined; the ten differences a host can see; no command takes a path | U2; the Rust SDK answers malformed APDUs, serves `B0 01` in flight and filters packets itself |
| 6.7, 6.11 | the FFI contract: `G_dev` a C global of the shim; the store functions in Rust; no panic at the boundary; the app's own panic handler and try context; the seed never a travelling value; the scrub's assumption | N10, N11; the spike ran the shim, the guard and the C global |
| 7.1, 7.2, 7.5 | the loop on `Comm::next_event()`, the raw NBGL calls, the pending answer kept by dropping the `Command`; the `op` module as safe Rust over traits; no "unexpected packet"; U2F declared by the SDK | N11's experiment (107 checks) and its control (the SDK's wrapper runs no slice) |
| 8.3 | SLIP-0010 "ed25519 mode" under "leanSPHINCS seed"; the OS call through the shim; the path and its alternatives; the index s in place of the hash; what TEST builds derive; a key only on an OS that honours the string; new vectors | U2; N9; the spike |
| 8.2, 8.4, 8.5 | "the build that derives its seed" for "the SLIP-21 build"; the account index of the path for "the key index" | U2 |
| 9 | every screen through the raw use cases, the same calls and texts as the C app; the home screen too, for the settings record and the wipe at Quit | N11; the spike ran the raw home screen |
| 10.1 | the NVM object in Rust under the symbol `N_lsf_nvm`; its offset in an emulator image is read from the ELF; a foreign image is never loaded whole; the header records nothing about the path | N10; the spike |
| 11 | budgets as measured on the two Rust builds; a heap of 2,048 bytes that the app does not use; limits | N11; the spike |
| 12 | the engine's suites unchanged; `cargo test` and `cargo fuzz` for the library crate, with the C tests ported one for one and a differential test; cmocka for the shim; what the kept Python suites need | N10 |
| 13, 14 | Ledger's workflows for a Rust app; our pinned job; the engine's own checks; CodeQL out; the Rust requirement met; AIR's rules; L1, L3, L12, L15 restated, L19, L20 new | N8 |
| 15, 16 | RP0 to RP6; what each C package became; U1 and U2 decided; U22 to U25 | |

Withdrawn with the earlier mechanism, and no longer in this document: the SLIP-21 labels and their
prefix rule, the 114-byte input of the Keccak-256 step and its vectors, the candidates A to D for
"how the 32 bytes leave the OS", the 16- and 17-word path buffers, the C build's Makefile settings,
its `override` rule and its `glyphs` line, the U2F switch of the C SDK, `rx_kind()` and the
unexpected packet. They are in the history of this file at `d931aef`.

### The critiques of the Rust revision (2026-12-11)

Three critics read the revision above: one on the security of what the two decisions changed, one
on whether the design matches Ledger's Rust SDK, tools and rules, one on completeness and on whether
the work packages can be built from it. Their texts are in N6, word for word. Each gave one blocking
finding. **Each was checked against the sources before anything was changed, each held, and each is
adopted**:

| blocking finding | how it was checked | what changed |
|---|---|---|
| Key separation between parameter sets was by convention: s was a literal of the library crate, pinned against that crate's own copies of the parameters (security) | read: the engine's parameters are macros of `lsf.h` and its frame a constant of `lsf.c`; the C shell built its binding from both (`ledger-app/src/platform/seed.c:19-31, 45-56` at `d931aef`); the first Rust text put the pin where neither is visible. Run: bindgen gives the macros as constants; a `const fn` computes s from them; a copy with `LSF_T` 330 in the engine fails the build, and each later line of defence refuses in its turn (section 0) | 8.3 "how the app gets s" (the compiler computes s from the engine's header; the frame compared at start; the pins; the declared prefix checked in the ELF; the host's model computes s too), 2.4 check 2, 3.4, 3.5, 6.11, 12.2, 12.3, RP0's acceptance, U22's wording |
| Ledger's scan and Ledger's build could not build the app: `build.rs` found the C SDK only through `LEDGER_SDK_PATH` (SDK and compliance) | read: the spike's build script; the sys crate's fallback (`build.rs:250-258`); the scan's command (`WF scripts/check_all.sh`); the image's environment, which has `NANOSP_SDK` only. Run: the scan without the variable, rc 101; with the fallback, rc 0; the build at API level 27 runs (section 0) | 3.4 (the SDK resolved as the sys crate does), 2.1, 2.2, 12.6, 13.1, 13.2, RP0's and RP3's acceptance |
| RP1 could not be built as written: its files needed `Req` and `Step`, the key state, the operation's state and a fake engine, all of later or parallel packages; no package owned `handlers/mod.rs` (completeness) | read in this document: the six places the critic names | 15.2 rewritten: a skeleton of the library crate first, with every shared type in `platform.rs` and every module declared; `apdu.rs` decodes (RP1, pure) and `Op::command` dispatches (RP2); the handlers that need state moved to RP2; each package its own fakes; 4.4 and 7.2 say which function does what |

**Non-blocking points: taken, with where.** The stack protector's guard word, 0 in a Rust app
(6.11 `lsf_guard_seed`, 2.4, 12.4, L21); what `check_new` and the probe establish, said narrowly
(8.3, U25), the TEST string of 16 bytes (4.5, 8.3, the table), the default build on a throwaway
phrase in the device session (7.3); the refusal of a zero key as a departure for the user to confirm
(8.3, U2, U28); the choice word's rule given an owner and a test (7.2, 9, `choice.rs`, RP2, RP3); the
wipe of the whole stack at the app's exits (6.11, 6.7); the SDK's flash writes at start (6.7 row 14,
10.1, 10.4, L22); the three claims narrowed to what ran (the head, 6.11, 7.5); the probe's symbol in
the forbidden list, a test of the device binary for the comparison of m with its complement, more
lints and a list of who can reach a panic (2.4, 3.4, 4.5, 7.2, 12.4); `cargo audit` in a workflow and
in RP6 (12.6, 13.1, 13.3); the differential test as a crate of its own (3.1, 12.5); "under Speculos"
where only the emulator was seen, and the refusal on a device as a question and a probe case (4.5,
7.3, 8.3, L3h); the path and the key handed to the OS from RAM (8.3); the trailing newline of the
ELF sections and the `.sha256` file (2.4); the loop's `match` without `_`, the `# Panics` rule, the
reason why the test set is a feature, warnings as errors (7.1, 3.4, 14.2); the flash destination
through `get_mut` (6.11, 10.1); the shim's tests with fakes of their own, `speculos_sched` "kept"
(12.2, 12.4); `cargo-fuzz` installed by RP1 (12.5); the plain version requirement (2.2, 3.4); RP0's
commands and its own copy of the Unicorn harness (15.2); the two edits before RP6 made explicit
exceptions, and a separate budget script (1.4, 2.4, 15.2); the C names of 5.1, 6.5, 9 and U10; the
stale wording in the tests' comments and `leanvm-pow` (1.4, RP6); a store of the C app 0.8.0 (10.3,
12.4); which consents ask `check_new` (8.2, 12.2); the open points as decisions (U26 to U28); the
notice on the 0.8.0 builds of `dist/` and a `scripts/build.sh` that still works (1.4); the shim's
unit tests reduced to what an emulator cannot see (12.2); `speculos_bench.sh` in RP5 and
`shell/Cargo.toml` written out (15.2, 3.4).

**Not taken, or taken in another form:**

| point (critic) | what was done instead, and why |
|---|---|
| Look at the key state only at start and after a lock was seen, or limit its rate (security, 5, first fix) | Not the default; the critic's second fix was taken: 7.7, 8.4 and L4 now state that a host can repeat the derivation and one permutation on the seed without limit. The first fix rests on the app's loop seeing every lock, which no emulator shows and the device session has not yet shown; where it failed, GET_PUBLIC_KEY would give a host the stored key of another passphrase, which an earlier review asked to be kept from it. It is decision U29, recommended once the device session has shown the lock is seen; it is one line of `keystate.rs` |
| A third probe derivation, under the real master key string at the TEST path (security, 2, alternative) | Not taken. The TEST string now has the real one's length, which answers "does the OS treat a 16-byte string of ours as given"; the real string itself is tested by the default build on a throwaway phrase (7.3, item 8). A TEST build, which signs without a screen and takes host seeds, holds no code that passes the real string |
| Scratch-only commands for a refused path and a deliberate throw, behind a cargo feature that no build selects (completeness, 1) | Taken without the feature: RP0 runs the two checks on a scratch copy, with the two commands as a patch kept in its report (15.2). A feature that puts a host-chosen derivation path and a throwing syscall in the tree is one `--features` away from a binary. The refusal that a device session needs is in the probe (P1 = 1), at a fixed path |
| Test utilities under `#[cfg(test)]`, as the audit list words it (SDK and compliance, 7, part) | Kept as a cargo feature, and 14.2 says why: the test command set must exist in a device binary, the TEST build, which is another app; `#[cfg(test)]` code exists in no device binary at all |
| Drop the flash-seed build from the Rust app (completeness, 10a) | Not dropped by the architect: this design was asked to cover that build, and the record of 2026-12-09 lets it stay as a fallback and for tests. It is put to the user as U30, with the recommendation to drop it once the probe has answered on a device |
| "another recovery phrase or an older app version" on the home screen for a 0.8.0 store (completeness, 6, optional) | Not taken: the texts are the C app's, character for character, so that its snapshots stay the reference; no device holds a 0.8.0 store (10.3) |
| A decision row for `leanvm-pow` (completeness, 5 and 8c, alternative) | No row: RP6 states in the README and the changelog that it does not build since 0.8.0 (1.4). It is outside this app and nothing here decides its future |

**Changes made after the critiques of the Rust revision (2026-12-11).** One line for each thing that
changed. What changes the mechanism and could be run on a copy of the spike was run before it was
written down (section 0, [rev ran]); what could not, because it needs code that does not exist yet
(the choice callbacks, the comparison of m in the device binary, the list of who can reach a panic),
says so where it stands and is in RP3's acceptance.

| where | what the text now says | why |
|---|---|---|
| head, 0 | what was not yet run in Rust; the three blocking findings; the runs of the revision | the critics: claims beyond what ran |
| 1.4, 15.2 | the two exceptions to "the reference is not touched"; the notice on the 0.8.0 builds; `scripts/build.sh` kept as a name; the stale comments; `leanvm-pow` | the document contradicted itself; `scripts/load.sh` names that script and is never edited |
| 2.2, 3.4 | `ledger_device_sdk = "1.48.3"`, pinned by the lock file and `--locked` | Ledger's build updates the crate; dependabot edits one file |
| 2.4 | seven checks: the newline of the sections; the path read from the ELF against `LSF_PATH` and against s computed in the script; the probe's symbol; the guard word's call; no `-w`; who can reach a panic; the `.sha256` file | each found by a critic or by a run of the revision |
| 3.1, 3.2, 12.5 | `shell/difftest/`, a crate of its own; `choice.rs`; `seed.rs` as functions; `clippy.toml`; `elf-budget-rust.py`, `panic-allow.txt` | a build script of the library crate would run in the device build |
| 3.4 | `build.rs` finds the C SDK as the sys crate does; `warnings(true)` and `-Werror` for the engine and the shim; eleven lints and a list of methods; `shell/Cargo.toml` written out | blocking; the experiments' `-w`; panics that have no lint |
| 4.4, 7.2 | `apdu::pre` and `apdu::decode` are pure, `Op::command` is the dispatch; every shared type in `platform.rs` | blocking: the packages' boundaries |
| 4.5, 4.6, 8.3 | the TEST string "leanSPHINCS test" (16 bytes); the probe's P1 = 1; the FAULT build's points 101 and 102; the TEST row of the table recomputed, with the probe's hashes | a probe that could fail for its string's length; a refusal on a device; the one comparison the engine cannot make |
| 5.1, 6.5, 9, U10 | the Rust form of the parser's contract; Rust names; the statics of `ui.rs` | C names in the contract of a Rust package |
| 6.7, 10.1, 10.4, L22 | row 14: the Rust SDK's flash writes at start, and the app that never starts again after a cut inside them | not in the power-cut table; the C app wrote no flash at start |
| 6.11, 6.7 rows 12 and 13, L21 | `lsf_guard_seed`: the guard word filled by the shim; `lsf_wipe_all`: the engine's state and the whole stack below at every exit of the app; the flash destination through `get_mut`; the `# Panics` rule | the canary compared against 0; 3 KB of scrub did not reach the engine's deepest frames; a write through a pointer made from a shared reference |
| 7.1 | `lsf_guard_seed()` first; the event `match` without `_` | as above; Ledger's rule |
| 7.2, 9, 12.2 | `choice::record` and the flag `ARMED`; m read through `black_box` and tested in the device binary | rules with no owner that could implement and test them |
| 7.3 | the device session: the refusal, whether the loop sees the lock, the default build on a throwaway phrase | the probe tests the TEST string and path only |
| 7.5 | which five kinds of APDU were sent when | a claim beyond what the note ran |
| 7.7, 8.4, L4, U29 | the key state's refresh is not bounded by the credit | stated plainly; the alternative is a decision |
| 8.2, 12.2 | `check_new` before the consent of "new" and of "replace stored" | both take a new seed |
| 8.3 | s computed by the compiler from the engine's header; the frame compared at start; the pins; what is by construction and what by check; the shim copies the path and the key to RAM; refusals "under Speculos"; what `check_new` does not see; the zero key as a departure | blocking; the critics' non-blocking points on 8.3 |
| 10.3, 12.4 | a store of the C app 0.8.0: key state 3, replaced through "replace stored"; a `'T'` store loads | defined and never written |
| 12.2, 12.4, 12.6, 13 | the shim's tests reduced, with fakes of their own; the Unicorn harness's start phase; `cargo audit`; the lint with and without `LEDGER_SDK_PATH` | the fakes left with the C shell; a required check that no workflow ran |
| 14.2, 14.3 | the rules on `# Panics`, `_ =>`, test utilities, warnings; L3h, L3i, L21, L22 | Ledger's rules the design had not addressed |
| 15.2 | the skeleton first; the packages' files, contracts and acceptance | blocking |
| 16 | U26 to U30; U2, U22 and U25 reworded | open points without a row; guarantees said as they hold |
