# leanSPHINCS on a Ledger Nano S Plus

> **This branch is work towards app 0.8.0** (`doc/DESIGN.md`, `CHANGELOG.md`). The signing engine in
> `ledger-app/src/crypto` already has the interface of `doc/DESIGN.md` 6.2 (signing in slices, the approval);
> the shell of 0.8.0 has replaced `ledger-app/src/main.c` and the app builds again (`scripts/build.sh`, with
> `LSF_OUT_DIR` for a scratch directory). `dist/` and the rest of this README describe app 0.7.0.
>
> **Until 0.8.0 is released, build only with `LSF_OUT_DIR=<dir> scripts/build.sh`.** A plain
> `scripts/build.sh`, as in the command list of "Build, check, load" below, now writes builds of 0.8.0, which
> nobody has approved, over the 0.7.0 files of `dist/`. The suites of `tests/emu/` still speak the commands of
> 0.7.0 and do not drive 0.8.0 yet. One thing below is no longer true of 0.8.0: its default build derives the
> key from the device's recovery phrase (0.7.0: "no derivation from the recovery phrase"); the key comes back
> with the phrase, its signature count does not (`doc/DESIGN.md` 8.5, `doc/APDU.md` 1.5 and 1.6).

A hardware-wallet signer for **leanSPHINCS**, a post-quantum, hash-based signature for Ethereum:
SPHINCS+ (the FIPS 205 layout) with every hash Keccak-256, WOTS+C and FORS one-time keys and 18-byte
hashes, on a Ledger Nano S Plus. This app implements the scheme of **lean-sphincs commit
`898685d6bc61ae81c58ebc292aaf3f18c593302a`** (called 898685d below), for its **"standard users"
profile**: a hypertree of three layers of heights 18, 5 and 5 (h = 28) over FORS of 16 trees of
height 10, of which the signer keeps the first 2^10 leaves of the top tree. The definition followed
is that commit's Python implementation `evm/sphincs.py`, which follows its Lean specification
`formal/Scheme/Spec.lean` definition by definition; it is copied verbatim as `tests/signer/ref.py`
and is the oracle of every test here. lean-sphincs proves this profile in Lean 4 at 143 bits for at
most 287,700 signatures per key, which is the app's lifetime limit (that proof is not checked here).

**Status: not yet run on a device; the builds are not approved for loading.** Everything below is
checked under emulation (native, Speculos, Unicorn, qemu) against the reference; the device times are
modelled from the permutation rate measured with the earlier PoC. The **fault countermeasures** of
app 0.5.0 (below) are all kept: they cost about 10 s a signature.

Also in this repository:

- [`legacy-p99r/`](legacy-p99r/README.md): the device-measured proof of concept at an earlier
  parameter set (P99r: one tree of height 24, 4,420-byte signatures), kept as history: 5,957 Keccak
  permutations per second while signing on a real Nano S Plus, key generation 90.8 s, 11.3 s a signature.
- [`BENCHMARK.md`](BENCHMARK.md): the upstream README. This repository is a fork of
  [TomWambsgans/hardware-wallet-benchmark](https://github.com/TomWambsgans/hardware-wallet-benchmark).

| | lean-sphincs commit 898685d, standard users' profile |
|---|---|
| structure | FORS under a 3-layer hypertree, heights 18, 5, 5 (top first), h = 28 |
| hash | Th = Keccak-256(P ‖ ADRS ‖ x) truncated to n = 18 bytes; ADRS is FIPS 205's 22-byte compressed address; secrets are SHAKE256(P ‖ ADRS ‖ SK.seed), **one call** for the 36 chain starts of a one-time key, one for the 1,024 leaf secrets of a FORS tree, one for the 8 surrogates |
| FORS / WOTS+C | 16 trees of height 10 / 36 chains of 16 (4-bit digits), target sum 340, 4-byte counter |
| sizes | signature 5,646 B, public key 36 B (P ‖ root), message 36 B |
| signer profile | keeps the first 2^10 leaves of the top tree (8 surrogate levels above; the profile is hashed into P, so it is part of the key), rebuilds the two lower trees and the FORS trees per signature; the randomizer walk R0, R0 + 1, ... lands in the kept subtree after 256 attempts expected; lifetime limit 287,700 signatures, **proved** by lean-sphincs for this profile |

App 0.7.0, in `ledger-app/` (the P99r app is in `legacy-p99r/ledger-app/`, its builds in `legacy-p99r/dist/`).
**The builds in `dist/` are NOT approved for loading**: `scripts/APPROVED-SHA256` is
empty on purpose, so `scripts/load.sh` refuses them until the user has reviewed them.

## What changed from app 0.6.0

App 0.6.0 implemented lean-sphincs commit 3219d4a with the top height changed to 16 (layers
16 + 6 + 6, FORS 18 × 9). App 0.7.0 follows the newer scheme, commit 898685d, exactly:

| | 0.6.0 | 0.7.0 |
|---|---|---|
| layers (top first), FORS | 16, 6, 6; 18 trees of height 9 | 18, 5, 5; 16 trees of height 10 |
| kept top leaves, surrogates | 2^9, 7 | 2^10, 8 |
| address | 32 bytes | 22 bytes (FIPS 205's compressed form) |
| secrets | SHAKE256, 7 per call | one SHAKE256 call per one-time key, per FORS tree, for the surrogates, read over several blocks |
| key derivation | from the seed | from the seed **and the profile** (b = 10): the same seed gives another key than under 0.6.0 |
| randomizer | R0 + i × step, little-endian | R0 + i, big-endian |
| digest | the index first, then the FORS indices | the 16 FORS indices first (20 bytes), then the index |
| message framing | 0x00, 0x0B, "leanSPHINCS" | 0x00, 0x28, the 40-byte context that names the parameter set |
| signature | 5,718 bytes | 5,646 bytes (24 APDUs to read, as before) |
| lifetime limit | 427,315, an estimate | **287,700, proved** by lean-sphincs for this profile |
| key generation | 284,507 permutations, about 50 s | **568,022, about 98 s** (twice the kept leaves) |
| a signature, every countermeasure | 157,504 expected, about 28 s | **134,807 expected, about 24 s** |
| the first signature under a top leaf | 192,898, about 34 s | **152,473, about 27 s** |
| the same signature without the countermeasures | 97,205 | 77,054 |
| store | 52,736 bytes, header format version 2 | **88,064 bytes, header format version 3** (a store of 0.5.0 or 0.6.0 has no key) |
| EVM verifier | generated here from 3219d4a's generator with one line changed | **lean-sphincs' own verifier at 898685d, unchanged** |

Besides the scheme:

- **A defect of 0.5.0 and 0.6.0 is fixed**: a damaged READY header followed by KEYGEN-continue gave
  the same key back with its counter at 0 and no tags ("Fault countermeasures", below).
- **New**: at key generation the 8 surrogates and the root above the kept subtree are computed twice
  (10 permutations): nothing recomputes a surrogate later, so a fault there would have given, unseen,
  another public key than the seed's.
- New test-only fault points disturb the squeeze of each kind of secrets call (a FORS tree's secrets, a
  one-time key's chain starts in each layer, the surrogates) and the absorb of such a call; others leave
  out a second computation, for the release gate to refuse; the native harness can lose or damage one
  store write. `tests/signer/mutants.py` takes one check at a time out of a copy of the signer and
  requires the tests to fail.
- A counter record above the lifetime limit (this build writes none) is read as the limit: the key
  refuses. In 0.5.0 and 0.6.0 such a record was taken for no record, and the counter fell back.
- The header names the scheme revision (a word of it is the first 32 bits of the commit), and a
  compile-time assertion ties the format version to that revision and to every parameter.

The app's name and file names are unchanged: "leanSPHINCS final", `leansphincs-final-*`; the version
0.7.0 and the layers in INFO (18 5 5) tell the apps apart.

## What it costs on the device

Permutations are exact (emulation of the built app, byte-for-byte equal to the reference). Seconds
are **modelled, not measured**: no device ran this app, and nothing has ever run on a device at
these parameters.

| operation | Keccak-f permutations | at 5,957/s (P99r app, measured) | modelled for this binary |
|---|---|---|---|
| key generation | **568,022** | 95.4 s | 97 to 99 s |
| one signature, expected, under a top leaf that has signed | **134,807** | 22.6 s | 23.5 to 24.0 s |
| one signature, expected, the first under a top leaf | **152,473** | 25.6 s | 26.5 to 27.1 s |
| the same signature without the fault countermeasures | 77,054 (upstream model: 78,319) | 12.9 s | 13.4 to 13.7 s |

- **Per signature, without the countermeasures (77,053.5)**: randomizer 1, grinding into the kept
  subtree 2^8 = 256 expected (one permutation each; the 12 signatures of the vector keys: 11 to 426
  steps; over 400 other messages 1 to 1,775 attempts, mean 259), FORS 34,931 (16 trees of 2,183:
  136 for the tree's secrets, 1,024 leaves, 1,023 nodes; and 3 for the FORS key), WOTS+C counters
  3 × 1,719.2 expected, the two
  lower trees 35,326 (2 × (32 one-time keys of 551 and 31 nodes)), the top one-time key 551,
  verification before release 829 (in 812 hash calls) and the counter record 2.
- **Against the upstream model.** lean-sphincs' cost model (`scripts/scheme.py` at 898685d, standard
  profile) gives 78,319 for a signature: 1 + 256 + 34,931 + 35,326 as here, 3 × 1,719.2 for the
  counters, and two things this app does otherwise: a one-time signature per layer made apart from the
  trees (3 × 345: 5 for the chain starts, 340 chain steps) and a partial rebuild of the kept subtree
  from a 16 KiB cache (1,612); it has no verification. This app takes the two lower signatures from
  the leaves it builds anyway, caches the whole kept subtree in flash and computes the top one-time
  key whole, to compare it with the cached leaf (551), verifies before release (829) and writes the
  counter (2): 78,318.5 − 1,035 − 1,612 + 551 + 829 + 2 = 77,053.5.
- **What the fault countermeasures add** (next section; `tests/signer/costs.py` measures it on a
  build with all of them and on a build with none):

  | countermeasure | permutations | modelled |
  |---|---|---|
  | the FORS key computed twice | 34,931 | 6.1 to 6.2 s |
  | the bottom tree built twice | 17,663 | 3.1 s |
  | the three counter searches run twice | 5,158 expected | 0.9 s |
  | the top-layer tag: read when the walk ends, compared at release | 2 | 0 |
  | **every signature** | **57,754** (the rows are rounded: 5,157.5 and 57,753.5 exactly) | **10.0 to 10.3 s** |
  | the first signature under a top leaf: the middle tree built twice, the tag written | 17,666 more | 3.1 s more |

  A key has 1,024 top leaves, so 1,024 of its signatures are "the first under a top leaf": most of a
  key's first 500 signatures (396 expected), 639 of the first 1,000, about 7,700 signatures until
  every top leaf has signed; over the lifetime of 287,700 signatures they are 0.36%.
- **Key generation (568,022, on an erased store)**: 565,258 is the upstream model's figure, which the
  app computes as the model counts it (P and SK.prf 1; 1,024 one-time keys of 551; 1,023 nodes; the
  8 surrogates 2; the 8 nodes above them); the app adds 2,764: the checks of what it stores (38 header
  writes of 3: 114; 74 subtree pages sealed, 4 each, and then checked, 4 each: 592), the 1,024 empty
  tag records (written and read back: 2,048), and the second computation of the surrogates and the
  root (10). Over
  a store that holds another key's tags, one more for each such tag (its check is computed once, to see
  that it is not this key's).
- **Modelled seconds**: `tests/emu/unicorn_app.py` counts the instructions of the built app under
  Unicorn: 10,664 per permutation in signing, 10,421 in key generation, against 10,089 for the P99r
  app that measured 5,957/s on the device. With the P99r calibration (16.31 to 16.69 ns an
  instruction) that is 5,619 to 5,748 permutations/s. By phase (one signature, a unit a call):
  10,946 instructions per permutation in the FORS trees, whose secrets are read byte by byte from the
  SHAKE256 state, 10,415 in the chains of the lower trees, 10,520 in the counter searches,
  10,671 in the walk. USB and NVM writes are not in the model (one signature reads 24 APDUs of 240
  bytes; the P99r app measured about 5 ms per APDU and 2.5 ms per page write; a key generation writes
  208 pages).
- **Units and APDUs.** The largest unit of work is one page of 28 leaves at key generation: 15,435
  permutations (28 one-time keys, the page's check, the header's). In signing a unit is at most 4,097
  (a run of 4,096 walk attempts and the tag read; a run of counters is 4,096; a FORS tree is 2,183).
  One APDU at the app's own step computes at most 64,097 permutations in signing, by the code: a step
  ends with the first unit that reaches 60,000 (so at most 59,999 before its last unit), and SIGN's
  first APDU adds 1 for the randomizer; about 11 s. Key generation is the same at every run: 61,744,
  then 61,740 eight times (4 pages), then 12,358: 10 APDUs. `host/bench.py` prints the largest it
  saw: under Speculos 61,744 in key generation and at most 61,746 in signing (the two
  rehearsals of "Device session", 43 signatures). So a signature is 3 computing APDUs, rarely 4:
  three steps hold 180,000 permutations or a little more, and the first signature under a top leaf
  (152,473 expected) passes that when its counter searches are long. In a native run of 24,000
  signatures at the app's own step, 2 took 4 (186,318 and 189,678 permutations; the largest that
  took 3: 183,751); `tests/signer/check.py` and `tests/emu/speculos_app.sh` sign the second of
  them. The test build's budget is capped at 230,000 (+ one unit of at most 15,435), about 43 s.

## Fault countermeasures

**Why.** In this signer profile one-time keys sign more than once: a kept top key signs the root of
its middle tree about 281 times over the lifetime (287,700 / 2^10), a middle key the root of its
bottom tree about 9 times (287,700 / 2^15), a bottom key its FORS key whenever its leaf is drawn
again (2^20 leaves, 287,700 signatures: about 33,000 of them sign more than once). Each always signs
the same value with the same least counter, so it shows one WOTS+C codeword. **One transient fault**
in the value such a key signs (a wrong hash while a lower tree or the FORS key is rebuilt, or a
wrong secret) or in its counter search (the least counter missed) would make it sign a second
codeword, in a signature that is consistent with itself: it verifies, so verification before release
does not see it. Two codewords under one WOTS+C key are the precondition of a forgery (the grafting
attack on SPHINCS+ signers). App 0.4.0 had only the verification and the comparison of the top
one-time key with its cached leaf.

**What is checked before a signature can be read** (`src/crypto/lsf_dev.h`, each a compile-time
flag `LSF_CM_*`, all on in `dist/`; honest signatures are byte for byte the same with or without):

| a fault in | would make this key sign another codeword | check |
|---|---|---|
| the FORS trees, their secrets or their key | the bottom key | the 16 FORS trees are rebuilt from secrets derived again, and the FORS key compared (`LSF_CM_DOUBLE_FORS`) |
| the bottom tree or the secrets of its one-time keys | the middle key | the bottom tree is built twice, the roots compared (`LSF_CM_DOUBLE_BOTTOM`) |
| the middle tree or the secrets of its one-time keys | the top key | **a tag in flash** (`LSF_CM_TOP_TAGS`): the first signature under a top leaf records what its key signed (the middle root and the counter, both as the verifier recomputes them from the finished signature); every later signature under that leaf must sign exactly that |
| a counter search, any layer | that layer's key (same value, another counter) | the search is run a second time from 0 and must stop at the same counter with the same digits (`LSF_CM_COUNTER_RECHECK`) |
| the top one-time key or its secrets | (a signature that does not verify) | compared with the cached leaf, as before |
| anything else that is written into the signature (a FORS opening, a chain value, a path node, a surrogate, R once the walk has ended) | (a signature that does not verify) | the whole signature is verified, as before |
| the randomizer walk (its base R0, a step R + 1, SK.prf in RAM) | none: the signature is valid, under another randomizer | **none**: it is released (see "What this does not cover") |

**A second computation derives its secrets again.** In this scheme the secrets of a FORS tree (1,024
values) and of a one-time key (36 chain starts) come from one SHAKE256 call each, read over several
blocks. Each computation makes its own call from the seed (`fors_tree` in `lsf_dev.c`,
`lsf_wots_leaf` in `lsf.c`): nothing of the first computation is read by the second but the value
they are compared on, and no state of a call is kept between units. A fault in the squeeze of a call
changes the secrets of every block read after it, a fault in its absorb every secret of the call,
and with them a root or a one-time key in a way that stays consistent: both are among the faults
injected in the tests.

Each check that passes sets a bit; the signature is released only if it verified **and** every bit
is set. A failed check answers B003 (a damaged record: B002), releases nothing, wipes the signature
buffer and does not advance the counter.

**The tags** (trust on first use, 32 KB of flash). Building all 1,024 middle trees at key generation
would cost 18 million permutations, so the expected roots are not stored in advance. Instead:

- Key generation writes one **empty record** per kept top leaf (64 pages of 16 records of 32 bytes:
  root, counter, an 8-byte check over kind, root, counter, the leaf and the key, and a kind byte).
  Zeros or 0xFF are not an empty record: an erased page is told from a leaf that has not signed.
- The first signature under a top leaf turns its record into a **tag**, written and read back before
  the counter record and before the signature can be read. A record that is not empty is never
  written again.
- `LSF_CM_DOUBLE_MIDDLE`: at that first signature the middle tree is built twice. This is for
  **availability only**: the tag already limits the top key to one codeword, but without the second
  build a fault at a leaf's first signature would be released (it verifies) and recorded, and that
  leaf would then refuse every honest signature. (`tests/signer/faults.py --no-middle` shows it.)
- A record that fails its check (damaged, torn, erased, or another leaf's record copied over it)
  **refuses that top leaf for good** (B002): messages whose walk lands on it cannot be signed with
  this key. Other top leaves are not affected.
- Power cuts: after the tag write and before the counter write, the tag stays, nothing was released
  and the counter did not move; the message then signs under that tag. A key generation that has
  only begun leaves the stored key's counter and tags untouched (they are set up in the last unit
  of key generation), so if the new header is lost the old key comes back whole.

**A damaged key header, then KEYGEN-continue: a defect of apps 0.5.0 and 0.6.0, fixed.** When key
generation ends, the two header slots hold the header that says READY and, older by one write, a
header that says "key generation, 36 pages done". If the READY header no longer passes its check
(one damaged byte of its flash page: no APDU can write it, so this takes a flash fault or decay),
the app falls back to the other one: no key, key generation to be resumed. A host that then sends
KEYGEN P1 = 1 makes the app repeat the last unit of key generation. In 0.5.0 and 0.6.0 that unit
cleared the counter ring and wrote every tag record empty: **the same key came back with its counter
at 0 and no tags**, so the lifetime limit could be passed and a top leaf's "first signature" happen
again. Now the last unit clears the ring and writes the empty records only if the store does not
show that the key it has just computed has signed: if the ring holds a valid record of this key, or
a top leaf's record is a valid tag of this key, both are kept as they are (`key_has_signed` in
`src/crypto/lsf_dev.c`; the records are bound to the key's P and root by their checks, so another
key's records, an erased store and an older app's store do not count). A released signature has
written its tag and its counter record, so a key that has signed is missed only if all of them are
damaged too. Power cuts: for a key that has signed, the repeated unit writes only pages it
recomputes (the same bytes) and the READY header, and a cut at any of these writes leaves the header
that says "resume", so the unit runs again with the same result; for a key that has not signed, a
ring and tags half cleared or half written are cleared and written again (no signature can have been
released before a READY header). The same rule applies when a test build makes the stored key again
from its seed: the key keeps its counter and its tags (only RESET erases them; a test build that
makes another key in between still starts the first one anew: this is not a protection against a
test host). Tests: `tests/signer/check.py` (the READY header damaged after 4 signatures: the resumed
key generation gives the key with counter 4 and the ring and the tags byte for byte; in the
`LSF_LIFETIME=3` build the key stays refused), `tests/signer/faults.py` (a key whose only trace of
signing is a tag) and `tests/emu/speculos_app.sh` (the built app, the header damaged in the NVM
image); each fails on the signer without the fix.

**Key generation: the surrogates and the root twice.** The kept subtree is computed once (below).
The 8 surrogates and the 8 nodes above the kept subtree are computed a second time in the last unit,
from a second SHAKE256 call and from the kept root as the store holds it, and compared: a mismatch
answers B003, no header says READY, and after a restart the unit is repeated. Without it a fault in
the surrogates would give a public key that is not the seed's, and nothing later would see it (a
signature copies the surrogates). It costs 10 permutations.

**What this does not cover.**

- **A fault in the randomizer walk**: in its base R0 (from Keccak-256(SK.prf ‖ P ‖ FRAME ‖ m)), in a
  step R + 1, or in SK.prf as it sits in RAM. The walk goes on from another randomizer and stops at one
  whose index is a kept leaf; the signature made there is valid, and it is released. Nothing compares
  a randomizer with anything (the verifier takes any R). No one-time key signs a second value by it:
  the FORS key of a bottom leaf and the roots of the lower trees do not depend on R, and every check
  above is made for that signature too; the counter counts it. But one message then has two valid
  signatures (the honest one is released when the message is signed again), which the scheme's signer
  never produces. `tests/signer/faults.py` shows it, in its last check. A second walk from a
  recomputed R0, compared before the FORS trees are built, would see it for 257 permutations expected
  (about 0.05 s, modelled): not done.
- **Two faults**: the same wrong value in both computations, or a wrong value together with a
  skipped comparison or a forced check bit. The comparisons are plain (`equal()`, one branch, one
  bit in RAM), not hardened.
- **A persistent fault is not seen by computing twice** (both computations are wrong alike). The
  ones looked at are caught elsewhere: a corrupted seed or P in RAM, or a corrupted Keccak round
  constant (they are copied to RAM), give another top one-time key than the cached leaf, and
  records whose checks fail. This is an argument, not a test.
- **Rollback or rewriting of the flash** (physical access): an older image gives the tags and the
  counter of that time. Not detected, as before.
- **A torn write of a tag page** (a power cut inside one of the 1,088 page writes of a key's life,
  about 2.7 s in all at 2.5 ms a write): up to 16 records of that page may fail their check, and
  those top leaves then refuse. Availability, not security; not testable under Speculos; a
  production design would keep two copies in different pages. What `nvm_write` guarantees across a
  power loss is a question for Ledger.
- **The kept subtree is computed once** at key generation: a fault there gives a consistent other
  key, or a cached leaf that never matches (that leaf refuses), or a node under which signatures do
  not verify (they are refused). No second codeword, but it is not detected then.
- **Side channels**: nothing is done (no masking; the host can time the device).
- The fault model is transient faults in computed values. Faults on control flow are covered only
  as far as the bounds at the head of each signing phase and the check bits go.

**How it is tested.** A test-only injector (`LSF_FAULT_HOOK`) does one of these, once: it flips one
bit of a leaf next to the opened one, so that the faulted tree, its root and the released path stay
consistent (the fault verification cannot see); it skips the least counter; it flips one bit of the
state of a SHAKE256 call while its secrets are read (the secrets of FORS tree 0; the chain starts of
the one-time key that signs in the bottom tree, in the middle tree, in the top tree; the surrogates
at key generation), so that the first secret of that block and every secret of the later blocks are
others; it flips one bit of the seed in the block such a call absorbs (FORS tree 0, the signing
key of the bottom tree and of the middle tree, in the first and in the second computation), so that
every secret of the call is another: a second computation that read on from the first call's
absorbed state, with no call of its own, would agree with a first computation faulted this way and
would not see a fault in its own absorb; it leaves out a second computation altogether (the FORS
key, the bottom tree, the middle tree at a top leaf's first signature, each layer's counter search:
a fault on control flow, which only the release gate of check bits refuses); or it flips one bit of
the top authentication path as it is copied into the signature (its first node, from the kept subtree,
or its last, a surrogate: the fault verification must see). The native harness can also lose one
write to the store, or let it land with one bit wrong (the tag record, the counter record: each is
refused by its read-back, nothing released). The injector is in no build of `dist/`
(`scripts/build.sh` fails if it is; `scripts/load.sh` refuses such a file; INFO's last byte has bit
7 set in such a build). Natively (`tests/signer/faults.py`, also under ASan+UBSan and as Thumb-2
under qemu) and through the APDUs of an emulator-only build under Speculos
(`tests/emu/speculos_faults.sh`): every injected fault is refused with nothing released; with every
countermeasure compiled out the same faults are released as signatures that verify, and one top key
signs two different codewords (the faults in the top path and in the top key's secrets are still
refused: the verification before release and the comparison with the cached leaf are not options).
`tests/signer/mutants.py` (run by `tests/signer/run.sh`) shows that these tests can fail: 21 copies of
the signer, each with one check or one second computation taken out (a comparison, the gate, a
read-back, a second call replaced by the first one's secrets or by its absorbed state, the key
generation that always clears, a lifetime refusal), and each makes its test fail.

## What the app does

- `src/crypto/lsf.c`: the scheme layer, function for function what `tests/signer/ref.py` computes:
  the hashes over the PoC's Keccak core (the second version of the Thumb-2 permutation,
  `keccak_permute_from`; the Keccak files are unchanged), one-block hashes through templates of the
  fixed head (P and the address up to the key pair), a fast path for chain steps, the secrets of one
  SHAKE256 call read one by one from its state (208 bytes of RAM whatever the count), WOTS+C, tree
  hashing, the key derivation, the surrogates, the digest, the randomizer and the verifier.
- `src/crypto/lsf_dev.c`: key generation and signing as resumable state machines over an 88 KB store
  (172 pages of 512 bytes):
  - two header slots written alternately (seed, P, SK.prf, root, the 8 surrogates, progress; a
    format version, the scheme revision, a sequence number and a check word; 272 bytes), so a torn
    header write leaves the previous header. **Format version 3**: the headers of app 0.5.0
    (version 1) and of app 0.6.0 (version 2) are not headers for this app, so a store written by
    either has no key here (INFO status 0, 6985 to GET_PUBKEY and SIGN); a key generation then
    writes every page of the subtree before it reads it and sets up the ring and the tags (an old
    store's bytes are not this key's records, by their checks), and RESET erases every page whole.
    (A header write is 272 bytes: after a key generation over a 0.5.0 store, bytes 272 to 357 of
    the two header pages still hold the end of the 0.5.0 header, surrogates and a check word,
    public values that are never read, until a RESET.) **The version stands for the scheme
    revision and the parameter set, not only for the layout**: a build of another revision or with
    another parameter (the target
    sum, for instance: same layout, same P and root for a seed) must have another version, or it
    would load this store and its lower one-time keys would sign with other counters the roots they
    have signed. A compile-time assertion in `lsf_dev.c` ties version 3 to `LSF_SCHEME_ID`
    (0x898685D6, the first 32 bits of the commit) and to every parameter; the header also carries
    that word, and a header with another is no header;
  - the kept subtree (2,047 nodes) in 74 pages of 28 nodes, each with a check word, all checked at
    load: a damaged page means no key;
  - a 32-slot ring of signature-counter records (bound to the key's root, each with a check word);
    the newest valid record counts. The counter is written and read back **before** a signature
    can be read; at 287,700 (the lifetime limit) the app refuses to sign (B001). A valid record above
    the limit (this build writes none) is read as the limit, not as no record;
  - 1,024 tag records, one per kept top leaf, in 64 pages (the fault countermeasures above);
  - key generation in units of one page (28 leaves, 15,435 permutations) with the header
    updated after each: an unplug resumes at the last page. Its last unit (16 leaves, the 1,023
    nodes, the surrogates and the root, twice) sets up the counter ring and the empty tag records
    unless they are already this key's, then writes the header that makes the key usable;
  - signing in units (a run of grinding attempts, a FORS tree, a counter run, a lower-tree leaf, the
    top key, the verification, and the second computations of the fault countermeasures); the top
    one-time key is compared with the cached leaf, and the whole signature is verified before
    release (B003 otherwise; nothing released);
  - 3 KB of stack below each entry point is zeroed at its end (the deepest the entry points' callees
    go below them is 1,912 bytes, by the static estimate); the secrets a FORS tree is built from
    and the state of their call are wiped where they are used.
- `src/main.c`: APDUs INFO (its last byte: the countermeasures compiled in), KEYGEN, GET_PUBKEY,
  SIGN, GET_SIG, GET_STATS (test build), NOP, RESET; no BENCH. Every store access is bounded to the
  store and to one page. Test build "leanSPHINCS final
  TEST": the host gives the seed, the answers carry permutation counts, budgets up to the cap.
  Device build "leanSPHINCS final": seed from the device's random generator, no counts.
  GET_SIG reads the last released signature until a SIGN begins: a SIGN that is refused at its
  begin (B001, the key is at its lifetime) begins nothing, so that signature, already released,
  stays readable. The protocol is that of 0.6.0; what changed is the version, INFO's parameter bytes
  (18 18 5 5 16 10 36 16 340 10) and the signature's length.
- Flash 132 KB of 400 KB (code 43 KB, NVM data 89 KB: the store and one page that is never
  written); RAM 8.4 KB of globals, which leaves a stack area of 32,508 bytes; deepest stack: test
  build 4,088 bytes by the static estimate (`dist/budget-test.txt`) and 4,088 by the emulated
  high-water mark; device build 4,072 and 4,072 (`dist/budget-device.txt`; the OS's interrupt
  frames are in neither). `scripts/stack-estimate.py` takes a function by its address
  (the compiler's outliner gives one name to several functions) and also prints, for each entry
  point, how deep its callees go below it without the scrub. Its output is the same at every run on
  the same build.
- Flash wear, against 200,000 erase cycles a page (ST33K1M5), counting one erase per page write: a
  counter-ring page is written 287,700 / 32 = 8,991 times over a key's lifetime (4.5%); a tag page
  17 times per key (once at key generation, once per first signature of its 16 leaves); a header page
  19 times and a subtree page once per key generation.

## Build, check, load

```sh
scripts/build.sh                     # dist/leansphincs-final-{test,device}.{apdu,elf}, SHA256SUMS, budget-*.txt
tests/signer/run.sh                  # the scheme layer (lsf.c alone), then the signer: native (all vectors), ASan+UBSan, stores of app 0.5.0 and 0.6.0, LSF_LIFETIME=3, LSF_GRIND_UNIT=8 (the walk cut into small units), fault injection and its variants, the mutants, Thumb-2 + assembly Keccak under qemu-arm
tests/emu/speculos_app.sh            # the apps under Speculos: vectors through APDUs, restarts, a damaged READY header, refusals, device-mode signatures, a signature of 4 APDUs, a walk longer than one unit
tests/emu/speculos_oldstore.sh       # the 0.5.0 and the 0.6.0 test build (from git) each write a store; these builds on it: no key, no fault, key generation works, RESET erases it whole
scripts/build.sh fault && scripts/build.sh   # the emulator's fault-injection build (tests/emu/build/, never dist/), then dist/ again
tests/emu/speculos_faults.sh         # injected faults refused through the APDUs; tags across a restart, a power cut, a damaged record
env/venv/bin/python -I tests/signer/costs.py --cli tests/signer/build/lsf_cli   # permutations by phase, what each countermeasure adds
env/venv-speculos/bin/python tests/emu/speculos_app_stack.py dist/leansphincs-final-test.elf
(cd tests/emu && ../../env/venv/bin/python unicorn_app.py)   # instructions per permutation, modelled seconds
python3 -I tests/signer/evm_check.py --cli tests/signer/build/lsf_cli RECORD   # lean-sphincs' EVM verifier at 898685d (forge, solc 0.8.33); RECORD: the speculos_app.json whose path speculos_app.sh prints in its last line
env/venv/bin/python -I tests/signer/gen_vectors.py > tests/signer/vectors.json   # regenerate the vectors from tests/signer/ref.py
```

The Python tests that import `tests/signer/ref.py` do it through `tests/signer/refx.py`, which needs
pycryptodome: `env/venv/bin/python`, as `run.sh` uses it (the system Python may not have it).
`tests/signer/run.sh` (its old-store part) and `tests/emu/speculos_oldstore.sh` take apps 0.5.0 and
0.6.0 from this repository's git history, commits `c1f3b4d3a8732ed27422fac784c407447a88fbf4` and
`9791ef5faec504247b701341411472309a43ff29`: they need a full clone, and stop with one line in a
source archive or a shallow clone (`LSF_OLDSTORE=0 tests/signer/run.sh` runs the rest and says
what it left out).

`tests/signer/ref.py` is lean-sphincs' `evm/sphincs.py` at 898685d, copied verbatim under a 6-line
header (licence: MIT or Apache-2.0); `tests/signer/kat.py` checks its SHA-256, and
`tests/signer/run.sh` compares it byte for byte with the lean-sphincs repository when that
repository is there. It is the compatibility oracle.
If the scheme changes in lean-sphincs: copy the file again, update that hash and `LSF_SCHEME_ID`,
regenerate the vectors, and give the store a new format version.

`tests/signer/evm_check.py` takes lean-sphincs at 898685d through git (`git archive` of `evm/` and
`scripts/` into a temporary directory; the repository is `$LEAN_SPHINCS_REPO`, default a clone named
`lean-sphincs` next to this repository, and is not written to) and changes nothing: it checks the
verifier's SHA-256, runs lean-sphincs' own Foundry test of it, then runs that verifier on this app's
signatures (through the two helper functions of that test, which it takes from lean-sphincs' test
file in the temporary directory: they are not in this repository). A record of another app version (0.6.0's signatures are 5,718 bytes) is skipped with a
line; if no given record is of this app, it fails.

Loading (only after the user has added the two files' hashes to `scripts/APPROVED-SHA256`; that
file and `scripts/load.sh` are the user's and were not touched for 0.6.0 or 0.7.0: their comments
still say "app 0.5.0", to be updated at the review):

```sh
scripts/load.sh test                 # "leanSPHINCS final TEST": the measurements, never a real key
scripts/load.sh device               # "leanSPHINCS final"
```

Same allow-list logic, the same single question ("Does this device hold ONLY a throwaway recovery
phrase?", the word that loads is `yes`) and the same exit codes as `legacy-p99r/scripts/load.sh`.

## Device session (for the user)

**legacy-p99r/SAFETY.md applies in full: throwaway recovery phrase only; at the first abnormal sign, stop
(legacy-p99r/SAFETY.md, "At the first abnormal sign").** The P99r app of the same tooling ran on this device
without incident on 2026-11-12; this app has not run on any device.

1. Review, then add the two lines of `dist/SHA256SUMS` for the test build to
   `scripts/APPROVED-SHA256`.
2. `scripts/load.sh test`, accept both prompts on the device, open "leanSPHINCS final TEST".
3. `.venv/bin/python host/bench.py --sigs 20 --again 10` (about 100 s of key generation in 10
   APDUs of at most about 11 s; then 20 signatures of about 27 s, each the first under its top leaf,
   and the first 10 messages signed again, about 24 s each, the cost of a key in use: about 15
   minutes in all, modelled; the screen freezes during each APDU). It refuses a build without every
   countermeasure or of another version or parameter set, checks the public key and the first 4
   signatures against the vectors, verifies
   every signature, checks that a message signed again gives the same bytes, and writes
   `results/session-final/final-<time>.json` with the wall-clock per APDU, the permutations by
   phase and per APDU (it prints the most one APDU computed) and the rate. Run a second time on the
   same device, it finds the key of the first run with its counter and its tags (a key generation
   with the seed of the stored key keeps them) and says so: send RESET before, or delete and reload
   the app, for a run like the first.
4. Optional, the resume test: unplug during key generation (only between two APDUs: the script
   prints each). INFO then shows the pages done; KEYGEN P1 = 1 continues.
5. Delete the app: `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS final TEST"`.

The script was rehearsed under Speculos (`--speculos PORT`) with these builds: key and signatures
equal to the vectors; 8 signatures and 5 signed again with the same bytes, counter 13; and 20 and 10,
all 20 the first under their top leaf, the 10 again; 3 APDUs for each signature; counter 30; at
most 61,744 permutations in one APDU of key generation and 61,746 in one of signing, in both. Run twice
in one emulator session, the second run found the key with its counter (6) and ended at 12.

## Verified and not verified

Verified here:

- **The scheme layer alone** (`lsf.c` through `tests/signer/lsf_kat.c` and `kat.py`): every
  primitive on known answers of the reference with its permutation count, 3 keys and 12 signatures
  byte for byte by a straight-line signer, the verifier on every reference signature (also at top
  leaves a standard signer never uses) and on tampered ones, every primitive against `ref.py` itself
  on drawn inputs; natively, under ASan+UBSan, and as Thumb-2 under qemu-arm.
- The C signer reproduces the reference (`tests/signer/ref.py`, lean-sphincs' `evm/sphincs.py` at
  898685d) byte for byte: 3 keys and 12 signatures (`tests/signer/vectors.json`), in one step and
  in small steps with the device state re-read from
  the store after every key-generation step; natively, under ASan+UBSan, and as Cortex-M33 Thumb-2
  with the assembly Keccak under qemu-arm.
- **The walk resumed across units and steps.** A unit of the walk is 4,096 attempts and the walk is
  256 expected, so none of the 12 signatures of the vector keys reaches a second unit (their walks
  are 11 to 426 steps). Two things cover it. The vector `long_walk` (another key, a message found by
  a search: 4,450 attempts) crosses a unit in the app's own configuration: natively at the app's own
  step and with one unit a step (also under ASan+UBSan and as Thumb-2 under qemu), and in the built
  test app under Speculos. And a build with `LSF_GRIND_UNIT=8` gives the same 12 signatures and that
  one (4 of the 12 and that one also under ASan+UBSan): every walk then crosses units (2 to 54 for
  the 12, 557 for `long_walk`), in one step and with one unit a step, where the number of steps is
  the one computed from the units. The app's builds keep 4,096.
- The built apps under Speculos: the vectors through the APDUs, key generation resumed after an
  emulator restart, the key and the counter after a restart, the same key with its counter and tags
  after its READY header is damaged in the NVM image and the key generation resumed, the device
  build refusing the test build's key, host seeds and budgets refused in the device build, a budget
  over the cap refused (B008), wrong lengths refused, no fault-injection APDU in either build of
  `dist/`, a signature of 189,678 permutations in 4 computing APDUs, the vector `long_walk`.
- **The fault countermeasures**, natively (also under ASan+UBSan and as Thumb-2 under qemu) and
  through the APDUs of the emulator's fault-injection build under Speculos: a faulted FORS key
  (either computation), bottom tree (either computation), middle tree (under a top leaf that has
  signed, and at a first signature in either computation), a skipped least counter at each layer,
  a disturbed squeeze of the secrets of a FORS tree (either computation), of the chain starts of the
  signing key of the bottom tree (either build), of the middle tree (under a top leaf that has
  signed, and at a first signature in either build) and of the top tree, a disturbed absorb of the
  call for the secrets of a FORS tree (either computation) and for the chain starts of the signing
  key of the bottom tree (either build) and of the middle tree (under a top leaf that has signed,
  and at a first signature in either build), a second computation not made at all (the FORS key,
  the bottom tree, the middle tree at a first signature, each layer's counter search: refused by the
  gate of check bits), and a disturbed top
  authentication path (its first node, from the kept subtree, and its last, a surrogate, as copied
  into the signature; under a top leaf that has signed and at a first signature) are each refused,
  nothing released, the counter and the tags unchanged, and the same message then signs; natively, a
  write of the tag record or of the counter record that is lost, or lands with one bit wrong, is
  refused by its read-back (B002), nothing released; a key
  generation with the squeeze of the surrogates disturbed (either computation) is refused at its
  last unit, and repeated gives the key of the vectors; a
  signature under a top leaf that has signed has the same top one-time signature as the first; the
  tags survive an emulator restart and a stop right after a tag write; damaged, erased (zeros,
  0xFF) and transplanted records are refused (B002) while other top leaves sign; a key generation
  only begun leaves the stored key's counter and tags intact. With every countermeasure compiled
  out, the same faults are released as signatures that verify (one top key signs two codewords),
  except those in the top path and in the top key's secrets, which the verification and the
  comparison with the cached leaf still refuse; without the double middle tree, a first-use fault
  is recorded and that leaf then refuses. Every variant reproduces the vectors.
  That the tests can fail is a test too (`tests/signer/mutants.py`, natively): 21 copies of the
  signer with one thing taken out, each of which makes `tests/signer/faults.py` or
  `tests/signer/check.py` fail: the second FORS computation or the second build of a lower tree fed
  with the first one's secrets, or with the first call's state after its absorb; the second counter
  search started at the first one's counter; the comparison of the second FORS key, of a tree built
  again; the bottom tree not built again; the middle tree never built twice; the gate of check bits;
  the read-back of the tag record, of the counter record; zeros taken for an empty record; the tag's
  check without its leaf; the surrogates' second computation; the verification's result; the key
  generation that always clears the counter and the tags; a counter record above the lifetime taken
  for no record; the lifetime refusals. Three checks are each covered by another, so taking out one
  of a pair changes nothing a test can see, and the mutants take out both: the tag's comparison is
  made in RAM before the top key is computed and against the flash at release; the comparison with
  the cached leaf is covered by the verification; the lifetime is refused when a signature begins
  and before its release.
- **A fault that no check sees, shown as such**: the base of the randomizer walk disturbed
  (`tests/signer/faults.py`, its last check): a valid signature under another randomizer is released,
  and the counter counts it ("What this does not cover").
- The built test app under Unicorn, loaded at another address than its link address (position
  independence): key and signatures equal to the vectors.
- **The EVM verifier of lean-sphincs at 898685d, unchanged** (`evm/src/LeanSphincs.sol`, its
  SHA-256 checked): its own Foundry test passes here (26 tests: its 4 signatures accepted, with the
  gas its `gas.json` records; changed ones refused: bits of the signature, of the key, of the message
  and of the counters, other lengths, wrong sums and roots), two of its signatures are byte for byte
  two of this repository's vectors (the same seed and messages), and it accepts 22 signatures of this
  app: the 12 vectors, 8 made by the C signer for messages outside the vectors, 2 made by the
  device-mode app under Speculos with a key from its random generator; each is refused with one bit
  flipped (3 places each). `tests/signer/ref.py` accepts them too. Execution gas, measured as
  lean-sphincs measures it (a call, the address warm): 81,920 to 82,133, mean 82,027, for
  the 20 signatures that are the same at every run (the vectors and the C signer's); the 2
  device-mode signatures are under a random key and differ at every run (82,066 and 81,997 in the
  last run here). lean-sphincs gives 82,219: the largest of its sample of 1,000 signatures (least
  81,835, mean 82,031). Calldata: 5,860 bytes, for `verify(P, root, m0, m1, sig)`. Run with
  forge 1.5.1 and again with forge 1.9.0, the version lean-sphincs recorded its gas with: the same figures.
- **Stores written by app 0.5.0 (22 + 6 + 6) and by app 0.6.0 (16 + 6 + 6)**, natively (each older
  signer built from git, its store of 52,736 bytes copied to the start of this signer's, the rest
  zero or 0xFF; also under ASan+UBSan and as Thumb-2 under qemu) and under Speculos (each older test
  build from git, its hash pinned, makes a key and a signature; its NVM image, padded with zeros, is
  given to this test build and this device build): no key, nothing signed, no fault; a key generation
  over it (under Speculos: begun, the emulator restarted, resumed) gives the vectors; RESET leaves
  every byte of the store zero. The same for an old header relabelled version 3, also with this
  scheme's word written into it (its check fails), and for a store of 0xFF and of arbitrary bytes.
- **The header's format version and its scheme word, each by itself**: this app's own header with the
  version byte set to 1, 2, 4, 0 or 255, or with another scheme word, in both slots and its check
  word recomputed (so nothing else is wrong with it) is no header: no key, nothing signed
  (`tests/signer/check.py`: natively, under ASan+UBSan and as Thumb-2 under qemu).
- The store: a damaged subtree page means no key and no signature; with both header slots damaged
  there is no key, with one repaired a key is back; a damaged newest counter record leaves the
  previous one; RESET erases all; the counter refuses at the lifetime (a build with
  `LSF_LIFETIME=3`), also after a reset, and also after its READY header is damaged and its key
  generation resumed (the defect of 0.5.0 and 0.6.0 described under "Fault countermeasures", fixed);
  at the real limit, with a counter record written by the test: from 287,699 one more signature is
  released, then none; a valid record above the limit (287,701; 4 in the `LSF_LIFETIME=3` build)
  reads as the limit and the key refuses.
- `scripts/load.sh` refuses any build whose hashes are not in `scripts/APPROVED-SHA256`, before it
  touches a device: that list has no entry. It was run for these builds (`scripts/load.sh test` and
  `scripts/load.sh device`, no device connected): each answered REFUSED at the list and ended with
  exit status 1, before its question and before any code that talks to a device. With the 0.5.0
  builds it was also shown to refuse a file with the fault injector even when listed (on a copy;
  nothing was sent anywhere). The loader is unchanged.

Not verified:

- **Anything on a device**: no device ran these builds, and nothing has ever run on a device at
  these parameters. The seconds above are modelled.
- **The lifetime limit 287,700** is the limit lean-sphincs proves in Lean for this profile at 143
  bits (898685d: `formal/Statements/Security.lean`, the theorem `standardUsers`; the same number is
  `LIMITS` in its `scripts/scheme.py` and `Profile.limit` in `formal/Scheme/Spec.lean`). The proof
  was not built or checked here: the app takes the number. The theorem is about the scheme as
  specified; that this signer with its countermeasures, its store and its counter is that scheme is
  what the tests above argue, not a proof.
- **The safety re-verification the P99r builds had before approval** (an APDU fuzz of about 280,000
  APDUs per build, the ELF comparison against a device-proven build, whole-app emulation with exact
  memory windows): not done for these builds. That is why the allow-list is empty.
- A power cut in the middle of an NVM page write (Speculos cannot tear a write). Every stored page
  carries a check, and the header and counter are written alternately/ring-wise so a torn write
  falls back to the previous record; that is the design, not a test on hardware. A torn write of a
  tag page would make up to 16 top leaves refuse (see "Fault countermeasures").
- A damaged or erased newest counter record lowers the counter by one (the previous record counts);
  an erased ring after signatures would restart it at zero, also when tags of the key are still
  there: the tags are not consulted, because a tag with the counter at zero is also what a power cut
  after a key's first tag write leaves, and that key must go on signing. (No APDU of the device
  build erases the ring and keeps the key. A counter record of zero written at key generation would
  let "no record" mean a damaged store: not done.) `tests/signer/check.py` shows both, as not
  detected. A rollback of the flash to an older content (physical access) is not detected.
- An older app's store under this app on a device. Under Speculos the app was given each old store
  (the image saved after a key generation has begun still holds the old store's bytes wherever this
  app has not written). Whether a device can ever show this app the data of an older version is not
  known here (uninstalling or updating the app is expected to lose its data, as said below); the
  case is tested because a store that is misread must never become a key or a fault.
- The seed comes from the device's random generator and lives only in the app's flash: uninstalling
  or updating the app loses the key (as in the P99r PoC); no derivation from the recovery phrase.
- Faults beyond one transient fault in a computed value (two faults, a skipped comparison with a
  wrong value, the flash rewritten): see "What this does not cover". No fault was injected on
  hardware: the injector is a software hook in an emulator build.
- Side channels; no on-screen confirmation; the screen freezes during each APDU.

## Notes on the specification

- **What is followed.** The scheme is lean-sphincs commit 898685d: `evm/sphincs.py` (the Python
  implementation, copied as `tests/signer/ref.py`), which follows `formal/Scheme/Spec.lean`. Every
  byte the app hashes or releases is defined there; `ledger-app/src/crypto/lsf.h` restates it with
  the sizes and offsets asserted at compile time.
- **Two searches are bounded differently.** The Lean specification's signer stops the randomizer walk
  and a counter search after 2^32 attempts; the Python implementation's walk has no bound, and its
  counter search ends at 2^32 with an exception (the counter no longer fits 4 bytes); this app
  refuses after 2^24 (B004). It refuses earlier than the specification would, which fails closed: a walk
  passes 2^24 attempts with probability about e^-65,536, a counter search (1,719 expected) never in
  practice.
- **The verifier does not depend on the profile.** It accepts a signature at any leaf of the top
  tree, also those a standard signer never uses; `lsf_verify` is tested there. The signer itself only
  ever signs at the first 2^10 top leaves.
- **The profile is part of the key.** b = 10 is hashed into P, so the same seed under the other
  profile is another key, and a store is never read under another b (the format version covers it).
- **The upstream cost model's signer is not this signer** (see "What it costs on the device"): it
  assumes a 16 KiB node cache in RAM; this app keeps the whole kept subtree (36.8 KB) in flash and
  none in RAM, and adds the verification and the countermeasures.
