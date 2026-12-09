# leanSPHINCS on a Ledger Nano S Plus

A hardware-wallet signer for **leanSPHINCS**, a post-quantum, hash-based signature for Ethereum:
SPHINCS+ (the FIPS 205 layout) with every hash Keccak-256, WOTS+C and FORS one-time keys and 18-byte
hashes, on a Ledger Nano S Plus. This app implements the **h = 28 variant**: lean-sphincs commit
`3219d4a60eff6f85cf652e95063f60d66f98b703` (`parameters.tex`; reference signer `evm/gen.py`) with
**one change: the top layer of the hypertree has height 16 in place of 22** (16 + 6 + 6 = 28 in place
of 22 + 6 + 6 = 34), the layers of the h = 28 page of sphincs.art ("144 multi trees"; called "the
page" below). Everything else is 3219d4a's: the hashing, the addresses, the framing, FORS, WOTS+C
and its target sum 340, the 36-byte message, the signer profile. The page is of another revision of
the scheme: its data have target sum 338 and a verifier call with one message word, so a verifier
built from the page would refuse this app's signatures (see "Notes on the specification").
lean-sphincs proves its own set (22 + 6 + 6) in Lean 4 at 143 bits; for 16 + 6 + 6 the page gives the
same level with a lifetime it marks as an estimate, and no proof is used or checked here.

**Status: not yet run on a device; the builds are not approved for loading.** Everything below is
checked under emulation (native, Speculos, Unicorn, qemu) against the reference; the device times are
modelled from the permutation rate measured with the earlier PoC. The **fault countermeasures** of
app 0.5.0 (below) are unchanged: they cost about 10 s a signature.

**What the lower top layer changes** (app 0.6.0 against app 0.5.0, which had h = 34):

- **Signing is 8,070 permutations shorter in expectation**: the randomizer walk into the kept subtree
  takes 2^(16-9) = 128 attempts expected in place of 2^(22-9) = 8,192 (one permutation each), and the
  verification before release hashes 6 nodes fewer. With every countermeasure that is 157,504 in
  place of 165,574 permutations (4.9% less, about 1.4 s of 29 s, modelled); without them 97,205 in
  place of 105,275 (7.7% less). The walk's long tail goes too: over the 12 vector signatures it was
  138 to 37,417 steps at h = 34 (the longest: 6.5 to 6.6 s, modelled), and is 28 to 265 here.
- Signatures are 6 hash values shorter: 5,718 bytes (5,826), read in 24 APDUs (25).
- **The lifetime limit is lower and is an estimate**: 427,315 signatures, the page's figure for this
  profile at h = 28, which it marks as an estimate (the lifetime of the best known attack, the cover
  attack, 512,779 signatures, divided by a margin of 1.2; not proved). The page computed it for its
  own set (target sum 338); it is used here at 340 on the assumption, not checked, that the cover
  attack does not depend on the target sum. At h = 34 the limit was 715,800, proved in Lean
  (lean-sphincs `scripts/scheme.py` LIMITS[21]).
- The store's header holds 7 surrogates in place of 13 and has a new format version: a store written
  by app 0.5.0 has no key for this app (below).

The app's name and file names are unchanged from 0.5.0: "leanSPHINCS final", `leansphincs-final-*`.
"Final" was lean-sphincs' final set (22 + 6 + 6), which this app no longer implements: the version
0.6.0 and the layers in INFO (16 6 6) tell the two apps apart.

Also in this repository:

- [`legacy-p99r/`](legacy-p99r/README.md): the device-measured proof of concept at an earlier
  parameter set (P99r: one tree of height 24, 4,420-byte signatures), kept as history: 5,957 Keccak
  permutations per second while signing on a real Nano S Plus, key generation 90.8 s, 11.3 s a signature.
- [`BENCHMARK.md`](BENCHMARK.md): the upstream README. This repository is a fork of
  [TomWambsgans/hardware-wallet-benchmark](https://github.com/TomWambsgans/hardware-wallet-benchmark).

| | h = 28 variant (lean-sphincs 3219d4a with the top height 16) |
|---|---|
| structure | FORS under a 3-layer hypertree, heights 16, 6, 6 (top first), h = 28 (3219d4a: 22, 6, 6, h = 34) |
| hash | Th = Keccak-256(P ‖ ADRS ‖ x) truncated to n = 18 bytes; secrets SHAKE256(P ‖ ADRS ‖ SK.seed), 7 per call |
| FORS / WOTS+C | 18 trees of height 9 / 36 chains of 16 (4-bit digits), target sum 340, 4-byte counter |
| sizes | signature 5,718 B (3219d4a: 5,826), public key 36 B (P ‖ root), message 36 B |
| signer profile | keeps the first 2^9 leaves of the top layer (7 surrogate levels above), rebuilds the two lower trees per signature; the randomizer walk lands in the kept subtree after 128 attempts expected; lifetime limit 427,315 signatures: **an estimate** (the page's, for the Ledger profile at h = 28), not a proved limit |

App 0.6.0, in `ledger-app/` (the P99r app is in `legacy-p99r/ledger-app/`, its builds in `legacy-p99r/dist/`).
**The builds in `dist/` are NOT approved for loading**: `scripts/APPROVED-SHA256` is
empty on purpose, so `scripts/load.sh` refuses them until the user has reviewed them.

## What it costs on the device

Permutations are exact (emulation of the built app, byte-for-byte equal to the reference). Seconds
are **modelled, not measured**: no device ran this app.

| operation | Keccak-f permutations | at 5,957/s (P99r app, measured) | modelled for this binary |
|---|---|---|---|
| key generation | **284,507** | 47.8 s | 49 to 50 s |
| one signature, expected, under a top leaf that has signed | **157,504** | 26.4 s | 27.3 to 27.9 s |
| one signature, expected, the first under a top leaf | **192,898** | 32.4 s | 33.4 to 34.2 s |
| the same signature without the fault countermeasures | 97,205 (page: 97,088; model: 97,960) | 16.3 s | 16.9 to 17.2 s |

- **Per signature, without the countermeasures (97,205)**: randomizer 1, grinding into the kept
  subtree 2^7 = 128 expected (one permutation each; the vectors: 28 to 265 steps; over 400 other
  messages 1 to 1,144 attempts, mean 141), FORS 19,749, WOTS+C counters 3 × 1,719 expected, the two
  lower trees 70,782, the top one-time key 552, verification before release and the counter record
  835 (the verification is 833 permutations in 816 hash calls).
- **Against the model and the page.** lean-sphincs' model (`scripts/scheme.py sign(9, 16 KiB)` with
  LAYERS = (16, 6, 6)) gives 97,960 at 3219d4a's target sum 340 and 97,088 at 338, which is the
  page's figure. The model counts a one-time signature per layer on top of the trees (a derivation
  and the signing chains: 3 × 346 at T = 340) and a partial rebuild of the top subtree for a 16 KiB
  cache (1,104), and no verification; this app takes the two lower signatures from the leaves it
  builds anyway, caches the whole kept subtree in flash and computes the top one-time key whole, to
  compare it with the cached leaf (552), verifies before release (833) and writes the counter (2):
  97,960 − 1,038 − 1,104 + 552 + 835 = 97,205. Against the page's 97,088, which is the model at
  T = 338: + 866 for the three counter searches (1,719.2 expected tries each at T = 340, 1,430.6 at
  338), − 1,032 (its signing chains, 3 × 344), − 1,104, + 552, + 835: 117 more.
- **What the fault countermeasures add** (next section; `tests/signer/costs.py` measures it):

  | countermeasure | permutations | modelled |
  |---|---|---|
  | the FORS key computed twice | 19,749 | 3.4 to 3.5 s |
  | the bottom tree built twice | 35,391 | 6.1 to 6.3 s |
  | the three counter searches run twice | 5,158 expected | 0.9 s |
  | the top-layer tag: read when the walk ends, compared at release | 2 | 0 |
  | **every signature** | **60,299** (the rows are rounded: 5,157.5 and 60,299.5 exactly) | **10.5 to 10.7 s** |
  | the first signature under a top leaf: the middle tree built twice, the tag written | 35,394 more | 6.1 to 6.3 s more |

  A key has 512 top leaves, so 512 of its signatures are "the first under a top leaf": most of a
  key's first 500 signatures (319 expected), 439 of the first 1,000, about 3,500 signatures until
  every top leaf has signed; over the lifetime of 427,315 signatures they are 0.12%.
- **Key generation (284,507, as the app counts it)**: 283,149 for the kept subtree (512 one-time
  keys of 552, 511 nodes), the 7 surrogates and the 7 nodes above them; 334 for the checks of what is
  stored (19 header writes of 2, 37 subtree pages sealed and then checked, 4 each); 1,024 for the 512
  empty tag records (written and read back). The count starts after `KEYGEN`'s first 3 permutations
  (P and SK.prf from the seed, the first header's check): 284,510 in all. The model
  (`scripts/scheme.py keygen(9)` with LAYERS = (16, 6, 6)) is 283,150, the first term with the key
  derivation; the page shows 283,152: its model is of another revision than 3219d4a, and its 2 more
  permutations (the same 2 in its server profile) are not explained here. App 0.5.0 counted
  284,538: 6 more surrogates (12) and a header check of 3 permutations (19).
- **Modelled seconds**: `tests/emu/unicorn_app.py` counts the instructions of the built app under
  Unicorn: 10,628 per permutation in signing, 10,498 in key generation, against 10,089 for the P99r
  app that measured 5,957/s on the device. With the P99r calibration (16.31 to 16.69 ns an
  instruction) that is 5,638 to 5,768 permutations/s. USB and NVM writes are not in the model (one
  signature reads 24 APDUs of 240 bytes; the P99r app measured about 5 ms per APDU and 2.5 ms per
  page write).
- One signing APDU computes at most 64,097 permutations at the app's own step, by the code: a step
  ends with the first unit that reaches 60,000 (so at most 59,999 before its last unit), a unit of
  signing is at most 4,097 (a run of 4,096 walk attempts and the tag read; a run of counters is
  4,096), and SIGN's first APDU adds 1 for the randomizer; about 11 s. Key generation is the same
  at every run: 61,851, then 61,848 three times (4 pages of 15,462), then 37,115. `host/bench.py`
  prints the largest it saw: under Speculos 61,851 in key generation and at most 63,455 in signing
  (the two rehearsals of "Device session", 43 signatures). So a signature is 3 computing APDUs (4
  for the first under a top leaf); the test build's budget is capped at 230,000 (+ one unit of at
  most 15,462), about 43 s.

## Fault countermeasures

**Why.** In this signer profile one-time keys sign more than once: a kept top key signs the root of
its middle tree about 835 times over the lifetime (427,315 / 2^9), a middle key the root of its
bottom tree about 13 times (427,315 / 2^15), a bottom key its FORS key whenever its leaf is drawn
again (2^21 leaves, 427,315 signatures). Each always signs the same value with the same least
counter, so it shows one WOTS+C
codeword. **One transient fault** in the value such a key signs (a wrong hash while a lower tree or
the FORS key is rebuilt) or in its counter search (the least counter missed) would make it sign a
second codeword, in a signature that is consistent with itself: it verifies, so verification before
release does not see it. Two codewords under one WOTS+C key are the precondition of a forgery (the
grafting attack on SPHINCS+ signers). App 0.4.0 had only the verification and the comparison of the
top one-time key with its cached leaf.

**What is checked before a signature can be read** (`src/crypto/lsf_dev.h`, each a compile-time
flag `LSF_CM_*`, all on in `dist/`; honest signatures are byte for byte the same with or without):

| a fault in | would make this key sign another codeword | check |
|---|---|---|
| the FORS trees or their key | the bottom key | the 18 FORS trees are rebuilt from secrets derived again, and the FORS key compared (`LSF_CM_DOUBLE_FORS`) |
| the bottom tree | the middle key | the bottom tree is built twice, the roots compared (`LSF_CM_DOUBLE_BOTTOM`) |
| the middle tree | the top key | **a tag in flash** (`LSF_CM_TOP_TAGS`): the first signature under a top leaf records what its key signed (the middle root and the counter, both as the verifier recomputes them from the finished signature); every later signature under that leaf must sign exactly that |
| a counter search, any layer | that layer's key (same value, another counter) | the search is run a second time from 0 and must stop at the same counter with the same digits (`LSF_CM_COUNTER_RECHECK`) |
| the top one-time key | (a signature that does not verify) | compared with the cached leaf, as before |
| anything else in the signature | (a signature that does not verify) | the whole signature is verified, as before |

Each check that passes sets a bit; the signature is released only if it verified **and** every bit
is set. A failed check answers B003 (a damaged record: B002), releases nothing, wipes the signature
buffer and does not advance the counter.

**The tags** (trust on first use, 16 KB of flash). Building all 512 middle trees at key generation
would cost 18 million permutations, so the expected roots are not stored in advance. Instead:

- Key generation writes one **empty record** per kept top leaf (32 pages of 16 records of 32 bytes:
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
  only begun leaves the stored key's counter and tags untouched (they are cleared and written anew
  in the last unit of key generation), so if the new header is lost the old key comes back whole.

**What this does not cover.**

- **Two faults**: the same wrong value in both computations, or a wrong value together with a
  skipped comparison or a forced check bit. The comparisons are plain (`equal()`, one branch, one
  bit in RAM), not hardened.
- **A persistent fault is not seen by computing twice** (both computations are wrong alike). The
  ones looked at are caught elsewhere: a corrupted seed or P in RAM, or a corrupted Keccak round
  constant (they are copied to RAM), give another top one-time key than the cached leaf, and
  records whose checks fail. This is an argument, not a test.
- **Rollback or rewriting of the flash** (physical access): an older image gives the tags and the
  counter of that time. Not detected, as before.
- **A damaged key header after key generation, then KEYGEN-continue** (known, not fixed; the same
  in app 0.5.0). When key generation ends, the two header slots hold the header that says READY
  and, older by one write, a header that says "key generation, 18 pages done". If the READY header
  no longer passes its check (one damaged byte of its flash page: no APDU can write it, so this
  takes a flash fault or decay), the app falls back to the other one: no key, key generation to be
  resumed. A host that then sends KEYGEN P1 = 1 makes the app repeat the last unit of key
  generation, which clears the counter ring and writes every tag record empty: **the same key comes
  back with its counter at 0 and no tags**. Shown natively on a build with `LSF_LIFETIME=3` (a
  scratch harness with one more command, not a test of this repository): three signatures, the
  fourth refused, one bit of the READY header flipped, one key-generation step, and the same key
  signs three more. The lifetime limit (an estimate, with a margin of 1.2) can so be
  passed, and a top leaf's "first signature" happens again (its middle tree is then built twice,
  so one fault is still seen). A fix changes the store's logic (the READY header written to both
  slots, or a last unit that keeps a ring and tags that are valid for the root it computed), which
  is outside "only the height": it is left to a separate change.
- **A torn write of a tag page** (a power cut inside one of the 544 page writes of a key's life,
  about 1.4 s in all at 2.5 ms a write): up to 16 records of that page may fail their check, and
  those top leaves then refuse. Availability, not security; not testable under Speculos; a
  production design would keep two copies in different pages. What `nvm_write` guarantees across a
  power loss is a question for Ledger.
- **Key generation is computed once**: a fault there gives a consistent other key, or a cached
  leaf that never matches (that leaf refuses). No second codeword, but it is not detected then.
- **Side channels**: nothing is done (no masking; the host can time the device).
- The fault model is transient faults in computed values. Faults on control flow are covered only
  as far as the bounds at the head of each signing phase and the check bits go.

**How it is tested.** A test-only injector (`LSF_FAULT_HOOK`) flips one bit of a leaf next to the
opened one, so that the faulted tree, its root and the released path stay consistent (the fault
verification cannot see), or skips the least counter once, or flips one bit of the top
authentication path as it is copied into the signature (its first node, from the kept subtree, or
its last, a surrogate: the fault verification must see). It is in no build of `dist/`
(`scripts/build.sh` fails if it is; `scripts/load.sh` refuses such a file; INFO's last byte has bit
7 set in such a build). Natively (`tests/signer/faults.py`, also under ASan+UBSan and as Thumb-2
under qemu) and through the APDUs of an emulator-only build under Speculos
(`tests/emu/speculos_faults.sh`): every injected fault is refused with nothing released; with every
countermeasure compiled out the same faults are released as signatures that verify, and one top key
signs two different codewords (the faults in the top path are still refused: the verification
before release is not an option).

## What the app does

- `src/crypto/lsf.c`: the hashes over the PoC's Keccak core (the second version of the Thumb-2
  permutation, `keccak_permute_from`), one-block hashes through templates of the fixed 40-byte head,
  a fast path for chain steps, WOTS+C, FORS, Merkle trees, the digest, the randomizer walk and the
  verifier.
- `src/crypto/lsf_dev.c`: key generation and signing as resumable state machines over a 52 KB store:
  - two header slots written alternately (seed, P, SK.prf, root, the 7 surrogates, progress; a
    format version, a sequence number and a check word), so a torn header write leaves the previous
    header. **Format version 2**: the header of app 0.5.0 (version 1: 13 surrogates, 358 bytes) is
    not a header for this app, so a store written by 0.5.0 has no key here (INFO status 0, 6985 to
    GET_PUBKEY and SIGN); a key generation then writes every page before it reads it, and RESET
    erases the two header pages whole. (A header write is 250 bytes: after a key generation over a
    0.5.0 store, bytes 250 to 357 of the two header pages still hold the end of the 0.5.0 header,
    surrogates and a check word, public values that are never read, until a RESET.) The rest of
    the store has the layout of 0.5.0. **The version stands for the parameter set, not only for
    the layout**: a build with another parameter (the target sum, for instance: same layout, same
    P and root for a seed) must have another version, or it would load this store and its lower
    one-time keys would sign with other counters the roots they have signed. A compile-time
    assertion in `lsf_dev.c` ties version 2 to this set; and a host seed must not be used under
    two parameter sets;
  - the kept subtree (1,023 nodes) in 37 pages of 28 nodes, each with a check word, all checked at
    load: a damaged page means no key;
  - a 32-slot ring of signature-counter records (bound to the key's root, each with a check word);
    the newest valid record counts. The counter is written and read back **before** a signature
    can be read; at 427,315 (the lifetime limit: an estimate, see above) the app refuses to sign
    (B001);
  - 512 tag records, one per kept top leaf, in 32 pages (the fault countermeasures above);
  - key generation in units of one page (28 leaves, 15,462 permutations) with the header
    updated after each: an unplug resumes at the last page. Its last unit clears the counter ring
    and writes the empty tag records, then the header that makes the key usable;
  - signing in units (a run of grinding attempts, a FORS tree, a counter run, a lower-tree leaf, the
    top key, the verification, and the second computations of the fault countermeasures); the top
    one-time key is compared with the cached leaf, and the whole signature is verified before
    release (B003 otherwise; nothing released).
  - 3 KB of stack below each entry point is zeroed at its end.
- `src/main.c`: APDUs INFO (its last byte: the countermeasures compiled in), KEYGEN, GET_PUBKEY,
  SIGN, GET_SIG, GET_STATS (test build), NOP, RESET; no BENCH. Every store access is bounded to the
  store and to one page. Test build "leanSPHINCS final
  TEST": the host gives the seed, the answers carry permutation counts, budgets up to the cap.
  Device build "leanSPHINCS final": seed from the device's random generator, no counts.
  GET_SIG reads the last released signature until a SIGN begins: a SIGN that is refused at its
  begin (B001, the key is at its lifetime) begins nothing, so that signature, already released,
  stays readable (as in 0.5.0).
- Flash 97 KB of 400 KB (code 44 KB, NVM data 53 KB); RAM 8.8 KB of globals; deepest stack of
  32,180 bytes: test build 3,936 by the static estimate (`dist/budget-test.txt`) and 3,936 by the
  emulated high-water mark; device build 3,920 and 3,920 (`dist/budget-device.txt`; the OS's
  interrupt frames are in neither). `scripts/stack-estimate.py` takes a function by its address:
  the compiler's outliner gives one name to several functions, and by name the estimate lost the
  call from `app_main` to key generation in the device build (it said 3,848). Its output is the
  same at every run on the same build.
- Flash wear, against 200,000 erase cycles a page (ST33K1M5), counting one erase per page write: a
  counter-ring page is written 427,315 / 32 = 13,354 times over a key's lifetime (6.7%); a tag page
  17 times per key (once at key generation, once per first signature of its 16 leaves); the header
  and subtree pages only at key generation.

## Build, check, load

```sh
scripts/build.sh                     # dist/leansphincs-final-{test,device}.{apdu,elf}, SHA256SUMS, budget-*.txt
tests/signer/run.sh                  # native (all vectors), ASan+UBSan, a store of app 0.5.0, LSF_LIFETIME=3, LSF_GRIND_UNIT=16 (the walk cut into small units), fault injection and its variants, Thumb-2 + assembly Keccak under qemu-arm
tests/emu/speculos_app.sh            # the apps under Speculos: vectors through APDUs, restarts, refusals, device-mode signatures
tests/emu/speculos_oldstore.sh       # the 0.5.0 test build (from git) writes a store; these builds on it: no key, no fault, key generation works, RESET erases it whole
scripts/build.sh fault && scripts/build.sh   # the emulator's fault-injection build (tests/emu/build/, never dist/), then dist/ again
tests/emu/speculos_faults.sh         # injected faults refused through the APDUs; tags across a restart, a power cut, a damaged record
env/venv/bin/python -I tests/signer/costs.py --cli tests/signer/build/lsf_cli   # permutations by phase, what each countermeasure adds
env/venv-speculos/bin/python tests/emu/speculos_app_stack.py dist/leansphincs-final-test.elf
(cd tests/emu && ../../env/venv/bin/python unicorn_app.py)   # instructions per permutation, modelled seconds
python3 -I tests/signer/evm_check.py --cli tests/signer/build/lsf_cli RECORD   # the EVM verifier for 16 + 6 + 6, generated by lean-sphincs' evm/gen.py (forge, solc 0.8.33); RECORD: the speculos_app.json whose path speculos_app.sh prints in its last line
env/venv/bin/python -I tests/signer/gen_vectors.py > tests/signer/vectors.json   # regenerate the vectors from tests/signer/ref.py
```

The Python tests that import `tests/signer/ref.py` need pycryptodome: `env/venv/bin/python`, as
`run.sh` uses it (the system Python may not have it). `tests/signer/run.sh` (its 0.5.0-store part)
and `tests/emu/speculos_oldstore.sh` take app 0.5.0 from this repository's git history, commit
`c1f3b4d3a8732ed27422fac784c407447a88fbf4`: they need a full clone, and stop with one line in a
source archive or a shallow clone (`LSF_OLDSTORE=0 tests/signer/run.sh` runs the rest and says
what it left out).

`tests/signer/ref.py` is `evm/gen.py`'s `Scheme` copied verbatim at 3219d4a, built with layers
(6, 6, 16), bottom first: `Scheme` is generic in the layer heights, so with these it is the
definition of this variant, and the compatibility oracle. The top height is the only deviation from
3219d4a. If the scheme changes in lean-sphincs, copy it again and regenerate the vectors.

`tests/signer/evm_check.py` takes lean-sphincs at 3219d4a through git (`git archive` into a temporary
directory; the repository is `$LEAN_SPHINCS_REPO`, default a clone named `lean-sphincs` next to this
repository, and is not written to), changes one line of its `scripts/scheme.py`, LAYERS = (22, 6, 6)
to (16, 6, 6), lets its generator `evm/gen.py` write the verifier and run its own Foundry test of it,
then runs that verifier on this app's signatures. A record of another app version (0.5.0's
signatures are 5,826 bytes) is skipped with a line; if no given record is of this variant, it fails.

Loading (only after the user has added the two files' hashes to `scripts/APPROVED-SHA256`; that
file and `scripts/load.sh` are the user's and were not touched for 0.6.0: their comments still say
"app 0.5.0", to be updated at the review):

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
3. `.venv/bin/python host/bench.py --sigs 20 --again 10` (about 1 minute of key generation in 5
   APDUs of at most about 11 s; then 20 signatures of about 34 s, each the first under its top leaf,
   and the first 10 messages signed again, about 28 s each, the cost of a key in use: about 17
   minutes in all; the screen freezes during each APDU). It refuses a build without every
   countermeasure or of another parameter set, checks the public key and the first 4 signatures
   against the vectors, verifies
   every signature, checks that a message signed again gives the same bytes, and writes
   `results/session-final/final-<time>.json` with the wall-clock per APDU, the permutations by
   phase and per APDU (it prints the most one APDU computed) and the rate.
4. Optional, the resume test: run step 3 again after unplugging during key generation (only between
   two APDUs: the script prints each). INFO then shows the pages done; KEYGEN P1=1 continues.
5. Delete the app: `.venv/bin/python -m ledgerblue.deleteApp --targetId 0x33100004 --appName "leanSPHINCS final TEST"`.

The script was rehearsed under Speculos (`--speculos PORT`) with these builds: key and signatures
equal to the vectors; 8 signatures and 5 signed again with the same bytes, counter 13; and 20 and 10,
all 20 the first under their top leaf (4 APDUs each), the 10 again in 3 APDUs each, counter 30; at
most 61,851 permutations in one APDU of key generation, 60,548 and 63,455 in one of signing.

## Verified and not verified

Verified here:

- The C signer reproduces the reference (`Scheme` of 3219d4a with layers 16 + 6 + 6) byte for byte:
  3 keys and 12 signatures (`tests/signer/vectors.json`), in one step and in small steps with the
  device state re-read from
  the store after every key-generation step; natively, under ASan+UBSan, and as Cortex-M33 Thumb-2
  with the assembly Keccak under qemu-arm.
- **The walk resumed across units and steps.** A unit of the walk is 4,096 attempts and the walk is
  128 expected, so no vector reaches a second unit (at h = 34 the vectors' walks went to 37,417).
  A build with `LSF_GRIND_UNIT=16` gives the same 12 signatures (4 of them also under ASan+UBSan):
  every walk then crosses 2 to 17 units, in one step and with one unit a step, where the number of
  steps is the one computed from the units. The app's builds keep 4,096.
- The built apps under Speculos: the vectors through the APDUs, key generation resumed after an
  emulator restart, the key and the counter after a restart, the device build refusing the test
  build's key, host seeds and budgets refused in the device build, a budget over the cap refused
  (B008), wrong lengths refused, no fault-injection APDU in either build of `dist/`.
- **The fault countermeasures**, natively (also under ASan+UBSan and as Thumb-2 under qemu) and
  through the APDUs of the emulator's fault-injection build under Speculos: a faulted FORS key
  (either computation), bottom tree (either computation), middle tree (under a top leaf that has
  signed, and at a first signature in either computation), a skipped least counter at each layer,
  and a disturbed top authentication path (its first node, from the kept subtree, and its last, a
  surrogate, as copied into the signature; under a top leaf that has signed and at a first
  signature) are each refused, nothing released, the counter and the tags unchanged, and the same
  message then signs; a
  signature under a top leaf that has signed has the same top one-time signature as the first; the
  tags survive an emulator restart and a stop right after a tag write; damaged, erased (zeros,
  0xFF) and transplanted records are refused (B002) while other top leaves sign; a key generation
  only begun leaves the stored key's counter and tags intact. With every countermeasure compiled
  out, the same faults are released as signatures that verify (one top key signs two codewords),
  except those in the top path, which the verification still refuses; without the double middle
  tree, a first-use fault is recorded and that leaf then refuses.
  Every variant reproduces the vectors. (The top-path faults are what tests the verification
  before release: a copy of the signer that ignores its verification's result passed every other
  fault test and fails these.)
- The built test app under Unicorn, loaded at another address than its link address (position
  independence): key and signatures equal to the vectors.
- **The EVM verifier for 16 + 6 + 6**, written by lean-sphincs' own generator (`evm/gen.py` at
  3219d4a with the one line LAYERS changed; 3219d4a ships only the verifier of 22 + 6 + 6): the
  generator's Foundry test of it passes (its reference signatures accepted; a bit of every byte, every
  bit of the key, the message and the counters, other lengths, wrong sums and roots refused), and it
  accepts 22 signatures of this app: the 12 vectors, 8 made by the C signer for messages outside the
  vectors, 2 made by the device-mode app under Speculos with a key from its random generator; each is
  refused with one bit flipped (3 places each). `tests/signer/ref.py` accepts them too. Execution gas,
  measured as the generator measures it (a call, the address warm): 88,163 to 88,371, mean 88,260,
  for the 20 signatures that are the same at every run (the vectors and the C signer's); the 2
  device-mode signatures are under a random key and differ at every run (88,265 and 88,266 in the
  last run here; 88,133 in another); 88,279 for the generator's own 4 (816 hash calls). Calldata:
  5,924 bytes, for `verify(P, root, m0, m1, sig)`. The page gives 88,704 gas (822 hash calls, at
  target sum 338) and 5,892 bytes; the same generator at 338 gives 88,688 gas, 822 hash calls and
  5,924 bytes here (run by hand in a copy, not by the script).
- **A store written by app 0.5.0** (h = 34), natively (the 0.5.0 signer built from git c1f3b4d, its
  store copied into this signer's; also under ASan+UBSan and as Thumb-2 under qemu) and under Speculos
  (the 0.5.0 test build of git c1f3b4d makes a key and a signature; its NVM image is given to this
  test build and this device build): no key, nothing signed, no fault; a key generation over it gives
  the vectors of this variant; RESET leaves every byte of the store zero. The same for a store of
  0xFF and of arbitrary bytes, and for a 0.5.0 header relabelled version 2 (its check fails).
- **The header's format version by itself**: this app's own header with the version byte set to
  1, 3, 0 or 255 in both slots and its check word recomputed (so nothing else is wrong with it)
  is no header: no key, nothing signed (`tests/signer/check.py`: natively, under ASan+UBSan and as
  Thumb-2 under qemu). The tests on a 0.5.0 store alone did not show it: they pass without the
  version test, because the old header also fails its check.
- The store: a damaged subtree page means no key and no signature; with both header slots damaged
  there is no key, with one repaired a key is back; a damaged newest counter record leaves the
  previous one; RESET erases all; the counter refuses at the lifetime (a build with
  `LSF_LIFETIME=3`), also after a reset. What the other header slot holds once a key is made, and
  what follows from it, is under "What this does not cover" (a damaged key header).
- `scripts/load.sh` refuses any build whose hashes are not in `scripts/APPROVED-SHA256`, before it
  touches a device: that list has no entry (read again for these builds; the loader itself was not
  run for them). With the 0.5.0 builds it was run: it refused both, and refused a file with the
  fault injector even when listed (on a copy; nothing was sent anywhere). The loader is unchanged.

Not verified:

- **Anything on a device**: no device ran these builds. The seconds above are modelled.
- **The lifetime limit 427,315** is the page's estimate for this profile, not a proved limit; nothing
  here checks it. It is the page's figure for the page's own set, whose target sum is 338; this app
  applies it at target sum 340, assuming that the cover attack it is derived from does not depend
  on the target sum: an assumption, not checked. The Lean proof of lean-sphincs 3219d4a is of
  22 + 6 + 6 and its limit (715,800) does not carry over. The fault countermeasures were designed
  at h = 34: what changes for them at h = 28 is how often each one-time key signs over the lifetime
  (above), not the checks.
- **The safety re-verification the P99r builds had before approval** (an APDU fuzz of about 280,000
  APDUs per build, the ELF comparison against a device-proven build, whole-app emulation with exact
  memory windows): not done for these builds. That is why the allow-list is empty.
- A power cut in the middle of an NVM page write (Speculos cannot tear a write). Every stored page
  carries a check, and the header and counter are written alternately/ring-wise so a torn write
  falls back to the previous record; that is the design, not a test on hardware. A torn write of a
  tag page would make up to 16 top leaves refuse (see "Fault countermeasures").
- A damaged or erased newest counter record lowers the counter by one (the previous record counts);
  an erased ring after signatures would restart it at zero. A rollback of the flash to an older
  content (physical access) is not detected. A damaged READY header followed by KEYGEN P1 = 1
  restarts the counter and the tags of the same key (known, not fixed: "What this does not cover").
- The seed comes from the device's random generator and lives only in the app's flash: uninstalling
  or updating the app loses the key (as in the P99r PoC); no derivation from the recovery phrase.
- Faults beyond one transient fault in a computed value (two faults, a skipped comparison with a
  wrong value, the flash rewritten): see "What this does not cover". No fault was injected on
  hardware: the injector is a software hook in an emulator build.
- Side channels; no on-screen confirmation; the screen freezes during each APDU.

## Notes on the specification

- **The variant.** lean-sphincs 3219d4a defines one set, 22 + 6 + 6. This app changes the top height
  to 16 and nothing else; its definition is `evm/gen.py`'s `Scheme` (generic in the layer heights)
  with layers 16 + 6 + 6. What follows from the height: the signature (5,718 bytes: a top path of 16
  nodes), 7 surrogates (levels 9 to 15) and another root for the same seed (P, the kept subtree and
  every one-time key are the same as at h = 34), and the digest's fields: the index is 28 bits, cut as
  `Scheme.fields` does: 3 bytes for the bottom tree's index (22 bits used; 4 bytes and 28 bits at
  h = 34), 1 byte for its leaf (6 bits), then the 18 FORS indices of 9 bits from bit 32 (from bit 40
  at h = 34).
- **The page** (the h = 28 page of sphincs.art, "144 multi trees": its figures, read from its
  `data.json`, and its text) against this app:

  | | page | here | why |
  |---|---|---|---|
  | layers, n, FORS, chains | 16 + 6 + 6, 18, 18 × 9, 36 × 16 | the same | |
  | target sum | 338 (1,431 tries expected) | 340 (1,719) | this app keeps 3219d4a's. **A signature made at one sum does not verify at the other**: a verifier built from the page's parameters refuses this app's signatures |
  | the verifier's call, calldata | `verify(P, root, m, sig)`, 5,892 bytes | `verify(P, root, m0, m1, sig)`, 5,924 bytes | 3219d4a's message is 36 bytes, in two words; the page's call has one message word (5,892 = 4 + 5 × 32 + 5,728). **A verifier built from the page would refuse this app's signatures on the message's encoding as well** |
  | signature | 5,718 B | 5,718 B | |
  | verification | 839 permutations in 822 calls | 833 in 816 | 2 chain steps fewer per layer at T = 340 |
  | EVM execution | 88,704 gas | 88,163 to 88,371 for our 20 fixed signatures (the generator's vectors: 88,279) | the target sum, mostly: 3219d4a's generator gives 88,688 at 338 with our layers; the 16 gas left are not explained here |
  | key generation | 283,152 | 284,507 | the model at 3219d4a is 283,150. The page is 2 above it, and 2 above it in its server profile too (36,241,410 against `keygen(16)` = 36,241,408): a constant of its key generation, not explained here. The app adds the checks of the store (336 with the first header's, 334 in its count) and the tag records (1,024), and its count leaves out its first 3 permutations |
  | signing | 97,088 (grind 128, lower trees 70,782) | 97,205 without the countermeasures, 157,504 with | see "What it costs on the device" |
  | lifetime, Ledger profile | 427,315, an estimate, for its set (T = 338) | the app's limit, 427,315, at T = 340 | taken from the page; assumed not to depend on the target sum (not checked) |

  The page is built from another revision of the scheme than 3219d4a: its target sum, its
  verifier's call, the 2 permutations of its key generation and 16 gas of its verifier differ. Its
  generator, verifier and proof are not in lean-sphincs 3219d4a, so what else differs (hashing,
  addresses, framing, the message's length) is not known here: this app follows 3219d4a in all of
  them, as the instruction for this variant was (only the top height changes).
  **Open, for the user: which revision the device follows.** As built, the app is 3219d4a with the
  top height 16 (36-byte message, target sum 340) and verifies with the verifier that 3219d4a's
  generator writes for 16 + 6 + 6; it does not interoperate with a verifier built from the page.
  Following the page instead needs its sources, and a new store format version (see the store,
  above).
- `parameters.tex` and `evm/gen.py` agree on everything this port uses (target sum 340, digest
  fields, randomizer walk, address layout, surrogates, kept subtree = the first 2^9 top leaves) at
  22 + 6 + 6; for 16 + 6 + 6 there is no `parameters.tex`.
- `evm/gen.py`'s docstring says its test signatures come from "two keys, whose kept subtrees lie at
  different places of the top layer", while its `keygen` always keeps leaves 0 to 511 (as
  `parameters.tex` says). The port follows `keygen` and `parameters.tex`.
- `parameters.tex` gives the Ledger figures "with a 16 KiB node cache"; this app keeps the whole
  kept subtree (18.4 KB) in flash and none in RAM.
