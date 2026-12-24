# Security of the Rust app: threat model, evidence, what is left

State: 2026-12-20, app 0.9.0, builds `app` (the leanSPHINCS app) and `app-144` (a test build with the older scheme of lean-sphincs commit `898685d`, emulator only). Sections 1 to 5 are the work done without a device, with public emulator phrases. Section 6 is the first
device session.

## 1. What the app protects

| Asset | Where it lives | What must hold |
|---|---|---|
| The recovery phrase and the scheme seed (`SK.seed`, `SK.prf`) | The OS; in the app's RAM during an operation | Never in flash, never in an answer, wiped at the end of every operation and on every exit |
| The signing key's lifetime (130,687 signatures for `app`, 287,700 for `app-144`) | The counter ring in the app's flash | The counter is never below the signatures released by this installation |
| The user's consent | The review screen | No signature byte is readable before the approval of that message; one approval releases one signature |
| What the user sees | The parser and the screens | The screens determine the transaction: two transactions never show the same screens |
| The key cache (public: top subtree, surrogates, tags) | The app's flash | A damaged cache is detected; it never yields a wrong public key or an invalid signature |

## 2. Who attacks, and what the app does about it

| Attacker | In scope | Defence | Evidence |
|---|---|---|---|
| The host (USB or Bluetooth): any APDU, any order, any length | Yes | A fixed protocol; a transaction is parsed whole before anything is shown; a command during a screen is refused (6901); no host command sets a seed, a path, or resets the store | `tests/apdu_fuzz.py`, `requests/tests/random.rs`, `tests/review.py` |
| A user who is tricked: a transaction that displays as another | Yes | The parser accepts one encoding for each transaction and the screens give it back byte for byte | `requests/tests/random.rs` |
| Power loss at any moment | Yes | Two header slots, a counter record written and read back before release, records that carry their own check | `tests/powerloss.c` |
| Flash wear and bit errors | Yes | Every page and record carries a keyed check; the counter does not fall back | `tests/powerloss.c damage` |
| A transient fault during signing (glitch) | Partly | `app-144`: second computations, the top-layer tags, the verification before release. `app`: the tags, the second counter search, the walk run again and the verification before release, without the second computations (4.5) | The engine's suite (`../tests/signer`) for `app-144`; for `app` only the tags, in `tests/tagfault.c` |
| An attacker who reads or writes the app's flash directly | No | None. Such an attacker can put back an older store and with it an older counter. See 4.1 | |
| Side channels on the Keccak code, physical probing | No | Not evaluated. Needs a device and a lab | |
| A malicious or outdated OS | No | The app refuses a firmware that ignores the master string (the two derivations must differ) | `shim/lsf_platform.c` |

## 3. What was tested without a device

All of it runs with `rust/check.sh` (builds first: `rust/build.sh`, and `DEVICE=nanox|stax|flex rust/build.sh`).

### 3.1 Power loss and damaged storage (`tests/powerloss.c`, `powerloss.sh`)

Native, on the engine and the storage policy the app links, for both profiles.

- **Key generation cut at every one of its writes** (154 for `app`, 209 for `app-144`), each write left in
  seven states: not written, written, the page all `FF`, all zeros, half written, random, the record random.
  After each cut, up to three more cuts at the first write of each new start. Result: every case ends with
  the key of the seed, counter 0, and it signs. No case is refused.
- **A signature cut at each of its writes** (the tag of a top leaf's first use, then the counter), at
  counts 0, 1 and around the ring's first turn, in the same seven states: 50 cases per state for `app`, 47 for
  `app-144`. Result: no
  signature is readable from a cut operation; the key loads; the counter is the count before or one above
  it; the same message and another then sign and verify.
- **Every page of a ready store damaged four ways** (one bit, zeros, `FF`, random) at counts 0, 3, 40 and
  70, then the newest records of the counter ring lost one after another, then both headers lost: 1,852
  cases for `app`, 2,892 for `app-144`. Result: the
  store loads with the right key and the exact counter, or one above it, or it is refused. It never loads
  with a lower counter, another key, or as "no key".
- The store never holds the seed or `SK.prf` (checked on every write and after every start).

Changes this testing led to:

1. **The counter no longer falls back.** Before, damage to the newest counter record made the app start
   again one signature lower, with no error. Now a slot after the newest valid record that holds neither
   the record of one ring turn earlier nor an empty slot counts as one signature. A slot never written is
   marked (`LSFE`), so a zeroed or erased page is seen as damage. Cost: no extra write per signature; a
   write that was cut costs one count of the lifetime.
2. **A first header write that is cut no longer blocks the app.** Before, a power loss during the very
   first write of the first key generation left a store the app refused for good. Now header pages that
   are not blank over a ring and tags that were never written are a store without a key.
3. **A store whose headers are lost over a counter that was written is refused.** Before, header pages
   of zeros looked like a clean installation and the app offered to create a key. A key generation from
   another seed (another passphrase) would then have cleared the counter of the key that was there. Now
   "no key" needs a ring and tags that were never written. The engine itself also refuses to begin a key
   over a store it did not load as empty; before, only the Rust shell refused.
4. **A refused transaction leaves no text in the screen buffers** (found by the parser tests).

### 3.2 The transaction parser and the chunk reassembly (`requests/tests/random.rs`)

Random and mutated inputs from a fixed generator (200,000 cases per test by default; run once with
3,000,000). The parser never panics; what it accepts passes the format's rules written again in the test;
the transaction rebuilt from the screens alone equals the input. The reassembly agrees with a model on
random chunk sequences. These are randomised property tests. They are not coverage-guided fuzzing: no
fuzzing engine is installed in this sandbox.

### 3.3 The APDU interface in the emulator (`tests/apdu_fuzz.py`)

About 4,600 commands per run in three phases (no key, a key, a released signature), on all four devices
for `app` and on the Nano S Plus for `app-144`. A model of the protocol gives the status word, the data and
the screen for every command. Each run opens and refuses about 260 reviews, with commands sent during
them. Result: the app always answers or shows the one screen the command asks for; no signature byte is
readable except after the one approval the test gives; the counter moves only by that approval.

Seen and kept as it is:

- A command of another class is answered `6E00` by the SDK before the app sees it, so it does not
  interrupt a transaction being received. Class `B0` is the system's (the SDK answers it).
- An empty frame and frames longer than a short APDU are dropped without an answer; the app stays alive.
- An extended-length frame with a correct length is accepted as the same command.

### 3.4 Review flow against the reference signer (`tests/review.py`)

Keys and signatures byte for byte against the upstream Python reference, the displayed fields, early
approval, repeated rejection, altered signatures and messages: Nano S Plus (both profiles, two phrases),
Nano X, Stax and Flex (`app`), including the touch review.

The older C engine suite (`../tests/signer/run.sh`, the `app-144` scheme, without its Thumb-2 part) was run
after the storage changes, with four of its expectations and two of its mutants updated to the new counter
rule and one mutant added for it: 3,193 checks pass, and each of the 90 mutants makes its test fail.

### 3.5 Stack (`tests/stack.py`)

The deepest stack reached during the review flow and the random APDU flow, measured in the emulator by
filling the stack area and reading it back.

| Build | Stack area | Deepest | Free |
|---|---:|---:|---:|
| `app` Nano S Plus | 26,124 | 8,852 | 17,272 |
| `app-144` Nano S Plus | 27,452 | 5,628 | 21,824 |
| `app` Nano X | 13,816 | 9,164 | 4,652 |
| `app` Stax | 20,928 | 8,852 | 12,076 |
| `app` Flex | 20,928 | 8,852 | 12,076 |

The `app` figures are with the requests of `HYBRID.md`: their 2,048-byte buffer and the parser's working
values are on the stack, which took the deepest point from about 5.7 KB to about 9 KB. The Nano X has under
5 KB left; the buffer can move to static memory to get that margin back.

Bytes. The emulator runs system calls and the OS's side of the screens in host code and models no
interrupt frames: a device adds those. The figure includes the 3,072 bytes the engine wipes below its own
frames.

## 4. What is left

### 4.1 Not solved by this app

- **The counter across installations.** Restoring the phrase on a new installation, an app update that
  erases the app's data, or a second device gives the same key with a counter of zero. The lifetime limit
  is then enforced per installation only. The wallet document's rule (after a restore, move to the next
  index) is not implemented: the app derives account 0, index 0 only. This needs a decision, see 5.
- **An older store put back.** An attacker who can write the app's flash can restore an earlier image, or
  one counter page as it was one ring turn earlier (the test prints this case). Nothing in the app's own
  flash can detect it.
- **The phrase length.** The wallet document requires 24 words. The OS gives the app a derived key and
  not the phrase, so the app cannot check it. The requirement has to be stated to the user.

### 4.2 Loss of availability, by design

- A damaged page of the key cache makes the key refuse to load on this installation (1,312 of the 1,852
  damage cases). Recovery today is a reinstall and a restore, which loses the counter (4.1). The engine
  could rebuild the cache in place from the seed and keep the counter and the tags; that is not
  implemented.
- A damaged tag page refuses the signatures that land on its top leaves; another message signs.
- With every counter record lost, the key is refused for good on this installation.

### 4.3 Not testable in the emulator

- The lock screen: the emulator always reports the PIN as validated. The lock checks are read, not run.
- Disconnection: the emulator does not tell the app that the host went away.
- Real flash behaviour at a power loss (the seven states of 3.1 are a model). On the Nano X a flash page
  is 256 bytes, so each 512-byte store page is two device pages there.
- Whether production firmware honours the custom master string and the path (the app refuses if it does
  not).
- Timing, side channels, fault resistance, responsiveness.

### 4.4 Review still owed

- The work done before approval (at most two reviews per released signature compute with the secret).
- The FFI boundary and the `unsafe` blocks of `src/platform.rs`.
- The optimised Keccak, pending the discussion with Ledger.
- The engine's own suite (`../tests/signer`) runs the `app-144` scheme. Of its fault-injection stages only
  the top-layer tags have a `app` counterpart (`tests/tagfault.c`, written for the compact tag record of
  `FLASH.md`).

### 4.5 Accepted for `app`: no second computations (2026-12-20)

The `app` build computes the FORS key, the bottom tree and the middle tree once. Building each twice and
comparing was half of a signature's work: about 170,000 permutations a signature with them, about 93,000
without (`tests/cost.c`), which on the Nano S Plus is about 32 s against about 18 s.

What the second computations stop: a transient fault that makes a one-time key sign a wrong value, which
together with a later correct signature under the same key lets an attacker forge. To use it an attacker
needs the device, unlocked, and fault equipment. Someone with the unlocked device can already sign anything;
what the fault adds is forgeries after the device is given back. The owner's decision is that this case does
not justify the time.

What stays: the top-layer tags (a top leaf's key signs one middle root only: `tests/tagfault.c`), the second
counter search, the randomizer walk run again, and the verification of the whole signature before release.
A fault at a top leaf's first signature now gives one signature that verifies, and that leaf then refuses
every other. The `app-144` profile keeps every countermeasure. The signatures are the same bytes either way.

## 5. Decisions for the owner

| Decision | Default taken here |
|---|---|
| How a restored wallet learns its index and who authorises the first signature under it | Nothing implemented; account 0 and index 0 fixed |
| The wallet's real transaction format | The requests of a lean-account (`HYBRID.md`); the LSTX demo format is still there |
| Rebuild a damaged key cache in place | Not implemented |
| Flash layout changes (`FLASH.md`) | Applied to `app` on 2026-12-20 |
| Which app the repository's manifest and CI describe | The Rust app: the C app was removed on 2026-12-23 |
| The second computations in `app` | Left out on 2026-12-20 (4.5) |
| Signing for lean-account with ECDSA k1 and leanSPHINCS | In the `app` build, run on a Nano S Plus and on hegota-devnet-0 (`HYBRID.md`, sections 8 to 11) |

## 6. First device session (2026-12-20, Nano S Plus, firmware 1.6.x, a throwaway phrase)

The `app` build of commit `a353dad` (ELF SHA-256 `5fe3d4a7...c8b7c46b`), loaded with `device/load.sh` and
driven by `device/session.py`. Records: `results/device/`.

| Check | Result |
|---|---|
| Production firmware and the master string "leanSPHINCS seed" with the path m/44'/1272979177'/0'/0'/0' | Accepted: the key was created, and the app's own test that the two derivations differ passed |
| Protocol answers and six refusals | As in the emulator |
| The public key on the screen against the host | Equal, confirmed four times |
| Signatures | 14 counted by the device; the 10 the script read verify under the device's key with the upstream reference, and not for another message |
| Rejection | `6985`, no signature readable, the counter unchanged (twice) |
| The counter | Exact across five host sessions, and after quit, unplug, plug in, PIN |
| The device unplugged during a review, before approval (not planned: the cable was pulled) | The key loads, the counter is unchanged, no signature is readable, the app works |
| A full signature approved as soon as the review is there | 29 to 36 s from the transaction to the answer (six runs); 20 to 28 s of it after the approval |
| A signature approved after 45 s of review | The answer comes with the button press |

A second session the same day, after the app was deleted and installed again (`session-20261220-202448`),
ran every step without a stop: key generation took 115.4 s and gave the same public key; 7 signatures, all
verified, one of them after the power cycle; a full signature took 31 to 34 s, 12 to 23 s of it after the
approval. The new installation counts from zero: the 14 signatures of the first one are not in its counter
(4.1).

Not done: the public key against the recovery phrase (the script never sees the
phrase); a power cut during a flash write; the lock; the other devices.

Three stops of the session were the script's or the operator's, not the app's: a read timeout of 0 ms that
waited without limit (twice), an approval given more than four minutes after it was announced, and an
approval where a rejection was asked for.
