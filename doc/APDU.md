# leanSPHINCS Ledger app 0.8.0: APDU specification

This is the command interface of the app in `ledger-app/` (Ledger Nano S Plus), which signs with leanSphincs as
lean-sphincs commit 898685d defines it, "standard users" profile: a public key of 36 bytes (P ‖ root), a message
m of 36 bytes, a signature of 5,646 bytes. The design is `doc/DESIGN.md` (section 4 is this document's source);
the transaction format is `doc/TRANSACTION.md`.

No build of this app is approved for loading on a device, and nothing in this document was run on one: where a
behaviour is "seen", it was seen under the Speculos emulator.

Short APDUs: `CLA INS P1 P2 Lc data`. Integers are big-endian. `‖` is concatenation. An answer is `data ‖ SW`,
`SW` being the two-byte status word.

Two command sets:

| CLA | set | builds |
|---|---|---|
| `0xE0` | the app's commands (section 1) | every build |
| `0xE1` | the test command set (section 5): host seeds, signatures without a screen, statistics | TEST builds only (`LSF_TEST_MODE=1`, app name "leanSPHINCS final TEST" or "... FAULT"); any other build answers `0x6E00` |
| `0xB0` | Ledger's own commands, answered by the SDK in every app: `B0 01 00 00` (name and version), `B0 A7 00 00` (exit). The app's code never sees them | every build |

## 1. Commands of every build (CLA `0xE0`)

| INS | name | P1 | P2 | data | answer data | answer |
|---|---|---|---|---|---|---|
| `0x03` | GET_VERSION | 0 | 0 | none | major, minor, patch: `00 08 00` | at once |
| `0x04` | GET_APP_NAME | 0 | 0 | none | the name, ASCII ("leanSPHINCS final") | at once |
| `0x05` | GET_PUBLIC_KEY | 0: silent; 1: show and confirm | 0 | none | P (18) ‖ root (18) | P1 = 0: at once. P1 = 1: after the user's choice |
| `0x06` | SIGN_TX | chunk index, 0 = first | `0x80`: more chunks follow; `0x00`: last chunk | bytes of the transaction | not last: none. Last: m (36) ‖ signature length (2) = `16 0E` (5,646) | not last: at once. Last: after the user's choice and the signature |
| `0x07` | SIGN_HASH | 0 | 0 | m (36) | m (36) ‖ signature length (2) = `16 0E` | after the user's choice and the signature |
| `0x08` | GET_SIGNATURE | chunk i, 0 to 23 | 0 | none | signature bytes [240 i, min(240 i + 240, 5646)): 24 chunks, the last of 126 bytes | at once |
| `0x09` | GENERATE_KEY | 0: no usable key yet; 1: destroy the stored key and make a new one (flash-seed builds only) | 0 | none | P (18) ‖ root (18) | after the user's consent and the key generation |
| `0x0A` | GET_KEY_INFO | 0 | 0 | none | 13 bytes, below | at once |

Checks common to all, in this order: a CLA that is not the build's: `0x6E00`; an INS that is not in the table:
`0x6D00`; P1 or P2 not as the table says: `0x6A86`; Lc not as the table says: `0x6A87`; an APDU whose length does
not agree with its Lc: `0x6A87`.

### 1.1 GET_PUBLIC_KEY (`E0 05`)

- P1 = 0 returns the key of the current recovery phrase without a screen.
- P1 = 1 shows the key on the device ("Verify leanSPHINCS public key", then "0x" and 72 hexadecimal characters
  over two pages, then Confirm and Cancel). The key is returned only after Confirm; Cancel answers `0x6985`.
- Without a usable key for the current recovery phrase (nothing stored, a key generation not finished, a damaged
  key, a key whose counter is lost, or a stored key that belongs to another recovery phrase or passphrase):
  `0xB007`, at once and with no screen. When the seed cannot be obtained from the device: `0xB00C`.
- "The current recovery phrase" is looked at again at every GET_PUBLIC_KEY, GET_KEY_INFO, GENERATE_KEY, SIGN_TX
  and SIGN_HASH: the device derives its seed and checks that the stored key is that seed's, so a key stored under
  one passphrase is not given out after the device was unlocked under another.

### 1.2 SIGN_TX (`E0 06`)

The payload is a transaction "LSTX version 1" of 55 to 510 bytes (`doc/TRANSACTION.md`), sent in one or several
chunks.

- P2 is `0x80` or `0x00`, else `0x6A86`.
- P1 = 0 starts a new reception and wipes what was received before. P1 = k > 0 is accepted only if a reception is
  in progress and k is the next index, else `0x6A86` and the reception is wiped. At most 255 chunks (indices 0 to
  254).
- An empty chunk with P2 = `0x80`: `0x6A87`. A running total over 510 bytes: `0x6A87`, and the reception is wiped.
- A chunk that is not the last is answered `0x9000` with no data.
- At the last chunk the device parses the payload (`0x6A80` if it does not parse, at once), derives
  m = Keccak-256(payload) ‖ `4C 53 54 01` itself (the host never supplies m), checks that it can sign (section 3:
  `0xB007`, `0xB00C`, `0xB001`, `0xB002`, at once and with no screen), then shows the review: "Review transaction
  to send LSX", then Amount, To, Max fees, Chain ID, Nonce, and the memo when there is one, then "Sign transaction"
  and "Reject transaction". The memo is shown in pages of three lines of at most 11 characters that the device
  cuts itself, "Memo" or "Memo (1/n)" to "Memo (n/n)"; a line break is never a space (`doc/TRANSACTION.md`
  section 4). A memo that could not be shown without ambiguity does not parse (a space first, last or twice in a
  row, among others: `doc/TRANSACTION.md` section 1).
- The answer comes after the user's choice: `0x9000` with m ‖ `16 0E` once the signature is made and released;
  `0x6985` if the user rejects; an error's status word otherwise. The host checks the returned m against its own
  derivation, then reads the signature with GET_SIGNATURE.
- The device computes the signature in slices while the review is on screen, and finishes it after the approval
  behind "Signing n%". Nothing of a signature can be read before the approval, and the answer does not depend on
  how far the computation was when the user chose: an error met during the review is reported only when the
  user chooses (approve: the error's status word; reject: `0x6985`). Between two released signatures at most two
  signing requests compute before approval; a third in a row computes only after its approval (the answer and
  the signature are the same, the progress screen lasts longer).
- **What runs before every review, whatever the build and the count above**: the check that the device can sign
  is the signature's own first step. It derives the seed, checks that the stored key is that seed's (one
  permutation), and begins the signature: two permutations with the secret key, the second on the host's m (the
  base of the signature's randomizer). When nothing more may be computed before the approval, what the begin left
  in RAM is wiped before the review is shown and the signature is begun again after the approval. So "nothing is
  computed before approval" means: nothing beyond these two permutations, once for each review that is shown
  (`doc/DESIGN.md` 7.7).

### 1.3 SIGN_HASH (`E0 07`): a raw message, blind signing

- An m whose bytes 32 and 33 are `4C 53` ("LS") is refused with `0xB00B`: every m the device derives itself
  (SIGN_TX) has them, so a blind-signed m is never the m of a transaction.
- With the setting "Blind signing" off (the default): `0xB00A` at once; the device then shows "This message
  cannot be clear-signed" with the choices "Go to settings" and "Reject message". No answer is owed while that
  screen is up: the next command is handled normally.
- With the setting on: the device shows Ledger's "Blind signing ahead" warning, then "Review message" with Hash
  = "0x" and the 64 hexadecimal characters of m[0..32) and Domain = "0x" and the 8 characters of m[32..36), then
  the sign and reject pages. The answer is as SIGN_TX's. (Seen under the emulator, and the SDK's doing: the
  warning itself is followed by a page that reads "Reject transaction", although the review is a message's; the
  review's own last page reads "Reject message".)

### 1.4 GET_SIGNATURE (`E0 08`)

Works only after a SIGN_TX or SIGN_HASH answered `0x9000`, and until the next command that starts an operation
(section 2, rule 5) or the app exits. The 24 chunks can be read in any order and again. Otherwise: `0xB005`.

### 1.5 GENERATE_KEY (`E0 09`)

Never without a confirmation on the device. The key is the key of the device's recovery phrase (and passphrase):
the same phrase gives the same key again on any device with this app at the same scheme revision and parameter
set. Its signature count does not come back: it lives in this installation's storage only.

| key state (GET_KEY_INFO) | P1 = 0 | P1 = 1 |
|---|---|---|
| 0 no key; 4 damaged; 6 no counter record and no trace of a signature | consent "Create signing key" | `0x6A86` |
| 1 key generation interrupted, for the current recovery phrase | consent "Finish key creation" | `0x6A86` |
| a stored key of another recovery phrase or passphrase (reported as state 0) | consent "Replace stored key" | `0x6A86` |
| 2 ready | `0xB009` | `0xB009` (flash-seed build: consent "Destroy current key") |
| 7 the counter is lost and the key has signed | `0xB002` | `0xB002` (flash-seed build: consent "Destroy current key") |
| 5 the seed cannot be obtained | `0xB00C` | `0xB00C` |
| a TEST build | `0xB006` | `0xB006` |

After the consent the device shows "Generating key n%" (about 100 s on a device by the model of `doc/DESIGN.md`
8.1; nothing was measured on one) and answers `0x9000` with P ‖ root; a refusal answers `0x6985`; an error its
status word. There is no cancel once it runs. If it is interrupted (the device unplugged), the next
GENERATE_KEY offers "Finish key creation" and continues from the last page written.

### 1.6 GET_KEY_INFO (`E0 0A`)

13 bytes: key state (1) ‖ signatures made (4) ‖ lifetime (4) = 287,700 ‖ flags (1) ‖ countermeasures (1) ‖ key
generation per mille (2).

- Key state: 0 no key for the current recovery phrase; 1 key generation interrupted; 2 ready; 4 damaged (a page of
  the stored key failed its check, or the store was written by another build mode); 5 the seed cannot be
  obtained; 6 no valid counter record and no trace of a signature (a key generation repairs it); 7 the counter is
  lost and the key has signed (it cannot sign again). **A stored key that belongs to another recovery phrase or
  passphrase is reported as 0**, with a count of 0: the device says so on its own screen only. The value 3 is
  never sent.
- Signatures made: this installation's count, 0 unless the state is 2. It restarts at 0 after an app update, a
  reinstall or a restore on another device: it understates the key's use then.
- Flags: bit 0 TEST build; bit 1 the seed is kept in flash (TEST and flash-seed builds); bit 2 blind signing
  enabled; bit 3 a released signature can be read; bit 7 fault-injection build (emulator only).
- Countermeasures: the fault countermeasures compiled in, `0x3F` in every build that is not a test variant.
- Key generation per mille: 0 to 1000 for states 1 and 2, else 0.

## 2. Sequencing rules

1. **Chunks**: section 1.2.
2. A command other than the expected next chunk while a reception is in progress wipes the reception, then is
   handled normally. So does an APDU that does not parse (`0x6A87`), and a packet that is not an APDU of a type
   the app receives (`0x6901`). Ledger's own `0xB0` commands are answered by the SDK before the app's code: the
   app does not see them, and they do not wipe a reception.
3. Nothing is computed with the secret key before the last chunk is in and the whole payload has parsed.
4. **One operation at a time, and no cancel from the host.** While an answer is owed (a review, a consent or a
   progress screen is up) every APDU is answered `0x6901` by the SDK; the app does not see it and the pending
   operation is not disturbed. A review ends by the user's choice on the device and by nothing else.
   **A host must not send a command while one is pending**: under the emulator, a command sent while the very
   last slice before the answer was running got no reply at all (15 of 24 tries in one run). The pending answer
   came all the same, and the command was not run: it was dropped before the app saw it (`doc/DESIGN.md` 7.5).
5. **A released signature is wiped** by the next SIGN_TX first chunk (P1 = 0), SIGN_HASH, GENERATE_KEY,
   GET_PUBLIC_KEY with P1 = 1, by a test command that starts an operation (section 5), and when the app exits;
   each wipes it before it does anything else, also when the command is then refused (for its P2 or its length,
   for instance).
6. GET_VERSION, GET_APP_NAME, GET_KEY_INFO, GET_PUBLIC_KEY with P1 = 0 and GET_SIGNATURE never change the signing
   state (except by rule 2).
7. While the device is locked and no answer is owed, the SDK answers every APDU `0x5515`. If the device locks
   during a pending operation, the operation is kept and nothing is computed, derived or released until it is
   unlocked; the secret values in RAM are wiped at the lock, so a signature is then computed after the approval
   and a key generation continues from its last page.

What a host can observe before the user's choice: only the delay of the SDK's `0x6901` refusals (up to one slice,
about 0.1 s on a device by the model), which tells roughly whether the device is still computing. Nothing secret
was found in it (`doc/DESIGN.md` 7.6).

## 3. Status words

| SW | name | when |
|---|---|---|
| `0x9000` | success | |
| `0x6985` | conditions not satisfied | the user rejected on the device (a review, the public key, a consent). Nothing else under CLA `0xE0` uses it |
| `0x6A86` | incorrect P1 or P2 | wrong P1 or P2, a chunk index out of order, a 256th chunk |
| `0x6A87` | wrong data length | wrong Lc, an empty chunk with more to come, a payload over 510 bytes, an APDU that does not parse |
| `0x6A80` | incorrect data | the transaction does not parse (also an empty payload, and a memo that breaks the rule of its spaces) |
| `0x6D00` | invalid INS | |
| `0x6E00` | invalid CLA | also CLA `0xE1` in a build that is not TEST |
| `0x6901` | command not accepted | sent by the SDK while an answer is owed; by the app for a packet that is not an APDU of a type it receives |
| `0x5515` | device locked | sent by the SDK while the device is locked |
| `0xB001` | lifetime | the key has made its 287,700 signatures |
| `0xB002` | store | a stored record failed its check (for a first-use record: that leaf of the key refuses for good), or the key has no valid counter record |
| `0xB003` | fault | a fault check failed (in the signing engine, on the approval, on the message kept during the review); nothing released |
| `0xB004` | ceiling | 2^24 attempts without success |
| `0xB005` | sequence | nothing to read (GET_SIGNATURE), no such operation, or a packet reached the app while it owed an answer |
| `0xB006` | not available | a command that this build does not have (GENERATE_KEY in a TEST build; test-only data in another build) |
| `0xB007` | no key | no usable key for the current recovery phrase: nothing stored, a key generation not finished, a damaged key, or a stored key of another recovery phrase |
| `0xB008` | over cap | TEST builds: a budget over its cap |
| `0xB009` | key exists | GENERATE_KEY while a usable key exists and replacement is not allowed |
| `0xB00A` | blind signing disabled | SIGN_HASH while the setting is off |
| `0xB00B` | reserved domain | SIGN_HASH with an m of the device-derived class |
| `0xB00C` | seed | the seed cannot be obtained from the device: the derivation was refused, failed, or answered a key of 32 zero bytes |

Under CLA `0xE1` (section 5) the words of app 0.7.0 are kept: `0x6700` for a wrong length, `0x6985` for "no key".

Errors of a signature, by when they are answered:

| when | status words |
|---|---|
| at once, with no screen (the request cannot start) | `0x6A80`, `0xB007`, `0xB00C`, `0xB001`, `0xB002`, `0xB00B`; `0xB00A` (then the choice screen of 1.3) |
| at the user's choice (met during the review, kept until then) | approve: the kept word (`0xB003`, `0xB002`, `0xB004`, `0xB005`); reject: `0x6985` |
| after the approval, behind the progress screen | `0xB003`, `0xB002`, `0xB001`, `0xB00C`, `0xB005` |

## 4. Sequences

### 4.1 A key, once

```
E0 0A 00 00            -> 00 00000000 000463D4 00 3F 0000  9000      state 0: no key
E0 09 00 00            (the device shows the consent; nothing is answered yet)
                       ... the user accepts; "Generating key n%" ...
                       -> P (18) ‖ root (18)  9000
E0 05 00 00            -> P (18) ‖ root (18)  9000
```

### 4.2 A transaction

```
E0 06 00 80 Lc <first bytes>     -> 9000                    (only when the payload is over 255 bytes)
E0 06 01 00 Lc <last bytes>      (the device shows the review; nothing is answered yet)
   any command meanwhile         -> 6901  (from the SDK; the review is not disturbed)
                                 ... the user approves; "Signing n%" ...
                                 -> m (36) ‖ 16 0E  9000
E0 08 00 00 ... E0 08 17 00      -> 23 x 240 bytes and 126 bytes, each with 9000
```

A rejection: `-> 6985`; the signature count does not move, and GET_SIGNATURE answers `B005`.

### 4.3 A raw message

```
E0 07 00 00 24 <m>               -> B00A                    (setting off; the device shows the choice of 1.3)
   ... the user enables "Blind signing" in the app's settings ...
E0 07 00 00 24 <m>               (warning, review; nothing is answered yet)
                                 -> m (36) ‖ 16 0E  9000
E0 08 ii 00, ii = 00 .. 17       -> the signature
```

### 4.4 States, as the host sees them

```
idle --SIGN_TX chunk 0, more--> receiving --SIGN_TX chunk k, last--+
idle --SIGN_TX chunk 0, last---------------------------------------+--> review (an answer is owed)
idle --SIGN_HASH---------------------------------------------------+
idle --GET_PUBLIC_KEY, P1 = 1--> public key shown (owed)      idle --GENERATE_KEY--> consent (owed)

an answer is owed: every APDU gets 6901 from the SDK, until the device answers
   signature       approved, every check passed: 9000 + m + length --> released
                   rejected: 6985 --> idle          error: its status word --> idle
   public key      confirmed: 9000 + key --> idle   cancelled: 6985 --> idle
   key generation  done: 9000 + key --> idle        refused: 6985 --> idle     error: its status word --> idle

released --GET_SIGNATURE, GET_VERSION, GET_APP_NAME, GET_KEY_INFO, GET_PUBLIC_KEY with P1 = 0--> released
released --a command of rule 5--> the signature is wiped, then as from idle
```

## 5. TEST builds: the test command set (CLA `0xE1`)

A TEST build has every command of section 1 (GENERATE_KEY answers `0xB006`) and, under CLA `0xE1`, the command
set of app 0.7.0 with the same INS numbers, data, answers and status words. **Not for a real key**: the host
gives the seed, signatures are made without a screen, and the answers carry permutation counts. Keys made by a
TEST build are refused by every other build.

| INS | name | P1, P2, data | answer data |
|---|---|---|---|
| `0x01` | INFO | 0, 0, none | 22 bytes: version (3) ‖ the parameters (11 bytes, `12 12 05 05 10 0A 24 10 01 54 0A`: n, the three tree heights 18, 5 and 5, k, a, v, the chain length, the target sum on 2 bytes, the kept bits) ‖ key status (0 none, 1 key generation, 2 ready) ‖ signatures made (4) ‖ flags ‖ key-generation pages done ‖ countermeasures |
| `0x02` | KEYGEN | P1 = 0: seed (32): begin and a first step. P1 = 1: a step; optional data: budget (4), 1 to 230,000 | 1 more / 0 done ‖ permutations of this APDU (4) ‖ total (4) |
| `0x03` | GET_PUBKEY | 0, 0, none | P (18) ‖ root (18) |
| `0x04` | SIGN | P1 = 0: m (36): begin, approved at once, and a first step. P1 = 1: a step; optional budget (4) | 1 more / 0 ready ‖ permutations of this APDU (4) ‖ total (4) |
| `0x05` | GET_SIG | P1 = chunk i, 0 to 23 | signature bytes [240 i, 240 i + 240) |
| `0x06` | GET_STATS | 0, 0, none | permutations of the last operation: total (4) and nine phases (9 x 4) |
| `0x08` | NOP | 0, 0, none | none |
| `0x0A` | RESET | 0, 0, "RESET" | none: erases the key, the counter and the first-use records |
| `0x0B` | FAULT | P1 = the point, fault-injection build only (emulator only) | none |
| `0x0C` | GET_SCHED_STATS | 0, 0, none | 8 x 4 bytes, for the last operation driven by the screen (a SIGN_TX, SIGN_HASH of CLA `0xE0`): ticks seen, slices run and permutations done before approval; ticks, slices and permutations after approval; the largest slice in permutations before and after approval |
| `0x0D` | SET_SLICE | 0, 0, review budget (4) ‖ finish budget (4), each 50 to 2,500 | none; RAM only, until the app exits |
| `0x0E` | DERIVE_PROBE | 0, 0, none | the result code (4) of one SLIP-21 derivation for the TEST build's own label; nothing is kept |

- INFO's flags: `0x01` TEST build; `0x04` a ready key without a valid counter record (not loaded); `0x08` a key
  generation runs; `0x10` a signature runs; `0x20` a signature can be read; `0x40` the store is another build
  mode's; `0x80` the stored key failed its check.
- Status words: `0x6700` wrong length; `0x6A86` wrong P1 or P2; `0x6985` no key; `0xB001` to `0xB005` as in
  section 3; `0xB006` KEYGEN without a host seed; `0xB008` a budget over its cap (KEYGEN and SIGN steps: 230,000;
  SET_SLICE: outside 50 to 2,500); `0x6D00` an INS that is not in the table.
- KEYGEN with P1 = 0, SIGN with P1 = 0 and RESET start an operation: each wipes a released signature before its
  own checks, also when it is then refused for its P2, its length or its data (rule 5 of section 2). A signature
  made through `E1 04` is read through `E1 05`, never through `E0 08`; `E1 05` also reads a signature released
  through the screen.
- GET_SCHED_STATS counts a slice when a step of the engine did at least one permutation; the two permutations of
  a signature's begin are counted with the permutations (before approval when the request is checked, after it
  when the signature is begun again), not as a slice.
