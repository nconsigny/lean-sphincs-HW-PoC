# Flash footprint of the Rust app

State: 2026-12-20, `pr90`. Sizes from the built ELFs; costs counted natively in Keccak permutations
(`tests/cost.c`). Device times are not measured: at the rate the earlier design work assumed (about 5,700
permutations a second on a Nano S Plus) 10,000 permutations are about 1.8 s.

## What changed

The `pr90` store went from 96,768 to 57,856 bytes. The Nano S Plus build went from 163.4 KB to 123.5 KB of
flash. Signing costs the same number of permutations and writes as before. Key generation makes 154 page
writes instead of 232.

| Change | Saves | What it costs |
|---|---:|---|
| Counter ring of 8 pages instead of 32 | 12,288 | A ring page is written once every 8 signatures: 16,336 writes over the key's 130,687 signatures |
| Tag record of 10 bytes (its check, its kind, a zero) instead of 34 | 24,576 | A tag no longer holds the root and the counter it stands for; see below |
| 25 nodes a cache page instead of 24 | 2,048 | Nothing |
| No spare page after the store | 512 | Nothing |

The header format version is 6. A `pr90` store of version 5 is not loaded; no such key exists on a device.
The `stand` profile keeps its layout: it shares its store format with the C app 0.8.0 and that app's tests.
Only its spare page went.

On 2026-12-23, with the requests of `HYBRID.md` and the ECDSA key, the builds are larger by their code alone (the
store is the same): 147,011 bytes on the Nano S Plus, 149,315 on the Nano X, 170,758 on Stax, 170,808 on Flex. The
table below is of 2026-12-20.

## Where the flash goes now

| Part | Nano S Plus | Nano X | Stax, Flex |
|---|---:|---:|---:|
| Code and constants | 65,024 | 66,048 | 89,088 |
| Key cache: the kept top subtree, 82 pages | 41,984 | 41,984 | 41,984 |
| Top-layer tags, 21 pages | 10,752 | 10,752 | 10,752 |
| Counter ring, 8 pages | 4,096 | 4,096 | 4,096 |
| Two key headers | 1,024 | 1,024 | 1,024 |
| Other data the SDK keeps in flash | 584 | 328 | 623 |
| **Total** | **123,464** | **124,232** | **147,567** |

Bytes. Flex differs from Stax by a few hundred bytes.

## The compact tag record

A tag says what a top leaf's one-time key signed at its first signature, so that the key never signs
anything else. The record used to hold that middle root, its counter and an 8-byte keyed check over both.
It now holds the check alone. At each later signature the engine computes the check of the root and
counter it is about to sign and compares it with the record.

- A fault that makes a tagged leaf's key sign another root must now also hit the same 64-bit check.
- A tag that is damaged and a tag of another root can no longer be told apart. Both refuse the signature.
- "Has this key signed?" (asked when the counter is lost, or when a key is made again) now looks at a
  record's kind alone. A record damaged into the shape of a tag says "has signed", which only refuses.

`tests/tagfault.c` (run by `native.sh`) injects faults into the middle tree's signing key under a leaf that
has signed and at a leaf's first signature, and damages the records: every case is refused with nothing
written. The same test on an engine whose tag comparison always agrees releases a signature that
verifies, so the test depends on the comparison.

## The ring's endurance

16,336 writes a page over the key's lifetime, against the 200,000 cycles a page recorded for the secure
element in the earlier device work: a factor of 12. The counter's no-fallback rule works with any ring of
two pages or more. The header asserts that a page sees fewer than 20,000 writes.

On the Nano X a flash page is 256 bytes (512 on the others), so a store page is two device pages there.
The power-loss test's "half written" state covers a cut between the two.

## Not taken

| Option | Would save | Why not |
|---|---:|---|
| No tags at all | 10.8 KB more | Every signature would build the middle tree twice: 170,001 permutations instead of 151,218 on a leaf that has signed (+12%) |
| A smaller kept subtree | Half of the cache and the tags for each level | The lifetime limit is proved for 1,024 kept leaves |
| Code size | Unknown | The build already optimises for size with link-time optimisation |
