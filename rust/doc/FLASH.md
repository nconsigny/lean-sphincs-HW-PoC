# Flash footprint of the Rust app and what could shrink it

State: 2026-12-19, `pr90`. Sizes from the built ELFs; costs counted natively in Keccak permutations
(`tests/cost.c`). No option below is applied. Device times are not measured: at the rate the
earlier design work assumed (about 5,700 permutations a second on a Nano S Plus) 10,000 permutations are
about 1.8 s.

## Where the 163 KB go (Nano S Plus)

| Part | Bytes | Share |
|---|---:|---:|
| Code and constants | 65,536 | 40% |
| Key cache: the kept top subtree, 86 pages | 44,032 | 27% |
| Top-layer tags, 69 pages | 35,328 | 22% |
| Counter ring, 32 pages | 16,384 | 10% |
| Two key headers | 1,024 | |
| One spare page after the store | 512 | |
| Other data the SDK keeps in flash | 584 | |
| **Total** | **163,400** | |

Stax and Flex carry about 24 KB more code and constants (the touch screens): about 187 KB.

## Options

| # | Change | Saves | Signing | Key generation | Fault protection | Endurance |
|---|---|---:|---|---|---|---|
| 1 | Counter ring of 8 pages instead of 32 | 12.3 KB | Same | 24 writes fewer | Same | 16,336 writes a page over the lifetime |
| 2 | Tag record of 10 bytes (kind, zero, the 8-byte check) instead of 34 | 24.6 KB | Same | 48 writes fewer | The check already covers the root and the counter; a fault must then collide on 64 bits | Same |
| 3 | No tags at all | 35.3 KB | +12% on a top leaf that has signed before | About the same | The middle tree is computed twice at every signature instead | One write a signature instead of two at a first use |
| 4 | 25 nodes a cache page instead of 24 | 2.0 KB | Same | 4 writes fewer | Same | Same |
| 5 | Drop the spare page | 0.5 KB | Same | Same | Same | Same |

Measured for option 3 (400 signatures each):

| Build | First use of a top leaf | Top leaf that has signed |
|---|---:|---:|
| With tags (today) | 169,859 permutations, 2 writes | 151,218 permutations, 1 write |
| Without tags | 170,001 permutations, 1 write | 170,001 permutations, 1 write |

The key keeps 1,024 top leaves. In the 400 signatures above, 58 landed on a leaf that had signed; over a
key's life almost all do. So option 3 gives up about 18,800 permutations a signature in the long run.

## Reading

- Options 1, 2, 4 and 5 together bring the Nano S Plus build from 163 KB to about 124 KB with no change in
  signing time.
- Option 1 keeps a wide margin if a page endures the 200,000 cycles recorded for the earlier device
  work: 16,336 writes a page. The counter's no-fallback rule works with any ring of two pages or more. A
  ring of 4 pages would save 14.3 KB at 32,672 writes a page.
- Option 2 changes the format of a fault countermeasure. It needs the engine's fault tests re-run and a
  review before it is taken.
- The kept subtree cannot shrink without changing the profile: the lifetime limit is proved for 1,024 kept
  leaves.
- Options 1 to 4 change the store layout, so a key made before them is not loaded after them. No key
  exists on a device today.
- Code size was not worked on: the build already optimises for size with link-time optimisation.
