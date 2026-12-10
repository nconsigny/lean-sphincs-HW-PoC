# The transaction "LSTX version 1"

What the app's SIGN_TX command (INS `0x06`, CLA `0xE0`) accepts, what it signs, and what the device shows.
This is the specification of the format; `doc/DESIGN.md` sections 5.1, 5.2 and 9.5 are its source, and
`doc/APDU.md` describes the command around it.

LSTX is a **demonstration format**. It carries what a review must show (an amount, a destination, the fees)
and belongs to no chain: it has a chain id field, but the device cannot know which chain that number names, so
the unit is called LSX, the unit of this format, and no ticker of a real chain is shown.

**Kinds not handled: everything else.** The app clear-signs this one format and nothing else: no Ethereum
transaction (legacy, EIP-1559, EIP-4844), no ERC-4337 user operation, no EIP-712 message, no token transfer, no
contract call. A payload that is not a valid LSTX version 1 is refused with `0x6A80` and nothing is computed.
A raw 36-byte message can be signed only through SIGN_HASH, behind the "Blind signing" setting, and never one
whose bytes 32 and 33 are `4c 53` ("LS", the class of the messages the device derives itself, section 3).

## 1. Layout

All integers are big-endian. Every field has one encoding (no variable-length integer): one displayed content,
one byte string.

| offset | bytes | field | rule |
|---|---|---|---|
| 0 | 1 | version | must be `0x01` |
| 1 | 8 | chain id | any |
| 9 | 8 | nonce | any |
| 17 | 20 | to | any 20 bytes |
| 37 | 8 | value | in units of 10^-9 LSX, the unit of this demonstration format |
| 45 | 8 | max fee | same unit |
| 53 | 2 | memo length L | 0 to 455 |
| 55 | L | memo | every byte 0x20 to 0x7E |

- The total length is 55 + L, from 55 to `MAX_TX_LEN` = 510 bytes.
- The parser accepts a payload only if it is consumed exactly: a byte after the memo is an error, as is a
  missing one.
- The memo is printable ASCII only: a byte under `0x20` or over `0x7E` (a control character, DEL, anything
  that is not ASCII) is an error, so what the device shows is every byte of it.

The parser is `transaction_deserialize()` in `ledger-app/src/transaction/deserialize.c`. Its results, in the
order it checks them:

| status | when |
|---|---|
| `WRONG_LENGTH_ERROR` | more than 510 bytes (checked first) |
| `VERSION_PARSING_ERROR` | no byte at all |
| `VERSION_ERROR` | a version other than `0x01` |
| `CHAIN_ID_PARSING_ERROR`, `NONCE_PARSING_ERROR`, `TO_PARSING_ERROR`, `VALUE_PARSING_ERROR`, `FEE_PARSING_ERROR` | the payload ends inside that field |
| `MEMO_LENGTH_ERROR` | the payload ends inside the memo length, or L is over 455 |
| `MEMO_PARSING_ERROR` | fewer than L bytes after the memo length |
| `MEMO_ENCODING_ERROR` | a memo byte outside `0x20` to `0x7E` |
| `WRONG_LENGTH_ERROR` | bytes after the memo |
| `PARSING_OK` | the transaction is valid |

SIGN_TX answers every status but `PARSING_OK` with `0x6A80` (`SWO_INCORRECT_DATA`).

## 2. Reception in chunks

A payload longer than one APDU is sent in chunks (`doc/DESIGN.md` 4.4, rule 1;
`ledger-app/src/apdu/reassembly.c`):

- P1 is the chunk's index, 0 for the first; P2 is `0x80` when more chunks follow and `0x00` for the last.
  Any other P2: `0x6A86`.
- P1 = 0 always starts a new reception and wipes what was received before. A chunk with P1 = k > 0 is
  accepted only if a reception of the same command is in progress and k is the next index (no chunk
  repeated, none skipped), else `0x6A86`. At most 255 chunks (indices 0 to 254).
- A chunk with no data and P2 = `0x80` is `0x6A87`. The running total must stay at or under 510 bytes, else
  `0x6A87`.
- Every error wipes the reception: the host starts again with P1 = 0. Any other command while a reception is
  in progress also wipes it.
- After the last chunk the reception is closed; then the payload is parsed. Nothing is computed with the
  secret key before the last chunk is in and the whole payload has parsed.

A payload of up to 255 bytes fits in one chunk (P1 = 0, P2 = `0x00`).

## 3. The message m

The scheme signs a 36-byte message m. For SIGN_TX the device derives it from the payload itself; the host
never supplies it:

```text
m[0..32)  = Keccak-256(T)            T = all payload bytes, from the version byte to the end of the memo
m[32..36) = 0x4C 0x53 0x54 0x01      "LST", format version 1: the domain word of LSTX version 1
```

- Keccak-256 is Ethereum's (the original Keccak padding, not SHA3-256's); on the device it is the OS's
  `cx_keccak_256_hash`, its result checked.
- The domain word starts with `4c 53` ("LS"). Every domain word the device derives itself, now and in later
  formats, starts with these two bytes, and SIGN_HASH refuses any m with them (`0xB00B`). So a blind-signed m
  can never be the m of a clear-signable transaction.
- The answer to the last chunk of SIGN_TX, once the user has approved and the signature is made, is
  m (36 bytes) and the signature length (2 bytes, `0x160E` = 5,646): the host checks m against its own
  derivation before it reads the signature.
- For the EVM verifier of lean-sphincs commit 898685d, the call is `verify(P, root, m0, m1, sig)` with
  `m0` = m[0..32) = Keccak-256(T) and `m1` = the domain word followed by 28 zero bytes.
- The scheme frames m itself (a prefix that names the parameter set is hashed before m); that prefix is inside
  the signing engine and is not part of m.

## 4. What the device shows

SIGN_TX's review is Ledger's standard transaction review, titled "Review transaction / to send LSX", with these
pairs in this order:

| tag | value |
|---|---|
| Amount | the value: decimal with 9 decimals, trailing zeros removed (and the point when nothing follows it), then " LSX". `1500000000` is "1.5 LSX", `0` is "0 LSX" |
| To | "0x" and the 20 bytes in lowercase hexadecimal (40 characters) |
| Max fees | the max fee, as the amount |
| Chain ID | decimal |
| Nonce | decimal |
| Memo | the memo's text; only when L is not 0 |

Every field of the payload is shown, or is a constant (the version): nothing signed is hidden. The review ends
with "Sign transaction" and "Reject transaction". The formatters are in
`ledger-app/src/transaction/utils.c`; each returns false rather than truncate when its destination is too
small.

## 5. Limits

| | |
|---|---|
| payload | 55 to 510 bytes |
| memo | 0 to 455 printable ASCII bytes |
| amount text | at most "18446744073.709551615 LSX", 25 characters |
| chunks | at most 255; each at most 255 bytes (one APDU) |

## 6. Test cases

These cases are computed by `unit-tests/tx/tx_cases.py`, not typed: the script builds each payload from its
fields, computes m with the Keccak-256 of `tests/signer/ref.py` (and checks it against pycryptodome's when that
is installed), formats the review in Python, and writes this section, the C table `unit-tests/tx/tx_cases.h`
that the unit test `test_tx_cases` checks against the app's parser and formatters (and m against the signing
engine's Keccak), and the fuzzers' seed inputs. `python3 unit-tests/tx/tx_cases.py --check` fails when any of
them is out of date; the unit tests run it.

<!-- BEGIN generated by unit-tests/tx/tx_cases.py: do not edit by hand -->

### 6.1 Accepted transactions

Bytes in hexadecimal, 32 to a line. m is 36 bytes: Keccak-256 of the bytes, then `4c535401`. The review is the list of pairs that `nbgl_useCaseReview` receives, in its order (doc/DESIGN.md 9.5); on the device a long value runs over several pages, and the review ends with "Sign transaction" and "Reject transaction".

#### Case 1: `minimal` (55 bytes, memo of 0)

```text
0100000000000000010000000000000000101112131415161718191a1b1c1d1e
1f20212223000000003b9aca0000000000000052080000
```

m = `c71f4fc200a45bd4918d3f6989edf95672cb1c7bce14e010036071552ceba51c` `4c535401`

```text
Review transaction
to send LSX
Amount    1 LSX
To        0x101112131415161718191a1b1c1d1e1f20212223
Max fees  0.000021 LSX
Chain ID  1
Nonce     0
Sign transaction
```

#### Case 2: `one_byte_memo` (56 bytes, memo of 1)

```text
010000000000aa36a70000000000000007deadbeefdeadbeefdeadbeefdeadbe
efdeadbeef0000000059682f000000000000000001000141
```

m = `f976fbbd5474cb85db5a7f0d601654c189376277c1356ddc32a6598cc4b913c6` `4c535401`

```text
Review transaction
to send LSX
Amount    1.5 LSX
To        0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef
Max fees  0.000000001 LSX
Chain ID  11155111
Nonce     7
Memo      A
Sign transaction
```

#### Case 3: `zero_amounts` (56 bytes, memo of 1)

```text
0100000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000000000000000000130
```

m = `310b73b3e81195eaad6d4e66e43a785c9174a831125db3d829e6fc14f95ee5f4` `4c535401`

```text
Review transaction
to send LSX
Amount    0 LSX
To        0x0000000000000000000000000000000000000000
Max fees  0 LSX
Chain ID  0
Nonce     0
Memo      0
Sign transaction
```

#### Case 4: `largest_integers` (56 bytes, memo of 1)

```text
01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
ffffffffffffffffffffffffffffffffffffffffff00017e
```

m = `136d8fb96fcada9d8bf57b2251b4624158fdbf82e6f350f990f4df9c866b4c5d` `4c535401`

```text
Review transaction
to send LSX
Amount    18446744073.709551615 LSX
To        0xffffffffffffffffffffffffffffffffffffffff
Max fees  18446744073.709551615 LSX
Chain ID  18446744073709551615
Nonce     18446744073709551615
Memo      ~
Sign transaction
```

#### Case 5: `every_printable_byte` (150 bytes, memo of 95)

```text
010000000000004268000000000000002aecedeeeff0f1f2f3f4f5f6f7f8f9fa
fbfcfdfeff0000001cbe991a14000000174876e800005f202122232425262728
292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748
494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768
696a6b6c6d6e6f707172737475767778797a7b7c7d7e
```

m = `0f4f43a00447154440fa2aebdf7f4f308d6790a588f9b7162e7eeea56b87991b` `4c535401`

```text
Review transaction
to send LSX
Amount    123.456789012 LSX
To        0xecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
Max fees  100 LSX
Chain ID  17000
Nonce     42
Memo       !"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopqrstuvwxyz{|}~
Sign transaction
```

#### Case 6: `largest_memo` (510 bytes, memo of 455)

```text
0180000000000000000000000100000000808182838485868788898a8b8c8d8e
8f90919293000000000000000a000000003b9ac9ff01c76c65616e535048494e
43532064656d6f206d656d6f2c206c65616e535048494e43532064656d6f206d
656d6f2c206c65616e535048494e43532064656d6f206d656d6f2c206c65616e
535048494e43532064656d6f206d656d6f2c206c65616e535048494e43532064
656d6f206d656d6f2c206c65616e535048494e43532064656d6f206d656d6f2c
206c65616e535048494e43532064656d6f206d656d6f2c206c65616e53504849
4e43532064656d6f206d656d6f2c206c65616e535048494e43532064656d6f20
6d656d6f2c206c65616e535048494e43532064656d6f206d656d6f2c206c6561
6e535048494e43532064656d6f206d656d6f2c206c65616e535048494e435320
64656d6f206d656d6f2c206c65616e535048494e43532064656d6f206d656d6f
2c206c65616e535048494e43532064656d6f206d656d6f2c206c65616e535048
494e43532064656d6f206d656d6f2c206c65616e535048494e43532064656d6f
206d656d6f2c206c65616e535048494e43532064656d6f206d656d6f2c206c65
616e535048494e43532064656d6f206d656d6f2c206c65616e535048494e4353
2064656d6f206d656d6f2c206c65616e535048494e43532064656d6f206d
```

m = `c4f22b9f3d1982b26a556ccc4146586daa44fe594f86fd418e0b79bf69465047` `4c535401`

```text
Review transaction
to send LSX
Amount    0.00000001 LSX
To        0x808182838485868788898a8b8c8d8e8f90919293
Max fees  0.999999999 LSX
Chain ID  9223372036854775808
Nonce     4294967296
Memo      leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo memo, leanSPHINCS demo m
Sign transaction
```

#### Case 7: `whole_and_tiny` (72 bytes, memo of 17)

```text
01000000000000000a00000000000000010123456789abcdef0123456789abcd
ef01234567000000174876e80000000000000f4240001172656e7420666f7220
446563656d626572
```

m = `741ce0cb4010edc49084b65840ed218dbc647dcdb2868069c47d05efdc124ced` `4c535401`

```text
Review transaction
to send LSX
Amount    100 LSX
To        0x0123456789abcdef0123456789abcdef01234567
Max fees  0.001 LSX
Chain ID  10
Nonce     1
Memo      rent for December
Sign transaction
```

### 6.2 Refused payloads

`GOOD` is the 57-byte payload `0100000000000000010000000000000000101112131415161718191a1b1c1d1e1f20212223000000003b9aca00000000000000520800026f6b` (case `minimal` with the memo "ok").

| case | bytes | length | parser status | SIGN_TX answers | why |
|---|---|---|---|---|---|
| `empty` | (none) | 0 | `VERSION_PARSING_ERROR` | `0x6A80` | no byte at all |
| `version_0` | `0000000000000000010000000000000000101112131415161718191a1b1c1d1e1f20212223000000003b9aca00000000000000520800026f6b` | 57 | `VERSION_ERROR` | `0x6A80` | version 0x00 |
| `version_2` | `0200000000000000010000000000000000101112131415161718191a1b1c1d1e1f20212223000000003b9aca00000000000000520800026f6b` | 57 | `VERSION_ERROR` | `0x6A80` | version 0x02 |
| `short_nonce` | `010000000000000001000000` | 12 | `NONCE_PARSING_ERROR` | `0x6A80` | 12 bytes: the nonce is cut |
| `no_memo_length` | `0100000000000000010000000000000000101112131415161718191a1b1c1d1e1f20212223000000003b9aca00000000000000520800` | 54 | `MEMO_LENGTH_ERROR` | `0x6A80` | 54 bytes: one byte of the memo length |
| `memo_length_456` | `010000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c8` | 55 | `MEMO_LENGTH_ERROR` | `0x6A80` | memo length 456 with no memo |
| `short_memo` | `0100000000000000010000000000000000101112131415161718191a1b1c1d1e1f20212223000000003b9aca00000000000000520800026f` | 56 | `MEMO_PARSING_ERROR` | `0x6A80` | memo length 2, one memo byte |
| `memo_byte_1f` | `01000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002611f` | 57 | `MEMO_ENCODING_ERROR` | `0x6A80` | memo byte 0x1F |
| `memo_byte_7f` | `010000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000027f61` | 57 | `MEMO_ENCODING_ERROR` | `0x6A80` | memo byte 0x7F |
| `trailing_byte` | `0100000000000000010000000000000000101112131415161718191a1b1c1d1e1f20212223000000003b9aca00000000000000520800026f6b00` | 58 | `WRONG_LENGTH_ERROR` | `0x6A80` | one byte after the memo |
| `total_511` | `010000000000`...`78787878` | 511 | `WRONG_LENGTH_ERROR` | `0x6A87` | 511 bytes: the reception refuses them before the parser (0x6A87); the parser alone refuses them too |

<!-- END generated by unit-tests/tx/tx_cases.py -->
