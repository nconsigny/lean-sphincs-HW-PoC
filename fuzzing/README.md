# Fuzzing of the transaction library

Two libFuzzer targets, built with ASan and UBSan (`-fno-sanitize-recover=all`, so a UBSan report stops the run),
in the layout of Ledger's app-boilerplate (`fuzzing/`):

| target | what it fuzzes | what it checks beyond the sanitizers |
|---|---|---|
| `fuzz_tx_parser` | `transaction_deserialize` on any byte string and, on success, every formatter | a success is 55 to 510 bytes consumed exactly, whose fields serialize back to the same bytes and whose memo keeps the memo's rule (written a second time in the target); a failure leaves the transaction zero; each formatter fits its `*_STR_LEN`, succeeds with exactly its text's length plus one and fails one byte short with an empty string; the amount has the digits of the SDK's `format_fpu64_trimmed` and the integers those of `format_u64`; the memo's pages hold the memo's bytes in order and nothing else, in lines of 1 to 11 characters that neither start nor end with a space, 3 lines to a page |
| `fuzz_reassembly` | a byte string read as a sequence of P1, P2, Lc, data into `rx_push`; bit 0 of the P2 byte chooses the chunk's INS (`0x06` or `0x07`) and is cleared before the call | a separate model of rule 1 of `doc/DESIGN.md` 4.4 predicts every status, every completed payload and which INS has a reception in progress |

`corpus/` holds seed inputs written by `unit-tests/tx/tx_cases.py`: the cases of `doc/TRANSACTION.md`, and for
the reception the limits that random mutation reaches rarely (510 bytes then one more, 255 chunks then a 256th).

## Build and run

In Ledger's builder image (it has Clang and compiler-rt), from the repository root; the SDK's `lib_standard_app`
comes from `BOLOS_SDK` (set in the image) or `-DBOLOS_SDK=<dir>`:

```sh
cmake -DCMAKE_C_COMPILER=clang -B fuzzing/build -S fuzzing
cmake --build fuzzing/build
mkdir -p fuzzing/build/corpus-tx fuzzing/build/corpus-rx
fuzzing/build/fuzz_tx_parser -max_total_time=60 -artifact_prefix=fuzzing/build/ fuzzing/build/corpus-tx fuzzing/corpus/tx_parser
fuzzing/build/fuzz_reassembly -max_total_time=60 -artifact_prefix=fuzzing/build/ fuzzing/build/corpus-rx fuzzing/corpus/reassembly
```

The first directory receives the inputs libFuzzer finds; the committed seeds are read only. A finding is written
as `crash-*` under `-artifact_prefix`; run the target on that file to reproduce it. With ClusterFuzzLite's
`LIB_FUZZING_ENGINE` set, `CMakeLists.txt` uses its flags instead, as the boilerplate does (ClusterFuzzLite is
not part of this repository's CI).
