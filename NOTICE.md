# What the MIT licence of this repository does not cover

[`LICENSE`](LICENSE) (MIT) covers the work of nconsigny in this repository. The parts below are other people's.

## Tom Wambsgans' benchmark: no licence published

This repository is a fork of [TomWambsgans/hardware-wallet-benchmark](https://github.com/TomWambsgans/hardware-wallet-benchmark),
which had no licence file on 2026-12-23. What is still his here is not licensed by this repository:

- `ledger-app/src/crypto/keccak.c` and `keccak.h`, in good part. **The Rust app compiles them.**
- `legacy-p99r/scripts/gen_asm.py`, in good part: it generates `ledger-app/src/crypto/keccak_v2_thumb2.S`, which the
  Rust app also compiles.
- `host/` except `bench.py`; `leanvm-pow/` except `vendor/`; `BENCHMARK.md`, `results/`, `vectors/`, `trezor/`.
- Parts of `scripts/build.sh`, `scripts/load.sh`, `ledger-app/Makefile`, `tests/emu/` and `legacy-p99r/`. `git blame`
  gives the lines.

## lean-sphincs: MIT or Apache-2.0

`tests/signer/ref.py` and `rust/tests/ref_pr90.py` are `evm/sphincs.py` of
[ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) at commits `898685d` and `1acb541`, copied verbatim
below a short header. They are used here under the MIT licence:

> MIT License
>
> Copyright (c) 2026 Tom Wambsgans
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
> documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
> rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
> persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
> Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
> WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
> COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Others

- `leanvm-pow/vendor/leanVM`: MIT or Apache-2.0, its licence files are beside it.
- The C app, its CI workflows and its fuzzing targets follow Ledger's
  [app-boilerplate](https://github.com/LedgerHQ/app-boilerplate) (Apache-2.0).
- `rust/tests/vectors/eip-8141-mixed-signatures.json`: from [ethereum/EIPs](https://github.com/ethereum/EIPs) (CC0).
- The icons in `rust/pr90/icons` and `rust/stand/icons` are drawn from the Ethereum logo
  ([ethereum.org/assets](https://ethereum.org/assets/)). The licence gives no right to the logo.
