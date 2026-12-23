# Device results of the upstream benchmark app

Measured on the devices with the upstream benchmark app ("PQ Bench", [`../BENCHMARK.md`](../BENCHMARK.md)):

- `nanosp.json`: Ledger Nano S Plus: BLAKE2s, SHA-256 and Keccak-256 per second during signing.
- `usb-nanosp.json`: the Nano S Plus USB round trip (`host/usb_throughput.py`).
- `trezor-safe3.json`: Trezor Safe 3, the same three hashes.

The device results of the P99r proof of concept are in [`../legacy-p99r/results/`](../legacy-p99r/results/README.md).
Those of the Rust app are in [`../rust/results/device`](../rust/results/device).
