# Python client of the leanSPHINCS app

Used by the functional tests in `tests/standalone/`, against the Speculos emulator only.

| module | what it has |
|---|---|
| `leansphincs_command_sender.py` | `LeanSphincsCommandSender`: one method per command of `doc/APDU.md` (CLA `0xE0`); the commands answered after the user's choice (`get_public_key_with_confirmation`, `sign_tx`, `sign_hash`, `generate_key`) are context managers around `backend.exchange_async`. `Errors` (status words), `KeyInfo`, `KeyState`, `KeyFlags`; `ApduPort`, Speculos' raw APDU port for a command sent while another is pending |
| `leansphincs_transaction.py` | `Transaction` ("LSTX version 1", `doc/TRANSACTION.md`) with `serialize()`, `m()`, the review's pairs and the memo's pages; `derive_m()`; the rule of the memo (`memo_valid`, `memo_lines`) |
| `leansphincs_seed.py` | `slip21_seed(mnemonic, label, index=0, passphrase="")`: BIP39 and SLIP-0021 with `hashlib` and `hmac` only, then the seed derivation of `doc/DESIGN.md` 8.3 with the Keccak-256 of `tests/signer/ref.py`; `Reference` (`tests/signer/ref.py` on a seed), `expected_public_key()`, `expected_signature(m)` |
| `leansphincs_navigation.py` | `run_ticks(backend, n)`, `ticks_until_answer(backend)`, `slices_to_wait(walk, counters, first_use)`, `review_then(navigator, choice, ...)`, the screen's text |

The scheme is lean-sphincs commit 898685d, through `tests/signer/ref.py` and `tests/signer/refx.py`.
