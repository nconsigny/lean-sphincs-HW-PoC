# Device sessions (Nano S Plus)

The app first ran on a device on 2026-12-20 (`../doc/SECURITY.md`, section 6); the records are in
`../results/device`. This directory holds what a session needs. Everything runs on the machine the device is
plugged into.

## Before

1. **Throwaway recovery phrase only.** Any crash of an unsigned app may wipe the device
   (`../../legacy-p99r/SAFETY.md`). No passkeys, no Passwords entries, nothing you need.
2. Firmware 1.6.x (the build pins API level 26). The loader checks and refuses otherwise.
3. Auto-lock off or long. The device plugged in directly, no hub. Ledger Live closed.
4. Approve the build: add the two lines `sha256sum rust/out/leansphincs.elf rust/out/leansphincs.apdu` prints to
   `APPROVED-SHA256` (file names without their directory). The loader sends nothing else. A build of
   [app-leansphincs](https://github.com/nconsigny/app-leansphincs) is loaded from the directory given to `load.sh`.
5. A Python with `hidapi`, `ledgerblue` and `pycryptodome` (`../../host/requirements.txt`). The loader looks
   for `.venv` in this tree, then in the `leanSPHINCS-ledger-poc` checkout next to it; or set `PY`.

The app installs as "leanSPHINCS" (builds before 2026-12-23: "leanSPHINCS PR90"). **Delete a "leanSPHINCS PR90" from
the device first**: both have the same keys and each counts its signatures on its own. An app already named
"leanSPHINCS" is replaced.

## The session

```sh
rust/device/load.sh [directory]          # asks the throwaway question, checks the firmware, installs, opens
$PY rust/device/session.py               # about 15 minutes; asks before each thing to do on the device
```

`session.py` does, in this order, and stops at the first answer it does not expect:

| Step | What it shows |
|---|---|
| First contact, eight refusals | The app answers as in the emulator |
| Key creation, with consent | Whether production firmware honours the master string "leanSPHINCS seed" and the path (refusal `B00C` if not); how long key generation takes |
| The public key on the screen | The screen and the host agree |
| A signature approved at once | A full signature after the approval: its time; the signature verifies under the device's key with the upstream reference |
| A rejection | `6985`, no signature readable, the counter unchanged |
| Signatures after 25 s of review, and at once, alternating | How much of the work the review absorbs |
| Quit, unplug, plug in, open | The key and the counter survive a power cycle; a signature after it |

For each thing to do on the device it asks you to press Enter at the moment you do it: the times are from
that moment, so they include your reaction (a few tenths of a second).

Results go to `rust/results/device/session-<time>.json`. If the session stops it writes
`rust/results/device/SESSION-STOPPED` and refuses to start again until that file is deleted.

**At the first abnormal sign** (a USB error or a timeout where an answer was due, the Ledger logo or a reboot,
a PIN prompt you did not cause, "Booting n%", a frozen screen): stop, send nothing more, do not rerun, write
down what the screen shows.

`session.py` speaks to app-leansphincs 0.12.0 and 0.13.0, whose commands name an account: 0, or the one given with
`--account`. For an app before 0.12.0, use the `session.py` of the commit that came with it.

## Two accounts

```sh
$PY rust/device/session.py --accounts 1  # about 10 minutes; the keys of accounts 0 and 1 in one app
```

It creates the keys that are missing, signs with account 1, account 0 and account 1 again, and checks after each signature
that only that account's counter moved; then the same after a power cycle. It also measures how long the app takes to go
from one key to another and to find that an account has none.

## The lean-account sessions

```sh
$PY rust/device/session.py --hybrid      # one user operation: rejected, signed by both keys twice, then by leanSPHINCS alone
$PY rust/device/session.py --life        # the life of an account in eight reviews
```

`--life` asks for eight signatures, each after a review whose lines it lists on the host: the installation
of the wallet on the account of the device's keys, a payment, the proof of a list without ECDSA, its
adoption, a payment by leanSPHINCS alone, other wallet code in a validation update, a message of an
application, and the first operation of an EOA that stores the device's keys as its signers. It checks every
digest and every signature on the host and writes `rust/results/device/life-fixture-<time>.json`.
lean-account's own contracts are then run on that file (`../doc/HYBRID.md`, sections 9 and 10): that is the
test that what the device signed is what the account accepts. Both sessions create the key first if the
device has none.

## What this session does not do

- It cuts no power while the app works. Power loss during a flash write is tested natively
  (`../tests/powerloss.c`); doing it on the device is a separate, opt-in step.
- It does not check the public key against the recovery phrase: the script never sees the phrase. To check
  the derivation, compute the key for the throwaway phrase with the wallet document's script and compare
  it with the `public_key` in the results.
- It does not test the lock, a disconnection during a review, the lifetime limit, or Bluetooth.

## Rehearsal

The same steps run against the emulator, with the buttons pressed by the script:

```sh
LSF_SESSION_EMULATOR=1 TEST_SCRIPT=../device/session.py TEST_TIMEOUT=900 rust/test.sh app
```
