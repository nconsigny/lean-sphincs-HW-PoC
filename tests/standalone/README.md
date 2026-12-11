# Functional tests (Ragger, Speculos)

`doc/DESIGN.md` section 12.3. Each test starts its own Speculos, keeps its ticker paused and sends every tick itself;
the key is made once per session through the consent screen and its NVM image loaded by the tests that need a key.
Every public key and signature is compared with the client's own computation from Speculos' recovery phrase
(`tests/application_client/leansphincs_seed.py`) and `tests/signer/ref.py`.

```sh
python3 -m venv .venv-ragger && .venv-ragger/bin/pip install -r tests/standalone/requirements.txt
# Speculos needs qemu-arm-static in PATH
pytest tests/standalone --tb=short -v --device nanosp                      # the default build (ledger-app/build/nanos2/bin/app.elf)
pytest tests/standalone --device nanosp --elf <app.elf>                    # another ELF of the default build
pytest tests/standalone --device nanosp --elf <app.elf> --lsf-build flash_seed      # make LSF_SEED_SOURCE=flash
pytest tests/standalone --device nanosp --elf <app.elf> --lsf-build no_precompute   # make LSF_PRECOMPUTE=0
pytest tests/standalone --device nanosp --golden_run                       # write the golden snapshots instead of comparing
```

Golden snapshots: `snapshots/nanosp/<name>/NNNNN.png`, exact pixel comparison. They show review and consent pages,
home screens, settings and info pages, never a progress screen: what they show does not depend on how far the
signature's computation is. Regenerate them only on purpose (a change of the screens or of the SDK) and look at
every one before committing.
