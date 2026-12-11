"""The flash-seed build (doc/DESIGN.md 8.3, 9.4, 12.3: "flash-seed build", local only), the fallback whose seed comes
from the device's random generator and is kept in flash: a key generation; a signature that ref.verify accepts
under the returned public key (the seed is random, so the key cannot be computed here); the same key after a
restart; GENERATE_KEY with P1 = 1 shows "Destroy current key" and gives another key.

    pytest tests/standalone --device nanosp --elf <flash-seed ELF> --lsf-build flash_seed
(the ELF of `make LSF_SEED_SOURCE=flash`, the use case flash_seed of ledger_app.toml)"""

import pytest
from ragger.navigator import NavInsID

from application_client.leansphincs_command_sender import Errors, KeyFlags, KeyState
from application_client.leansphincs_navigation import screen_lines, ticks_until_answer
from application_client.leansphincs_seed import ref

from .utils import SIG_LEN_WORD, back_home, case_tx, generate_key_on_screen, sign_tx, wait_review


def _signs_under(e, pk: bytes, name: str) -> None:
    tx = case_tx(name)
    out = sign_tx(e, tx.serialize())
    assert out.status == Errors.SWO_SUCCESS and out.data == tx.m() + SIG_LEN_WORD, f"{out.status:#06x}"
    assert ref.verify(pk, tx.m(), out.signature), "the signature does not verify under the returned key"
    back_home(e)


@pytest.mark.builds("flash_seed")
def test_flash_seed_build(emu, snapshots_path):
    with emu.start() as e:
        info = e.client.key_info()
        assert info.state == KeyState.NONE and info.flags & KeyFlags.SEED_IN_FLASH and not info.flags & 1
        with e.client.generate_key():
            wait_review(e)
            pages = [screen_lines(e.backend)]
            e.backend.right_click()
            e.backend.wait_for_screen_change()
            pages.append(screen_lines(e.backend))
            e.backend.left_click()
            e.backend.wait_for_screen_change()
            assert pages[0] == ["Create signing key"]
            assert pages[1][1:] == ["Not restorable from", "your recovery phrase."], pages[1]
            e.navigator.navigate_until_text_and_compare(NavInsID.RIGHT_CLICK, [NavInsID.BOTH_CLICK], "^Create key$",
                                                        snapshots_path, "flash_seed_consent_new",
                                                        screen_change_before_first_instruction=False,
                                                        screen_change_after_last_instruction=False, timeout=60)
            ticks_until_answer(e.backend, limit=2000)
        r = e.client.get_async_response()
        assert r.status == Errors.SWO_SUCCESS and len(r.data) == 36
        pk = r.data
        assert e.client.key_info().state == KeyState.READY
        back_home(e)
        _signs_under(e, pk, "whole_and_tiny")
        image = e.nvram_bytes()
    with emu.start(image) as e:
        r = e.client.get_public_key()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, pk), "another key after a restart"
        assert e.client.key_info().count == 1
        sw, pk2, _ticks = generate_key_on_screen(e, confirm="^Destroy and", p1=1, path=snapshots_path,
                                                 name="flash_seed_consent_destroy")
        assert sw == Errors.SWO_SUCCESS and len(pk2) == 36 and pk2 != pk
        info = e.client.key_info()
        assert (info.state, info.count) == (KeyState.READY, 0)
        assert e.client.get_public_key().data == pk2
        back_home(e)
        _signs_under(e, pk2, "minimal")
