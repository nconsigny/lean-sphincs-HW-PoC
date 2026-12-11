"""GENERATE_KEY through the consent screen (doc/DESIGN.md 8.2, 9.4, 12.3: "key generation", "key generation
resumed"). The key must be the one the client computes from Speculos' recovery phrase (expected_public_key())."""

from application_client.leansphincs_command_sender import Errors, KeyState
from application_client.leansphincs_navigation import screen_lines, ticks_until_answer, wait_for_text
from application_client.leansphincs_seed import expected_public_key

from .utils import HOME_READY, generate_key_on_screen, press_both, wait_review, walk_to

HOME_NO_KEY = ["No key yet.", "Create it from", "your wallet."]
HOME_NOT_FINISHED = ["Key generation", "not finished."]


class _Stop(Exception):
    """Leaves an exchange_async block without waiting for its answer (the emulator is then stopped)."""


def test_key_generation_accepted(emu, snapshots_path, report):
    with emu.start() as e:
        assert screen_lines(e.backend) == HOME_NO_KEY
        sw, pk, ticks = generate_key_on_screen(e, path=snapshots_path, name="key_generation_consent_new")
        assert sw == Errors.SWO_SUCCESS
        assert pk == expected_public_key(), pk.hex()
        assert screen_lines(e.backend) == ["Key ready"]
        info = e.client.key_info()
        assert (info.state, info.count, info.per_mille) == (KeyState.READY, 0, 1000)
        r = e.client.get_public_key()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, expected_public_key())
        wait_for_text(e.backend, HOME_READY)
        report(f"{ticks} ticks from the consent to the key")


def test_key_generation_rejected(emu, key_image, snapshots_path):
    """The consent refused: 0x6985, still no key, the NVM image unchanged. The run starts from an all-zero image of
    the store's size (no key, doc/DESIGN.md 10.1), so that there is an image to compare."""
    zero = bytes(len(key_image.nvram))
    with emu.start(zero) as e:
        assert screen_lines(e.backend) == HOME_NO_KEY
        before = e.nvram_bytes()
        assert before == zero
        with e.client.generate_key():
            wait_review(e)
            walk_to(e, "^Cancel$", snapshots_path, "key_generation_consent_new_to_cancel")
            press_both(e)
            ticks_until_answer(e.backend)
        r = e.client.get_async_response()
        assert (r.status, r.data) == (Errors.SWO_CONDITIONS_NOT_SATISFIED, b"")
        assert e.client.key_info().state == KeyState.NONE
        assert e.client.get_public_key().status == Errors.SW_NO_KEY
        assert e.nvram_bytes() == before, "a refused consent wrote to the NVM"
        assert screen_lines(e.backend) == HOME_NO_KEY


def test_second_generate_key(emu, key_image):
    """A usable key exists: GENERATE_KEY answers 0xB009 at once, with P1 = 0 and, in this build, P1 = 1."""
    with emu.start(key_image.nvram) as e:
        for p1 in (0, 1):
            r = e.client.generate_key_sync(p1)
            assert (r.status, r.data) == (Errors.SW_KEY_EXISTS, b""), f"P1 = {p1}: {r.status:#06x}"
        assert e.client.key_info().state == KeyState.READY
        r = e.client.get_public_key()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, expected_public_key())


def test_key_generation_resumed(emu, snapshots_path, report):
    """Speculos stopped 260 ticks into a key generation (--save-nvram), started again on that image (--load-nvram):
    the home screen says the generation is not finished, GET_KEY_INFO reports state 1, GENERATE_KEY shows the
    consent "Finish key creation", and the key it ends with is the expected one."""
    with emu.start() as e:
        try:
            with e.client.generate_key():
                wait_review(e)
                walk_to(e, "^Create key$")
                press_both(e)
                for _ in range(260):
                    e.backend.send_tick()
                assert screen_lines(e.backend)[:1] == ["Generating key"]
                raise _Stop
        except _Stop:
            pass
        image = e.nvram_bytes()
    assert image is not None
    with emu.start(image) as e:
        e.navigator.navigate_and_compare(snapshots_path, "key_generation_home_not_finished", [],
                                         screen_change_before_first_instruction=False)
        assert screen_lines(e.backend) == HOME_NOT_FINISHED
        info = e.client.key_info()
        assert info.state == KeyState.INTERRUPTED and 0 < info.per_mille < 1000, info
        stopped_at = info.per_mille
        assert e.client.get_public_key().status == Errors.SW_NO_KEY
        sw, pk, ticks = generate_key_on_screen(e, confirm="^Continue$", path=snapshots_path,
                                               name="key_generation_consent_resume")
        assert sw == Errors.SWO_SUCCESS and pk == expected_public_key(), pk.hex()
        info = e.client.key_info()
        assert (info.state, info.count, info.per_mille) == (KeyState.READY, 0, 1000)
        report(f"stopped after 260 ticks at {stopped_at} per mille; resumed to the key in {ticks} ticks")
