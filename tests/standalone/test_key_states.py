"""Key states on the home screen (doc/DESIGN.md 8.2, 8.4, 9.1, 12.3: "key states on the home screen"), from NVM
images prepared here out of the key made by the session's fixture. The offsets are those of the store's layout,
doc/DESIGN.md 10.1: the two header slots at 0 and 512, the kept subtree from 1,024 (74 pages), the counter ring
from 38,912 (32 pages), the first-use records ("tags") from 55,296 (64 pages), the settings at 88,064."""

import pytest

from application_client.leansphincs_command_sender import Errors, KeyState
from application_client.leansphincs_navigation import screen_lines, ticks_until_answer

from .utils import case_tx, check_signed, default_reference, press_both, sign_tx, wait_review, walk_to

PAGE = 512
SUBTREE, RING, TAGS, SETTINGS = 1024, 38_912, 55_296, 88_064

HOME_NO_KEY = ["No key yet.", "Create it from", "your wallet."]
HOME_COUNTER_LOST = ["Key cannot sign:", "its counter is lost."]
HOME_NOT_FINISHED = ["Key generation", "not finished."]


def _erase(image: bytes, start: int, end: int) -> bytes:
    b = bytearray(image) + bytes(max(0, end - len(image)))
    b[start:end] = bytes(end - start)
    return bytes(b)


def _flip(image: bytes, offset: int) -> bytes:
    b = bytearray(image)
    b[offset] ^= 0x01
    return bytes(b)


@pytest.fixture
def signed_once(emu, key_image) -> bytes:
    """The NVM image of the key after one signature: a counter record of 1 and a first-use record."""
    with emu.start(key_image.nvram) as e:
        T = case_tx("minimal").serialize()
        out = sign_tx(e, T, default_reference())
        check_signed(out, T, default_reference())
        image = e.nvram_bytes()
    assert image is not None and image[TAGS:SETTINGS] != bytes(SETTINGS - TAGS)
    return image


def _home(e, snapshots_path, name):
    e.navigator.navigate_and_compare(snapshots_path, name, [], screen_change_before_first_instruction=False)
    return screen_lines(e.backend)


def test_a_damaged_subtree_page(emu, key_image, snapshots_path):
    """A byte of the kept subtree's page 5 changed: state 4 (damaged), "No key yet.", no key for SIGN_TX; GENERATE_KEY
    offers to create the key."""
    with emu.start(_flip(key_image.nvram, SUBTREE + 5 * PAGE + 100)) as e:
        assert _home(e, snapshots_path, "key_state_damaged_home") == HOME_NO_KEY
        info = e.client.key_info()
        assert (info.state, info.count, info.per_mille) == (KeyState.DAMAGED, 0, 0), info
        assert e.client.sign_tx_chunk(0, False, case_tx("minimal").serialize()).status == Errors.SW_NO_KEY
        assert e.client.get_public_key().status == Errors.SW_NO_KEY
        with e.client.generate_key():
            wait_review(e)
            assert screen_lines(e.backend) == ["Create signing key"]
            walk_to(e, "^Cancel$")
            press_both(e)
            ticks_until_answer(e.backend)
        assert e.client.get_async_response().status == Errors.SWO_CONDITIONS_NOT_SATISFIED


def test_the_ring_erased(emu, key_image, snapshots_path):
    """A key that has not signed, its counter ring erased: state 6, "No key yet.", SIGN_TX 0xB002; GENERATE_KEY
    offers to create the key (it repairs it, 8.2)."""
    with emu.start(_erase(key_image.nvram, RING, TAGS)) as e:
        assert _home(e, snapshots_path, "key_state_no_counter_home") == HOME_NO_KEY
        info = e.client.key_info()
        assert (info.state, info.count, info.per_mille) == (KeyState.NO_COUNTER, 0, 0), info
        assert e.client.sign_tx_chunk(0, False, case_tx("minimal").serialize()).status == Errors.SW_STORE
        with e.client.generate_key():
            wait_review(e)
            assert screen_lines(e.backend) == ["Create signing key"]
            walk_to(e, "^Cancel$")
            press_both(e)
            ticks_until_answer(e.backend)
        assert e.client.get_async_response().status == Errors.SWO_CONDITIONS_NOT_SATISFIED


def test_the_ring_erased_with_a_first_use_record(emu, signed_once, snapshots_path):
    """A key that has signed (a first-use record is there), its ring erased: state 7, "Key cannot sign: its counter
    is lost.", SIGN_TX and GENERATE_KEY 0xB002."""
    with emu.start(_erase(signed_once, RING, TAGS)) as e:
        assert _home(e, snapshots_path, "key_state_counter_lost_home") == HOME_COUNTER_LOST
        info = e.client.key_info()
        assert (info.state, info.count, info.per_mille) == (KeyState.COUNTER_LOST, 0, 0), info
        assert e.client.sign_tx_chunk(0, False, case_tx("one_byte_memo").serialize()).status == Errors.SW_STORE
        for p1 in (0, 1):
            assert e.client.generate_key_sync(p1).status == Errors.SW_STORE
        assert screen_lines(e.backend) == HOME_COUNTER_LOST


def test_an_interrupted_key_generation(emu, key_image, snapshots_path):
    """A key generation stopped after 60 ticks: state 1, "Key generation not finished.", a per mille between 0 and
    1000 (exclusive), no key for SIGN_TX."""
    class Stop(Exception):
        pass
    with emu.start() as e:
        try:
            with e.client.generate_key():
                wait_review(e)
                walk_to(e, "^Create key$")
                press_both(e)
                for _ in range(60):
                    e.backend.send_tick()
                raise Stop
        except Stop:
            pass
        image = e.nvram_bytes()
    with emu.start(image) as e:
        assert _home(e, snapshots_path, "key_state_not_finished_home") == HOME_NOT_FINISHED
        info = e.client.key_info()
        assert info.state == KeyState.INTERRUPTED and 0 < info.per_mille < 1000 and info.count == 0, info
        assert e.client.sign_tx_chunk(0, False, case_tx("minimal").serialize()).status == Errors.SW_NO_KEY
