"""A stored key of another recovery phrase (doc/DESIGN.md 8.5, 9.1, 9.4, 12.3: "another recovery phrase"): Speculos
started with a second mnemonic on the NVM image of the first. The device says so on its own screen only: to the host
the key state is 0 with a count of 0."""

from application_client.leansphincs_command_sender import Errors, KeyState
from application_client.leansphincs_navigation import screen_lines
from application_client.leansphincs_seed import Reference, expected_public_key, slip21_seed

from .utils import back_home, case_tx, check_signed, default_reference, generate_key_on_screen, sign_tx

ALL12 = " ".join(["all"] * 12)
HOME_OTHER = ["Stored key is for", "another recovery", "phrase."]


def test_another_recovery_phrase(emu, key_image, snapshots_path):
    # the first phrase's key has signed once, so that its count is not 0 before
    with emu.start(key_image.nvram) as e:
        T = case_tx("minimal").serialize()
        out = sign_tx(e, T, default_reference())
        check_signed(out, T, default_reference())
        assert e.client.key_info().count == 1
        image = e.nvram_bytes()
    other = Reference.of(slip21_seed(ALL12))
    assert other.public_key == expected_public_key(ALL12) != expected_public_key()
    with emu.start(image, seed=ALL12) as e:
        e.navigator.navigate_and_compare(snapshots_path, "another_phrase_home", [],
                                         screen_change_before_first_instruction=False)
        assert screen_lines(e.backend) == HOME_OTHER
        info = e.client.key_info()
        assert (info.state, info.count, info.per_mille) == (KeyState.NONE, 0, 0), info
        assert e.client.get_public_key().status == Errors.SW_NO_KEY
        r = e.client.sign_tx_chunk(0, False, case_tx("minimal").serialize())
        assert (r.status, r.data) == (Errors.SW_NO_KEY, b"")
        sw, pk, _ticks = generate_key_on_screen(e, confirm="^Replace key$", path=snapshots_path,
                                                name="another_phrase_consent_replace")
        assert sw == Errors.SWO_SUCCESS and pk == other.public_key, pk.hex()
        info = e.client.key_info()
        assert (info.state, info.count) == (KeyState.READY, 0)
        back_home(e)
        T = case_tx("whole_and_tiny").serialize()
        out = sign_tx(e, T, other)
        check_signed(out, T, other)
        assert e.client.key_info().count == 1
