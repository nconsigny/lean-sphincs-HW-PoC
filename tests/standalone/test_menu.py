"""The home screen, the settings and the info (doc/DESIGN.md 9.1, 9.2, 12.3: "menu"): home without a key and with
one, the blind-signing switch toggled on and off (GET_KEY_INFO's flag follows it), the info with the count."""

from ragger.navigator import NavInsID as N

from application_client.leansphincs_command_sender import KeyFlags
from application_client.leansphincs_navigation import screen_lines

from .utils import back_home, case_tx, default_reference, sign_tx


def _segment(e, path, name, start, instructions):
    e.navigator.navigate_and_compare(path, name, instructions, screen_change_before_first_instruction=False,
                                     snap_start_idx=start)
    return start + len(instructions)


def test_menu_without_a_key(emu, snapshots_path):
    name = "menu_without_a_key"
    with emu.start() as e:
        assert screen_lines(e.backend) == ["No key yet.", "Create it from", "your wallet."]
        i = _segment(e, snapshots_path, name, 0, [N.RIGHT_CLICK, N.BOTH_CLICK])
        assert screen_lines(e.backend) == ["Blind signing", "Enable blind signing", "of raw messages", "Disabled"]
        assert not e.client.key_info().flags & KeyFlags.BLIND_SIGNING
        i = _segment(e, snapshots_path, name, i, [N.BOTH_CLICK])
        assert screen_lines(e.backend)[-1] == "Enabled"
        assert e.client.key_info().flags & KeyFlags.BLIND_SIGNING
        i = _segment(e, snapshots_path, name, i, [N.BOTH_CLICK])
        assert screen_lines(e.backend)[-1] == "Disabled"
        assert not e.client.key_info().flags & KeyFlags.BLIND_SIGNING
        i = _segment(e, snapshots_path, name, i, [N.RIGHT_CLICK, N.BOTH_CLICK, N.RIGHT_CLICK, N.BOTH_CLICK])
        assert screen_lines(e.backend) == ["Version", "0.8.0"]
        i = _segment(e, snapshots_path, name, i, [N.RIGHT_CLICK])
        assert screen_lines(e.backend) == ["Developer", "leanSPHINCS PoC"]
        i = _segment(e, snapshots_path, name, i, [N.RIGHT_CLICK])
        assert screen_lines(e.backend) == ["Signed here", "no key"]
        i = _segment(e, snapshots_path, name, i, [N.RIGHT_CLICK, N.BOTH_CLICK, N.LEFT_CLICK, N.LEFT_CLICK])
        assert screen_lines(e.backend) == ["No key yet.", "Create it from", "your wallet."]


def test_menu_with_a_key(emu, key_image, snapshots_path):
    """Home of a ready key; one signature; the info then counts it ("Signed here", "1 of 287700")."""
    name = "menu_with_a_key"
    with emu.start(key_image.nvram) as e:
        assert screen_lines(e.backend) == ["leanSPHINCS final", "app is ready"]
        e.navigator.navigate_and_compare(snapshots_path, name, [], screen_change_before_first_instruction=False)
        tx = case_tx("minimal")
        out = sign_tx(e, tx.serialize(), default_reference())
        assert out.signature is not None
        back_home(e)
        i = _segment(e, snapshots_path, name, 0, [N.RIGHT_CLICK, N.RIGHT_CLICK, N.BOTH_CLICK, N.RIGHT_CLICK,
                                                  N.RIGHT_CLICK])
        assert screen_lines(e.backend) == ["Signed here", "1 of 287700"]
        assert e.client.key_info().count == 1
        _segment(e, snapshots_path, name, i, [N.RIGHT_CLICK, N.BOTH_CLICK, N.LEFT_CLICK, N.LEFT_CLICK])
        assert screen_lines(e.backend) == ["leanSPHINCS final", "app is ready"]
