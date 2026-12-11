"""GET_PUBLIC_KEY (doc/DESIGN.md 5.4, 9.3, 12.3: "public key"): silent; shown and confirmed; shown and cancelled.
The key must be expected_public_key(), the client's own derivation from Speculos' recovery phrase."""

from application_client.leansphincs_command_sender import Errors
from application_client.leansphincs_navigation import screen_lines, ticks_until_answer, wait_for_text
from application_client.leansphincs_seed import expected_public_key

from .utils import HOME_READY, press_both, wait_review, walk_to


def test_public_key_silent(emu, key_image):
    with emu.start(key_image.nvram) as e:
        r = e.client.get_public_key()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, expected_public_key())
        assert key_image.public_key == expected_public_key()


def test_public_key_shown_and_confirmed(emu, key_image, snapshots_path):
    pk = expected_public_key()
    with emu.start(key_image.nvram) as e:
        with e.client.get_public_key_with_confirmation():
            wait_review(e)
            walk_to(e, "^Confirm$", snapshots_path, "public_key_review")
            press_both(e)
            ticks_until_answer(e.backend)
        r = e.client.get_async_response()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, pk)
        assert screen_lines(e.backend) == ["Address verified"]
        wait_for_text(e.backend, HOME_READY)


def test_public_key_shown_text(emu, key_image):
    """The pages of the key review, read as text: "0x" and the 72 hexadecimal characters of P || root."""
    pk = expected_public_key()
    with emu.start(key_image.nvram) as e:
        with e.client.get_public_key_with_confirmation():
            wait_review(e)
            pages = [screen_lines(e.backend)]
            while pages[-1] != ["Confirm"]:
                assert len(pages) < 10, pages
                e.backend.right_click()
                e.backend.wait_for_screen_change()
                pages.append(screen_lines(e.backend))
            press_both(e)
            ticks_until_answer(e.backend)
        assert pages[0] == ["Verify leanSPHINCS", "public key"]
        shown = "".join("".join(p[1:]) for p in pages[1:-1])
        assert all(p[0].startswith("Address") for p in pages[1:-1]), pages
        assert shown == "0x" + pk.hex(), shown
        assert e.client.get_async_response().data == pk


def test_public_key_shown_and_cancelled(emu, key_image, snapshots_path):
    with emu.start(key_image.nvram) as e:
        with e.client.get_public_key_with_confirmation():
            wait_review(e)
            walk_to(e, "^Cancel$", snapshots_path, "public_key_review_to_cancel")
            press_both(e)
            ticks_until_answer(e.backend)
        r = e.client.get_async_response()
        assert (r.status, r.data) == (Errors.SWO_CONDITIONS_NOT_SATISFIED, b"")
        # the SDK's status of STATUS_TYPE_ADDRESS_REJECTED, in its own words
        assert " ".join(line.strip() for line in screen_lines(e.backend)) == "Address verification cancelled"
        wait_for_text(e.backend, HOME_READY)
        # nothing changed: the key is still given silently
        assert e.client.get_public_key().data == expected_public_key()
