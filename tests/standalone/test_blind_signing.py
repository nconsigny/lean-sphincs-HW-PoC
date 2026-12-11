"""SIGN_HASH and the blind-signing setting (doc/DESIGN.md 5.3, 9.5, 12.3: "blind signing").

The SDK's own pages are expected as they are: its warning "Blind signing ahead" is followed by a page that reads
"Reject transaction" although the review is a message's, the choice screen's title is shortened by the SDK
("This me...r-signed"), and the sign page reads "Accept risk and sign message" (doc/DESIGN.md 9.5, L17).
"""

from ragger.navigator import NavInsID as N

from application_client.leansphincs_command_sender import Errors, KeyFlags
from application_client.leansphincs_navigation import review_then, screen_lines, ticks_until_answer, wait_for_text
from application_client.leansphincs_transaction import DOMAIN_WORD

from .utils import HOME_READY, SIG_LEN_WORD, default_reference, wait_review, walk_pages

M = bytes(range(32)) + bytes([0x00, 0x01, 0x02, 0x03])          # a raw m outside the reserved class
M_RESERVED = bytes(range(32)) + DOMAIN_WORD                     # "LS..": the class of the m the device derives


def _enable_blind_signing(e):
    """Home, App settings, the switch on, back home; GET_KEY_INFO's flag must follow."""
    e.navigator.navigate([N.RIGHT_CLICK, N.BOTH_CLICK, N.BOTH_CLICK], screen_change_before_first_instruction=False)
    assert screen_lines(e.backend)[-1] == "Enabled"
    e.navigator.navigate([N.RIGHT_CLICK, N.BOTH_CLICK, N.LEFT_CLICK], screen_change_before_first_instruction=False)
    assert screen_lines(e.backend) == ["leanSPHINCS final", "app is ready"]
    assert e.client.key_info().flags & KeyFlags.BLIND_SIGNING


def test_blind_signing_disabled(emu, key_image, snapshots_path):
    """Setting off: 0xB00A at once, then the choice screen; a GET_VERSION while it is up is answered; "Reject message"
    goes home; "Go to settings" opens the switch, which then enables blind signing."""
    with emu.start(key_image.nvram) as e:
        r = e.client.sign_hash_sync(M)
        assert (r.status, r.data) == (Errors.SW_BLIND_DISABLED, b"")
        wait_review(e)
        e.navigator.navigate_until_text_and_compare(N.RIGHT_CLICK, [], "^Reject message$", snapshots_path,
                                                    "blind_signing_disabled_choice",
                                                    screen_change_before_first_instruction=False, timeout=60)
        r = e.client.get_version()            # no answer is owed while the choice is up
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, bytes([0, 8, 0]))
        e.navigator.navigate([N.BOTH_CLICK], screen_change_before_first_instruction=False)
        assert screen_lines(e.backend) == ["leanSPHINCS final", "app is ready"]
        assert not e.client.key_info().flags & KeyFlags.BLIND_SIGNING
        # again, and "Go to settings"
        assert e.client.sign_hash_sync(M).status == Errors.SW_BLIND_DISABLED
        wait_review(e)
        pages = walk_pages(e, "^Go to settings$")
        assert pages[0] == ["This message cannot", "be clear-signed"]
        e.navigator.navigate([N.BOTH_CLICK], screen_change_before_first_instruction=False)
        assert screen_lines(e.backend) == ["Blind signing", "Enable blind signing", "of raw messages", "Disabled"]
        e.navigator.navigate([N.BOTH_CLICK], screen_change_before_first_instruction=False)
        assert screen_lines(e.backend)[-1] == "Enabled"
        assert e.client.key_info().flags & KeyFlags.BLIND_SIGNING


def test_blind_signing_enabled_approve(emu, key_image, snapshots_path):
    """Setting on: the SDK's warning (its second page "Reject transaction"), accepted; the review of the 36 bytes of
    m; approved: m || 16 0E and the reference's signature of m."""
    ref = default_reference()
    with emu.start(key_image.nvram) as e:
        _enable_blind_signing(e)
        with e.client.sign_hash(M):
            wait_review(e)
            name = "blind_signing_warning"
            e.navigator.navigate_and_compare(snapshots_path, name, [N.RIGHT_CLICK, N.LEFT_CLICK],
                                             screen_change_before_first_instruction=False)
            assert screen_lines(e.backend)[0] == "Blind signing ahead"
            e.backend.right_click()
            e.backend.wait_for_screen_change()
            assert screen_lines(e.backend) == ["Reject transaction"]          # the SDK's doing (9.5)
            e.backend.left_click()
            e.backend.wait_for_screen_change()
            e.backend.both_click()                                            # accept the risk
            e.backend.wait_for_screen_change()
            pages = [screen_lines(e.backend)]
            review_then(e.navigator, "approve", snapshots_path, "blind_signing_review", kind="message",
                        first_wait=False, blind=True)
            n = ticks_until_answer(e.backend)
        assert pages[0] == ["Review message"]
        r = e.client.get_async_response()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, M + SIG_LEN_WORD), f"{r.status:#06x}"
        sig, sw = e.client.get_signature()
        assert sw == Errors.SWO_SUCCESS and sig == ref.sign(M) and ref.verify(M, sig)
        assert e.client.key_info().count == 1
        assert n < 1000
        wait_for_text(e.backend, HOME_READY)


def test_blind_signing_review_text(emu, key_image):
    """The review's pages as text: "Hash" = "0x" and the 64 hexadecimal characters of m[0..32), "Domain" = "0x" and
    the 8 of m[32..36): all 36 bytes, nothing cut. Then rejected: 0x6985, nothing counted, nothing to read."""
    with emu.start(key_image.nvram) as e:
        _enable_blind_signing(e)
        with e.client.sign_hash(M):
            wait_review(e)
            e.backend.both_click()
            e.backend.wait_for_screen_change()
            pages = walk_pages(e, "^Reject message$")
            e.backend.both_click()
            ticks_until_answer(e.backend)
        assert e.client.get_async_response().status == Errors.SWO_CONDITIONS_NOT_SATISFIED
        hash_pages = [p for p in pages if p[0].startswith("Hash")]
        domain_pages = [p for p in pages if p[0].startswith("Domain")]
        assert "".join("".join(p[1:]) for p in hash_pages) == "0x" + M[:32].hex()
        assert "".join("".join(p[1:]) for p in domain_pages) == "0x" + M[32:].hex()
        assert e.client.key_info().count == 0
        assert e.client.get_signature_chunk(0).status == Errors.SW_SEQUENCE


def test_reserved_domain(emu, key_image):
    """An m of the class the device derives itself ("LS"): 0xB00B with the setting off (no choice screen) and on."""
    with emu.start(key_image.nvram) as e:
        r = e.client.sign_hash_sync(M_RESERVED)
        assert (r.status, r.data) == (Errors.SW_RESERVED_DOMAIN, b"")
        assert screen_lines(e.backend) == ["leanSPHINCS final", "app is ready"]
        for word in (b"LS\x00\x00", b"LS\xff\xff", b"LST\x02"):
            assert e.client.sign_hash_sync(M[:32] + word).status == Errors.SW_RESERVED_DOMAIN
        _enable_blind_signing(e)
        r = e.client.sign_hash_sync(M_RESERVED)
        assert (r.status, r.data) == (Errors.SW_RESERVED_DOMAIN, b"")
        assert e.client.key_info().count == 0
