"""GET_SIGNATURE after a release (doc/DESIGN.md 4.4 rule 5, 12.3: "read-out"): chunks out of order and twice; the
signature wiped by a new SIGN_TX first chunk and by GET_PUBLIC_KEY with P1 = 1; kept by GET_PUBLIC_KEY with P1 = 0
and the other commands that never change the signing state."""

import random

from application_client.leansphincs_command_sender import SIGNATURE_CHUNKS, Errors, KeyFlags
from application_client.leansphincs_navigation import ticks_until_answer

from .utils import back_home, case_tx, check_signed, default_reference, press_both, sign_tx, wait_review, walk_to


def _sign(e, ref, name):
    T = case_tx(name).serialize()
    out = sign_tx(e, T, ref)
    check_signed(out, T, ref)
    back_home(e)
    return out.signature


def test_read_out(emu, key_image):
    ref = default_reference()
    with emu.start(key_image.nvram) as e:
        sig = _sign(e, ref, "minimal")
        # out of order and twice
        order = list(range(SIGNATURE_CHUNKS))
        random.Random(898685).shuffle(order)
        again, sw = e.client.get_signature(order + order[:5] + [23, 0])
        assert sw == Errors.SWO_SUCCESS and again == sig
        assert len(e.client.get_signature_chunk(23).data) == 126
        # the commands that never change the signing state
        assert e.client.get_version().status == Errors.SWO_SUCCESS
        assert e.client.get_app_name().status == Errors.SWO_SUCCESS
        assert e.client.key_info().flags & KeyFlags.SIGNATURE_READABLE
        assert e.client.get_public_key().status == Errors.SWO_SUCCESS
        assert e.client.get_signature()[0] == sig
        # a new SIGN_TX first chunk wipes it, also a chunk of a reception that is never finished
        T = case_tx("largest_memo").serialize()
        assert e.client.sign_tx_chunk(0, True, T[:255]).status == Errors.SWO_SUCCESS
        assert e.client.get_signature_chunk(0).status == Errors.SW_SEQUENCE
        assert not e.client.key_info().flags & KeyFlags.SIGNATURE_READABLE
        # a new signature, then GET_PUBLIC_KEY with P1 = 1 (cancelled) wipes it
        _sign(e, ref, "one_byte_memo")
        assert e.client.get_signature_chunk(5).status == Errors.SWO_SUCCESS
        with e.client.get_public_key_with_confirmation():
            wait_review(e)
            walk_to(e, "^Cancel$")
            press_both(e)
            ticks_until_answer(e.backend)
        assert e.client.get_async_response().status == Errors.SWO_CONDITIONS_NOT_SATISFIED
        assert e.client.get_signature_chunk(5).status == Errors.SW_SEQUENCE
        # and a refused SIGN_TX first chunk too (rule 5: wiped before the command's own checks)
        _sign(e, ref, "zero_amounts")
        assert e.client.sign_tx_chunk(0, False, b"\x02" + T[1:60]).status == Errors.SWO_INCORRECT_DATA
        assert e.client.get_signature_chunk(0).status == Errors.SW_SEQUENCE
        assert e.client.key_info().count == 3
