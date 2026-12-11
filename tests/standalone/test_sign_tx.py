"""SIGN_TX through the review (doc/DESIGN.md 12.3: "sign, approve after the computation", "sign, approve before the
computation", "sign, reject", "sign, first use then again", "three rejections, then an approval").

Every signature is compared byte for byte with the reference's (tests/signer/ref.py on the seed the client derives
from Speculos' recovery phrase), every m with the client's own derivation from the transaction's bytes.
"""

import pytest

from application_client.leansphincs_command_sender import Errors
from application_client.leansphincs_navigation import SCHED_SLICE_FINISH, slices, ticks_until_answer
from application_client.leansphincs_seed import Reference
from application_client.leansphincs_transaction import Transaction, derive_m

from .utils import back_home, case_tx, check_signed, default_reference, press_both, sign_tx, ticks_to_wait, \
    wait_review, walk_to

# The golden files of the review of `whole_and_tiny`, shared by the two approve tests
REVIEW = "review_whole_and_tiny"
REVIEW_TO_REJECT = "review_whole_and_tiny_to_reject"
_SIGNATURES: dict[str, bytes] = {}


def test_sign_approve_after_the_computation(emu, key_image, snapshots_path, report):
    """The review appears; the ticks the computation needs before LSF_WAIT, and 5 more; the approval; the answer in
    at most two ticks (what is held back is at most two finishing slices, w + 1,388 perms at a first use)."""
    ref, tx = default_reference(), case_tx("whole_and_tiny")
    T, m = tx.serialize(), tx.m()
    wait = ticks_to_wait(ref, m, first_use=True)
    with emu.start(key_image.nvram) as e:
        out = sign_tx(e, T, ref, ticks_before=wait + 5, path=snapshots_path, name=REVIEW)
        check_signed(out, T, ref)
        assert out.ticks_after_choice <= 2, f"{out.ticks_after_choice} ticks after an approval at LSF_WAIT"
        report(f"{wait} + 5 ticks before the approval (the model's slices to LSF_WAIT at a first use); the answer "
               f"{out.ticks_after_choice} tick(s) after it")
        assert e.client.key_info().count == 1
        back_home(e)
    _SIGNATURES["after"] = out.signature
    if "before" in _SIGNATURES:
        assert _SIGNATURES["before"] == _SIGNATURES["after"]


@pytest.mark.builds("default", "no_precompute")
def test_sign_approve_before_the_computation(emu, key_image, snapshots_path, lsf_build, report):
    """The approval as early as the navigator allows (its presses send a few ticks: a few slices have run); then ticks
    until the answer: the same signature, the same golden files. On the no_precompute build nothing is computed before
    the approval at all."""
    ref, tx = default_reference(), case_tx("whole_and_tiny")
    T, m = tx.serialize(), tx.m()
    with emu.start(key_image.nvram) as e:
        out = sign_tx(e, T, ref, path=snapshots_path, name=REVIEW)
        check_signed(out, T, ref)
        # Almost the whole signature is left for after the approval: far more than the two slices of the other test
        assert out.ticks_after_choice > 20, out.ticks_after_choice
        if lsf_build == "no_precompute":
            # Everything after the approval, at the finish budget: the slices of the model of the slice rule. The
            # first runs in the loop turn of the approval itself (the release of the buttons), the second at the
            # tick that Speculos' "press-and-release" sends after the release; the test sends the others
            misses, _ = ref.walk(m)
            before, after = slices.substeps(misses, Reference.counters(ref.sign(m)), True)
            steps = []
            left = slices.run_model(before + after, SCHED_SLICE_FINISH, steps)
            assert out.ticks_after_choice == len(steps) + (1 if left else 0) - 2, out.ticks_after_choice
        assert e.client.key_info().count == 1
        back_home(e)
    report(f"{lsf_build} build: the answer {out.ticks_after_choice} ticks after the approval")
    _SIGNATURES["before"] = out.signature
    if "after" in _SIGNATURES:
        assert _SIGNATURES["before"] == _SIGNATURES["after"]


@pytest.mark.parametrize("where", ["first_page", "last_page"])
@pytest.mark.parametrize("when", ["before_the_computation", "after_the_computation"])
def test_sign_reject(emu, key_image, snapshots_path, where, when):
    """Rejected with the ticks of the computation (none, or the ticks to LSF_WAIT and 5) sent while the first page or
    the "Reject transaction" page is on screen: 0x6985, the NVM image the same before and after, the count unchanged,
    nothing to read; then the same transaction signs to the reference."""
    ref, tx = default_reference(), case_tx("whole_and_tiny")
    T, m = tx.serialize(), tx.m()
    ticks = ticks_to_wait(ref, m, first_use=True) + 5 if when == "after_the_computation" else 0
    with emu.start(key_image.nvram) as e:
        assert e.client.key_info().count == 0
        before = e.nvram_bytes()
        with e.client.sign_tx(T):
            wait_review(e)
            if where == "first_page":
                for _ in range(ticks):
                    e.backend.send_tick()
            walk_to(e, "^Reject transaction$", snapshots_path, REVIEW_TO_REJECT)
            if where == "last_page":
                for _ in range(ticks):
                    e.backend.send_tick()
            press_both(e)
            ticks_until_answer(e.backend)
        r = e.client.get_async_response()
        assert r.status == Errors.SWO_CONDITIONS_NOT_SATISFIED and r.data == b""
        assert e.nvram_bytes() == before, "the rejected signature wrote to the NVM"
        assert e.client.key_info().count == 0
        assert e.client.get_signature_chunk(0).status == Errors.SW_SEQUENCE
        out = sign_tx(e, T, ref)
        check_signed(out, T, ref)
        assert e.client.key_info().count == 1


def _two_messages_under_one_top_leaf(ref: Reference) -> tuple[Transaction, Transaction]:
    """Two transactions (`minimal` and the same with another nonce) whose signatures land under the same top leaf:
    searched with the reference's walk."""
    first = case_tx("minimal")
    leaf = ref.top_leaf(first.m())
    for nonce in range(1, 200_000):
        other = Transaction(first.chain_id, nonce, first.to, first.value, first.max_fee, first.memo)
        if ref.top_leaf(other.m()) == leaf:
            return first, other
    raise AssertionError("no second message under the top leaf")


def test_sign_first_use_then_again(emu, key_image):
    """Two messages under one top leaf: its first signature (one more one-time key before the approval, a first-use
    record after it) and a later one; both approved at LSF_WAIT, both the reference's; the count is 2."""
    ref = default_reference()
    first, second = _two_messages_under_one_top_leaf(ref)
    with emu.start(key_image.nvram) as e:
        for tx, first_use in ((first, True), (second, False)):
            T = tx.serialize()
            out = sign_tx(e, T, ref, ticks_before=ticks_to_wait(ref, tx.m(), first_use) + 5)
            check_signed(out, T, ref)
            assert out.ticks_after_choice <= 2, out.ticks_after_choice
            back_home(e)
        assert e.client.key_info().count == 2


def test_three_rejections_then_an_approval(emu, key_image):
    """Three reviews rejected in a row after their computation, a fourth approved: 0x6985 three times, the count
    unchanged, then the fourth's signature is the reference's (that the third and the fourth computed nothing before
    the approval is shown on the TEST build, tests/emu)."""
    ref = default_reference()
    names = ["minimal", "one_byte_memo", "zero_amounts", "whole_and_tiny"]
    with emu.start(key_image.nvram) as e:
        for name in names[:3]:
            tx = case_tx(name)
            out = sign_tx(e, tx.serialize(), ref, choice="reject",
                          ticks_before=ticks_to_wait(ref, tx.m(), first_use=True) + 5)
            assert out.status == Errors.SWO_CONDITIONS_NOT_SATISFIED and out.data == b"", f"{out.status:#06x}"
            assert e.client.key_info().count == 0
        tx = case_tx(names[3])
        out = sign_tx(e, tx.serialize(), ref)
        check_signed(out, tx.serialize(), ref)
        assert e.client.key_info().count == 1
        assert derive_m(tx.serialize()) == out.data[:36]
