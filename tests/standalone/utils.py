"""Helpers of the functional tests: the transactions of doc/TRANSACTION.md, the flows of a signature, the screens."""

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ragger.navigator import NavInsID

from application_client.leansphincs_command_sender import SIGNATURE_LEN, Errors
from application_client.leansphincs_navigation import (review_then, screen_lines, slices_to_wait, ticks_until_answer,
                                                       wait_for_text)
from application_client.leansphincs_seed import Reference, slip21_seed, SPECULOS_MNEMONIC
from application_client.leansphincs_transaction import Transaction, derive_m

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "unit-tests" / "tx"))
import tx_cases  # noqa: E402  (unit-tests/tx/tx_cases.py: the script that writes the cases of doc/TRANSACTION.md)

SIG_LEN_WORD = SIGNATURE_LEN.to_bytes(2, "big")    # 16 0E
HOME_READY = "^app is ready$"                         # the home screen's second line with a ready key


def case(name: str) -> dict:
    for c in tx_cases.accepted_cases():
        if c["name"] == name:
            return c
    raise KeyError(name)


def case_tx(name: str) -> Transaction:
    """The case of doc/TRANSACTION.md as this client's Transaction; its bytes must be the case's."""
    c = case(name)
    tx = Transaction(chain_id=c["chain_id"], nonce=c["nonce"], to=c["to"], value=c["value"], max_fee=c["max_fee"],
                     memo=c["memo"])
    assert tx.serialize() == c["T"] and derive_m(tx.serialize()) == c["m"], name
    return tx


def default_reference() -> Reference:
    return Reference.of(slip21_seed(SPECULOS_MNEMONIC))


@dataclass
class Signed:
    status: int
    data: bytes
    ticks_after_choice: int
    signature: bytes | None = None
    pages: list = field(default_factory=list)


def wait_review(e) -> None:
    """The review (or consent) has replaced the previous screen; a tick is sent only if the screen has not changed
    yet."""
    e.backend.wait_for_screen_change()


def walk_to(e, text: str, path: Path | None = None, name: str | None = None) -> None:
    """Right presses from the page on screen (already compared with golden 0 if `name`) to the page with `text`."""
    e.navigator.navigate_until_text_and_compare(NavInsID.RIGHT_CLICK, [], text, path if name else None, name,
                                                screen_change_before_first_instruction=False, timeout=60)


def walk_pages(e, text: str, limit: int = 120) -> list[list[str]]:
    """Right presses from the page on screen to the page whose line is `text`; the lines of every page seen."""
    pages = [screen_lines(e.backend)]
    while not any(re.match(text, line) for line in pages[-1]):
        assert len(pages) < limit, pages[-3:]
        e.backend.right_click()
        e.backend.wait_for_screen_change()
        pages.append(screen_lines(e.backend))
    return pages


def press_both(e) -> None:
    e.backend.both_click()


def sign_tx(e, T: bytes, ref: Reference | None = None, *, choice: str = "approve", ticks_before: int = 0,
            path: Path | None = None, name: str | None = None, chunk: int = 255, kind: str = "transaction",
            read: bool = True) -> Signed:
    """SIGN_TX of the payload T: the review is waited for, `ticks_before` ticks are sent at its first page, the
    review is walked to its sign or reject page (compared with golden `name`), both buttons, ticks until the answer.
    With `read` and 0x9000 the signature is read in 24 chunks. (`ref` is not used: check_signed compares.)"""
    with e.client.sign_tx(T, chunk):
        wait_review(e)
        if ticks_before:
            for _ in range(ticks_before):
                e.backend.send_tick()
        review_then(e.navigator, choice, path, name, kind=kind, first_wait=False)
        n = ticks_until_answer(e.backend)
    r = e.client.get_async_response()
    out = Signed(r.status, r.data, n)
    if read and r.status == Errors.SWO_SUCCESS:
        out.signature, sw = e.client.get_signature()
        assert sw == Errors.SWO_SUCCESS, f"GET_SIGNATURE: {sw:#06x}"
    return out


def check_signed(out: Signed, T: bytes, ref: Reference) -> None:
    """The answer is m || 16 0E with the client's own m, and the signature is the reference's, byte for byte."""
    m = derive_m(T)
    assert out.status == Errors.SWO_SUCCESS, f"{out.status:#06x}"
    assert out.data == m + SIG_LEN_WORD, out.data.hex()
    assert out.signature == ref.sign(m), "the signature is not the reference's"
    assert ref.verify(m, out.signature)


def back_home(e) -> list[str]:
    """Ticks until the home screen of a ready key is back (a status screen ends by itself after about 3 s)."""
    wait_for_text(e.backend, HOME_READY, ticks=100)
    return screen_lines(e.backend)


def generate_key_on_screen(e, confirm: str = "^Create key$", p1: int = 0,
                           path: Path | None = None, name: str | None = None) -> tuple[int, bytes, int]:
    """GENERATE_KEY, the consent walked to its page whose line matches `confirm` (pages compared with golden files if
    `name`), both
    buttons, then ticks until the answer: (status word, data, ticks after the consent)."""
    with e.client.generate_key(p1):
        e.navigator.navigate_until_text_and_compare(NavInsID.RIGHT_CLICK, [NavInsID.BOTH_CLICK], confirm,
                                                    path if name else None, name,
                                                    screen_change_after_last_instruction=False, timeout=60)
        assert screen_lines(e.backend)[:1] == ["Generating key"], screen_lines(e.backend)
        ticks = ticks_until_answer(e.backend, limit=2000)
    r = e.client.get_async_response()
    return r.status, r.data, ticks


def ticks_to_wait(ref: Reference, m: bytes, first_use: bool) -> int:
    misses, _index = ref.walk(m)
    return slices_to_wait(misses, Reference.counters(ref.sign(m)), first_use)
