"""Time and the screens under Speculos (doc/DESIGN.md 7.1, 12.3).

The app computes one slice of the signature for each ticker event while a review is on screen. The tests keep the
emulator's ticker paused and send every tick themselves, so that nothing depends on wall-clock time:

    run_ticks(backend, n)         n single ticks (each processed by the app before the next is sent)
    ticks_until_answer(backend)   single ticks until the pending answer of an exchange_async is there
    slices_to_wait(walk, counters, first_use)
                                  the slices a signature computes before the engine waits for the approval, from what
                                  the reference says about the message (the model of the slice rule in
                                  tests/signer/slices.py)
    review_then(navigator, ...)   walks a review page by page up to its "Sign ..." or "Reject ..." page, comparing each
                                  page with the golden files, presses both buttons and takes no picture of what follows

A button press of Speculos' REST API ("press-and-release") sends two ticks of its own while the ticker is paused, and
the navigator sends ticks while it waits for a screen change: a walk through a review lets the app compute a few
slices. That is the only time that passes without a tick sent here.
"""

import os
import sys
from pathlib import Path

from ragger.backend import SpeculosBackend
from ragger.backend.speculos import has_data_available
from ragger.navigator import NavInsID, Navigator

_SIGNER = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "signer"))
if _SIGNER not in sys.path:
    sys.path.insert(0, _SIGNER)
import slices  # noqa: E402  (tests/signer/slices.py: the model of the slice rule, checked natively against the engine)

SCHED_SLICE_REVIEW = 500    # ledger-app/src/constants.h: the review budget, perms
SCHED_SLICE_FINISH = 1700   # ... and the finish budget


def run_ticks(backend: SpeculosBackend, n: int) -> None:
    """Pause, n single ticks, resume (the pause nests: a test that keeps the ticker paused stays paused)."""
    backend.pause_ticker()
    try:
        for _ in range(n):
            backend.send_tick()
    finally:
        backend.resume_ticker()


def answer_is_there(backend: SpeculosBackend) -> bool:
    if backend.last_async_response is not None:
        return True
    pending = getattr(backend, "_pending_async_response", None)   # ragger 1.50.0's pending exchange_async
    return pending is not None and has_data_available(pending, timeout=0.005)


def ticks_until_answer(backend: SpeculosBackend, limit: int = 3000) -> int:
    """Inside an exchange_async block: single ticks until its answer has arrived; returns the ticks sent."""
    n = 0
    backend.pause_ticker()
    try:
        while not answer_is_there(backend):
            assert n < limit, f"no answer after {limit} ticks"
            backend.send_tick()
            n += 1
    finally:
        backend.resume_ticker()
    return n


def slices_to_wait(walk: int, counters: list[int], first_use: bool, budget: int = SCHED_SLICE_REVIEW) -> int:
    """The ticks a signature takes, from the review's start, to the step that answers LSF_WAIT (that step included):
    `walk` the misses of the randomizer walk, `counters` the three WOTS+C counters (Reference.walk, .counters),
    `first_use` whether the top leaf has not signed before on this installation. About 257, or 289 at a first use,
    for an expected message (doc/DESIGN.md 7.3)."""
    before, _after = slices.substeps(walk, counters, first_use)
    steps: list[int] = []
    slices.run_model(before, budget, steps)
    return len(steps) + 1


def screen_lines(backend: SpeculosBackend) -> list[str]:
    """The text of the current screen, line by line, as the emulator's events give it."""
    return [e["text"] for e in backend.get_current_screen_content()["events"]]


def screen_text(backend: SpeculosBackend) -> str:
    return " | ".join(screen_lines(backend))


def wait_for_text(backend: SpeculosBackend, pattern: str, ticks: int = 200) -> int:
    """Single ticks until a line of the screen matches `pattern` (re.match); returns the ticks sent. For screens that
    come after an answer (status screens, home), never for a spinner."""
    import re
    n = 0
    backend.pause_ticker()
    try:
        while not any(re.match(pattern, line) for line in screen_lines(backend)):
            assert n < ticks, f"no {pattern!r} on screen after {ticks} ticks: {screen_text(backend)!r}"
            backend.send_tick()
            n += 1
    finally:
        backend.resume_ticker()
    return n


def choice_page(choice: str, kind: str = "transaction", blind: bool = False) -> str:
    """The pattern of the page that takes the choice: the SDK's "Sign transaction", "Reject transaction", and for a
    blind-signed message "Accept risk and" / "sign message" (two lines), "Reject message"."""
    assert choice in ("approve", "reject")
    if choice == "reject":
        return "^Reject %s$" % kind
    return "^Accept risk and" if blind else "^Sign %s$" % kind


def review_then(navigator: Navigator, choice: str, path: Path | None, test_case_name: str | None,
                kind: str = "transaction", first_wait: bool = True, blind: bool = False) -> None:
    """Walks the review on screen up to its "Sign <kind>" page (choice "approve") or "Reject <kind>" page (choice
    "reject"), comparing every page with the golden files of `test_case_name` (none if it is None), then presses
    both buttons. No picture is taken after the press."""
    text = choice_page(choice, kind, blind)
    navigator.navigate_until_text_and_compare(NavInsID.RIGHT_CLICK, [NavInsID.BOTH_CLICK], text,
                                              path if test_case_name else None, test_case_name,
                                              screen_change_before_first_instruction=first_wait,
                                              screen_change_after_last_instruction=False, timeout=60)
