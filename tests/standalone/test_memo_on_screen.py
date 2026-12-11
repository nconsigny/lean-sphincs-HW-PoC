"""The memo on the screen (doc/DESIGN.md 9.5, 12.3; doc/TRANSACTION.md section 4): a comparison of text, not of
pictures. For each accepted case of doc/TRANSACTION.md and for random memos that keep the rule of the spaces, the
review is walked page by page and the lines the emulator's text events give are compared with the transaction's own
fields: the memo's lines put together are the memo byte for byte; no line starts or ends with a space; no line is
over 11 characters; a page has at most three lines; the pages are titled "Memo" or "Memo (i/n)"; and the lines are
those the rule of the document gives (the client's memo_lines). The other pairs are the transaction's fields as the
client formats them. Each review is then rejected."""

import random

from application_client.leansphincs_command_sender import Errors
from application_client.leansphincs_navigation import ticks_until_answer
from application_client.leansphincs_transaction import (LINE_LEN, MAX_MEMO_LEN, PAGE_LINES, Transaction, memo_lines,
                                                        memo_valid)

from .utils import case_tx, press_both, tx_cases, wait_review, walk_pages

RANDOM_MEMOS = 40
SEED = 898685


def _random_memo(rng: random.Random) -> bytes:
    """A memo that keeps the rule: printable ASCII with spaces where the rule allows them, of a random length."""
    while True:
        n = rng.choice([rng.randint(1, 30), rng.randint(1, 120), rng.randint(1, MAX_MEMO_LEN)])
        p_space = rng.choice([0.0, 0.1, 0.3, 0.45])
        memo = bytes(0x20 if rng.random() < p_space else rng.randint(0x21, 0x7E) for _ in range(n))
        if memo_valid(memo):
            return memo


def _pairs(pages):
    """(title, lines) of each page between the title page and the "Sign transaction" page."""
    assert pages[0] == ["Review transaction", "to send LSX"], pages[0]
    assert pages[-2] == ["Sign transaction"] and pages[-1] == ["Reject transaction"], pages[-2:]
    return [(p[0], p[1:]) for p in pages[1:-2]]


def _check_review(tx: Transaction, pages) -> int:
    pairs = _pairs(pages)
    fields = tx.review_pairs()
    shown = []      # the five fields: a value wraps over several pages only for no field here
    for title, lines in pairs[:len(fields)]:
        shown.append((title, "".join(lines)))
    assert shown == fields, (shown, fields)
    memo = pairs[len(fields):]
    if not tx.memo:
        assert memo == []
        return 0
    n = len(memo)
    titles = ["Memo"] if n == 1 else ["Memo (%d/%d)" % (i + 1, n) for i in range(n)]
    assert [t for t, _ in memo] == titles
    lines = [line for _, page in memo for line in page]
    assert all(1 <= len(page) <= PAGE_LINES for _, page in memo), memo
    assert all(len(page) == PAGE_LINES for _, page in memo[:-1]), memo
    assert all(1 <= len(line) <= LINE_LEN and line[0] != " " and line[-1] != " " for line in lines), lines
    assert "".join(lines).encode() == tx.memo, ("".join(lines), tx.memo)
    assert lines == memo_lines(tx.memo)
    return n


def test_the_memo_on_the_screen(emu, key_image, report):
    rng = random.Random(SEED)
    txs = [(c["name"], case_tx(c["name"])) for c in tx_cases.accepted_cases()]
    for i in range(RANDOM_MEMOS):
        memo = _random_memo(rng)
        assert tx_cases.memo_valid(memo)          # the transaction script's statement of the rule agrees
        txs.append((f"random {i}", Transaction(rng.randrange(2 ** 64), rng.randrange(2 ** 64), rng.randbytes(20),
                                               rng.randrange(2 ** 64), rng.randrange(2 ** 64), memo)))
    reviews = memo_pages = lines = 0
    with emu.start(key_image.nvram) as e:
        for name, tx in txs:
            with e.client.sign_tx(tx.serialize()):
                wait_review(e)
                pages = walk_pages(e, "^Reject transaction$")
                press_both(e)
                ticks_until_answer(e.backend)
            r = e.client.get_async_response()
            assert (r.status, r.data) == (Errors.SWO_CONDITIONS_NOT_SATISFIED, b""), name
            try:
                memo_pages += _check_review(tx, pages)
            except AssertionError as exc:
                raise AssertionError(f"{name}: memo {tx.memo!r}: {exc}") from exc
            reviews += 1
            lines += len(memo_lines(tx.memo)) if tx.memo else 0
        assert e.client.key_info().count == 0
    report(f"{reviews} reviews walked ({len(txs) - RANDOM_MEMOS} cases of doc/TRANSACTION.md, {RANDOM_MEMOS} random "
           f"memos, seed {SEED}): {memo_pages} memo pages, {lines} lines, each as the rule gives it")
