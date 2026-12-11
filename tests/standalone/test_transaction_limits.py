"""The limits of SIGN_TX (doc/DESIGN.md 4.4 rule 1, 5.1, 12.3: "transaction limits"; doc/TRANSACTION.md sections 1,
2). The payloads are the cases of unit-tests/tx/tx_cases.py (the script that writes doc/TRANSACTION.md's cases) or
are built here with the client's Transaction: no payload is typed in hexadecimal."""

import pytest

from application_client.leansphincs_command_sender import MAX_TX_LEN, Errors, KeyFlags
from application_client.leansphincs_transaction import MAX_MEMO_LEN, Transaction, memo_valid

from .utils import back_home, case, case_tx, check_signed, default_reference, sign_tx, tx_cases

TO = bytes(range(0x30, 0x44))


def test_the_client_writes_the_cases_of_the_document():
    """Transaction.serialize() and derive_m() give the bytes and the m of every accepted case of
    doc/TRANSACTION.md, and the client's statement of the memo's rule agrees with the cases and with the script's."""
    for c in tx_cases.accepted_cases():
        tx = case_tx(c["name"])
        assert tx.review_pairs() == c["pairs"][:5]
        assert [(t, "\n".join(lines)) for t, lines in tx.memo_pages()] == c["pairs"][5:]
        assert memo_valid(c["memo"])
    for name, data, status, _sw, _why in tx_cases.REJECTED:
        if status == "MEMO_ENCODING_ERROR":
            assert not memo_valid(data[55:]), name


@pytest.mark.parametrize("name", ["minimal", "largest_memo"])
def test_memo_empty_and_largest(emu, key_image, snapshots_path, name):
    """The memo empty (55 bytes, one chunk) and of 455 bytes (510 bytes in 3 chunks of 200, 200 and 110): reviewed
    (golden files), approved, the reference's signature."""
    ref = default_reference()
    tx = case_tx(name)
    T = tx.serialize()
    assert len(T) == (55 if name == "minimal" else MAX_TX_LEN)
    with emu.start(key_image.nvram) as e:
        out = sign_tx(e, T, ref, path=snapshots_path, name=f"review_{name}", chunk=200)
        check_signed(out, T, ref)
        back_home(e)


def test_chunks_and_lengths(emu, key_image):
    """Rule 1 of 4.4 and the parser's refusals, each answered at once with no review; a valid payload is signed
    afterwards, so nothing was left behind."""
    T = case_tx("largest_memo").serialize()        # 510 bytes
    c = None
    with emu.start(key_image.nvram) as e:
        c = e.client
        # chunk order: a skipped index, a repeated one, a chunk without a reception
        assert c.sign_tx_chunk(0, True, T[:200]).status == Errors.SWO_SUCCESS
        assert c.sign_tx_chunk(2, True, T[200:400]).status == Errors.SWO_INCORRECT_P1_P2
        assert c.sign_tx_chunk(1, False, T[200:400]).status == Errors.SWO_INCORRECT_P1_P2   # the reception was wiped
        assert c.sign_tx_chunk(0, True, T[:200]).status == Errors.SWO_SUCCESS
        assert c.sign_tx_chunk(1, True, T[200:400]).status == Errors.SWO_SUCCESS
        assert c.sign_tx_chunk(1, True, T[200:400]).status == Errors.SWO_INCORRECT_P1_P2
        assert c.sign_tx_chunk(2, False, T[400:]).status == Errors.SWO_INCORRECT_P1_P2
        # P1 = 255, a 256th chunk
        assert c.sign_tx_chunk(255, False, b"\x01").status == Errors.SWO_INCORRECT_P1_P2
        # an empty chunk with more to come; an empty last chunk is received, then refused by the parser
        assert c.sign_tx_chunk(0, True, b"").status == Errors.SWO_WRONG_DATA_LENGTH
        assert c.sign_tx_chunk(0, False, b"").status == Errors.SWO_INCORRECT_DATA
        # 511 bytes: refused by the reception at the chunk that passes 510
        long = Transaction(1, 0, bytes(20), 0, 0, b"x" * (MAX_MEMO_LEN + 1)).serialize()
        assert len(long) == MAX_TX_LEN + 1
        assert long == dict((r[0], r[1]) for r in tx_cases.REJECTED)["total_511"]
        assert c.sign_tx_chunk(0, True, long[:255]).status == Errors.SWO_SUCCESS
        assert c.sign_tx_chunk(1, True, long[255:510]).status == Errors.SWO_SUCCESS
        assert c.sign_tx_chunk(2, False, long[510:]).status == Errors.SWO_WRONG_DATA_LENGTH
        # another command in the middle of a reception wipes it
        assert c.sign_tx_chunk(0, True, T[:200]).status == Errors.SWO_SUCCESS
        assert c.get_version().status == Errors.SWO_SUCCESS
        assert c.sign_tx_chunk(1, False, T[200:400]).status == Errors.SWO_INCORRECT_P1_P2
        # built here: a bad version, a bad memo byte, memos that break the rule of the spaces
        good = case_tx("one_byte_memo")
        for bad in (Transaction(good.chain_id, good.nonce, TO, 1, 1, b"ok", version=2),
                    Transaction(good.chain_id, good.nonce, TO, 1, 1, b"ok", version=0),
                    Transaction(1, 2, TO, 3, 4, b"tab\there"), Transaction(1, 2, TO, 3, 4, b"caf\xc3\xa9"),
                    Transaction(1, 2, TO, 3, 4, b"a  b"), Transaction(1, 2, TO, 3, 4, b" lead"),
                    Transaction(1, 2, TO, 3, 4, b"trail "), Transaction(1, 2, TO, 3, 4, b"a b c d e f g"),
                    Transaction(1, 2, TO, 3, 4, b"memo", memo_len=5), Transaction(1, 2, TO, 3, 4, b"memo", memo_len=3)):
            assert c.sign_tx_chunk(0, False, bad.serialize()).status == Errors.SWO_INCORRECT_DATA, bad
        # every refused case of doc/TRANSACTION.md, in chunks the reception accepts
        for name, data, _status, sw, _why in tx_cases.REJECTED:
            parts = [data[i:i + 255] for i in range(0, len(data), 255)] or [b""]
            for i, part in enumerate(parts[:-1]):
                assert c.sign_tx_chunk(i, True, part).status == Errors.SWO_SUCCESS, name
            assert c.sign_tx_chunk(len(parts) - 1, False, parts[-1]).status == sw, name
        assert c.key_info().count == 0
        assert not c.key_info().flags & KeyFlags.SIGNATURE_READABLE
        T = case_tx("one_byte_memo").serialize()
        out = sign_tx(e, T, default_reference())
        check_signed(out, T, default_reference())
    assert case("one_byte_memo")["T"] == T
