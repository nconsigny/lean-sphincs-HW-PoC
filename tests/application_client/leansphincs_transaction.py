"""The transaction "LSTX version 1" (doc/TRANSACTION.md, doc/DESIGN.md 5.1, 5.2, 9.5) as the host builds it, and what
the review must show, computed here from the transaction's own fields.

This module is written from the document, not from the app's C code nor from unit-tests/tx/tx_cases.py (the tests
compare the two where both apply). Keccak-256 is pycryptodome's.
"""

from dataclasses import dataclass

from Crypto.Hash import keccak

VERSION = 0x01
FIXED_LEN = 55
MAX_TX_LEN = 510
MAX_MEMO_LEN = MAX_TX_LEN - FIXED_LEN          # 455
DOMAIN_WORD = bytes([0x4C, 0x53, 0x54, 0x01])  # "LST", format version 1
RESERVED_CLASS = bytes([0x4C, 0x53])           # "LS": m[32..34) of every m the device derives itself
DECIMALS = 9
UNIT = "LSX"
LINE_LEN = 11    # characters of a line of the memo's pages
PAGE_LINES = 3   # lines of a page


def keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=bytes(data)).digest()


def derive_m(payload: bytes) -> bytes:
    """m = Keccak-256(T) || 4C 53 54 01 (doc/TRANSACTION.md section 3)."""
    return keccak256(payload) + DOMAIN_WORD


@dataclass
class Transaction:
    chain_id: int
    nonce: int
    to: bytes
    value: int
    max_fee: int
    memo: bytes = b""
    version: int = VERSION
    memo_len: int | None = None      # None: len(memo); another value makes a payload the device must refuse

    def serialize(self) -> bytes:
        assert len(self.to) == 20
        length = len(self.memo) if self.memo_len is None else self.memo_len
        return (bytes([self.version]) + self.chain_id.to_bytes(8, "big") + self.nonce.to_bytes(8, "big")
                + bytes(self.to) + self.value.to_bytes(8, "big") + self.max_fee.to_bytes(8, "big")
                + length.to_bytes(2, "big") + bytes(self.memo))

    def m(self) -> bytes:
        return derive_m(self.serialize())

    def review_pairs(self) -> list[tuple[str, str]]:
        """The pairs of the review before the memo, in their order (doc/TRANSACTION.md section 4)."""
        return [("Amount", amount_text(self.value)), ("To", address_text(self.to)),
                ("Max fees", amount_text(self.max_fee)), ("Chain ID", str(self.chain_id)), ("Nonce", str(self.nonce))]

    def memo_pages(self) -> list[tuple[str, list[str]]]:
        """(title, lines) of each page of the memo; [] for an empty memo."""
        lines = memo_lines(self.memo)
        pages = [lines[at:at + PAGE_LINES] for at in range(0, len(lines), PAGE_LINES)]
        if len(pages) == 1:
            return [("Memo", pages[0])]
        return [("Memo (%d/%d)" % (i + 1, len(pages)), page) for i, page in enumerate(pages)]


def amount_text(v: int) -> str:
    whole, frac = divmod(v, 10 ** DECIMALS)
    decimals = str(frac).rjust(DECIMALS, "0").rstrip("0")
    return f"{whole}.{decimals} {UNIT}" if decimals else f"{whole} {UNIT}"


def address_text(to: bytes) -> str:
    return "0x" + bytes(to).hex()


def memo_valid(memo: bytes) -> bool:
    """The rule of the memo (doc/TRANSACTION.md section 1), as the document states it: printable ASCII; no space
    first, last or after a space; and a place for a line break (two neighbours that are not spaces) in every 12
    bytes in a row."""
    if any(b < 0x20 or b > 0x7E for b in memo):
        return False
    if memo[:1] == b" " or memo[-1:] == b" " or b"  " in memo:
        return False
    for start in range(0, len(memo) - LINE_LEN):
        window = memo[start:start + LINE_LEN + 1]
        if all(window[i] == 0x20 or window[i + 1] == 0x20 for i in range(LINE_LEN)):
            return False
    return True


def memo_lines(memo: bytes) -> list[str]:
    """The lines of the memo's pages: each the longest of at most LINE_LEN characters that ends at the memo's end
    or between two characters that are not spaces."""
    text, lines = bytes(memo).decode("ascii"), []
    while len(text) > LINE_LEN:
        cut = LINE_LEN
        while not (text[cut - 1] != " " and text[cut] != " "):
            cut -= 1
            assert cut > 0, "a memo that breaks the rule has no lines"
        lines.append(text[:cut])
        text = text[cut:]
    if text:
        lines.append(text)
    return lines
