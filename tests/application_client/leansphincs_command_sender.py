"""The commands of the leanSPHINCS app (doc/APDU.md, doc/DESIGN.md section 4), one method per command.

The commands that answer only after the user's choice on the device (GET_PUBLIC_KEY with P1 = 1, the last chunk of
SIGN_TX, SIGN_HASH, GENERATE_KEY) are context managers around `backend.exchange_async`: the caller walks the screens
and sends the ticks inside the `with` block, and reads `get_async_response()` after it.

Nothing here talks to a device: the tests run it against the Speculos emulator only.
"""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum

from ragger.backend.interface import RAPDU, BackendInterface

CLA: int = 0xE0          # the app's commands, every build
CLA_TEST: int = 0xE1     # the test command set, TEST builds only (doc/APDU.md section 5)
CLA_OS: int = 0xB0       # Ledger's own commands, answered by the SDK

MAX_CHUNK: int = 255     # data bytes of one APDU
MAX_TX_LEN: int = 510    # the largest SIGN_TX payload
PUBLIC_KEY_LEN: int = 36  # P (18) || root (18)
MESSAGE_LEN: int = 36    # m
SIGNATURE_LEN: int = 5646
SIGNATURE_CHUNK: int = 240
SIGNATURE_CHUNKS: int = 24   # 23 of 240 bytes and one of 126
LIFETIME: int = 287_700


class InsType(IntEnum):
    GET_VERSION = 0x03
    GET_APP_NAME = 0x04
    GET_PUBLIC_KEY = 0x05
    SIGN_TX = 0x06
    SIGN_HASH = 0x07
    GET_SIGNATURE = 0x08
    GENERATE_KEY = 0x09
    GET_KEY_INFO = 0x0A


class P1(IntEnum):
    P1_START = 0x00          # also: GET_PUBLIC_KEY silent, GENERATE_KEY when no usable key exists
    P1_CONFIRM = 0x01        # GET_PUBLIC_KEY shown and confirmed
    P1_REPLACE = 0x01        # GENERATE_KEY: destroy the stored key (flash-seed builds only)


class P2(IntEnum):
    P2_LAST = 0x00
    P2_MORE = 0x80


class Errors(IntEnum):
    """Status words (doc/APDU.md section 3)."""
    SWO_SUCCESS = 0x9000
    SWO_CONDITIONS_NOT_SATISFIED = 0x6985
    SWO_INCORRECT_P1_P2 = 0x6A86
    SWO_WRONG_DATA_LENGTH = 0x6A87
    SWO_INCORRECT_DATA = 0x6A80
    SWO_INVALID_INS = 0x6D00
    SWO_INVALID_CLA = 0x6E00
    SWO_COMMAND_NOT_ACCEPTED = 0x6901
    SWO_SEC_PIN_15 = 0x5515
    SW_LIFETIME = 0xB001
    SW_STORE = 0xB002
    SW_FAULT = 0xB003
    SW_CEILING = 0xB004
    SW_SEQUENCE = 0xB005
    SW_NOT_AVAILABLE = 0xB006
    SW_NO_KEY = 0xB007
    SW_OVER_CAP = 0xB008
    SW_KEY_EXISTS = 0xB009
    SW_BLIND_DISABLED = 0xB00A
    SW_RESERVED_DOMAIN = 0xB00B
    SW_SEED = 0xB00C


class KeyState(IntEnum):
    """GET_KEY_INFO's key state as the host sees it (3, a stored key of another seed, is sent as 0)."""
    NONE = 0
    INTERRUPTED = 1
    READY = 2
    DAMAGED = 4
    NO_SEED = 5
    NO_COUNTER = 6
    COUNTER_LOST = 7


class KeyFlags(IntEnum):
    TEST_BUILD = 0x01
    SEED_IN_FLASH = 0x02
    BLIND_SIGNING = 0x04
    SIGNATURE_READABLE = 0x08
    FAULT_BUILD = 0x80


@dataclass(frozen=True)
class KeyInfo:
    state: int
    count: int
    lifetime: int
    flags: int
    countermeasures: int
    per_mille: int

    @classmethod
    def unpack(cls, data: bytes) -> "KeyInfo":
        assert len(data) == 13, f"GET_KEY_INFO answers 13 bytes, not {len(data)}"
        return cls(data[0], int.from_bytes(data[1:5], "big"), int.from_bytes(data[5:9], "big"), data[9], data[10],
                   int.from_bytes(data[11:13], "big"))


def split_message(message: bytes, max_size: int = MAX_CHUNK) -> list[bytes]:
    """The chunks of a payload; an empty payload is one empty chunk."""
    return [message[x:x + max_size] for x in range(0, len(message), max_size)] or [b""]


class LeanSphincsCommandSender:
    """One method per command of CLA 0xE0 (and B0 01). The backend's raise policy is the caller's: the tests of
    this repository set RAISE_NOTHING and look at every status word themselves."""

    def __init__(self, backend: BackendInterface) -> None:
        self.backend = backend

    # ---- answered at once ----

    def get_app_and_version(self) -> RAPDU:
        return self.backend.exchange(cla=CLA_OS, ins=0x01, p1=0, p2=0, data=b"")

    def get_version(self) -> RAPDU:
        return self.backend.exchange(cla=CLA, ins=InsType.GET_VERSION, p1=0, p2=0, data=b"")

    def get_app_name(self) -> RAPDU:
        return self.backend.exchange(cla=CLA, ins=InsType.GET_APP_NAME, p1=0, p2=0, data=b"")

    def get_public_key(self) -> RAPDU:
        """GET_PUBLIC_KEY with P1 = 0: the key without a screen."""
        return self.backend.exchange(cla=CLA, ins=InsType.GET_PUBLIC_KEY, p1=P1.P1_START, p2=0, data=b"")

    def get_key_info(self) -> RAPDU:
        return self.backend.exchange(cla=CLA, ins=InsType.GET_KEY_INFO, p1=0, p2=0, data=b"")

    def key_info(self) -> KeyInfo:
        rapdu = self.get_key_info()
        assert rapdu.status == Errors.SWO_SUCCESS, f"GET_KEY_INFO: {rapdu.status:#06x}"
        return KeyInfo.unpack(rapdu.data)

    def get_signature_chunk(self, index: int) -> RAPDU:
        return self.backend.exchange(cla=CLA, ins=InsType.GET_SIGNATURE, p1=index, p2=0, data=b"")

    def get_signature(self, order: list[int] | None = None) -> tuple[bytes | None, int]:
        """The 24 chunks of the released signature, read in `order` (default 0 to 23; a chunk may be read twice):
        (the 5,646 bytes, 0x9000), or (None, the first status word that is not 0x9000)."""
        chunks: dict[int, bytes] = {}
        for i in (order if order is not None else range(SIGNATURE_CHUNKS)):
            rapdu = self.get_signature_chunk(i)
            if rapdu.status != Errors.SWO_SUCCESS:
                return None, rapdu.status
            if i in chunks:
                assert chunks[i] == rapdu.data, f"chunk {i} read twice gives two values"
            chunks[i] = rapdu.data
        assert sorted(chunks) == list(range(SIGNATURE_CHUNKS)), "not every chunk was read"
        return b"".join(chunks[i] for i in range(SIGNATURE_CHUNKS)), Errors.SWO_SUCCESS

    def sign_tx_chunk(self, index: int, more: bool, data: bytes) -> RAPDU:
        """One chunk of SIGN_TX, answered at once (a chunk that is not the last, or a last chunk the device refuses
        before any screen). The other kind of last chunk is `sign_tx`'s."""
        return self.backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=index,
                                     p2=P2.P2_MORE if more else P2.P2_LAST, data=data)

    # ---- deferred: context managers ----

    @contextmanager
    def get_public_key_with_confirmation(self) -> Generator[None, None, None]:
        with self.backend.exchange_async(cla=CLA, ins=InsType.GET_PUBLIC_KEY, p1=P1.P1_CONFIRM, p2=0, data=b""):
            yield

    @contextmanager
    def sign_tx(self, transaction: bytes, chunk: int = MAX_CHUNK) -> Generator[None, None, None]:
        """The payload in chunks of `chunk` bytes; every chunk but the last must be answered 0x9000 at once; the last
        is sent with exchange_async."""
        parts = split_message(transaction, chunk)
        for i, part in enumerate(parts[:-1]):
            rapdu = self.sign_tx_chunk(i, True, part)
            assert rapdu.status == Errors.SWO_SUCCESS and rapdu.data == b"", \
                f"SIGN_TX chunk {i}: {rapdu.status:#06x} {rapdu.data.hex()}"
        with self.backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=len(parts) - 1, p2=P2.P2_LAST,
                                         data=parts[-1]):
            yield

    @contextmanager
    def sign_hash(self, m: bytes) -> Generator[None, None, None]:
        with self.backend.exchange_async(cla=CLA, ins=InsType.SIGN_HASH, p1=0, p2=0, data=m):
            yield

    def sign_hash_sync(self, m: bytes) -> RAPDU:
        """SIGN_HASH when it is answered at once (0xB00A, 0xB00B, 0xB007 ...)."""
        return self.backend.exchange(cla=CLA, ins=InsType.SIGN_HASH, p1=0, p2=0, data=m)

    @contextmanager
    def generate_key(self, p1: int = P1.P1_START) -> Generator[None, None, None]:
        with self.backend.exchange_async(cla=CLA, ins=InsType.GENERATE_KEY, p1=p1, p2=0, data=b""):
            yield

    def generate_key_sync(self, p1: int = P1.P1_START) -> RAPDU:
        """GENERATE_KEY when it is answered at once (0xB009, 0xB002, 0xB00C, 0x6A86 ...)."""
        return self.backend.exchange(cla=CLA, ins=InsType.GENERATE_KEY, p1=p1, p2=0, data=b"")

    def get_async_response(self) -> RAPDU | None:
        return self.backend.last_async_response


class ApduPort:
    """Speculos' raw APDU port (TCP, 4-byte length, APDU; answers: 4-byte length, data, SW), for what Ragger's REST
    exchange cannot do: two commands at once. Speculos' REST bridge handles one exchange at a time and takes every
    answer the app sends for its own, so a test that sends a command while another is pending sends both here, and
    no REST exchange is in progress meanwhile. The answers come in the order the app sends them."""

    def __init__(self, port: int, timeout: float = 10.0) -> None:
        import socket
        self._socket_mod = socket
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> "ApduPort":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def send(self, cla: int, ins: int, p1: int = 0, p2: int = 0, data: bytes = b"") -> None:
        apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        self.sock.sendall(len(apdu).to_bytes(4, "big") + apdu)

    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Speculos closed the APDU connection")
            buf += chunk
        return buf

    def recv(self, timeout: float) -> tuple[bytes, int] | None:
        """(data, SW) of the next answer, or None if none came within `timeout` seconds."""
        self.sock.settimeout(timeout)
        try:
            head = self._read(4)
        except (self._socket_mod.timeout, TimeoutError):
            return None
        self.sock.settimeout(10.0)
        raw = self._read(int.from_bytes(head, "big") + 2)
        return raw[:-2], int.from_bytes(raw[-2:], "big")

    def exchange(self, cla: int, ins: int, p1: int = 0, p2: int = 0, data: bytes = b"",
                 timeout: float = 10.0) -> tuple[bytes, int]:
        self.send(cla, ins, p1, p2, data)
        r = self.recv(timeout)
        assert r is not None, f"no answer to {cla:02X} {ins:02X} within {timeout} s"
        return r
