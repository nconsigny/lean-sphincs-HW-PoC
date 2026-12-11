"""The commands answered at once, and the refusals of every command (doc/DESIGN.md 12.3: "version, name, key info,
errors"). The expectations are doc/APDU.md's and the Makefile's, never a value read back from the device."""

import re


from application_client.leansphincs_command_sender import CLA, CLA_TEST, LIFETIME, Errors, InsType, KeyInfo, \
    KeyState

from .utils import ROOT, case_tx


def _makefile_value(name: str) -> str:
    """The value of `name = ...` in ledger-app/Makefile, the last assignment outside the TEST and FAULT branches."""
    values = re.findall(r"^%s\s*=\s*(.+)$" % re.escape(name), (ROOT / "ledger-app" / "Makefile").read_text(), re.M)
    assert values, name
    return values[-1].strip().strip('"')


def test_version_and_name(emu):
    with emu.start() as e:
        version = bytes(int(_makefile_value("APPVERSION_" + p)) for p in "MNP")
        assert version == bytes([0, 8, 0])
        r = e.client.get_version()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, version)
        r = e.client.get_app_name()
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, _makefile_value("APPNAME").encode())
        assert r.data == b"leanSPHINCS final"
        # Ledger's own command, answered by the SDK: format 1, the name, the version
        r = e.client.get_app_and_version()
        assert r.status == Errors.SWO_SUCCESS and r.data[0] == 1
        name_len = r.data[1]
        assert r.data[2:2 + name_len] == b"leanSPHINCS final"
        assert r.data[3 + name_len:3 + name_len + r.data[2 + name_len]] == b"0.8.0"


def test_key_info_without_a_key(emu):
    with emu.start() as e:
        r = e.client.get_key_info()
        assert r.status == Errors.SWO_SUCCESS
        assert KeyInfo.unpack(r.data) == KeyInfo(state=KeyState.NONE, count=0, lifetime=LIFETIME, flags=0,
                                                countermeasures=0x3F, per_mille=0)


# (INS, P1, P2, data): a well-formed command of each kind that is answered at once in a build without a key
GOOD = {
    InsType.GET_VERSION: (0, 0, b""),
    InsType.GET_APP_NAME: (0, 0, b""),
    InsType.GET_PUBLIC_KEY: (0, 0, b""),
    InsType.SIGN_TX: (0, 0x80, b"\x01"),
    InsType.SIGN_HASH: (0, 0, bytes(36)),
    InsType.GET_SIGNATURE: (0, 0, b""),
    InsType.GENERATE_KEY: (0, 0, b""),
    InsType.GET_KEY_INFO: (0, 0, b""),
}
# P1 values outside each command's table (GENERATE_KEY P1 = 1 without a key: 0x6A86, doc/APDU.md 1.5)
BAD_P1 = {InsType.GET_VERSION: [1, 0xFF], InsType.GET_APP_NAME: [1, 0x80], InsType.GET_PUBLIC_KEY: [2, 0xFF],
          InsType.SIGN_HASH: [1, 0xFF], InsType.GET_SIGNATURE: [24, 0xFF], InsType.GENERATE_KEY: [1, 2, 0xFF],
          InsType.GET_KEY_INFO: [1, 0xFF]}
# P2 values outside each command's table
BAD_P2 = {ins: [1, 0x80, 0xFF] for ins in GOOD if ins != InsType.SIGN_TX}
BAD_P2[InsType.SIGN_TX] = [0x01, 0x40, 0x81, 0xFF]
# data lengths that are wrong for each command
BAD_DATA = {InsType.GET_VERSION: [b"\x00"], InsType.GET_APP_NAME: [b"\x00"], InsType.GET_PUBLIC_KEY: [b"\x00"],
            InsType.SIGN_HASH: [bytes(35), bytes(37), b""], InsType.GET_SIGNATURE: [b"\x00"],
            InsType.GENERATE_KEY: [b"\x00"], InsType.GET_KEY_INFO: [b"\x00"],
            InsType.SIGN_TX: []}     # SIGN_TX's lengths: test_transaction_limits.py


def test_refusals(emu):
    with emu.start() as e:
        ex = e.backend.exchange
        for cla in (0x00, 0x80, 0xB1, CLA_TEST, 0xE2, 0xFF):
            assert ex(cla=cla, ins=InsType.GET_VERSION).status == Errors.SWO_INVALID_CLA, hex(cla)
        for ins in (0x00, 0x01, 0x02, 0x0B, 0x0C, 0x7F, 0xFF):
            assert ex(cla=CLA, ins=ins).status == Errors.SWO_INVALID_INS, hex(ins)
        for ins, (p1, p2, data) in GOOD.items():
            for bad in BAD_P1.get(ins, []):
                assert ex(cla=CLA, ins=ins, p1=bad, p2=p2, data=data).status == Errors.SWO_INCORRECT_P1_P2, \
                    (ins.name, "P1", bad)
            for bad in BAD_P2[ins]:
                assert ex(cla=CLA, ins=ins, p1=p1, p2=bad, data=data).status == Errors.SWO_INCORRECT_P1_P2, \
                    (ins.name, "P2", bad)
            for bad in BAD_DATA[ins]:
                assert ex(cla=CLA, ins=ins, p1=p1, p2=p2, data=bad).status == Errors.SWO_WRONG_DATA_LENGTH, \
                    (ins.name, "data", len(bad))
        # P1 and P2 are checked before the length
        assert ex(cla=CLA, ins=InsType.GET_VERSION, p1=1, data=b"\x00").status == Errors.SWO_INCORRECT_P1_P2
        # APDUs whose length does not agree with their Lc, or shorter than CLA INS P1 P2
        for raw in (bytes([CLA, InsType.GET_VERSION, 0, 0, 5]), bytes([CLA, InsType.GET_VERSION, 0, 0, 1, 0, 0]),
                    bytes([CLA, InsType.SIGN_HASH, 0, 0, 36]) + bytes(35), bytes([CLA, InsType.GET_VERSION, 0])):
            assert e.backend.exchange_raw(raw).status == Errors.SWO_WRONG_DATA_LENGTH, raw.hex()
        # Four bytes are an APDU without Lc (ISO 7816 case 1), which the SDK's parser takes as Lc = 0
        r = e.backend.exchange_raw(bytes([CLA, InsType.GET_VERSION, 0, 0]))
        assert (r.status, r.data) == (Errors.SWO_SUCCESS, bytes([0, 8, 0]))
        # still answering, nothing started
        assert e.client.get_version().status == Errors.SWO_SUCCESS
        assert e.client.key_info().state == KeyState.NONE


def test_nothing_to_read_and_no_key(emu):
    """GET_SIGNATURE with nothing to read: 0xB005; a signature or a public key before any key: 0xB007, at once and
    with no screen."""
    with emu.start() as e:
        for i in (0, 23):
            assert e.client.get_signature_chunk(i).status == Errors.SW_SEQUENCE
        T = case_tx("minimal").serialize()
        r = e.client.sign_tx_chunk(0, False, T)
        assert (r.status, r.data) == (Errors.SW_NO_KEY, b"")
        assert e.client.get_public_key().status == Errors.SW_NO_KEY
        r = e.backend.exchange(cla=CLA, ins=InsType.GET_PUBLIC_KEY, p1=1)
        assert r.status == Errors.SW_NO_KEY
        assert e.client.get_signature_chunk(0).status == Errors.SW_SEQUENCE
        assert e.client.key_info().state == KeyState.NONE


def test_sign_before_a_key_in_chunks(emu):
    """A payload in two chunks before any key: the first chunk is received (0x9000), the last refused 0xB007."""
    T = case_tx("largest_memo").serialize()
    with emu.start() as e:
        assert e.client.sign_tx_chunk(0, True, T[:255]).status == Errors.SWO_SUCCESS
        assert e.client.sign_tx_chunk(1, False, T[255:]).status == Errors.SW_NO_KEY
