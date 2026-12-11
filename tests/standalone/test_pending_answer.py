"""Commands sent while an answer is owed (doc/DESIGN.md 4.4 rule 4, 7.5, 12.3: "second command during a review", "a
command right after approval").

Both the pending command and the other one go through Speculos' raw APDU port (the client's ApduPort): its REST
bridge takes one exchange at a time and any answer for its own. Every command of these tests goes through that port
(Speculos copies every answer to it, also those of REST exchanges); Ragger's navigator walks the screens and sends
the ticks meanwhile through the REST API.
"""

import re
import threading
import time

from ragger.navigator import NavInsID

from application_client.leansphincs_command_sender import CLA, ApduPort, Errors, InsType
from application_client.leansphincs_navigation import review_then, screen_lines
from application_client.leansphincs_transaction import Transaction

from .utils import SIG_LEN_WORD, back_home, case_tx, default_reference, wait_review

NOT_ACCEPTED = (b"", Errors.SWO_COMMAND_NOT_ACCEPTED)


def _port(e) -> ApduPort:
    return ApduPort(e.backend._apdu_port)       # ragger 1.50.0: the APDU port it gave Speculos


def _signature(port) -> tuple[bytes | None, int]:
    chunks = []
    for i in range(24):
        data, sw = port.exchange(CLA, InsType.GET_SIGNATURE, i)
        if sw != Errors.SWO_SUCCESS:
            return None, sw
        chunks.append(data)
    return b"".join(chunks), Errors.SWO_SUCCESS


def _answer_after_ticks(e, port, limit=3000):
    n = 0
    r = port.recv(0.005)
    while r is None:
        assert n < limit
        e.backend.send_tick()
        n += 1
        r = port.recv(0.005)
    return r, n


def test_second_command_during_a_review(emu, key_image):
    """A GET_VERSION while the review is on screen, and one while the signature is finished behind the progress
    screen: 0x6901 from the SDK each time; the operation then completes normally, to the reference's signature."""
    ref, tx = default_reference(), case_tx("whole_and_tiny")
    T = tx.serialize()
    with emu.start(key_image.nvram) as e, _port(e) as port:
        port.send(CLA, InsType.SIGN_TX, 0, 0, T)
        wait_review(e)
        for _ in range(3):
            assert port.exchange(CLA, InsType.GET_VERSION) == NOT_ACCEPTED
        assert port.exchange(CLA, InsType.GET_KEY_INFO) == NOT_ACCEPTED
        review_then(e.navigator, "approve", None, None, first_wait=False)
        assert screen_lines(e.backend)[0].startswith("Signing"), screen_lines(e.backend)
        assert port.exchange(CLA, InsType.GET_VERSION) == NOT_ACCEPTED
        for _ in range(10):
            e.backend.send_tick()
        assert port.exchange(CLA, InsType.GET_VERSION) == NOT_ACCEPTED
        (data, sw), n = _answer_after_ticks(e, port)
        assert (data, sw) == (tx.m() + SIG_LEN_WORD, Errors.SWO_SUCCESS)
        assert n > 10
        assert port.exchange(CLA, InsType.GET_VERSION) == (bytes([0, 8, 0]), Errors.SWO_SUCCESS)
        sig, sw = _signature(port)
        assert sw == Errors.SWO_SUCCESS and sig == ref.sign(tx.m())


def _race(e, port, ref, tx, cmd, delay_ms, capfd):
    """One signature approved at once; at each tick (the ticker paused) `cmd` is sent from a second thread `delay_ms`
    after the tick is requested, so that it races the slice the tick starts, until the SIGN answer has come. Returns
    what happened to the command sent at the last tick, and the Speculos log lines that show where it went."""
    port.send(CLA, InsType.SIGN_TX, 0, 0, tx.serialize())
    wait_review(e)
    review_then(e.navigator, "approve", None, None, first_wait=False)
    sent = answered = refused = 0
    sign_answer = None
    late = []
    capfd.readouterr()
    while sign_answer is None:
        assert sent < 2000
        t = threading.Thread(target=lambda: (time.sleep(delay_ms / 1000), port.send(CLA, *cmd)))
        tick = threading.Thread(target=e.backend.send_tick)
        tick.start()
        t.start()
        t.join()
        tick.join()
        sent += 1
        replies = []
        r = port.recv(0.15)
        while r is not None:
            replies.append(r)
            if r[1] == Errors.SWO_SUCCESS and len(r[0]) == 38:
                sign_answer = r
            r = port.recv(0.02)
        for data, sw in replies:
            if (data, sw) == NOT_ACCEPTED:
                refused += 1
            elif len(data) != 38:
                answered += 1
                late.append((data, sw))
    # the command of the last tick: answered by 0x6901, answered by itself after the SIGN answer, or nothing
    r = port.recv(0.5)
    while r is not None:
        late.append(r)
        answered += 1
        r = port.recv(0.3)
    log = capfd.readouterr()
    lost = sent - refused - answered
    return dict(sent=sent, refused=refused, answered=answered, late=late, lost=lost, sign=sign_answer,
                log=(log.out + log.err).splitlines())


def _where(log, apdu: bytes) -> str:
    """Where the last command went, from Speculos' log: received on its APDU port ("apdu: > ..."), handed to the app
    as a USB transfer ("seproxyhal.packet: send ..." holding the APDU's bytes), answered ("apdu: < ...")."""
    h = apdu.hex()
    received = [i for i, line in enumerate(log) if re.search(r"apdu: > %s$" % h, line)]
    if not received:
        return "not received by Speculos' APDU port"
    last = received[-1]
    delivered = any("seproxyhal.packet: send" in line and h in line for line in log[last:])
    answers = [line for line in log[last:] if "apdu: < " in line]
    return ("received by Speculos' APDU port; %s; %d answer(s) sent by the app after it (%s)"
            % ("handed to the app as a USB transfer" if delivered else "NOT handed to the app",
               len(answers), ", ".join(a.split("apdu: < ")[1] for a in answers[:3])))


def test_a_command_right_after_the_approval(emu, key_image, capfd, report):
    """At LSF_WAIT, or before it, the approving press and a command back to back: the ticker paused, the signature
    approved at once, and at every tick a command sent from a second thread 0 to 8 ms after the tick, so that one
    of them races the last slice. The host must get the SIGN answer (equal to the reference's signature), and for
    each command either its answer or 0x6901. A command that gets no reply at all is the loss of 7.5: it is recorded
    (with where it was lost, from Speculos' log) as a known behaviour of the emulator or of the SDK, and it must not
    have been executed: GET_PUBLIC_KEY with P1 = 1, executed, would show its review and wipe the released
    signature (rule 5)."""
    ref = default_reference()
    base = case_tx("minimal")
    tries = [((InsType.GET_VERSION, 0, 0, b""), d) for d in (0, 2, 4, 6)] + \
            [((InsType.GET_PUBLIC_KEY, 1, 0, b""), d) for d in (1, 3, 5, 8)]
    results = []
    with emu.start(key_image.nvram, extra=("--log-level", "seproxyhal.packet:DEBUG")) as e, _port(e) as port:
        for k, (cmd, delay) in enumerate(tries):
            tx = Transaction(base.chain_id, 1000 + k, base.to, base.value, base.max_fee, base.memo)
            out = _race(e, port, ref, tx, cmd, delay, capfd)
            assert out["sign"] == (tx.m() + SIG_LEN_WORD, Errors.SWO_SUCCESS), out["sign"]
            assert out["lost"] in (0, 1), out
            executed = False
            if cmd[0] == InsType.GET_PUBLIC_KEY:
                pubkey_review = screen_lines(e.backend)[:1] == ["Verify leanSPHINCS"]
                if out["lost"] == 1 or pubkey_review:
                    # no reply: not dispatched (no review, the signature still readable), or dispatched after the
                    # answer and waiting for the user (its review on screen)
                    executed = pubkey_review
                if executed:
                    # it ran as a normal command after the answer: cancel it, its reply is 0x6985
                    e.navigator.navigate_until_text_and_compare(
                        NavInsID.RIGHT_CLICK, [NavInsID.BOTH_CLICK], "^Cancel$",
                        screen_change_before_first_instruction=False, screen_change_after_last_instruction=False,
                        timeout=60)
                    r = port.recv(5.0)
                    assert r == (b"", Errors.SWO_CONDITIONS_NOT_SATISFIED), r
                    assert out["lost"] == 1     # it had no reply of its own before: it was pending, not lost
                    out["lost"] = 0
            sig, sw = _signature(port)
            if executed:
                assert sw == Errors.SW_SEQUENCE    # rule 5: the review of a public key wiped the signature
            else:
                assert sw == Errors.SWO_SUCCESS and sig == ref.sign(tx.m()), f"{sw:#06x}"
                if out["lost"]:
                    # a lost command was not executed: no review, the signature still readable
                    assert screen_lines(e.backend)[:1] != ["Verify leanSPHINCS"]
            # the next command is answered
            assert port.exchange(CLA, InsType.GET_VERSION) == (bytes([0, 8, 0]), Errors.SWO_SUCCESS)
            apdu = bytes([CLA, cmd[0], cmd[1], cmd[2], len(cmd[3])]) + cmd[3]
            where = _where(out["log"], apdu) if out["lost"] else ""
            results.append((cmd[0].name, cmd[1], delay, out["sent"], out["refused"], out["late"], out["lost"],
                            executed, where))
            back_home(e)
    for name, p1, delay, sent, refused, late, lost, executed, where in results:
        what = ("NO REPLY, not executed: " + where if lost else
                "executed after the answer (its review shown, cancelled)" if executed else
                "answered after the SIGN answer: " + ", ".join(f"{d.hex()} {s:04X}" for d, s in late) if late else
                "every one refused 0x6901")
        report(f"{name} P1={p1}, {delay} ms after each tick: {sent} sent, {refused} refused 0x6901; last: {what}")
