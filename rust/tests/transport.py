"""Local Speculos transport and ticker control."""

from __future__ import annotations

import json
import os
import socket
import struct
import time
import urllib.request

CLA = 0xE0


class Dev:
    def __init__(self, port=None, api=None):
        port = port or int(os.environ["SPECULOS_APDU_PORT"])
        self.api = int(api or os.environ["DRV_API_PORT"])
        deadline = time.monotonic() + 20
        while True:
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        self.paused = False

    # ---- APDU ----
    def send(self, ins, p1=0, p2=0, data=b"", cla=CLA):
        apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError(
                    "Speculos closed the APDU connection (did the app exit?)"
                )
            buf += chunk
        return buf

    def recv(self, timeout_s=5.0):
        """(data, sw), or None if nothing came within timeout_s."""
        self.sock.settimeout(timeout_s)
        try:
            head = self._read(4)
        except TimeoutError:
            return None
        self.sock.settimeout(60.0)
        (n,) = struct.unpack(">I", head)
        raw = self._read(n + 2)
        return raw[:-2], int.from_bytes(raw[-2:], "big")

    def xfer(self, ins, p1=0, p2=0, data=b"", timeout_s=600.0, cla=CLA):
        self.send(ins, p1, p2, data, cla)
        r = self.recv(timeout_s)
        if r is None:
            raise TimeoutError(f"no answer to {ins:02X} within {timeout_s} s")
        return r

    # ---- REST ----
    def _get(self, path):
        with urllib.request.urlopen(
            f"http://127.0.0.1:{self.api}{path}", timeout=30
        ) as r:
            return json.loads(r.read() or b"{}")

    def _post(self, path, body):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.api}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()

    def lines(self):
        return [
            e["text"]
            for e in self._get("/events?currentscreenonly=true").get("events", [])
        ]

    def screen(self):
        return " | ".join(self.lines())

    def wait_screen(self, pred, timeout=10.0, step=0.02):
        t0 = time.monotonic()
        while True:
            s = self.screen()
            if pred(s) or time.monotonic() - t0 > timeout:
                return s
            time.sleep(step)

    def button(self, which, action):
        self._post(f"/button/{which}", {"action": action})

    def press(self, which, settle=1.5, hold=0.0):
        """Press and release; returns (screen after, seconds from the release request to the first changed screen)."""
        before = self.screen()
        self.button(which, "press")
        if hold:
            time.sleep(hold)
        self.button(which, "release")
        t0 = time.monotonic()
        while time.monotonic() - t0 < settle:
            s = self.screen()
            if s != before:
                return s, time.monotonic() - t0
            time.sleep(0.004)
        return self.screen(), None

    def pause(self):
        self._post("/ticker/", {"action": "pause"})
        self.paused = True

    def resume(self):
        self._post("/ticker/", {"action": "resume"})
        self.paused = False

    def tick(self, n=1):
        assert self.paused
        for _ in range(n):
            self._post("/ticker/", {"action": "single-step"})

    def walk_to(self, text, limit=40, **kw):
        pages = [self.screen()]
        for _ in range(limit):
            if text in pages[-1]:
                return pages
            pages.append(self.press("right", **kw)[0])
        raise RuntimeError(f"no page with {text!r}: {pages[-6:]!r}")

    def ticks_until_answer(self, limit=20000, first_wait=0.3):
        r, n = self.recv(first_wait), 0
        while r is None and n < limit:
            self.tick()
            n += 1
            r = self.recv(0.01)
        if r is None:
            r = self.recv(2.0)
        return r, n
