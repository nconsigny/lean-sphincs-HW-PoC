"""Stack high-water mark of the app (ledger-app, 0.8.0) under Speculos, by the method of speculos_stack.py: after boot
the untouched part of the stack area is filled with 0xA5 through /proc/<qemu>/mem, the app is driven through its
APDUs, its buttons and its ticker (the REST API), and the lowest overwritten byte gives the deepest stack reached.
doc/DESIGN.md 11: at or under 6,000 bytes. Emulated: Speculos runs syscalls and the OS's side of NBGL in host code
and models no interrupt frames.

    env/venv-speculos/bin/python tests/emu/speculos_app_stack.py ELF [--json FILE]

  the TEST build      a key generation through E1 02, signatures through E1 04 at the app's own step and at the
                      cap, and SIGN_TX signatures through the screen (approved at LSF_WAIT, approved at once, rejected)
  the default build   a key generation through the screen (Speculos' recovery phrase), the public key shown and
                      confirmed, SIGN_TX signatures through the screen (approved at LSF_WAIT, approved at once,
                      rejected), SIGN_HASH refused with blind signing off (its choice screen)

The process that measures must start Speculos itself: it must be an ancestor of qemu to write its memory under Yama
(ptrace_scope 1).
"""
import argparse
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "emu"))

from elftools.elf.elffile import ELFFile  # noqa: E402
import lsf_emu as E  # noqa: E402
from lsf_emu import check, note  # noqa: E402

LIMIT = 6000        # doc/DESIGN.md 11: the deepest stack at or under 6,000 bytes


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def qemu_pid(port):
    procs = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                cmd = open(f"/proc/{p}/cmdline").read()
                ppid = int(open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[1])
                procs[int(p)] = (cmd, ppid)
            except OSError:
                pass
    roots = [p for p, (c, _) in procs.items() if f"--apdu-port\0{port}\0" in c and "qemu-arm" not in c]
    todo = list(roots)
    while todo:
        cur = todo.pop()
        if "qemu-arm" in procs[cur][0]:
            return cur
        todo += [p for p, (_, pp) in procs.items() if pp == cur]
    raise SystemExit("no qemu child")


class Stack:
    def __init__(self, elf, port):
        with open(elf, "rb") as f:
            sym = {s.name: s["st_value"] for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols()
                   if s.name in ("_stack", "_estack")}
        base, ram0 = 0x50000000, 0xDA7A0000
        self.lo, self.hi = base + sym["_stack"] - ram0, base + sym["_estack"] - ram0
        time.sleep(0.5)
        self.mem = open(f"/proc/{qemu_pid(port)}/mem", "r+b", buffering=0)
        b = self.read()
        first = next(i for i, x in enumerate(b) if x)
        self.boot = (self.hi - self.lo) - first
        self.fill_to = first - 64
        self.mem.seek(self.lo + 8)
        self.mem.write(b"\xa5" * (self.fill_to - 8))
        self.marks = {}

    def read(self):
        self.mem.seek(self.lo)
        return self.mem.read(self.hi - self.lo)

    def depth(self):
        b = self.read()
        i = next((i for i in range(8, self.fill_to) if b[i] != 0xA5), self.fill_to)
        return (self.hi - self.lo) - i

    def mark(self, what):
        d = self.depth()
        self.marks[what] = d
        print(f"deepest stack after {what}: {d:,} bytes", flush=True)
        return d


def sign_screen(dev, T, m, ticks, approve):
    dev.send_sign_tx(T)
    time.sleep(0.2)
    dev.tick(ticks)
    dev.walk_to("Sign transaction")
    if not approve:
        dev.press("right")
    dev.press("both")
    resp, n = dev.ticks_until_answer()
    sig = dev.read_signature()[0] if approve else None
    dev.home()
    return resp, sig


def measure(dev, st, test):
    dev.wait_screen(lambda s: s != "")
    print(f"stack area {st.hi - st.lo:,} bytes; boot mark {st.boot:,} bytes ({'TEST' if test else 'default'} build)")
    k = E.VECTORS["keys"][1]
    seed = bytes.fromhex(k["seed"])
    if test:
        dev.run_op(E.KEYGEN, seed)
        check(dev.apdu(E.CLA_TEST, E.PUBKEY).hex() == k["pk"], "vector key 1 through E1 02")
        st.mark("a whole key generation through E1 02")
        r = E.Reference(seed)
        for sv, budget in ((k["sigs"][0], None), (k["sigs"][1], E.STEP_CAP), (k["sigs"][2], 1)):
            m = bytes.fromhex(sv["m"])
            dev.run_op(E.SIGN, m, budget)
            check(dev.read_sig().hex() == sv["sig"], "a signature through E1 04 (budget %s) = the vector" % (budget or "60,000"))
        st.mark("3 signatures through E1 04 and E1 05 (budgets 60,000, 230,000, 1)")
        dev.pause()
    else:
        dev.pause()
        dev.send(E.CLA, E.GENERATE_KEY)
        time.sleep(0.15)
        dev.walk_to("Create key", exact=True)
        dev.press("both")
        resp, n = dev.ticks_until_answer()
        check(resp == (E.PK_SPECULOS, E.SW_OK), "a key generation through the screen: the key of doc/DESIGN.md 8.3 (%d ticks)" % n)
        dev.home()
        st.mark("a whole key generation through the screen")
        r = E.Reference(E.SK_SEED_SPECULOS)
        dev.send(E.CLA, E.GET_PUBLIC_KEY, 1)
        time.sleep(0.2)
        dev.walk_to("Confirm")
        dev.press("both")
        resp = dev.recv(5)
        check(resp == (E.PK_SPECULOS, E.SW_OK), "GET_PUBLIC_KEY P1 = 1: shown and confirmed")
        dev.home()
        st.mark("the public key shown and confirmed")
    for j, (ticks, approve) in enumerate(((700, True), (2, True), (60, False))):
        T, m = E.tx_of(1000 + j, b"stack")
        resp, sig = sign_screen(dev, T, m, ticks, approve)
        if approve:
            check(resp == (m + b"\x16\x0e", E.SW_OK) and sig == r.sign(m), "a SIGN_TX through the screen (%d ticks of review): the reference's" % ticks)
        else:
            check(resp == (b"", E.SW_DENY), "a SIGN_TX rejected: 6985")
    st.mark("SIGN_TX through the screen: approved at LSF_WAIT, approved at once, rejected")
    if not test:
        resp = dev.xfer(E.CLA, E.SIGN_HASH, 0, 0, bytes(range(36)))
        time.sleep(0.3)
        check(resp == (b"", 0xB00A), "SIGN_HASH with blind signing off: B00A, then its choice screen (%r)" % dev.screen())
        dev.press("left")
        dev.press("both")
        st.mark("SIGN_HASH refused and its choice screen")
    worst = max(st.marks.values())
    check(worst <= LIMIT, "the deepest stack, %s bytes, is at or under the %s of doc/DESIGN.md 11" % (f"{worst:,}", f"{LIMIT:,}"))
    return worst


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    elf = os.path.abspath(args.elf)
    envdir = pathlib.Path(os.environ.get("LEDGER_POC_ENV", ROOT / "env"))
    port, api = free_port(), free_port()
    run = tempfile.mkdtemp(prefix="lsf-stack-")
    env = dict(os.environ, PATH=f"{envdir}/arch/root/usr/bin:{envdir}/venv-speculos/bin:" + os.environ["PATH"])
    proc = subprocess.Popen([f"{envdir}/venv-speculos/bin/speculos", "--model", "nanosp", "--display", "headless",
                             "--apdu-port", str(port), "--api-port", str(api), elf], cwd=run, env=env,
                            stdout=open(os.path.join(run, "speculos.log"), "wb"), stderr=subprocess.STDOUT,
                            start_new_session=True)
    for _ in range(200):
        probe = socket.socket()
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            probe.close()
            break
        probe.close()
        time.sleep(0.1)
    try:
        dev = E.Dev(port, api)
        name, version = dev.running_app()
        test = name != E.NAME_DEFAULT
        note("%r %s, run directory %s" % (name, version, run))
        st = Stack(elf, port)
        worst = measure(dev, st, test)
        if args.json:
            pathlib.Path(args.json).write_text(json.dumps(dict(elf=elf, name=name, boot=st.boot, marks=st.marks, deepest=worst), indent=1) + "\n")
        dev.close()
    finally:
        os.killpg(proc.pid, signal.SIGKILL)
    E.finish("speculos_app_stack")


if __name__ == "__main__":
    main()
