"""Deepest stack of the Rust app under Speculos (the method of ../tests/emu/speculos_app_stack.py).

    env/venv-speculos/bin/python rust/tests/stack.py ELF PROFILE MODEL [SCRIPT ...]

After boot the untouched part of the app's stack area (_stack .. _estack) is filled with 0xA5 through
/proc/<qemu>/mem; then each SCRIPT (default review.py, then apdu_fuzz.py) drives the app in this process,
and the lowest byte that was overwritten gives the deepest stack reached. The process that measures must
start Speculos itself (it must be an ancestor of qemu to write its memory).

Emulated: Speculos runs system calls and the OS's side of the screens in host code, and models no
interrupt frames. A device adds those; the figure is the app's own frames.
"""
import os
import pathlib
import runpy
import signal
import socket
import subprocess
import sys
import time

from elftools.elf.elffile import ELFFile

HERE = pathlib.Path(__file__).resolve().parent
ENV = pathlib.Path(os.path.realpath(HERE.parents[1] / "env"))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def qemu_pid(root):
    procs = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                cmd = open(f"/proc/{p}/cmdline").read()
                ppid = int(open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[1])
                procs[int(p)] = (cmd, ppid)
            except OSError:
                pass
    todo = [root]
    while todo:
        cur = todo.pop()
        if "qemu-arm" in procs[cur][0]:
            return cur
        todo += [p for p, (_, pp) in procs.items() if pp == cur]
    raise SystemExit("no qemu child")


class Stack:
    def __init__(self, elf, pid):
        with open(elf, "rb") as f:
            e = ELFFile(f)
            sym = {s.name: s["st_value"] for s in e.get_section_by_name(".symtab").iter_symbols()
                   if s.name in ("_stack", "_estack")}
        # Speculos maps the app's RAM (linked at 0xDA7A0000) at 0x50000000.
        base, ram0 = 0x50000000, 0xDA7A0000
        self.lo, self.hi = base + sym["_stack"] - ram0, base + sym["_estack"] - ram0
        self.mem = open(f"/proc/{qemu_pid(pid)}/mem", "r+b", buffering=0)
        b = self.read()
        first = next(i for i, x in enumerate(b) if x)
        self.boot = (self.hi - self.lo) - first
        self.fill_to = first - 64
        assert self.fill_to > 1024, "the stack area is not where it was looked for"
        self.mem.seek(self.lo + 8)
        self.mem.write(b"\xa5" * (self.fill_to - 8))

    def read(self):
        self.mem.seek(self.lo)
        return self.mem.read(self.hi - self.lo)

    def depth(self):
        b = self.read()
        i = next((i for i in range(8, self.fill_to) if b[i] != 0xA5), self.fill_to)
        return (self.hi - self.lo) - i


def main():
    elf, profile, model = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
    scripts = sys.argv[4:] or ["review.py", "apdu_fuzz.py"]
    for script in scripts:
        port, api = free_port(), free_port()
        env = dict(os.environ, PATH=f"{ENV}/arch/root/usr/bin:{ENV}/venv-speculos/bin:{os.environ['PATH']}")
        log = open(os.devnull, "wb")
        proc = subprocess.Popen([f"{ENV}/venv-speculos/bin/speculos", "--model", "nanosp" if model == "nanosplus" else model,
                                 "--display", "headless", "--apdu-port", str(port), "--api-port", str(api), elf],
                                env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            for _ in range(200):
                probe = socket.socket()
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    probe.close()
                    break
                probe.close()
                time.sleep(0.1)
            time.sleep(1.0)
            st = Stack(elf, proc.pid)
            os.environ.update(SPECULOS_APDU_PORT=str(port), DRV_API_PORT=str(api), DEVICE=model)
            os.environ.setdefault("FUZZ_CASES", "400")
            sys.argv = [script, profile]
            sys.path.insert(0, str(HERE))
            stdout, sys.stdout = sys.stdout, open(os.devnull, "w")
            try:
                runpy.run_path(str(HERE / script), run_name="__main__")
            finally:
                sys.stdout = stdout
            print(f"STACK {profile} {model} {script}: area {st.hi - st.lo:,} bytes, at boot {st.boot:,}, "
                  f"deepest {st.depth():,}, free {st.hi - st.lo - st.depth():,}", flush=True)
        finally:
            os.killpg(proc.pid, signal.SIGKILL)


if __name__ == "__main__":
    main()
