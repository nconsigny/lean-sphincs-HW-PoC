"""Deepest stack of the built app, estimated from frame sizes and the static call graph.

    env/venv/bin/python scripts/stack-estimate.py [ledger-app]

Inputs, all written by the SDK build (scripts/build.sh, legacy-p99r/scripts/build-rootless.sh; the app Makefile adds -fstack-usage):
  ledger-app/build/nanos2/obj/**/*.su   clang's frame size of every compiled C function
  ledger-app/debug/app.asm              the disassembly: who calls whom (bl / b to a function symbol)
A function without a .su entry (the hand-written assembly) gets the bytes its prologue pushes
(push, vpush, sub sp). Indirect calls (blx through a register) cannot be followed: the signer's
three callbacks are added by hand below, the others (the SDK's event handlers) are counted and
listed. So this is an ESTIMATE of the paths that start at the APDU handler, not a measured
high-water mark; a syscall continues on the OS's own stack.

A function is its ADDRESS, not its name: the compiler's outliner gives the same name to different
functions (OUTLINED_FUNCTION_0, once per object file), and a call graph keyed by name keeps only
the last one's calls. A name that occurs more than once is printed as name@address. Callees are
followed in address order, so the output is the same at every run on the same build.
"""

from __future__ import annotations

import pathlib
import re
import sys

APP = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / "ledger-app")
ASM = APP / "debug" / "app.asm"
# Function pointers of the signer: who calls back whom (ls_wots.h, ls_fors.h callbacks).
# The fast paths (ls_hash_fast.h) add the value-form callbacks; ls_fors.c's static treehash
# may stay a function of its own.
CALLBACKS = {"ls_wots_pk_from_secret": ["wots_secret"], "ls_wots_sign_digits": ["wots_secret"],
             "ls_fors_treehash": ["fors_secret"], "ls_fors_sign_tree": ["fors_secret"],
             "ls_wots_pk_from_secret_v": ["wots_secret_v"], "ls_fors_sign_tree_v": ["fors_secret_v"],
             "treehash": ["fors_secret", "fors_secret_v"]}

frames: dict[str, int] = {}
for su in (APP / "build").rglob("*.su"):
    for line in su.read_text().splitlines():
        loc, size, _ = line.split("\t")
        name = loc.split(":")[-1]
        frames[name] = max(frames.get(name, 0), int(size))

name_of: dict[int, str] = {}      # address of a function -> its name
calls: dict[int, set[int]] = {}
prologue: dict[int, int] = {}
indirect: dict[int, int] = {}
branches: list[tuple[int, int | None, str]] = []   # (from, target address if printed, target name)
cur, in_prologue = None, False
head = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
target = re.compile(r"\t(bl|b|b\.w|blx|bx|beq|bne|cbz|cbnz)\s.*<([^>+]+)>")
target_addr = re.compile(r"\b(?:0x)?([0-9a-f]{4,}) <[^>+]+>")
for line in ASM.read_text().splitlines():
    m = head.match(line)
    if m:
        cur, in_prologue = int(m.group(1), 16), True
        name_of[cur] = m.group(2)
        calls[cur], prologue[cur] = set(), 0
        continue
    if cur is None or "\t" not in line:
        continue
    ins = line.split("\t", 1)[1].strip() if ":" in line else ""
    if in_prologue:
        mp = re.match(r"(push|vpush)(?:\.w)?\s+\{([^}]*)\}", ins)
        ms = re.match(r"sub(?:\.w|s)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)", ins)
        if mp:
            regs = 0
            for part in mp.group(2).split(","):
                part = part.strip()
                if "-" in part:
                    a, b = part.split("-")
                    regs += int(b.strip()[1:]) - int(a.strip()[1:]) + 1
                else:
                    regs += 1
            prologue[cur] += regs * (8 if mp.group(1) == "vpush" else 4)
        elif ms:
            prologue[cur] += int(ms.group(1), 0)
        elif not ins.startswith(("mov", "ldr", "add", "str", "cmp", "it", "lsl", "movs", "movw", "movt")):
            in_prologue = False
    m = target.search(line)
    if m:
        ma = target_addr.search(line.split("\t", 1)[1])
        branches.append((cur, int(ma.group(1), 16) if ma else None, m.group(2)))
    if re.search(r"\tblx\s+r\d+", line):
        indirect[cur] = indirect.get(cur, 0) + 1

by_name: dict[str, list[int]] = {}
for addr, name in name_of.items():
    by_name.setdefault(name, []).append(addr)
# A branch to the start of a function: by the address the disassembly prints; without one, by the
# name (every function of that name, if there are several).
for src, addr, name in branches:
    for dst in ([addr] if addr in name_of else by_name.get(name, [])):
        if dst != src:
            calls[src].add(dst)
for f, extra in CALLBACKS.items():
    for src in by_name.get(f, []):
        calls[src].update(a for e in extra for a in by_name.get(e, []))


def label(f: int) -> str:
    return name_of[f] if len(by_name[name_of[f]]) == 1 else f"{name_of[f]}@{f:x}"


def frame(f: int) -> int:
    return frames[name_of[f]] if name_of[f] in frames else prologue.get(f, 0)


memo: dict[int, tuple[int, list[int]]] = {}


def deepest(f: int, path: tuple[int, ...] = ()) -> tuple[int, list[int]]:
    if f in memo:
        return memo[f]
    if f in path:  # recursion: not followed (the signer has none; reported below if met)
        recursion.add(f)
        return 0, []
    best, chain = 0, []
    for g in sorted(calls[f]):
        d, c = deepest(g, path + (f,))
        if d > best:
            best, chain = d, c
    memo[f] = (frame(f) + best, [f] + chain)
    return memo[f]


recursion: set[int] = set()
print(f"{ASM}: {len(calls)} functions ({len(by_name)} names), {len(frames)} names with a clang frame size, "
      f"{sum(1 for f in calls if name_of[f] not in frames)} functions from their prologue")
# The entry points of the app at hand: this repository's app (lsf_*) or the P99r app's (ls_*).
PREFIX = "lsf_" if any(n.startswith("lsf_dev_") for n in by_name) else "ls_"
VERIFY = "lsf_verify_top" if PREFIX == "lsf_" else "ls_verify"
for entry in ("main", "app_main", "apdu_dispatcher", "lsf_test_dispatch", "op_pump", PREFIX + "dev_keygen_begin", PREFIX + "dev_keygen_step", PREFIX + "dev_sign_begin",
              PREFIX + "dev_sign_step", PREFIX + "dev_init", VERIFY, "io_recv_command"):
    if entry not in by_name:
        print(f"{entry:22s} (inlined or absent)")
        continue
    d, chain = max(deepest(a) for a in sorted(by_name[entry]))
    print(f"{entry:22s} {d:6,} bytes: " + " > ".join(f"{label(g)}({frame(g)})" for g in chain))
    # What the entry point's callees use below its own frame, the scrub left out: lsf_stack_scrub zeroes
    # LSF_SCRUB_BYTES below the frame of the entry point that calls it, so this must not be more.
    scrub = set(by_name.get(PREFIX + "stack_scrub", []))
    below = [deepest(g) for a in sorted(by_name[entry]) for g in sorted(calls[a]) if g not in scrub]
    if scrub and any(set(calls[a]) & scrub for a in by_name[entry]) and below:
        d, chain = max(below)
        print(f"{'':22s} {d:6,} bytes below its frame without the scrub (which zeroes {frame(min(scrub)):,}): "
              + " > ".join(f"{label(g)}({frame(g)})" for g in chain))
reach, todo = set(), sorted(by_name.get("main", []))
while todo:
    f = todo.pop()
    if f in reach:
        continue
    reach.add(f)
    todo.extend(sorted(calls[f]))
ind = {f: n for f, n in indirect.items() if f in reach}
names = sorted({label(f) for f in ind})
print(f"indirect calls not followed, in functions reachable from main: {sum(ind.values())} in {len(ind)} functions "
      f"({', '.join(names[:12])}{', ...' if len(names) > 12 else ''})")
if recursion:
    print(f"recursion met (not followed) at: {', '.join(sorted(label(f) for f in recursion))}")
