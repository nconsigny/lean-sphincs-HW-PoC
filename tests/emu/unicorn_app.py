"""The signer (app 0.8.0: lean-sphincs commit 898685d, standard profile) INSIDE THE BUILT APP (the TEST build,
leansphincs-final-test.elf: the SDK's clang, flags, byte-wise memcpy, PIC and the stack protector) under Unicorn,
as legacy-p99r/tests/emu/run_app.py does for the P99r app: a whole key generation and the signatures of one vector
key (each the first under its top leaf: every second computation of the fault countermeasures runs), checked
against tests/signer/vectors.json, with the instructions executed per Keccak-f permutation. The engine's entry
points are called as the application calls them: the begin with the seed and the message, the approval with the
token and the same message (doc/DESIGN.md 6.2), then the steps. The flash image is loaded at another address than
its link address (position independence is exercised). nvm_write is replaced by a copy into the mapped flash (zero
instructions). Every permutation count is compared with the cost of doc/DESIGN.md 6.4 and 8.1 computed from the
reference's walk and counters (tests/emu/lsf_emu.py).

A further signature is then made one sub-step a call (budget 1), and its instructions are given by phase: what a
permutation costs in the FORS trees (whose secrets are read byte by byte from a SHAKE256 state), in the chains of
the lower trees, in the walk and in the counter searches.

    env/venv/bin/python tests/emu/unicorn_app.py [--elf ELF] [--json FILE] [--sigs N] [--check-ipp]

--check-ipp: fail (exit 1) unless the instructions per permutation are within 1% of app 0.7.0's 10,664 in signing
and 10,421 in key generation (README.md of 0.7.0; doc/DESIGN.md 15, WP5).

Instruction counts are exact for this binary; seconds derived from them use the P99r app's device calibration
(16.31 to 16.69 ns per instruction, legacy-p99r/tests/emu/run_ls.py) and are a MODEL, not a measurement.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "legacy-p99r" / "tests" / "emu"))   # the Unicorn harness of the P99r app (read only)
sys.path.insert(0, str(ROOT / "tests" / "emu"))

from elftools.elf.elffile import ELFFile  # noqa: E402
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc  # noqa: E402
from unicorn import arm_const as R  # noqa: E402

from run_app import LINK, LOAD, RET, App  # noqa: E402
from run_ls import DEVICE_NS_PER_INSTRUCTION  # noqa: E402
import lsf_emu  # noqa: E402

# App 0.7.0 under this harness (its README): instructions per permutation in signing and in key generation.
IPP_070_SIGN, IPP_070_KEYGEN = 10664, 10421
SIG_BYTES = lsf_emu.SIG_BYTES
BUF_SEED, BUF_M = 0x20000000, 0x20000100
# lsf_dev_t (lsf_dev.h): the key first, lsf_key_t = seed (32), P (18), prf (32), root (18); then the 8 surrogates
# (144); three status bytes and one of padding; seq, kg_pages, count; with LSF_STATS perms_total and
# perms_phase[9], 4 bytes each (checked below against the engine's clock g_lsf_perms).
OFF_P, OFF_ROOT = 32, 82
OFF_TOTAL, OFF_PHASES = 260, 264
PHASES = ["the walk", "FORS", "counter searches", "lower trees", "the top key", "verification", "FORS again",
          "trees again", "counters again"]
LSF_OK, LSF_MORE, LSF_WAIT = 0, 1, 2
TOKEN = 0x3CA5C35A          # LSF_APPROVE_TOKEN


class FinalApp(App):
    """The P99r harness's App, mapped the same way, for this app: it has no ls_platform_random to hook."""

    def __init__(self, elf):  # noqa: D401 (same mapping as App.__init__, run_app.py)
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_M33)
        with open(elf, "rb") as fh:
            e = ELFFile(fh)
            self.sym = {s.name: s["st_value"] - LINK + LOAD if LINK <= s["st_value"] < LINK + 0x80000 else s["st_value"]
                        for s in e.get_section_by_name(".symtab").iter_symbols() if s.name}
            uc.mem_map(LOAD, 0x80000)
            uc.mem_map(0xDA7A0000, 0xA000)
            uc.mem_map(0x20000000, 0x10000)
            uc.mem_map(RET, 0x1000)
            for seg in e.iter_segments():
                if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                    assert seg["p_vaddr"] == LINK
                    uc.mem_write(LOAD, seg.data())
        assert "ls_platform_random" not in self.sym and "lsf_test_dispatch" in self.sym, "not a TEST build of this app"
        self.count, self.blocks, self.hook, self.counting = 0, {}, None, "none"
        self.nvm_writes = self.nvm_pages = 0
        a = self.sym["nvm_write"] & ~1
        uc.hook_add(UC_HOOK_CODE, self._nvm_write, begin=a, end=a)
        self.dev = self.sym["G_dev"]

    def perms(self):
        return self.u32(self.sym["g_lsf_perms"])

    def phases(self):
        return [self.u32(self.dev + OFF_PHASES + 4 * q) for q in range(len(PHASES))]


def main():
    ap = argparse.ArgumentParser()
    default_dir = os.environ.get("LSF_OUT_DIR") or str(ROOT / "dist")
    ap.add_argument("--elf", default=str(pathlib.Path(default_dir) / "leansphincs-final-test.elf"))
    ap.add_argument("--json", default=None)
    ap.add_argument("--sigs", type=int, default=2)
    ap.add_argument("--check-ipp", action="store_true")
    args = ap.parse_args()
    v = json.loads((ROOT / "tests/signer/vectors.json").read_text())["keys"][0]
    seed = bytes.fromhex(v["seed"])
    ref = lsf_emu.Reference(seed)
    app = FinalApp(pathlib.Path(args.elf))
    out = {"elf": args.elf, "note": "exact instruction counts of this binary under Unicorn; seconds are MODELLED"}
    fails = []

    def check(cond, what):
        print(("PASS  " if cond else "FAIL  ") + what, flush=True)
        if not cond:
            fails.append(what)

    app.call("keccak_setup", counting="none")
    app.call("lsf_dev_init", app.dev, counting="none")
    app.uc.mem_write(BUF_SEED, seed)
    t0 = time.time()
    writes0 = app.nvm_writes
    r, kg_n = app.call("lsf_dev_keygen_begin", app.dev, BUF_SEED)
    kg_p = app.perms()
    while r == LSF_MORE:
        p = app.perms()
        r, n = app.call("lsf_dev_keygen_step", app.dev, 60000)
        kg_n += n
        kg_p += app.perms() - p
    pk = bytes(app.uc.mem_read(app.dev + OFF_P, 18) + app.uc.mem_read(app.dev + OFF_ROOT, 18))
    check(r == LSF_OK and pk.hex() == v["pk"], "key generation: public key = the vector's")
    check(kg_p == lsf_emu.KEYGEN_PERMS and app.nvm_writes - writes0 == lsf_emu.KEYGEN_WRITES,
          "key generation: %s permutations and %d page writes (doc/DESIGN.md 8.1: %s and %d)"
          % (f"{kg_p:,}", app.nvm_writes - writes0, f"{lsf_emu.KEYGEN_PERMS:,}", lsf_emu.KEYGEN_WRITES))
    print(f"key generation: {kg_n:,} instructions, {kg_p:,} permutations "
          f"({kg_n / kg_p:,.1f} per permutation; {time.time() - t0:.0f} s of emulation)")
    out["keygen"] = dict(instructions=kg_n, permutations=kg_p, ipp=kg_n / kg_p)
    out["signatures"] = []
    tot_n = tot_p = 0
    tops = set()

    def begin(m):
        app.uc.mem_write(BUF_SEED, seed)
        app.uc.mem_write(BUF_M, m)
        r, n = app.call("lsf_dev_sign_begin", app.dev, BUF_SEED, BUF_M)
        assert r == LSF_MORE, r
        return n

    def approve():
        r, n = app.call("lsf_dev_sign_approve", app.dev, TOKEN, BUF_M)
        assert r == LSF_OK, r
        return n

    def sign(m, budget):
        """begin, approval, steps of `budget`: (result, instructions, the steps' instructions by phase)."""
        n_all = begin(m) + approve()
        by_phase, before = [0] * len(PHASES), app.phases()
        by_phase[0] += n_all        # the begin's 2 permutations are counted in the walk's column
        r = LSF_MORE
        while r == LSF_MORE:
            r, n = app.call("lsf_dev_sign_step", app.dev, budget)
            n_all += n
            now = app.phases()
            changed = [q for q in range(len(PHASES)) if now[q] != before[q]]
            if budget == 1:
                # one sub-step a call: it is in one phase (a call that does no permutation is in none)
                assert len(changed) <= 1, changed
                by_phase[changed[0] if changed else 0] += n
            before = now
        return r, n_all, by_phase

    for sv in v["sigs"][:args.sigs]:
        m = bytes.fromhex(sv["m"])
        r, n_all, _ = sign(m, 60000)
        dp = app.perms()  # the begin restarts the engine's clock
        ptr, _ = app.call("lsf_dev_signature", app.dev, counting="none")
        sig = bytes(app.uc.mem_read(ptr, SIG_BYTES)) if r == LSF_OK and ptr else b""
        cost = ref.cost(m, first=ref.top_leaf(m) not in tops)
        tops.add(ref.top_leaf(m))
        check(r == LSF_OK and sig.hex() == sv["sig"] and dp == cost["total"] and app.phases() == cost["phases"],
              f"signature (walk {sv['walk']}): the vector's bytes; {dp:,} permutations = the cost from the reference's "
              f"walk and counters ({cost['total']:,}), phases {app.phases()}")
        print(f"signature (walk {sv['walk']}): {n_all:,} instructions, {dp:,} permutations ({n_all / dp:,.1f} per permutation)")
        out["signatures"].append(dict(walk=sv["walk"], instructions=n_all, permutations=dp, ipp=n_all / dp))
        tot_n += n_all
        tot_p += dp
    ipp = tot_n / tot_p
    out["sign_ipp"] = ipp
    # One more signature, one sub-step a call: instructions by phase.
    sv = v["sigs"][args.sigs % len(v["sigs"])]
    m = bytes.fromhex(sv["m"])
    r, n_all, by_phase = sign(m, 1)
    ptr, _ = app.call("lsf_dev_signature", app.dev, counting="none")
    perms = app.phases()
    cost = ref.cost(m, first=ref.top_leaf(m) not in tops)
    check(r == LSF_OK and bytes(app.uc.mem_read(ptr, SIG_BYTES)).hex() == sv["sig"] and perms == cost["phases"]
          and sum(perms) == app.u32(app.dev + OFF_TOTAL) == app.perms() == cost["total"],
          f"signature (walk {sv['walk']}), one sub-step a call: the vector's bytes, {cost['total']:,} permutations")
    print(f"signature (walk {sv['walk']}), one sub-step a call: instructions per permutation by phase:")
    out["phases"] = {}
    for name, p, n in zip(PHASES, perms, by_phase):
        out["phases"][name] = dict(permutations=p, instructions=n, ipp=n / p)
        print(f"  {name:17s} {p:7,} permutations, {n:13,} instructions, {n / p:9,.1f} per permutation")
    tops.add(ref.top_leaf(m))
    # One more signature as the app's scheduler makes it (7.3): steps of the review budget (500) until LSF_WAIT,
    # the approval, steps of the finish budget (1,700); and the cost of a call that does no permutation (the step
    # that answers LSF_WAIT again: the call's fixed part, with the scrub of the stack).
    sv = v["sigs"][(args.sigs + 1) % len(v["sigs"])]
    m = bytes.fromhex(sv["m"])
    n_pre, calls_pre = begin(m), 0
    r = LSF_MORE
    while r == LSF_MORE:
        r, n = app.call("lsf_dev_sign_step", app.dev, lsf_emu.SLICE_REVIEW)
        n_pre += n
        calls_pre += 1
    p_pre = app.perms()
    r_wait, n_idle = app.call("lsf_dev_sign_step", app.dev, lsf_emu.SLICE_REVIEW)
    idle_perms = app.perms() - p_pre
    n_post, calls_post = approve(), 0
    r2 = LSF_MORE
    while r2 == LSF_MORE:
        r2, n = app.call("lsf_dev_sign_step", app.dev, lsf_emu.SLICE_FINISH)
        n_post += n
        calls_post += 1
    p_post = app.perms() - p_pre
    ptr, _ = app.call("lsf_dev_signature", app.dev, counting="none")
    cost = ref.cost(m, first=ref.top_leaf(m) not in tops)
    check(r == LSF_WAIT and r_wait == LSF_WAIT and idle_perms == 0 and r2 == LSF_OK and ptr
          and bytes(app.uc.mem_read(ptr, SIG_BYTES)).hex() == sv["sig"] and p_post == cost["post"]
          and p_pre + p_post == cost["total"],
          f"signature (walk {sv['walk']}) in the scheduler's slices: {calls_pre} calls of {lsf_emu.SLICE_REVIEW} to LSF_WAIT "
          f"({p_pre:,} permutations), after the approval {calls_post} call(s) of {lsf_emu.SLICE_FINISH} ({p_post:,} = w + "
          f"{cost['post'] - (sv['walk'] + 1):,}); the vector's bytes")
    print(f"  in the scheduler's slices: before the approval {n_pre:,} instructions for {p_pre:,} permutations "
          f"({n_pre / p_pre:,.1f} per permutation), after it {n_post:,} for {p_post:,} ({n_post / p_post:,.1f}); "
          f"a call that does no permutation: {n_idle:,} instructions")
    out["scheduled"] = dict(calls_pre=calls_pre, perms_pre=p_pre, instructions_pre=n_pre, calls_post=calls_post,
                            perms_post=p_post, instructions_post=n_post, idle_call_instructions=n_idle,
                            ipp=(n_pre + n_post) / (p_pre + p_post))
    d_sign, d_kg = ipp / IPP_070_SIGN - 1, (kg_n / kg_p) / IPP_070_KEYGEN - 1
    out["against_070"] = dict(sign=d_sign, keygen=d_kg)
    print(f"against app 0.7.0 (10,664 in signing, 10,421 in key generation): {100 * d_sign:+.2f}% in signing, "
          f"{100 * d_kg:+.2f}% in key generation")
    if args.check_ipp:
        check(abs(d_sign) <= 0.01 and abs(d_kg) <= 0.01, "instructions per permutation within 1% of app 0.7.0's")
    ipp_s = out["scheduled"]["ipp"]
    print(f"in the scheduler's slices: {ipp_s:,.1f} instructions per permutation ({100 * (ipp_s / ipp - 1):+.2f}% against "
          f"steps of {lsf_emu.LSF_SLICE:,})")
    print(f"MODELLED (not measured), {ipp:,.0f} instructions per permutation in signing, {kg_n / kg_p:,.0f} in key generation "
          f"(P99r app 0.3.0: 10,089 in signing, measured on the device at 5,957/s).")
    expected = {"under a top leaf that has signed": lsf_emu.EXPECT_LATER, "the first under a top leaf": lsf_emu.EXPECT_FIRST,
                "without the fault countermeasures": lsf_emu.EXPECT_NO_CM, "after an approval at LSF_WAIT": lsf_emu.EXPECT_POST}
    print("Expected signatures (doc/DESIGN.md 6.4, lsf_emu.expected_costs): "
          + ", ".join(f"{n:,} permutations {what}" for what, n in expected.items()))
    out["expected_permutations"] = expected
    out["model"] = {}
    for name, ns in DEVICE_NS_PER_INSTRUCTION.items():
        rate, rate_s = 1e9 / (ns * ipp), 1e9 / (ns * ipp_s)
        row = dict(ns=ns, rate=rate, rate_scheduled=rate_s, keygen_s=kg_n * ns / 1e9,
                   **{"sign_s " + what: n / rate for what, n in expected.items()},
                   **{"sign_s_scheduled " + what: n / rate_s for what, n in expected.items()})
        out["model"][name] = row
        print(f"  at {ns:5.2f} ns per instruction [{name}]: {rate:,.0f} permutations/s in signing; a signature "
              + ", ".join(f"{n / rate:.2f} s {what}" for what, n in expected.items()) + f"; key generation {row['keygen_s']:.1f} s"
              + f"; in the scheduler's slices {rate_s:,.0f}/s: " + ", ".join(f"{n / rate_s:.2f} s" for n in expected.values()))
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(out, indent=1) + "\n")
    if fails:
        print("FAILED: %d" % len(fails))
        sys.exit(1)
    print("== ALL PASS (unicorn_app)")


if __name__ == "__main__":
    main()
