#!/usr/bin/env python3
"""That the device tests can fail: copies of the signer (ledger-app/src/crypto) with ONE check, ONE second
computation, ONE limit of the slice rule or ONE wipe taken out, each built with lsf_cli and run through the test
that must then fail.

    env/venv/bin/python -I tests/signer/mutants.py --out tests/signer/build/mutants [--jobs 8] [--only NAME ...]

A mutant is a list of replacements in the sources; each old text must occur exactly once (if the sources change
and one no longer applies, this script stops and says which). For each mutant the named test must exit non-zero
with at least one FAIL line and no Python traceback; the copy without a change must pass all four tests.

    faults    tests/signer/faults.py on a build with the test-only injector (-DLSF_FAULT_HOOK=1)
    check     tests/signer/check.py --quick on the default build
    lifetime  tests/signer/check.py --lifetime 3 on a build with -DLSF_LIFETIME=3u
    slices    tests/signer/slices.py --quick on the default build

Not here, because the tests cannot see them, and README.md says so: checks that another check covers (the tag
compared in RAM before the top key is computed and again against the flash at release; the top one-time key
compared with the cached leaf and the verification of the whole signature; the lifetime refused when a signature
begins and again before its release): taking out one of a pair changes nothing a test can observe, taking out
both is a mutant below.
"""
import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "ledger-app", "src", "crypto")
FORS_HEAD = "static int fors_run(lsf_dev_t *d, bool to_sig, uint8_t root_out[LSF_N], uint32_t limit) {"
FORS_NEXT = "        ok = lsf_secrets_next(&d->u.s.fs, secret) && ok;\n"
FORS_CALL = "        lsf_fors_secrets(&d->u.s.fs, &d->key, tree, keypair, c);\n"
FORS_START = "    if (d->u.s.fors_on == 0) {\n        if (c == 0) {\n            fault_absorb_at(to_sig ? LSF_FP_FORS_ABSORB : LSF_FP_FORS_ABSORB2);"
FORS_CONSISTENT = ("    if (d->u.s.th.height != LSF_A || d->u.s.th.next >= (1u << LSF_A) || d->u.s.th.base != c || d->u.s.th.target != s\n"
                   "        || d->u.s.fs.left != ((1u << LSF_A) - d->u.s.th.next) * LSF_N\n"
                   "        || d->u.s.fs.pos != (given == 0 ? 0u : (given - 1u) % LSF_RATE + 1u)) {\n"
                   "        return LSF_ERR_FAULT;\n    }\n")
WIPE_FAIL = "    lsf_wipe(d->sig, sizeof(d->sig));\n    lsf_wipe(&d->u, sizeof(d->u));\n    d->op = LSF_OP_NONE;\n"
WIPE_BEGIN = "    lsf_wipe(&d->u, sizeof(d->u));\n    lsf_wipe(d->sig, sizeof(d->sig));\n    g_lsf_perms = 0;\n"
KEEP_FS = "    { lsf_secrets_t MUT_keep = d->u.s.fs; lsf_wipe(&d->u, sizeof(d->u)); d->u.s.fs = MUT_keep; }\n"
LEAF_HEAD = ("void lsf_wots_leaf(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,\n"
             "                   uint8_t out[LSF_N]) {")
TREE2_LEAF = ("            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, NULL, NULL, lv);\n"
              "            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT2 : LSF_FP_MIDDLE_ROOT2)) {")
TREE2_LEAF_MARKED = ("            { extern uint32_t MUT_second; MUT_second = 1; lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, NULL, NULL, lv); MUT_second = 0; }\n"
                     "            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT2 : LSF_FP_MIDDLE_ROOT2)) {")
TAG_EARLY = ("            if (d->u.s.tag_state == LSF_TAG_VALID\n"
             "                && (!equal(d->u.s.msg, d->u.s.tag_root, LSF_N) || d->u.s.counter != d->u.s.tag_counter)) {\n"
             "                return LSF_ERR_FAULT;\n            }\n")
TAG_RELEASE = ("                    if (!equal(top_msg, root, LSF_N) || top_counter != counter) {\n"
               "                        return LSF_ERR_FAULT;\n                    }\n")
CACHED_LEAF = ("            if (!equal(lv, cached, LSF_N)) {\n"
               "                return LSF_ERR_FAULT;  // the one-time key differs from the cached leaf\n            }\n")
VERIFY = ("            if (!lsf_verify_top(pk, d->u.s.m, d->sig, &idx, top_msg)) {\n"
          "                return LSF_ERR_FAULT;\n            }\n")
VERIFY_IGNORED = "            (void) lsf_verify_top(pk, d->u.s.m, d->sig, &idx, top_msg);\n"
LIFE_BEGIN = "    if (d->count >= LSF_LIFETIME) {\n        return LSF_ERR_LIFETIME;\n    }\n    lsf_wipe(&d->u, sizeof(d->u));"
LIFE_RELEASE = "            if (d->count >= LSF_LIFETIME) {\n                return LSF_ERR_LIFETIME;\n            }\n#if LSF_CM_TOP_TAGS"

# name: (what the mutant does or lacks, the test that must fail, [(file, old, new), ...])
MUTANTS = {
    "fors-reuse-secrets": ("the second FORS computation takes the first one's secrets", "faults", [
        ("lsf_dev.c", FORS_HEAD, "static uint8_t MUT_cache[LSF_K][1u << LSF_A][LSF_N];\n" + FORS_HEAD),
        ("lsf_dev.c", FORS_NEXT, FORS_NEXT +
         "        if (to_sig) { memcpy(MUT_cache[c][j], secret, LSF_N); } else { memcpy(secret, MUT_cache[c][j], LSF_N); }\n")]),
    "fors-reuse-absorbed-state": ("the second FORS computation reads on from the first call's state after its absorb", "faults", [
        ("lsf_dev.c", FORS_HEAD, "static lsf_secrets_t MUT_state[LSF_K];\n" + FORS_HEAD),
        ("lsf_dev.c", FORS_CALL, FORS_CALL +
         "        if (to_sig) { MUT_state[c] = d->u.s.fs; } else { d->u.s.fs = MUT_state[c]; }\n")]),
    "tree-reuse-chain-starts": ("the second build of a lower tree takes the first build's chain starts", "faults", [
        ("lsf.c", LEAF_HEAD, "uint32_t MUT_second;\nstatic uint8_t MUT_starts[2][32][LSF_V][LSF_N];\n" + LEAF_HEAD),
        ("lsf.c", "        lsf_secrets_next(&sec, v);  // 36 were asked for: there is one\n",
         "        lsf_secrets_next(&sec, v);  // 36 were asked for: there is one\n"
         "        if (layer < 2u && leaf < 32u) { if (!MUT_second) { memcpy(MUT_starts[layer][leaf][i], v, LSF_N); } "
         "else { memcpy(v, MUT_starts[layer][leaf][i], LSF_N); } }\n"),
        ("lsf_dev.c", TREE2_LEAF, TREE2_LEAF_MARKED)]),
    "tree-reuse-absorbed-state": ("the second build of a lower tree reads on, for each one-time key, from the first call's state after its absorb", "faults", [
        ("lsf.c", LEAF_HEAD, "uint32_t MUT_second;\nstatic lsf_secrets_t MUT_st[2][32];\n" + LEAF_HEAD),
        ("lsf.c", "    lsf_wots_secrets(&sec, k, layer, tree, leaf);\n",
         "    lsf_wots_secrets(&sec, k, layer, tree, leaf);\n"
         "    if (layer < 2u && leaf < 32u) { if (!MUT_second) { MUT_st[layer][leaf] = sec; } else { sec = MUT_st[layer][leaf]; } }\n"),
        ("lsf_dev.c", TREE2_LEAF, TREE2_LEAF_MARKED)]),
    "recheck-from-first-counter": ("the second counter search starts at the first one's counter, not at 0", "faults", [
        ("lsf_dev.c", "            d->u.s.counter2 = 0;\n            d->u.s.phase = LSF_PH_RECHECK;",
         "            d->u.s.counter2 = d->u.s.counter;\n            d->u.s.phase = LSF_PH_RECHECK;")]),
    "fors2-no-compare": ("the second FORS key is not compared", "faults", [
        ("lsf_dev.c", "            if (!equal(again, d->u.s.msg, LSF_N)) {\n                return LSF_ERR_FAULT;\n            }\n"
                      "            d->u.s.checks |= LSF_CK_FORS;", "            d->u.s.checks |= LSF_CK_FORS;")]),
    "tree2-no-compare": ("the root of a tree built again is not compared", "faults", [
        ("lsf_dev.c", "                if (!equal(d->u.s.th.node[0], d->u.s.msg, LSF_N)) {\n                    return LSF_ERR_FAULT;\n                }\n"
                      "                d->u.s.checks |= d->u.s.layer == 0 ? LSF_CK_BOTTOM : LSF_CK_MIDDLE;",
         "                d->u.s.checks |= d->u.s.layer == 0 ? LSF_CK_BOTTOM : LSF_CK_MIDDLE;")]),
    "bottom-not-rebuilt": ("the bottom tree is not built again, its check bit is set", "faults", [
        ("lsf_dev.c", "                if (d->u.s.layer == 0) {\n                    again = LSF_CM_DOUBLE_BOTTOM;",
         "                if (d->u.s.layer == 0) {\n                    again = false; d->u.s.checks |= LSF_CK_BOTTOM;")]),
    "middle-never-twice": ("the middle tree is never built twice (the gate then refuses every first signature under a top leaf)", "faults", [
        ("lsf_dev.c", "                    again = LSF_CM_DOUBLE_MIDDLE && (!LSF_CM_TOP_TAGS || d->u.s.tag_state != LSF_TAG_VALID);",
         "                    again = false;")]),
    "no-gate": ("no release gate of check bits", "faults", [
        ("lsf_dev.c", "                if ((d->u.s.checks & need) != need) {\n                    return LSF_ERR_FAULT;\n                }\n"
                      "                // The first signature under a top leaf records",
         "                // The first signature under a top leaf records")]),
    "tag-no-compare": ("neither comparison with the tag (in RAM before the top key, against the flash at release)", "faults", [
        ("lsf_dev.c", TAG_EARLY, ""), ("lsf_dev.c", TAG_RELEASE, "")]),
    "tag-not-read-back": ("the tag record is not read back after it is written", "faults", [
        ("lsf_dev.c", "    return tag_read(d, leaf, back, &bc) == LSF_TAG_VALID && equal(back, root, LSF_N) && bc == counter;", "    return true;")]),
    "ring-not-read-back": ("the counter record is not read back after it is written", "faults", [
        ("lsf_dev.c", "    return ring_read(d, slot, &back) && back == count;", "    (void) back; return true;")]),
    "zeros-are-empty": ("an erased tag record (zeros) is taken for an empty one", "faults", [
        ("lsf_dev.c", "    if ((s[30] != TAG_KIND_EMPTY && s[30] != TAG_KIND_TAG) || s[31] != 0) {\n        return LSF_ERR_STORE;\n    }\n    c = get_be32(s + LSF_N);",
         "    { uint8_t z = 0; for (uint32_t i = 0; i < LSF_TAG_SLOT; i++) { z |= s[i]; } if (z == 0) { return LSF_TAG_EMPTY; } }\n"
         "    if ((s[30] != TAG_KIND_EMPTY && s[30] != TAG_KIND_TAG) || s[31] != 0) {\n        return LSF_ERR_STORE;\n    }\n    c = get_be32(s + LSF_N);")]),
    "tag-check-without-leaf": ("the check of a tag record does not cover its leaf", "faults", [
        ("lsf_dev.c", '    check8("LSFG", d->key.P, leaf, b, sizeof(b), out);', '    (void) leaf; check8("LSFG", d->key.P, 0, b, sizeof(b), out);')]),
    "kg-surrogates-reuse": ("key generation: the surrogates' second computation copies the first", "faults", [
        ("lsf_dev.c", "    lsf_surrogates(&d->key, sur2);\n", "    memcpy(sur2, d->sur, sizeof(sur2));\n")]),
    "verify-ignored": ("the result of the verification before release is ignored", "faults", [("lsf_dev.c", VERIFY, VERIFY_IGNORED)]),
    "no-cached-leaf-and-verify-ignored": ("no comparison with the cached leaf, and the result of the verification is ignored", "faults", [
        ("lsf_dev.c", CACHED_LEAF, ""), ("lsf_dev.c", VERIFY, VERIFY_IGNORED)]),
    "keygen-always-clears": ("key generation's last unit always clears the ring and the tags (the defect of apps 0.5.0 and 0.6.0)", "check", [
        ("lsf_dev.c", "            if (!key_has_signed(d)) {\n                ring_clear();", "            if (1) {\n                ring_clear();")]),
    "record-above-lifetime-ignored": ("a counter record above the lifetime is taken for no record", "check", [
        ("lsf_dev.c", "    if (*count > LSF_LIFETIME) {\n        *count = LSF_LIFETIME;\n    }\n    return true;", "    return *count <= LSF_LIFETIME;")]),
    "no-lifetime": ("neither refusal at the lifetime (when a signature begins, before its release)", "lifetime", [
        ("lsf_dev.c", LIFE_BEGIN, "    lsf_wipe(&d->u, sizeof(d->u));"), ("lsf_dev.c", LIFE_RELEASE, "#if LSF_CM_TOP_TAGS")]),
    # The slice rule (lsf_dev.h): a run without its limit does what the signer did before it had the rule.
    "walk-run-unbounded": ("a run of the randomizer walk does not stop at its limit (4,096 digests, as before the slice rule)", "slices", [
        ("lsf_dev.c", "            uint32_t     run = limit < LSF_GRIND_UNIT ? limit : LSF_GRIND_UNIT;",
         "            uint32_t     run = LSF_GRIND_UNIT;")]),
    "fors-run-unbounded": ("a run of FORS leaves does not stop at its limit (a whole tree, as before the slice rule)", "slices", [
        ("lsf_dev.c", "    } while (ok && d->u.s.th.next < (1u << LSF_A) && g_lsf_perms - start < limit);",
         "    } while (ok && d->u.s.th.next < (1u << LSF_A));")]),
    "counter-run-unbounded": ("a run of a counter search does not stop at its limit (4,096 counters)", "slices", [
        ("lsf_dev.c", "                                  limit < COUNTER_RUN ? limit : COUNTER_RUN, d->u.s.x)) {",
         "                                  COUNTER_RUN, d->u.s.x)) {")]),
    "recheck-run-unbounded": ("a run of a counter search's second run does not stop at its limit (4,096 counters)", "slices", [
        ("lsf_dev.c", "            uint32_t left, run = limit < COUNTER_RUN ? limit : COUNTER_RUN;",
         "            uint32_t left, run = COUNTER_RUN;")]),
    "whole-sub-step-always-starts": ("a whole sub-step is started although it does not fit what is left of the budget", "slices", [
        ("lsf_dev.c", "        if (done >= sl.budget || (size != 0 && !slice_fits(sl.budget, done, size))) {",
         "        if (done >= sl.budget) {")]),
    "fors-secrets-derived-again-on-resume": ("a FORS tree that is resumed makes its secrets call again and reads up to its next leaf "
                                             "(nothing secret carried: the permutations then depend on the budgets)", "slices", [
        ("lsf_dev.c", FORS_START,
         "    if (d->u.s.fors_on != 0 && d->u.s.th.next < (1u << LSF_A)) {\n        uint8_t MUT_skip[LSF_N];\n"
         "        lsf_fors_secrets(&d->u.s.fs, &d->key, tree, keypair, c);\n"
         "        for (uint32_t i = 0; i < d->u.s.th.next; i++) { lsf_secrets_next(&d->u.s.fs, MUT_skip); }\n    }\n" + FORS_START)]),
    "fors-no-consistency-test": ("the carried state of a FORS tree is not tested before a run goes on with it", "slices", [
        ("lsf_dev.c", FORS_CONSISTENT, "    (void) given;\n")]),
    "error-leaves-carried-state": ("a signature that fails leaves the carried SHAKE256 state of its FORS tree in RAM", "slices", [
        ("lsf_dev.c", WIPE_FAIL, "    lsf_wipe(d->sig, sizeof(d->sig));\n" + KEEP_FS + "    d->op = LSF_OP_NONE;\n")]),
    "begin-leaves-carried-state": ("a new begin leaves the carried SHAKE256 state of the signature it replaces in RAM", "slices", [
        ("lsf_dev.c", WIPE_BEGIN, KEEP_FS + "    lsf_wipe(d->sig, sizeof(d->sig));\n    g_lsf_perms = 0;\n")]),
}
TESTS = {   # test: (defines of the build, the command after the interpreter)
    "faults": (["-DLSF_FAULT_HOOK=1"], ["faults.py"], []),
    "check": ([], ["check.py"], ["--quick"]),
    "lifetime": (["-DLSF_LIFETIME=3u"], ["check.py"], ["--lifetime", "3"]),
    "slices": ([], ["slices.py"], ["--quick"]),
}


def make(out, name, edits):
    """A copy of the sources with the mutant's replacements; the directory, or None and why."""
    d = os.path.join(out, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for f in os.listdir(SRC):
        if os.path.isfile(os.path.join(SRC, f)):
            shutil.copy(os.path.join(SRC, f), d)
    shutil.copy(os.path.join(HERE, "lsf_cli.c"), d)
    for fn, old, new in edits:
        text = open(os.path.join(d, fn)).read()
        if text.count(old) != 1:
            return None, "its text is %d times in %s, not once (the sources changed: update tests/signer/mutants.py): %r" % (text.count(old), fn, old[:70])
        open(os.path.join(d, fn), "w").write(text.replace(old, new))
    return d, None


def run(d, test, cc):
    """Builds the copy for the test and runs it: (exit status, PASS lines, FAIL lines, has a traceback), or the build's error."""
    defines, script, options = TESTS[test]
    cli = os.path.join(d, "lsf_cli_" + test)
    b = subprocess.run([cc, "-std=c99", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-O2", "-DLSF_STATS=1"] + defines + ["-I", d] +
                       [os.path.join(d, f) for f in ("lsf_cli.c", "lsf.c", "lsf_dev.c", "keccak.c")] + ["-o", cli],
                       capture_output=True, text=True)
    if b.returncode != 0:
        return None, b.stderr[-600:]
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, script[0]), "--cli", cli] + options, capture_output=True, text=True)
    open(os.path.join(d, test + ".log"), "w").write(r.stdout + r.stderr)
    lines = r.stdout.splitlines()
    return (r.returncode, sum(x.startswith("PASS") for x in lines), sum(x.startswith("FAIL  ") for x in lines), "Traceback" in r.stderr), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="a directory for the copies and their logs")
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("--cc", default=os.environ.get("CC", "gcc"))
    ap.add_argument("--only", nargs="*", default=None)
    args = ap.parse_args()
    names = [n for n in MUTANTS if args.only is None or n in args.only]
    jobs, bad = [("(no change)", t, []) for t in TESTS] if args.only is None else [], 0
    jobs += [(n, MUTANTS[n][1], MUTANTS[n][2]) for n in names]

    def one(job):
        name, test, edits = job
        d, why = make(args.out, name.strip("()").replace(" ", "-") + "-" + test, edits)
        if d is None:
            return job, None, why
        return (job,) + run(d, test, args.cc)

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        results = list(ex.map(one, jobs))
    for (name, test, edits), res, why in results:
        if res is None:
            print("FAIL  %s: %s" % (name, why))
            bad += 1
            continue
        status, passed, failed, traceback = res
        if not edits:
            good = status == 0 and failed == 0 and not traceback
            print("%s  the copy without a change, %s: exit %d, %d PASS, %d FAIL" % ("PASS" if good else "FAIL", test, status, passed, failed))
        else:
            good = status != 0 and failed > 0 and not traceback
            print("%s  mutant %s (%s): its test (%s) %s, %d FAIL lines%s"
                  % ("PASS" if good else "FAIL", name, MUTANTS[name][0], test, "fails" if status != 0 else "PASSES", failed,
                     "" if good else " (exit %d%s)" % (status, ", a traceback" if traceback else "")))
        bad += not good
    if bad:
        print("FAILED: %d" % bad)
        return 1
    print("ALL PASS: %d mutants of the signer, each makes its test fail" % len(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
