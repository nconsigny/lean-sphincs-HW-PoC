#!/usr/bin/env python3
"""That the device tests can fail: copies of the signer (rust/engine) with ONE check, ONE second
computation, ONE limit of the slice rule, ONE wipe or ONE test of the approval taken out, each built with lsf_cli
and run through the test that must then fail.

    env/venv/bin/python -I tests/signer/mutants.py --out tests/signer/build/mutants [--jobs 8] [--only NAME ...]

A mutant is a list of replacements in the sources; each old text must occur exactly once, or as often as the edit says (if the sources change
and one no longer applies, this script stops and says which). For each mutant the named test must exit non-zero
with at least one FAIL line and no Python traceback; the copy without a change must pass all four tests.

    faults    tests/signer/faults.py on a build with the test-only injector (-DLSF_FAULT_HOOK=1)
    check     tests/signer/check.py --quick on the default build
    lifetime  tests/signer/check.py --lifetime 3 on a build with -DLSF_LIFETIME=3u
    slices    tests/signer/slices.py --quick on the default build
    faults-sliced  tests/signer/faults.py --budget 137 on the injector's build: every signature in steps of 137 units
    slices-noseed  tests/signer/slices.py --quick on a build that keeps no seed in the store (-DLSF_SEED_STORED=0)

Not here, because the tests cannot see them, and README.md says so: checks that another check covers (the tag
compared in RAM before the top key is computed and again against the flash at release; the top one-time key
compared with the cached leaf and the verification of the whole signature; the lifetime refused when a signature
begins and again before its release): taking out one of a pair changes nothing a test can observe, taking out
both is a mutant below. Likewise the comparison of the two walks at the second one's landing and its bound of
digests: a second walk that lands elsewhere puts another randomizer into a signature built for the first one's
indices, which the verification refuses too.

The approval is tested at seven places (lsf_dev.h); each has its mutant, and each mutant the one disturbance that
only its test stops before anything is computed or written: the head of R_OPEN (no approval: LSF_WAIT), the heads
of TOP and VERIFY (the approval word flipped before that sub-step: refused before any permutation), the release
gate (the approval bit taken out of both encodings of the check bits: the word, which the other tests look at, is
intact), the test before the tag write and the one before the counter write (the approval word cleared inside
the last sub-step, by the fault injector), and the reading of the signature.

Key generation's last unit refuses a key that has signed and has no counter record at sub-step 5, and its READY
header asks for a counter record again: the second alone is a check that the first covers (it refuses the same
key one sub-step later, nothing written in between). The mutant counter-lost-refused-late takes out the first
(slices.py sees the sub-step), counter-lost-key-made-again both. A word cleared between the test at
the head of VERIFY and the gate (the injector's point 39) is refused by the gate and, without it, by the test
before the first write with the same outcome: that point shows the refusal and cannot tell the two apart.
"""
import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "rust", "engine")
SCHEME = os.path.join(SRC, "scheme-144")
FORS_HEAD = "static int fors_run(lsf_dev_t *d, bool to_sig, uint8_t root_out[LSF_N], uint32_t limit) {"
FORS_NEXT = "        ok = lsf_secrets_next(&d->u.s.fs, secret) && ok;\n"
FORS_CALL = "        lsf_fors_secrets(&d->u.s.fs, &d->key, tree, keypair, c);\n"
FORS_START = "    if (d->u.s.fors_on == 0) {\n        if (c == 0) {\n            fault_absorb_at(to_sig ? LSF_FP_FORS_ABSORB : LSF_FP_FORS_ABSORB2);"
FORS_CONSISTENT = ("    if (d->u.s.th.height != LSF_A || d->u.s.th.next >= (1u << LSF_A) || d->u.s.th.base != c || d->u.s.th.target != s\n"
                   "        || d->u.s.fs.left != ((1u << LSF_A) - d->u.s.th.next) * LSF_N\n"
                   "        || d->u.s.fs.pos != (given == 0 ? 0u : (given - 1u) % LSF_RATE + 1u)) {\n"
                   "        return LSF_ERR_FAULT;\n    }\n")
WIPE_FAIL = "static void fail(lsf_dev_t *d) {\n    op_wipe(d);\n"
WIPE_BEGIN = "    op_wipe(d);\n    memcpy(d->key.seed, k.seed, LSF_SEED_BYTES);  // the seed, for the operation\n"
WIPE_ABORT = "void lsf_dev_abort(lsf_dev_t *d) {\n    op_wipe(d);\n"
KEEP_FS = "    { lsf_secrets_t MUT_keep = d->u.s.fs; op_wipe(d); d->u.s.fs = MUT_keep; }\n"
LANDING = "                    lsf_wipe(d->u.s.R, LSF_N);\n                    d->u.s.phase = LSF_PH_FORS;\n"
WALK_AGAIN = ("#if LSF_CM_WALK_RECHECK\n                if (!fault_at(LSF_FP_SKIP_WALK2)) {\n                    d->u.s.attempts2 = 0;\n"
              "                    d->u.s.walk2_on = 1;\n                    return LSF_MORE;\n                }\n#endif\n")
R_OPEN_APPROVAL = ("            if (d->approved != LSF_APPROVED) {\n"
                   "                bool given = (d->u.s.checks & LSF_CK_APPROVED) != 0 || (d->u.s.checks_n & LSF_CK_APPROVED) == 0;\n"
                   "                return d->u.s.walk2_on == 0 && !given ? LSF_WAIT : LSF_ERR_FAULT;\n            }\n")
R_OPEN_CHECKS = "            if (d->u.s.layer != LSF_LAYERS - 1u || !checks_have(d, pre)) {\n"
TOP_APPROVAL = ("            if (d->approved != LSF_APPROVED) {\n"
                "                return LSF_ERR_FAULT;  // the top layer is held back until the approval\n            }\n")
VERIFY_APPROVAL = ("            if (d->approved != LSF_APPROVED) {\n"
                   "                return LSF_ERR_FAULT;  // nothing is verified, and nothing written, without the approval\n            }\n")
GATE = "                if (!checks_have(d, need) || d->approved != LSF_APPROVED) {\n                    return LSF_ERR_FAULT;\n                }\n"
TAG_APPROVAL = ("                if (ts == LSF_TAG_EMPTY) {\n                    if (d->approved != LSF_APPROVED) {\n"
                "                        return LSF_ERR_FAULT;\n                    }\n")
COUNT_APPROVAL = ("            if (d->approved != LSF_APPROVED) {\n                return LSF_ERR_FAULT;\n            }\n"
                  "            if ((d->count ^ d->count_n) != 0xFFFFFFFFu) {\n                return LSF_ERR_FAULT;\n            }\n"
                  "            if (!fault_at(LSF_FP_SKIP_COUNT)) {")
COUNTED = "            if (!checks_have(d, LSF_CK_COUNTED)) {\n                return LSF_ERR_FAULT;\n            }\n            return LSF_OK;\n"
READABLE = "    if (d->op != LSF_OP_SIG_READY || d->approved != LSF_APPROVED || !checks_have(d, LSF_CK_APPROVED | LSF_CK_COUNTED)) {\n"
APPROVE_TEST = ("    if (token != LSF_APPROVE_TOKEN || !equal(m, d->u.s.m, LSF_MSG_BYTES)) {\n        lsf_dev_abort(d);\n"
                "        return LSF_ERR_FAULT;\n    }\n")
OK_WIPE = ("        uint32_t checks = d->u.s.checks, checks_n = d->u.s.checks_n;\n        lsf_wipe(&d->u, sizeof(d->u));\n"
           "        d->u.s.checks = checks;\n        d->u.s.checks_n = checks_n;\n")
LEAF_HEAD = ("void lsf_wots_leaf(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,\n"
             "                   uint8_t out[LSF_N]) {")
TREE2_LEAF = ("            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, NULL, NULL, lv);\n"
              "            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT2 : LSF_FP_MIDDLE_ROOT2)) {")
TREE2_LEAF_MARKED = ("            { extern uint32_t MUT_second; MUT_second = 1; lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, NULL, NULL, lv); MUT_second = 0; }\n"
                     "            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT2 : LSF_FP_MIDDLE_ROOT2)) {")
TAG_EARLY = ("            if (d->u.s.tag_state == LSF_TAG_VALID\n"
             "                && (!equal(d->u.s.msg, d->u.s.tag_root, LSF_N) || d->u.s.counter != d->u.s.tag_counter)) {\n"
             "                return LSF_ERR_FAULT;\n            }\n")
# (The comparison at the release is tag_match's, since the tag records have two formats: lsf_dev.c, LSF_TAG_COMPACT.)
TAG_RELEASE = "    return equal(r, root, LSF_N) && c == counter ? LSF_TAG_VALID : LSF_ERR_FAULT;\n"
TAG_RELEASE_OFF = "    (void) root; (void) counter; return LSF_TAG_VALID;\n"
CACHED_LEAF = ("            if (!equal(lv, cached, LSF_N)) {\n"
               "                return LSF_ERR_FAULT;  // the one-time key differs from the cached leaf\n            }\n")
VERIFY = ("            if (!lsf_verify_top(pk, d->u.s.m, d->sig, &idx, top_msg)) {\n"
          "                return LSF_ERR_FAULT;\n            }\n")
VERIFY_IGNORED = "            (void) lsf_verify_top(pk, d->u.s.m, d->sig, &idx, top_msg);\n"
LIFE_BEGIN = "    if (d->count >= LSF_LIFETIME) {\n        return LSF_ERR_LIFETIME;\n    }\n    g_lsf_perms = 0;"
LIFE_RELEASE = "            if (d->count >= LSF_LIFETIME) {\n                return LSF_ERR_LIFETIME;\n            }\n#if LSF_CM_TOP_TAGS"

COUNT_GATE = ("            if ((d->count ^ d->count_n) != 0xFFFFFFFFu) {\n                return LSF_ERR_FAULT;\n            }\n"
              "            if (d->count >= LSF_LIFETIME) {\n")
COUNT_WRITE = ("            if ((d->count ^ d->count_n) != 0xFFFFFFFFu) {\n                return LSF_ERR_FAULT;\n            }\n"
               "            if (!fault_at(LSF_FP_SKIP_COUNT)) {")
TREE_TAKEN = ("            if (d->u.s.th.next != j + 1u) {\n"
              "                return LSF_ERR_FAULT;  // the leaf was not taken (a disturbed tree-hash state): no progress for ever\n            }\n")
TREE2_TAKEN = "            if (d->u.s.th.next != j + 1u) {\n                return LSF_ERR_FAULT;  // as in LSF_PH_TREE\n            }\n"
NO_PROGRESS = "        if (r == LSF_MORE && slice_done(&sl) == done) {\n"
R_OPEN_GIVEN = "                bool given = (d->u.s.checks & LSF_CK_APPROVED) != 0 || (d->u.s.checks_n & LSF_CK_APPROVED) == 0;\n"

BEGIN_SEED = ("    if (!equal(k.P, d->key.P, LSF_N)) {\n        lsf_wipe(&k, sizeof(k));\n        return LSF_ERR_SEED;\n    }\n"
              "    memcpy(mm, m, LSF_MSG_BYTES);\n")
WIPE_SEED = "    lsf_wipe(d->key.seed, sizeof(d->key.seed));\n    lsf_wipe(d->key.prf, sizeof(d->key.prf));\n    d->kg_leaf = 0;\n"
OK_SEED = "        lsf_wipe(d->key.seed, sizeof(d->key.seed));  // the seed of the operation\n"
BEGIN_PRF = "    lsf_rand_init(&k, mm, d->u.s.R);\n    lsf_wipe(&k, sizeof(k));\n"
INIT_P = "    memcpy(d->key.P, h[pick] + HDR_P, LSF_N);\n"
OLD_ZERO = "        if (ok[i] != 1 && hdr_old(h[i])) {\n"
RESUME_SEED = "    if (!seed_derives_p(d, seed)) {\n        r = LSF_ERR_SEED;\n    } else {\n"
HDR_SEED_STORED = ("#if LSF_SEED_STORED\n    memcpy(h + HDR_SEED, d->key.seed, LSF_SEED_BYTES);  // (zeros in a build that does not keep it; never SK.prf)\n"
                   "#endif\n")
INIT_RING = "        if (!ring_count(d, &count)) {\n            bool has_signed = false;\n"
INIT_TAGS = "                has_signed = tag_signed(d, leaf);\n"
RECORD0 = ("            ring_put(d, 0);\n            if (!ring_read(d, 0, &back) || back != 0) {\n                return LSF_ERR_STORE;\n"
           "            }\n")
READY_RECORD = ("            if (!ring_count(d, &count)) {\n                return LSF_ERR_STORE;\n            }\n"
                "            d->key_status = LSF_KEY_READY;\n")
SUB5_REFUSAL = ("                if ((d->kg_flags & LSF_KGF_SIGNED) != 0 && (d->kg_flags & LSF_KGF_RECORD) == 0) {\n"
                "                    // The key has signed and the ring holds no valid record of it: its count is lost, and making it\n"
                "                    // again cannot give it one (doc/DESIGN.md 8.2). Refused before any ring, tag or READY write.\n"
                "                    return LSF_ERR_STORE;\n                }\n")
KG_FITS = "        if (done >= sl.budget || !fits) {\n"
KG_NODES_RUN = "            } while (d->kg_item < LSF_NODES && units_since(p0, w0) < limit);\n"
KG_TAGS_RUN = "            } while (d->kg_item < LSF_TAG_PAGES && units_since(p0, w0) < limit);\n"
KG_PROGRESS_WIPE = "    d->kg_leaf = 0;\n    d->kg_sub = 0;\n    d->kg_item = 0;\n    d->kg_flags = 0;\n    d->kg_check = 0;\n    d->op = LSF_OP_NONE;\n"
KG_PAGE_END = ("            page_seal_write(d, p);\n            d->kg_pages = p + 1u;\n            d->kg_leaf = 0;\n            hdr_write(d);\n")
KG_WIPE = "        // progress as op and key_status say: whatever an operation left is wiped), but a released signature.\n        op_wipe(d);\n"
KG_WIPE_KEEP_SEED = ("        // progress as op and key_status say: whatever an operation left is wiped), but a released signature.\n"
                     "        { uint8_t MUT_seed[LSF_SEED_BYTES]; memcpy(MUT_seed, d->key.seed, LSF_SEED_BYTES); op_wipe(d);\n"
                     "          memcpy(d->key.seed, MUT_seed, LSF_SEED_BYTES); }\n")
SIGN_SEQ_WIPE = ("    if (r == LSF_ERR_SEQUENCE && lsf_dev_signature(d) == NULL) {\n"
                 "        // No signature in progress as op says (a step of the wrong kind, or op disturbed): whatever an operation\n"
                 "        // left in RAM, its seed among it, is wiped. A released signature that can be read stays.\n        op_wipe(d);\n    }\n")
KG_SEQ_WIPE = "    if (r != LSF_MORE && (r != LSF_ERR_SEQUENCE || lsf_dev_signature(d) == NULL)) {\n"
SIGN_SCRUB = "        op_wipe(d);\n    }\n    lsf_stack_scrub();\n    return r;\n}\n\n// One slice: sub-steps by the slice rule (lsf_dev.h).\n"
KG_DECISION = "            if (d->kg_check != LSF_KG_CLEAR) {\n                return LSF_ERR_FAULT;  // as in sub-step 6\n            }\n"
KG_DECISION6 = "            if (d->kg_check != LSF_KG_CLEAR) {\n                return LSF_ERR_FAULT;  // not sub-step 5's decision: the key may have signed\n            }\n"
KG_ROLLBACK = ("                    if (pg < LSF_LEAF_PAGES) {\n                        d->kg_pages = pg;\n")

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
                      "            checks_set(d, LSF_CK_FORS);", "            checks_set(d, LSF_CK_FORS);")]),
    "tree2-no-compare": ("the root of a tree built again is not compared", "faults", [
        ("lsf_dev.c", "                if (!equal(d->u.s.th.node[0], d->u.s.msg, LSF_N)) {\n                    return LSF_ERR_FAULT;\n                }\n"
                      "                checks_set(d, d->u.s.layer == 0 ? LSF_CK_BOTTOM : LSF_CK_MIDDLE);",
         "                checks_set(d, d->u.s.layer == 0 ? LSF_CK_BOTTOM : LSF_CK_MIDDLE);")]),
    "bottom-not-rebuilt": ("the bottom tree is not built again, its check bit is set", "faults", [
        ("lsf_dev.c", "                if (d->u.s.layer == 0) {\n                    again = LSF_CM_DOUBLE_BOTTOM;",
         "                if (d->u.s.layer == 0) {\n                    again = false; checks_set(d, LSF_CK_BOTTOM);")]),
    "middle-never-twice": ("the middle tree is never built twice (the gate then refuses every first signature under a top leaf)", "faults", [
        ("lsf_dev.c", "                    again = LSF_CM_DOUBLE_MIDDLE && (!LSF_CM_TOP_TAGS || d->u.s.tag_state != LSF_TAG_VALID);",
         "                    again = false;")]),
    "no-gate": ("no release gate of check bits (the approval word is still tested there)", "faults", [
        ("lsf_dev.c", GATE, GATE.replace("!checks_have(d, need) || ", ""))]),
    "tag-no-compare": ("neither comparison with the tag (in RAM before the top key, against the flash at release)", "faults", [
        ("lsf_dev.c", TAG_EARLY, ""), ("lsf_dev.c", TAG_RELEASE, TAG_RELEASE_OFF)]),
    "tag-not-read-back": ("the tag record is not read back after it is written", "faults", [
        ("lsf_dev.c", "    return tag_match(d, leaf, root, counter) == LSF_TAG_VALID;", "    return true;")]),
    "ring-not-read-back": ("the counter record is not read back after it is written", "faults", [
        ("lsf_dev.c", "    if (!ring_read(d, count % LSF_RING_SLOTS, &back) || back != count) {\n        return false;\n    }\n", "    (void) back;\n")]),
    "zeros-are-empty": ("an erased tag record (zeros) is taken for an empty one", "faults", [
        ("lsf_dev.c", "    if ((s[LSF_TAG_SLOT - 2u] != TAG_KIND_EMPTY && s[LSF_TAG_SLOT - 2u] != TAG_KIND_TAG) || s[LSF_TAG_SLOT - 1u] != 0) {\n        return LSF_ERR_STORE;\n    }\n    c = get_be32(s + LSF_N);",
         "    { uint8_t z = 0; for (uint32_t i = 0; i < LSF_TAG_SLOT; i++) { z |= s[i]; } if (z == 0) { return LSF_TAG_EMPTY; } }\n"
         "    if ((s[LSF_TAG_SLOT - 2u] != TAG_KIND_EMPTY && s[LSF_TAG_SLOT - 2u] != TAG_KIND_TAG) || s[LSF_TAG_SLOT - 1u] != 0) {\n        return LSF_ERR_STORE;\n    }\n    c = get_be32(s + LSF_N);")]),
    "tag-check-without-leaf": ("the check of a tag record does not cover its leaf", "faults", [
        ("lsf_dev.c", '    check8("LSFG", d->key.P, leaf, b, sizeof(b), out);', '    (void) leaf; check8("LSFG", d->key.P, 0, b, sizeof(b), out);')]),
    "kg-surrogates-reuse": ("key generation: the surrogates' second computation copies the first", "faults", [
        ("lsf_dev.c", "    lsf_surrogates(&d->key, sur2);\n", "    memcpy(sur2, d->sur, sizeof(sur2));\n")]),
    "verify-ignored": ("the result of the verification before release is ignored", "faults", [("lsf_dev.c", VERIFY, VERIFY_IGNORED)]),
    "no-cached-leaf-and-verify-ignored": ("no comparison with the cached leaf, and the result of the verification is ignored", "faults", [
        ("lsf_dev.c", CACHED_LEAF, ""), ("lsf_dev.c", VERIFY, VERIFY_IGNORED)]),
    "keygen-always-clears": ("key generation's last unit always clears the ring and the tags (the defect of apps 0.5.0 and 0.6.0)", "check", [
        ("lsf_dev.c", "                d->kg_sub = (d->kg_flags & LSF_KGF_SIGNED) != 0 ? LSF_KG_READY : LSF_KG_RING;",
         "                d->kg_check = LSF_KG_CLEAR;\n                d->kg_sub = LSF_KG_RING;")]),
    "record-above-lifetime-ignored": ("a counter record above the lifetime is taken for no record", "check", [
        ("lsf_dev.c", "    if (*count > LSF_LIFETIME) {\n        *count = LSF_LIFETIME;\n    }\n    return RING_VALID;",
         "    return *count <= LSF_LIFETIME ? RING_VALID : RING_BAD;")]),
    "counter-falls-back": ("a damaged newest counter record lets the counter fall back to the record before it", "check", [
        ("lsf_dev.c", "    best += lost;\n", "    best += 0u * lost;\n")]),
    "no-lifetime": ("neither refusal at the lifetime (when a signature begins, before its release)", "lifetime", [
        ("lsf_dev.c", LIFE_BEGIN, "    g_lsf_perms = 0;"), ("lsf_dev.c", LIFE_RELEASE, "#if LSF_CM_TOP_TAGS")]),
    # The slice rule (lsf_dev.h): a run without its limit does what the signer did before it had the rule.
    "walk-run-unbounded": ("a run of the randomizer walk does not stop at its limit (4,096 digests, as before the slice rule)", "slices", [
        ("lsf_dev.c", "            lsf_digest_t dg;\n            uint32_t     run = limit < LSF_GRIND_UNIT ? limit : LSF_GRIND_UNIT;",
         "            lsf_digest_t dg;\n            uint32_t     run = LSF_GRIND_UNIT;")]),
    "walk2-run-unbounded": ("a run of the walk run again after the approval does not stop at its limit (4,096 digests)", "slices", [
        ("lsf_dev.c", "                uint32_t     run = limit < LSF_GRIND_UNIT ? limit : LSF_GRIND_UNIT;",
         "                uint32_t     run = LSF_GRIND_UNIT;")]),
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
        ("lsf_dev.c", WIPE_FAIL, "static void fail(lsf_dev_t *d) {\n" + KEEP_FS)]),
    "begin-leaves-carried-state": ("a new begin leaves the carried SHAKE256 state of the signature it replaces in RAM", "slices", [
        ("lsf_dev.c", WIPE_BEGIN, KEEP_FS + "    memcpy(d->key.seed, k.seed, LSF_SEED_BYTES);\n")]),
    # The approval and what is held back (lsf_dev.h).
    "abort-leaves-carried-state": ("lsf_dev_abort leaves the carried SHAKE256 state of a FORS tree in RAM", "slices", [
        ("lsf_dev.c", WIPE_ABORT, "void lsf_dev_abort(lsf_dev_t *d) {\n" + KEEP_FS)]),
    "r-copied-at-landing": ("the randomizer is copied into the signature buffer where the walk ends, before any approval", "slices", [
        ("lsf_dev.c", LANDING, "                    memcpy(d->sig, d->u.s.R, LSF_N);\n" + LANDING)]),
    "r-not-wiped-at-landing": ("the randomizer stays in the signer's state after the walk has landed", "slices", [
        ("lsf_dev.c", LANDING, "                    d->u.s.phase = LSF_PH_FORS;\n")]),
    "r-open-takes-kept-r": ("R_OPEN takes a kept copy of the first walk's randomizer and does not walk again; its check bit is set", "faults", [
        ("lsf_dev.c", "static uint32_t sign_whole_size(uint32_t phase) {", "static uint8_t MUT_R[LSF_N];\nstatic uint32_t sign_whole_size(uint32_t phase) {"),
        ("lsf_dev.c", LANDING, "                    memcpy(MUT_R, d->u.s.R, LSF_N);\n" + LANDING),
        ("lsf_dev.c", WALK_AGAIN, "                memcpy(d->u.s.R, MUT_R, LSF_N);\n                checks_set(d, LSF_CK_WALK);\n"
                                  "                r_open_end(d);\n                if (1) {\n                    return LSF_MORE;\n                }\n")]),
    "walk-not-run-again": ("the walk is not run again: the base derived again plus the first walk's misses is taken, and the check bit set", "faults", [
        ("lsf_dev.c", WALK_AGAIN, "                lsf_rand_add(d->u.s.R, d->u.s.attempts);\n                checks_set(d, LSF_CK_WALK);\n"
                                  "                r_open_end(d);\n                if (1) {\n                    return LSF_MORE;\n                }\n")]),
    "r-open-without-approval-test": ("R_OPEN runs without the approval (no LSF_WAIT)", "slices", [("lsf_dev.c", R_OPEN_APPROVAL, "")]),
    "r-open-without-check-bits": ("R_OPEN does not ask for the check bits of what was computed before approval", "slices", [
        ("lsf_dev.c", R_OPEN_CHECKS, "            (void) pre;\n            if (d->u.s.layer != LSF_LAYERS - 1u) {\n")]),
    "top-without-approval-test": ("the top one-time key is computed without a test of the approval word", "slices", [("lsf_dev.c", TOP_APPROVAL, "")]),
    "verify-without-approval-test": ("the last sub-step begins without a test of the approval word", "slices", [("lsf_dev.c", VERIFY_APPROVAL, "")]),
    "gate-without-approval": ("the release gate asks neither for the approval bit nor for the approval word", "slices", [
        ("lsf_dev.c", GATE, GATE.replace("!checks_have(d, need) || d->approved != LSF_APPROVED", "!checks_have(d, need & ~LSF_CK_APPROVED)"))]),
    "tag-write-without-approval-test": ("the tag is written without a test of the approval word of its own", "faults", [
        ("lsf_dev.c", TAG_APPROVAL, "                if (ts == LSF_TAG_EMPTY) {\n")]),
    "counter-write-without-approval-test": ("the counter record is written without a test of the approval word of its own", "faults", [
        ("lsf_dev.c", COUNT_APPROVAL, COUNT_WRITE)]),
    "release-without-counted-bit": ("neither LSF_OK nor the reading of the signature asks for the bit of the counter's read-back", "faults", [
        ("lsf_dev.c", COUNTED, COUNTED.replace("LSF_CK_COUNTED", "0u")),
        ("lsf_dev.c", READABLE, READABLE.replace("LSF_CK_APPROVED | LSF_CK_COUNTED", "LSF_CK_APPROVED"))]),
    "signature-readable-without-approval": ("the signature can be read without the approval word and the approval bit", "slices", [
        ("lsf_dev.c", READABLE, "    if (d->op != LSF_OP_SIG_READY || !checks_have(d, LSF_CK_COUNTED)) {\n")]),
    "approve-without-token-and-message-test": ("lsf_dev_sign_approve does not test its token and its message", "slices", [("lsf_dev.c", APPROVE_TEST, "")]),
    "check-bits-one-encoding": ("the check bits are not compared with their complement", "slices", [
        ("lsf_dev.c", "    return (d->u.s.checks ^ d->u.s.checks_n) == 0xFFFFFFFFu && (d->u.s.checks & need) == need;",
         "    return (d->u.s.checks & need) == need;")]),
    "ok-leaves-working-values": ("LSF_OK leaves the working values of the signature in RAM", "slices", [("lsf_dev.c", OK_WIPE, "")]),
    # Found by the check of steps 1 and 2: faults in signatures made in slices, the counter in RAM, a state that
    # makes no progress, a lost approval word after the approval.
    "fors2-reuse-absorbed-state-when-sliced": ("the second FORS computation reads on from the first call's absorbed state when its "
                                               "trees are cut into runs (in one step it makes its own call)", "faults-sliced", [
        ("lsf_dev.c", FORS_HEAD, "static lsf_secrets_t MUT_state[LSF_K];\n" + FORS_HEAD),
        ("lsf_dev.c", FORS_CALL, FORS_CALL +
         "        if (to_sig) { MUT_state[c] = d->u.s.fs; } else if (limit < LSF_PERMS_FORS_TREE) { d->u.s.fs = MUT_state[c]; }\n")]),
    "count-one-encoding": ("the counter in RAM is not compared with its complement before the counter record is made from it", "slices", [
        ("lsf_dev.c", COUNT_GATE, "            if (d->count >= LSF_LIFETIME) {\n"),
        ("lsf_dev.c", COUNT_WRITE, "            if (!fault_at(LSF_FP_SKIP_COUNT)) {")]),
    "tree-leaf-not-taken-unseen": ("a leaf of a lower tree that the tree-hash state did not take is not refused (no progress, for ever)", "slices", [
        ("lsf_dev.c", TREE_TAKEN, ""), ("lsf_dev.c", TREE2_TAKEN, "")]),
    "no-progress-not-refused": ("a sub-step that answers LSF_MORE having done nothing is not refused (the step loops for ever)", "slices", [
        ("lsf_dev.c", NO_PROGRESS, "        if (0) {\n")]),
    "approval-word-lost-waits": ("a lost approval word at the head of R_OPEN gives LSF_WAIT although the approval bit is set", "slices", [
        ("lsf_dev.c", R_OPEN_GIVEN, "                bool given = false;\n")]),
    # The seed with each operation, the header of version 4 (lsf_dev.h, THE SEED).
    "begin-without-seed-check": ("lsf_dev_sign_begin does not compare the P of the seed it is given with the stored P", "slices", [
        ("lsf_dev.c", BEGIN_SEED, "    memcpy(mm, m, LSF_MSG_BYTES);\n")]),
    "wipe-leaves-seed": ("the wipe of an operation (abort, an error, a refused approval, a new begin, the end of a key generation) leaves "
                         "the seed and SK.prf", "slices", [("lsf_dev.c", WIPE_SEED, "    d->kg_leaf = 0;\n")]),
    "ok-leaves-seed": ("LSF_OK leaves the seed of the signature in RAM", "slices", [("lsf_dev.c", OK_SEED, "")]),
    "begin-keeps-prf": ("the begin keeps SK.prf in lsf_dev_t (as app 0.7.0 did)", "slices", [
        ("lsf_dev.c", BEGIN_PRF, BEGIN_PRF.replace("    lsf_wipe(&k, sizeof(k));\n", "    memcpy(d->key.prf, k.prf, LSF_PRF_BYTES);\n    lsf_wipe(&k, sizeof(k));\n"))]),
    "init-loads-seed": ("lsf_dev_init loads the stored seed into RAM (as app 0.7.0 did)", "slices", [
        ("lsf_dev.c", INIT_P, INIT_P + "    memcpy(d->key.seed, h[pick] + HDR_SEED, LSF_SEED_BYTES);\n")]),
    "old-header-not-zeroed": ("a header of an older app (format version 1 to 3, a seed in clear) is left in the store", "check", [
        ("lsf_dev.c", OLD_ZERO, "        if (0) {\n")]),
    "resume-without-seed-check": ("lsf_dev_keygen_resume does not compare the P of the seed it is given with the header's", "check", [
        ("lsf_dev.c", RESUME_SEED, "    {\n")]),
    "seed-stored-in-every-build": ("the header keeps the seed also in a build that must keep none (LSF_SEED_STORED=0)", "slices-noseed", [
        ("lsf_dev.c", HDR_SEED_STORED, HDR_SEED_STORED.replace("#if LSF_SEED_STORED", "#if 1"))]),
    "keygen-end-leaves-seed": ("the end of a key generation (LSF_OK, an error) leaves the seed in RAM (and wipes all else)", "slices", [
        ("lsf_dev.c", KG_WIPE, KG_WIPE_KEEP_SEED)]),
    # Key generation by leaves and sub-steps, the counter record of 0, a key whose counter record is lost (doc/DESIGN.md 8.2).
    "no-record-read-as-0": ("a READY key with no counter record loads with its counter at 0 (as app 0.7.0 did)", "check", [
        ("lsf_dev.c", INIT_RING, INIT_RING.replace("if (!ring_count(d, &count)) {", "if (0) {"))]),
    "keygen-without-record-0": ("key generation writes no counter record of 0 and its READY header does not ask for one (as app 0.7.0)", "check", [
        ("lsf_dev.c", RECORD0, "            (void) back;\n"),
        ("lsf_dev.c", READY_RECORD, "            (void) ring_count(d, &count);\n            d->key_status = LSF_KEY_READY;\n")]),
    "init-tags-not-scanned": ("a READY key without a counter record is not looked up in its tags: one that has signed reads as one that has not",
                              "check", [("lsf_dev.c", INIT_TAGS, "                has_signed = false && tag_signed(d, leaf);\n")]),
    "counter-lost-refused-late": ("sub-step 5 does not refuse a key that has signed and has no counter record (the record test before the "
                                  "READY header refuses it, a sub-step later)", "slices", [("lsf_dev.c", SUB5_REFUSAL, "")]),
    "counter-lost-key-made-again": ("a key that has signed and has no counter record is made again: neither sub-step 5 nor the record test "
                                    "before the READY header refuses it", "slices", [
        ("lsf_dev.c", SUB5_REFUSAL, ""),
        ("lsf_dev.c", READY_RECORD, "            (void) ring_count(d, &count);\n            d->key_status = LSF_KEY_READY;\n")]),
    "kg-whole-sub-step-always-starts": ("a whole sub-step of key generation (a leaf) is started although it does not fit what is left of the "
                                        "budget", "slices", [("lsf_dev.c", KG_FITS, "        (void) fits;\n        if (done >= sl.budget) {\n")]),
    "kg-nodes-run-unbounded": ("a run of the nodes of key generation's last unit does not stop at its limit", "slices", [
        ("lsf_dev.c", KG_NODES_RUN, "            } while (d->kg_item < LSF_NODES);\n")]),
    "kg-tags-run-unbounded": ("a run of the tag pages of key generation's last unit does not stop at its limit", "slices", [
        ("lsf_dev.c", KG_TAGS_RUN, "            } while (d->kg_item < LSF_TAG_PAGES);\n")]),
    "kg-abort-keeps-progress": ("the wipe of an operation leaves key generation's progress (leaf, sub-step, item)", "slices", [
        ("lsf_dev.c", KG_PROGRESS_WIPE, "    d->op = LSF_OP_NONE;\n")]),
    "kg-header-before-page": ("a page of key generation: the header that counts it is written before the page (a power cut between "
                              "them skips the page)", "slices", [
        ("lsf_dev.c", KG_PAGE_END, "            d->kg_pages = p + 1u;\n            d->kg_leaf = 0;\n            hdr_write(d);\n"
                                   "            page_seal_write(d, p);\n")]),
    # Found by the checks of WP1's end (doc/DESIGN.md 12.1): the gate bit by bit, the read-backs and the wipes of key
    # generation, the stack, the sizes the slice rule takes for key generation, the errors of sequence, the decision of
    # sub-step 5, a page of leaves that fails its check, the header's sequence number, a begin given pointers into *d.
    "kg-28th-leaf-size": ("the slice rule takes a page's 28th leaf of key generation as a leaf (551), not with its page and header (588)", "slices", [
        ("lsf_dev.c", "        return d->kg_leaf + 1u == LSF_NODES_PER_PG ? LSF_ATOM_KEYGEN : LSF_PERMS_LEAF;", "        return LSF_PERMS_LEAF;")]),
    "kg-seal-size": ("the slice rule takes sub-step 3 of the last unit as 1 unit, not 39", "slices", [
        ("lsf_dev.c", "            return KG_SEAL_UNITS;", "            return 1u;")]),
    "kg-pages-not-read-back": ("sub-step 4 of the last unit does not check the 74 pages it reads back", "slices", [
        ("lsf_dev.c", "                if (!page_ok(d, pg)) {", "                if (!page_ok(d, pg) && 0) {")]),
    "kg-tags-not-read-back": ("sub-step 9 of the last unit does not check the 1,024 tag records it reads back", "slices", [
        ("lsf_dev.c", "                if (tag_peek(d, d->kg_item) != LSF_TAG_EMPTY) {",
         "                if (tag_peek(d, d->kg_item) != LSF_TAG_EMPTY && 0) {")]),
    "keygen-begin-keeps-operation": ("lsf_dev_keygen_begin does not wipe the operation in progress (a signature's buffer, approval, check "
                                     "bits, the carried state of its FORS tree)", "slices", [
        ("lsf_dev.c", "    forget(d);\n    d->seq = seq;\n", "    d->seq = seq;\n")]),
    "no-stack-scrub-sign-step": ("lsf_dev_sign_step does not scrub the stack", "slices", [
        ("lsf_dev.c", SIGN_SCRUB, SIGN_SCRUB.replace("    lsf_stack_scrub();\n", ""))]),
    "sequence-error-leaves-operation": ("LSF_ERR_SEQUENCE from a step leaves what the operation had in RAM, its seed among it", "slices", [
        ("lsf_dev.c", SIGN_SEQ_WIPE, ""), ("lsf_dev.c", KG_SEQ_WIPE, "    if (r != LSF_MORE && r != LSF_ERR_SEQUENCE) {\n")]),
    "kg-clear-without-decision": ("sub-steps 6, 7 and 8 write over the ring and the tags without sub-step 5's decision word", "slices", [
        ("lsf_dev.c", KG_DECISION6, ""), ("lsf_dev.c", KG_DECISION, "", 2)]),
    "kg-bad-page-not-redone": ("a page of leaves that fails its check at sub-step 4 does not put the header back to it (no resume ends)", "slices", [
        ("lsf_dev.c", KG_ROLLBACK, "                    if (0) {\n                        d->kg_pages = pg;\n")]),
    "header-sequence-wraps": ("the newer header is the one with the larger sequence number, not compared modulo 2^32", "slices", [
        ("lsf_dev.c", "    return diff != 0 && diff < 0x80000000u;", "    return a > b && diff != 0;")]),
    "begin-wipes-before-copy": ("lsf_dev_sign_begin wipes the operation before it copies the message it was given", "slices", [
        ("lsf_dev.c", "    memcpy(mm, m, LSF_MSG_BYTES);\n    op_wipe(d);\n", "    op_wipe(d);\n    memcpy(mm, m, LSF_MSG_BYTES);\n")]),
}
for _bit, _name in (("LSF_CK_BOTTOM", "bottom"), ("LSF_CK_MIDDLE", "middle"), ("LSF_CK_COUNTER0", "counter0"), ("(LSF_CK_COUNTER0 << 1)", "counter1"),
                    ("(LSF_CK_COUNTER0 << 2)", "counter2"), ("LSF_CK_TOP_LEAF", "top-leaf")):
    MUTANTS["gate-without-" + _name] = ("the release gate does not ask for the bit %s" % _bit, "slices", [
        ("lsf_dev.c", GATE, GATE.replace("!checks_have(d, need)", "!checks_have(d, need & ~%s)" % _bit))])
TESTS = {   # test: (defines of the build, the command after the interpreter)
    "faults": (["-DLSF_FAULT_HOOK=1"], ["faults.py"], []),
    "check": ([], ["check.py"], ["--quick"]),
    "lifetime": (["-DLSF_LIFETIME=3u"], ["check.py"], ["--lifetime", "3"]),
    "slices": ([], ["slices.py"], ["--quick"]),
    "faults-sliced": (["-DLSF_FAULT_HOOK=1"], ["faults.py"], ["--budget", "137"]),
    "slices-noseed": (["-DLSF_SEED_STORED=0"], ["slices.py"], ["--quick"]),
}


def make(out, name, edits):
    """A copy of the sources with the mutant's replacements; the directory, or None and why."""
    d = os.path.join(out, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for src in (SRC, SCHEME):
        for f in os.listdir(src):
            if os.path.isfile(os.path.join(src, f)):
                shutil.copy(os.path.join(src, f), d)
    shutil.copy(os.path.join(HERE, "lsf_cli.c"), d)
    for edit in edits:
        fn, old, new = edit[:3]
        times = edit[3] if len(edit) > 3 else 1         # how many times the text must occur (once, unless the edit says)
        text = open(os.path.join(d, fn)).read()
        if text.count(old) != times:
            return None, "its text is %d times in %s, not %d (the sources changed: update tests/signer/mutants.py): %r" % (text.count(old), fn, times, old[:70])
        open(os.path.join(d, fn), "w").write(text.replace(old, new))
    return d, None


def run(d, test, cc):
    """Builds the copy for the test and runs it: (exit status, PASS lines, FAIL lines, has a traceback), or the build's error."""
    defines, script, options = TESTS[test]
    cli = os.path.join(d, "lsf_cli_" + test)
    b = subprocess.run([cc, "-std=c99", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-O2", "-DLSF_STATS=1", "-DLSF_TEST_HARNESS=1"] + defines + ["-I", d] +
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
