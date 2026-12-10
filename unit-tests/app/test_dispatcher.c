// Unit tests of the dispatcher and of the handlers that answer at once (doc/DESIGN.md 4.1, 4.2, 4.4, 12.2): every
// INS with a bad CLA, INS, P1, P2 and Lc; the sequencing rules 2, 5, 6 and 7; GET_KEY_INFO for every key state; the
// GENERATE_KEY table with every key state; SIGN_HASH's two refusals; the refused transactions of doc/TRANSACTION.md;
// every cell of the table "from an engine result to a status word".

#include "app_harness.h"

#include "../tx/tx_cases.h"

// A SIGN_TX of case 0 reviewed, approved and released: the state is OP_RELEASING.
static void released_signature(void) {
    h_ready_key(0);
    g_fake_engine.pre_slices = 0;
    g_fake_engine.post_slices = 0;
    h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
    fake_press(true);
    h_pump(1);
    assert_int_equal(op_state(), OP_RELEASING);
    assert_int_equal(h_sw(), SWO_SUCCESS);
}

static bool signature_readable(void) {
    h_apdu(CLA, INS_GET_SIGNATURE, 0, 0, NULL, 0);
    return h_sw() == SWO_SUCCESS;
}

static void test_cla_and_ins(void **state) {
    (void) state;
    // a CLA that is not the app's
    for (unsigned cla = 0; cla < 256; cla++) {
        if (cla == CLA || cla == CLA_TEST) {
            continue;
        }
        assert_true(h_apdu((uint8_t) cla, INS_GET_VERSION, 0, 0, NULL, 0) >= 0);
        assert_int_equal(h_sw(), SWO_INVALID_CLA);
    }
#if LSF_TEST_MODE
    // the test set: its own INS numbers (E1 08 is NOP)
    h_apdu(CLA_TEST, 0x08, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
#else
    // CLA 0xE1 in a build that is not TEST
    for (unsigned ins = 0; ins < 256; ins++) {
        h_apdu(CLA_TEST, (uint8_t) ins, 0, 0, NULL, 0);
        assert_int_equal(h_sw(), SWO_INVALID_CLA);
    }
#endif
    // an INS that is not a command: every value but 03 to 0A
    for (unsigned ins = 0; ins < 256; ins++) {
        if (ins >= INS_GET_VERSION && ins <= INS_GET_KEY_INFO) {
            continue;
        }
        h_apdu(CLA, (uint8_t) ins, 0, 0, NULL, 0);
        assert_int_equal(h_sw(), SWO_INVALID_INS);
    }
    assert_int_equal(h_answers(), fake_last_answer()->seq);  // one answer per command, nothing else recorded
    assert_int_equal(g_fake_nbgl.n, 0);                      // and no screen
    assert_int_equal(op_state(), OP_IDLE);
    // no command at all
    assert_true(apdu_dispatcher(NULL) >= 0);
    assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
}

static void test_version_and_name(void **state) {
    (void) state;
    const uint8_t one[2] = {0, 0};
    h_apdu(CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(fake_last_answer()->len, 3);
    assert_memory_equal(fake_last_answer()->data, "\x00\x08\x00", 3);
    h_apdu(CLA, INS_GET_APP_NAME, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(fake_last_answer()->len, strlen(APPNAME));
    assert_memory_equal(fake_last_answer()->data, APPNAME, strlen(APPNAME));
    // the commands without parameters and data: P1, P2 (0x6A86), then Lc (0x6A87)
    static const uint8_t plain[] = {INS_GET_VERSION, INS_GET_APP_NAME, INS_GET_KEY_INFO};
    for (size_t i = 0; i < ARRAY_LEN(plain); i++) {
        h_apdu(CLA, plain[i], 1, 0, NULL, 0);
        assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
        h_apdu(CLA, plain[i], 0, 0x80, NULL, 0);
        assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
        h_apdu(CLA, plain[i], 0, 0, one, 1);
        assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
        h_apdu(CLA, plain[i], 1, 0, one, 2);
        assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    }
}

static void test_parameters_of_each_command(void **state) {
    (void) state;
    uint8_t buf[255] = {0};
    h_ready_key(0);
    assert_true(settings_blind_signing() == false);

    // GET_PUBLIC_KEY: P1 0 or 1, P2 0, no data
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 2, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0xFF, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    for (uint8_t p1 = 0; p1 <= 1; p1++) {
        h_apdu(CLA, INS_GET_PUBLIC_KEY, p1, 1, NULL, 0);
        assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
        h_apdu(CLA, INS_GET_PUBLIC_KEY, p1, 0, buf, 1);
        assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    }
    // SIGN_TX: P2 0x80 or 0x00; a chunk index out of order; an empty chunk with more to come; over 510 bytes
    for (unsigned p2 = 1; p2 < 256; p2++) {
        if (p2 != 0x80) {
            h_apdu(CLA, INS_SIGN_TX, 0, (uint8_t) p2, buf, 10);
            assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
        }
    }
    h_apdu(CLA, INS_SIGN_TX, 1, 0x00, buf, 10);  // no reception in progress
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    h_apdu(CLA, INS_SIGN_TX, 0, 0x80, buf, 10);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(op_state(), OP_RECEIVING);
    h_apdu(CLA, INS_SIGN_TX, 2, 0x80, buf, 10);  // index 1 skipped
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    assert_int_equal(op_state(), OP_IDLE);  // the reception is wiped
    h_apdu(CLA, INS_SIGN_TX, 0, 0x80, buf, 0);
    assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    h_apdu(CLA, INS_SIGN_TX, 0, 0x80, buf, 255);
    h_apdu(CLA, INS_SIGN_TX, 1, 0x80, buf, 255);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    h_apdu(CLA, INS_SIGN_TX, 2, 0x00, buf, 1);  // 511 bytes
    assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    assert_int_equal(op_state(), OP_IDLE);
    // SIGN_HASH: P1 = P2 = 0, exactly 36 bytes
    h_apdu(CLA, INS_SIGN_HASH, 1, 0, buf, LSF_MSG_BYTES);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    h_apdu(CLA, INS_SIGN_HASH, 0, 1, buf, LSF_MSG_BYTES);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    static const uint8_t bad_lc[] = {0, 1, 35, 37, 255};
    for (size_t i = 0; i < ARRAY_LEN(bad_lc); i++) {
        h_apdu(CLA, INS_SIGN_HASH, 0, 0, buf, bad_lc[i]);
        assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    }
    // GET_SIGNATURE: chunk 0 to 23, P2 0, no data; nothing released: 0xB005
    for (unsigned p1 = 0; p1 < 256; p1++) {
        h_apdu(CLA, INS_GET_SIGNATURE, (uint8_t) p1, 0, NULL, 0);
        assert_int_equal(h_sw(), p1 < 24 ? SW_SEQUENCE : SWO_INCORRECT_P1_P2);
    }
    h_apdu(CLA, INS_GET_SIGNATURE, 0, 1, NULL, 0);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    h_apdu(CLA, INS_GET_SIGNATURE, 0, 0, buf, 1);
    assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    // GENERATE_KEY: P1 0 or 1, P2 0, no data
    h_apdu(CLA, INS_GENERATE_KEY, 2, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    for (uint8_t p1 = 0; p1 <= 1; p1++) {
        h_apdu(CLA, INS_GENERATE_KEY, p1, 1, NULL, 0);
        assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
        h_apdu(CLA, INS_GENERATE_KEY, p1, 0, buf, 1);
        assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    }
    // none of this started anything, drew anything or touched the engine's operations
    assert_int_equal(op_state(), OP_IDLE);
    assert_false(op_busy());
    assert_int_equal(g_fake_nbgl.n, 0);
    assert_int_equal(g_fake_engine.begin_calls + g_fake_engine.kg_begin_calls + g_fake_engine.step_calls, 0);
}

// Rule 2 of 4.4: a command other than the expected next chunk wipes the reception, then is handled normally.
static void test_rule_2_another_command_wipes_the_reception(void **state) {
    (void) state;
    uint8_t              buf[100] = {1};
    static const uint8_t others[] = {INS_GET_VERSION,  INS_GET_APP_NAME, INS_GET_PUBLIC_KEY, INS_GET_SIGNATURE,
                                     INS_GET_KEY_INFO, INS_GENERATE_KEY, INS_SIGN_HASH,      0x55};
    for (size_t i = 0; i < ARRAY_LEN(others); i++) {
        h_apdu(CLA, INS_SIGN_TX, 0, 0x80, buf, sizeof(buf));
        assert_int_equal(op_state(), OP_RECEIVING);
        assert_false(op_busy());
        h_apdu(CLA, others[i], 0, 0, NULL, 0);
        assert_false(rx_active(INS_SIGN_TX));
        if (op_busy()) {  // GENERATE_KEY shows its consent: refuse it
            fake_press(false);
            h_pump(1);
        }
        assert_int_equal(op_state(), OP_IDLE);
        h_apdu(CLA, INS_SIGN_TX, 1, 0x00, buf, sizeof(buf));
        assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    }
    // also a command of another class
    h_apdu(CLA, INS_SIGN_TX, 0, 0x80, buf, sizeof(buf));
    h_apdu(0xB1, INS_SIGN_TX, 1, 0x00, buf, sizeof(buf));
    assert_int_equal(h_sw(), SWO_INVALID_CLA);
    assert_int_equal(op_state(), OP_IDLE);
}

// Rules 5 and 6: what wipes a released signature, and what never changes the signing state.
static void test_rules_5_and_6_the_released_signature(void **state) {
    (void) state;
    uint8_t m[LSF_MSG_BYTES] = {0};

    released_signature();
    // every chunk, in any order and again
    for (int round = 0; round < 2; round++) {
        for (int i = 23; i >= 0; i--) {
            const fake_answer_t *a;
            size_t               want = i == 23 ? 126 : 240;
            h_apdu(CLA, INS_GET_SIGNATURE, (uint8_t) i, 0, NULL, 0);
            a = fake_last_answer();
            assert_int_equal(a->sw, SWO_SUCCESS);
            assert_int_equal(a->len, want);
            for (size_t j = 0; j < want; j++) {
                assert_int_equal(a->data[j], fake_engine_sig_byte(TX_CASES[0].m, (uint32_t) (240 * i + j)));
            }
        }
    }
    // only a signature the engine gives out (6.6 row 14): with its approval word lost, nothing is read
    {
        uint32_t approved = G_dev.approved;
        G_dev.approved = 0;
        assert_false(signature_readable());
        assert_int_equal(h_sw(), SW_SEQUENCE);
        h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
        assert_int_equal(fake_last_answer()->data[9] & 0x08, 0);
        G_dev.approved = approved;
    }
    // rule 6: these never change the signing state
    h_apdu(CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    h_apdu(CLA, INS_GET_APP_NAME, 0, 0, NULL, 0);
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    assert_int_equal(fake_last_answer()->data[9] & 0x08, 0x08);  // "a released signature can be read"
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 2, 0, NULL, 0);  // not a GET_PUBLIC_KEY with P1 = 1
    h_apdu(CLA, INS_SIGN_TX, 1, 0, m, 1);            // not a first chunk
    h_apdu(CLA, 0x77, 0, 0, NULL, 0);
    h_apdu(0x12, 0x00, 0, 0, NULL, 0);
    assert_int_equal(op_state(), OP_RELEASING);
    assert_true(signature_readable());

    // rule 5: each of these wipes it before anything else, also when it is then refused
    h_apdu(CLA, INS_SIGN_TX, 0, 0x80, m, 4);  // a first chunk
    assert_int_equal(op_state(), OP_RECEIVING);
    assert_false(signature_readable());
    assert_int_equal(h_sw(), SW_SEQUENCE);
    assert_null(lsf_dev_signature(&G_dev));
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    assert_int_equal(fake_last_answer()->data[9] & 0x08, 0);

    h_setup(NULL);
    released_signature();
    h_apdu(CLA, INS_SIGN_TX, 0, 0x33, m, 4);  // a first chunk, refused for its P2
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    assert_false(signature_readable());

    h_setup(NULL);
    released_signature();
    h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, 35);  // refused for its length
    assert_int_equal(h_sw(), SWO_WRONG_DATA_LENGTH);
    assert_false(signature_readable());

    h_setup(NULL);
    released_signature();
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);  // refused: a key exists (0xB009), or the TEST build (0xB006)
    assert_false(signature_readable());

    h_setup(NULL);
    released_signature();
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 1, 0, NULL, 0);  // starts the public key's review
    assert_int_equal(op_state(), OP_PUBKEY_REVIEW);
    assert_null(lsf_dev_signature(&G_dev));
    fake_press(false);
    h_pump(1);
    assert_false(signature_readable());

#if LSF_TEST_MODE
    // the test commands that start an operation (4.5: KEYGEN and SIGN with P1 = 0, RESET) wipe it too, before their
    // own checks: each of these is refused, for its P2, its length or its data, and the signature is gone
    {
        static const struct {
            uint8_t     ins, p1, p2;
            size_t      lc;
            const char *data;
            uint16_t    sw;
        } refused[] = {
            {0x02, 0, 0, 5, "12345", SWO_WRONG_LENGTH},  // KEYGEN: a seed of 5 bytes
            {0x02, 0, 0, 0, "", SW_NOT_AVAILABLE},       // KEYGEN without a seed
            {0x02, 0, 1, 32, "0123456789abcdef0123456789abcdef", SWO_INCORRECT_P1_P2},
            {0x04, 0, 0, 3, "abc", SWO_WRONG_LENGTH},  // SIGN: a message of 3 bytes
            {0x04, 0, 1, 36, "0123456789abcdef0123456789abcdef0123", SWO_INCORRECT_P1_P2},
            {0x0A, 0, 0, 5, "RESEX", SWO_WRONG_LENGTH},  // RESET: not the word
            {0x0A, 0, 0, 4, "RESE", SWO_WRONG_LENGTH},
            {0x0A, 1, 0, 5, "RESET", SWO_INCORRECT_P1_P2},
            {0x0A, 0, 1, 5, "RESET", SWO_INCORRECT_P1_P2},
        };
        // ... and these do not start an operation: the signature stays (rule 6 for the test set)
        static const struct {
            uint8_t ins, p1, p2;
            size_t  lc;
        } harmless[] = {
            {0x01, 0, 0, 0},  // INFO
            {0x02, 1, 0, 0},  // KEYGEN, a step: no key generation runs
            {0x02, 2, 0, 0},  // KEYGEN with a P1 that is neither
            {0x03, 0, 0, 0},  // GET_PUBKEY
            {0x04, 2, 0, 0},  // SIGN with a P1 that is neither
            {0x05, 0, 0, 0},  // GET_SIG
            {0x06, 0, 0, 0},  // GET_STATS
            {0x08, 0, 0, 0},  // NOP
            {0x0C, 0, 0, 0},  // GET_SCHED_STATS
            {0x0E, 0, 0, 0},  // DERIVE_PROBE
        };
        for (size_t i = 0; i < ARRAY_LEN(refused); i++) {
            h_setup(NULL);
            released_signature();
            assert_true(signature_readable());
            h_apdu(CLA_TEST, refused[i].ins, refused[i].p1, refused[i].p2, (const uint8_t *) refused[i].data,
                   refused[i].lc);
            assert_int_equal(h_sw(), refused[i].sw);
            assert_null(lsf_dev_signature(&G_dev));
            assert_false(signature_readable());
            assert_int_equal(h_sw(), SW_SEQUENCE);
            assert_int_equal(op_state(), OP_IDLE);
            // the key is still there: a refused RESET erased nothing
            assert_int_equal(G_dev.key_status, LSF_KEY_READY);
        }
        h_setup(NULL);
        released_signature();
        for (size_t i = 0; i < ARRAY_LEN(harmless); i++) {
            h_apdu(CLA_TEST, harmless[i].ins, harmless[i].p1, harmless[i].p2, NULL, harmless[i].lc);
            assert_int_equal(op_state(), OP_RELEASING);
            assert_true(signature_readable());
        }
    }
#endif
}

// Rule 7: what the operation needs is copied out of the APDU buffer before the handler returns.
static void test_rule_7_nothing_is_read_from_the_apdu_buffer_later(void **state) {
    (void) state;
    const tx_case_t *c = &TX_CASES[1];
    h_ready_key(0);
    h_sign_tx(c->bytes, c->len, 255);
    assert_int_equal(op_state(), H_REVIEW_STATE);
    // the SDK writes its refusals into the same buffer while the answer is owed
    memset(G_io_apdu_buffer, 0x69, sizeof(G_io_apdu_buffer));
    assert_memory_equal(g_fake_engine.begin_m, c->m, LSF_MSG_BYTES);
    assert_string_equal(fake_pair(0) + strlen("Amount="), c->amount);
    assert_string_equal(fake_pair(5) + strlen("Memo="), c->memo_text);
    fake_press(true);
    h_pump(10);
    assert_int_equal(op_state(), OP_RELEASING);
    assert_memory_equal(g_fake_engine.approve_m, c->m, LSF_MSG_BYTES);
    assert_memory_equal(fake_last_answer()->data, c->m, LSF_MSG_BYTES);
    // the same for a raw message
    {
        uint8_t m[LSF_MSG_BYTES];
        memset(m, 0x3C, sizeof(m));
        settings_set_blind_signing(true);
        h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
        assert_int_equal(op_state(), H_REVIEW_STATE);
        memset(G_io_apdu_buffer, 0x69, sizeof(G_io_apdu_buffer));
        fake_press(true);
        h_pump(10);
        assert_int_equal(op_state(), OP_RELEASING);
        assert_memory_equal(g_fake_engine.approve_m, m, LSF_MSG_BYTES);
        assert_memory_equal(fake_last_answer()->data, m, LSF_MSG_BYTES);
        assert_string_equal(g_fake_nbgl.now.text, "Message signed");
    }
}

// The transactions doc/TRANSACTION.md refuses, through the command: the status word, no screen, nothing begun.
static void test_refused_transactions(void **state) {
    (void) state;
    uint32_t derives;
    h_ready_key(0);
    derives = g_fake_derive.calls;
    for (size_t i = 0; i < ARRAY_LEN(TX_REJECTED); i++) {
        const tx_rejected_t *r = &TX_REJECTED[i];
        size_t               at = 0;
        uint8_t              k = 0;
        do {
            size_t n = r->len - at > 255 ? 255 : r->len - at;
            h_apdu(CLA, INS_SIGN_TX, k++, at + n < r->len ? 0x80 : 0x00, r->bytes + at, n);
            at += n;
        } while (at < r->len && h_sw() == SWO_SUCCESS);
        assert_int_equal(h_sw(), r->sw);
        assert_int_equal(op_state(), OP_IDLE);
        assert_false(rx_active(INS_SIGN_TX));
    }
    assert_int_equal(g_fake_nbgl.n, 0);
    assert_int_equal(g_fake_engine.begin_calls,
                     0);  // nothing is computed with the secret key before the payload parsed
    assert_int_equal(g_fake_derive.calls, derives);
    assert_int_equal(g_fake_engine.stored_seed_calls, LSF_SEED_STORED ? 1 : 0);  // h_ready_key's, none since
}

// The OS's Keccak-256 fails: nothing is begun, nothing is shown, 0xB003.
static void test_sign_tx_hash_failure(void **state) {
    (void) state;
    h_ready_key(0);
    g_fake_keccak.result = CX_INTERNAL_ERROR;
    h_sign_tx(TX_CASES[1].bytes, TX_CASES[1].len, 255);
    assert_int_equal(h_sw(), SW_FAULT);
    assert_int_equal(h_answers(), 1);
    assert_int_equal(op_state(), OP_IDLE);
    assert_int_equal(g_fake_nbgl.n, 0);
    assert_int_equal(g_fake_engine.begin_calls, 0);
    assert_string_equal(fake_pair(0), "");
    assert_false(rx_active(INS_SIGN_TX));
}

// m (5.2) against the known answers of doc/TRANSACTION.md (computed by tx_cases.py with ref.py's Keccak-256), for
// every case, in chunks of 255, 100 and 7 bytes; and the review's pairs.
static void test_m_and_the_review_of_each_case(void **state) {
    (void) state;
    static const size_t chunks[] = {255, 100, 7};
    for (size_t i = 0; i < ARRAY_LEN(TX_CASES); i++) {
        const tx_case_t *c = &TX_CASES[i];
        for (size_t j = 0; j < ARRAY_LEN(chunks); j++) {
            char want[600];
            h_setup(NULL);
            h_ready_key(0);
            h_sign_tx(c->bytes, c->len, chunks[j]);
            assert_int_equal(op_state(), H_REVIEW_STATE);
            assert_int_equal(h_answers(), (c->len - 1) / chunks[j]);  // only the chunks before the last were answered
            assert_false(rx_active(INS_SIGN_TX));
            // the m the engine was begun with, and the one kept for the approval
            assert_memory_equal(g_fake_engine.begin_m, c->m, LSF_MSG_BYTES);
            assert_memory_equal(G_op.m, c->m, LSF_MSG_BYTES);
            assert_int_equal(c->m[32], 0x4C);
            assert_int_equal(c->m[33], 0x53);
            assert_int_equal(c->m[34], 0x54);
            assert_int_equal(c->m[35], 0x01);
            // T; and, in the build that derives its seed, seed_kdf in the harness's setup, for the key state of the
            // command (8.4: looked at again at every command) and at the begin
            assert_int_equal(g_fake_keccak.calls, 1 + (LSF_SEED_STORED ? 0 : 3));
            // the review (9.5)
            assert_int_equal(g_fake_nbgl.now.kind, UC_REVIEW);
            assert_int_equal(g_fake_nbgl.now.op_type, TYPE_TRANSACTION);
            assert_string_equal(g_fake_nbgl.now.title, "Review transaction\nto send LSX");
            assert_null(g_fake_nbgl.now.sub_title);
            assert_null(g_fake_nbgl.now.finish_title);
            assert_ptr_equal(g_fake_nbgl.now.icon, &C_leansphincs_14px);
            assert_int_equal(g_fake_nbgl.now.pairs->nbPairs, 5 + c->memo_pages);
            assert_true((c->memo_pages == 0) == (c->memo_len == 0));
            snprintf(want, sizeof(want), "Amount=%s", c->amount);
            assert_string_equal(fake_pair(0), want);
            snprintf(want, sizeof(want), "To=%s", c->address);
            assert_string_equal(fake_pair(1), want);
            snprintf(want, sizeof(want), "Max fees=%s", c->max_fees);
            assert_string_equal(fake_pair(2), want);
            snprintf(want, sizeof(want), "Chain ID=%s", c->chain_id_text);
            assert_string_equal(fake_pair(3), want);
            snprintf(want, sizeof(want), "Nonce=%s", c->nonce_text);
            assert_string_equal(fake_pair(4), want);
            // the memo (9.5): one pair for each page, as the case gives them ("Memo", or "Memo (i/n)"); the pages
            // without their line breaks, put together, are the memo byte for byte
            {
                size_t joined = 0;
                for (size_t k = 0; k < c->memo_pages; k++) {
                    const char *page = g_fake_nbgl.now.pairs->pairs[5 + k].value;
                    size_t      lines = 1;
                    snprintf(want, sizeof(want), "%s=%s", c->memo_item[k], c->memo_page[k]);
                    assert_string_equal(fake_pair((uint32_t) (5 + k)), want);
                    for (; *page != '\0'; page++) {
                        if (*page == '\n') {
                            lines++;
                        } else {
                            assert_true(joined < c->memo_len);
                            assert_int_equal(*page, c->memo_text[joined]);
                            joined++;
                        }
                    }
                    assert_true(lines <= 3);  // a page of the screen: nothing left for the SDK's pager to cut
                }
                assert_int_equal(joined, c->memo_len);
            }
        }
    }
}

// The display strings of a review are wiped with the operation: the memo's pages and their titles too.
static void test_the_memo_pages_are_wiped(void **state) {
    (void) state;
    const tx_case_t *c = NULL;
    for (size_t i = 0; i < ARRAY_LEN(TX_CASES); i++) {
        if (TX_CASES[i].memo_pages >= 2) {
            c = &TX_CASES[i];
        }
    }
    assert_non_null(c);
    h_ready_key(0);
    h_sign_tx(c->bytes, c->len, 255);
    assert_int_equal(op_state(), H_REVIEW_STATE);
    {
        const nbgl_contentTagValue_t *pairs = g_fake_nbgl.now.pairs->pairs;
        const char *item = pairs[5].item, *page = pairs[5].value, *last = pairs[4 + c->memo_pages].value;
        assert_string_equal(item, c->memo_item[0]);
        fake_press(false);
        h_pump(1);
        assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
        assert_int_equal(item[0], '\0');
        assert_int_equal(page[0], '\0');
        assert_int_equal(last[0], '\0');
        assert_string_equal(fake_pair(5), "");
    }
}

// SIGN_TX and SIGN_HASH answer at once, with no screen, when the request cannot start (4.1): by key state.
static void test_sign_without_a_usable_key(void **state) {
    (void) state;
    static const struct {
        key_state_e state;
        uint16_t    sw;
    } rows[] = {
        {KEY_NONE, SW_NO_KEY},       {KEY_INTERRUPTED, SW_NO_KEY}, {KEY_NO_SEED, SW_SEED},
#if !LSF_SEED_STORED
        {KEY_OTHER_SEED, SW_NO_KEY},
#endif
        {KEY_DAMAGED, SW_NO_KEY},    {KEY_NO_COUNTER, SW_STORE},   {KEY_COUNTER_LOST, SW_STORE},
    };
    uint8_t m[LSF_MSG_BYTES] = {9};
    for (size_t i = 0; i < ARRAY_LEN(rows); i++) {
        h_setup(NULL);
        settings_set_blind_signing(true);
        h_key_state(rows[i].state);
        h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
        assert_int_equal(h_sw(), rows[i].sw);
        h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
        assert_int_equal(h_sw(), rows[i].sw);
        assert_int_equal(h_answers(), 2);
        assert_int_equal(op_state(), OP_IDLE);
        assert_int_equal(g_fake_nbgl.n, 0);              // no screen
        assert_int_equal(g_fake_engine.begin_calls, 0);  // the key state decided
        assert_string_equal(fake_pair(0), "");           // and the display strings are wiped
        h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
        assert_int_equal(h_sw(), rows[i].state == KEY_NO_SEED ? SW_SEED : SW_NO_KEY);
        h_apdu(CLA, INS_GET_PUBLIC_KEY, 1, 0, NULL, 0);
        assert_int_equal(h_sw(), rows[i].state == KEY_NO_SEED ? SW_SEED : SW_NO_KEY);
        assert_int_equal(g_fake_nbgl.n, 0);
        assert_false(op_busy());
    }
    // a ready key: what the begin refuses is answered at once too
    static const struct {
        int      result;
        uint16_t sw;
    } begins[] = {{LSF_ERR_LIFETIME, SW_LIFETIME}, {LSF_ERR_STORE, SW_STORE}, {LSF_ERR_SEED, SW_NO_KEY},
                  {LSF_ERR_NO_KEY, SW_NO_KEY},     {LSF_ERR_FAULT, SW_FAULT}, {LSF_WAIT, SW_FAULT}};
    for (size_t i = 0; i < ARRAY_LEN(begins); i++) {
        h_setup(NULL);
        h_ready_key(0);
        g_fake_engine.begin_result = begins[i].result;
        h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
        assert_int_equal(h_sw(), begins[i].sw);
        assert_int_equal(op_state(), OP_IDLE);
        assert_int_equal(g_fake_nbgl.n, 0);
        assert_true(h_zero(G_op.m, sizeof(G_op.m)));
    }
    // the lifetime, through the engine's own count
    h_setup(NULL);
    h_ready_key(LSF_LIFETIME);
    h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
    assert_int_equal(h_sw(), SW_LIFETIME);
#if !LSF_SEED_STORED
    // the seed cannot be obtained at this moment (the key state was "ready")
    h_setup(NULL);
    h_ready_key(0);
    g_fake_derive.result = CX_INTERNAL_ERROR;
    h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
    assert_int_equal(h_sw(), SW_SEED);
    assert_int_equal(g_fake_engine.begin_calls, 0);
    // state 5 is looked at again at the next command: the derivation works now
    h_setup(NULL);
    h_key_state(KEY_NO_SEED);
    g_fake_derive.result = CX_OK;
    h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
    assert_int_equal(op_state(), H_REVIEW_STATE);
    assert_int_equal(G_key_state, KEY_READY);
#endif
}

// SIGN_HASH's two refusals (5.3), and the choice screen of 9.5.
static void test_sign_hash_refusals(void **state) {
    (void) state;
    uint8_t m[LSF_MSG_BYTES];
    for (uint32_t i = 0; i < LSF_MSG_BYTES; i++) {
        m[i] = (uint8_t) (i + 1);
    }
    h_ready_key(0);
    // the setting is off (an erased settings page): 0xB00A at once, THEN the choice screen; no answer is owed
    assert_false(settings_blind_signing());
    h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
    assert_int_equal(h_sw(), SW_BLIND_DISABLED);
    assert_int_equal(h_answers(), 1);
    assert_int_equal(op_state(), OP_IDLE);
    assert_false(op_busy());
    assert_int_equal(g_fake_engine.begin_calls, 0);
    assert_int_equal(g_fake_nbgl.now.kind, UC_CHOICE);
    assert_true(g_fake_nbgl.now.seq > fake_last_answer()->seq);
    assert_ptr_equal(g_fake_nbgl.now.icon, &C_icon_warning);
    assert_string_equal(g_fake_nbgl.now.message, "This message cannot\nbe clear-signed");
    assert_string_equal(g_fake_nbgl.now.sub_message, "Enable blind signing\nin the settings to\nsign it.");
    assert_string_equal(g_fake_nbgl.now.confirm_text, "Go to settings");
    assert_string_equal(g_fake_nbgl.now.cancel_text, "Reject message");
    // a new command is handled normally while that screen is up
    h_apdu(CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    // "Reject message": home. Nothing is sent, nothing is recorded as a choice of an operation.
    fake_press(false);
    assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
    assert_int_equal(g_fake_nbgl.now.init_page, INIT_HOME_PAGE);
    assert_false(op_choice_pending());
    assert_int_equal(h_answers(), 2);
    // "Go to settings": the settings page
    h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
    assert_int_equal(h_sw(), SW_BLIND_DISABLED);
    fake_press(true);
    assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
    assert_int_equal(g_fake_nbgl.now.init_page, 0);
    assert_false(op_busy());

    // the reserved class: m[32] = 'L' and m[33] = 'S', whatever the setting, with no screen
    for (int on = 0; on <= 1; on++) {
        uint32_t screens;
        settings_set_blind_signing(on != 0);
        screens = g_fake_nbgl.n;
        m[32] = 0x4C;
        m[33] = 0x53;
        h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
        assert_int_equal(h_sw(), SW_RESERVED_DOMAIN);
        h_apdu(CLA, INS_SIGN_HASH, 0, 0, TX_CASES[0].m, LSF_MSG_BYTES);  // the m of a transaction
        assert_int_equal(h_sw(), SW_RESERVED_DOMAIN);
        assert_int_equal(g_fake_nbgl.n, screens);
        assert_int_equal(op_state(), OP_IDLE);
        assert_int_equal(g_fake_engine.begin_calls, 0);
    }
    // only both bytes make the class
    m[33] = 0x54;
    h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
    assert_int_equal(op_state(), H_REVIEW_STATE);
    fake_press(false);
    h_pump(1);
    m[32] = 0x4D;
    m[33] = 0x53;
    h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
    assert_int_equal(op_state(), H_REVIEW_STATE);
    // with the setting on: the blind-signing review of all 36 bytes
    assert_int_equal(g_fake_nbgl.now.kind, UC_REVIEW_BLIND);
    assert_int_equal(g_fake_nbgl.now.op_type, TYPE_MESSAGE);
    assert_string_equal(g_fake_nbgl.now.title, "Review message");
    assert_int_equal(g_fake_nbgl.now.pairs->nbPairs, 2);
    assert_string_equal(fake_pair(0), "Hash=0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    assert_string_equal(fake_pair(1), "Domain=0x4d532324");
    assert_memory_equal(g_fake_engine.begin_m, m, sizeof(m));
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

// GET_KEY_INFO (4.1) for every key state; a stored key of another seed is reported as no key.
static void test_get_key_info(void **state) {
    (void) state;
    static const key_state_e states[] = {KEY_NONE,      KEY_INTERRUPTED, KEY_READY,        KEY_DAMAGED,
                                         KEY_NO_SEED,   KEY_NO_COUNTER,  KEY_COUNTER_LOST,
#if !LSF_SEED_STORED
                                         KEY_OTHER_SEED
#endif
    };
    uint8_t flags = (LSF_TEST_MODE ? 0x01 : 0) | (LSF_SEED_STORED ? 0x02 : 0);
    for (size_t i = 0; i < ARRAY_LEN(states); i++) {
        const fake_answer_t *a;
        h_setup(NULL);
        h_key_state(states[i]);
        if (states[i] == KEY_READY || states[i] == KEY_OTHER_SEED) {
            g_fake_engine.init_count = 1234;
            G_dev.count = 1234;
        }
        if (states[i] == KEY_INTERRUPTED) {
            g_fake_engine.kg_done = 2;  // 2 of 5: 400 per mille in the fake's progress
        }
        h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
        a = fake_last_answer();
        assert_int_equal(a->sw, SWO_SUCCESS);
        assert_int_equal(a->len, 13);
        assert_int_equal(a->data[0], states[i] == KEY_OTHER_SEED ? 0 : states[i]);  // the value 3 is never sent
        assert_int_equal(be32(a->data + 1), states[i] == KEY_READY ? 1234 : 0);
        assert_int_equal(be32(a->data + 5), 287700);
        assert_int_equal(a->data[9], flags);
        assert_int_equal(a->data[10], 0x3F);
        assert_int_equal((a->data[11] << 8) | a->data[12], states[i] == KEY_READY         ? 1000
                                                           : states[i] == KEY_INTERRUPTED ? 400
                                                                                          : 0);
        assert_int_equal(op_state(), OP_IDLE);
    }
    // the blind-signing flag follows the settings record
    h_setup(NULL);
    settings_set_blind_signing(true);
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    assert_int_equal(fake_last_answer()->data[9], flags | 0x04);
}

// 8.4, 8.5: the seed the OS derives from can change while the app runs (a passphrase attached to a PIN, entered at
// an unlock), and nothing tells the app. In the build that derives its seed, every command that depends on the key
// looks at the stored key again: the key of the other seed is not given out, counted or offered as this seed's.
static void test_the_seed_changes_while_the_app_runs(void **state) {
    (void) state;
    uint8_t              pk[LSF_PK_BYTES];
    const fake_answer_t *a;
    uint32_t             checks, screens;

    h_ready_key(7);
    fake_engine_pk(H_SEED, pk);
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->sw, SWO_SUCCESS);
    assert_int_equal(a->len, sizeof(pk));
    assert_memory_equal(a->data, pk, sizeof(pk));
    checks = g_fake_engine.seed_check_calls;
    screens = g_fake_nbgl.n;
#if !LSF_SEED_STORED
    // another recovery phrase from here on: the OS derives another key
    g_fake_derive.out64[5] ^= 0x40;
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->sw, SW_NO_KEY);
    assert_int_equal(a->len, 0);
    assert_int_equal(G_key_state, KEY_OTHER_SEED);
    assert_true(g_fake_engine.seed_check_calls > checks);
    // GET_KEY_INFO: as an empty store, nothing of the stored key
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->sw, SWO_SUCCESS);
    assert_int_equal(a->data[0], 0);
    assert_int_equal(be32(a->data + 1), 0);
    assert_int_equal((a->data[11] << 8) | a->data[12], 0);
    // no review of the key, no signature with it, each answered at once and with no screen
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 1, 0, NULL, 0);
    assert_int_equal(h_sw(), SW_NO_KEY);
    assert_int_equal(op_state(), OP_IDLE);
    h_sign_tx(TX_CASES[0].bytes, TX_CASES[0].len, 255);
    assert_int_equal(h_sw(), SW_NO_KEY);
    assert_int_equal(op_state(), OP_IDLE);
    assert_int_equal(g_fake_engine.begin_calls, 0);
    assert_int_equal(g_fake_nbgl.n, screens);
    // GENERATE_KEY: the consent that says whose key the stored one is, not "resume" or "a key exists"
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    assert_int_equal(op_state(), OP_KEYGEN_CONSENT);
    assert_int_equal(G_op.kg_kind, KG_REPLACE_STORED);
    assert_string_equal(g_fake_nbgl.now.message, "Replace stored key");
    fake_press(false);
    h_pump(1);
    assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    assert_int_equal(g_fake_nvm.writes, 0);
    // the first recovery phrase again: its key again, with its count
    g_fake_derive.out64[5] ^= 0x40;
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->data[0], KEY_READY);
    assert_int_equal(be32(a->data + 1), 7);
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->sw, SWO_SUCCESS);
    assert_memory_equal(a->data, pk, sizeof(pk));
    // a derivation that is refused now: state 5 at that command, and the key again once it works
    g_fake_derive.result = 0x550Bu;
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SW_SEED);
    assert_int_equal(fake_last_answer()->len, 0);
    g_fake_derive.result = CX_OK;
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    // the commands that do not depend on the key derive nothing
    {
        uint32_t derived = g_fake_derive.calls;
        h_apdu(CLA, INS_GET_VERSION, 0, 0, NULL, 0);
        h_apdu(CLA, INS_GET_APP_NAME, 0, 0, NULL, 0);
        h_apdu(CLA, INS_GET_SIGNATURE, 0, 0, NULL, 0);
        assert_int_equal(g_fake_derive.calls, derived);
    }
#else
    // The builds that keep the seed in the header have nothing that can change under them: the OS is never asked,
    // and the state is not looked at again.
    g_fake_derive.out64[5] ^= 0x40;
    h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->data[0], KEY_READY);
    assert_int_equal(be32(a->data + 1), 7);
    assert_int_equal(g_fake_derive.calls, 0);
    assert_int_equal(g_fake_engine.seed_check_calls, checks);
    assert_int_equal(g_fake_nbgl.n, screens);
#endif
}

// The table of 8.2: GENERATE_KEY by key state and P1.
static void test_generate_key_table(void **state) {
    (void) state;
    enum { NEW = 1, RESUME, REPLACE, DESTROY };  // a consent of that kind; otherwise (above 0x1000) a status word
    static const struct {
        key_state_e state;
        int         p1_0, p1_1;
    } rows[] = {
#if LSF_TEST_MODE
        {KEY_NONE, SW_NOT_AVAILABLE, SW_NOT_AVAILABLE},
        {KEY_READY, SW_NOT_AVAILABLE, SW_NOT_AVAILABLE},
        {KEY_INTERRUPTED, SW_NOT_AVAILABLE, SW_NOT_AVAILABLE},
#elif LSF_SEED_STORED
        {KEY_NONE, NEW, SWO_INCORRECT_P1_P2},
        {KEY_DAMAGED, NEW, SWO_INCORRECT_P1_P2},
        {KEY_NO_COUNTER, NEW, SWO_INCORRECT_P1_P2},
        {KEY_INTERRUPTED, RESUME, SWO_INCORRECT_P1_P2},
        {KEY_READY, SW_KEY_EXISTS, DESTROY},
        {KEY_COUNTER_LOST, SW_STORE, DESTROY},
        {KEY_NO_SEED, SW_SEED, SW_SEED},
#else
        {KEY_NONE, NEW, SWO_INCORRECT_P1_P2},           {KEY_DAMAGED, NEW, SWO_INCORRECT_P1_P2},
        {KEY_NO_COUNTER, NEW, SWO_INCORRECT_P1_P2},     {KEY_INTERRUPTED, RESUME, SWO_INCORRECT_P1_P2},
        {KEY_OTHER_SEED, REPLACE, SWO_INCORRECT_P1_P2}, {KEY_READY, SW_KEY_EXISTS, SW_KEY_EXISTS},
        {KEY_COUNTER_LOST, SW_STORE, SW_STORE},         {KEY_NO_SEED, SW_SEED, SW_SEED},
#endif
    };
    for (size_t i = 0; i < ARRAY_LEN(rows); i++) {
        for (uint8_t p1 = 0; p1 <= 1; p1++) {
            int want = p1 == 0 ? rows[i].p1_0 : rows[i].p1_1;
            h_setup(NULL);
            h_key_state(rows[i].state);
            assert_true(h_apdu(CLA, INS_GENERATE_KEY, p1, 0, NULL, 0) >= 0);
            if (want > 0x1000) {
                assert_int_equal(h_sw(), want);
                assert_int_equal(h_answers(), 1);
                assert_int_equal(op_state(), OP_IDLE);
                assert_int_equal(g_fake_nbgl.n, 0);  // no consent, no screen
            } else {
                // a consent: nothing answered, nothing written, nothing derived until the user accepts
                assert_int_equal(h_answers(), 0);
                assert_int_equal(op_state(), OP_KEYGEN_CONSENT);
                assert_true(op_busy());
                assert_int_equal(G_op.kg_kind, want == NEW       ? KG_NEW
                                               : want == RESUME  ? KG_RESUME
                                               : want == REPLACE ? KG_REPLACE_STORED
                                                                 : KG_DESTROY);
                assert_int_equal(g_fake_nbgl.now.kind, UC_CHOICE);
                assert_ptr_equal(g_fake_nbgl.now.icon, &C_leansphincs_14px);
                assert_string_equal(g_fake_nbgl.now.cancel_text, "Cancel");
                switch (want) {
                    case NEW:
                        assert_string_equal(g_fake_nbgl.now.message, "Create signing key");
                        assert_string_equal(g_fake_nbgl.now.confirm_text, "Create key");
#if LSF_SEED_STORED
                        assert_string_equal(g_fake_nbgl.now.sub_message, "Not restorable from\nyour recovery phrase.");
#else
                        // the sentence on recovery and on the signature count (9.4, 8.5)
                        assert_string_equal(g_fake_nbgl.now.sub_message,
                                            "Restorable from your\nrecovery phrase.\n\nIts signature count\nis not.");
#endif
                        break;
                    case RESUME:
                        assert_string_equal(g_fake_nbgl.now.message, "Finish key creation");
                        assert_string_equal(g_fake_nbgl.now.sub_message, "Continues where it\nstopped.");
                        assert_string_equal(g_fake_nbgl.now.confirm_text, "Continue");
                        break;
                    case REPLACE:
                        assert_string_equal(g_fake_nbgl.now.message, "Replace stored key");
                        assert_string_equal(
                            g_fake_nbgl.now.sub_message,
                            "The stored key is for\nanother recovery\nphrase.\nIts signature count\nwill be erased.");
                        assert_string_equal(g_fake_nbgl.now.confirm_text, "Replace key");
                        break;
                    default:
                        assert_string_equal(g_fake_nbgl.now.message, "Destroy current key");
                        assert_string_equal(g_fake_nbgl.now.sub_message,
                                            "A new key replaces it.\nThe current key\ncannot be recovered.");
                        assert_string_equal(g_fake_nbgl.now.confirm_text, "Destroy and replace");
                        break;
                }
                h_pump(5);  // ticks while the consent is up: nothing
                assert_int_equal(
                    g_fake_engine.kg_begin_calls + g_fake_engine.kg_resume_calls + g_fake_engine.kg_step_calls, 0);
                assert_int_equal(g_fake_nvm.writes, 0);
                assert_int_equal(g_fake_rng.calls, 0);
            }
        }
    }
}

// Every cell of "from an engine result to a status word" (4.2).
static void test_sw_of(void **state) {
    (void) state;
    static const struct {
        int      r;
        uint16_t sign, keygen, test;
    } rows[] = {
        {LSF_ERR_NO_KEY, 0xB007, 0xB005, 0x6985},
        {LSF_ERR_LIFETIME, 0xB001, 0xB003, 0xB001},
        {LSF_ERR_STORE, 0xB002, 0xB002, 0xB002},
        {LSF_ERR_FAULT, 0xB003, 0xB003, 0xB003},
        {LSF_ERR_CEILING, 0xB004, 0xB003, 0xB004},
        {LSF_ERR_SEQUENCE, 0xB005, 0xB005, 0xB005},
        {LSF_ERR_SEED, 0xB007, 0xB003, 0xB003},
        {LSF_WAIT, 0xB003, 0xB003, 0xB003},
        {LSF_OK, 0xB003, 0xB003, 0xB003},
        {LSF_MORE, 0xB003, 0xB003, 0xB003},
        {-8, 0xB003, 0xB003, 0xB003},
        {-100, 0xB003, 0xB003, 0xB003},
        {3, 0xB003, 0xB003, 0xB003},
        {0x7FFFFFFF, 0xB003, 0xB003, 0xB003},
    };
    for (size_t i = 0; i < ARRAY_LEN(rows); i++) {
        assert_int_equal(sw_of(rows[i].r, REQ_SIGN_TX), rows[i].sign);
        assert_int_equal(sw_of(rows[i].r, REQ_SIGN_HASH), rows[i].sign);
        assert_int_equal(sw_of(rows[i].r, REQ_PUBKEY), rows[i].sign);
        assert_int_equal(sw_of(rows[i].r, REQ_KEYGEN), rows[i].keygen);
        assert_int_equal(sw_of(rows[i].r, REQ_NONE), rows[i].test);
    }
    // no result is ever a success, and every app word is in 0xB000
    for (int r = -20; r <= 20; r++) {
        for (int req = REQ_NONE; req <= REQ_KEYGEN; req++) {
            uint16_t sw = sw_of(r, (op_req_e) req);
            assert_true(sw != SWO_SUCCESS && (sw == SWO_CONDITIONS_NOT_SATISFIED || (sw >= 0xB001 && sw <= 0xB00C)));
        }
    }
    // the status words of 4.2
    assert_int_equal(SWO_SUCCESS, 0x9000);
    assert_int_equal(SWO_CONDITIONS_NOT_SATISFIED, 0x6985);
    assert_int_equal(SWO_INCORRECT_P1_P2, 0x6A86);
    assert_int_equal(SWO_WRONG_DATA_LENGTH, 0x6A87);
    assert_int_equal(SWO_INCORRECT_DATA, 0x6A80);
    assert_int_equal(SWO_INVALID_INS, 0x6D00);
    assert_int_equal(SWO_INVALID_CLA, 0x6E00);
    assert_int_equal(SWO_COMMAND_NOT_ACCEPTED, 0x6901);
    assert_int_equal(SW_LIFETIME, 0xB001);
    assert_int_equal(SW_STORE, 0xB002);
    assert_int_equal(SW_FAULT, 0xB003);
    assert_int_equal(SW_CEILING, 0xB004);
    assert_int_equal(SW_SEQUENCE, 0xB005);
    assert_int_equal(SW_NOT_AVAILABLE, 0xB006);
    assert_int_equal(SW_NO_KEY, 0xB007);
    assert_int_equal(SW_OVER_CAP, 0xB008);
    assert_int_equal(SW_KEY_EXISTS, 0xB009);
    assert_int_equal(SW_BLIND_DISABLED, 0xB00A);
    assert_int_equal(SW_RESERVED_DOMAIN, 0xB00B);
    assert_int_equal(SW_SEED, 0xB00C);
}

int run_dispatcher_tests(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_cla_and_ins, h_setup),
        cmocka_unit_test_setup(test_version_and_name, h_setup),
        cmocka_unit_test_setup(test_parameters_of_each_command, h_setup),
        cmocka_unit_test_setup(test_rule_2_another_command_wipes_the_reception, h_setup),
        cmocka_unit_test_setup(test_rules_5_and_6_the_released_signature, h_setup),
        cmocka_unit_test_setup(test_rule_7_nothing_is_read_from_the_apdu_buffer_later, h_setup),
        cmocka_unit_test_setup(test_refused_transactions, h_setup),
        cmocka_unit_test_setup(test_sign_tx_hash_failure, h_setup),
        cmocka_unit_test_setup(test_m_and_the_review_of_each_case, h_setup),
        cmocka_unit_test_setup(test_the_memo_pages_are_wiped, h_setup),
        cmocka_unit_test_setup(test_sign_without_a_usable_key, h_setup),
        cmocka_unit_test_setup(test_sign_hash_refusals, h_setup),
        cmocka_unit_test_setup(test_get_key_info, h_setup),
        cmocka_unit_test_setup(test_the_seed_changes_while_the_app_runs, h_setup),
        cmocka_unit_test_setup(test_generate_key_table, h_setup),
        cmocka_unit_test_setup(test_sw_of, h_setup),
    };
    return cmocka_run_group_tests_name("dispatcher", tests, NULL, NULL);
}
