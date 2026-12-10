// The harness of the tests of the application shell (app_harness.h).

#include "app_harness.h"

uint8_t       H_SEED[LSF_SEED_BYTES];
const uint8_t H_OTHER_SEED[LSF_SEED_BYTES] = {0xEE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
                                              0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                              0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0xEE};

int h_setup(void **state) {
    (void) state;
    fake_reset();
    g_fake_nvm.object = &N_nvm_real;
    fake_sdk_reset();
    fake_engine_reset();
    rx_reset();
    ui_display_wipe();
#if LSF_SEED_STORED
    for (uint32_t i = 0; i < LSF_SEED_BYTES; i++) {
        H_SEED[i] = (uint8_t) (0x40u + i);
    }
#else
    // What seed_get() makes of the fake derivation's key (fake_os.c: out64 = 00 .. 3F): seed_kdf(k, 0).
    assert_true(seed_kdf(g_fake_derive.out64, 0, H_SEED));
    fake_reset();
#endif
    memcpy(g_fake_engine.key_seed, H_SEED, LSF_SEED_BYTES);
    lsf_dev_init(&G_dev);
    g_fake_engine.init_calls = 0;
    key_state_refresh();
    op_init();
    return 0;
}

void h_key_state(key_state_e want) {
    fake_engine_t *e = &g_fake_engine;
    e->init_key_status = LSF_KEY_NONE;
    e->init_load_error = LSF_LOAD_OK;
    e->init_count = 0;
    e->stored_seed_ok = true;
    g_fake_derive.result = CX_OK;
    memcpy(e->key_seed, H_SEED, LSF_SEED_BYTES);
    switch (want) {
        case KEY_NONE:
            break;
        case KEY_INTERRUPTED:
            e->init_key_status = LSF_KEY_KEYGEN;
            break;
        case KEY_READY:
            e->init_key_status = LSF_KEY_READY;
            break;
        case KEY_OTHER_SEED:
            e->init_key_status = LSF_KEY_READY;
            memcpy(e->key_seed, H_OTHER_SEED, LSF_SEED_BYTES);
            break;
        case KEY_DAMAGED:
            e->init_load_error = LSF_LOAD_TREE;
            break;
        case KEY_NO_SEED:
            e->init_key_status = LSF_KEY_READY;
            e->stored_seed_ok = false;                 // the builds that keep the seed
            g_fake_derive.result = CX_INTERNAL_ERROR;  // the build that derives it
            break;
        case KEY_NO_COUNTER:
            e->init_load_error = LSF_LOAD_RING;
            break;
        case KEY_COUNTER_LOST:
            e->init_load_error = LSF_LOAD_RING_SIGNED;
            break;
        default:
            fail_msg("not a key state: %d", (int) want);
    }
    lsf_dev_init(&G_dev);
    key_state_refresh();
    assert_int_equal(G_key_state, want);
}

void h_ready_key(uint32_t count) {
    h_key_state(KEY_READY);
    g_fake_engine.init_count = count;
    G_dev.count = count;
    G_dev.count_n = ~count;
}

static uint8_t g_raw[5 + 255];

const uint8_t *h_raw(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc, size_t *len) {
    assert_true(lc <= 255);
    g_raw[0] = cla;
    g_raw[1] = ins;
    g_raw[2] = p1;
    g_raw[3] = p2;
    g_raw[4] = (uint8_t) lc;
    if (lc != 0) {
        memcpy(g_raw + 5, data, lc);
    }
    *len = 5 + lc;
    return g_raw;
}

int h_apdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc) {
    command_t      cmd;
    size_t         len;
    const uint8_t *raw = h_raw(cla, ins, p1, p2, data, lc, &len);
    memcpy(G_io_apdu_buffer, raw, len);
    memset(&cmd, 0, sizeof(cmd));
    assert_true(apdu_parser(&cmd, G_io_apdu_buffer, len));
    return apdu_dispatcher(&cmd);
}

uint16_t h_sw(void) {
    const fake_answer_t *a = fake_last_answer();
    return a != NULL ? a->sw : 0;
}

uint32_t h_answers(void) {
    return g_fake_io.n;
}

void h_sign_tx(const uint8_t *T, size_t len, size_t chunk) {
    size_t  at = 0;
    uint8_t k = 0;
    do {
        size_t n = len - at > chunk ? chunk : len - at;
        bool   more = at + n < len;
        assert_true(h_apdu(CLA, INS_SIGN_TX, k, more ? 0x80 : 0x00, T + at, n) >= 0);
        if (more) {
            assert_int_equal(h_sw(), SWO_SUCCESS);
            assert_int_equal(fake_last_answer()->len, 0);
            assert_int_equal(op_state(), OP_RECEIVING);
        }
        at += n;
        k++;
    } while (at < len);
}

void h_pump(uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        op_pump();
    }
}

int h_run_app(void) {
    int how;
    g_fake_jmp_set = true;
    how = setjmp(g_fake_jmp);
    if (how == 0) {
        app_main();
        fail_msg("app_main returned");
    }
    g_fake_jmp_set = false;
    return how;
}

int h_run(void (*fn)(void)) {
    int how;
    g_fake_jmp_set = true;
    how = setjmp(g_fake_jmp);
    if (how == 0) {
        fn();
    }
    g_fake_jmp_set = false;
    return how;
}

bool h_zero(const void *p, size_t len) {
    const uint8_t *b = p;
    uint8_t        any = 0;
    for (size_t i = 0; i < len; i++) {
        any |= b[i];
    }
    return any == 0;
}
