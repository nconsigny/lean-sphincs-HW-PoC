// Unit tests of the main loop (doc/DESIGN.md 7.1, 7.5), of the app's exit (6.7 row 12), of the home screen (9.1,
// 9.2) and of the settings record (10.2), with scripted events and packets (fakes/fake_sdk.c); and, in the TEST
// build, of the additions to the test command set (4.5). The test program's main() is here.

#include "app_harness.h"

#include "../tx/tx_cases.h"

#define C0 (&TX_CASES[0])
#define E  g_fake_engine

int run_dispatcher_tests(void);
int run_op_tests(void);

static void add_apdu(uint8_t type, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc) {
    static uint8_t  store[32][5 + 255];
    static uint32_t used;
    size_t          len;
    const uint8_t  *raw = h_raw(cla, ins, p1, p2, data, lc, &len);
    uint8_t        *keep = store[used++ % 32u];
    memcpy(keep, raw, len);
    fake_rx_apdu(type, keep, len);
}

// rx_kind (7.5): an event, each of the three APDU types this build can receive, any other type.
static void test_rx_kind(void **state) {
    (void) state;
    for (unsigned t = 0; t < 256; t++) {
        rx_kind_e want = RX_OTHER;
        if (t == OS_IO_PACKET_TYPE_SE_EVT || t == OS_IO_PACKET_TYPE_SEPH) {
            want = RX_EVENT;
        } else if (t == OS_IO_PACKET_TYPE_RAW_APDU || t == OS_IO_PACKET_TYPE_USB_HID_APDU
                   || t == OS_IO_PACKET_TYPE_USB_WEBUSB_APDU) {
            want = RX_APDU;
        }
        G_io_rx_buffer[0] = (unsigned char) t;
        assert_int_equal(rx_kind(), want);
    }
    assert_int_equal(OS_IO_PACKET_TYPE_RAW_APDU, 0x10);
    assert_int_equal(OS_IO_PACKET_TYPE_USB_HID_APDU, 0x20);
    assert_int_equal(OS_IO_PACKET_TYPE_USB_WEBUSB_APDU, 0x21);
}

// The idle mode of the loop: an event with a length is not a command; a packet of another type is answered 0x6901
// and not parsed; an APDU that does not parse is 0x6A87; an I/O error ends the app.
static void test_main_loop_idle(void **state) {
    (void) state;
    static const uint8_t short_apdu[3] = {CLA, INS_GET_VERSION, 0};
    static const uint8_t bad_lc[6] = {CLA, INS_GET_VERSION, 0, 0, 5, 0};
    fake_rx_tick(3);
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_EVENT, .arg = 7});  // an event the SDK does not handle
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_USB_HID_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_USB_WEBUSB_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    // other types, carrying a well-formed GET_VERSION: never taken for a command
    add_apdu(OS_IO_PACKET_TYPE_USB_U2F_HID_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_USB_U2F_HID_CANCEL, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_AT_CMD, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_NONE, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    add_apdu(0xFF, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    fake_rx_apdu(OS_IO_PACKET_TYPE_RAW_APDU, short_apdu, sizeof(short_apdu));
    fake_rx_apdu(OS_IO_PACKET_TYPE_RAW_APDU, bad_lc, sizeof(bad_lc));
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_APP_NAME, 0, 0, NULL, 0);
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_IO_ERROR});
    assert_int_equal(h_run_app(), FAKE_JMP_EXIT);
    assert_int_equal(g_fake_exit_code, -1);
    assert_int_equal(g_fake_exit_calls, 1);
    assert_int_equal(E.init_calls, 1);
    assert_int_equal(g_fake_rx.io_init_calls, 1);
    assert_int_equal(g_fake_nbgl.history[0], UC_HOME);       // the home screen first
    assert_int_equal(g_fake_rx.apdu_rx_calls, 0);            // never the busy mode
    assert_int_equal(g_fake_rx.recv_command_calls, 12 + 1);  // the event, 11 packets, the error
    assert_int_equal(h_answers(), 11);                       // the event got none
    for (int i = 0; i < 3; i++) {
        assert_int_equal(g_fake_io.all[i].sw, SWO_SUCCESS);
        assert_memory_equal(g_fake_io.all[i].data, "\x00\x08\x00", 3);
    }
    for (int i = 3; i < 8; i++) {
        assert_int_equal(g_fake_io.all[i].sw, SWO_COMMAND_NOT_ACCEPTED);  // 0x6901, not parsed
        assert_int_equal(g_fake_io.all[i].len, 0);
    }
    assert_int_equal(g_fake_io.all[8].sw, SWO_WRONG_DATA_LENGTH);
    assert_int_equal(g_fake_io.all[9].sw, SWO_WRONG_DATA_LENGTH);
    assert_int_equal(g_fake_io.all[10].sw, SWO_SUCCESS);
    assert_memory_equal(g_fake_io.all[10].data, APPNAME, strlen(APPNAME));
    assert_int_equal(E.wipe_calls, 1);  // the exit wiped
}

// Rule 2 of 4.4 in the loop itself: whatever is received while a SIGN_TX reception is in progress and is not its
// next chunk wipes the reception, also what the dispatcher never sees: an APDU that does not parse (0x6A87) and a
// packet of a type this build does not receive (0x6901). The chunk that follows is then refused, 0x6A86.
static void test_main_loop_rule_2(void **state) {
    (void) state;
    static const uint8_t short_apdu[3] = {CLA, INS_SIGN_TX, 1};
    static const uint8_t bad_lc[7] = {CLA, INS_SIGN_TX, 1, 0, 5, 0xAA, 0xBB};  // Lc 5 with 2 bytes of data
    const size_t         half = C0->len / 2;
    uint32_t             n = 0;
    E.init_key_status = LSF_KEY_READY;
    for (int kind = 0; kind < 4; kind++) {
        add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_SIGN_TX, 0, 0x80, C0->bytes, half);
        switch (kind) {
            case 0:
                fake_rx_apdu(OS_IO_PACKET_TYPE_RAW_APDU, short_apdu, sizeof(short_apdu));
                break;
            case 1:
                fake_rx_apdu(OS_IO_PACKET_TYPE_RAW_APDU, bad_lc, sizeof(bad_lc));
                break;
            case 2:
                add_apdu(OS_IO_PACKET_TYPE_USB_U2F_HID_APDU, CLA, INS_SIGN_TX, 1, 0, C0->bytes + half, C0->len - half);
                break;
            default:
                fake_rx_tick(3);  // events are not commands: the reception goes on (the control)
                fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_EVENT, .arg = 7});
                break;
        }
        add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_SIGN_TX, 1, 0, C0->bytes + half, C0->len - half);
        if (kind == 3) {
            fake_rx_choice(false);  // the review started: rejected
        }
    }
    assert_int_equal(h_run_app(), FAKE_JMP_SCRIPT_END);
    for (int kind = 0; kind < 3; kind++) {
        assert_int_equal(g_fake_io.all[n++].sw, SWO_SUCCESS);  // chunk 0
        assert_int_equal(g_fake_io.all[n++].sw, kind == 2 ? SWO_COMMAND_NOT_ACCEPTED : SWO_WRONG_DATA_LENGTH);
        assert_int_equal(g_fake_io.all[n++].sw, SWO_INCORRECT_P1_P2);  // chunk 1: no reception any more
    }
    assert_int_equal(g_fake_io.all[n++].sw, SWO_SUCCESS);                   // chunk 0
    assert_int_equal(g_fake_io.all[n++].sw, SWO_CONDITIONS_NOT_SATISFIED);  // chunk 1 completed it: reviewed, rejected
    assert_int_equal(h_answers(), n);
    assert_int_equal(E.begin_calls, 1);  // only the control reached the engine
    assert_false(rx_active(INS_SIGN_TX));
}

static void no_event(void) {}

static void lock_now(void) {
    g_fake_lock.validated = false;
}

static void unlock_now(void) {
    g_fake_lock.validated = true;
}

// The busy mode: one slice per ticker event and none without one; a choice is served at once; the SDK's refusals
// and other events cost nothing; a packet that reaches the app never ends a review.
static void test_main_loop_busy(void **state) {
    (void) state;
    uint8_t  pk[LSF_PK_BYTES];
    uint32_t pre = LSF_PRECOMPUTE ? 1u : 0u;
    E.init_key_status = LSF_KEY_READY;
    E.pre_slices = 8;
    E.post_slices = 2;
    fake_rx_tick(5);  // ticks seen while idle: none of them is a slice later
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_SIGN_TX, 0, 0, C0->bytes, C0->len);
    for (int i = 0; i < 6; i++) {
        fake_rx_call(no_event);  // buttons that only move the review, the SDK's own 0x6901 refusals
    }
    fake_rx_tick(3);
    fake_rx_call(no_event);
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_EVENT, .arg = 3});  // an event with a length: not a packet
    fake_rx_tick(2);
    fake_rx_call(lock_now);
    fake_rx_tick(4);  // locked: no slice
    fake_rx_call(unlock_now);
    fake_rx_tick(1);
    fake_rx_choice(true);  // the approval: served in this turn, without a tick
    fake_rx_call(no_event);
    fake_rx_tick(40);  // more than the finish needs: the rest are seen in the idle mode
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_SIGNATURE, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_PUBLIC_KEY, 1, 0, NULL, 0);
    fake_rx_tick(3);
    fake_rx_choice(true);
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    assert_int_equal(h_run_app(), FAKE_JMP_SCRIPT_END);
    // the slices: 5 ticks before the lock (when computing before approval), none while locked or on other events;
    // after the lock the signature is begun again at the approval and takes its 8 + 2 slices and the last one
    assert_int_equal(E.step_calls, 5 * pre + 11);
    assert_int_equal(E.begin_calls, 2);
    assert_int_equal(E.approve_calls, 1);
    assert_int_equal(E.calls_while_locked, 0);
    assert_int_equal(h_answers(), 4);
    assert_int_equal(g_fake_io.all[0].sw, SWO_SUCCESS);  // the signature's answer
    assert_memory_equal(g_fake_io.all[0].data, C0->m, 36);
    assert_int_equal(g_fake_io.all[1].sw, SWO_SUCCESS);  // GET_SIGNATURE
    assert_int_equal(g_fake_io.all[1].len, 240);
    fake_engine_pk(H_SEED, pk);
    assert_int_equal(g_fake_io.all[2].sw, SWO_SUCCESS);  // the public key, after Confirm
    assert_memory_equal(g_fake_io.all[2].data, pk, 36);
    assert_int_equal(g_fake_io.all[3].len, 3);  // GET_VERSION
    assert_int_equal(g_fake_exit_calls, 0);
}

static void test_main_loop_unexpected_packet(void **state) {
    (void) state;
    E.init_key_status = LSF_KEY_READY;
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_SIGN_TX, 0, 0, C0->bytes, C0->len);
    fake_rx_tick(1);
    // packets the SDK does not refuse while an answer is owed (7.5), each a well-formed command that would wipe
    add_apdu(OS_IO_PACKET_TYPE_USB_U2F_HID_CANCEL, CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    add_apdu(OS_IO_PACKET_TYPE_USB_U2F_HID_CBOR, CLA, INS_SIGN_TX, 0, 0, C0->bytes, C0->len);
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    fake_rx_tick(5);
    assert_int_equal(h_run_app(), FAKE_JMP_SCRIPT_END);
    assert_int_equal(op_state(), OP_FAILED_LATCHED);
    assert_int_equal(G_op.latched_sw, SW_SEQUENCE);
    assert_int_equal(h_answers(), 0);  // the packets got no answer, and were not dispatched
    assert_int_equal(g_fake_nbgl.now.kind, UC_REVIEW);
    assert_int_equal(E.begin_calls, 1);
    assert_int_equal(E.step_calls, LSF_PRECOMPUTE ? 1 : 0);
    assert_int_equal(G_dev.op, LSF_OP_NONE);
    // only the user's choice ends it: the one owed answer, then the failure screen
    fake_press(true);
    op_pump();
    assert_int_equal(h_answers(), 1);
    assert_int_equal(h_sw(), SW_SEQUENCE);
    assert_string_equal(g_fake_nbgl.now.text, "Signing failed");
    assert_int_equal(op_state(), OP_IDLE);
}

// app_exit (6.7 row 12): everything is wiped, also when reached from the exception path.
static void dirty_state(void) {
    h_ready_key(9);
    h_sign_tx(C0->bytes, C0->len, 255);
    h_pump(LSF_PRECOMPUTE ? 2 : 0);
    assert_true(op_busy());
    G_op.choice = OP_CHOICE_APPROVE;
    assert_string_not_equal(fake_pair(0), "");
}

static void assert_exit_wiped(void) {
    assert_int_equal(g_fake_exit_calls, 1);
    assert_int_equal(g_fake_exit_code, -1);
    assert_int_equal(E.wipe_calls, 1);
    assert_true(h_zero(&G_dev, sizeof(G_dev)));
    assert_true(h_zero(&G_op, sizeof(G_op)));
    assert_int_equal(G_key_state, KEY_NONE);
    assert_false(rx_active(INS_SIGN_TX));
    assert_string_equal(fake_pair(0), "");
    assert_int_equal(h_answers(), 0);  // an exit answers nothing
}

static void a_throw(void) {
    // An exception of the OS or of the SDK while an operation is pending: the SDK's standalone_app_main catches it
    // and calls app_exit(). Here: out of app_main without passing through its code.
    longjmp(g_fake_jmp, FAKE_JMP_SCRIPT_END);
}

static void test_app_exit_wipes(void **state) {
    (void) state;
    // called directly (Quit from home is app_quit)
    dirty_state();
    assert_int_equal(h_run(app_exit), FAKE_JMP_EXIT);
    assert_exit_wiped();
    h_setup(NULL);
    dirty_state();
    assert_int_equal(h_run(app_quit), FAKE_JMP_EXIT);
    assert_exit_wiped();
    // from the exception path: app_main is left by a throw in the middle of a review, with the seed in the engine
    h_setup(NULL);
    E.init_key_status = LSF_KEY_READY;
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_SIGN_TX, 0, 0, C0->bytes, C0->len);
    fake_rx_tick(LSF_PRECOMPUTE ? 2 : 0);
    fake_rx_call(a_throw);
    assert_int_equal(h_run_app(), FAKE_JMP_SCRIPT_END);
    assert_true(op_busy());
#if LSF_PRECOMPUTE
    assert_false(h_zero(G_dev.key.seed, LSF_SEED_BYTES));
#endif
    assert_int_equal(h_run(app_exit), FAKE_JMP_EXIT);  // what the SDK's handler does next
    assert_exit_wiped();
    // from an I/O error on a command's answer
    h_setup(NULL);
    add_apdu(OS_IO_PACKET_TYPE_RAW_APDU, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    g_fake_io.fail_at = 1;
    assert_int_equal(h_run_app(), FAKE_JMP_EXIT);
    assert_int_equal(E.wipe_calls, 1);
    // and from one on the refusal of a packet that is not a command
    h_setup(NULL);
    add_apdu(OS_IO_PACKET_TYPE_AT_CMD, CLA, INS_GET_VERSION, 0, 0, NULL, 0);
    g_fake_io.fail_at = 1;
    assert_int_equal(h_run_app(), FAKE_JMP_EXIT);
    assert_int_equal(E.wipe_calls, 1);
}

// The home text of every key state (9.1), and the info page (9.2).
static void test_home_text(void **state) {
    (void) state;
    static const struct {
        key_state_e state;
        const char *tagline;
    } rows[] = {
        {KEY_READY, NULL},
        {KEY_NONE, "No key yet.\nCreate it from\nyour wallet."},
        {KEY_DAMAGED, "No key yet.\nCreate it from\nyour wallet."},
        {KEY_NO_COUNTER, "No key yet.\nCreate it from\nyour wallet."},
        {KEY_INTERRUPTED, "Key generation\nnot finished."},
        {KEY_NO_SEED, "Key unavailable:\nno access to the\nrecovery phrase."},
        {KEY_COUNTER_LOST, "Key cannot sign:\nits counter is lost."},
#if !LSF_SEED_STORED
        {KEY_OTHER_SEED, "Stored key is for\nanother recovery\nphrase."},
#endif
    };
    for (size_t i = 0; i < ARRAY_LEN(rows); i++) {
        h_setup(NULL);
        h_key_state(rows[i].state);
        if (rows[i].state == KEY_READY) {
            G_dev.count = 17;
        }
        ui_menu_main();
        assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
        assert_string_equal(g_fake_nbgl.now.app_name, APPNAME);
        assert_ptr_equal(g_fake_nbgl.now.icon, &C_home_leansphincs_14px);
        assert_int_equal(g_fake_nbgl.now.init_page, INIT_HOME_PAGE);
#if LSF_TEST_MODE
        assert_string_equal(g_fake_nbgl.now.tagline, "TEST BUILD\nnot for real keys");
#else
        if (rows[i].tagline == NULL) {
            assert_null(g_fake_nbgl.now.tagline);
        } else {
            assert_string_equal(g_fake_nbgl.now.tagline, rows[i].tagline);
        }
#endif
        // the info page: Version, Developer, and the count of this installation
        assert_int_equal(g_fake_nbgl.now.infos->nbInfos, 3);
        assert_string_equal(g_fake_nbgl.now.infos->infoTypes[0], "Version");
        assert_string_equal(g_fake_nbgl.now.infos->infoContents[0], "0.8.0");
        assert_string_equal(g_fake_nbgl.now.infos->infoTypes[1], "Developer");
        assert_string_equal(g_fake_nbgl.now.infos->infoContents[1], "leanSPHINCS PoC");
        assert_string_equal(g_fake_nbgl.now.infos->infoTypes[2], "Signed here");
        assert_string_equal(g_fake_nbgl.now.infos->infoContents[2],
                            rows[i].state == KEY_READY ? "17 of 287700" : "no key");
        // the settings: one switch
        assert_int_equal(g_fake_nbgl.now.settings->nbContents, 1);
        assert_int_equal(g_fake_nbgl.now.settings->contentsList[0].type, SWITCHES_LIST);
        assert_int_equal(g_fake_nbgl.now.settings->contentsList[0].content.switchesList.nbSwitches, 1);
        assert_string_equal(g_fake_nbgl.now.settings->contentsList[0].content.switchesList.switches[0].text,
                            "Blind signing");
        assert_string_equal(g_fake_nbgl.now.settings->contentsList[0].content.switchesList.switches[0].subText,
                            "Enable blind signing\nof raw messages");
    }
#if !LSF_TEST_MODE
    // a ready key at its lifetime
    h_setup(NULL);
    h_ready_key(LSF_LIFETIME);
    ui_menu_main();
    assert_string_equal(g_fake_nbgl.now.tagline, "Key used up:\nno signature left.");
    h_ready_key(LSF_LIFETIME - 1u);
    ui_menu_main();
    assert_null(g_fake_nbgl.now.tagline);
#endif
}

// The settings record (10.2): fail closed. An erased page (zeros or 0xFF), a torn write, another magic or version
// read as "disabled".
static void test_settings_record(void **state) {
    (void) state;
    static const uint8_t  good[8] = {'L', 'S', 'F', 'P', 1, 0xB5, 0, 0};
    uint8_t              *rec = g_fake_nvm.bytes + LSF_STORE_BYTES;
    const nbgl_content_t *c;

    assert_int_equal(LSF_STORE_BYTES, 88064);
    assert_int_equal(sizeof(app_nvm_t), FAKE_NVM_BYTES);
    assert_false(settings_blind_signing());  // erased: zeros
    memset(rec, 0xFF, LSF_PAGE);
    assert_false(settings_blind_signing());  // erased: 0xFF
    memcpy(rec, good, sizeof(good));
    assert_true(settings_blind_signing());
    // each byte of the record, each bit: anything else than the one record reads "disabled"
    for (size_t i = 0; i < sizeof(good); i++) {
        for (int bit = 0; bit < 8; bit++) {
            memcpy(rec, good, sizeof(good));
            rec[i] ^= (uint8_t) (1u << bit);
            assert_false(settings_blind_signing());
        }
    }
    // a torn write of "enabled": only the first k bytes landed on an erased page. Disabled, until the bytes there
    // are the whole record (on a zeroed page the record's last two bytes, zeros, are there already).
    for (size_t k = 0; k < sizeof(good); k++) {
        memset(rec, 0x00, LSF_PAGE);
        memcpy(rec, good, k);
        assert_int_equal(settings_blind_signing(), k >= 6);
        memset(rec, 0xFF, LSF_PAGE);
        memcpy(rec, good, k);
        assert_false(settings_blind_signing());
    }
    // a torn write of "disabled" over "enabled": whatever the value byte became, only 0xB5 (the old record) enables
    for (unsigned v = 0; v < 256; v++) {
        memcpy(rec, good, sizeof(good));
        rec[5] = (uint8_t) v;
        assert_int_equal(settings_blind_signing(), v == 0xB5);
    }
    // another version, the value of "disabled"
    memcpy(rec, good, sizeof(good));
    rec[4] = 2;
    assert_false(settings_blind_signing());
    memcpy(rec, good, sizeof(good));
    rec[5] = 0x01;
    assert_false(settings_blind_signing());
    // the accessors write the record, inside the settings page only
    memset(g_fake_nvm.bytes, 0, FAKE_NVM_BYTES);
    g_fake_nvm.writes = 0;
    settings_set_blind_signing(true);
    assert_memory_equal(rec, good, sizeof(good));
    assert_true(settings_blind_signing());
    settings_set_blind_signing(false);
    assert_false(settings_blind_signing());
    assert_memory_equal(rec, "LSFP\x01\x00\x00\x00", 8);
    assert_int_equal(g_fake_nvm.writes, 2);
    assert_int_equal(g_fake_nvm.bad_writes, 0);
    assert_true(h_zero(g_fake_nvm.bytes, LSF_STORE_BYTES));              // the engine's store untouched
    assert_true(h_zero(rec + 8, FAKE_NVM_BYTES - LSF_STORE_BYTES - 8));  // the rest of the page, and the guard page
    // the switch of the settings page toggles it (9.2)
    ui_menu_main();
    c = &g_fake_nbgl.now.settings->contentsList[0];
    assert_int_equal(c->content.switchesList.switches[0].initState, OFF_STATE);
    c->contentActionCallback(c->content.switchesList.switches[0].token, 0, 0);
    assert_true(settings_blind_signing());
    assert_int_equal(c->content.switchesList.switches[0].initState, ON_STATE);
    c->contentActionCallback(c->content.switchesList.switches[0].token + 1, 0, 0);  // not the switch's token
    assert_true(settings_blind_signing());
    c->contentActionCallback(c->content.switchesList.switches[0].token, 0, 0);
    assert_false(settings_blind_signing());
    // the engine's two store functions stay inside the store whatever is asked (10.1)
    {
        uint8_t page[LSF_PAGE + 1];
        memset(page, 0xAB, sizeof(page));
        g_fake_nvm.writes = 0;
        lsf_store_write(LSF_STORE_BYTES, page, 1);
        lsf_store_write(LSF_STORE_BYTES - 1, page, 2);
        lsf_store_write(0, page, LSF_PAGE + 1);
        lsf_store_write(0xFFFFFFFFu, page, 2);
        lsf_store_write(LSF_STORE_BYTES - 4, page, 0xFFFFFFFFu);
        assert_int_equal(g_fake_nvm.writes, 0);
        lsf_store_write(LSF_STORE_BYTES - LSF_PAGE, page, LSF_PAGE);
        assert_int_equal(g_fake_nvm.writes, 1);
        assert_int_equal(g_fake_nvm.bytes[LSF_STORE_BYTES - 1], 0xAB);
        assert_int_equal(g_fake_nvm.bytes[LSF_STORE_BYTES], 'L');
        memset(page, 0x11, sizeof(page));
        lsf_store_read(LSF_STORE_BYTES - 1, page, 2);  // a bad read gives zeros
        assert_int_equal(page[0], 0);
        assert_int_equal(page[1], 0);
        lsf_store_read(LSF_STORE_BYTES - 1, page, 1);
        assert_int_equal(page[0], 0xAB);
        assert_int_equal(g_fake_nvm.bad_writes, 0);
    }
}

#if LSF_TEST_MODE
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

// The TEST build's additions (4.5): GET_SCHED_STATS (E1 0C), SET_SLICE (E1 0D); a test command that starts an
// operation wipes a released signature; GENERATE_KEY (E0 09) is not available.
static void test_the_test_command_set(void **state) {
    (void) state;
    uint8_t              b[8];
    const fake_answer_t *a;
    uint8_t              seed[LSF_SEED_BYTES] = {1};

    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SW_NOT_AVAILABLE);
    h_apdu(CLA, INS_GENERATE_KEY, 1, 0, NULL, 0);
    assert_int_equal(h_sw(), SW_NOT_AVAILABLE);
    // SET_SLICE: each budget 50 to 2,500, else 0xB008; RAM only
    static const struct {
        uint32_t review, finish;
        uint16_t sw;
    } slices[] = {{49, 1700, SW_OVER_CAP},  {2501, 1700, SW_OVER_CAP}, {500, 49, SW_OVER_CAP},
                  {500, 2501, SW_OVER_CAP}, {0, 0, SW_OVER_CAP},       {0xFFFFFFFFu, 500, SW_OVER_CAP},
                  {50, 2500, SWO_SUCCESS},  {2500, 50, SWO_SUCCESS},   {285, 1000, SWO_SUCCESS}};
    for (size_t i = 0; i < ARRAY_LEN(slices); i++) {
        put32(b, slices[i].review);
        put32(b + 4, slices[i].finish);
        h_apdu(CLA_TEST, 0x0D, 0, 0, b, 8);
        assert_int_equal(h_sw(), slices[i].sw);
    }
    h_apdu(CLA_TEST, 0x0D, 0, 0, b, 7);
    assert_int_equal(h_sw(), SWO_WRONG_LENGTH);
    h_apdu(CLA_TEST, 0x0D, 1, 0, b, 8);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    assert_int_equal(g_fake_nvm.writes, 0);
    // a signature driven by the screen runs with those budgets, and its statistics are kept
    h_ready_key(0);
    E.pre_slices = 4;
    E.post_slices = 2;
    h_sign_tx(C0->bytes, C0->len, 255);
    for (int i = 0; i < 7; i++) {
        op_tick();
        op_pump();
    }
    assert_int_equal(op_state(), OP_PREPARED);
    assert_int_equal(E.step_calls, 5);
    fake_press(true);
    op_pump();  // the approval: a slice with no tick
    assert_int_equal(E.last_budget, 1000);
    for (int i = 0; i < 2; i++) {
        op_tick();
        op_pump();
    }
    assert_int_equal(op_state(), OP_RELEASING);
    h_apdu(CLA_TEST, 0x0C, 0, 0, NULL, 0);
    a = fake_last_answer();
    assert_int_equal(a->sw, SWO_SUCCESS);
    assert_int_equal(a->len, 32);
    assert_int_equal(be32(a->data), 7);      // ticks seen before approval
    assert_int_equal(be32(a->data + 4), 4);  // slices before approval (the call that answered LSF_WAIT did nothing)
    assert_int_equal(be32(a->data + 8),
                     2 + 4 * 285);                   // perms before approval: the begin's 2, four slices of the budget
    assert_int_equal(be32(a->data + 12), 2);         // ticks after approval
    assert_int_equal(be32(a->data + 16), 3);         // slices after approval
    assert_int_equal(be32(a->data + 20), 3 * 1000);  // perms after approval
    assert_int_equal(be32(a->data + 24), 285);       // the largest slice before approval
    assert_int_equal(be32(a->data + 28), 1000);      // ... and after
    h_apdu(CLA_TEST, 0x0C, 1, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_INCORRECT_P1_P2);
    h_apdu(CLA_TEST, 0x0C, 0, 0, b, 1);
    assert_int_equal(h_sw(), SWO_WRONG_LENGTH);
    // the statistics are those of the LAST operation driven by the screen
    h_sign_tx(C0->bytes, C0->len, 255);
    fake_press(false);
    op_pump();
    h_apdu(CLA_TEST, 0x0C, 0, 0, NULL, 0);
    assert_int_equal(be32(fake_last_answer()->data + 4), 0);
    assert_int_equal(be32(fake_last_answer()->data + 8), 2);
    assert_int_equal(be32(fake_last_answer()->data + 20), 0);

    // a test command that starts an operation wipes the released signature first (rule 5 of 4.4)
    static const uint8_t starts[] = {0x02, 0x04, 0x0A};
    for (size_t i = 0; i < ARRAY_LEN(starts); i++) {
        h_setup(NULL);
        h_ready_key(0);
        E.pre_slices = 0;
        E.post_slices = 0;
        h_sign_tx(C0->bytes, C0->len, 255);
        fake_press(true);
        op_pump();
        assert_int_equal(op_state(), OP_RELEASING);
        h_apdu(CLA_TEST, 0x05, 0, 0, NULL, 0);  // the test set's GET_SIG reads it too
        assert_int_equal(h_sw(), SWO_SUCCESS);
        h_apdu(CLA_TEST, 0x01, 0, 0, NULL, 0);  // INFO: not a start
        h_apdu(CLA_TEST, 0x08, 0, 0, NULL, 0);  // NOP
        assert_int_equal(op_state(), OP_RELEASING);
        if (starts[i] == 0x02) {
            h_apdu(CLA_TEST, 0x02, 0, 0, seed, sizeof(seed));
        } else if (starts[i] == 0x04) {
            h_apdu(CLA_TEST, 0x04, 0, 0, C0->m, LSF_MSG_BYTES);
        } else {
            h_apdu(CLA_TEST, 0x0A, 0, 0, (const uint8_t *) "RESET", 5);
        }
        assert_int_equal(op_state(), OP_IDLE);
        h_apdu(CLA, INS_GET_SIGNATURE, 0, 0, NULL, 0);
        assert_int_equal(h_sw(), SW_SEQUENCE);
    }
    // a headless signature of the test set is not read through E0 08
    h_setup(NULL);
    h_ready_key(0);
    E.pre_slices = 0;
    E.post_slices = 0;
    h_apdu(CLA_TEST, 0x04, 0, 0, C0->m, LSF_MSG_BYTES);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN);
    assert_non_null(lsf_dev_signature(&G_dev));
    h_apdu(CLA, INS_GET_SIGNATURE, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SW_SEQUENCE);
    h_apdu(CLA_TEST, 0x05, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
}
#endif

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_rx_kind, h_setup),
        cmocka_unit_test_setup(test_main_loop_idle, h_setup),
        cmocka_unit_test_setup(test_main_loop_rule_2, h_setup),
        cmocka_unit_test_setup(test_main_loop_busy, h_setup),
        cmocka_unit_test_setup(test_main_loop_unexpected_packet, h_setup),
        cmocka_unit_test_setup(test_app_exit_wipes, h_setup),
        cmocka_unit_test_setup(test_home_text, h_setup),
        cmocka_unit_test_setup(test_settings_record, h_setup),
#if LSF_TEST_MODE
        cmocka_unit_test_setup(test_the_test_command_set, h_setup),
#endif
    };
    int failed = run_dispatcher_tests();
    failed += run_op_tests();
    failed += cmocka_run_group_tests_name("main", tests, NULL, NULL);
    return failed;
}
