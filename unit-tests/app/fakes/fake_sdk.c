// Fakes of the SDK for the tests of the application shell (fake_sdk.h).

#include <stdio.h>   // snprintf
#include <string.h>  // memcpy, memset

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <cmocka.h>

#include "fake_sdk.h"
#include "glyphs.h"
#include "io.h"
#include "os.h"

uint32_t      g_fake_seq;
fake_io_t     g_fake_io;
fake_rx_t     g_fake_rx;
jmp_buf       g_fake_jmp;
bool          g_fake_jmp_set;
int           g_fake_exit_code;
uint32_t      g_fake_exit_calls;
fake_lock_t   g_fake_lock;
fake_nvm_t    g_fake_nvm;
fake_nbgl_t   g_fake_nbgl;
unsigned char G_io_rx_buffer[OS_IO_BUFFER_SIZE + 1];
unsigned char G_io_tx_buffer[OS_IO_BUFFER_SIZE + 1];

const nbgl_icon_details_t C_leansphincs_14px = {14, 14};
const nbgl_icon_details_t C_home_leansphincs_14px = {14, 14};
const nbgl_icon_details_t C_icon_warning = {14, 14};

void fake_sdk_reset(void) {
    const void *object = g_fake_nvm.object;
    g_fake_seq = 0;
    memset(&g_fake_io, 0, sizeof(g_fake_io));
    memset(&g_fake_rx, 0, sizeof(g_fake_rx));
    g_fake_jmp_set = false;
    g_fake_exit_code = 0;
    g_fake_exit_calls = 0;
    memset(&g_fake_lock, 0, sizeof(g_fake_lock));
    g_fake_lock.pin_set = true;
    g_fake_lock.validated = true;
    memset(&g_fake_nvm, 0, sizeof(g_fake_nvm));
    g_fake_nvm.object = object;
    memset(&g_fake_nbgl, 0, sizeof(g_fake_nbgl));
    memset(G_io_rx_buffer, 0, sizeof(G_io_rx_buffer));
    memset(G_io_tx_buffer, 0, sizeof(G_io_tx_buffer));
}

// ---- The lock ----

bool fake_locked(void) {
    return g_fake_lock.pin_set && !g_fake_lock.validated;
}

bolos_bool_t os_perso_is_pin_set(void) {
    g_fake_lock.queries++;
    return g_fake_lock.pin_set ? BOLOS_TRUE : BOLOS_FALSE;
}

bolos_bool_t os_global_pin_is_validated(void) {
    g_fake_lock.queries++;
    return g_fake_lock.validated ? BOLOS_TRUE : BOLOS_FALSE;
}

// ---- The exit ----

void os_sched_exit(int exit_code) {
    g_fake_exit_code = exit_code;
    g_fake_exit_calls++;
    if (!g_fake_jmp_set) {
        fail_msg("os_sched_exit(%d) outside a test that expects an exit", exit_code);
    }
    longjmp(g_fake_jmp, FAKE_JMP_EXIT);
}

// ---- The NVM ----

void *fake_pic(const void *link_address) {
    if (g_fake_nvm.object != NULL && link_address == g_fake_nvm.object) {
        return g_fake_nvm.bytes;
    }
    return (void *) (uintptr_t) link_address;
}

void nvm_write(void *dst_adr, void *src_adr, unsigned int src_len) {
    uint8_t *dst = dst_adr;
    g_fake_nvm.writes++;
    if (dst < g_fake_nvm.bytes || src_len > FAKE_NVM_BYTES
        || (size_t) (dst - g_fake_nvm.bytes) > FAKE_NVM_BYTES - src_len) {
        g_fake_nvm.bad_writes++;  // the OS would throw: the app must never ask for it
        return;
    }
    if (src_adr == NULL) {
        memset(dst, 0, src_len);
    } else {
        memcpy(dst, src_adr, src_len);
    }
}

// ---- The answers ----

const fake_answer_t *fake_last_answer(void) {
    return g_fake_io.n != 0 ? &g_fake_io.last : NULL;
}

int io_send_response_pointer(const uint8_t *ptr, size_t size, uint16_t sw) {
    fake_answer_t *a = &g_fake_io.last;
    if (g_fake_io.fail_at != 0 && --g_fake_io.fail_at == 0) {
        return -1;
    }
    assert_true(size <= sizeof(a->data));
    memset(a, 0, sizeof(*a));
    a->sw = sw;
    a->len = size;
    if (size != 0) {
        memcpy(a->data, ptr, size);
    }
    a->seq = ++g_fake_seq;
    a->locked = fake_locked();
    if (g_fake_io.n < FAKE_ANSWERS_MAX) {
        g_fake_io.all[g_fake_io.n] = *a;
    }
    g_fake_io.n++;
    // As the SDK does: the answer is built in G_io_tx_buffer, which is also the buffer of the received command.
    if (size != 0) {
        memmove(G_io_tx_buffer, ptr, size);
    }
    G_io_tx_buffer[size] = (unsigned char) (sw >> 8);
    G_io_tx_buffer[size + 1u] = (unsigned char) sw;
    return (int) size + 2;
}

int io_send_sw(uint16_t sw) {
    return io_send_response_pointer(NULL, 0, sw);
}

// ---- What the app receives ----

void fake_rx_add(fake_rx_step_t step) {
    assert_true(g_fake_rx.n < FAKE_SCRIPT_MAX);
    g_fake_rx.steps[g_fake_rx.n++] = step;
}

void fake_rx_tick(uint32_t count) {
    for (uint32_t i = 0; i < count; i++) {
        fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_TICK});
    }
}

void fake_rx_choice(bool confirm) {
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_CHOICE, .arg = confirm ? 1 : 0});
}

void fake_rx_quit(void) {
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_QUIT});
}

void fake_rx_call(void (*fn)(void)) {
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_CALL, .fn = fn});
}

void fake_rx_apdu(uint8_t type, const uint8_t *bytes, size_t len) {
    fake_rx_add((fake_rx_step_t) {.kind = RX_STEP_PACKET, .type = type, .bytes = bytes, .len = len});
}

void io_init(void) {
    g_fake_rx.io_init_calls++;
}

// One packet from the OS, as io_legacy_apdu_rx(1) handles it.
static int rx_one(void) {
    fake_rx_step_t s;
    if (g_fake_rx.next >= g_fake_rx.n) {
        if (!g_fake_jmp_set) {
            fail_msg("a receive call with no step left in the script");
        }
        longjmp(g_fake_jmp, FAKE_JMP_SCRIPT_END);
    }
    s = g_fake_rx.steps[g_fake_rx.next++];
    G_io_rx_buffer[0] = OS_IO_PACKET_TYPE_SEPH;
    switch (s.kind) {
        case RX_STEP_TICK:
            app_ticker_event_callback();
            return 0;
        case RX_STEP_CHOICE:
            fake_press(s.arg != 0);
            return 0;
        case RX_STEP_QUIT:
            fake_quit();
            return 0;
        case RX_STEP_CALL:
            s.fn();
            return 0;
        case RX_STEP_EVENT:
            G_io_rx_buffer[0] = OS_IO_PACKET_TYPE_SE_EVT;
            return s.arg;
        case RX_STEP_PACKET:
            assert_true(s.len <= OS_IO_BUFFER_SIZE);
            G_io_rx_buffer[0] = s.type;
            if (s.len != 0) {
                memcpy(G_io_apdu_buffer, s.bytes, s.len);
            }
            return (int) s.len;
        case RX_STEP_IO_ERROR:
            return -1;
        default:
            if (!g_fake_jmp_set) {
                fail_msg("the script ended");
            }
            longjmp(g_fake_jmp, FAKE_JMP_SCRIPT_END);
    }
}

int io_legacy_apdu_rx(uint8_t handle_ux_events) {
    assert_int_equal(handle_ux_events, 1);
    g_fake_rx.apdu_rx_calls++;
    return rx_one();
}

int io_recv_command(void) {
    int status = 0;
    g_fake_rx.recv_command_calls++;
    // As the SDK's: until something is for the app (status > 0) or an error (the SDK loops on status <= 0; an
    // error is given here as RX_STEP_IO_ERROR and ends the call, so that a test can script it).
    while (status == 0) {
        status = rx_one();
    }
    return status;
}

// ---- NBGL ----

static fake_screen_t *draw(fake_uc_e kind, const char *text) {
    fake_screen_t *s = &g_fake_nbgl.now;
    memset(s, 0, sizeof(*s));
    s->kind = kind;
    s->seq = ++g_fake_seq;
    if (g_fake_nbgl.n < FAKE_SCREENS_MAX) {
        g_fake_nbgl.history[g_fake_nbgl.n] = kind;
        snprintf(g_fake_nbgl.texts[g_fake_nbgl.n], sizeof(g_fake_nbgl.texts[0]), "%s", text != NULL ? text : "");
    }
    g_fake_nbgl.n++;
    return s;
}

const char *fake_pair(uint32_t index) {
    static char                       out[600];
    const nbgl_contentTagValueList_t *l = g_fake_nbgl.now.pairs;
    out[0] = '\0';
    if (l != NULL && l->pairs != NULL && index < l->nbPairs) {
        snprintf(out, sizeof(out), "%s=%s", l->pairs[index].item, l->pairs[index].value);
    }
    return out;
}

void fake_press(bool confirm) {
    nbgl_choiceCallback_t cb = g_fake_nbgl.now.choice;
    if (cb == NULL) {
        fail_msg("a choice was pressed, but the screen (use case %d) has none", (int) g_fake_nbgl.now.kind);
    }
    cb(confirm);
}

void fake_quit(void) {
    nbgl_callback_t cb = g_fake_nbgl.now.quit;
    if (cb == NULL) {
        fail_msg("a screen was ended, but the screen (use case %d) has no quit callback", (int) g_fake_nbgl.now.kind);
    }
    cb();
}

void nbgl_useCaseHomeAndSettings(const char *appName, const nbgl_icon_details_t *appIcon, const char *tagline,
                                 const uint8_t initSettingPage, const nbgl_genericContents_t *settingContents,
                                 const nbgl_contentInfoList_t *infosList, const nbgl_homeAction_t *action,
                                 nbgl_callback_t quitCallback) {
    fake_screen_t *s = draw(UC_HOME, tagline);
    assert_null(action);
    s->app_name = appName;
    s->icon = appIcon;
    s->tagline = tagline;
    s->init_page = initSettingPage;
    s->settings = settingContents;
    s->infos = infosList;
    s->quit = quitCallback;
}

void nbgl_useCaseReview(nbgl_operationType_t operationType, const nbgl_contentTagValueList_t *tagValueList,
                        const nbgl_icon_details_t *icon, const char *reviewTitle, const char *reviewSubTitle,
                        const char *finishTitle, nbgl_choiceCallback_t choiceCallback) {
    fake_screen_t *s = draw(UC_REVIEW, reviewTitle);
    s->op_type = operationType;
    s->pairs = tagValueList;
    s->icon = icon;
    s->title = reviewTitle;
    s->sub_title = reviewSubTitle;
    s->finish_title = finishTitle;
    s->choice = choiceCallback;
}

void nbgl_useCaseReviewBlindSigning(nbgl_operationType_t operationType, const nbgl_contentTagValueList_t *tagValueList,
                                    const nbgl_icon_details_t *icon, const char *reviewTitle,
                                    const char *reviewSubTitle, const char *finishTitle, const nbgl_tipBox_t *dummy,
                                    nbgl_choiceCallback_t choiceCallback) {
    fake_screen_t *s = draw(UC_REVIEW_BLIND, reviewTitle);
    assert_null(dummy);
    s->op_type = operationType;
    s->pairs = tagValueList;
    s->icon = icon;
    s->title = reviewTitle;
    s->sub_title = reviewSubTitle;
    s->finish_title = finishTitle;
    s->choice = choiceCallback;
}

void nbgl_useCaseAddressReview(const char *address, const nbgl_contentTagValueList_t *additionalTagValueList,
                               const nbgl_icon_details_t *icon, const char *reviewTitle, const char *reviewSubTitle,
                               nbgl_choiceCallback_t choiceCallback) {
    fake_screen_t *s = draw(UC_ADDRESS, reviewTitle);
    assert_null(additionalTagValueList);
    s->address = address;
    s->icon = icon;
    s->title = reviewTitle;
    s->sub_title = reviewSubTitle;
    s->choice = choiceCallback;
}

void nbgl_useCaseChoice(const nbgl_icon_details_t *icon, const char *message, const char *subMessage,
                        const char *confirmText, const char *cancelText, nbgl_choiceCallback_t callback) {
    fake_screen_t *s = draw(UC_CHOICE, message);
    s->icon = icon;
    s->message = message;
    s->sub_message = subMessage;
    s->confirm_text = confirmText;
    s->cancel_text = cancelText;
    s->choice = callback;
}

void nbgl_useCaseSpinner(const char *text) {
    fake_screen_t *s = draw(UC_SPINNER, text);
    snprintf(s->text, sizeof(s->text), "%s", text);
    s->text_ptr = text;
}

void nbgl_useCaseStatus(const char *message, bool isSuccess, nbgl_callback_t quitCallback) {
    fake_screen_t *s = draw(UC_STATUS, message);
    snprintf(s->text, sizeof(s->text), "%s", message);
    s->text_ptr = message;
    s->is_success = isSuccess;
    s->quit = quitCallback;
}

// The SDK's wording (lib_nbgl/src/nbgl_use_case_nanos.c).
void nbgl_useCaseReviewStatus(nbgl_reviewStatusType_t reviewStatusType, nbgl_callback_t quitCallback) {
    switch (reviewStatusType) {
        case STATUS_TYPE_TRANSACTION_SIGNED:
            nbgl_useCaseStatus("Transaction signed", true, quitCallback);
            break;
        case STATUS_TYPE_TRANSACTION_REJECTED:
            nbgl_useCaseStatus("Transaction rejected", false, quitCallback);
            break;
        case STATUS_TYPE_MESSAGE_SIGNED:
            nbgl_useCaseStatus("Message signed", true, quitCallback);
            break;
        case STATUS_TYPE_MESSAGE_REJECTED:
            nbgl_useCaseStatus("Message rejected", false, quitCallback);
            break;
        case STATUS_TYPE_ADDRESS_VERIFIED:
            nbgl_useCaseStatus("Address verified", true, quitCallback);
            break;
        case STATUS_TYPE_ADDRESS_REJECTED:
            nbgl_useCaseStatus("Address verification cancelled", false, quitCallback);
            break;
        default:
            fail_msg("a review status the app does not use: %d", (int) reviewStatusType);
    }
}
