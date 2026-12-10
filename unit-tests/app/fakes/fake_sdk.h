#pragma once

// Fakes of the SDK for the tests of the application shell (doc/DESIGN.md 12.2): the answers the app sends, the
// events and packets it receives (a script), the NVM, the lock, the exit and the NBGL use cases. Each fake records
// what it was given, with a common sequence number so that a test can check an order (the answer before the status
// screen); nothing is drawn and nothing is sent anywhere.

#include <setjmp.h>
#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t

#include "nbgl_use_case.h"
#include "os_io.h"

// ---- A common clock: every recorded call takes the next number ----
extern uint32_t g_fake_seq;

// ---- The answers (io_send_sw, io_send_response_pointer) ----
#define FAKE_ANSWERS_MAX 64u
typedef struct {
    uint16_t sw;
    uint8_t  data[OS_IO_BUFFER_SIZE];
    size_t   len;
    uint32_t seq;
    bool     locked;  // the device was locked when it was sent
} fake_answer_t;
typedef struct {
    fake_answer_t all[FAKE_ANSWERS_MAX];  // the first FAKE_ANSWERS_MAX answers
    fake_answer_t last;                   // the last one
    uint32_t      n;                      // answers sent since fake_sdk_reset()
    int           fail_at;                // the n-th send from now (1 = the next) returns -1; 0: none fails
} fake_io_t;
extern fake_io_t g_fake_io;
/** The last answer, or NULL if none was sent. */
const fake_answer_t *fake_last_answer(void);

// ---- What the app receives: a script of steps, taken one per receive call ----
typedef enum {
    RX_STEP_END = 0,  // the script is over: the receive call jumps back to the test (FAKE_JMP_SCRIPT_END)
    RX_STEP_TICK,     // a ticker event: the app's hook is called
    RX_STEP_CHOICE,   // a button event on a choice: the callback of the screen is called with `arg` (0 or 1)
    RX_STEP_QUIT,     // a button event that ends a status screen or quits home: the screen's quit callback
    RX_STEP_CALL,     // a test hook (fn), as part of an event
    RX_STEP_EVENT,    // an event the SDK does not handle: the receive call returns `arg` (> 0) with an event type
    RX_STEP_PACKET,   // a packet for the app: type, bytes; the receive call returns its length
    RX_STEP_IO_ERROR  // the receive call returns -1
} fake_rx_kind_e;
typedef struct {
    fake_rx_kind_e kind;
    int            arg;
    uint8_t        type;  // RX_STEP_PACKET: G_io_rx_buffer[0]
    const uint8_t *bytes;
    size_t         len;
    void (*fn)(void);
} fake_rx_step_t;
#define FAKE_SCRIPT_MAX 512u
typedef struct {
    fake_rx_step_t steps[FAKE_SCRIPT_MAX];
    uint32_t       n, next;
    uint32_t       recv_command_calls;  // calls of io_recv_command (the idle mode of the loop)
    uint32_t       apdu_rx_calls;       // calls of io_legacy_apdu_rx made by the app itself (the busy mode)
    uint32_t       io_init_calls;
} fake_rx_t;
extern fake_rx_t g_fake_rx;
void             fake_rx_add(fake_rx_step_t step);
void             fake_rx_tick(uint32_t count);
void             fake_rx_choice(bool confirm);
void             fake_rx_quit(void);
void             fake_rx_call(void (*fn)(void));
void             fake_rx_apdu(uint8_t type, const uint8_t *bytes, size_t len);

// ---- The jump back to the test: from the fake exit, or from the end of the script ----
#define FAKE_JMP_EXIT       1
#define FAKE_JMP_SCRIPT_END 2
extern jmp_buf  g_fake_jmp;
extern bool     g_fake_jmp_set;
extern int      g_fake_exit_code;
extern uint32_t g_fake_exit_calls;

// ---- The lock: os_perso_is_pin_set and os_global_pin_is_validated ----
typedef struct {
    bool     pin_set;    // a PIN is set (true after reset)
    bool     validated;  // ... and validated: the device is unlocked (true after reset)
    uint32_t queries;
} fake_lock_t;
extern fake_lock_t g_fake_lock;
bool               fake_locked(void);

// ---- The NVM: a writable copy that stands for the app's const object ----
#define FAKE_NVM_BYTES 89088u
typedef struct {
    uint8_t     bytes[FAKE_NVM_BYTES];
    uint32_t    writes;
    uint32_t    bad_writes;  // writes outside the copy: a fault on a device
    const void *object;      // the app's NVM object, whose address PIC() maps to the copy (set by the test)
} fake_nvm_t;
extern fake_nvm_t g_fake_nvm;

// ---- NBGL: the use case on screen, and the history ----
typedef enum {
    UC_NONE = 0,
    UC_HOME,
    UC_REVIEW,
    UC_REVIEW_BLIND,
    UC_ADDRESS,
    UC_CHOICE,
    UC_SPINNER,
    UC_STATUS
} fake_uc_e;
typedef struct {
    fake_uc_e kind;
    uint32_t  seq;
    // reviews
    nbgl_operationType_t              op_type;
    const nbgl_contentTagValueList_t *pairs;
    const nbgl_icon_details_t        *icon;
    const char                       *title;
    const char                       *sub_title;
    const char                       *finish_title;
    const char                       *address;
    nbgl_choiceCallback_t             choice;
    // choice
    const char *message;
    const char *sub_message;
    const char *confirm_text;
    const char *cancel_text;
    // spinner and status: the text copied (the app may reuse its buffer), and the pointer it was given
    char            text[64];
    const char     *text_ptr;
    bool            is_success;
    nbgl_callback_t quit;
    // home
    const char                   *app_name;
    const char                   *tagline;
    uint8_t                       init_page;
    const nbgl_genericContents_t *settings;
    const nbgl_contentInfoList_t *infos;
} fake_screen_t;
#define FAKE_SCREENS_MAX 256u
typedef struct {
    fake_screen_t now;                          // the use case on screen
    fake_uc_e     history[FAKE_SCREENS_MAX];    // every use case drawn since fake_sdk_reset(), in order
    char          texts[FAKE_SCREENS_MAX][64];  // its main text (title, message, spinner or status text, tagline)
    uint32_t      n;
} fake_nbgl_t;
extern fake_nbgl_t g_fake_nbgl;
/** The pair `index` of the review on screen as "item=value", or "" if there is none. */
const char *fake_pair(uint32_t index);
/** Presses the choice of the screen (a review, an address review, a choice): its callback, as a button event. */
void fake_press(bool confirm);
/** Ends a status screen (its 3 s or any button), or quits home: the quit callback. */
void fake_quit(void);

/** Clears every record and script; the device is unlocked; the NVM copy is zeroed. */
void fake_sdk_reset(void);
