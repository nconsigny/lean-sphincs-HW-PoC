#include <stdint.h>  // uint*_t

#include "io.h"
#include "os.h"  // PIC

#include "constants.h"
#include "get_app_name.h"
#include "sw.h"

_Static_assert(APPNAME_LEN < MAX_APPNAME_LEN, "APPNAME must be at most 64 characters!");

int handler_get_app_name(void) {
    return io_send_response_pointer((const uint8_t *) PIC(APPNAME), APPNAME_LEN, SWO_SUCCESS);
}
