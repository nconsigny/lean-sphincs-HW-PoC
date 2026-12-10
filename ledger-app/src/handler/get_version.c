#include <stdint.h>  // uint*_t

#include "io.h"

#include "constants.h"
#include "get_version.h"
#include "sw.h"

_Static_assert(APPVERSION_LEN == 3, "Length of (MAJOR || MINOR || PATCH) must be 3!");
_Static_assert(MAJOR_VERSION >= 0 && MAJOR_VERSION <= 255, "MAJOR version must be between 0 and 255!");
_Static_assert(MINOR_VERSION >= 0 && MINOR_VERSION <= 255, "MINOR version must be between 0 and 255!");
_Static_assert(PATCH_VERSION >= 0 && PATCH_VERSION <= 255, "PATCH version must be between 0 and 255!");

int handler_get_version(void) {
    const uint8_t v[APPVERSION_LEN] = {(uint8_t) MAJOR_VERSION, (uint8_t) MINOR_VERSION, (uint8_t) PATCH_VERSION};
    return io_send_response_pointer(v, sizeof(v), SWO_SUCCESS);
}
