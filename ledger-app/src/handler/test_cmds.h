#pragma once

// The TEST builds' command set under CLA 0xE1 (doc/DESIGN.md 4.5): app 0.7.0's commands, bit for bit. Compiled only
// in TEST builds (LSF_TEST_MODE=1): scripts/build.sh fails if the default build's ELF holds lsf_test_dispatch.

#if !LSF_TEST_MODE
#error "the test commands exist in TEST builds only"
#endif

#include "parser.h"  // command_t

/**
 * One command of CLA 0xE1.
 *
 * @return what the io_send_* of its answer returned.
 */
int lsf_test_dispatch(const command_t *cmd);
