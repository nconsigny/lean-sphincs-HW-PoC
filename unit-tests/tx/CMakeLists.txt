# Unit tests of the transaction library (doc/DESIGN.md 12.2, WP2): the parser and the formatters of
# ledger-app/src/transaction/, the split reception of ledger-app/src/apdu/reassembly.c, and the cases of
# doc/TRANSACTION.md (tx_cases.h, written by tx_cases.py).
#
# The parser reads through lib_standard_app's buffer.h, so these tests compile the SDK's buffer.c and the files
# it calls (read.c, write.c, varint.c, bip32.c) for the host, and format.c to compare the amount with
# format_fpu64_trimmed. The SDK is -DBOLOS_SDK=<dir>, else the environment's BOLOS_SDK (set in Ledger's builder
# image, and so in the overlay and in the reusable unit-test workflow).
if(NOT BOLOS_SDK)
    if(DEFINED ENV{BOLOS_SDK})
        set(BOLOS_SDK $ENV{BOLOS_SDK})
    else()
        message(FATAL_ERROR "unit-tests/tx needs the SDK's lib_standard_app: pass -DBOLOS_SDK=<dir> or set BOLOS_SDK")
    endif()
endif()
if(NOT EXISTS ${BOLOS_SDK}/lib_standard_app/buffer.c)
    message(FATAL_ERROR "no lib_standard_app/buffer.c under BOLOS_SDK=${BOLOS_SDK}")
endif()

set(LSF_TX_SDK_SRC
    ${BOLOS_SDK}/lib_standard_app/buffer.c
    ${BOLOS_SDK}/lib_standard_app/read.c
    ${BOLOS_SDK}/lib_standard_app/write.c
    ${BOLOS_SDK}/lib_standard_app/varint.c
    ${BOLOS_SDK}/lib_standard_app/bip32.c
)
set(LSF_TX_SRC
    ${LSF_APP_SRC}/transaction/deserialize.c
    ${LSF_APP_SRC}/transaction/utils.c
)
set(LSF_TX_INCLUDES ${LSF_APP_SRC}/transaction ${LSF_APP_SRC}/apdu ${BOLOS_SDK}/lib_standard_app)

lsf_unit_test(
    NAME test_tx_parser
    SOURCES test_tx_parser.c ${LSF_TX_SRC} ${LSF_TX_SDK_SRC}
    INCLUDES ${LSF_TX_INCLUDES}
)
lsf_unit_test(
    NAME test_tx_utils
    SOURCES test_tx_utils.c ${LSF_APP_SRC}/transaction/utils.c ${BOLOS_SDK}/lib_standard_app/format.c
    INCLUDES ${LSF_TX_INCLUDES}
)
# test_reassembly.c includes reassembly.c itself, to check every byte of its static state after an error.
lsf_unit_test(
    NAME test_reassembly
    SOURCES test_reassembly.c
    INCLUDES ${LSF_TX_INCLUDES}
)
# The cases of doc/TRANSACTION.md, through the reception, the parser and the formatters; m checked with the
# signing engine's Keccak-256 (lsf.c's sponge), which tx_cases.py's m (ref.py's Keccak) does not depend on.
lsf_unit_test(
    NAME test_tx_cases
    SOURCES test_tx_cases.c ${LSF_TX_SRC} ${LSF_APP_SRC}/apdu/reassembly.c ${LSF_TX_SDK_SRC}
            ${LSF_APP_SRC}/crypto/lsf.c ${LSF_APP_SRC}/crypto/keccak.c
    INCLUDES ${LSF_TX_INCLUDES} ${LSF_APP_SRC}/crypto ${CMAKE_CURRENT_SOURCE_DIR}
)

# tx_cases.h, doc/TRANSACTION.md's cases and the fuzzers' seeds are what tx_cases.py writes today.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME tx_cases_up_to_date COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tx_cases.py --check)
else()
    message(WARNING "no Python 3: the test tx_cases_up_to_date is not added")
endif()
