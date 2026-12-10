# Unit tests of the application shell (doc/DESIGN.md 12.2, WP3). The app's sources are compiled for the host with
# the fakes of unit-tests/app/fakes/ in place of the SDK: the headers there stand in for the SDK's of the same name
# (os.h, io.h, os_io.h, nbgl_use_case.h, glyphs.h, os_seed.h, lcx_sha3.h, lcx_rng.h, macros.h, main_std_app.h);
# fake_os.c implements the OS calls of the seed (the Keccak-256 with the engine's sponge of
# ledger-app/src/crypto/lsf.c), fake_sdk.c the answers, a script of events and packets, the NVM, the lock, the exit
# and the NBGL use cases, fake_engine.c the signing engine's interface.
#
#   test_seed_slip21, test_seed_flash, test_seed_test   seed.c (8.3) and key_state_refresh (8.4) as the default
#                                                        (SLIP-21), flash-seed and TEST builds have them
#   seed_kat                                             seed_kat.py --check: the known answers of 8.3 from the
#                                                        recovery phrases (hashlib, hmac, ref.py's Keccak-256)
#   test_app_slip21, test_app_noprecompute,              the dispatcher, the operation state machine and the pump,
#   test_app_flash, test_app_test                        the main loop, the exit, the home screen and the settings
#                                                        record (test_dispatcher.c, test_op.c, test_main.c), as the
#                                                        default build, the build without precomputation, the
#                                                        flash-seed build and the TEST build have them
#
# The tests of the shell parse APDUs and transactions with the SDK's lib_standard_app (parser.c, buffer.c and what
# it calls) and take the status words from the SDK's include/status_words.h: -DBOLOS_SDK=<dir>, else the
# environment's BOLOS_SDK (as unit-tests/tx).
set(LSF_APP_FAKES ${CMAKE_CURRENT_SOURCE_DIR}/fakes)
set(LSF_SEED_TEST_SOURCES
    test_seed.c
    ${LSF_APP_FAKES}/fake_os.c
    ${LSF_APP_SRC}/platform/seed.c
    ${LSF_APP_SRC}/crypto/lsf.c
    ${LSF_APP_SRC}/crypto/keccak.c
)
set(LSF_SEED_TEST_INCLUDES ${LSF_APP_FAKES} ${LSF_APP_SRC} ${LSF_APP_SRC}/crypto)

lsf_unit_test(
    NAME test_seed_slip21
    SOURCES ${LSF_SEED_TEST_SOURCES}
    INCLUDES ${LSF_SEED_TEST_INCLUDES}
    DEFINES LSF_TEST_MODE=0 LSF_SEED_STORED=0
)
lsf_unit_test(
    NAME test_seed_flash
    SOURCES ${LSF_SEED_TEST_SOURCES}
    INCLUDES ${LSF_SEED_TEST_INCLUDES}
    DEFINES LSF_TEST_MODE=0 LSF_SEED_STORED=1
)
lsf_unit_test(
    NAME test_seed_test
    SOURCES ${LSF_SEED_TEST_SOURCES}
    INCLUDES ${LSF_SEED_TEST_INCLUDES}
    DEFINES LSF_TEST_MODE=1 LSF_SEED_STORED=1
)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME seed_kat COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seed_kat.py --check)
else()
    message(WARNING "no Python 3: the test seed_kat is not added")
endif()

# ---- The application shell ----
if(NOT BOLOS_SDK)
    if(DEFINED ENV{BOLOS_SDK})
        set(BOLOS_SDK $ENV{BOLOS_SDK})
    else()
        message(FATAL_ERROR "unit-tests/app needs the SDK's lib_standard_app: pass -DBOLOS_SDK=<dir> or set BOLOS_SDK")
    endif()
endif()
if(NOT EXISTS ${BOLOS_SDK}/lib_standard_app/parser.c OR NOT EXISTS ${BOLOS_SDK}/include/status_words.h)
    message(FATAL_ERROR "no lib_standard_app/parser.c or include/status_words.h under BOLOS_SDK=${BOLOS_SDK}")
endif()
# The SDK's status words, alone: its include/ directory is not on the include path (the fakes stand in for it).
configure_file(${BOLOS_SDK}/include/status_words.h ${CMAKE_CURRENT_BINARY_DIR}/sdk-include/status_words.h COPYONLY)

set(LSF_SHELL_SOURCES
    test_main.c
    test_dispatcher.c
    test_op.c
    app_harness.c
    ${LSF_APP_FAKES}/fake_os.c
    ${LSF_APP_FAKES}/fake_sdk.c
    ${LSF_APP_FAKES}/fake_engine.c
    ${LSF_APP_SRC}/app_main.c
    ${LSF_APP_SRC}/apdu/dispatcher.c
    ${LSF_APP_SRC}/apdu/reassembly.c
    ${LSF_APP_SRC}/handler/generate_key.c
    ${LSF_APP_SRC}/handler/get_app_name.c
    ${LSF_APP_SRC}/handler/get_key_info.c
    ${LSF_APP_SRC}/handler/get_public_key.c
    ${LSF_APP_SRC}/handler/get_signature.c
    ${LSF_APP_SRC}/handler/get_version.c
    ${LSF_APP_SRC}/handler/sign_hash.c
    ${LSF_APP_SRC}/handler/sign_tx.c
    ${LSF_APP_SRC}/handler/test_cmds.c
    ${LSF_APP_SRC}/helper/send_response.c
    ${LSF_APP_SRC}/op/op.c
    ${LSF_APP_SRC}/platform/seed.c
    ${LSF_APP_SRC}/platform/store.c
    ${LSF_APP_SRC}/transaction/deserialize.c
    ${LSF_APP_SRC}/transaction/utils.c
    ${LSF_APP_SRC}/ui/menu_nbgl.c
    ${LSF_APP_SRC}/ui/nbgl_display_address.c
    ${LSF_APP_SRC}/ui/nbgl_display_keygen.c
    ${LSF_APP_SRC}/ui/nbgl_display_transaction.c
    ${LSF_APP_SRC}/ui/nbgl_progress.c
    ${LSF_APP_SRC}/ui/action/validate.c
    ${LSF_APP_SRC}/crypto/lsf.c
    ${LSF_APP_SRC}/crypto/keccak.c
    ${BOLOS_SDK}/lib_standard_app/parser.c
    ${BOLOS_SDK}/lib_standard_app/buffer.c
    ${BOLOS_SDK}/lib_standard_app/read.c
    ${BOLOS_SDK}/lib_standard_app/write.c
    ${BOLOS_SDK}/lib_standard_app/varint.c
    ${BOLOS_SDK}/lib_standard_app/bip32.c
)
# The fakes first: they stand in for the SDK headers of the same name, also for those of lib_standard_app.
set(LSF_SHELL_INCLUDES
    ${LSF_APP_FAKES}
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}/sdk-include
    ${LSF_APP_SRC}
    ${LSF_APP_SRC}/crypto
    ${LSF_APP_SRC}/apdu
    ${LSF_APP_SRC}/handler
    ${LSF_APP_SRC}/ui
    ${LSF_APP_SRC}/transaction
    ${BOLOS_SDK}/lib_standard_app
)
# What the app's Makefile and the SDK define for a device build.
set(LSF_SHELL_DEFINES
    TARGET_NANOS2
    MAJOR_VERSION=0 MINOR_VERSION=8 PATCH_VERSION=0
    "APPVERSION=\"0.8.0\""
    USE_OS_IO_STACK LSF_FAULT_HOOK=0 KECCAK_PERM=2
)

lsf_unit_test(
    NAME test_app_slip21
    SOURCES ${LSF_SHELL_SOURCES}
    INCLUDES ${LSF_SHELL_INCLUDES}
    DEFINES ${LSF_SHELL_DEFINES} "APPNAME=\"leanSPHINCS final\"" LSF_TEST_MODE=0 LSF_SEED_STORED=0 LSF_PRECOMPUTE=1
)
lsf_unit_test(
    NAME test_app_noprecompute
    SOURCES ${LSF_SHELL_SOURCES}
    INCLUDES ${LSF_SHELL_INCLUDES}
    DEFINES ${LSF_SHELL_DEFINES} "APPNAME=\"leanSPHINCS final\"" LSF_TEST_MODE=0 LSF_SEED_STORED=0 LSF_PRECOMPUTE=0
)
lsf_unit_test(
    NAME test_app_flash
    SOURCES ${LSF_SHELL_SOURCES}
    INCLUDES ${LSF_SHELL_INCLUDES}
    DEFINES ${LSF_SHELL_DEFINES} "APPNAME=\"leanSPHINCS final\"" LSF_TEST_MODE=0 LSF_SEED_STORED=1 LSF_PRECOMPUTE=1
)
lsf_unit_test(
    NAME test_app_test
    SOURCES ${LSF_SHELL_SOURCES}
    INCLUDES ${LSF_SHELL_INCLUDES}
    DEFINES ${LSF_SHELL_DEFINES} "APPNAME=\"leanSPHINCS final TEST\"" LSF_TEST_MODE=1 LSF_SEED_STORED=1
            LSF_PRECOMPUTE=1
)
