# Unit tests of the application shell (doc/DESIGN.md 12.2, WP3). The app's sources are compiled for the host with
# the fakes of unit-tests/app/fakes/ in place of the SDK: the headers there stand in for the SDK's of the same name
# (os_seed.h, lcx_sha3.h, lcx_rng.h, macros.h, main_std_app.h), and fake_os.c implements the OS calls (the Keccak-256
# with the engine's sponge of ledger-app/src/crypto/lsf.c).
#
#   test_seed_slip21, test_seed_flash, test_seed_test   seed.c (8.3) and key_state_refresh (8.4) as the default
#                                                        (SLIP-21), flash-seed and TEST builds have them
#   seed_kat                                             seed_kat.py --check: the known answers of 8.3 from the
#                                                        recovery phrases (hashlib, hmac, ref.py's Keccak-256)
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
