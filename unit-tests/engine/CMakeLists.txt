# Unit tests of the signing engine (doc/DESIGN.md 12.2): ledger-app/src/crypto/lsf_dev.c over lsf.c, with a
# byte array for a store. Each test file includes lsf_dev.c itself (through engine_fixture.h), so that it
# reaches the static helpers: the slice rule, the check bits, the release gate. Each is built twice: with the
# statistics of the TEST builds and without them, as the default build has the engine. Each is a harness of the tests
# (LSF_TEST_HARNESS: lsf_dev.h).
set(LSF_ENGINE_CORE
    ${LSF_APP_SRC}/crypto/lsf.c
    ${LSF_APP_SRC}/crypto/keccak.c
)

foreach(LSF_ENGINE_TEST test_engine_slices test_engine_approval test_engine_seed test_engine_keygen)
    lsf_unit_test(
        NAME ${LSF_ENGINE_TEST}
        SOURCES ${LSF_ENGINE_TEST}.c ${LSF_ENGINE_CORE}
        INCLUDES ${LSF_APP_SRC}/crypto ${CMAKE_CURRENT_SOURCE_DIR}
        DEFINES LSF_STATS=1 LSF_TEST_HARNESS=1
    )
    lsf_unit_test(
        NAME ${LSF_ENGINE_TEST}_no_stats
        SOURCES ${LSF_ENGINE_TEST}.c ${LSF_ENGINE_CORE}
        INCLUDES ${LSF_APP_SRC}/crypto ${CMAKE_CURRENT_SOURCE_DIR}
        DEFINES LSF_STATS=0 LSF_TEST_HARNESS=1
    )
endforeach()

# The seed's tests also as the SLIP-21 build has the engine: no seed in the store (LSF_SEED_STORED=0, mode 'S').
lsf_unit_test(
    NAME test_engine_seed_not_stored
    SOURCES test_engine_seed.c ${LSF_ENGINE_CORE}
    INCLUDES ${LSF_APP_SRC}/crypto ${CMAKE_CURRENT_SOURCE_DIR}
    DEFINES LSF_STATS=0 LSF_SEED_STORED=0 LSF_TEST_HARNESS=1
)
