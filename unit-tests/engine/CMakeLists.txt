# Unit tests of the signing engine (doc/DESIGN.md 12.2): ledger-app/src/crypto/lsf_dev.c over lsf.c, with a
# byte array for a store. The test file includes lsf_dev.c itself, so that it reaches the static helpers of
# the slice rule. Built twice: with the statistics of the TEST builds and without them, as the default build
# has the engine.
set(LSF_ENGINE_SOURCES
    test_engine_slices.c
    ${LSF_APP_SRC}/crypto/lsf.c
    ${LSF_APP_SRC}/crypto/keccak.c
)

lsf_unit_test(
    NAME test_engine_slices
    SOURCES ${LSF_ENGINE_SOURCES}
    INCLUDES ${LSF_APP_SRC}/crypto
    DEFINES LSF_STATS=1
)

lsf_unit_test(
    NAME test_engine_slices_no_stats
    SOURCES ${LSF_ENGINE_SOURCES}
    INCLUDES ${LSF_APP_SRC}/crypto
    DEFINES LSF_STATS=0
)
