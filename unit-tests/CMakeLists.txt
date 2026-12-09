# Unit tests of the app (doc/DESIGN.md 12.2): a plain CMake project on cmocka, built for the host.
#
#   cmake -B build -S unit-tests && cmake --build build && ctest --test-dir build --output-on-failure
#
# run inside the builder image through scripts/in-rootfs-overlay.sh (cmocka, gcc with ASan and UBSan are in
# the image). Each sub-directory belongs to one work package and is added when it exists:
#
#   tx/       the transaction parser, its formatters and the split reception
#   engine/   the signing engine's slice rule, abort and wipe, gate helpers, check-bit encodings
#   app/      the dispatcher, op with fakes, the seed derivation (fakes in app/fakes/)
#
# A sub-directory declares its tests with lsf_unit_test(), which gives every test the flags of 12.2 and
# links cmocka:
#
#   lsf_unit_test(NAME test_x SOURCES test_x.c ../../ledger-app/src/... [INCLUDES dir...] [DEFINES NAME=value...])
cmake_minimum_required(VERSION 3.16)
project(LSF_UNIT_TESTS
    DESCRIPTION "Unit tests of the leanSPHINCS Ledger app"
    LANGUAGES C
)

enable_testing()

find_path(CMOCKA_INCLUDE_DIR NAMES cmocka.h REQUIRED)
find_library(CMOCKA_LIBRARY NAMES cmocka REQUIRED)

# The app's sources, for the sub-directories.
set(LSF_APP_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../ledger-app/src)

# The flags of doc/DESIGN.md 12.2. -fno-sanitize-recover=all makes a sanitizer report end the test with a
# failure (by default UBSan prints and goes on); -fno-omit-frame-pointer gives readable reports.
set(LSF_UT_FLAGS
    -Wall -Wextra -Werror -g -O0 --coverage
    -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
)
set(LSF_UT_LINK_FLAGS --coverage -fsanitize=address,undefined)

function(lsf_unit_test)
    cmake_parse_arguments(UT "" "NAME" "SOURCES;INCLUDES;DEFINES" ${ARGN})
    if(NOT UT_NAME OR NOT UT_SOURCES)
        message(FATAL_ERROR "lsf_unit_test needs NAME and SOURCES")
    endif()
    add_executable(${UT_NAME} ${UT_SOURCES})
    set_target_properties(${UT_NAME} PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)
    target_include_directories(${UT_NAME} PRIVATE ${UT_INCLUDES} ${CMOCKA_INCLUDE_DIR})
    target_compile_definitions(${UT_NAME} PRIVATE ${UT_DEFINES})
    target_compile_options(${UT_NAME} PRIVATE ${LSF_UT_FLAGS})
    target_link_options(${UT_NAME} PRIVATE ${LSF_UT_LINK_FLAGS})
    target_link_libraries(${UT_NAME} PRIVATE ${CMOCKA_LIBRARY})
    add_test(NAME ${UT_NAME} COMMAND ${UT_NAME})
endfunction()

foreach(dir tx engine app)
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/${dir}/CMakeLists.txt)
        add_subdirectory(${dir})
    endif()
endforeach()
