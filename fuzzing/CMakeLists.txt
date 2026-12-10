# Fuzzing of the transaction library (doc/DESIGN.md 12.5, WP2), in the layout of Ledger's app-boilerplate
# (fuzzing/): libFuzzer with ASan and UBSan, two targets.
#
#   fuzz_tx_parser   transaction_deserialize and, on success, every formatter
#   fuzz_reassembly  a byte string read as a sequence of P1, P2, Lc, data into rx_push
#
# Build with Clang (the builder image has it and compiler-rt; run through scripts/in-rootfs-overlay.sh):
#
#   cmake -DCMAKE_C_COMPILER=clang -B fuzzing/build -S fuzzing && cmake --build fuzzing/build
#   mkdir -p fuzzing/build/corpus-tx && fuzzing/build/fuzz_tx_parser -max_total_time=60 \
#       fuzzing/build/corpus-tx fuzzing/corpus/tx_parser
#
# The SDK (for lib_standard_app's buffer.c and format.c) is -DBOLOS_SDK=<dir>, else the environment's BOLOS_SDK.
# With ClusterFuzzLite's LIB_FUZZING_ENGINE set, its flags are used instead (as the boilerplate does).
cmake_minimum_required(VERSION 3.16)
project(LSF_FUZZING
    DESCRIPTION "Fuzzing of the leanSPHINCS app's transaction parser and split reception"
    LANGUAGES C
)

if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "the fuzzers need Clang: -DCMAKE_C_COMPILER=clang")
endif()
if(${CMAKE_SOURCE_DIR} STREQUAL ${CMAKE_BINARY_DIR})
    message(FATAL_ERROR "in-source builds are not allowed: use -B <build directory>")
endif()
if(NOT BOLOS_SDK)
    if(DEFINED ENV{BOLOS_SDK})
        set(BOLOS_SDK $ENV{BOLOS_SDK})
    else()
        message(FATAL_ERROR "the fuzzers need the SDK's lib_standard_app: pass -DBOLOS_SDK=<dir> or set BOLOS_SDK")
    endif()
endif()
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Debug")
endif()

if(DEFINED ENV{LIB_FUZZING_ENGINE})
    set(LSF_FUZZ_FLAGS_ "$ENV{LIB_FUZZING_ENGINE} $ENV{CFLAGS}")
else()
    set(LSF_FUZZ_FLAGS_ "-g -O1 -Wall -Wextra -Werror -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer")
endif()
separate_arguments(LSF_FUZZ_FLAGS UNIX_COMMAND "${LSF_FUZZ_FLAGS_}")

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(LSF_APP_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../ledger-app/src)
set(LSF_SDK_LIB ${BOLOS_SDK}/lib_standard_app)

# The SDK's files, built with the same sanitizers but without the fuzzer's own instrumentation of warnings.
add_library(lsf_fuzz_sdk STATIC
    ${LSF_SDK_LIB}/buffer.c ${LSF_SDK_LIB}/read.c ${LSF_SDK_LIB}/write.c ${LSF_SDK_LIB}/varint.c
    ${LSF_SDK_LIB}/bip32.c ${LSF_SDK_LIB}/format.c
)
target_include_directories(lsf_fuzz_sdk PUBLIC ${LSF_SDK_LIB})
target_compile_options(lsf_fuzz_sdk PRIVATE -g -O1 -fsanitize=fuzzer-no-link,address,undefined
                       -fno-sanitize-recover=all -fno-omit-frame-pointer)

add_executable(fuzz_tx_parser fuzz_tx_parser.c ${LSF_APP_SRC}/transaction/deserialize.c
               ${LSF_APP_SRC}/transaction/utils.c)
add_executable(fuzz_reassembly fuzz_reassembly.c ${LSF_APP_SRC}/apdu/reassembly.c)
foreach(target fuzz_tx_parser fuzz_reassembly)
    target_include_directories(${target} PRIVATE ${LSF_APP_SRC}/transaction ${LSF_APP_SRC}/apdu)
    target_compile_options(${target} PRIVATE ${LSF_FUZZ_FLAGS})
    target_link_options(${target} PRIVATE ${LSF_FUZZ_FLAGS})
    target_link_libraries(${target} PRIVATE lsf_fuzz_sdk)
endforeach()
