# Everything of the kit is compiled into this one component: the portable
# core (../../../core), the two PQ libraries from ../../../third_party (run
# ../../../fetch.sh first) and the port files in this directory.
set(kit ${CMAKE_CURRENT_LIST_DIR}/../../..)
get_filename_component(kit ${kit} ABSOLUTE)

# Library tags for the header, from VERSIONS.
file(STRINGS ${kit}/VERSIONS versions REGEX "^(MLKEM|MLDSA)_TAG=")
foreach(l ${versions})
    string(REGEX REPLACE "^([A-Z]+)_TAG=(.*)$" "\\1;\\2" kv ${l})
    list(GET kv 0 k)
    list(GET kv 1 v)
    set(TAG_${k} ${v})
endforeach()

if(NOT EXISTS ${kit}/third_party/mlkem-native/mlkem/mlkem_native.c)
    message(FATAL_ERROR "third_party/ is empty: run ./fetch.sh in the kit directory first")
endif()

idf_component_register(
    SRCS port.c idf_info.c bench_main_idf.c
         ${kit}/core/bench_table.c ${kit}/core/ops_classic.c
         w_mlkem.c w_ops_mlkem.c w_mldsa65.c w_mldsa87.c w_ops_mldsa65.c w_ops_mldsa87.c
    INCLUDE_DIRS .
    PRIV_INCLUDE_DIRS ${kit}/core
    PRIV_REQUIRES mbedtls esp_driver_uart esp_hw_support esp_system esp_timer)

set(mlk ${kit}/third_party/mlkem-native/mlkem)
set(mld ${kit}/third_party/mldsa-native/mldsa)
set_source_files_properties(w_mlkem.c w_ops_mlkem.c PROPERTIES INCLUDE_DIRECTORIES "${mlk}")
set_source_files_properties(w_mldsa65.c w_mldsa87.c w_ops_mldsa65.c w_ops_mldsa87.c PROPERTIES INCLUDE_DIRECTORIES "${mld}")
set_source_files_properties(${kit}/core/ops_classic.c PROPERTIES COMPILE_DEFINITIONS BENCH_MBEDTLS_4X=1)
set_source_files_properties(bench_main_idf.c idf_info.c PROPERTIES COMPILE_DEFINITIONS
    "BENCH_MLKEM_TAG=\"${TAG_MLKEM}\";BENCH_MLDSA_TAG=\"${TAG_MLDSA}\"")

# Kit commit for the header: build.sh computes it on the host (the container
# cannot see the git directory) and passes it in BENCH_KIT_COMMIT.
if(DEFINED ENV{BENCH_KIT_COMMIT})
    set(kit_commit $ENV{BENCH_KIT_COMMIT})
else()
    set(kit_commit unknown)
endif()
set_source_files_properties(bench_main_idf.c PROPERTIES COMPILE_DEFINITIONS
    "BENCH_KIT_COMMIT=\"${kit_commit}\";BENCH_MLKEM_TAG=\"${TAG_MLKEM}\";BENCH_MLDSA_TAG=\"${TAG_MLDSA}\"")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function)

# BENCH_CORRUPT_VECTORS=1 in the environment: flip one bit of every expected
# result (the "wrong vector is reported" demonstration, see the README).
if("$ENV{BENCH_CORRUPT_VECTORS}" STREQUAL "1")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE BENCH_CORRUPT_VECTORS=1)
endif()

# build.sh derives the engine lines of the header from the first link and
# passes the directory of the generated engines.h in the second pass.
if(BENCH_ENGINES_DIR)
    target_include_directories(${COMPONENT_LIB} PRIVATE ${BENCH_ENGINES_DIR})
    target_compile_definitions(${COMPONENT_LIB} PRIVATE BENCH_HAVE_ENGINES=1)
endif()
