# Host port: system compiler, ns timer.
CC ?= cc
PORT_CFLAGS = -O2
PORT_DEFS = -DBENCH_DEFAULT_N=11
PORT_SRCS = port/host/port.c
PORT_LDFLAGS =
PORT_LIBS =

# COUNT_KECCAK=1: count the Keccak-f[1600] permutations that each op really
# runs (ML-KEM, ML-DSA, SHAKE) and print them per op. Uses the libraries' own
# FIPS-202 backend hook (port/host/count_*.h), no vendored file is edited.
# Off by default; timings of such a build are not for comparison.
ifeq ($(COUNT_KECCAK),1)
BUILD_TAG = -count
PORT_DEFS += -DBENCH_COUNT_KECCAK=1
MLK_COUNT_DEFS = -DMLK_CONFIG_USE_NATIVE_BACKEND_FIPS202 -DMLK_CONFIG_FIPS202_BACKEND_FILE='"count_mlkem.h"' -I$(here)/port/host -I$(TP)/mlkem-native/mlkem/src
MLD_COUNT_DEFS = -DMLD_CONFIG_USE_NATIVE_BACKEND_FIPS202 -DMLD_CONFIG_FIPS202_BACKEND_FILE='"count_mldsa.h"' -I$(here)/port/host -I$(TP)/mldsa-native/mldsa/src
endif
