# TLS crypto benchmark kit. GNU make 3.81 or newer.
#
#   ./fetch.sh                      download the pinned sources (once)
#   make host CONFIG=small          build + run on this machine
#   make rv32im CONFIG=default      build + run under QEMU (needs the riscv
#                                   toolchain and qemu, see docker/)
#   make PORT=host CONFIG=default build      only build
#
# Variables: PORT (host|rv32im), CONFIG (small|default), ARGS (bench options,
# for example ARGS="--json --op sha256_1k").
PORT   ?= host
CONFIG ?= default
ARGS   ?=

here := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
include $(here)/VERSIONS
include $(here)/port/$(PORT)/port.mk

TP     := $(here)/third_party
BUILD  := $(here)/build/$(PORT)-$(CONFIG)$(BUILD_TAG)-$(shell uname -s)-$(shell uname -m)
BIN    := $(BUILD)/bench

ifeq ($(CONFIG),small)
ECP_SMALL := 1
else ifeq ($(CONFIG),default)
ECP_SMALL := 0
else
$(error CONFIG must be small or default)
endif

KIT_COMMIT := $(shell cd $(here) && git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell cd $(here) && git status --porcelain -- . 2>/dev/null | grep -q . && echo -dirty)

COMMON_CFLAGS = $(PORT_CFLAGS) -ffunction-sections -fdata-sections -Wall -Wno-unused-function
MBED_DEFS = -DMBEDTLS_CONFIG_FILE='"bench_mbedtls_config.h"' -DBENCH_ECP_SMALL=$(ECP_SMALL)
MBED_INC  = -I$(here)/config -I$(TP)/mbedtls/include -I$(TP)/mbedtls/library
MLK_DEFS  = -DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NAMESPACE_PREFIX=mlkem768 -DMLK_CONFIG_NO_RANDOMIZED_API $(MLK_COUNT_DEFS)
MLK_INC   = -I$(TP)/mlkem-native/mlkem
define MLD_DEFS
-DMLD_CONFIG_PARAMETER_SET=$(1) -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa$(1) -DMLD_CONFIG_NO_RANDOMIZED_API -DBENCH_MLDSA_SET=$(1) $(MLD_COUNT_DEFS)
endef
MLD_INC   = -I$(TP)/mldsa-native/mldsa
CORE_INC  = -I$(here)/core
CORE_HDRS = $(wildcard $(here)/core/*.h)

CC_NAME_CMD = $(CC) --version | head -n 1
INFO_DEFS = -DBENCH_KIT_COMMIT='"$(KIT_COMMIT)"' -DBENCH_CONFIG_NAME='"$(CONFIG)"' \
            -DBENCH_MBEDTLS_TAG='"$(MBEDTLS_TAG)"' -DBENCH_MLKEM_TAG='"$(MLKEM_TAG)"' -DBENCH_MLDSA_TAG='"$(MLDSA_TAG)"'

MBED_SRCS := $(wildcard $(TP)/mbedtls/library/*.c)
MBED_OBJS := $(patsubst $(TP)/mbedtls/library/%.c,$(BUILD)/mbedtls/%.o,$(MBED_SRCS))

CORE_OBJS = $(BUILD)/bench_main.o $(BUILD)/bench_info.o $(BUILD)/bench_table.o \
            $(BUILD)/ops_classic.o $(BUILD)/ops_mlkem.o $(BUILD)/ops_mldsa65.o $(BUILD)/ops_mldsa87.o \
            $(BUILD)/mlkem.o $(BUILD)/mldsa65.o $(BUILD)/mldsa87.o \
            $(BUILD)/libmbedcrypto.a
PORT_OBJS = $(addprefix $(BUILD)/,$(addsuffix .o,$(basename $(PORT_SRCS))))

.PHONY: all build run host rv32im clean
all: build
build: $(BIN)

$(BUILD)/cflags.txt: FORCE
	@mkdir -p $(BUILD)
	@echo '$(CC): $(shell $(CC) --version | head -n 1): $(COMMON_CFLAGS) $(PORT_DEFS) $(BENCH_EXTRA)' > $@.new; cmp -s $@.new $@ && rm $@.new || mv $@.new $@
# ARGS is compiled into the port's main(): rebuild the port objects (only
# those) when it changes.
$(BUILD)/args.txt: FORCE
	@mkdir -p $(BUILD)
	@echo '$(ARGS)' > $@.new; cmp -s $@.new $@ && rm $@.new || mv $@.new $@
# The kit commit is compiled into the header: rebuild bench_main.o when it changes.
$(BUILD)/commit.txt: FORCE
	@mkdir -p $(BUILD)
	@echo '$(KIT_COMMIT)' > $@.new; cmp -s $@.new $@ && rm $@.new || mv $@.new $@
# Library tags and commits (VERSIONS, or MBEDTLS_TAG=... on the command line)
# are compiled into the header.
$(BUILD)/versions.txt: FORCE
	@mkdir -p $(BUILD)
	@echo '$(MBEDTLS_TAG) $(MBEDTLS_COMMIT) $(MLKEM_TAG) $(MLKEM_COMMIT) $(MLDSA_TAG) $(MLDSA_COMMIT)' > $@.new; cmp -s $@.new $@ && rm $@.new || mv $@.new $@
FORCE:

CFLAGS_ONE = $(COMMON_CFLAGS) $(PORT_DEFS) $(BENCH_EXTRA)

$(BUILD)/mbedtls/%.o: $(TP)/mbedtls/library/%.c $(BUILD)/cflags.txt
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_ONE) $(MBED_DEFS) $(MBED_INC) -c $< -o $@
$(BUILD)/libmbedcrypto.a: $(MBED_OBJS)
	rm -f $@; $(AR) rcs $@ $^

$(BUILD)/bench_main.o: core/bench_main.c $(CORE_HDRS) $(BUILD)/cflags.txt $(BUILD)/commit.txt $(BUILD)/versions.txt
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(INFO_DEFS) -DBENCH_CC_NAME='"$(shell $(CC_NAME_CMD))"' \
	  -DBENCH_CC_FLAGS='"$(CFLAGS_ONE)"' -c $< -o $@
$(BUILD)/bench_info.o: core/bench_info.c $(CORE_HDRS) $(BUILD)/cflags.txt $(BUILD)/versions.txt $(TP)/mbedtls/include/mbedtls/version.h $(TP)/mbedtls/include/mbedtls/build_info.h
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(MBED_DEFS) $(MBED_INC) $(INFO_DEFS) -c $< -o $@
$(BUILD)/bench_table.o: core/bench_table.c $(CORE_HDRS)
	$(CC) $(CFLAGS_ONE) $(CORE_INC) -c $< -o $@
$(BUILD)/ops_classic.o: core/ops_classic.c $(CORE_HDRS) $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(MBED_DEFS) $(MBED_INC) $(BENCH_EXTRA) -c $< -o $@
$(BUILD)/ops_mlkem.o: core/ops_mlkem.c $(CORE_HDRS) $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(MLK_DEFS) $(MLK_INC) $(BENCH_EXTRA) -c $< -o $@
$(BUILD)/ops_mldsa65.o: core/ops_mldsa.c $(CORE_HDRS) $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(call MLD_DEFS,65) $(MLD_INC) $(BENCH_EXTRA) -c $< -o $@
$(BUILD)/ops_mldsa87.o: core/ops_mldsa.c $(CORE_HDRS) $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(call MLD_DEFS,87) $(MLD_INC) $(BENCH_EXTRA) -c $< -o $@
$(BUILD)/mlkem.o: $(TP)/mlkem-native/mlkem/mlkem_native.c $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(MLK_DEFS) $(MLK_INC) -c $< -o $@
$(BUILD)/mldsa65.o: $(TP)/mldsa-native/mldsa/mldsa_native.c $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(call MLD_DEFS,65) $(MLD_INC) -c $< -o $@
$(BUILD)/mldsa87.o: $(TP)/mldsa-native/mldsa/mldsa_native.c $(BUILD)/cflags.txt
	$(CC) $(CFLAGS_ONE) $(call MLD_DEFS,87) $(MLD_INC) -c $< -o $@

$(BUILD)/port/%.o: port/%.c $(BUILD)/cflags.txt $(BUILD)/args.txt
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_ONE) $(CORE_INC) $(PORT_EXTRA_CFLAGS) -DBENCH_ARGS='"$(ARGS)"' -c $< -o $@
$(BUILD)/port/%.o: port/%.S $(BUILD)/cflags.txt
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_ONE) -c $< -o $@

$(BIN): $(CORE_OBJS) $(PORT_OBJS)
	$(CC) $(CFLAGS_ONE) $(PORT_LDFLAGS) $^ $(PORT_LIBS) -o $@
	$(PORT_POST)


run: build
	$(PORT_RUN)

host rv32im:
	$(MAKE) PORT=$@ CONFIG=$(CONFIG) ARGS='$(ARGS)' run

clean:
	rm -rf $(here)/build
