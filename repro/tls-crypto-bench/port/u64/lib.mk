# make -f port/u64/lib.mk U64_TAG=... U64_CC=... U64_AR=... U64_CFLAGS=... U64_DEFS=... CONFIG=default
# Builds $(BUILD)/libcryptokit.a (kit core, ops, mlkem, mldsa, the u64 port) and
# $(BUILD)/libmbedcrypto.a. The firmware links both.
PORT := u64
include $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)/Makefile
LIBKIT = $(BUILD)/libcryptokit.a
.PHONY: lib
lib: $(LIBKIT) $(BUILD)/libmbedcrypto.a
$(LIBKIT): $(filter-out %.a,$(CORE_OBJS)) $(PORT_OBJS)
	rm -f $@; $(AR) rcs $@ $^
