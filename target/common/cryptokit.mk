# Bench only (lanes/uart-tls-case/cryptokit): the TLS crypto benchmark kit
# (repro/tls-crypto-bench) compiled into the ultimate application, run by a REST call
# (software/bench/cryptokit/crypto_bench.cc). Included by the Makefile of the product
# before rules.mk, after OPTIONS, LIBS and SRCS_CC are set; the product sets
# CRYPTOKIT_ARCH_DEFS (the timer description, see port/u64/u64_port.h of the kit).
#
#   CRYPTOKIT=0|1        default 0: nothing of this is built, the image is the parent's
#   CRYPTOKIT_CONFIG     kit configuration: default or small (elliptic curve tables)
#   CRYPTOKIT_OPT        optimisation flag for the kit objects, e.g. -O2; empty = the
#                        firmware's own (-Os)
CRYPTOKIT ?= 0
CRYPTOKIT_CONFIG ?= default
CRYPTOKIT_OPT ?=
ifeq ($(CRYPTOKIT),1)
# this file comes before rules.mk: its first rule must not become the default goal
.DEFAULT_GOAL := all
CRYPTOKIT_DIR = $(PATH_SW)/bench/cryptokit
CRYPTOKIT_OUT = $(abspath $(OUTPUT))/cryptokit
CRYPTOKIT_CFLAGS = $(if $(CRYPTOKIT_OPT),$(subst -Os,$(CRYPTOKIT_OPT),$(COPTIONS)),$(COPTIONS))
CRYPTOKIT_CFLAGS_FLAT = $(strip $(CRYPTOKIT_CFLAGS))
OPTIONS += -DCRYPTOKIT=1 $(CRYPTOKIT_ARCH_DEFS)
SRCS_CC += crypto_bench.cc
VPATH += $(CRYPTOKIT_DIR) $(CRYPTOKIT_DIR)/kit/port/u64
LIBS2 += $(CRYPTOKIT_OUT)/libcryptokit.a $(CRYPTOKIT_OUT)/libmbedcrypto.a
LIBS += $(CRYPTOKIT_OUT)/libcryptokit.a $(CRYPTOKIT_OUT)/libmbedcrypto.a

# The kit library is built (with the firmware's compiler and flags) in the gitinfo phase,
# before any object of the application is compiled; the flags go into a header for the result text.
gitinfo::
	@test -f $(CRYPTOKIT_DIR)/kit/Makefile || { echo "software/bench/cryptokit/kit is missing: run sync_kit.sh"; exit 1; }
	@mkdir -p $(OUTPUT) $(CRYPTOKIT_OUT)
	@printf '/* Generated file, do not edit. */\n#define CRYPTOKIT_CFLAGS_STR "%s"\n#define CRYPTOKIT_CONFIG_STR "%s"\n#define CRYPTOKIT_KIT_COMMIT_STR "%s"\n' \
	    '$(CRYPTOKIT_CFLAGS_FLAT)' '$(CRYPTOKIT_CONFIG)' "`cat $(CRYPTOKIT_DIR)/kit/KIT_COMMIT`" > $(OUTPUT)/cryptokit_flags.h
	@$(MAKE) -C $(CRYPTOKIT_DIR)/kit -f port/u64/lib.mk lib BUILD=$(CRYPTOKIT_OUT) CONFIG=$(CRYPTOKIT_CONFIG) U64_TAG=$(CRYPTOKIT_CONFIG) \
	    KIT_COMMIT="`cat $(CRYPTOKIT_DIR)/kit/KIT_COMMIT | cut -c1-12`" \
	    U64_CC=$(CC) U64_AR=$(CROSS)ar U64_CFLAGS='$(CRYPTOKIT_CFLAGS)' U64_DEFS='$(CRYPTOKIT_ARCH_DEFS)' > $(OUTPUT)/cryptokit_build.log 2>&1 || { tail -40 $(OUTPUT)/cryptokit_build.log; exit 1; }
endif
