# TLS in software on the RiscV CPU (system/tls_startup.h, io/wifi/tls_local.cc). Included by a product's application
# Makefile, after its own source lists, PATH_INC and LIBS, and before common/rules.mk.
#
#   TLS_SOFT=none (default) | mbedtls | wolfssl | both
#       wolfssl and both are refused until the wolfSSL session engine is in the tree.
#   ENGINE_DETECT=0 (default: never an engine, so no TLS in software) | 1 (TRNG present) | 2 | 3, see
#       system/engine_detect.h
#   TLS_BACKEND_CHOICE=1   bench builds: the setting "TLS Back End (bench)" in the network settings
#   TLS_MBEDTLS_DIR        the Mbed TLS 4.1.2 release (mbedtls/fetch_mbedtls.sh)
#   TLS_TFPSA_DIR          the patched TF-PSA-Crypto made from it (mbedtls/prepare_tfpsa.sh)
#
# With none, nothing is added. Make does not see a changed switch: start from "make clean".
#
# Our files that need only the library's headers are ordinary objects of the application. The libraries and the
# session engine with its port go into $(OUTPUT)/libtls_soft.a, since the engine needs the port's stand-in headers
# (system/tls_port) before the firmware's, and the libraries' file names would clash with the firmware's. A second
# engine of wifi/tls/tls_engine.h replaces TLS_ENGINE_SRCS and TLS_LIB_SRCS.

TLS_SOFT ?= none
ENGINE_DETECT ?= 0
TLS_BACKEND_CHOICE ?= 0

ifeq ($(filter $(TLS_SOFT),none mbedtls wolfssl both),)
$(error TLS_SOFT is none, mbedtls, wolfssl or both, not "$(TLS_SOFT)")
endif
ifneq ($(filter $(TLS_SOFT),wolfssl both),)
$(error TLS_SOFT=$(TLS_SOFT) cannot be built yet: the wolfSSL session engine is not in this tree. Use mbedtls or none)
endif

ifeq ($(TLS_SOFT),mbedtls)

ifeq ($(and $(TLS_MBEDTLS_DIR),$(TLS_TFPSA_DIR)),)
$(error TLS_SOFT=$(TLS_SOFT) needs TLS_MBEDTLS_DIR (the release) and TLS_TFPSA_DIR (mbedtls/prepare_tfpsa.sh))
endif
ifeq ($(ENGINE_DETECT),0)
$(warning TLS_SOFT=$(TLS_SOFT) with ENGINE_DETECT=0: this image never uses TLS in software)
endif

SRCS_C  += tls_startup.c tls_platform.c engine_detect.c field_engine.c ecc_engine.c ecc_fe.c x25519_fe.c
SRCS_C  += tls_startup_mbedtls.c tls_platform_mbedtls.c ecc_psa_driver.c ecc_psa_wiring.c tls_drbg_check.c
SRCS_CC += tls_time.cc tls_local.cc
# the entropy callback hashes with the library's SHA-512
SRCS_C  += trng_hash_mbedtls.c

OPTIONS += -DENGINE_DETECT=$(ENGINE_DETECT) -DFIELD_ENGINE_EXTERNAL_LOCK
# The UCI Network worker runs the handshakes (network_target.cc). Deepest stack
# below the library calls measured on a C64 Ultimate, P-256 and P-384 chains:
# wolfSSL 4,264 bytes, Mbed TLS 3,432. The caller's frames and RSA come on top.
OPTIONS += -DNET_WORKER_STACK_BYTES=16384
# The C64 Ultimate's image ends about 100 KB under the end of its memory region (linker.x), most of it the heap. TLS
# in software does not fit above that, so these builds have a smaller heap: 7.5 MiB instead of 8.
TLS_HEAP_BYTES ?= 0x780000
OPTIONS += -DconfigTOTAL_HEAP_SIZE=$(TLS_HEAP_BYTES)
ifeq ($(TLS_BACKEND_CHOICE),1)
OPTIONS += -DTLS_BACKEND_CHOICE=1
endif
OPTIONS += -DTLS_SOFT_MBEDTLS=1 -I$(PATH_SW)/system/mbedtls
OPTIONS += -DMBEDTLS_CONFIG_FILE='"u1541_mbedtls_config.h"' -DTF_PSA_CRYPTO_CONFIG_FILE='"u1541_crypto_config.h"'
OPTIONS += $(addprefix -I,$(TLS_MBEDTLS_DIR)/include $(addprefix $(TLS_TFPSA_DIR)/,include core dispatch \
           drivers/builtin/include extras platform utilities))

TLS_LIB = $(OUTPUT)/libtls_soft.a
TLS_OUT = $(OUTPUT)/tls

# x509write needs PK writing, which is off
TLS_LIB_SRCS = $(filter-out $(TLS_MBEDTLS_DIR)/library/x509write%, $(wildcard \
    $(addprefix $(TLS_TFPSA_DIR)/,core/*.c drivers/builtin/src/*.c extras/*.c platform/*.c utilities/*.c dispatch/*.c) \
    $(TLS_MBEDTLS_DIR)/library/*.c))
TLS_ENGINE_SRCS = $(PATH_SW)/wifi/tls/tls_engine.c \
    $(addprefix $(PATH_SW)/system/tls_port/,tls_port.c tls_port_freertos.c tls_port_roots.c) \
    $(addprefix $(PATH_SW)/system/trust_roots/,root_table.c root_bundle.c roots_mbedtls.c) \
    $(PATH_SW)/system/tls_verify_guard.c

TLS_NAMES = $(notdir $(TLS_LIB_SRCS) $(TLS_ENGINE_SRCS))
ifneq ($(words $(TLS_NAMES)),$(words $(sort $(TLS_NAMES))))
$(error two files of TLS in software have one name: an archive would keep only one)
endif
TLS_OBJS = $(addprefix $(TLS_OUT)/,$(TLS_NAMES:.c=.o))

# Only the port's files see its stand-in headers
TLS_ENGINE_FLAGS = -DTLS_ENGINE_PORT -I$(PATH_SW)/system/tls_port -I$(PATH_SW)/system/trust_roots \
                   -I$(PATH_SW)/wifi/tls
# The libraries' private headers
TLS_LIB_FLAGS = -I$(TLS_TFPSA_DIR)/drivers/builtin/src -I$(TLS_MBEDTLS_DIR)/library
# The library's draws ask the TRNG first (tls_drbg_check.c)
TLS_FLAGS_psa_crypto_random = -Dmbedtls_ctr_drbg_random=u1541_ctr_drbg_random
# What one handshake may verify (tls_verify_guard.h)
TLS_FLAGS_pk = -Dpsa_verify_hash=u1541_psa_verify_hash
TLS_FLAGS_pk_wrap = -Dpsa_verify_hash=u1541_psa_verify_hash
# How long the server's certificate list may be, before it is parsed
TLS_FLAGS_ssl_tls = -Dmbedtls_ssl_read_record=u1541_ssl_read_record
TLS_FLAGS_ssl_tls13_generic = -Dmbedtls_ssl_read_record=u1541_ssl_read_record

# $(1) source, $(2) extra flags
define tls_object
$(TLS_OUT)/$(notdir $(1:.c=.o)): $(1) | $(TLS_OUT)
	@echo Compiling $$(<F)
	@$$(CC) $(2) $$(TLS_FLAGS_$$(basename $$(@F))) $$(COPTIONS) -std=gnu11 $$(PATH_INC) -MMD -MP -c -o $$@ $$<
endef
$(foreach s,$(TLS_LIB_SRCS),$(eval $(call tls_object,$(s),$$(TLS_LIB_FLAGS))))
$(foreach s,$(TLS_ENGINE_SRCS),$(eval $(call tls_object,$(s),$$(TLS_ENGINE_FLAGS))))

$(TLS_OUT):
	@mkdir -p $@

# The archive is written anew from the objects listed here (ar's CREATE), so that no member of an earlier build stays
# in it, and again when this list changes
$(TLS_LIB): $(TLS_OBJS) $(PATH_SW)/system/tls_soft.mk
	@$(CROSS)nm $(TLS_OUT)/psa_crypto_random.o | grep -q u1541_ctr_drbg_random || \
	    { echo "the library's draws do not ask the TRNG (psa_crypto_random.o)"; exit 1; }
	@for f in pk pk_wrap; do $(CROSS)nm $(TLS_OUT)/$$f.o | grep -q "U u1541_psa_verify_hash" || \
	    { echo "verifications go round tls_verify_guard.c ($$f.o)"; exit 1; }; done
	@for f in ssl_tls ssl_tls13_generic; do $(CROSS)nm $(TLS_OUT)/$$f.o | grep -q "U u1541_ssl_read_record" || \
	    { echo "the server's list is not measured ($$f.o)"; exit 1; }; done
	@echo Creating Archive $@
	@printf '%s\n' 'CREATE $@' $(foreach o,$(TLS_OBJS),'ADDMOD $(o)') SAVE END | $(CROSS)ar -M

# a changed header, the configuration's included, compiles its objects again
-include $(TLS_OBJS:.o=.d)

LIBS += $(TLS_LIB)
$(OUTPUT)/$(PRJ).out: $(TLS_LIB)

# the rules above come before "all"
.DEFAULT_GOAL := all

endif

# the entropy callback (trng_mbedtls.c) in a build without Mbed TLS
ifneq ($(TLS_SOFT),mbedtls)
SRCS_C  += trng_hash_builtin.c
endif
