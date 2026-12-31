# TLS in software on the RiscV CPU (system/tls_startup.h, io/wifi/tls_local.cc). Included by a product's application
# Makefile, after its own source lists, PATH_INC and LIBS, and before common/rules.mk.
#
#   TLS_SOFT=none (default) | mbedtls | wolfssl | both
#       both is for bench builds: the two engines side by side, chosen by the bench setting (TLS_BACKEND_CHOICE).
#   ENGINE_DETECT=0 (default: never an engine, so no TLS in software) | 1 (TRNG present) | 2 | 3, see
#       system/engine_detect.h
#   TLS_BACKEND_CHOICE=1   bench builds: the setting "TLS Back End (bench)" in the network settings
#   TLS_MBEDTLS_DIR        the Mbed TLS 4.1.2 release (mbedtls/fetch_mbedtls.sh)
#   TLS_TFPSA_DIR          the patched TF-PSA-Crypto made from it (mbedtls/prepare_tfpsa.sh)
#   TLS_WOLFSSL_DIR        wolfSSL 5.9.6, unchanged (the engine refuses another version)
#
# With none, nothing is added. Make does not see a changed switch: start from "make clean".
#
# Our files that need only the libraries' headers are ordinary objects of the application. Each library and its
# session engine go into an archive of their own ($(OUTPUT)/libtls_soft.a for Mbed TLS, libtls_wolf.a for wolfSSL):
# the engines need the port's stand-in headers (system/tls_port) before the firmware's, and the libraries' file names
# clash with each other's and with the firmware's. In a build with both, the wolfSSL engine's entry points are renamed
# (wifi/tls/tls_engine_wolf_names.h) and tls_local.cc is compiled a second time for it.

TLS_SOFT ?= none
ENGINE_DETECT ?= 0
TLS_BACKEND_CHOICE ?= 0

ifeq ($(filter $(TLS_SOFT),none mbedtls wolfssl both),)
$(error TLS_SOFT is none, mbedtls, wolfssl or both, not "$(TLS_SOFT)")
endif
TLS_MBED := $(filter $(TLS_SOFT),mbedtls both)
TLS_WOLF := $(filter $(TLS_SOFT),wolfssl both)

ifneq ($(TLS_SOFT),none)

ifneq ($(TLS_MBED),)
ifeq ($(and $(TLS_MBEDTLS_DIR),$(TLS_TFPSA_DIR)),)
$(error TLS_SOFT=$(TLS_SOFT) needs TLS_MBEDTLS_DIR (the release) and TLS_TFPSA_DIR (mbedtls/prepare_tfpsa.sh))
endif
endif
ifneq ($(TLS_WOLF),)
ifeq ($(TLS_WOLFSSL_DIR),)
$(error TLS_SOFT=$(TLS_SOFT) needs TLS_WOLFSSL_DIR (wolfSSL 5.9.6))
endif
endif
ifeq ($(ENGINE_DETECT),0)
$(warning TLS_SOFT=$(TLS_SOFT) with ENGINE_DETECT=0: this image never uses TLS in software)
endif

SRCS_C  += tls_startup.c tls_platform.c engine_detect.c field_engine.c ecc_engine.c ecc_fe.c x25519_fe.c
SRCS_CC += tls_time.cc tls_local.cc
ifneq ($(TLS_MBED),)
SRCS_C  += tls_startup_mbedtls.c tls_platform_mbedtls.c ecc_psa_driver.c ecc_psa_wiring.c tls_drbg_check.c
# the entropy callback hashes with the library's SHA-512
SRCS_C  += trng_hash_mbedtls.c
else
# not with wolfSSL's SHA-512, which takes memory: a failure for lack of it would be reported as a failed TRNG
SRCS_C  += trng_hash_builtin.c
endif
ifneq ($(TLS_WOLF),)
SRCS_C  += tls_startup_wolfssl.c wolf_ecc_cb.c wolf_gcm.c wolf_seed.c
endif
ifeq ($(TLS_SOFT),both)
SRCS_CC += tls_local_wolfssl.cc
endif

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
ifneq ($(TLS_MBED),)
OPTIONS += -DTLS_SOFT_MBEDTLS=1 -I$(PATH_SW)/system/mbedtls
OPTIONS += -DMBEDTLS_CONFIG_FILE='"u1541_mbedtls_config.h"' -DTF_PSA_CRYPTO_CONFIG_FILE='"u1541_crypto_config.h"'
OPTIONS += $(addprefix -I,$(TLS_MBEDTLS_DIR)/include $(addprefix $(TLS_TFPSA_DIR)/,include core dispatch \
           drivers/builtin/include extras platform utilities))
endif
ifneq ($(TLS_WOLF),)
OPTIONS += -DTLS_SOFT_WOLFSSL=1 -DWOLFSSL_USER_SETTINGS -I$(PATH_SW)/system/wolfssl -I$(TLS_WOLFSSL_DIR)
endif

# The port and the root table, one copy for both engines: in the Mbed TLS archive when there is one
TLS_PORT_SRCS = $(addprefix $(PATH_SW)/system/tls_port/,tls_port_freertos.c tls_port_roots.c) \
    $(addprefix $(PATH_SW)/system/trust_roots/,root_table.c root_bundle.c)

# Only the port's files see its stand-in headers
TLS_ENGINE_FLAGS = -DTLS_ENGINE_PORT -I$(PATH_SW)/system/tls_port -I$(PATH_SW)/system/trust_roots \
                   -I$(PATH_SW)/wifi/tls

# $(1) source, $(2) object directory, $(3) extra flags, $(4) language
define tls_object
$(2)/$(notdir $(1:.c=.o)): $(1) | $(2)
	@echo Compiling $$(<F)
	@$$(CC) $(3) $$(TLS_FLAGS_$(notdir $(2))_$$(basename $$(@F))) $$(COPTIONS) $$(TLS_SPEED_$(notdir $(2))_$$(basename $$(@F))) -std=$(4) $$(PATH_INC) -MMD -MP -c -o $$@ $$<
endef

# $(1) the archive, $(2) its objects. It is written anew from them (ar's CREATE), so that no member of an earlier build
# stays in it
tls_archive = @echo Creating Archive $(1); printf '%s\n' 'CREATE $(1)' $(foreach o,$(2),'ADDMOD $(o)') SAVE END | $(CROSS)ar -M
tls_one_name = $(if $(filter $(words $(notdir $(1))),$(words $(sort $(notdir $(1))))),,\
    $(error two files of TLS in software have one name: an archive would keep only one))

ifneq ($(TLS_WOLF),)
TLS_WOLF_LIB = $(OUTPUT)/libtls_wolf.a
TLS_WOLF_OUT = $(OUTPUT)/tlswolf

TLS_WOLF_LIB_SRCS = $(addprefix $(TLS_WOLFSSL_DIR)/src/,ssl.c internal.c tls.c tls13.c keys.c wolfio.c) \
    $(filter-out $(addprefix %/,misc.c evp.c evp_pk.c sp_x86_64.c sp_arm% sp_riscv64.c sp_cortexm.c sp_dsp32.c \
    sp_sm2% sp_c64.c), $(wildcard $(TLS_WOLFSSL_DIR)/wolfcrypt/src/*.c))
TLS_WOLF_ENGINE_SRCS = $(PATH_SW)/wifi/tls/tls_engine_wolf.c $(PATH_SW)/system/trust_roots/roots_wolf.c
ifeq ($(TLS_MBED),)
TLS_WOLF_ENGINE_SRCS += $(PATH_SW)/system/tls_port/tls_port_wolf.c $(TLS_PORT_SRCS)
endif
$(call tls_one_name,$(TLS_WOLF_LIB_SRCS) $(TLS_WOLF_ENGINE_SRCS))
TLS_WOLF_OBJS = $(addprefix $(TLS_WOLF_OUT)/,$(notdir $(TLS_WOLF_LIB_SRCS:.c=.o) $(TLS_WOLF_ENGINE_SRCS:.c=.o)))

# The length of the server's certificate list is measured before TLS 1.3 reads it (wolf_ecc_cb.c)
TLS_FLAGS_tlswolf_tls13 = -DProcessPeerCerts=wolf_ecc_process_peer_certs
ifeq ($(TLS_SOFT),both)
TLS_FLAGS_tlswolf_tls_engine_wolf = -include $(PATH_SW)/wifi/tls/tls_engine_wolf_names.h
endif

$(foreach s,$(TLS_WOLF_LIB_SRCS),$(eval $(call tls_object,$(s),$(TLS_WOLF_OUT),-w,gnu99)))
$(foreach s,$(TLS_WOLF_ENGINE_SRCS),$(eval $(call tls_object,$(s),$(TLS_WOLF_OUT),$$(TLS_ENGINE_FLAGS),gnu11)))
$(TLS_WOLF_OUT):
	@mkdir -p $@

$(TLS_WOLF_LIB): $(TLS_WOLF_OBJS) $(PATH_SW)/system/tls_soft.mk
	@$(CROSS)nm $(TLS_WOLF_OUT)/tls13.o | grep -q "U wolf_ecc_process_peer_certs" || \
	    { echo "tls13.c does not measure the server's certificate list (tls13.o)"; exit 1; }
	$(call tls_archive,$@,$(TLS_WOLF_OBJS))

-include $(TLS_WOLF_OBJS:.o=.d)
# before the Mbed TLS archive: this engine takes the port from there
LIBS += $(TLS_WOLF_LIB)
$(OUTPUT)/$(PRJ).out: $(TLS_WOLF_LIB)
endif

ifneq ($(TLS_MBED),)
TLS_LIB = $(OUTPUT)/libtls_soft.a
TLS_OUT = $(OUTPUT)/tls

# x509write needs PK writing, which is off
TLS_LIB_SRCS = $(filter-out $(TLS_MBEDTLS_DIR)/library/x509write%, $(wildcard \
    $(addprefix $(TLS_TFPSA_DIR)/,core/*.c drivers/builtin/src/*.c extras/*.c platform/*.c utilities/*.c dispatch/*.c) \
    $(TLS_MBEDTLS_DIR)/library/*.c))
# our files that include the library's private headers
TLS_MBED_LIB_GLUE = $(PATH_SW)/system/tls_rsa_public.c
TLS_ENGINE_SRCS = $(PATH_SW)/wifi/tls/tls_engine.c $(PATH_SW)/system/tls_port/tls_port.c $(TLS_PORT_SRCS) \
    $(PATH_SW)/system/trust_roots/roots_mbedtls.c $(PATH_SW)/system/tls_verify_guard.c $(PATH_SW)/system/tls_x509_rules.c
$(call tls_one_name,$(TLS_LIB_SRCS) $(TLS_ENGINE_SRCS) $(TLS_MBED_LIB_GLUE))
TLS_OBJS = $(addprefix $(TLS_OUT)/,$(notdir $(TLS_LIB_SRCS:.c=.o) $(TLS_ENGINE_SRCS:.c=.o) $(TLS_MBED_LIB_GLUE:.c=.o)))

# The libraries' private headers
TLS_LIB_FLAGS = -I$(TLS_TFPSA_DIR)/drivers/builtin/src -I$(TLS_MBEDTLS_DIR)/library
# The library's draws ask the TRNG first (tls_drbg_check.c)
TLS_FLAGS_tls_psa_crypto_random = -Dmbedtls_ctr_drbg_random=u1541_ctr_drbg_random
# What one handshake may verify (tls_verify_guard.h)
TLS_FLAGS_tls_pk = -Dpsa_verify_hash=u1541_psa_verify_hash
TLS_FLAGS_tls_pk_wrap = -Dpsa_verify_hash=u1541_psa_verify_hash
# How long the server's certificate list may be, before it is parsed. Its certificates are parsed with name constraints
# that are critical (tls_x509_rules.h)
TLS_PARSE_RENAMES = -Dmbedtls_x509_crt_parse_der=u1541_x509_crt_parse_der \
    -Dmbedtls_x509_crt_parse_der_nocopy=u1541_x509_crt_parse_der_nocopy
TLS_FLAGS_tls_ssl_tls = -Dmbedtls_ssl_read_record=u1541_ssl_read_record $(TLS_PARSE_RENAMES)
TLS_FLAGS_tls_ssl_tls13_generic = -Dmbedtls_ssl_read_record=u1541_ssl_read_record $(TLS_PARSE_RENAMES)
# The RSA public key operation (tls_rsa_public.h)
TLS_FLAGS_tls_rsa = -Dmbedtls_mpi_exp_mod_unsafe=u1541_rsa_public_exp
# Where the time of an RSA verification goes: faster code, after COPTIONS and its -Os
TLS_SPEED_tls_bignum_core = -O2
TLS_SPEED_tls_tls_rsa_public = -O2

$(foreach s,$(TLS_LIB_SRCS),$(eval $(call tls_object,$(s),$(TLS_OUT),$$(TLS_LIB_FLAGS),gnu11)))
$(foreach s,$(TLS_ENGINE_SRCS),$(eval $(call tls_object,$(s),$(TLS_OUT),$$(TLS_ENGINE_FLAGS),gnu11)))
$(foreach s,$(TLS_MBED_LIB_GLUE),$(eval $(call tls_object,$(s),$(TLS_OUT),$$(TLS_LIB_FLAGS),gnu11)))

$(TLS_OUT):
	@mkdir -p $@

# Written again when the list of objects changes
$(TLS_LIB): $(TLS_OBJS) $(PATH_SW)/system/tls_soft.mk
	@$(CROSS)nm $(TLS_OUT)/psa_crypto_random.o | grep -q u1541_ctr_drbg_random || \
	    { echo "the library's draws do not ask the TRNG (psa_crypto_random.o)"; exit 1; }
	@for f in pk pk_wrap; do $(CROSS)nm $(TLS_OUT)/$$f.o | grep -q "U u1541_psa_verify_hash" || \
	    { echo "verifications go round tls_verify_guard.c ($$f.o)"; exit 1; }; done
	@$(CROSS)nm $(TLS_OUT)/rsa.o | grep -q "U u1541_rsa_public_exp" && \
	    ! $(CROSS)nm $(TLS_OUT)/rsa.o | grep -q "U mbedtls_mpi_exp_mod_unsafe" || \
	    { echo "the RSA public key operation does not go through tls_rsa_public.c (rsa.o)"; exit 1; }
	@for f in ssl_tls ssl_tls13_generic; do $(CROSS)nm $(TLS_OUT)/$$f.o | grep -q "U u1541_ssl_read_record" || \
	    { echo "the server's list is not measured ($$f.o)"; exit 1; }; done
	@# No call of the library's parser is left, and every call site is there: in ssl_tls.o the server's list, the copy
	@# of a session and the load of one
	@for f in ssl_tls:3 ssl_tls13_generic:1; do o=$(TLS_OUT)/$${f%:*}.o; \
	    ! $(CROSS)nm $$o | grep -q "U mbedtls_x509_crt_parse" && \
	    test $$($(CROSS)objdump -r $$o | grep -c "[[:space:]]u1541_x509_crt_parse_der$$") -ge $${f#*:} || \
	    { echo "the server's certificates are not parsed through tls_x509_rules.c ($$o)"; exit 1; }; done
	$(call tls_archive,$@,$(TLS_OBJS))

# a changed header, the configuration's included, compiles its objects again
-include $(TLS_OBJS:.o=.d)

LIBS += $(TLS_LIB)
$(OUTPUT)/$(PRJ).out: $(TLS_LIB)
endif

# the rules above come before "all"
.DEFAULT_GOAL := all

endif

# the entropy callback (trng_mbedtls.c) in a build without a TLS library
ifeq ($(TLS_SOFT),none)
SRCS_C  += trng_hash_builtin.c
endif
