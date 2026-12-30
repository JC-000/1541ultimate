# TLS in software on the RiscV CPU (system/tls_startup.h). Included by a product's
# application Makefile, after its own source lists and options.
#
#   TLS_SOFT=none (default) | mbedtls | wolfssl | both
#   ENGINE_DETECT=0 (default: never an engine, so no TLS in software) | 1 (TRNG
#                   present) | 2 | 3, see system/engine_detect.h
#
# With none, nothing is added. This lists our own files; the libraries' sources are
# added by whatever builds them, which also gives the directories below.
# Make does not see a changed TLS_SOFT or ENGINE_DETECT: start from "make clean".

TLS_SOFT ?= none
ENGINE_DETECT ?= 0

ifeq ($(filter $(TLS_SOFT),none mbedtls wolfssl both),)
$(error TLS_SOFT is none, mbedtls, wolfssl or both, not "$(TLS_SOFT)")
endif

ifneq ($(TLS_SOFT),none)
SRCS_C  += tls_startup.c tls_platform.c engine_detect.c field_engine.c ecc_engine.c ecc_fe.c x25519_fe.c
SRCS_CC += tls_time.cc
OPTIONS += -DENGINE_DETECT=$(ENGINE_DETECT) -DFIELD_ENGINE_EXTERNAL_LOCK
# The UCI Network worker runs the handshakes (network_target.cc). Deepest stack
# below the library calls measured on a C64 Ultimate, P-256 and P-384 chains:
# wolfSSL 4,264 bytes, Mbed TLS 3,432. The caller's frames and RSA come on top.
OPTIONS += -DNET_WORKER_STACK_BYTES=16384
endif

ifneq ($(filter $(TLS_SOFT),mbedtls both),)
ifeq ($(and $(TLS_MBEDTLS_DIR),$(TLS_TFPSA_DIR)),)
$(error TLS_SOFT=$(TLS_SOFT) needs TLS_MBEDTLS_DIR (the release) and TLS_TFPSA_DIR (mbedtls/prepare_tfpsa.sh))
endif
SRCS_C  += tls_startup_mbedtls.c tls_platform_mbedtls.c ecc_psa_driver.c ecc_psa_wiring.c
OPTIONS += -DTLS_SOFT_MBEDTLS=1 -I$(PATH_SW)/system/mbedtls
OPTIONS += -DMBEDTLS_CONFIG_FILE='"u1541_mbedtls_config.h"' -DTF_PSA_CRYPTO_CONFIG_FILE='"u1541_crypto_config.h"'
OPTIONS += $(addprefix -I,$(TLS_MBEDTLS_DIR)/include $(addprefix $(TLS_TFPSA_DIR)/,include core dispatch \
           drivers/builtin/include extras platform utilities))
endif

ifneq ($(filter $(TLS_SOFT),wolfssl both),)
ifeq ($(TLS_WOLFSSL_DIR),)
$(error TLS_SOFT=$(TLS_SOFT) needs TLS_WOLFSSL_DIR)
endif
SRCS_C  += tls_startup_wolfssl.c wolf_ecc_cb.c wolf_gcm.c wolf_seed.c
OPTIONS += -DTLS_SOFT_WOLFSSL=1 -DWOLFSSL_USER_SETTINGS -I$(PATH_SW)/system/wolfssl -I$(TLS_WOLFSSL_DIR)
endif
