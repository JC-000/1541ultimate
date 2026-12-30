#
# Host build of the start-up of TLS in software (software/system/tls_startup.c) with
# doubles for FreeRTOS, the seed CSR, the engine's registers and the two libraries.
# Needs no library and no hardware.
#
#   make test
#
PATH_SW = ../../../../software
SYS     = $(PATH_SW)/system
TEST    = $(PATH_SW)/test/tls_startup
OUTPUT  = output

CC      = cc
CXX     = c++
SAN     ?= -fsanitize=address,undefined -fno-sanitize-recover=all
WARN    = -Wall -Wextra -Werror
INC     = -I$(TEST)/stubs -I$(SYS) -I$(SYS)/mbedtls -I$(PATH_SW)/network
DEFS    = -DTLS_SOFT_MBEDTLS=1 -DTLS_SOFT_WOLFSSL=1 -DFIELD_ENGINE_EXTERNAL_LOCK
FLAGS   = -g $(SAN) $(WARN) $(DEFS) $(INC)

# As in the firmware (no RUNS_ON_PC), and the drivers that have a host form
TARGET_SHAPE = tls_startup tls_startup_mbedtls tls_startup_wolfssl tls_platform tls_platform_mbedtls
HOST_SHAPE   = trng engine_detect field_engine
HDRS         = $(wildcard $(SYS)/*.h) $(shell find $(TEST)/stubs -name '*.h')

CASES = order_mbedtls order_wolfssl health_wolfssl seed_fails_wolfssl both_libraries not_built no_trng dead_at_boot silent_at_boot \
        silent_then_good dies_later reseed_each_handshake handshake_without_start no_mutex \
        init_fails engine_test_fails wiring_fails locks times stack init_fails_drops_generator fault_mbedtls fault_wolfssl fault_stays fault_dead_trng abort_mbedtls abort_wolfssl

.PHONY: all test clean
.SECONDARY:

all: $(OUTPUT)/detect1/tls_startup_test $(OUTPUT)/detect0/tls_startup_test

$(OUTPUT)/detect%/tls_startup_test: $(TEST)/tls_startup_test.c $(TEST)/stubs/sntp_stub.cc $(SYS)/tls_time.cc \
        $(addprefix $(SYS)/,$(addsuffix .c,$(TARGET_SHAPE) $(HOST_SHAPE))) $(HDRS)
	@mkdir -p $(@D)
	for f in $(TARGET_SHAPE); do $(CC) -std=gnu11 $(FLAGS) -c $(SYS)/$$f.c -o $(@D)/$$f.o || exit 1; done
	for f in $(HOST_SHAPE); do $(CC) -std=gnu11 $(FLAGS) -DRUNS_ON_PC -DENGINE_DETECT=$* -c $(SYS)/$$f.c -o $(@D)/$$f.o || exit 1; done
	$(CC) -std=gnu11 $(FLAGS) -DRUNS_ON_PC -c $(TEST)/tls_startup_test.c -o $(@D)/test.o
	$(CXX) -std=gnu++11 $(FLAGS) -c $(SYS)/tls_time.cc -o $(@D)/tls_time.o
	$(CXX) -std=gnu++11 $(FLAGS) -c $(TEST)/stubs/sntp_stub.cc -o $(@D)/sntp_stub.o
	$(CXX) $(SAN) $(@D)/*.o -o $@

# RUN is put in front of each test binary (a guard, say)
test: all
	@status=0; for c in $(CASES); do $(RUN) $(OUTPUT)/detect1/tls_startup_test $$c || status=1; done; \
	for n in 0 1 2 3 4 5 6; do $(RUN) $(OUTPUT)/detect1/tls_startup_test oom $$n || status=1; done; \
	$(RUN) $(OUTPUT)/detect0/tls_startup_test no_engine_build || status=1; exit $$status

clean:
	rm -rf $(OUTPUT)
