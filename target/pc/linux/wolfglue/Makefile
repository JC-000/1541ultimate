#
# Host build of the wolfSSL client for the rvlite CPU: the shipping configuration
# (software/system/wolfssl/user_settings.h), the field engine device and the seed
# source, against the model of the engine.
#
#   make test                 fetch the pinned wolfSSL, build, run
#   make test WOLFSSL_DIR=... use sources that are there already (checked)
#   make rv32residue          after a change of compiler, flags or wolfSSL,
#   make rv32depth            and this one: the reach of the stack scrub
#
PATH_SW  = ../../../../software
GLUE     = $(PATH_SW)/system
TEST     = $(PATH_SW)/test/wolf_glue
ECCTEST  = $(GLUE)/tests
OUTPUT   = output
RESULT   = result
WOLFSSL_DIR ?= $(OUTPUT)/wolfssl
# For tls12_server, the TLS 1.2 peer of the handshake test: OpenSSL 3
OPENSSL_DIR ?= $(firstword $(wildcard /opt/homebrew/opt/openssl /usr/local/opt/openssl) /usr)

CC      = cc
# Without the alignment check: the 64 bit GHASH of the library (aes.c, host code
# only) reads words on a 4 byte boundary
SAN     ?= -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all
CFLAGS  = -std=gnu99 -g -O1 $(SAN) $(EXTRA)
WARN    = -Wall -Wextra -Werror
CLIENT_INC = -DWOLFSSL_USER_SETTINGS -DRUNS_ON_PC -I$(GLUE)/wolfssl -I$(WOLFSSL_DIR) -I$(GLUE) -I$(ECCTEST) -I$(TEST)
SERVER_INC = -DWOLFSSL_USER_SETTINGS -I$(TEST)/server -I$(WOLFSSL_DIR)

OURS = wolf_ecc_cb wolf_gcm wolf_seed trng_mbedtls trng_hash_builtin trng field_engine ecc_engine ecc_fe x25519_fe
HDRS = $(wildcard $(GLUE)/*.h) $(GLUE)/wolfssl/user_settings.h $(TEST)/glue_test.h $(TEST)/server/user_settings.h

.PHONY: all test clean fetch nosoftecc noaestables residue residue-build rv32residue rv32depth nodirect devidsites \
    suitesguard
.SECONDARY:

all: $(RESULT)/kat_test $(RESULT)/handshake_test $(RESULT)/test_server $(RESULT)/tls12_server $(OUTPUT)/certs/done

fetch:
	sh ./fetch_wolfssl.sh $(WOLFSSL_DIR)

# The library: every source file, the configuration decides what is in it
LIB_SOURCES = $(addprefix $(WOLFSSL_DIR)/src/,ssl.c internal.c tls.c tls13.c keys.c wolfio.c) \
    $$(ls $(WOLFSSL_DIR)/wolfcrypt/src/*.c | grep -vE '/(misc|evp|evp_pk|sp_x86_64|sp_arm[^/]*|sp_riscv64|sp_cortexm|sp_dsp32|sp_sm2[^/]*|sp_c64)\.c$$')

define BUILD_LIB
	mkdir -p $(OUTPUT)/$(1)
	for f in $(LIB_SOURCES); do \
	    $(CC) $(CFLAGS) -w $(2) -c $$f -o $(OUTPUT)/$(1)/$$(basename $$f .c).o || exit 1; \
	done
	ar rcs $@ $(OUTPUT)/$(1)/*.o
endef

$(OUTPUT)/libclient.a: $(GLUE)/wolfssl/user_settings.h | fetch
	$(call BUILD_LIB,client,$(CLIENT_INC))
	@# The length of the server's certificate list is measured before TLS 1.3 reads it (wolf_ecc_cb.c)
	$(CC) $(CFLAGS) -w $(CLIENT_INC) -DProcessPeerCerts=wolf_ecc_process_peer_certs -c $(WOLFSSL_DIR)/src/tls13.c \
	    -o $(OUTPUT)/client/tls13.o
	ar rcs $@ $(OUTPUT)/client/tls13.o
	nm $@ 2>/dev/null | grep -q "U _\{0,1\}wolf_ecc_process_peer_certs"

$(OUTPUT)/libserver.a: $(GLUE)/wolfssl/user_settings.h $(TEST)/server/user_settings.h | fetch
	$(call BUILD_LIB,server,$(SERVER_INC))

$(OUTPUT)/%.o: $(GLUE)/%.c $(HDRS) | fetch
	@mkdir -p $(OUTPUT)
	$(CC) $(CFLAGS) $(WARN) $(CLIENT_INC) -c $< -o $@

$(OUTPUT)/field_engine_model.o: $(ECCTEST)/field_engine_model.c $(ECCTEST)/field_engine_model.h
	@mkdir -p $(OUTPUT)
	$(CC) $(CFLAGS) $(WARN) -c $< -o $@

OBJS = $(addprefix $(OUTPUT)/,$(addsuffix .o,$(OURS))) $(OUTPUT)/field_engine_model.o

$(RESULT)/%_test: $(TEST)/%_test.c $(OBJS) $(OUTPUT)/libclient.a $(HDRS)
	@mkdir -p $(RESULT)
	$(CC) $(CFLAGS) $(WARN) $(CLIENT_INC) $< $(OBJS) $(OUTPUT)/libclient.a $(LDLIBS) -o $@

# aes.c of the library with a counter of the runs of the bitsliced AES, for
# handshake_test only. Without WC_AES_BITSLICED there is nothing to count
$(OUTPUT)/aes_counted.o: $(GLUE)/wolfssl/user_settings.h | fetch
	@mkdir -p $(OUTPUT)
	awk '/^static void bs_encrypt\(/ { print "extern unsigned long aes_batches;"; f = 1 } \
	     f && /bs_transpose\(trans, state\);/ { print "    aes_batches++;"; f = 0; n++ } { print } \
	     END { exit n != 1 }' $(WOLFSSL_DIR)/wolfcrypt/src/aes.c > $(OUTPUT)/aes_counted.c
	$(CC) $(CFLAGS) -w $(CLIENT_INC) -I$(WOLFSSL_DIR)/wolfcrypt/src -c $(OUTPUT)/aes_counted.c -o $@

$(RESULT)/handshake_test: $(TEST)/handshake_test.c $(OBJS) $(OUTPUT)/aes_counted.o $(OUTPUT)/libclient.a $(HDRS)
	@mkdir -p $(RESULT)
	$(CC) $(CFLAGS) $(WARN) $(CLIENT_INC) $< $(OBJS) $(OUTPUT)/aes_counted.o $(OUTPUT)/libclient.a $(LDLIBS) -o $@

$(RESULT)/test_server: $(TEST)/test_server.c $(OUTPUT)/libserver.a
	@mkdir -p $(RESULT)
	$(CC) $(CFLAGS) $(WARN) $(SERVER_INC) $< $(OUTPUT)/libserver.a -o $@

$(RESULT)/tls12_server: $(TEST)/tls12_server.c
	@mkdir -p $(RESULT)
	$(CC) $(CFLAGS) $(WARN) -I$(OPENSSL_DIR)/include $< -L$(OPENSSL_DIR)/lib -lssl -lcrypto -o $@

$(OUTPUT)/certs/done: $(TEST)/gen_certs.sh $(TEST)/alter_sig.py
	sh $(TEST)/gen_certs.sh $(OUTPUT)/certs

# No software ECC or X25519 in the client binary: nothing there could have run it
nosoftecc: $(RESULT)/handshake_test
	@if nm $(RESULT)/handshake_test | grep -E ' [tT] _?(sp_ecc_|sp_256_|sp_384_|ecc_projective|ecc_map|fe_mul|fe_init|curve25519$$|curve25519_blind|wc_ecc_mulmod)'; then \
	    echo "software ECC is linked into the client"; exit 1; else echo "nm: no software ECC or X25519 in the client"; fi

# No AES or GHASH table that a secret indexes: the S-box, the T tables and the
# reduction table of the 4 bit GHASH. WOLF_GLUE_AES_FAST has them, which also
# shows that the names are the ones the library uses.
AES_TABLES = ' [a-zA-Z] _?(Te|Td|Td4|Tsbox|R)(\.[0-9]+)?$$'
noaestables: $(RESULT)/handshake_test
ifeq ($(findstring WOLF_GLUE_AES_FAST,$(EXTRA)),)
	@if nm $(RESULT)/handshake_test | grep -E $(AES_TABLES); then \
	    echo "a table that secrets index is linked into the client"; exit 1; \
	    else echo "nm: no AES or GHASH table in the client"; fi
else
	@nm $(RESULT)/handshake_test | grep -E $(AES_TABLES)
endif

# What the glue leaves on the stack, seen only without the sanitizers
RESIDUE_ARGS = $(RESULT)/test_server $(OUTPUT)/certs $(RESULT)/tls12_server

residue-build: $(RESULT)/test_server $(RESULT)/tls12_server $(OUTPUT)/certs/done
	$(MAKE) OUTPUT=$(OUTPUT)/plain RESULT=$(RESULT)/plain SAN= EXTRA="-Os $(EXTRA)" $(RESULT)/plain/residue_test

residue: residue-build
	./$(RESULT)/plain/residue_test $(RESIDUE_ARGS)

$(RESULT)/residue_test: LDLIBS = -pthread

# The size of the scrub of wolf_gcm.c, on rv32 under QEMU. Not part of 'test': it
# needs a RISC-V compiler (see run.sh). RV32_OUT must not exist yet
RV32_OUT ?= $(OUTPUT)/rv32residue
rv32residue: | fetch
	@mkdir -p $(OUTPUT)
	sh $(TEST)/rv32/run.sh $(WOLFSSL_DIR) $(RV32_OUT)

# How far down the stack the connection calls go on rv32, against the servers of
# this build: the scrub of the wrappers has to reach at least 512 bytes further.
# Needs what rv32residue needs. RV32_DEPTH_OUT must not exist yet
RV32_DEPTH_OUT ?= $(OUTPUT)/rv32depth
rv32depth: all
	@mkdir -p $(OUTPUT)
	sh $(TEST)/rv32/depth.sh $(WOLFSSL_DIR) $(RV32_DEPTH_OUT) $(abspath $(RESULT)) $(abspath $(OUTPUT)/certs)

# A file that includes wolf_ecc_cb.h cannot call the wolfSSL functions that leave
# key material on the stack. The same line compiles when it asks for them
DIRECT = connect connect_TLSv13 connect_cert negotiate read write read_ex write_ex peek recv send \
    shutdown SendUserCanceled update_keys UseKeyShare NoKeyShares clear make_eap_keys \
    KeepHandshakeResources UseSecureRenegotiation CTX_UseSecureRenegotiation \
    SetChainVerifyCb CTX_SetChainVerifyCb
nodirect: | fetch
	@for f in $(DIRECT); do \
	    line="#include \"wolf_ecc_cb.h\"\nvoid *p(void) { return (void *)wolfSSL_$$f; }\n"; \
	    printf "$$line" | $(CC) -fsyntax-only -DWOLF_ECC_ALLOW_DIRECT_CALLS $(CLIENT_INC) -x c - || exit 1; \
	    if printf "$$line" | $(CC) -fsyntax-only $(CLIENT_INC) -x c - 2>/dev/null; then \
	        echo "wolfSSL_$$f can be called past the wrappers"; exit 1; fi; \
	done; echo "direct calls: refused by the compiler"

# Calls in the library that carry no device id: a new one fails the test
devidsites: | fetch
	@mkdir -p $(OUTPUT)
	sh $(TEST)/devid_sites.sh $(WOLFSSL_DIR) $(CC) $(CLIENT_INC) -- $(LIB_SOURCES) > $(OUTPUT)/devid_sites.txt
	diff $(TEST)/devid_sites.txt $(OUTPUT)/devid_sites.txt
	@# the script itself, with the comments kept (-C) as gcc keeps them
	sh $(TEST)/devid_sites.sh $(TEST)/devid_fixture $(CC) -C -- $(TEST)/devid_fixture/fixture.c > $(OUTPUT)/devid_fixture.txt
	diff $(TEST)/devid_fixture/expected.txt $(OUTPUT)/devid_fixture.txt

# The test programs. 'make test' runs every one of them, a failed one or not, and
# suites.sh then lists each with its number of checks. One that is missing there
# (not run, or ended before its summary) fails the target
SUITES = residue_test kat_test handshake_test
LOGS = $(RESULT)/log
# $(1) the suite, $(2) its command line
RUN_SUITE = @echo "$(1)"; $(2) > $(LOGS)/$(1).log 2>&1; echo $$? > $(LOGS)/$(1).status; cat $(LOGS)/$(1).log

test: all nosoftecc noaestables residue-build nodirect devidsites suitesguard
	@mkdir -p $(LOGS)
	@for s in $(SUITES); do : > $(LOGS)/$$s.log; : > $(LOGS)/$$s.status; done
	$(call RUN_SUITE,residue_test,./$(RESULT)/plain/residue_test $(RESIDUE_ARGS))
	$(call RUN_SUITE,kat_test,./$(RESULT)/kat_test $(ECCTEST)/ecc_fe_vectors.txt $(ECCTEST)/ecc_fe_p384_vectors.txt $(ECCTEST)/x25519_fe_vectors.txt)
	$(call RUN_SUITE,handshake_test,./$(RESULT)/handshake_test $(RESULT)/test_server $(OUTPUT)/certs $(RESULT)/tls12_server)
	@sh $(TEST)/suites.sh $(LOGS) $(SUITES)

# suites.sh itself: it has to pass a good run and to refuse each kind of bad one
GUARD = $(OUTPUT)/suitesguard
suitesguard:
	@mkdir -p $(GUARD)
	@case_of() { printf '%s\n' "$$2" > $(GUARD)/b_test.log; echo "$$3" > $(GUARD)/b_test.status; \
	    got=0; sh $(TEST)/suites.sh $(GUARD) a_test b_test > $(GUARD)/$$1.out || got=$$?; \
	    [ $$got = $$4 ] || { echo "suites.sh: case $$1 gave $$got"; cat $(GUARD)/$$1.out; exit 1; }; }; \
	echo "a_test: 3 checks, 0 failures" > $(GUARD)/a_test.log; echo 0 > $(GUARD)/a_test.status; \
	case_of good "b_test: 5 checks, 0 failures" 0 0 && \
	case_of failed "b_test: 5 checks, 1 failures" 1 1 && \
	case_of early "  a case, then the end" 0 1 && \
	case_of skipped "" "" 1 && \
	case_of empty "b_test: 0 checks, 0 failures" 0 1 && \
	case_of status "b_test: 5 checks, 0 failures" 134 1 && \
	echo "suites.sh: refuses every bad case"

clean:
	rm -rf $(OUTPUT) $(RESULT)
