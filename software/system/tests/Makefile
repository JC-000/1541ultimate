CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror

.PHONY: all test cosim ct clean psa-test psa-tsan psa-lib-test roots-check
all: test

# The committed trust root table of the TLS back ends against software/u64ctrl/ca/cacert.pem
roots-check:
	$(MAKE) -C ../trust_roots check

output/heap_track_test: heap_track_test.c heap_track_test_rtos.h ../heap_track.c
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -pthread -DHEAP_TRACK=1 -DHEAP_TRACK_SLOTS=64 -I. -I.. -I../../FreeRTOS/Source/include -include heap_track_test_rtos.h heap_track_test.c ../heap_track.c -o $@

output/field_engine_model_test: field_engine_model_test.c field_engine_model.c field_engine_model.h test_util.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 field_engine_model_test.c field_engine_model.c -o $@

output/field_engine_test: field_engine_test.c field_engine_model.c field_engine_model.h test_util.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. field_engine_test.c field_engine_model.c ../field_engine.c -o $@

output/ecc_fe_test: ecc_fe_test.c field_engine_model.c field_engine_model.h test_util.h fault_campaign.h ../ecc_fe.c ../ecc_fe.h ../ecc_engine.c ../ecc_engine.h ../x25519_fe.c ../x25519_fe.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. ecc_fe_test.c field_engine_model.c ../ecc_engine.c ../ecc_fe.c ../x25519_fe.c ../field_engine.c -o $@

# The presence decision, once per method that engine_available() can be built with
ENGINE_METHODS = 0 1 2 3
ENGINE_DETECT_TESTS = $(ENGINE_METHODS:%=output/engine_detect_test_%)
$(ENGINE_DETECT_TESTS): output/engine_detect_test_%: engine_detect_test.c test_util.h ../engine_detect.c ../engine_detect.h trng_present_stub.c trng_present_stub.h ../trng.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -DENGINE_DETECT=$* -DENGINE_MIN_CORE_VERSION=0x52 -I. -I.. engine_detect_test.c trng_present_stub.c ../engine_detect.c ../field_engine.c -o $@

# The answer of trng_present() is kept, so one process per case
TRNG_PRESENT_CASES = 1 2 3 4 5 6 7 8 9 10
output/trng_present_test: trng_present_test.c test_util.h ../trng.c ../trng.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. trng_present_test.c ../trng.c -o $@

# And built without the option, as a product that says nothing is
output/engine_detect_test_default: engine_detect_test.c test_util.h ../engine_detect.c ../engine_detect.h trng_present_stub.c trng_present_stub.h ../trng.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. engine_detect_test.c trng_present_stub.c ../engine_detect.c ../field_engine.c -o $@

output/ecc_fe_attack_test: ecc_fe_attack_test.c field_engine_model.c field_engine_model.h test_util.h ../ecc_fe.c ../ecc_fe.h ../ecc_engine.c ../ecc_engine.h ../x25519_fe.c ../x25519_fe.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. ecc_fe_attack_test.c field_engine_model.c ../ecc_engine.c ../ecc_fe.c ../x25519_fe.c ../field_engine.c -o $@

# Inputs chosen to fit a fault: forged signatures and points off the curve
output/ecc_fe_attack_vectors.txt: gen_ecc_attack_vectors.py ecc_ref.py
	mkdir -p output
	PYTHONDONTWRITEBYTECODE=1 python3 gen_ecc_attack_vectors.py > $@.tmp
	mv $@.tmp $@

# Random P-256 and P-384 cases, from OpenSSL (python 'cryptography') when installed
ECC_RANDOM_CASES ?= 500
output/ecc_fe_random_vectors.txt: gen_ecc_random_vectors.py ecc_ref.py
	mkdir -p output
	PYTHONDONTWRITEBYTECODE=1 python3 gen_ecc_random_vectors.py $(ECC_RANDOM_CASES) > $@.tmp
	mv $@.tmp $@

test: roots-check output/heap_track_test output/field_engine_model_test output/field_engine_test output/ecc_fe_test output/ecc_fe_random_vectors.txt output/x25519_fe_test output/x25519_fe_random_vectors.txt output/ecc_fe_attack_test output/ecc_fe_attack_vectors.txt output/x25519_fe_attack_vectors.txt output/trng_present_test $(ENGINE_DETECT_TESTS) output/engine_detect_test_default
	./output/heap_track_test
	./output/field_engine_model_test
	./output/field_engine_test
	PYTHONDONTWRITEBYTECODE=1 python3 check_ecc_edges.py ecc_fe_vectors.txt ecc_fe_p384_vectors.txt
	./output/ecc_fe_test ecc_fe_vectors.txt ecc_fe_p384_vectors.txt output/ecc_fe_random_vectors.txt
	./output/x25519_fe_test x25519_fe_vectors.txt output/x25519_fe_random_vectors.txt
	ATTACK_PEERS=output/x25519_fe_attack_vectors.txt ./output/x25519_fe_test
	./output/ecc_fe_attack_test output/ecc_fe_attack_vectors.txt
	for n in $(TRNG_PRESENT_CASES); do ./output/trng_present_test $$n || exit 1; done
	for t in $(ENGINE_DETECT_TESTS); do ./$$t || exit 1; done
	./output/engine_detect_test_default
	CC="$(CC)" sh engine_detect_guard_test.sh

X25519_RANDOM_CASES ?= 500
output/x25519_fe_random_vectors.txt: gen_x25519_vectors.py ecc_ref.py
	mkdir -p output
	PYTHONDONTWRITEBYTECODE=1 python3 gen_x25519_vectors.py --random $(X25519_RANDOM_CASES) > $@.tmp
	mv $@.tmp $@

# Peer values chosen to fit a fault of the ladder constant
output/x25519_fe_attack_vectors.txt: gen_x25519_vectors.py ecc_ref.py
	mkdir -p output
	PYTHONDONTWRITEBYTECODE=1 python3 gen_x25519_vectors.py --attack > $@.tmp
	mv $@.tmp $@

output/x25519_fe_test: x25519_fe_test.c field_engine_model.c field_engine_model.h test_util.h fault_campaign.h ../ecc_engine.c ../ecc_engine.h ../x25519_fe.c ../x25519_fe.h ../ecc_fe.c ../ecc_fe.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. x25519_fe_test.c field_engine_model.c ../ecc_engine.c ../ecc_fe.c ../x25519_fe.c ../field_engine.c -o $@

# PSA driver for Mbed TLS 4.1. Needs the headers of TF-PSA-Crypto 1.1, not the library:
#   make psa-test TF_PSA_CRYPTO=/path/to/tf-psa-crypto
TF_PSA_CRYPTO ?=
PSA_INCLUDES = -isystem $(TF_PSA_CRYPTO)/include -isystem $(TF_PSA_CRYPTO)/drivers/builtin/include

PSA_DRIVER_SOURCES = ../ecc_psa_driver.c ../ecc_engine.c ../ecc_fe.c ../x25519_fe.c ../field_engine.c

output/ecc_psa_driver_test: ecc_psa_driver_test.c field_engine_model.c field_engine_model.h test_util.h $(PSA_DRIVER_SOURCES) ../ecc_psa_driver.h ../ecc_engine.h ../ecc_fe.h ../x25519_fe.h ../field_engine.h ../field_engine_io.h
	@test -n "$(TF_PSA_CRYPTO)" || { echo "set TF_PSA_CRYPTO"; exit 1; }
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. $(PSA_INCLUDES) -Dfield_engine_io_read=model_io_read -Dfield_engine_io_write=model_io_write -c field_engine_model.c -o output/field_engine_model_psa.o
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. $(PSA_INCLUDES) -DECC_PSA_DRIVER_TESTING ecc_psa_driver_test.c output/field_engine_model_psa.o $(PSA_DRIVER_SOURCES) -o $@

# The driver with several host threads, while the engine is enabled again
PSA_THREAD_DEPS = ecc_psa_thread_test.c field_engine_model.c field_engine_model.h test_util.h $(PSA_DRIVER_SOURCES) ../ecc_psa_driver.h ../ecc_engine.h ../ecc_fe.h ../x25519_fe.h ../field_engine.h ../field_engine_io.h
PSA_THREAD_BUILD = $(CC) $(CFLAGS) -std=gnu11 -pthread -DRUNS_ON_PC -I. -I.. $(PSA_INCLUDES) ecc_psa_thread_test.c field_engine_model.c $(PSA_DRIVER_SOURCES)

output/ecc_psa_thread_test: $(PSA_THREAD_DEPS)
	@test -n "$(TF_PSA_CRYPTO)" || { echo "set TF_PSA_CRYPTO"; exit 1; }
	mkdir -p output
	$(PSA_THREAD_BUILD) -o $@

output/ecc_psa_thread_test_tsan: $(PSA_THREAD_DEPS)
	@test -n "$(TF_PSA_CRYPTO)" || { echo "set TF_PSA_CRYPTO"; exit 1; }
	mkdir -p output
	$(PSA_THREAD_BUILD) -g -fsanitize=thread -o $@

psa-test: output/ecc_psa_driver_test output/ecc_psa_thread_test
	./output/ecc_psa_driver_test ecc_fe_vectors.txt ecc_fe_p384_vectors.txt x25519_fe_vectors.txt
	./output/ecc_psa_thread_test

psa-tsan: output/ecc_psa_thread_test_tsan
	TSAN_OPTIONS=halt_on_error=0:exitcode=66 ./output/ecc_psa_thread_test_tsan

# The driver inside the built library (PSA known answers and TLS 1.3 handshakes on
# the engine model); see psa/run.sh. MBEDTLS is an unpacked mbedtls-4.1.2 release
# (../mbedtls/fetch_mbedtls.sh).
#   make psa-lib-test MBEDTLS=/path/to/mbedtls-4.1.2
MBEDTLS ?=
psa-lib-test:
	@test -n "$(MBEDTLS)" || { echo "set MBEDTLS"; exit 1; }
	sh psa/run.sh $(MBEDTLS)

# Model of the field engine against its VHDL; needs GHDL
cosim:
	CC="$(CC)" sh cosim/run.sh

# Constant time and left over secrets of the RiscV binary; needs
# riscv32-unknown-elf-gcc (or RV_DOCKER=<image with it>), see ct/run.sh
ct:
	CC="$(CC)" sh ct/run.sh

clean:
	rm -rf output
