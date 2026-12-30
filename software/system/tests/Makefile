CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror

.PHONY: all test cosim ct clean
all: test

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

test: output/heap_track_test output/field_engine_model_test output/field_engine_test output/ecc_fe_test output/ecc_fe_random_vectors.txt output/x25519_fe_test output/x25519_fe_random_vectors.txt output/ecc_fe_attack_test output/ecc_fe_attack_vectors.txt output/x25519_fe_attack_vectors.txt output/trng_present_test $(ENGINE_DETECT_TESTS) output/engine_detect_test_default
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

# Model of the field engine against its VHDL; needs GHDL
cosim:
	CC="$(CC)" sh cosim/run.sh

# Constant time and left over secrets of the RiscV binary; needs
# riscv32-unknown-elf-gcc (or RV_DOCKER=<image with it>), see ct/run.sh
ct:
	CC="$(CC)" sh ct/run.sh

clean:
	rm -rf output
