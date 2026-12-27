CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror

.PHONY: all test cosim clean psa-test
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

output/ecc_fe_test: ecc_fe_test.c field_engine_model.c field_engine_model.h test_util.h ../ecc_fe.c ../ecc_fe.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. ecc_fe_test.c field_engine_model.c ../ecc_fe.c ../field_engine.c -o $@

# Random P-256 cases, from OpenSSL (python 'cryptography') when installed
ECC_RANDOM_CASES ?= 2000
output/ecc_fe_random_vectors.txt: gen_ecc_random_vectors.py ecc_ref.py
	mkdir -p output
	PYTHONDONTWRITEBYTECODE=1 python3 gen_ecc_random_vectors.py $(ECC_RANDOM_CASES) > $@.tmp
	mv $@.tmp $@

test: output/heap_track_test output/field_engine_model_test output/field_engine_test output/ecc_fe_test output/ecc_fe_random_vectors.txt
	./output/heap_track_test
	./output/field_engine_model_test
	./output/field_engine_test
	./output/ecc_fe_test ecc_fe_vectors.txt output/ecc_fe_random_vectors.txt

# PSA driver for Mbed TLS 4.1. Needs the headers of TF-PSA-Crypto 1.1, not the library:
#   make psa-test TF_PSA_CRYPTO=/path/to/tf-psa-crypto
TF_PSA_CRYPTO ?=
PSA_INCLUDES = -isystem $(TF_PSA_CRYPTO)/include -isystem $(TF_PSA_CRYPTO)/drivers/builtin/include

output/ecc_psa_driver_test: ecc_psa_driver_test.c field_engine_model.c field_engine_model.h test_util.h ../ecc_psa_driver.c ../ecc_psa_driver.h ../ecc_fe.c ../ecc_fe.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	@test -n "$(TF_PSA_CRYPTO)" || { echo "set TF_PSA_CRYPTO"; exit 1; }
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. $(PSA_INCLUDES) ecc_psa_driver_test.c field_engine_model.c ../ecc_psa_driver.c ../ecc_fe.c ../field_engine.c -o $@

psa-test: output/ecc_psa_driver_test
	./output/ecc_psa_driver_test ecc_fe_vectors.txt

# Model of the field engine against its VHDL; needs GHDL
cosim:
	CC="$(CC)" sh cosim/run.sh

clean:
	rm -rf output
