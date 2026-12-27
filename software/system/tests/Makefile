CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror

.PHONY: all test cosim clean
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

# The presence decision, once per method that engine_available() can be built with
ENGINE_METHODS = 0 1 2 3
ENGINE_DETECT_TESTS = $(ENGINE_METHODS:%=output/engine_detect_test_%)
$(ENGINE_DETECT_TESTS): output/engine_detect_test_%: engine_detect_test.c test_util.h ../engine_detect.c ../engine_detect.h ../trng.h ../field_engine.c ../field_engine.h ../field_engine_io.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -DENGINE_DETECT=$* -DENGINE_MIN_CORE_VERSION=0x52 -I. -I.. engine_detect_test.c ../engine_detect.c ../field_engine.c -o $@

# Random P-256 cases, from OpenSSL (python 'cryptography') when installed
ECC_RANDOM_CASES ?= 2000
output/ecc_fe_random_vectors.txt: gen_ecc_random_vectors.py ecc_ref.py
	mkdir -p output
	PYTHONDONTWRITEBYTECODE=1 python3 gen_ecc_random_vectors.py $(ECC_RANDOM_CASES) > $@.tmp
	mv $@.tmp $@

test: output/heap_track_test output/field_engine_model_test output/field_engine_test output/ecc_fe_test output/ecc_fe_random_vectors.txt $(ENGINE_DETECT_TESTS)
	./output/heap_track_test
	./output/field_engine_model_test
	./output/field_engine_test
	./output/ecc_fe_test ecc_fe_vectors.txt output/ecc_fe_random_vectors.txt
	for t in $(ENGINE_DETECT_TESTS); do ./$$t || exit 1; done

# Model of the field engine against its VHDL; needs GHDL
cosim:
	CC="$(CC)" sh cosim/run.sh

clean:
	rm -rf output
