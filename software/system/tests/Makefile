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

test: output/heap_track_test output/field_engine_model_test output/field_engine_test
	./output/heap_track_test
	./output/field_engine_model_test
	./output/field_engine_test

# Model of the field engine against its VHDL; needs GHDL
cosim:
	CC="$(CC)" sh cosim/run.sh

clean:
	rm -rf output
