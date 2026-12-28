CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror

.PHONY: all test clean
all: test

output/heap_track_test: heap_track_test.c heap_track_test_rtos.h ../heap_track.c
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -pthread -DHEAP_TRACK=1 -DHEAP_TRACK_SLOTS=64 -I. -I.. -I../../FreeRTOS/Source/include -include heap_track_test_rtos.h heap_track_test.c ../heap_track.c -o $@

# The answer of trng_present() is kept, so one process per case
TRNG_PRESENT_CASES = 1 2 3 4 5 6 7 8 9 10
output/trng_present_test: trng_present_test.c test_util.h ../trng.c ../trng.h
	mkdir -p output
	$(CC) $(CFLAGS) -std=c11 -DRUNS_ON_PC -I. -I.. trng_present_test.c ../trng.c -o $@

test: output/heap_track_test output/trng_present_test
	./output/heap_track_test
	for n in $(TRNG_PRESENT_CASES); do ./output/trng_present_test $$n || exit 1; done

clean:
	rm -f output/heap_track_test output/trng_present_test
