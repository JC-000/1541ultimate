CXX ?= g++
CXXFLAGS := -std=c++11 -Wall -Wextra -Werror
# rtc_dummy.cc uses sprintf, which macOS's clang deprecates: not an error here, and the firmware is unchanged
RTC_FLAGS := -std=c++11 -Wall -Wextra -Werror -Wno-deprecated-declarations -Wno-unused-parameter -Istub -I..

all:
	$(CXX) $(CXXFLAGS) timezones_test.cc -o timezonesTest
	./timezonesTest
	$(CXX) $(RTC_FLAGS) rtc_clock_test.cc ../rtc_dummy.cc -o rtcClockTest
	./rtcClockTest
	# a copy, so that its includes find the stand-ins in stub/ rather than the real headers next to it
	mkdir -p output && cp ../../../network/sntp_time.cc output/sntp_time.cc
	$(CXX) $(RTC_FLAGS) -I../../../network rtc_zone_test.cc output/sntp_time.cc ../rtc_dummy.cc -o rtcZoneTest
	./rtcZoneTest

clean:
	rm -rf timezonesTest rtcClockTest rtcZoneTest output
