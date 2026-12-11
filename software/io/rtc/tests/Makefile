CXX ?= g++
CXXFLAGS := -std=c++11 -Wall -Wextra -Werror

all:
	$(CXX) $(CXXFLAGS) timezones_test.cc -o timezonesTest
	./timezonesTest
	$(CXX) -std=c++11 -Wall -Wextra -Werror -Wno-unused-parameter -Istub -I.. rtc_clock_test.cc ../rtc_dummy.cc -o rtcClockTest
	./rtcClockTest

clean:
	rm -f timezonesTest rtcClockTest
