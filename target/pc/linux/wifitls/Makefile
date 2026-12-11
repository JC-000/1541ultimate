# Host build of the checks on the TLS calls to the WiFi module (wifi_tls.cc) and on the network target's TLS
# commands; wifi_call, FreeRTOS, lwIP and the module are stand-ins.
#   make (build), make test (build and run)
# The default pass (U64=2) builds the checks with the compile flags of the Ultimate 64 Elite II and the C64 Ultimate
# target (-DU64=2 -DRISCV=1, no Nios) and against that product's module header, software/u64ctrl/main/rpc_calls.h.
# It tests the NET_TLS gate, the TLS calls and the network target above the module.
# The other Ultimate 64 targets carry no TLS: U64=1 NIOS=1 is the Nios II target (-DU64=1 -DNIOS=1), U64=1 NIOS=0 the
# RISC-V Ultimate 64 (-DU64=1 -DRISCV=1). Only the gate is checked there, and it must say NET_TLS is off.
U64     ?= 2
NIOS    ?= 0
ifeq ($(NIOS),1)
NIOS_OPT = -DNIOS=1
else
NIOS_OPT = -DRISCV=1
endif
ifeq ($(U64),2)
SUFFIX   =
EXPECT_TLS = 1
else
SUFFIX   = /u64-$(U64)-nios$(NIOS)
EXPECT_TLS = 0
endif
MODULE   = u64ctrl/main
U64_OPT  = $(if $(filter 0,$(U64)),,-DU64=$(U64))
# The other passes work under the ignored result/ and output/
RESULT  = result$(SUFFIX)
OUTPUT  = output$(SUFFIX)

PATH_SW = ../../../../software
TEST    = $(PATH_SW)/test/wifi_tls

VPATH   = $(TEST)/stub $(TEST) $(PATH_SW)/io/wifi $(PATH_SW)/io/uart $(PATH_SW)/$(MODULE) $(PATH_SW)/wifi/common $(PATH_SW)/wifi/tls

CXX     = g++
CPPOPTIONS = -std=gnu++11 -g -O0 -Wall -Wextra -Wno-unused-parameter $(NIOS_OPT) $(U64_OPT) \
           $(addprefix -I, $(VPATH))

TLS_SRCS   = wifi_tls_test.cc world.cc wifi_tls.cc
TLS_OBJS   = $(addprefix $(OUTPUT)/tls/, $(TLS_SRCS:%.cc=%.o))

# The network target's sources, which a red run can point at another tree.
NET_DIR  = $(PATH_SW)/io/network
# lwip/prot/iana.h (the port numbers) comes from the real lwIP, after the stand-ins
NET_PATH = $(TEST)/netstub $(TEST)/stub $(NET_DIR) $(PATH_SW)/io/wifi $(PATH_SW)/io/command_interface $(PATH_SW)/network $(PATH_SW)/lwip/src/include
NET_OPTIONS = -std=gnu++11 -g -O0 -Wall -Wextra -Wno-unused-parameter -Wno-deprecated-declarations $(NIOS_OPT) $(U64_OPT) $(addprefix -I, $(NET_PATH))
NET_SRCS = net_tls_test.cc net_world.cc ip4addr_aton.cc
NET_OBJS = $(addprefix $(OUTPUT)/net/, $(NET_SRCS:%.cc=%.o)) $(OUTPUT)/net/network_target.o $(OUTPUT)/net/network_target_tls.o $(OUTPUT)/net/wifi_random.o

.PHONY: all test clean gate notls

all: $(RESULT)/wifitls $(RESULT)/nettls

$(OUTPUT)/tls/%.o: %.cc
	@mkdir -p $(OUTPUT)/tls
	$(CXX) $(CPPOPTIONS) -c -o $@ $<

$(OUTPUT)/net/wifi_random.o: $(PATH_SW)/io/wifi/wifi_random.cc
	@mkdir -p $(OUTPUT)/net
	$(CXX) $(NET_OPTIONS) $(addprefix -I, $(PATH_SW)/$(MODULE) $(PATH_SW)/wifi/common $(PATH_SW)/wifi/tls $(PATH_SW)/io/uart) -c -o $@ $<

$(OUTPUT)/net/%.o: $(TEST)/%.cc
	@mkdir -p $(OUTPUT)/net
	$(CXX) $(NET_OPTIONS) -c -o $@ $<

# Compiled from a copy, so that its includes find the stand-ins rather than
# the headers next to it (network_interface.h).
$(OUTPUT)/net/network_target.o $(OUTPUT)/net/network_target_tls.o: $(OUTPUT)/net/%.o: $(NET_DIR)/%.cc $(NET_DIR)/network_target.h
	@mkdir -p $(OUTPUT)/net
	cp $< $(OUTPUT)/net/$*.cc
	$(CXX) $(NET_OPTIONS) -c -o $@ $(OUTPUT)/net/$*.cc

$(RESULT)/wifitls: $(TLS_OBJS)
	@mkdir -p $(RESULT)
	$(CXX) -o $@ $(TLS_OBJS)

$(RESULT)/nettls: $(NET_OBJS)
	@mkdir -p $(RESULT)
	$(CXX) -o $@ $(NET_OBJS)

# NET_TLS must be what this target has: on for the U64-II (Elite II and C64 Ultimate), off for the other U64 targets.
gate:
	$(CXX) $(NET_OPTIONS) -DEXPECT_NET_TLS=$(EXPECT_TLS) -fsyntax-only $(TEST)/net_gate_test.cc

# What a target without TLS answers to $21-$25 (the real network_target.cc and network_target_tls.cc, NET_TLS 0). Run for
# U64=1 with and without NIOS, and for no U64 at all (the U2 family): U64=0 leaves -DU64 off.
NOTLS_OBJS = $(addprefix $(OUTPUT)/net/, net_notls_test.o net_world.o ip4addr_aton.o network_target.o network_target_tls.o)

$(RESULT)/netnotls: $(NOTLS_OBJS)
	@mkdir -p $(RESULT)
	$(CXX) -o $@ $(NOTLS_OBJS)

notls: $(RESULT)/netnotls
	@$(RESULT)/netnotls

test: all gate
	@$(RESULT)/wifitls
	@$(RESULT)/nettls
ifeq ($(U64),2)
	@$(MAKE) U64=1 NIOS=1 gate notls
	@$(MAKE) U64=1 NIOS=0 gate notls
	@$(MAKE) U64=0 NIOS=0 gate notls
endif

clean:
	@rm -rf output result
