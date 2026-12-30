# Host build of the checks on the TLS calls to the WiFi module (wifi_tls.cc) and on the network target's TLS
# commands; wifi_call, FreeRTOS, lwIP and the module are stand-ins.
#   make (build), make test (build and run)
# U64=2 builds the same checks with the compile flags of the Ultimate 64 Elite II and the C64 Ultimate target (-DU64=2
# -DRISCV=1, no Nios) and against that product's module header, software/u64ctrl/main/rpc_calls.h (the U64=1 pass
# uses raw_u64's). It tests the NET_TLS gate and the network target above the module.
# NIOS=0 with U64=1 is the RISC-V Ultimate 64 target (-DU64=1 -DRISCV=1): it carries no WiFi module code, so only the
# gate is checked there, and it must say NET_TLS is off.
U64     ?= 1
NIOS    ?= 1
ifeq ($(U64)$(NIOS),11)
NIOS_OPT = -DNIOS=1
SUFFIX   =
MODULE   = wifi/raw_u64/main
EXPECT_TLS = 1
else
NIOS_OPT = -DRISCV=1
SUFFIX   = /u64-$(U64)-nios$(NIOS)
MODULE   = u64ctrl/main
EXPECT_TLS = $(if $(filter 2,$(U64)),1,0)
endif
# The other passes work under the ignored result/ and output/
RESULT  = result$(SUFFIX)
OUTPUT  = output$(SUFFIX)

PATH_SW = ../../../../software
TEST    = $(PATH_SW)/test/wifi_tls

VPATH   = $(TEST)/stub $(TEST) $(PATH_SW)/io/wifi $(PATH_SW)/io/uart $(PATH_SW)/$(MODULE) $(PATH_SW)/wifi/common $(PATH_SW)/wifi/tls

CXX     = g++
CPPOPTIONS = -std=gnu++11 -g -O0 -Wall -Wextra -Wno-unused-parameter $(NIOS_OPT) -DU64=$(U64) \
           $(addprefix -I, $(VPATH))

TLS_SRCS   = wifi_tls_test.cc world.cc wifi_tls.cc
TLS_OBJS   = $(addprefix $(OUTPUT)/tls/, $(TLS_SRCS:%.cc=%.o))

# The network target's sources, which a red run can point at another tree.
NET_DIR  = $(PATH_SW)/io/network
NET_PATH = $(TEST)/netstub $(TEST)/stub $(NET_DIR) $(PATH_SW)/io/wifi $(PATH_SW)/io/command_interface $(PATH_SW)/network \
           $(PATH_SW)/lwip/src/include
NET_OPTIONS = -std=gnu++11 -g -O0 -Wall -Wextra -Wno-unused-parameter -Wno-deprecated-declarations $(NIOS_OPT) -DU64=$(U64) $(addprefix -I, $(NET_PATH))
NET_SRCS = net_tls_test.cc net_world.cc ip4addr_aton.cc
NET_OBJS = $(addprefix $(OUTPUT)/net/, $(NET_SRCS:%.cc=%.o)) $(OUTPUT)/net/network_target.o $(OUTPUT)/net/network_target_tls.o $(OUTPUT)/net/wifi_random.o \
           $(OUTPUT)/net/tls_backend_offload.o
NET_OBJS += $(OUTPUT)/net/tls_backend.o
# The back end seam: the same target, with the policy built over the module and two fakes (fake_backends.h).
BE_OBJS  = $(filter-out %/net_tls_test.o %/tls_backend.o %/network_target.o, $(NET_OBJS)) \
           $(OUTPUT)/net/net_backend_test.o $(OUTPUT)/net/tls_backend_fakes.o $(OUTPUT)/net/network_target_soft.o
BE_FLAGS = -DTLS_BACKEND_CHOICE=1 -DTLS_BACKEND_DEFAULT=fake_default_id -include $(TEST)/fake_backends.h \
           -DTLS_BACKEND_LIST='&tls_backend_offload,&fake_backend_a,&fake_backend_b'

.PHONY: all test clean gate

all: $(RESULT)/wifitls $(RESULT)/nettls $(RESULT)/netbackend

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

$(OUTPUT)/net/tls_backend.o: $(NET_DIR)/tls_backend.cc $(NET_DIR)/tls_backend.h
	@mkdir -p $(OUTPUT)/net
	$(CXX) $(NET_OPTIONS) -c -o $@ $<

$(OUTPUT)/net/tls_backend_fakes.o: $(NET_DIR)/tls_backend.cc $(NET_DIR)/tls_backend.h $(TEST)/fake_backends.h
	@mkdir -p $(OUTPUT)/net
	$(CXX) $(NET_OPTIONS) $(BE_FLAGS) -c -o $@ $<

$(OUTPUT)/net/tls_backend_offload.o: $(PATH_SW)/io/wifi/tls_backend_offload.cc $(NET_DIR)/tls_backend.h
	@mkdir -p $(OUTPUT)/net
	$(CXX) $(NET_OPTIONS) -c -o $@ $<

# They see NetworkTarget's members, so a change of the class rebuilds them too.
$(OUTPUT)/net/net_tls_test.o $(OUTPUT)/net/net_backend_test.o: $(NET_DIR)/network_target.h

# The network target as built with TLS in software: the worker's stack (system/tls_soft.mk)
$(OUTPUT)/net/network_target_soft.o: $(NET_DIR)/network_target.cc $(NET_DIR)/network_target.h
	@mkdir -p $(OUTPUT)/net
	cp $< $(OUTPUT)/net/network_target_soft.cc
	$(CXX) $(NET_OPTIONS) -DNET_WORKER_STACK_BYTES=16384 -c -o $@ $(OUTPUT)/net/network_target_soft.cc

# It also stands in for the start-up of TLS in software (system/tls_startup.h)
$(OUTPUT)/net/net_backend_test.o: $(TEST)/net_backend_test.cc $(NET_DIR)/tls_soft_gate.h $(PATH_SW)/system/tls_startup.h
	@mkdir -p $(OUTPUT)/net
	$(CXX) $(NET_OPTIONS) -DTLS_SOFT_MBEDTLS=1 -I$(PATH_SW)/system -c -o $@ $<

$(RESULT)/netbackend: $(BE_OBJS)
	@mkdir -p $(RESULT)
	$(CXX) -o $@ $(BE_OBJS)

$(RESULT)/wifitls: $(TLS_OBJS)
	@mkdir -p $(RESULT)
	$(CXX) -o $@ $(TLS_OBJS)

$(RESULT)/nettls: $(NET_OBJS)
	@mkdir -p $(RESULT)
	$(CXX) -o $@ $(NET_OBJS)

# NET_TLS must be what this target has: on for the Nios II U64 and the U64-II, off for the RISC-V U64.
gate:
	$(CXX) $(NET_OPTIONS) -DEXPECT_NET_TLS=$(EXPECT_TLS) -fsyntax-only $(TEST)/net_gate_test.cc

test: all gate
	@$(RESULT)/wifitls
	@$(RESULT)/nettls
	@$(RESULT)/netbackend
ifeq ($(U64)$(NIOS),11)
	@$(MAKE) U64=2 test
	@$(MAKE) U64=1 NIOS=0 gate
endif

clean:
	@rm -rf output result
