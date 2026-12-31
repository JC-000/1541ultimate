#
# Host build of the reply table of the WiFi command channel, and of
# wifi_cmd.cc against stubs of the UART and the RTOS, and of what wifi_connect.h
# tells the user after a connect from the access point list.
#
#   make          build
#   make test     build and run
#   make legacy   build and run the model of the table before the fix; it fails
#
PRJ     = wifireply
RESULT  = result
OUTPUT  = output

PATH_SW = ../../../../software

VPATH   = $(PATH_SW)/io/wifi $(PATH_SW)/test/wifi_reply
STUBS   = $(PATH_SW)/test/wifi_reply/stubs

CC      = gcc
COPTIONS = -std=c99 -g -O0 -Wall -Wextra -Wno-unused-parameter \
           $(addprefix -I, $(VPATH))

# The TRNG sources are C and are built here with g++: the stubs' FreeRTOS.h widens uint32_t, so every file of
# wifi_cmd has to be compiled with it. g++ calls _Static_assert static_assert.
CXX     = g++
CXXOPTIONS = -std=c++11 -g -O0 -w -DRISCV=1 -DU64=2 -DRUNS_ON_PC -D_Static_assert=static_assert -include $(STUBS)/FreeRTOS.h -I$(STUBS) $(addprefix -I, $(VPATH)) \
             -I$(PATH_SW)/io/uart -I$(PATH_SW)/u64ctrl/main -I$(PATH_SW)/system \
             -I$(PATH_SW)/wifi/common -I$(PATH_SW)/wifi/tls

SRCS_C  = wifi_reply_test.c
OBJS    = $(addprefix $(OUTPUT)/, $(SRCS_C:%.c=%.o))
CMD_SRC = $(PATH_SW)/io/wifi/wifi_cmd.cc $(PATH_SW)/io/wifi/wifi_random.cc $(PATH_SW)/io/wifi/wifi_get_random.cc $(PATH_SW)/io/wifi/wifi_entropy.cc $(PATH_SW)/system/trng.c $(PATH_SW)/system/trng_mbedtls.c $(PATH_SW)/system/trng_hash_builtin.c $(PATH_SW)/test/wifi_reply/wifi_cmd_test.cc
CMD_DEP = $(wildcard $(PATH_SW)/io/wifi/*.h $(PATH_SW)/system/trng*.h $(STUBS)/*.h)
CONN_SRC = $(PATH_SW)/test/wifi_reply/wifi_connect_test.cc
# The real dma_uart.cc, against stubs of the queues, the buffer pool and the scheduler
UART_SRC = $(PATH_SW)/test/wifi_reply/dma_uart_test.cc $(PATH_SW)/io/uart/dma_uart.cc
UART_DEP = $(wildcard $(PATH_SW)/io/uart/*.h $(PATH_SW)/test/wifi_reply/uartstubs/*.h)
UARTOPTIONS = -std=c++11 -g -O0 -w -DRISCV=1 -DRUNS_ON_PC -DCLOCK_FREQ=66666667 \
              -I$(PATH_SW)/test/wifi_reply/uartstubs -I$(PATH_SW)/io/uart -I$(PATH_SW)/system \
              -I$(PATH_SW)/network

.PHONY: all test legacy clean

all: $(RESULT)/$(PRJ) $(RESULT)/wifi_cmd $(RESULT)/wifi_connect $(RESULT)/dma_uart

$(OUTPUT)/%.o: %.c wifi_reply.h
	@mkdir -p $(OUTPUT)
	$(CC) $(COPTIONS) -c -o $@ $<

$(RESULT)/$(PRJ): $(OBJS)
	@mkdir -p $(RESULT)
	$(CC) -o $@ $(OBJS)

$(RESULT)/wifi_cmd: $(CMD_SRC) $(CMD_DEP)
	@mkdir -p $(RESULT)
	$(CXX) $(CXXOPTIONS) -o $@ $(CMD_SRC)

$(RESULT)/wifi_connect: $(CONN_SRC) $(CMD_DEP)
	@mkdir -p $(RESULT)
	$(CXX) $(CXXOPTIONS) -o $@ $(CONN_SRC)

$(RESULT)/dma_uart: $(UART_SRC) $(UART_DEP)
	@mkdir -p $(RESULT)
	$(CXX) $(UARTOPTIONS) -o $@ $(UART_SRC)

test: all
	@$(RESULT)/$(PRJ)
	@mkdir -p $(OUTPUT)
	@$(RESULT)/wifi_cmd > $(OUTPUT)/wifi_cmd.log || { grep '^FAIL' $(OUTPUT)/wifi_cmd.log; tail -n 1 $(OUTPUT)/wifi_cmd.log; exit 1; }
	@tail -n 1 $(OUTPUT)/wifi_cmd.log
	@$(RESULT)/wifi_connect
	@$(RESULT)/dma_uart

legacy:
	@mkdir -p $(OUTPUT)
	$(CC) $(COPTIONS) -DWIFI_REPLY_LEGACY -o $(OUTPUT)/legacy $(PATH_SW)/test/wifi_reply/wifi_reply_test.c
	@$(OUTPUT)/legacy

clean:
	@rm -rf $(OUTPUT) $(RESULT)
