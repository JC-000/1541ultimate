#
# Host build of the entropy callback for Mbed TLS, with the TRNG driver that ships
# and a stubbed seed CSR. Needs no Mbed TLS and no hardware.
#
#   make          build
#   make test     build and run
#
PRJ     = trngentropy
RESULT  = result
OUTPUT  = output

PATH_SW = ../../../../software

VPATH   = $(PATH_SW)/system $(PATH_SW)/test/trng_entropy

CC      = gcc
COPTIONS = -std=c99 -g -O0 -Wall -Wextra -DRUNS_ON_PC -DTRNG_MBEDTLS_WIPE_HOOK -DTRNG_HASH_TEST_HOOK \
           $(addprefix -I, $(VPATH))

SRCS_C  = trng.c trng_mbedtls_access.c trng_hash_builtin.c trng_entropy_test.c
OBJS    = $(addprefix $(OUTPUT)/, $(SRCS_C:%.c=%.o))
HDRS    = $(PATH_SW)/system/trng.h $(PATH_SW)/system/trng_mbedtls.h $(PATH_SW)/system/trng_hash.h

.PHONY: all test clean

all: $(RESULT)/$(PRJ)

$(OUTPUT)/%.o: %.c $(HDRS)
	@mkdir -p $(OUTPUT)
	$(CC) $(COPTIONS) -c -o $@ $<

# includes the source it gives access to
$(OUTPUT)/trng_mbedtls_access.o: $(PATH_SW)/system/trng_mbedtls.c

$(RESULT)/$(PRJ): $(OBJS)
	@mkdir -p $(RESULT)
	$(CC) -o $@ $(OBJS)

test: all
	@$(RESULT)/$(PRJ)
	@$(PATH_SW)/test/trng_entropy/no_xor.sh

clean:
	@rm -rf $(OUTPUT) $(RESULT)
