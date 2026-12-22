# RV32IM bare-metal port, run under QEMU with exact instruction counting.
# These are NOT the firmware's flags. This build uses GCC 13.2 with -msave-restore and picolibc;
# the C64 Ultimate firmware build uses GCC 11.3 (xPack) without -msave-restore (see
# target/u64ii/riscv/ultimate/Makefile in the firmware tree). Counts are comparable with device
# times only approximately; see the README.
CC = riscv64-unknown-elf-gcc
AR = riscv64-unknown-elf-ar
PORT_CFLAGS = -march=rv32im -mabi=ilp32 -Os -mno-div -msave-restore --specs=picolibc.specs
PORT_DEFS = -DBENCH_DEFAULT_N=3
# Versions of the C library and the simulator for the result header (the
# compiler version is in the "cc" line). Empty outside the Docker image.
PORT_EXTRA_CFLAGS = -DBENCH_TOOLCHAIN='"picolibc-riscv64-unknown-elf $(shell dpkg-query -W -f='$${Version}' picolibc-riscv64-unknown-elf 2>/dev/null || echo unknown); $(shell qemu-system-riscv32 --version 2>/dev/null | head -n 1)"'
PORT_SRCS = port/rv32im/port.c port/rv32im/softdiv.c port/rv32im/syscalls.c port/rv32im/crt0.S
PORT_LDFLAGS = -nostartfiles -T $(here)/port/rv32im/link.ld -Wl,--gc-sections -Wl,-Map=$(BUILD)/bench.map
PORT_LIBS = -lc -lgcc
PORT_POST = @riscv64-unknown-elf-objdump -d $(BIN) > $(BUILD)/bench.dis; \
  if grep -E '^[[:space:]]*[0-9a-f]+:[[:space:]]+[0-9a-f]+[[:space:]]+(div|divu|rem|remu)[[:space:]]' $(BUILD)/bench.dis > $(BUILD)/divcheck.txt; then \
    echo "ERROR: hardware divide/remainder instructions in the image (see $(BUILD)/divcheck.txt)"; exit 1; fi
QEMU = qemu-system-riscv32
PORT_RUN = $(QEMU) -machine virt -m 128M -nographic -monitor none -serial stdio -bios none -icount shift=0 -kernel $(BIN)

# MEM=word links word-wise memcpy/memset (port/rv32im/fastmem.c) instead of
# the C library's byte loops. See that file and the README.
MEM ?= libc
ifeq ($(MEM),word)
PORT_SRCS += port/rv32im/fastmem.c
PORT_DEFS += -DBENCH_MEM_WORD=1
BUILD_TAG = -wordmem
endif
