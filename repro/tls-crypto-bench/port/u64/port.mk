# Library build of the on-device port, for the Ultimate firmware (Nios II or
# RISC-V). The firmware's Makefile includes ../../.. kit Makefile through lib.mk
# with PORT=u64 and passes its compiler and flags:
#   U64_CC, U64_AR, U64_CFLAGS (the firmware's flags for C), U64_DEFS
# (-DU64_ITU_PERIOD=... and, for the Nios II, -DU64_CPU_NIOS=1)
CC = $(U64_CC)
AR = $(U64_AR)
PORT_CFLAGS = $(U64_CFLAGS)
PORT_DEFS = $(U64_DEFS) -DBENCH_DEFAULT_N=3
PORT_SRCS = port/u64/port.c port/u64/timer_itu.c
BUILD_TAG = -$(U64_TAG)
PORT_EXTRA_CFLAGS = -I$(here)/port/u64
PORT_LDFLAGS =
PORT_LIBS =
PORT_POST =
PORT_RUN = @echo "port u64 builds a library only"
