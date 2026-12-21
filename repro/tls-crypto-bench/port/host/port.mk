# Host port: system compiler, ns timer.
CC ?= cc
PORT_CFLAGS = -O2
PORT_DEFS = -DBENCH_DEFAULT_N=11
PORT_SRCS = port/host/port.c
PORT_LDFLAGS =
PORT_LIBS =
