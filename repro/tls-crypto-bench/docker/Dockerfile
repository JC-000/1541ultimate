# Toolchain image for the Linux host build and the RV32IM port.
# The base image is pinned by digest (multi-arch index: arm64 and amd64).
# The packages come from the Ubuntu 24.04 archive at build time; the compiler
# and simulator versions are printed in every result header and by
# `docker run IMAGE riscv64-unknown-elf-gcc --version`.
FROM ubuntu@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      build-essential make git curl ca-certificates python3 \
      gcc-riscv64-unknown-elf picolibc-riscv64-unknown-elf qemu-system-misc \
 && rm -rf /var/lib/apt/lists/*
