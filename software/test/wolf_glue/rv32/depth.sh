#!/bin/sh
# depth_rv32.c under QEMU, against the servers of the host tests.
#
# usage: depth.sh <wolfssl> <new output directory> <result directory> <certificate directory>
# The last two hold test_server, tls12_server and the certificates of a host
# build. Needs qemu-system-riscv32, python3, and riscv32-unknown-elf-gcc either
# here or in the container image that RV32_IMAGE names.
set -e
[ $# = 4 ] || { echo "usage: depth.sh <wolfssl> <new output directory> <result directory> <certificates>"; exit 2; }
R=$(cd "$1" && pwd)
mkdir "$2"
OUT=$(cd "$2" && pwd)
W=$(cd "$(dirname "$0")/../../../.." && pwd)
T=$W/software/test/wolf_glue/rv32
if command -v riscv32-unknown-elf-gcc > /dev/null; then
    sh "$T/depth_build.sh" "$W" "$R" "$OUT"
elif [ -n "$RV32_IMAGE" ]; then
    docker run --rm -v "$W:/tree:ro" -v "$R:/wolfssl:ro" -v "$OUT:/out" "$RV32_IMAGE" \
        sh /tree/software/test/wolf_glue/rv32/depth_build.sh /tree /wolfssl /out
else
    echo "no riscv32-unknown-elf-gcc: set RV32_IMAGE to a container image that has it"
    exit 2
fi
python3 "$T/depth.py" "$OUT/depth.elf" "$3" "$4"
