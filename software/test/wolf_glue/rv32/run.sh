#!/bin/sh
# residue_rv32.c under QEMU. It pins the size of the scrub in wolf_gcm.c, which
# is to be run again after a change of the compiler, of its flags or of wolfSSL:
#
#   margin 0     the scrub as shipped leaves nothing
#   margin 512   nor does one that is 512 bytes shorter: the room there is
#   margin 1024  one that is 1024 bytes shorter does, which shows that the test
#                sees what it looks for
#
# usage: run.sh <wolfssl> <new output directory>
# Needs qemu-system-riscv32, and riscv32-unknown-elf-gcc either here or in the
# container image that RV32_IMAGE names.
set -e
[ $# = 2 ] || { echo "usage: run.sh <wolfssl> <new output directory>"; exit 2; }
R=$(cd "$1" && pwd)
mkdir "$2"
OUT=$(cd "$2" && pwd)
W=$(cd "$(dirname "$0")/../../../.." && pwd)
if command -v riscv32-unknown-elf-gcc > /dev/null; then
    sh "$W/software/test/wolf_glue/rv32/build.sh" "$W" "$R" "$OUT"
elif [ -n "$RV32_IMAGE" ]; then
    docker run --rm -v "$W:/tree:ro" -v "$R:/wolfssl:ro" -v "$OUT:/out" "$RV32_IMAGE" \
        sh /tree/software/test/wolf_glue/rv32/build.sh /tree /wolfssl /out
else
    echo "no riscv32-unknown-elf-gcc: set RV32_IMAGE to a container image that has it"
    exit 2
fi

failures=0
for elf in "$OUT"/*.elf; do
    name=$(basename "$elf" .elf)
    status=0
    qemu-system-riscv32 -M virt -bios none -nographic -monitor none -serial stdio -kernel "$elf" \
        < /dev/null > "$OUT/$name.log" || status=$?
    case $name in
        *-1024) want=1 ;;
        *) want=0 ;;
    esac
    echo "$name: status $status, wanted $want: $(cat "$OUT/$name.log")"
    [ $status = $want ] || failures=$((failures + 1))
done
echo "rv32 residue: $failures failures"
[ $failures = 0 ]
