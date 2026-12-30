#!/bin/sh
# Constant time and left over secrets, checked on the RiscV binary (ct_emu.c).
# Needs a C compiler and riscv32-unknown-elf-gcc; with RV_DOCKER=<image> the latter
# is taken from that container. CT_BUILDS="name ..." restricts the builds.
#   ./run.sh [build directory]
set -e
cd "$(dirname "$0")"
here=$(pwd)
system=$(cd "$here/../.." && pwd)
mkdir -p "${1:-$here/../output/ct}"
out=$(cd "${1:-$here/../output/ct}" && pwd)

rv() {
    if [ -n "$RV_DOCKER" ]; then
        docker run --rm -v "$system:$system:ro" -v "$out:$out" -w "$out" "$RV_DOCKER" "$@"
    else
        "$@"
    fi
}

# name, architecture, then compiler options. -Os is what the targets use. It is also
# built without the stack wipe, so that the cleansing of each buffer is checked on
# its own.
builds="
rv32im-Os|rv32im|-Os
rv32im-Os-nowipe|rv32im|-Os -DFIELD_ENGINE_STACK_WIPE=0
rv32i-Os|rv32i|-Os
rv32i-Os-nowipe|rv32i|-Os -DFIELD_ENGINE_STACK_WIPE=0
rv32im-O2|rv32im|-O2
rv32im-O3|rv32im|-O3
rv32i-O3|rv32i|-O3
"

if [ -n "$CT_BUILDS" ]; then
    builds=$(for name in $CT_BUILDS; do echo "$builds" | grep "^$name|"; done)
fi

{
    echo "set -e"
    echo "$builds" | while IFS='|' read -r name arch options; do
        [ -n "$name" ] || continue
        echo "riscv32-unknown-elf-gcc -march=$arch -mabi=ilp32 $options -Wall -Werror -ffunction-sections -mno-div" \
             "-nostartfiles -I$system -T$here/ct.ld -Wl,--gc-sections,-uct_select,-uct_public_key,-uct_ecdh" \
             "$here/ct_target.c $system/ecc_engine.c $system/ecc_fe.c $system/x25519_fe.c $system/field_engine.c -o $out/$name.elf"
        echo "riscv32-unknown-elf-objcopy -O binary $out/$name.elf $out/$name.bin"
        echo "riscv32-unknown-elf-nm $out/$name.elf > $out/$name.sym"
    done
} > "$out/build.sh"
rv sh "$out/build.sh"

${CC:-cc} -O2 -Wall -Wextra -Werror -std=c11 -I"$here/.." "$here/ct_emu.c" "$here/../field_engine_model.c" -o "$out/ct_emu"

status=0
for name in $(echo "$builds" | cut -d'|' -f1); do
    for config in "32 4" "16 5"; do
        echo "== $name, $config"
        # shellcheck disable=SC2086
        "$out/ct_emu" "$out/$name.bin" "$out/$name.sym" $config || status=1
    done
done
exit $status
