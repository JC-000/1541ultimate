#!/bin/sh
# Compares the host model of the field engine with its VHDL. Needs GHDL (VHDL-2008)
# and a C compiler:  ./run.sh [build directory]
set -e
cd "$(dirname "$0")"
here=$(pwd)
rtl=$here/../../../../fpga/cpu_unit/rvlite/vhdl_source
out=${1:-$here/../output/cosim}
mkdir -p "$out"

${CC:-cc} -O2 -Wall -Wextra -Werror -std=c11 field_engine_cosim_gen.c ../field_engine_model.c -o "$out/gen"

cd "$out"
ghdl -a --std=08 "$rtl/core_pkg.vhd" "$rtl/dsram.vhd" "$rtl/field_engine.vhd" "$here/tb_field_engine.vhd"
ghdl -e --std=08 tb_field_engine
for config in "32 4" "16 5"; do
    set -- $config
    for seed in 1 2 3; do
        ./gen "$1" "$2" "$seed" > "script_$1_$seed.txt"
        echo "word $1, stride bits $2, seed $seed"
        ghdl -r --std=08 tb_field_engine -gg_word="$1" -gg_stride_bits="$2" -gg_script="script_$1_$seed.txt" --ieee-asserts=disable-at-0
    done
done
