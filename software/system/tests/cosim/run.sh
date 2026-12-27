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

# complete curve operations, recorded from the code on the model
${CC:-cc} -O2 -Wall -Wextra -Werror -std=c11 -Dfield_engine_io_read=model_read -Dfield_engine_io_write=model_write \
    -c ../field_engine_model.c -o "$out/model.o"
${CC:-cc} -O2 -Wall -Wextra -Werror -std=c11 -DRUNS_ON_PC -I.. -I../.. ecc_cosim_gen.c "$out/model.o" \
    ../../ecc_engine.c ../../ecc_fe.c ../../x25519_fe.c ../../field_engine.c -o "$out/ecc_gen"

cd "$out"
ghdl -a --std=08 "$rtl/core_pkg.vhd" "$rtl/dsram.vhd" "$rtl/field_engine.vhd" "$here/tb_field_engine.vhd"
ghdl -e --std=08 tb_field_engine
for config in "32 4" "16 5"; do
    set -- $config
    for seed in 1 2 3; do
        ./gen "$1" "$2" "$seed" > "script_$1_$seed.txt"
        echo "word $1, stride bits $2, seed $seed"
        ghdl -r --std=08 tb_field_engine -gg_word="$1" -gg_stride_bits="$2" -gg_script="script_$1_$seed.txt" --ieee-asserts=disable
    done
done
# word width, stride bits, curve, operation; the short ones first. The simulation
# is slow (minutes per operation; P-384 with 16 bit words about half an hour).
# COSIM_OPERATIONS="P-256 ..." restricts them to those curves.
while read -r word stride curve operation; do
    case " ${COSIM_OPERATIONS:-P-256 P-384 X25519} " in
    *" $curve "*) ;;
    *) continue ;;
    esac
    script="script_${word}_${curve}_$operation.txt"
    ./ecc_gen "$word" "$stride" "$curve" "$operation" > "$script"
    echo "word $word, stride bits $stride, $curve $operation"
    ghdl -r --std=08 tb_field_engine -gg_word="$word" -gg_stride_bits="$stride" -gg_script="$script" --ieee-asserts=disable < /dev/null
done <<'EOF'
32 4 X25519 ecdh
32 4 P-256 verify
32 4 P-256 ecdh
16 5 X25519 ecdh
32 4 P-384 ecdh
32 4 P-384 verify
16 5 P-256 ecdh
16 5 P-384 ecdh
EOF
