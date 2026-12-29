#!/bin/sh
# The images of run.sh. Needs riscv32-unknown-elf-gcc.
# usage: build.sh <tree> <wolfssl> <new output directory>
set -e
W=$1; R=$2; OUT=$3
CC=riscv32-unknown-elf-gcc
T=$W/software/test/wolf_glue/rv32
G=$W/software/system
# march, then the margins: bytes by which the scrub of wolf_gcm.c is shortened
for spec in rv32im:0,512,1024 rv32i:0,512; do
    march=${spec%:*}
    B=$OUT/$march
    mkdir "$B"
    FL="-march=$march -mabi=ilp32 -mno-div -Os -ffunction-sections -fdata-sections -std=gnu99 -DWOLFSSL_USER_SETTINGS -I$G/wolfssl -I$R -I$G"
    for f in "$R"/wolfcrypt/src/*.c; do
        case $(basename "$f" .c) in
            misc|evp|evp_pk|sp_x86_64|sp_arm*|sp_riscv64|sp_cortexm|sp_dsp32|sp_sm2*|sp_c64) continue ;;
        esac
        $CC $FL -w -c "$f" -o "$B/$(basename "$f" .c).o"
    done
    riscv32-unknown-elf-ar rcs "$B/lib.a" "$B"/*.o
    for margin in $(echo ${spec#*:} | tr , ' '); do
        $CC $FL -Wall -Wextra -Werror -DWOLF_GCM_SCRUB_MARGIN=$margin -c "$G/wolf_gcm.c" -o "$B/gcm-$margin.gcm"
        $CC $FL -nostartfiles --specs=nosys.specs -Wl,--gc-sections -T "$T/virt.ld" "$T/crt0.S" \
            "$T/residue_rv32.c" -x none "$B/gcm-$margin.gcm" "$B/lib.a" -o "$OUT/$march-$margin.elf" 2> "$B/link-$margin.log" ||
            { cat "$B/link-$margin.log"; exit 1; }
    done
done
