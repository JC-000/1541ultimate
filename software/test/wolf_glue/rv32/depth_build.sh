#!/bin/sh
# The image of depth.sh. Needs riscv32-unknown-elf-gcc.
# usage: depth_build.sh <tree> <wolfssl> <new output directory>
set -e
W=$1; R=$2; OUT=$3
CC=riscv32-unknown-elf-gcc
T=$W/software/test/wolf_glue/rv32
G=$W/software/system
FL="-march=rv32im -mabi=ilp32 -mno-div -Os -ffunction-sections -fdata-sections -std=gnu99 -DWOLFSSL_USER_SETTINGS -I$G/wolfssl -I$R -I$G -I$G/tests -I$G/trust_roots"
mkdir "$OUT/obj" "$OUT/lib"
for f in "$R"/src/ssl.c "$R"/src/internal.c "$R"/src/tls.c "$R"/src/tls13.c "$R"/src/keys.c "$R"/src/wolfio.c \
    "$R"/wolfcrypt/src/*.c; do
    case $(basename "$f" .c) in
        misc|evp|evp_pk|sp_x86_64|sp_arm*|sp_riscv64|sp_cortexm|sp_dsp32|sp_sm2*|sp_c64) continue ;;
    esac
    # The length of the server's certificate list is measured before TLS 1.3 reads it (wolf_ecc_cb.c)
    measure=
    [ "$(basename "$f" .c)" = tls13 ] && measure=-DProcessPeerCerts=wolf_ecc_process_peer_certs
    $CC $FL $measure -w -c "$f" -o "$OUT/lib/$(basename "$f" .c).o"
done
riscv32-unknown-elf-nm "$OUT/lib/tls13.o" | grep -q "U wolf_ecc_process_peer_certs" ||
    { echo "tls13.c does not measure the server's certificate list"; exit 1; }
riscv32-unknown-elf-ar rcs "$OUT/lib.a" "$OUT"/lib/*.o
for f in wolf_ecc_cb wolf_gcm wolf_seed trng_mbedtls trng_hash_builtin trng field_engine ecc_engine ecc_fe x25519_fe; do
    # QEMU has no field engine and no TRNG: the model and the seed of depth_rv32.c
    # take their place. The frames of the model count with the call, so a figure
    # can only be too high
    case $f in
        field_engine|ecc_engine|ecc_fe|x25519_fe|trng) host=-DRUNS_ON_PC ;;
        *) host= ;;
    esac
    # The scrub out of the way of the measurement, see depth_rv32.c
    $CC $FL -Wall -Wextra -Werror -DWOLF_ECC_SCRUB_BYTES=16 $host -c "$G/$f.c" -o "$OUT/obj/$f.o"
done
for f in roots_wolf root_table; do
    $CC $FL -Wall -Wextra -Werror -c "$G/trust_roots/$f.c" -o "$OUT/obj/$f.o"
done
$CC $FL -w -c "$G/tests/field_engine_model.c" -o "$OUT/obj/field_engine_model.o"
$CC $FL -Wall -Wextra -Werror -c "$T/depth_rv32.c" -o "$OUT/obj/depth_rv32.o"
$CC $FL -nostartfiles --specs=nosys.specs -Wl,--gc-sections -T "$T/virt.ld" "$T/crt0.S" \
    "$OUT"/obj/*.o "$OUT/lib.a" -o "$OUT/depth.elf" 2> "$OUT/link.log" || { cat "$OUT/link.log"; exit 1; }
