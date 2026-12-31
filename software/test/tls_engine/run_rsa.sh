#!/bin/sh
# rsa_public_test.c, the RSA public key operation (system/tls_rsa_public.c) against the library's, built twice: with
# 64 bit limbs and the host's assembly multiply, and with 32 bit limbs and the C multiply, as the firmware has them.
#   run_rsa.sh <mbedtls-4.1.2 directory> <TF-PSA-Crypto made by prepare_tfpsa.sh> <output directory>
# GUARD: a command the test binaries run under. SAN: sanitizer flags, as run_port.sh.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SYSTEM=$(cd "$HERE/../../system" && pwd)
[ $# -eq 3 ] || { sed -n '2,6p' "$0"; exit 2; }
MBED=$(cd "$1" && pwd)
T=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
CC=${CC:-cc}
SAN=${SAN--fsanitize=address,undefined -fno-sanitize-recover=undefined}

for bits in 64 32; do
    d=$OUT/$bits
    rm -rf "$d"
    mkdir -p "$d"
    limbs=
    if [ $bits = 32 ]; then
        # the assembly of the host does not fit 32 bit limbs; rv32 has none either
        echo '#undef MBEDTLS_HAVE_ASM' > "$d/no_asm.h"
        limbs="-DMBEDTLS_HAVE_INT32 -DTF_PSA_CRYPTO_USER_CONFIG_FILE=\"no_asm.h\" -I$d"
    fi
    FLAGS="$EXTRA -std=gnu11 -O2 -g $SAN $limbs -DRUNS_ON_PC -DECC_PSA_DRIVER_TESTING -DRSA_TEST_LIMB_BITS=$bits
        -DMBEDTLS_CONFIG_FILE=\"u1541_mbedtls_config.h\" -DTF_PSA_CRYPTO_CONFIG_FILE=\"u1541_crypto_config.h\"
        -I$SYSTEM -I$SYSTEM/mbedtls -I$SYSTEM/tests -I$MBED/include -I$MBED/library -I$T/include
        -I$T/drivers/builtin/include -I$T/drivers/builtin/src -I$T/core -I$T/dispatch -I$T/extras -I$T/platform
        -I$T/utilities"
    for source in "$T"/drivers/builtin/src/bignum.c "$T"/drivers/builtin/src/bignum_core.c \
            "$T"/drivers/builtin/src/constant_time.c "$T"/utilities/constant_time.c "$T"/platform/platform.c \
            "$T"/platform/platform_util.c "$T"/utilities/asn1parse.c "$T"/utilities/asn1write.c; do
        [ -f "$source" ] || continue
        $CC $FLAGS -c "$source" -o "$d/$(basename "$source" .c).o"
    done
    # its allocation is the test's, which makes it fail
    $CC $FLAGS -Wall -Wextra -Werror -Dcalloc=test_calloc -c "$SYSTEM/tls_rsa_public.c" -o "$d/tls_rsa_public.o"
    $CC $FLAGS -Wall -Wextra -Werror -c "$HERE/rsa_public_test.c" -o "$d/rsa_public_test.o"
    $CC $SAN "$d"/*.o -o "$d/rsa_public_test"
    $GUARD "$d/rsa_public_test"
done
