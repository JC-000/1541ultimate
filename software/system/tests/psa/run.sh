#!/bin/sh
# Builds Mbed TLS 4.1.2 with the field engine driver for the host, with the
# configuration of software/system/mbedtls, and runs the known answer and TLS
# tests against the engine model. Twice: with the built-in software ECC behind the
# driver (the default), and with none.
#   run.sh <mbedtls-4.1.2 directory> [output directory]
# Needs cc, openssl, python3 with jinja2 and jsonschema. PART=fallback or
# PART=nosw runs one of the two builds; JOBS sets the number of compilers.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SYSTEM=$(cd "$HERE/../.." && pwd)
TESTS=$SYSTEM/tests
[ $# -ge 1 ] || { sed -n '2,9p' "$0"; exit 2; }
MBED=$(cd "$1" && pwd)
OUT=${2:-$TESTS/output/psa}
CC=${CC:-cc}
JOBS=${JOBS:-4}
PART=${PART:-all}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

"$SYSTEM/mbedtls/prepare_tfpsa.sh" "$MBED" "$OUT/tfpsa" >/dev/null
"$HERE/gen_certs.sh" "$OUT/pki"

T=$OUT/tfpsa
INCLUDES="-I$SYSTEM -I$SYSTEM/mbedtls -I$TESTS -I$HERE -I$MBED/include -I$MBED/library -I$T/include
    -I$T/drivers/builtin/include -I$T/drivers/builtin/src -I$T/core -I$T/dispatch -I$T/extras
    -I$T/platform -I$T/utilities"
FLAGS="-O2 -g -std=gnu11 -DRUNS_ON_PC -DECC_PSA_DRIVER_TESTING -DMBEDTLS_CONFIG_FILE=\"u1541_mbedtls_config.h\"
    -DTF_PSA_CRYPTO_CONFIG_FILE=\"u1541_crypto_config.h\" -DMBEDTLS_USER_CONFIG_FILE=\"test_config.h\""

build() { # name, extra flags
    d=$OUT/$1
    rm -rf "$d"
    mkdir -p "$d/obj"
    echo "building the library ($1)"
    for source in "$T"/core/*.c "$T"/drivers/builtin/src/*.c "$T"/extras/*.c "$T"/platform/*.c \
            "$T"/utilities/*.c "$T"/dispatch/*.c "$MBED"/library/*.c; do
        [ -f "$source" ] || continue
        case $(basename "$source") in x509write*) continue ;; esac   # need PK writing, which is off
        case $(basename "$source") in
        ecp.c|ecp_curves.c|ecp_curves_new.c|ecdsa.c|ecdh.c) count=yes ;;
        *) count=no ;;
        esac
        object=$d/obj/$(basename "$source" .c).o
        [ ! -e "$object" ] || { echo "two sources named $(basename "$source")"; exit 1; }
        : > "$object"
        printf '%s\0%s\0%s\0' "$source" "$object" "$count"
    done | xargs -0 -n 3 -P "$JOBS" sh -c '
        if [ "$3" = no ]; then exec $0 -c "$1" -o "$2"; fi
        # every function entered is counted: the hooks of these sources get their own name
        $0 -finstrument-functions -S "$1" -o "$2.s" &&
        sed "s/__cyg_profile_func_enter/u1541_sw_ecc_enter/g; s/__cyg_profile_func_exit/u1541_sw_ecc_exit/g" \
            "$2.s" > "$2.counted.s" &&
        $0 -c "$2.counted.s" -o "$2"' "$CC $FLAGS $2 $(echo $INCLUDES)"
    ar rcs "$d/libmbed.a" "$d"/obj/*.o 2>/dev/null

    for source in ecc_fe.c x25519_fe.c; do
        $CC $FLAGS $2 $INCLUDES -Wall -Wextra -Werror -finstrument-functions -c "$SYSTEM/$source" \
            -o "$d/${source%.c}.o"
    done
    for source in "$SYSTEM/ecc_psa_driver.c" "$SYSTEM/ecc_psa_wiring.c" "$SYSTEM/ecc_engine.c" "$SYSTEM/field_engine.c" \
            "$SYSTEM/trng.c" "$SYSTEM/trng_mbedtls.c" "$SYSTEM/trng_hash_mbedtls.c" "$TESTS/field_engine_model.c" \
            "$HERE/support.c" "$HERE/counters.c"; do
        o=$d/$(basename "$source" .c).o
        $CC $FLAGS $2 $INCLUDES -Wall -Wextra -Werror -c "$source" -o "$o"
    done
    for test in kat_test tls_test; do
        $CC $FLAGS $2 $INCLUDES -Wall -Wextra -Werror "$HERE/$test.c" "$d"/*.o "$d/libmbed.a" -lpthread -o "$d/$test"
    done
}

VECTORS="$TESTS/ecc_fe_vectors.txt $TESTS/ecc_fe_p384_vectors.txt $TESTS/x25519_fe_vectors.txt"
status=0
if [ "$PART" != nosw ]; then
    build fallback ""
    "$OUT/fallback/kat_test" $VECTORS || status=1
    "$OUT/fallback/tls_test" "$OUT/pki" || status=1

    # wrappers without the verify call: the start-up check must tell
    echo "building the mis-wired library"
    d=$OUT/miswired
    rm -rf "$d"
    mkdir -p "$d"
    cp -R "$T/core" "$d/core"
    sed 's/u1541_ecc_transparent_verify_hash(/psa_verify_hash_builtin(/' \
        "$T/core/psa_crypto_driver_wrappers.h" > "$d/core/psa_crypto_driver_wrappers.h"
    ! cmp -s "$T/core/psa_crypto_driver_wrappers.h" "$d/core/psa_crypto_driver_wrappers.h"
    sh -c '$0 -c "$1" -o "$2"' "$CC $FLAGS $(echo $INCLUDES)" "$d/core/psa_crypto.c" "$d/psa_crypto.o"
    $CC $FLAGS $INCLUDES -Wall -Wextra -Werror "$HERE/tls_test.c" "$d/psa_crypto.o" "$OUT"/fallback/*.o \
        "$OUT/fallback/libmbed.a" -lpthread -o "$d/tls_test"
    "$d/tls_test" "$OUT/pki" miswired || status=1

    # the path TLS takes (mbedtls_pk_verify) verifying beside psa_verify_hash(),
    # in software, with the wrappers as they should be
    echo "building the library with another verify path"
    d=$OUT/otherpath
    rm -rf "$d"
    mkdir -p "$d"
    sh -c '$0 -Dpsa_verify_hash=u1541_test_other_verify -c "$1" -o "$2"' "$CC $FLAGS $(echo $INCLUDES)" \
        "$T/extras/pk_wrap.c" "$d/pk_wrap.o"
    nm "$d/pk_wrap.o" | grep -q u1541_test_other_verify
    sh -c '$0 -Wall -Werror -c "$1" -o "$2"' "$CC $FLAGS $(echo $INCLUDES)" "$HERE/other_verify.c" "$d/other_verify.o"
    $CC $FLAGS $INCLUDES -Wall -Wextra -Werror "$HERE/tls_test.c" "$d"/*.o "$OUT"/fallback/*.o \
        "$OUT/fallback/libmbed.a" -lpthread -o "$d/tls_test"
    "$d/tls_test" "$OUT/pki" otherpath || status=1
fi
if [ "$PART" != fallback ]; then
    [ -x "$OUT/fallback/tls_test" ] || build fallback ""
    build nosw -DU1541_ECC_NO_SOFTWARE_FALLBACK
    if nm "$OUT/nosw/tls_test" | grep -E 'mbedtls_(ecp_mul|ecp_muladd|ecdsa_verify|ecp_check_pubkey|ecdsa_sign)'; then
        echo "software ECC is linked into the build that should have none"
        status=1
    else
        echo "nosw: no software ECC symbol in the linked client"
    fi
    "$OUT/nosw/kat_test" $VECTORS || status=1
    "$OUT/nosw/tls_test" "$OUT/pki" peer "$OUT/fallback/tls_test" || status=1
fi
exit $status
