#!/bin/sh
# Builds tls_engine.c with the port layer (software/system/tls_port) against Mbed TLS 4.1.2, the configuration of
# software/system/mbedtls and the field engine driver, checks that no object of that path calls the C library's clock,
# and runs engine_table.c against an OpenSSL server in the same process, then root_table_test.c.
#   run_port.sh <mbedtls-4.1.2 directory> <output directory>
# Needs cc, c++, OpenSSL 3 (OPENSSL_DIR), python3 with jinja2 and jsonschema.
# JOBS: compilers. GUARD: a command the test binary runs under. LIB_REUSE=1: keep a library already built there.
# ENGINE_SRC: another tls_engine.c (for a RED run). SAN: sanitizer flags. EXTRA: more compiler options, first.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SOFTWARE=$(cd "$HERE/../.." && pwd)
SYSTEM=$SOFTWARE/system
[ $# -eq 2 ] || { sed -n '2,8p' "$0"; exit 2; }
MBED=$(cd "$1" && pwd)
mkdir -p "$2"
OUT=$(cd "$2" && pwd)
CC=${CC:-cc}
CXX=${CXX:-c++}
JOBS=${JOBS:-4}
OPENSSL_DIR=${OPENSSL_DIR:-/opt/homebrew/opt/openssl@3}
ENGINE_SRC=${ENGINE_SRC:-$SOFTWARE/wifi/tls/tls_engine.c}
SAN=${SAN--fsanitize=address,undefined -fno-sanitize-recover=undefined}

T=$OUT/tfpsa
INCLUDES="-I$SYSTEM -I$SYSTEM/trust_roots -I$SYSTEM/mbedtls -I$SYSTEM/tests -I$MBED/include -I$MBED/library -I$T/include
    -I$T/drivers/builtin/include -I$T/drivers/builtin/src -I$T/core -I$T/dispatch -I$T/extras
    -I$T/platform -I$T/utilities"
FLAGS="$EXTRA -O2 -g -DRUNS_ON_PC -DECC_PSA_DRIVER_TESTING -DMBEDTLS_CONFIG_FILE=\"u1541_mbedtls_config.h\"
    -DTF_PSA_CRYPTO_CONFIG_FILE=\"u1541_crypto_config.h\""
PORT="-DTLS_ENGINE_PORT -I$SYSTEM/tls_port -I$SOFTWARE/wifi/tls -I$SOFTWARE/network"

if [ "${LIB_REUSE:-0}" != 1 ] || [ ! -f "$OUT/libmbed.a" ]; then
    "$SYSTEM/mbedtls/prepare_tfpsa.sh" "$MBED" "$T" >/dev/null
    rm -rf "$OUT/obj" "$OUT/libmbed.a"
    mkdir -p "$OUT/obj"
    echo "building the library"
    # its draws ask the TRNG first (tls_drbg_check.c)
    $CC -std=gnu11 $FLAGS $SAN $INCLUDES -Dmbedtls_ctr_drbg_random=u1541_ctr_drbg_random \
        -c "$T/core/psa_crypto_random.c" -o "$OUT/obj/psa_crypto_random.o"
    # every signature and every handshake message pass tls_verify_guard.c
    for file in pk pk_wrap; do
        $CC -std=gnu11 $FLAGS $SAN $INCLUDES -Dpsa_verify_hash=u1541_psa_verify_hash \
            -c "$T/extras/$file.c" -o "$OUT/obj/$file.o"
    done
    for file in ssl_tls ssl_tls13_generic; do
        $CC -std=gnu11 $FLAGS $SAN $INCLUDES -Dmbedtls_ssl_read_record=u1541_ssl_read_record \
            -Dmbedtls_x509_crt_parse_der=u1541_x509_crt_parse_der \
            -Dmbedtls_x509_crt_parse_der_nocopy=u1541_x509_crt_parse_der_nocopy \
            -c "$MBED/library/$file.c" -o "$OUT/obj/$file.o"
    done
    # the RSA public key operation (tls_rsa_public.h), in the library's archive for every test that links it
    $CC -std=gnu11 $FLAGS $SAN $INCLUDES -Dmbedtls_mpi_exp_mod_unsafe=u1541_rsa_public_exp \
        -c "$T/drivers/builtin/src/rsa.c" -o "$OUT/obj/rsa.o"
    $CC -std=gnu11 $FLAGS $SAN $INCLUDES -c "$SYSTEM/tls_rsa_public.c" -o "$OUT/obj/tls_rsa_public.o"
    for source in "$T"/core/*.c "$T"/drivers/builtin/src/*.c "$T"/extras/*.c "$T"/platform/*.c \
            "$T"/utilities/*.c "$T"/dispatch/*.c "$MBED"/library/*.c; do
        [ -f "$source" ] || continue
        case $(basename "$source") in x509write*) continue ;; esac   # need PK writing, which is off
        case $(basename "$source") in rsa.c|psa_crypto_random.c|pk.c|pk_wrap.c|ssl_tls.c|ssl_tls13_generic.c) continue ;; esac
        printf '%s\0%s\0' "$source" "$OUT/obj/$(basename "$source" .c).o"
    done | xargs -0 -n 2 -P "$JOBS" sh -c '$0 -c "$1" -o "$2"' "$CC -std=gnu11 $FLAGS $SAN $(echo $INCLUDES)"
    ar rcs "$OUT/libmbed.a" "$OUT"/obj/*.o 2>/dev/null
fi

# The committed trust root table is what cacert.pem gives, and the generator refuses what it should
make -s -C "$SYSTEM/trust_roots" check

nm "$OUT/obj/psa_crypto_random.o" | grep -q 'u1541_ctr_drbg_random' || {
    echo "the library's draws do not ask the TRNG (psa_crypto_random.o)"; exit 1; }
for symbol in pk:u1541_psa_verify_hash pk_wrap:u1541_psa_verify_hash ssl_tls:u1541_ssl_read_record \
        ssl_tls13_generic:u1541_ssl_read_record; do
    nm "$OUT/obj/${symbol%:*}.o" | grep -q "U _*${symbol#*:}" || {
        echo "the library goes round tls_verify_guard.c or tls_x509_rules.c (${symbol%:*}.o)"; exit 1; }
done

if ! nm "$OUT/obj/rsa.o" | grep -q 'U _*u1541_rsa_public_exp' ||
        nm "$OUT/obj/rsa.o" | grep -q 'U _*mbedtls_mpi_exp_mod_unsafe'; then
    echo "the RSA public key operation does not go through tls_rsa_public.c (rsa.o)"
    exit 1
fi

# No call of the library's parser is left, and every call site is there: in ssl_tls.o the server's list, the copy of a
# session and the load of one
for sites in ssl_tls:3 ssl_tls13_generic:1; do
    object=$OUT/obj/${sites%:*}.o
    if nm "$object" | grep -q "U _*mbedtls_x509_crt_parse" ||
            [ "$(objdump -r "$object" | grep -c '[[:space:]]_*u1541_x509_crt_parse_der$')" -lt "${sites#*:}" ]; then
        echo "the library goes round tls_x509_rules.c (${sites%:*}.o)"
        exit 1
    fi
done

"$HERE/../trng_entropy/no_xor.sh"

rm -rf "$OUT/path" "$OUT/env" "$OUT/product"
mkdir -p "$OUT/path" "$OUT/env" "$OUT/product"
W="-Wall -Wextra -Werror"
P="$CC -std=gnu11 $FLAGS $SAN $INCLUDES"
# The library path: what the firmware would link
for source in ecc_fe.c x25519_fe.c ecc_psa_driver.c ecc_psa_wiring.c ecc_engine.c field_engine.c trng.c trng_mbedtls.c trng_hash_mbedtls.c tls_drbg_check.c; do
    $P $W -c "$SYSTEM/$source" -o "$OUT/path/${source%.c}.o"
done
# the engine table counts the verifications and the certificates read (env_mbedtls.c)
$P $W -Dpsa_verify_hash=test_psa_verify_hash -c "$SYSTEM/tls_verify_guard.c" -o "$OUT/path/tls_verify_guard.o"
$P $W -Dmbedtls_x509_crt_parse_der_with_ext_cb=test_parse_der_with_ext_cb -c "$SYSTEM/tls_x509_rules.c" \
    -o "$OUT/path/tls_x509_rules.o"
$P $PORT $W -Wno-unused-parameter -Wno-sign-compare -c "$ENGINE_SRC" -o "$OUT/path/tls_engine.o"
$P $PORT $W -c "$SYSTEM/tls_port/tls_port.c" -o "$OUT/path/tls_port.o"
for source in root_table.c root_bundle.c roots_mbedtls.c; do
    $P $W -c "$SYSTEM/trust_roots/$source" -o "$OUT/path/${source%.c}.o"
done
# What BUNDLE reads in the firmware: checked with the rest, not linked here (env_mbedtls.c gives the rows' own roots)
$P $PORT $W -c "$SYSTEM/tls_port/tls_port_roots.c" -o "$OUT/product/tls_port_roots.o"
$CXX $FLAGS $SAN $INCLUDES -I"$SOFTWARE/network" -DTLS_SOFT_MBEDTLS=1 $W -c "$SYSTEM/tls_time.cc" -o "$OUT/path/tls_time.o"

# The check must see a call: a probe that makes one has to fail it
printf '#include <time.h>\nlong probe(void) { return (long)time(NULL); }\n' | $CC -x c -c - -o "$OUT/env/probe.o"
if "$SYSTEM/tls_port/check_no_time.sh" "$OUT/env/probe.o" >/dev/null; then
    echo "check_no_time does not see a call of time()"
    exit 1
fi
"$SYSTEM/tls_port/check_no_time.sh" "$OUT/libmbed.a" "$OUT"/path/*.o "$OUT"/product/*.o

# A library without certificate dates must not compile with the engine, whatever an sdkconfig says
mkdir -p "$OUT/env/no_date"
printf '#undef MBEDTLS_HAVE_TIME_DATE\n' > "$OUT/env/no_date/no_date.h"
printf '#define CONFIG_MBEDTLS_SSL_PROTO_TLS1_3 1\n#define CONFIG_MBEDTLS_SSL_PROTO_TLS1_2 1\n#define CONFIG_MBEDTLS_HAVE_TIME_DATE 1\n' \
    > "$OUT/env/no_date/sdkconfig.h"
if $CC -std=gnu11 -I"$OUT/env/no_date" $FLAGS -DTF_PSA_CRYPTO_USER_CONFIG_FILE=\"no_date.h\" $INCLUDES $PORT \
        -fsyntax-only "$ENGINE_SRC" 2> "$OUT/env/no_date/errors"; then
    echo "the engine compiles without MBEDTLS_HAVE_TIME_DATE: certificate dates would be ignored"
    exit 1
fi
grep -q 'Without MBEDTLS_HAVE_TIME_DATE' "$OUT/env/no_date/errors" || { cat "$OUT/env/no_date/errors"; exit 1; }

# The environment and the table
$P $W -c "$SYSTEM/tests/field_engine_model.c" -o "$OUT/env/field_engine_model.o"
$P $PORT -I"$HERE" $W -c "$HERE/env_mbedtls.c" -o "$OUT/env/env_mbedtls.o"
$CXX $FLAGS $SAN -I"$HERE" -I"$SOFTWARE/network" $W -c "$HERE/env_clock.cc" -o "$OUT/env/env_clock.o"
$CC -std=gnu11 -O1 -g $SAN $W -I"$HERE" -I"$OPENSSL_DIR/include" -c "$HERE/table_server.c" -o "$OUT/env/table_server.o"
$CC -std=gnu11 -O1 -g $SAN $PORT -I"$HERE" $W -c "$HERE/engine_table.c" -o "$OUT/env/engine_table.o"
rm "$OUT/env/probe.o"
$CXX $SAN "$OUT"/env/*.o "$OUT"/path/*.o "$OUT/libmbed.a" -L"$OPENSSL_DIR/lib" -lssl -lcrypto -lpthread -o "$OUT/engine_table"
$GUARD "$OUT/engine_table"

# The shipped table against the library, with the engine table's platform (the model engine, the stubbed TRNG)
$P $PORT -I"$HERE" $W -c "$HERE/root_table_test.c" -o "$OUT/product/root_table_test.o"
$CXX $SAN "$OUT/product/root_table_test.o" "$OUT/env/env_mbedtls.o" "$OUT/env/env_clock.o" "$OUT/env/field_engine_model.o" \
    "$OUT/env/table_server.o" \
    "$OUT"/path/*.o "$OUT/libmbed.a" -L"$OPENSSL_DIR/lib" -lssl -lcrypto -lpthread -o "$OUT/root_table_test"
$GUARD "$OUT/root_table_test"

# The RSA public key operation against the library's (tls_rsa_public.h)
$P $W -c "$HERE/rsa_public_test.c" -o "$OUT/product/rsa_public_test.o"
$CXX $SAN "$OUT/product/rsa_public_test.o" "$OUT/env/env_mbedtls.o" "$OUT/env/env_clock.o" \
    "$OUT/env/field_engine_model.o" "$OUT/env/table_server.o" "$OUT"/path/*.o "$OUT/libmbed.a" \
    -L"$OPENSSL_DIR/lib" -lssl -lcrypto -lpthread -o "$OUT/rsa_public_test"
$GUARD "$OUT/rsa_public_test"
