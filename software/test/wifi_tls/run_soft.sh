#!/bin/sh
# Builds and runs net_soft_test.cc: the real network target over the real soft TLS back end (tls_local.cc), the
# session engine, the start-up and the library, with net_world's lwIP sockets leading to an OpenSSL server, next to the
# offload over the pretend module.
#   run_soft.sh <output directory of test/tls_engine/run_port.sh> <output directory>
# SOFT: mbedtls (default), wolfssl or both, as TLS_SOFT. With mbedtls and both: MBEDTLS_DIR, and the first directory
# holds libmbed.a and the patched TF-PSA-Crypto (run run_port.sh first). With wolfssl and both: WOLFSSL_DIR, and
# WOLF_ENGINE the output directory of run_port_wolf.sh, which holds libwolf.a. Needs cc, c++ and OpenSSL 3.
# GUARD: a command the test binary runs under. SAN: sanitizer flags, as run_port.sh.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SOFTWARE=$(cd "$HERE/../.." && pwd)
SYSTEM=$SOFTWARE/system
[ $# -eq 2 ] || { sed -n '2,7p' "$0"; exit 2; }
ENGINE=$(cd "$1" && pwd)
mkdir -p "$2"
OUT=$(cd "$2" && pwd)
CC=${CC:-cc}
CXX=${CXX:-c++}
OPENSSL_DIR=${OPENSSL_DIR:-/opt/homebrew/opt/openssl@3}
SAN=${SAN--fsanitize=address,undefined -fno-sanitize-recover=undefined}
SOFT=${SOFT:-mbedtls}
case $SOFT in mbedtls|wolfssl|both) ;; *) echo "SOFT is mbedtls, wolfssl or both"; exit 2 ;; esac
HAS_MBED=; HAS_WOLF=
[ "$SOFT" = wolfssl ] || HAS_MBED=1
[ "$SOFT" = mbedtls ] || HAS_WOLF=1

LIBINC="-I$SYSTEM -I$SYSTEM/trust_roots -I$SYSTEM/tests"
CONFIG=
DEFS=
LIBS=
if [ $HAS_MBED ]; then
    MBED=${MBEDTLS_DIR:?the Mbed TLS 4.1.2 directory}
    T=$ENGINE/tfpsa
    LIBINC="$LIBINC -I$SYSTEM/mbedtls -I$MBED/include -I$T/include -I$T/drivers/builtin/include
        -I$T/drivers/builtin/src -I$T/core -I$T/dispatch -I$T/extras -I$T/platform -I$T/utilities"
    CONFIG="-DMBEDTLS_CONFIG_FILE=\"u1541_mbedtls_config.h\" -DTF_PSA_CRYPTO_CONFIG_FILE=\"u1541_crypto_config.h\""
    DEFS="-DTLS_SOFT_MBEDTLS=1 -DTEST_SOFT_MBEDTLS"
    LIBS="$ENGINE/libmbed.a"
fi
if [ $HAS_WOLF ]; then
    WOLF=${WOLFSSL_DIR:?the wolfSSL 5.9.6 directory}
    LIBINC="$LIBINC -I$SYSTEM/wolfssl -I$WOLF"
    DEFS="$DEFS -DTLS_SOFT_WOLFSSL=1 -DTEST_SOFT_WOLFSSL -DWOLFSSL_USER_SETTINGS"
    LIBS="$LIBS ${WOLF_ENGINE:?the output directory of run_port_wolf.sh}/libwolf.a"
    # as the library was built
    [ $HAS_MBED ] || SAN="$SAN -fno-sanitize=alignment"
fi
FLAGS="-O1 -g $SAN -Wall -Wextra -Wno-unused-parameter -DRUNS_ON_PC $DEFS $CONFIG"
# As the C64 Ultimate target sees the network target (target/pc/linux/wifitls, U64=2)
NET="-std=gnu++11 -DRISCV=1 -DU64=2 -Wno-deprecated-declarations"
NETINC="-I$HERE/netstub -I$HERE/stub -I$HERE -I$SOFTWARE/io/network -I$SOFTWARE/io/wifi -I$SOFTWARE/io/command_interface
    -I$SOFTWARE/network -I$SOFTWARE/lwip/src/include -I$SOFTWARE/u64ctrl/main -I$SOFTWARE/wifi/common
    -I$SOFTWARE/wifi/tls -I$SOFTWARE/io/uart"

rm -rf "$OUT/obj"
mkdir -p "$OUT/obj"
O=$OUT/obj

# The library path and the start-up, as the firmware links them
sources="ecc_fe.c x25519_fe.c ecc_engine.c trng.c trng_mbedtls.c"
[ $HAS_MBED ] && sources="$sources ecc_psa_driver.c ecc_psa_wiring.c trng_hash_mbedtls.c tls_drbg_check.c tls_x509_rules.c" ||
    sources="$sources trng_hash_builtin.c"
[ $HAS_WOLF ] && sources="$sources wolf_ecc_cb.c wolf_gcm.c wolf_seed.c"
for source in $sources; do
    $CC -std=gnu11 $FLAGS -DECC_PSA_DRIVER_TESTING $LIBINC -c "$SYSTEM/$source" -o "$O/${source%.c}.o"
done
for source in field_engine.c engine_detect.c; do
    $CC -std=gnu11 $FLAGS -DENGINE_DETECT=1 -DFIELD_ENGINE_EXTERNAL_LOCK $LIBINC -c "$SYSTEM/$source" \
        -o "$O/${source%.c}.o"
done
$CC -std=gnu11 $FLAGS $LIBINC -c "$SYSTEM/tests/field_engine_model.c" -o "$O/field_engine_model.o"
# The start-up as the firmware builds it (no RUNS_ON_PC), except the library's locks: soft_stub/platform_mbedtls.c.
# wolfSSL's settings refuse a CPU they do not know, so its file keeps the define
TARGET=$(echo "$FLAGS" | sed 's/-DRUNS_ON_PC//')
for source in tls_startup.c tls_platform.c; do
    $CC -std=gnu11 $TARGET -DRUNS_ON_PC -I"$HERE/soft_stub" $LIBINC -c "$SYSTEM/$source" -o "$O/${source%.c}.o"
done
if [ $HAS_MBED ]; then
    $CC -std=gnu11 $TARGET -I"$HERE/soft_stub" $LIBINC -c "$SYSTEM/tls_startup_mbedtls.c" -o "$O/tls_startup_mbedtls.o" \
        ${HAS_WOLF:+-DRUNS_ON_PC}
    $CC -std=gnu11 $FLAGS -I"$HERE/soft_stub" $LIBINC -c "$HERE/soft_stub/platform_mbedtls.c" -o "$O/platform_mbedtls.o"
fi
[ $HAS_WOLF ] && $CC -std=gnu11 $FLAGS -I"$HERE/soft_stub" $LIBINC -c "$SYSTEM/tls_startup_wolfssl.c" \
    -o "$O/tls_startup_wolfssl.o"
$CXX -std=gnu++11 $FLAGS $LIBINC -I"$HERE/stub" -c "$SYSTEM/tls_time.cc" -o "$O/tls_time.o"

# The engines and their port: one port, Mbed TLS's when it is there
PORT="-DTLS_ENGINE_PORT -I$SYSTEM/tls_port -I$SOFTWARE/wifi/tls -I$SOFTWARE/network"
NAMES=
[ "$SOFT" = both ] && NAMES="-include $SOFTWARE/wifi/tls/tls_engine_wolf_names.h"
if [ $HAS_MBED ]; then
    for source in "$SOFTWARE/wifi/tls/tls_engine.c" "$SYSTEM/tls_port/tls_port.c"; do
        $CC -std=gnu11 $FLAGS -Wno-sign-compare $PORT $LIBINC -c "$source" -o "$O/$(basename "${source%.c}").o"
    done
    # The limits on what a handshake may verify; what they let through is counted by the test (test_psa_verify_hash)
    $CC -std=gnu11 $FLAGS -Dpsa_verify_hash=test_psa_verify_hash $LIBINC -c "$SYSTEM/tls_verify_guard.c" \
        -o "$O/tls_verify_guard.o"
    roots="root_table.c root_bundle.c roots_mbedtls.c"
else
    $CC -std=gnu11 $FLAGS $PORT $LIBINC -c "$SYSTEM/tls_port/tls_port_wolf.c" -o "$O/tls_port_wolf.o"
    roots="root_table.c root_bundle.c"
fi
if [ $HAS_WOLF ]; then
    # wolfSSL's counterpart: the budget it is given is what the test reads (test_set_budget)
    $CC -std=gnu11 $FLAGS $PORT $LIBINC $NAMES -Dwolf_ecc_set_budget=test_set_budget \
        -c "$SOFTWARE/wifi/tls/tls_engine_wolf.c" -o "$O/tls_engine_wolf.o"
    roots="$roots roots_wolf.c"
fi
for source in $roots; do
    $CC -std=gnu11 $FLAGS $LIBINC -c "$SYSTEM/trust_roots/$source" -o "$O/${source%.c}.o"
done

# The network target, the back ends and the world
for source in network_target network_target_tls; do
    cp "$SOFTWARE/io/network/$source.cc" "$O/$source.cc" # so that its includes find the stand-ins
    $CXX $NET $FLAGS $NETINC -c "$O/$source.cc" -o "$O/$source.o"
done
$CXX $NET $FLAGS $NETINC -c "$SOFTWARE/io/wifi/wifi_random.cc" -o "$O/wifi_random.o"
$CXX $NET $FLAGS $NETINC -c "$SOFTWARE/io/wifi/tls_backend_offload.cc" -o "$O/tls_backend_offload.o"
$CXX $NET $FLAGS $NETINC -DTLS_BACKEND_CHOICE=1 -c "$SOFTWARE/io/network/tls_backend.cc" -o "$O/tls_backend.o"
$CXX $NET $FLAGS $NETINC $LIBINC -c "$SOFTWARE/io/wifi/tls_local.cc" -o "$O/tls_local.o"
[ "$SOFT" = both ] &&
    $CXX $NET $FLAGS $NETINC $LIBINC -c "$SOFTWARE/io/wifi/tls_local_wolfssl.cc" -o "$O/tls_local_wolfssl.o"
# The module's answer checks, which the soft back end reads its own replies with. Its calls of the module are the
# pretend module's (net_world.cc), so here they go by other names.
RENAME=""
for f in open step close close_send stats close_all set_ca; do
    RENAME="$RENAME -Dwifi_tls_$f=unused_wifi_tls_$f"
done
$CXX $NET $FLAGS $NETINC $RENAME -c "$SOFTWARE/io/wifi/wifi_tls.cc" -o "$O/wifi_tls.o"
for source in net_world.cc ip4addr_aton.cc; do
    $CXX $NET $FLAGS $NETINC -c "$HERE/$source" -o "$O/${source%.cc}.o"
done
$CXX $NET $FLAGS $NETINC -I"$SOFTWARE/test/tls_engine" $LIBINC -c "$HERE/net_soft_test.cc" -o "$O/net_soft_test.o"
$CC -std=gnu11 -O1 -g $SAN -I"$SOFTWARE/test/tls_engine" -I"$OPENSSL_DIR/include" \
    -c "$SOFTWARE/test/tls_engine/table_server.c" -o "$O/table_server.o"

# -rdynamic: the allocation sweep names the functions on the stack
$CXX $SAN -rdynamic "$O"/*.o $LIBS -L"$OPENSSL_DIR/lib" -lssl -lcrypto -lpthread -o "$OUT/netsoft"
if [ "$SOFT" = both ]; then
    status=0
    $GUARD "$OUT/netsoft" mbedtls || status=1
    $GUARD "$OUT/netsoft" wolfssl || status=1
    exit $status
fi
$GUARD "$OUT/netsoft"
