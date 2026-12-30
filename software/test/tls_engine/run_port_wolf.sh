#!/bin/sh
# run_port.sh for tls_engine_wolf.c: builds the engine with wolfSSL 5.9.6 in the shipping configuration
# (software/system/wolfssl), the glue and the field engine driver, and runs engine_table.c against an OpenSSL server in
# the same process, then engine_residue_test.c against the same server.
#   run_port_wolf.sh <wolfssl directory> <output directory>
# Needs cc, c++, OpenSSL 3 (OPENSSL_DIR).
# JOBS: compilers. GUARD: a command the test binaries run under. LIB_REUSE=1: keep a library already built there.
# ENGINE_SRC: another engine (for a RED run). SAN: sanitizer flags. EXTRA: more compiler options, first.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SOFTWARE=$(cd "$HERE/../.." && pwd)
SYSTEM=$SOFTWARE/system
[ $# -eq 2 ] || { sed -n '2,8p' "$0"; exit 2; }
WOLF=$(cd "$1" && pwd)
mkdir -p "$2"
OUT=$(cd "$2" && pwd)
CC=${CC:-cc}
CXX=${CXX:-c++}
JOBS=${JOBS:-4}
OPENSSL_DIR=${OPENSSL_DIR:-/opt/homebrew/opt/openssl@3}
ENGINE_SRC=${ENGINE_SRC:-$SOFTWARE/wifi/tls/tls_engine_wolf.c}
# Without the alignment check: the 64 bit GHASH of the library (host code only) reads words on a 4 byte boundary
SAN=${SAN--fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all}

FLAGS="$EXTRA -O1 -g -DRUNS_ON_PC -DWOLFSSL_USER_SETTINGS"
INCLUDES="-I$SYSTEM/wolfssl -I$WOLF -I$SYSTEM -I$SYSTEM/trust_roots -I$SYSTEM/tests"
PORT="-I$SYSTEM/tls_port -I$SOFTWARE/wifi/tls -I$SOFTWARE/network"

if [ "${LIB_REUSE:-0}" != 1 ] || [ ! -f "$OUT/libwolf.a" ]; then
    rm -rf "$OUT/obj" "$OUT/libwolf.a"
    mkdir -p "$OUT/obj"
    echo "building the library"
    { ls "$WOLF"/src/ssl.c "$WOLF"/src/internal.c "$WOLF"/src/tls.c "$WOLF"/src/tls13.c "$WOLF"/src/keys.c "$WOLF"/src/wolfio.c
      ls "$WOLF"/wolfcrypt/src/*.c | grep -vE '/(misc|evp|evp_pk|sp_x86_64|sp_arm[^/]*|sp_riscv64|sp_cortexm|sp_dsp32|sp_sm2[^/]*|sp_c64)\.c$'
    } | while read -r source; do
        printf '%s\0%s\0' "$source" "$OUT/obj/$(basename "$source" .c).o"
    done | xargs -0 -n 2 -P "$JOBS" sh -c '$0 -c "$1" -o "$2"' "$CC -std=gnu99 -w $FLAGS $SAN $(echo $INCLUDES)"
    # The length of the server's certificate list is measured before TLS 1.3 reads it (wolf_ecc_cb.c)
    $CC -std=gnu99 -w $FLAGS $SAN $INCLUDES -DProcessPeerCerts=wolf_ecc_process_peer_certs -c "$WOLF/src/tls13.c" \
        -o "$OUT/obj/tls13.o"
    ar rcs "$OUT/libwolf.a" "$OUT"/obj/*.o 2>/dev/null
fi
nm "$OUT/libwolf.a" 2>/dev/null | grep -q "U _\{0,1\}wolf_ecc_process_peer_certs" ||
    { echo "tls13.c does not measure the server's certificate list (build the library anew: LIB_REUSE=0)"; exit 1; }

"$HERE/../trng_entropy/no_xor.sh"

rm -rf "$OUT/path" "$OUT/env"
mkdir -p "$OUT/path" "$OUT/env"
W="-Wall -Wextra -Werror"
P="$CC -std=gnu99 $FLAGS $SAN $INCLUDES"
# The library path: what the firmware would link
for source in wolf_ecc_cb.c wolf_gcm.c wolf_seed.c trng_mbedtls.c trng_hash_builtin.c trng.c field_engine.c ecc_engine.c ecc_fe.c x25519_fe.c; do
    $P $W -c "$SYSTEM/$source" -o "$OUT/path/${source%.c}.o"
done
$P -std=gnu11 $PORT $W -c "$ENGINE_SRC" -o "$OUT/path/tls_engine.o"
$P -std=gnu11 $PORT $W -c "$SYSTEM/tls_port/tls_port_wolf.c" -o "$OUT/path/tls_port_wolf.o"
for source in root_table.c roots_wolf.c; do
    [ -f "$SYSTEM/trust_roots/$source" ] && $P $W -c "$SYSTEM/trust_roots/$source" -o "$OUT/path/${source%.c}.o"
done

# The environment and the table
$P $W -c "$SYSTEM/tests/field_engine_model.c" -o "$OUT/env/field_engine_model.o"
$P -std=gnu11 $PORT -I"$HERE" $W -c "$HERE/env_wolf.c" -o "$OUT/env/env_wolf.o"
$CXX -g -O1 $SAN -I"$HERE" -I"$SOFTWARE/network" $W -c "$HERE/env_clock.cc" -o "$OUT/env/env_clock.o"
$CXX -g -O1 $SAN -I"$SOFTWARE/network" $W -c "$HERE/env_wolf_time.cc" -o "$OUT/env/env_wolf_time.o"
$CC -std=gnu11 -O1 -g $SAN $W -I"$HERE" -I"$OPENSSL_DIR/include" -c "$HERE/table_server.c" -o "$OUT/env/table_server.o"
link() {
    $CXX $SAN "$1" "$OUT"/env/*.o "$OUT"/path/*.o "$OUT/libwolf.a" -L"$OPENSSL_DIR/lib" -lssl -lcrypto -lpthread -o "$2"
}
$CC -std=gnu11 -O1 -g $SAN $PORT -I"$HERE" $W -c "$HERE/engine_table.c" -o "$OUT/engine_table.o"
link "$OUT/engine_table.o" "$OUT/engine_table"
$GUARD "$OUT/engine_table"

# The walk over a certificate list, on random input
$CC -std=gnu11 -O1 -g $SAN $FLAGS $INCLUDES $W -c "$HERE/list_walk_test.c" -o "$OUT/list_walk_test.o"
link "$OUT/list_walk_test.o" "$OUT/list_walk_test"
$GUARD "$OUT/list_walk_test"

if [ -f "$HERE/engine_residue_test.c" ]; then
    $P -std=gnu11 $PORT -I"$HERE" $W -c "$HERE/engine_residue_test.c" -o "$OUT/engine_residue_test.o"
    link "$OUT/engine_residue_test.o" "$OUT/engine_residue_test"
    $GUARD "$OUT/engine_residue_test"
fi
