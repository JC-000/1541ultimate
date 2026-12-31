#!/bin/sh
# no_xor.sh: TRNG words are conditioned by hashing (system/trng_mbedtls.c), never combined by XOR. Fails when an
# exclusive or appears in the code that reads, tests or seeds from them, or a name of the XOR scheme that was dropped
# comes back anywhere. UCI GET_RANDOM (io/network/network_target.cc) is held to the same. Comments are left out.
set -e
SOFTWARE=$(cd "$(dirname "$0")/../.." && pwd)
SYSTEM=$SOFTWARE/system
status=0
found=$(mktemp)
trap 'rm -f "$found"' EXIT
for file in "$SYSTEM"/trng.c "$SYSTEM"/trng.h "$SYSTEM"/trng_mbedtls.c "$SYSTEM"/trng_mbedtls.h \
        "$SYSTEM"/trng_hash_mbedtls.c "$SYSTEM"/wolf_seed.c "$SYSTEM"/wolf_seed.h "$SYSTEM"/tls_drbg_check.c \
        "$SYSTEM"/tls_startup*.c "$SYSTEM"/tls_port/tls_port*.c "$SOFTWARE"/io/network/network_target.cc; do
    [ -f "$file" ] || { echo "no_xor: $file is gone, correct the list"; exit 1; }
    awk '{
        line = $0; out = ""
        while (length(line)) {
            if (comment) { i = index(line, "*/"); if (!i) break; comment = 0; line = substr(line, i + 2); continue }
            a = index(line, "/*"); b = index(line, "//")
            if (b && (!a || b < a)) { out = out substr(line, 1, b - 1); break }
            if (!a) { out = out line; break }
            out = out substr(line, 1, a - 1); comment = 1; line = substr(line, a + 2)
        }
        if (index(out, "^")) printf "%s:%d: %s\n", FILENAME, FNR, $0
    }' "$file" > /tmp/no_xor.$$
    if [ -s /tmp/no_xor.$$ ]; then
        cat /tmp/no_xor.$$
        status=1
    fi
    rm -f /tmp/no_xor.$$
done
if grep -rnE 'TRNG_WORDS_PER_OUTPUT_WORD|mix_second_source' "$SYSTEM" "$SOFTWARE/io" "$SOFTWARE/network"; then
    status=1
fi
[ $status = 0 ] && echo "no_xor: no exclusive or in the seeding path or in GET_RANDOM" ||
    echo "no_xor: TRNG words must not be combined by XOR"
exit $status
