#!/bin/sh
# What prepare_tfpsa.sh must do with a library that is not the pinned one: fail,
# never produce wrappers with a driver call in the wrong function.
#   patch_check.sh <mbedtls-4.1.2 directory> [output directory]
# Needs what prepare_tfpsa.sh needs.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SYSTEM=$(cd "$HERE/../.." && pwd)
[ $# -ge 1 ] || { sed -n '2,5p' "$0"; exit 2; }
MBED=$(cd "$1" && pwd)
OUT=${2:-$SYSTEM/tests/output/patch_check}
rm -rf "$OUT"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
PREPARE="sh $SYSTEM/mbedtls/prepare_tfpsa.sh"
J=scripts/data_files/driver_templates
checks=0
failures=0

result() { # condition status, text
    checks=$((checks + 1))
    if [ "$1" -eq 0 ]; then echo "ok: $2"; else echo "FAIL: $2"; failures=$((failures + 1)); fi
}

# A copy of the library that a test may change
fresh() {
    rm -rf "$OUT/lib"
    mkdir -p "$OUT/lib"
    cp -R "$MBED/tf-psa-crypto" "$MBED/include" "$OUT/lib"
}

# Every entry point is called, and only inside its own wrapper function
calls_in_place() { # generated core directory
    for entry in import_key generate_key export_public_key key_agreement verify_hash; do
        where=$(awk -v call="u1541_ecc_transparent_$entry" '
            /^(static inline )?psa_status_t psa_driver_wrapper_[a-z_]*\(/ {
                name = $0; sub(/\(.*/, "", name); sub(/.*psa_driver_wrapper_/, "", name) }
            { line = $0; sub(/\(.*/, "", line); sub(/.*[ =]/, "", line); if (line == call) print name }
            ' "$1"/psa_crypto_driver_wrappers.h "$1"/psa_crypto_driver_wrappers_no_static.c | sort | tr '\n' ' ')
        [ "$where" = "$entry " ] || { echo "  u1541_ecc_transparent_$entry is called in: ${where:-nothing}"; return 1; }
    done
}

refused() { # what
    if $PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1; then
        calls_in_place "$OUT/out/core" || true
        result 1 "$1: prepare_tfpsa.sh exits 0"
    else
        result 0 "$1: refused"
    fi
}

fresh
status=0
$PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1 || { status=1; cat "$OUT/log"; }
result $status "pinned library: prepared"
status=0
calls_in_place "$OUT/out/core" || status=1
result $status "pinned library: each call in its own function"

# Upstream adds lines between sign_hash and verify_hash: the same context lines
# stand in both
for lines in 42 100; do
    fresh
    awk -v n=$lines '/^static inline psa_status_t psa_driver_wrapper_verify_hash\(/ {
        for (i = 0; i < n; i++) print "/* a later release */" } { print }' \
        "$MBED/tf-psa-crypto/$J/psa_crypto_driver_wrappers.h.jinja" \
        > "$OUT/lib/tf-psa-crypto/$J/psa_crypto_driver_wrappers.h.jinja"
    refused "$lines lines added above verify_hash"
done

for input in scripts/data_files/driver_jsons/driverlist.json $J/psa_crypto_driver_wrappers.h.jinja \
        $J/psa_crypto_driver_wrappers_no_static.c.jinja $J/OS-template-transparent.jinja; do
    fresh
    echo >> "$OUT/lib/tf-psa-crypto/$input"
    refused "changed $(basename $input)"
done

echo "patch_check: $checks checks, $failures failures"
[ $failures -eq 0 ]
