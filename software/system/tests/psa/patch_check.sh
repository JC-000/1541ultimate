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

# With the hashes of the changed file accepted, the calls still find their functions
rehash() {
    sed 's/^#.*//' "$SYSTEM/tfpsa_patch/inputs.sha256" | while read -r _ name; do
        [ -z "$name" ] || (cd "$OUT/lib/tf-psa-crypto" && { sha256sum "$name" 2>/dev/null || shasum -a 256 "$name"; })
    done > "$OUT/hashes"
}
template=$J/psa_crypto_driver_wrappers.h.jinja
# edit the template inside one wrapper function with an awk action for its anchor
in_wrapper() { # function, action
    awk -v header="^static inline psa_status_t psa_driver_wrapper_$1\\\\(" '
        $0 ~ header { inside = 1 } /^}/ { inside = 0 }
        inside && /^#if defined ?\(MBEDTLS_PSA_P256M_DRIVER_ENABLED\)/ { '"$2"' } { print }' \
        "$MBED/tf-psa-crypto/$template" > "$OUT/lib/tf-psa-crypto/$template"
}

fresh
awk '/^static inline psa_status_t psa_driver_wrapper_verify_hash\(/ {
    for (i = 0; i < 100; i++) print "/* a later release */" } { print }' \
    "$MBED/tf-psa-crypto/$template" > "$OUT/lib/tf-psa-crypto/$template"
rehash
status=0
{ U1541_TFPSA_HASHES="$OUT/hashes" $PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1 &&
    calls_in_place "$OUT/out/core"; } || { status=1; cat "$OUT/log"; }
result $status "moved code, hashes accepted: each call in its own function"

for function in verify_hash generate_key key_agreement; do
    for change in "gone:next" "doubled:print"; do
        fresh
        in_wrapper $function "${change#*:}"
        rehash
        status=0
        U1541_TFPSA_HASHES="$OUT/hashes" $PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1 && status=1
        grep -q "apply.py: .* in $function: found" "$OUT/log" || status=1
        result $status "anchor ${change%:*} in $function, hashes accepted: refused"
    done
done

# Neither a hash list that lists nothing, nor new hashes for another driver list
fresh
echo "# nothing" > "$OUT/hashes"
status=0
U1541_TFPSA_HASHES="$OUT/hashes" $PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1 && status=1
result $status "empty hash list: refused"
fresh
echo '["mbedtls_test_transparent_driver.json"]' > "$OUT/lib/tf-psa-crypto/scripts/data_files/driver_jsons/driverlist.json"
rehash
status=0
U1541_TFPSA_HASHES="$OUT/hashes" $PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1 && status=1
grep -q "apply.py: driverlist.json" "$OUT/log" || status=1
result $status "another driver list, hashes accepted: refused"

# The check of the generated files by itself
fresh
$PREPARE "$OUT/lib" "$OUT/out" >"$OUT/log" 2>&1 ||
    { cat "$OUT/log"; echo "patch_check: $checks checks, $((failures + 1)) failures"; exit 1; }
cp -R "$OUT/out/core" "$OUT/core"
generated=psa_crypto_driver_wrappers.h
rejected() { # what
    status=0
    python3 "$SYSTEM/tfpsa_patch/check_wrappers.py" "$OUT/out/core" >"$OUT/log" 2>&1 && status=1
    grep -q "^check_wrappers.py: u1541_" "$OUT/log" || status=1
    result $status "$1: rejected by check_wrappers.py"
}
miswired() { # what, awk program
    awk "$2" "$OUT/core/$generated" > "$OUT/out/core/$generated"
    rejected "$1"
}
awk '/u1541_ecc_transparent_verify_hash\(/ { sub(/u1541_ecc_transparent_verify_hash/, "nothing") }
     /^static inline psa_status_t psa_driver_wrapper_sign_hash\(/ { sign = 1 }
     sign && /case PSA_KEY_LOCATION_LOCAL_STORAGE:/ { print
         print "status = u1541_ecc_transparent_verify_hash();"
         print "if( status != PSA_ERROR_NOT_SUPPORTED )"; sign = 0; next }
     { print }' "$OUT/core/$generated" > "$OUT/out/core/$generated"
rejected "verify call moved to sign_hash"
miswired "verify call gone" '{ sub(/u1541_ecc_transparent_verify_hash/, "nothing"); print }'
miswired "status of a call ignored" '/u1541_ecc_transparent_key_agreement\(/ { call = 1 }
    call && /status != PSA_ERROR_NOT_SUPPORTED/ { sub(/status !=/, "status =="); call = 0 } { print }'
miswired "a second verify call" '{ print }
    /psa_driver_wrapper_sign_hash\(/ { print "status = u1541_ecc_transparent_verify_hash();" }'
miswired "verify call behind the built-in code" '
    /u1541_ecc_transparent_verify_hash\(/ { sub(/u1541_ecc_transparent_verify_hash/, "nothing"); gone = 1 }
    { print }
    gone && /psa_verify_hash_builtin\(/ { print "status = u1541_ecc_transparent_verify_hash();"
        print "if( status != PSA_ERROR_NOT_SUPPORTED )"; gone = 0 }'

echo "patch_check: $checks checks, $failures failures"
[ $failures -eq 0 ]
