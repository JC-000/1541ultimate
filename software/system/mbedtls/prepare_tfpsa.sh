#!/bin/sh
# Makes a copy of TF-PSA-Crypto that knows the field engine driver: applies
# ../tfpsa_patch, regenerates the two driver wrapper files, and checks them. Needs
# python3 with jinja2 and jsonschema, and a C compiler. Run by hand or by the host
# tests, never by a firmware build.
#   prepare_tfpsa.sh <mbedtls-4.1.2 directory> <output directory>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SYSTEM=$(cd "$HERE/.." && pwd)
[ $# -eq 2 ] || { sed -n '2,6p' "$0"; exit 2; }
rm -rf "$2"
mkdir -p "$2"
MBED=$(cd "$1" && pwd)
OUT=$(cd "$2" && pwd)
cp -R "$MBED/tf-psa-crypto/." "$OUT"
# a failure from here on leaves no output that looks usable
trap 'status=$?; [ $status -eq 0 ] || rm -rf "$OUT"; exit $status' EXIT
export PYTHONDONTWRITEBYTECODE=1
python3 "$SYSTEM/tfpsa_patch/apply.py" check "$MBED"
python3 "$SYSTEM/tfpsa_patch/apply.py" insert "$OUT"
(cd "$OUT" && python3 scripts/generate_driver_wrappers.py)
# the failure this guards against is silent: everything builds and runs in software
python3 "$SYSTEM/tfpsa_patch/check_wrappers.py" "$OUT/core"

# The two files that hold the wrappers must compile without a warning
for option in "" -DU1541_ECC_NO_SOFTWARE_FALLBACK; do
    for source in core/psa_crypto.c core/psa_crypto_driver_wrappers_no_static.c; do
        ${CC:-cc} -fsyntax-only -std=gnu11 -Wall -Werror -DRUNS_ON_PC $option \
            -DMBEDTLS_CONFIG_FILE='"u1541_mbedtls_config.h"' \
            -DTF_PSA_CRYPTO_CONFIG_FILE='"u1541_crypto_config.h"' \
            -I"$SYSTEM" -I"$HERE" -I"$MBED/include" -I"$OUT/include" -I"$OUT/drivers/builtin/include" \
            -I"$OUT/drivers/builtin/src" -I"$OUT/core" -I"$OUT/dispatch" -I"$OUT/extras" \
            -I"$OUT/platform" -I"$OUT/utilities" "$OUT/$source"
    done
done
