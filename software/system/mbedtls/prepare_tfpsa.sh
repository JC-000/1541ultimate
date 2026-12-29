#!/bin/sh
# Makes a copy of TF-PSA-Crypto that knows the field engine driver: applies
# ../tfpsa_patch, regenerates the two driver wrapper files, and checks them. Needs
# python3 with jinja2 and jsonschema, a C compiler (CC) and its nm (NM). Run by
# hand or by the host tests, never by a firmware build. The output is made beside
# the given directory and moved there when every check has passed; a directory
# already there is moved aside, and stays as it is when anything fails.
#   prepare_tfpsa.sh <mbedtls-4.1.2 directory> <output directory>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SYSTEM=$(cd "$HERE/.." && pwd)
[ $# -eq 2 ] || { sed -n '2,8p' "$0"; exit 2; }
MBED=$(cd "$1" && pwd)
export PYTHONDONTWRITEBYTECODE=1
python3 "$SYSTEM/tfpsa_patch/apply.py" check "$MBED"

mkdir -p "$(dirname "$2")"
TARGET=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
OUT=$(mktemp -d "$TARGET.partial.XXXXXX")
# only the directory made just above is ever removed
trap 'status=$?; [ $status -eq 0 ] || rm -rf "$OUT"; exit $status' EXIT
chmod 755 "$OUT"
cp -R "$MBED/tf-psa-crypto/." "$OUT"
python3 "$SYSTEM/tfpsa_patch/apply.py" insert "$OUT"
(cd "$OUT" && python3 scripts/generate_driver_wrappers.py)
# the failure this guards against is silent: everything builds and runs in software
python3 "$SYSTEM/tfpsa_patch/check_wrappers.py" "$OUT/core"

# The two files that hold the wrappers must compile without a warning, and what
# comes out must call the driver
mkdir "$OUT/checked_objects"
for option in "" -DU1541_ECC_NO_SOFTWARE_FALLBACK; do
    objects=
    for source in core/psa_crypto.c core/psa_crypto_driver_wrappers_no_static.c; do
        object="$OUT/checked_objects/$(basename "$source" .c)$option.o"
        ${CC:-cc} -c -std=gnu11 -Wall -Werror -DRUNS_ON_PC $option \
            -DMBEDTLS_CONFIG_FILE='"u1541_mbedtls_config.h"' \
            -DTF_PSA_CRYPTO_CONFIG_FILE='"u1541_crypto_config.h"' \
            -I"$SYSTEM" -I"$HERE" -I"$MBED/include" -I"$OUT/include" -I"$OUT/drivers/builtin/include" \
            -I"$OUT/drivers/builtin/src" -I"$OUT/core" -I"$OUT/dispatch" -I"$OUT/extras" \
            -I"$OUT/platform" -I"$OUT/utilities" "$OUT/$source" -o "$object"
        objects="$objects $(basename "$object")"
    done
    (cd "$OUT/checked_objects" &&
        python3 "$SYSTEM/tfpsa_patch/check_wrappers.py" --objects "${NM:-nm}" $objects)
done

if [ -e "$TARGET" ]; then
    old=$(mktemp -d "$TARGET.old.XXXXXX")
    mv "$TARGET" "$old/tree"
    echo "prepare_tfpsa.sh: the previous output is now $old/tree"
fi
mv "$OUT" "$TARGET"
