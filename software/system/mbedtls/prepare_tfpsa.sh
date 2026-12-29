#!/bin/sh
# Makes a copy of TF-PSA-Crypto that knows the field engine driver: applies
# ../tfpsa_patch and regenerates the two driver wrapper files. Needs python3 with
# jinja2 and jsonschema. Run by hand or by the host tests, never by a firmware build.
#   prepare_tfpsa.sh <mbedtls-4.1.2 directory> <output directory>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -eq 2 ] || { sed -n '2,5p' "$0"; exit 2; }
rm -rf "$2"
mkdir -p "$2"
cp -R "$1/tf-psa-crypto/." "$2"
# patch, not git apply: git apply skips every file, with exit code 0, when the
# library lies inside another repository
(cd "$2" && patch -p1 -s < "$HERE/../tfpsa_patch/0001-u1541-ecc-driver.patch")
(cd "$2" && PYTHONDONTWRITEBYTECODE=1 python3 scripts/generate_driver_wrappers.py)
grep -c u1541_ecc_transparent "$2/core/psa_crypto_driver_wrappers.h" \
    "$2/core/psa_crypto_driver_wrappers_no_static.c"
