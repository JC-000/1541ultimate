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
# the failure this guards against is silent: everything builds and runs in software
for entry in import_key generate_key export_public_key key_agreement verify_hash; do
    grep -q "= u1541_ecc_transparent_$entry(\\|u1541_ecc_transparent_$entry\$" \
        "$2"/core/psa_crypto_driver_wrappers*.[ch] ||
        { echo "the wrappers do not call u1541_ecc_transparent_$entry" >&2; exit 1; }
done
