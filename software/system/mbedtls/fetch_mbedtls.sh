#!/bin/sh
# Fetches the pinned Mbed TLS release tarball (it holds TF-PSA-Crypto 1.1.2 and the
# generated files that the git tags lack) and unpacks it. The library is not in this
# repository.
#   fetch_mbedtls.sh <destination directory> [tarball already downloaded]
# Result: <destination>/mbedtls-4.1.2
set -e
VERSION=4.1.2
SHA256=392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126
URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$VERSION/mbedtls-$VERSION.tar.bz2
[ $# -ge 1 ] || { sed -n '2,7p' "$0"; exit 2; }
mkdir -p "$1"
tarball=${2:-$1/mbedtls-$VERSION.tar.bz2}
[ -f "$tarball" ] || curl -fL -o "$tarball" "$URL"
got=$( (sha256sum "$tarball" 2>/dev/null || shasum -a 256 "$tarball") | cut -d' ' -f1)
[ "$got" = "$SHA256" ] || { echo "$tarball: SHA-256 is $got, expected $SHA256" >&2; exit 1; }
rm -rf "$1/mbedtls-$VERSION"
tar -xjf "$tarball" -C "$1"
