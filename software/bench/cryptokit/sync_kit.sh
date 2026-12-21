#!/bin/sh
# sync_kit.sh <kit-checkout-dir>  : copy the sources of the TLS crypto kit that the bench build needs
# into ./kit (ignored by git) and check them against the pinned kit commit (KIT_PIN).
# The kit checkout must have run its fetch.sh (third_party/ present) and be at the pinned commit.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=${1:?usage: sync_kit.sh <kit-dir>}
pin=$(cat "$here/KIT_PIN")
have=$(git -C "$src" rev-parse HEAD)
case $have in "$pin"*) ;; *) echo "kit is at $have, pinned $pin" >&2; exit 1;; esac
if [ -n "$(git -C "$src" status --porcelain -- .)" ]; then echo "kit tree is dirty" >&2; exit 1; fi
rm -rf "$here/kit"; mkdir -p "$here/kit/third_party/mbedtls" "$here/kit/third_party/mlkem-native" "$here/kit/third_party/mldsa-native"
cp -R "$src/core" "$src/config" "$src/port" "$src/Makefile" "$src/VERSIONS" "$here/kit/"
rm -rf "$here/kit/port/esp-idf" "$here/kit/port/rv32im" "$here/kit/port/host"
cp -R "$src/third_party/mbedtls/include" "$src/third_party/mbedtls/library" "$here/kit/third_party/mbedtls/"
cp -R "$src/third_party/mlkem-native/mlkem" "$here/kit/third_party/mlkem-native/"
cp -R "$src/third_party/mldsa-native/mldsa" "$here/kit/third_party/mldsa-native/"
echo "$have" > "$here/kit/KIT_COMMIT"
for d in mbedtls mlkem-native mldsa-native; do echo "$d $(git -C "$src/third_party/$d" rev-parse HEAD)"; done > "$here/kit/THIRD_PARTY_COMMITS"
echo "kit $have synced"
