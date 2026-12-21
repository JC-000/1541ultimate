#!/bin/sh
# The firmware's printf (software/system/small_printf.cc) supports d u i f s c p x X b B and no length modifier (%lu prints literally and
# swallows no argument). Fails if crypto_bench.cc or the kit's port/u64 uses one.
here=$(cd "$(dirname "$0")" && pwd)
if grep -nE '%[-+ #0-9.*]*(l|ll|z|h|hh|j|t|L)[a-zA-Z]' "$here/crypto_bench.cc" "$here/kit/port/u64/"*.c "$here/kit/port/u64/"*.h 2>/dev/null; then
  echo "unsupported printf length modifier" >&2; exit 1
fi
echo "printf check ok"
