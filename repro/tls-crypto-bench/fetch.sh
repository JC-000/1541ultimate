#!/bin/sh
# Download the pinned crypto sources into third_party/ and verify the commits.
# Nothing is vendored in the repository. Needs git and network access.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/VERSIONS"
dest="$here/third_party"
mkdir -p "$dest"

get() {  # name url tag commit
    name=$1 url=$2 tag=$3 want=$4
    dir="$dest/$name"
    if [ -d "$dir/.git" ]; then
        have=$(git -C "$dir" rev-parse HEAD)
        if [ "$have" = "$want" ]; then echo "ok   $name $tag $have"; return 0; fi
        echo "$name: existing checkout is $have, expected $want; remove $dir and rerun" >&2
        return 1
    fi
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "$url" "$dir"
    have=$(git -C "$dir" rev-parse HEAD)
    if [ "$have" != "$want" ]; then
        echo "$name: tag $tag is commit $have, expected $want" >&2
        rm -rf "$dir"
        return 1
    fi
    echo "ok   $name $tag $have"
}

get mbedtls "$MBEDTLS_URL" "$MBEDTLS_TAG" "$MBEDTLS_COMMIT"
get mlkem-native "$MLKEM_URL" "$MLKEM_TAG" "$MLKEM_COMMIT"
get mldsa-native "$MLDSA_URL" "$MLDSA_TAG" "$MLDSA_COMMIT"
