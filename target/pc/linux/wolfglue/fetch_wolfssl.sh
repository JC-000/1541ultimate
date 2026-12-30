#!/bin/sh
# Fetches the pinned wolfSSL sources; they are not part of this repository.
# A directory that holds them already is only checked.
# usage: fetch_wolfssl.sh <directory>   (WOLFSSL_URL=<mirror or local repository>)
set -e
TAG=v5.9.6-stable
COMMIT=e45c9bb894c69176b7c1b8c45aa04fbe258a3370
URL=${WOLFSSL_URL:-https://github.com/wolfSSL/wolfssl.git}
DIR=$1
[ -n "$DIR" ] || { echo "usage: $0 <directory>"; exit 2; }
if [ ! -d "$DIR/.git" ]; then
    git init -q "$DIR"
    git -C "$DIR" fetch -q --depth 1 "$URL" "refs/tags/$TAG"
    git -C "$DIR" checkout -q --detach FETCH_HEAD
fi
head=$(git -C "$DIR" rev-parse HEAD)
[ "$head" = "$COMMIT" ] || { echo "wolfSSL at $head, expected $COMMIT"; exit 1; }
[ -z "$(git -C "$DIR" status --porcelain --untracked-files=no)" ] || { echo "wolfSSL sources are modified"; exit 1; }
