#!/bin/sh
# Run `make ARGS...` for this kit inside the toolchain container.
#   docker/run.sh PORT=rv32im CONFIG=small run
#   docker/run.sh PORT=host CONFIG=default run      (Linux host build)
# Builds the image first if it does not exist. Only this script's own
# container is ever started; nothing else is stopped or removed.
# The build directory inside the kit is shared with the host, so use a
# separate checkout (or `make clean`) when switching between macOS and Linux.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
image=${BENCH_IMAGE:-tls-crypto-bench:ubuntu24.04}
if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build -q -t "$image" "$here/docker" >/dev/null
fi
# The kit's git directory may live outside the mounted tree, so the commit is
# computed here and handed to make.
commit=$(cd "$here" && git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
if [ -n "$(cd "$here" && git status --porcelain -- . 2>/dev/null)" ]; then commit="$commit-dirty"; fi
exec docker run --rm --name "tls-crypto-bench-$$" \
    --user "$(id -u):$(id -g)" -v "$here:/kit" -w /kit "$image" \
    make KIT_COMMIT="$commit" "$@"
