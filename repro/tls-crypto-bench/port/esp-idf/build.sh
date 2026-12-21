#!/bin/sh
# Build one variant (or all) of the ESP-IDF port in the espressif/idf:v6.1.1
# container. Output goes to <kit>/build/esp-idf/<name>/.
#
#   ./build.sh esp32s3 240 mpi Os      one variant: target, MHz (160|240), mpi|nompi, Os|O2
#   ./build.sh matrix                  the 8 esp32s3 variants
#   BENCH_CORRUPT_VECTORS=1 ./build.sh esp32s3 240 mpi Os   wrong-vector demo (every check must FAIL)
#   ./build.sh classic                 esp32 (classic), 240 MHz, mpi, Os: build only
#
# Needs: Docker, and ./fetch.sh already run in the kit directory.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
kit=$(cd "$here/../.." && pwd)
image=${IDF_IMAGE:-espressif/idf:v6.1.1}
commit=$(cd "$kit" && git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
if [ -n "$(cd "$kit" && git status --porcelain -- . 2>/dev/null | grep -v '^?? build/')" ]; then commit="$commit-dirty"; fi

one() {
    target=$1; mhz=$2; mpi=$3; opt=$4
    name="$target-$mhz-$mpi-$opt"
    [ "${BENCH_CORRUPT_VECTORS:-0}" = 1 ] && name="$name-corrupt"
    out="build/esp-idf/$name"
    rm -rf "$kit/$out"; mkdir -p "$kit/$out"   # clean build, sdkconfig regenerated from the fragments
    echo "== $name"
    defaults="sdkconfig.defaults;sdkconfig.cpu$mhz;sdkconfig.$( [ "$mpi" = mpi ] && echo mpion || echo mpioff );sdkconfig.opt$(echo "$opt" | tr 'A-Z' 'a-z')"
    idf() { # extra idf.py -D arguments
        docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e BENCH_KIT_COMMIT="$commit" -e BENCH_CORRUPT_VECTORS="${BENCH_CORRUPT_VECTORS:-0}" -v "$kit:/kit" -w /kit/port/esp-idf "$image" \
            idf.py -B "/kit/$out" -D "SDKCONFIG=/kit/$out/sdkconfig" -D "SDKCONFIG_DEFAULTS=$defaults" \
            -D "IDF_TARGET=$target" "$@" build
    }
    # Pass 1 links the image. engines.py reads its disassembly and writes the
    # engine lines of the result header (engines.h); pass 2 rebuilds with them
    # and the result is checked to give the same engine lines again.
    { idf > "$kit/$out.build.log" 2>&1 \
      && docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$kit:/kit" "$image" \
           xtensa-$target-elf-objdump -d "/kit/$out/tls_crypto_bench.elf" > "$kit/$out/disasm.txt" 2>>"$kit/$out.build.log" \
      && python3 -I "$here/engines.py" "$kit/$out/disasm.txt" --c-header > "$kit/$out/engines.h" \
      && idf -D "BENCH_ENGINES_DIR=/kit/$out" >> "$kit/$out.build.log" 2>&1 \
      && docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$kit:/kit" "$image" \
           xtensa-$target-elf-objdump -d "/kit/$out/tls_crypto_bench.elf" > "$kit/$out/disasm.txt" 2>>"$kit/$out.build.log" \
      && python3 -I "$here/engines.py" "$kit/$out/disasm.txt" --c-header | cmp -s - "$kit/$out/engines.h"; } \
        && echo "   ok: $out/tls_crypto_bench.bin" || { echo "   BUILD FAILED, see $out.build.log"; return 1; }
}

case "${1:-}" in
matrix) for m in 160 240; do for p in mpi nompi; do for o in Os O2; do one esp32s3 $m $p $o; done; done; done ;;
classic) one esp32 240 mpi Os ;;
"") sed -n '2,12p' "$0"; exit 2 ;;
*) one "$@" ;;
esac
