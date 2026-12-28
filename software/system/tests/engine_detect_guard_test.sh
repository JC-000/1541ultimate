#!/bin/sh
# Which builds of engine_detect.c must compile and which must not. Only the compiler's
# front end runs.
CC="${CC:-cc}"
failures=0
checks=0

# $1: 'ok' or a text the error must contain; the rest: compiler options
expect() {
    want="$1"
    shift
    checks=$((checks + 1))
    if out=$($CC -std=c11 -fsyntax-only -I. -I.. "$@" ../engine_detect.c 2>&1); then
        got=ok
    else
        got=error
    fi
    if [ "$want" = ok ]; then
        [ "$got" = ok ] && return
    else
        [ "$got" = error ] && case "$out" in *"$want"*) return ;; esac
    fi
    failures=$((failures + 1))
    echo "FAIL: expected $want, got $got: $*"
}

version=-DENGINE_MIN_CORE_VERSION=0x52
nios="-DU64=1 -DNIOS"

# A CPU without the RiscV 'seed' CSR has no engine either: only NEVER may be built
expect ok $nios
expect ok $nios -DENGINE_DETECT=0
for method in 1 2 3; do
    expect "needs the RiscV CPU" $nios -DENGINE_DETECT=$method $version
    expect "needs the RiscV CPU" -DENGINE_DETECT=$method $version
    expect ok -D__riscv -DENGINE_DETECT=$method $version
done

for method in -1 4 7; do
    expect "ENGINE_DETECT must be" -D__riscv -DENGINE_DETECT=$method
done
expect "needs ENGINE_MIN_CORE_VERSION" -D__riscv -DENGINE_DETECT=2

# On the Nios II the start-up call must not need trng.c
checks=$((checks + 1))
if $CC -std=c11 -E -I. -I.. $nios ../engine_detect.c | grep -q 'trng_present();'; then
    failures=$((failures + 1))
    echo "FAIL: the Nios II build calls trng_present()"
fi

echo "engine_detect_guard_test: $checks checks, $failures failures"
[ $failures -eq 0 ]
