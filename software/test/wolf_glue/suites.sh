#!/bin/sh
# What 'make test' says at the end: every suite it is given, with its number of
# checks. A suite that did not run to its summary line, that made no check, that
# failed one or that ended with another status than 0 is an error.
#
# usage: suites.sh <log directory> <suite> ...
# <log directory>/<suite>.log is what the suite printed, <suite>.status its exit
# status.
[ $# -ge 2 ] || { echo "usage: suites.sh <log directory> <suite> ..."; exit 2; }
logs=$1
shift
bad=0
for suite in "$@"; do
    line=$(grep -E "^$suite: [0-9]+ checks, [0-9]+ failures\$" "$logs/$suite.log" 2>/dev/null | tail -n 1)
    status=$(cat "$logs/$suite.status" 2>/dev/null)
    case $line in
        "") verdict="MISSING: no summary line" ;;
        "$suite: 0 checks, "*) verdict="ERROR: no checks" ;;
        *" checks, 0 failures") verdict="ok" ;;
        *) verdict="FAILED" ;;
    esac
    if [ "$verdict" = ok ] && [ "$status" != 0 ]; then
        verdict="ERROR: exit status ${status:-unknown}"
    fi
    echo "${line:-$suite:} [$verdict]"
    [ "$verdict" = ok ] || bad=$((bad + 1))
done
echo "suites: $# expected, $bad not ok"
[ $bad = 0 ]
