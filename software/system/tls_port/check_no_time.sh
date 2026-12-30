#!/bin/sh
# No object of the TLS library path may call the C library's clock: the firmware's time() writes through its argument,
# so time(NULL) writes to address 0, and it has no other clock call. The one clock is sntp_utc_now().
#   check_no_time.sh <object or archive>...      NM overrides nm
# Exit 0: none does. Exit 1: the offenders are listed. Exit 2: nothing was checked.
[ $# -ge 1 ] || { echo "check_no_time: no objects"; exit 2; }
NM=${NM:-nm}
symbols=$("$NM" -u "$@") || { echo "check_no_time: $NM failed"; exit 2; }
# "U name" or "name"; a Mach-O name has a leading underscore
found=$(printf '%s\n' "$symbols" | awk '
    /:$/ { object = $0; next }
    { name = $NF
      if (name ~ /^_?(time|gettimeofday|settimeofday|_gettimeofday|_gettimeofday_r|clock_gettime|ftime)$/) print object " " name }')
if [ -n "$found" ]; then
    echo "check_no_time: the C library's clock is referenced:"
    printf '%s\n' "$found"
    exit 1
fi
echo "check_no_time: $# files, no reference to the C library's clock"
