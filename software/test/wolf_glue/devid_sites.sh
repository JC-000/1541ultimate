#!/bin/sh
# Every place in the wolfSSL code that the client compiles where an operation can
# start without the device id of its caller: INVALID_DEVID, and the key set-up
# calls that stand for it. One line per function, "file function count", with no
# library text.
#
#   devid_sites.sh <wolfssl directory> <compiler and flags> -- <source files>
#
# The sources are preprocessed with their includes and conditions but without
# macro expansion, so code that the configuration leaves out is not listed, and a
# file that ssl.c includes is. Comments are taken out here, because gcc leaves
# them in and clang does not. Compare the output with devid_sites.txt: a new
# line or a higher count is a place to read before the pinned version is changed.
set -e
root=$1
[ -d "$root" ] || { echo "usage: $0 <wolfssl directory> <compiler and flags> -- <sources>" >&2; exit 2; }
shift
cc=
while [ $# -gt 0 ] && [ "$1" != -- ]; do
    cc="$cc $1"
    shift
done
[ $# -gt 1 ] || { echo "$0: no source files" >&2; exit 2; }
shift
for f in "$@"; do
    $cc -w -E -fdirectives-only "$f" || echo "@FAILED $f"
done | awk -v root="$root/" '
    # the line without its comments; "comment" lasts over lines
    function code(s,    out, i, c, two, quote) {
        if (!comment && !index(s, "/*") && !index(s, "//")) return s
        out = ""
        for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1)
            two = substr(s, i, 2)
            if (comment) {
                if (two == "*/") { comment = 0; i++; out = out " " }
                continue
            }
            if (quote != "") {
                out = out c
                if (c == "\\") { out = out substr(s, ++i, 1) }
                else if (c == quote) quote = ""
                continue
            }
            if (two == "/*") { comment = 1; i++; continue }
            if (two == "//") break
            if (c == "\"" || c == "\047") quote = c
            out = out c
        }
        return out
    }
    # line markers: which file and line the following text is from
    /^# [0-9]+ "/ {
        line = $2 - 1
        file = $3
        gsub(/"/, "", file)
        inside = index(file, root) == 1
        if (inside) file = substr(file, length(root) + 1)
        next
    }
    /^@FAILED/ { failed = 1; next }
    { line++ }
    !inside { next }
    { $0 = code($0) }
    # the name before the first ( of the last line that starts in column 0
    /^[A-Za-z_]/ {
        if (index($0, "(")) {
            name = $0
            sub(/[ \t]*\(.*/, "", name)
            sub(/.*[ \t*]/, "", name)
            fn[file] = name
        }
        # an assignment in column 0 is a site as well
        if ($0 !~ /[=].*INVALID_DEVID/) next
    }
    /^#[ \t]*define[ \t]+INVALID_DEVID/ { next }
    /INVALID_DEVID|wc_ecc_init(_h)?\(|wc_ecc_key_new\(|wc_curve25519_init\(/ {
        if (!seen[file, line]++) n[file " " (fn[file] == "" ? "-" : fn[file])]++
    }
    END {
        if (failed) exit 1
        for (k in n) print k, n[k]
    }
' | LC_ALL=C sort
