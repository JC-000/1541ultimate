#!/usr/bin/env python3
"""Checks that the hand made part of the vector files holds the signature cases that
are easy to lose, by what they are and not by where the generator makes them.

usage: check_ecc_edges.py vectors...
"""
import sys

from ecc_ref import CURVES

OK, BAD_SIGNATURE = 0, -4


def cases(path):
    curve, lines, hand_made = None, [], False
    for text in open(path):
        hand_made = hand_made or text.startswith("# Hand made edge cases")
        f = text.split()
        if f and f[0] == "CURVE":
            curve = CURVES[f[1]]
        elif f and f[0] == "VER" and hand_made:
            public = (int(f[2], 16), int(f[3], 16))
            digest = b"" if f[4] == "-" else bytes.fromhex(f[4])
            lines.append((int(f[1]), public, digest, int(f[5], 16), int(f[6], 16)))
    return curve, lines


def missing(curve, lines):
    n, p, top = curve.N, curve.P, 2**(8 * curve.size)
    good = {(q, h, r, s) for result, q, h, r, s in lines if result == OK}
    found = set()
    if any(s < 16 for _, _, _, s in good):
        found.add("a valid signature with a small s")
    for result, q, h, r, s in lines:
        if result != BAD_SIGNATURE:
            continue
        if s >= n and (q, h, r, s - n) in good:
            found.add("s + n of a valid signature")
        if not (0 < r < n and 0 < s < n and r + n >= p and curve.on_curve(q)):
            continue
        # x(R) of the point that verification computes
        z = int.from_bytes(h[:curve.size], "big")
        w = pow(s, -1, n)
        point = curve.add(curve.mul(z * w % n, curve.G), curve.mul(r * w % n, q))
        if point:
            if point[0] == r + n - p:
                found.add("x(R) = r + n - p")
            if point[0] == r + n - top:
                found.add("x(R) = r + n - 2^bits")
    return [name for name in ("a valid signature with a small s", "s + n of a valid signature",
                              "x(R) = r + n - p", "x(R) = r + n - 2^bits") if name not in found]


def main():
    status = 0
    for path in sys.argv[1:]:
        curve, lines = cases(path)
        lost = missing(curve, lines)
        for name in lost:
            print("%s: %s: no case: %s" % (path, curve.name, name))
        print("%s: %s: %d of 4 edge cases" % (path, curve.name, 4 - len(lost)))
        status |= bool(lost)
    sys.exit(status)


if __name__ == "__main__":
    main()
