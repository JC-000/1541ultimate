#!/usr/bin/env python3
"""Inputs for ecc_fe_attack_test.c, chosen to fit a known engine fault: an attacker
picks the input after the fault, not before.

usage: gen_ecc_attack_vectors.py > attack.txt

  VALID <Px> <Py> <z> <r> <s>       a good signature of the key the forgeries use
  FORGE <kind> <bit> <Px> <Py> <z> <r> <s>

The private key only makes the public key and VALID; no forgery uses it.
"""
import hashlib

from ecc_ref import P256, P384


def digest(label, size):
    return int.from_bytes(hashlib.sha512(label).digest()[:size], "big")


def signatures(C):
    p, n, size = C.P, C.N, C.size
    R = 1 << (8 * size)
    d = int.from_bytes(hashlib.sha512(b"victim key").digest(), "big") % n
    P = C.mul(d, C.G)
    z = digest(b"any message the attacker likes", size)

    def line(kind, bit, z_, r, s):
        print(kind, bit, *map(C.h, (P[0], P[1], z_, r, s)))

    k = digest(b"nonce", size) % n
    r = C.mul(k, C.G)[0] % n
    print("VALID", *map(C.h, (P[0], P[1], z, r, pow(k, -1, n) * (z + r * d) % n)))

    # F1, the MUL of u1 lost: u1 = the second load of Py in Montgomery form
    # (stale in T3), u2 = b. Any message.
    u1 = P[1] * R % p
    for b in range(2, 100):
        T = C.add(C.mul(u1 % n, C.G), C.mul(b, P))
        if 0 < T[0] < n:
            line("FORGE F1", 0, z, T[0], T[0] * pow(b, -1, n) % n)
            break
    # F2, the MUL of u2 lost: u2 = u1 = z / s
    GP = C.add(C.G, P)
    for s in range(12345, 12500):
        T = C.mul(z * pow(s, -1, n) % n, GP)
        if 0 < T[0] < n:
            line("FORGE F2", 0, z, T[0], s)
            break

    # The next one needs a hash the attacker chooses (no known message for it), so
    # they are weaker than F1 and F2.
    def forced(kind, bit, scale_u, scale_r):
        """u = scale_u * (z / s, r / s) and x(u1 G + u2 P) = scale_r * r"""
        for a in range(3, 200):
            T = C.add(C.mul(a, C.G), C.mul(7, P))
            r = T[0] * pow(scale_r, -1, p) % p
            if not 0 < r < n:
                continue
            s = scale_u * r * pow(7, -1, n) % n
            line(kind, bit, a * s * pow(scale_u, -1, n) % n, r, s)
            return
        raise RuntimeError("no signature")

    # ONE: a flipped write of the number 1 under the group order scales both
    for bit in (1, 77, 8 * size - 1):
        forced("FORGE ONE", bit, pow(1 ^ (1 << bit), R, n), 1)


for curve in (P256, P384):
    print("CURVE", curve.name)
    signatures(curve)
