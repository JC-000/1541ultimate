#!/usr/bin/env python3
"""Vectors for field_engine_test.c, computed with Python integers.

usage: gen_field_engine_driver_vectors.py > field_engine_driver_vectors.txt
Line: bits modulus a b e a*b%m a^e%m R^2%m (all but the first in hexadecimal)
"""
import random

P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def main():
    rng = random.Random(2)
    for bits in (96, 128, 256, 384, 512):
        r = 1 << bits
        moduli = [r - 1, 3, rng.getrandbits(bits) | 1 | (r >> 1), rng.getrandbits(bits - 40) | 1]
        if bits == 256:
            moduli += [P256_P, P256_N, 2**255 - 19]
        for m in moduli:
            a, b, e = rng.randrange(m), rng.randrange(m), rng.getrandbits(bits)
            v = [m, a, b, e, a * b % m, pow(a, e, m), r * r % m]
            print(bits, *(format(x, "0%dx" % (bits // 4)) for x in v))


if __name__ == "__main__":
    main()
