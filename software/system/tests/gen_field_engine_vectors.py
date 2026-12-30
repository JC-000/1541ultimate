#!/usr/bin/env python3
"""Vectors for field_engine_model_test.c, computed with Python integers.

The formulas follow the definition of each operation in field_engine.vhd, so they
also hold for operands that are not reduced:
  MUL  t = (a*b + m*p) / R with m = -a*b/p mod R; (t - p) mod R when t >= p, else t
  ADD  y = (a+b) mod R; (y - p) mod R when a+b >= R or y >= p, else y
  SUB  y = (a-b) mod R; (y + p) mod R when a < b, else y

usage: gen_field_engine_vectors.py > field_engine_vectors.txt
Line: bits modulus a b mul add sub (all but the first in hexadecimal)
"""
import random

P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P384_P = 2**384 - 2**128 - 2**96 + 2**32 - 1
P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
P25519 = 2**255 - 19
BP512_P = 0xaadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3


def results(bits, p, a, b):
    r = 1 << bits
    m = (-a * b * pow(p, -1, r)) % r
    t, rest = divmod(a * b + m * p, r)
    assert rest == 0
    mul = (t - p) % r if t >= p else t
    y = (a + b) % r
    add = (y - p) % r if a + b >= r or y >= p else y
    y = (a - b) % r
    sub = (y + p) % r if a < b else y
    if a < p and b < p:
        assert mul == a * b * pow(r, -1, p) % p
        assert add == (a + b) % p
        assert sub == (a - b) % p
    return mul, add, sub


def main():
    rng = random.Random(1541)
    moduli = {256: [P256_P, P256_N, P25519], 384: [P384_P, P384_N], 512: [BP512_P]}
    for bits in (256, 384, 512):
        r = 1 << bits
        moduli[bits] += [rng.getrandbits(bits) | 1 | (r >> 1),   # large
                         rng.getrandbits(bits - 7) | 1,          # top bits clear
                         r - 1]
        for p in moduli[bits]:
            edge = [0, 1, p - 1, p, (p + 1) % r, r - 1]
            pairs = [(x, y) for x in (0, 1, p - 1) for y in (0, 1, p - 1)]
            pairs += [(rng.choice(edge), rng.choice(edge)) for _ in range(6)]
            pairs += [(rng.randrange(p), rng.randrange(p)) for _ in range(12)]
            pairs += [(rng.getrandbits(bits), rng.getrandbits(bits)) for _ in range(6)]
            pairs += [(rng.choice(edge), rng.randrange(p)) for _ in range(4)]
            for a, b in pairs:
                values = [p, a, b, *results(bits, p, a, b)]
                print(bits, *(format(v, "0%dx" % (bits // 4)) for v in values))


if __name__ == "__main__":
    main()
