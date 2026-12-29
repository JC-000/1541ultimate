#!/usr/bin/env python3
"""Inputs for ecc_fe_attack_test.c, chosen to fit a known engine fault: an attacker
picks the input after the fault, not before.

usage: gen_ecc_attack_vectors.py > attack.txt

  VALID <Px> <Py> <z> <r> <s>       a good signature of the key the forgeries use
  FORGE <kind> <bit> <Px> <Py> <z> <r> <s>
  PT <kind> <bit> <x> <y>           a point that is not on the curve

The private key only makes the public key and VALID; no forgery uses it.
"""
import hashlib

from ecc_ref import P256, P384


def digest(label, size):
    return int.from_bytes(hashlib.sha512(label).digest()[:size], "big")


def is_prime(n):
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        if n % a == 0:
            return False
        d, s = n - 1, 0
        while not d & 1:
            d, s = d >> 1, s + 1
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def find_point(C, p, b, c=1):
    """(x, y) below C.P with (c y)^2 = (c x)^3 - 3 c x + c b modulo p (3 mod 4),
    not on the curve C."""
    for x in range(2, 1 << 20):
        u = c * x % p
        w = (u * u * u - 3 * u + c * b) % p
        v = pow(w, (p + 1) // 4, p)
        if v * v % p != w:
            continue
        y = v * pow(c, -1, p) % p
        if 0 < y < C.P and not C.on_curve((x, y)):
            return x, y
    raise RuntimeError("no point")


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

    # F0, the MUL of u1 lost on a wiped engine: u1 = 0, u2 = b. Any message.
    T = C.mul(7, P)
    line("FORGE F0", 0, z, T[0] % n, T[0] % n * pow(7, -1, n) % n)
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

    # The next two need a hash the attacker chooses (no known message for it), so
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
    # R2: a flipped write of R^2 under the field prime scales the comparison of x
    for bit in (1, 100, 8 * size - 2):
        forced("FORGE R2", bit, 1, (R * R % p ^ (1 << bit)) * pow(R * R, -1, p) % p)


def points(C):
    p, size = C.P, C.size
    R = 1 << (8 * size)
    # lost command 0 on a wiped engine: b = 0
    print("PT Z 0", *map(C.h, find_point(C, p, 0)))
    for bit in range(8 * size):
        # one flipped bit of the write of b
        print("PT B", bit, *map(C.h, find_point(C, p, C.B ^ (1 << bit))))
    for bit in range(8 * size):
        # one flipped bit of the write of R^2: x, y and b are all scaled by c
        c = (R * R % p ^ (1 << bit)) * pow(R * R, -1, p) % p
        print("PT R2", bit, *map(C.h, find_point(C, p, C.B, c)))
    # one flipped bit of the write of the modulus that leaves a prime: the same,
    # modulo that prime (bits above the lowest word, so that m' stays right)
    found = 0
    for bit in range(32, 8 * size):
        q = p ^ (1 << bit)
        if found < 3 and is_prime(q):
            c = R * R % p * pow(R * R, -1, q) % q
            print("PT P", bit, *map(C.h, find_point(C, q, C.B, c)))
            found += 1


for curve in (P256, P384):
    print("CURVE", curve.name)
    signatures(curve)
    points(curve)
