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


def roots(f, q):
    """The roots of the monic polynomial f (lowest coefficient first) in the field
    of q elements."""
    def rem(a, m):
        a = [v % q for v in a]
        while len(a) >= len(m):
            top = a.pop()
            for i in range(len(m) - 1):
                a[len(a) - len(m) + 1 + i] = (a[len(a) - len(m) + 1 + i] - top * m[i]) % q
        while a and not a[-1]:
            a.pop()
        return a

    def power(base, e, m):
        r = [1]
        for bit in bin(e)[2:]:
            for factor in (r, base)[:1 + int(bit)]:
                product = [0] * (len(r) + len(factor) - 1) if r and factor else []
                for i, u in enumerate(r):
                    for j, v in enumerate(factor):
                        product[i + j] += u * v
                r = rem(product, m)
        return r

    def gcd(a, b):
        while b:
            lead = pow(b[-1], -1, q)
            b = [v * lead % q for v in b]
            a, b = b, rem(a, b)
        return a

    def minus(a, b):
        r = [(u - v) % q for u, v in zip(a + [0] * len(b), b + [0] * len(a))]
        while r and not r[-1]:
            r.pop()
        return r

    def split(g, shift):
        if len(g) < 2:
            return []
        if len(g) == 2:
            return [-g[0] % q]
        for a in range(shift, shift + 100):
            part = gcd(g, minus(power([a, 1], (q - 1) // 2, g), [1]))
            if 1 < len(part) < len(g):
                quotient, left = [0] * (len(g) - len(part) + 1), g[:]
                for k in range(len(quotient) - 1, -1, -1):
                    quotient[k] = left[k + len(part) - 1]
                    for i, v in enumerate(part):
                        left[k + i] = (left[k + i] - quotient[k] * v) % q
                return split(part, a + 1) + split(quotient, a + 1)
        raise RuntimeError("cannot split")

    return split(gcd(f, minus(power([0, 1], q, f), [0, 1])), 0)


def factors(q):
    """The distinct primes of q when all but one are below 1000 and none is double,
    and the large one is 3 mod 4; else None."""
    found = []
    for f in range(3, 1000, 2):
        if q % f == 0:
            found.append(f)
            q //= f
            if q % f == 0:
                return None
    if q > 1 and (q % 4 != 3 or not is_prime(q)):
        return None
    return found + [q] * (q > 1)


def point_on_both(C, q, c):
    """(x, y) below C.P on y^2 = x^3 - 3x + b and on the curve of find_point(C, q,
    C.B, c), both modulo q, so c x^3 + 3x - b = 0 there. None if not found."""
    primes = factors(q)
    if not primes:
        return None
    x, y, m = 0, 0, 1
    for f in primes:
        def rhs(u):
            return (u * u * u - 3 * u + C.B) % f

        def twisted(u, v):
            return ((c * v) ** 2 - (c * u) ** 3 + 3 * c * u - c * C.B) % f == 0

        if f < 1000:
            solutions = ((u, v) for u in range(f) for v in range(f) if (v * v - rhs(u)) % f == 0 and twisted(u, v))
        elif c % f:
            inverse = pow(c, -1, f)
            solutions = ((u, v) for u in roots([-C.B * inverse % f, 3 * inverse % f, 0, 1], f)
                         for v in [pow(rhs(u), (f + 1) // 4, f)] if (v * v - rhs(u)) % f == 0 and twisted(u, v))
        else:
            return None
        u, v = next(solutions, (None, None))
        if u is None:
            return None
        lift = m * pow(m, -1, f)
        x, y, m = x + (u - x) * lift, y + (v - y) * lift, m * f
        x, y = x % m, y % m
    return (x, y) if x < C.P and y < C.P and not C.on_curve((x, y)) else None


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
    # one flipped bit of the write of the modulus (bits above the lowest word, so
    # that m' stays right): the same modulo the number that leaves, where it is a
    # prime; and a point that also satisfies the equation with no factor there, for
    # a check that would share the faulty modulus
    primes = both = 0
    for bit in range(32, 8 * size):
        q = p ^ (1 << bit)
        c = R * R % p * pow(R * R, -1, q) % q if pow(R, -1, q) else 0
        if primes < 3 and is_prime(q):
            print("PT P", bit, *map(C.h, find_point(C, q, C.B, c)))
            primes += 1
        if both < 3:
            point = point_on_both(C, q, c)
            if point:
                print("PT P", bit, *map(C.h, point))
                both += 1


for curve in (P256, P384):
    print("CURVE", curve.name)
    signatures(curve)
    points(curve)
