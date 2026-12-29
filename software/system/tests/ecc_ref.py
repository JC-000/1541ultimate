"""Plain integer arithmetic of P-256 and P-384 for the vector generators of
ecc_fe_test.c.

A reference independent of ecc_fe.c: affine coordinates, textbook formulas, no
attempt at constant time. Never use it outside of tests.
"""


class Curve:
    """y^2 = x^3 - 3x + b over P, group order N, generator G; P = 3 mod 4.
    Points are (x, y), None is the point at infinity."""

    def __init__(self, name, size, p, n, b, g):
        self.name, self.size, self.P, self.N, self.B, self.G = name, size, p, n, b, g

    def h(self, value):
        return format(value, "0%dx" % (2 * self.size))

    def on_curve(self, point):
        x, y = point
        P = self.P
        return 0 <= x < P and 0 <= y < P and (y * y - x * x * x + 3 * x - self.B) % P == 0

    def add(self, a, b):
        P = self.P
        if a is None:
            return b
        if b is None:
            return a
        if a[0] == b[0]:
            if (a[1] + b[1]) % P == 0:
                return None
            slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P)
        else:
            slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
        x = (slope * slope - a[0] - b[0]) % P
        return x, (slope * (a[0] - x) - a[1]) % P

    def mul(self, k, point):
        result = None
        for bit in bin(k)[2:]:
            result = self.add(result, result)
            if bit == "1":
                result = self.add(result, point)
        return result

    def negate(self, point):
        return None if point is None else (point[0], (-point[1]) % self.P)

    def lift_x(self, x):
        """A point with this x coordinate, or None."""
        P = self.P
        w = (x * x * x - 3 * x + self.B) % P
        y = pow(w, (P + 1) // 4, P)
        return (x, y) if y * y % P == w else None

    def lift_y(self, y):
        """A point with this y coordinate when exactly one exists, or None."""
        P = self.P
        f = [(self.B - y * y) % P, P - 3]  # x^3 + f[1] x + f[0]

        def mulmod(a, b):  # polynomials of degree < 3, lowest coefficient first
            r = [0] * 5
            for i, u in enumerate(a):
                for j, v in enumerate(b):
                    r[i + j] += u * v
            for k in (4, 3):
                for t in (0, 1):
                    r[k - 3 + t] -= r[k] * f[t]
            return [v % P for v in r[:3]]

        def trim(c):
            c = [v % P for v in c]
            while c and c[-1] == 0:
                c.pop()
            return c

        power, base, e = [1, 0, 0], [0, 1, 0], P
        while e:  # x^P mod f; the roots of f in the field are those of gcd(f, x^P - x)
            if e & 1:
                power = mulmod(power, base)
            base = mulmod(base, base)
            e >>= 1
        power[1] -= 1
        a, b = trim(f + [0, 1]), trim(power)
        while b:
            inverse = pow(b[-1], -1, P)
            while len(a) >= len(b):
                q, shift = a[-1] * inverse, len(a) - len(b)
                a = trim([v - (q * b[i - shift] if i >= shift else 0) for i, v in enumerate(a)])
            a, b = b, a
        if len(a) != 2:
            return None
        return (-a[0] * pow(a[1], -1, P)) % P, y

    def sign(self, d, z, k):
        N = self.N
        r = self.mul(k, self.G)[0] % N
        return r, pow(k, -1, N) * (z + r * d) % N

    def verify(self, public, digest, r, s):
        N = self.N
        if not (0 < r < N and 0 < s < N) or not self.on_curve(public):
            return False
        z = int.from_bytes(digest[:self.size], "big")
        w = pow(s, -1, N)
        point = self.add(self.mul(z * w % N, self.G), self.mul(r * w % N, public))
        return point is not None and point[0] % N == r


P256 = Curve(
    "P-256", 32,
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
    0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5))

P384 = Curve(
    "P-384", 48,
    2**384 - 2**128 - 2**96 + 2**32 - 1,
    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
    0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
    (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f))

CURVES = {c.name: c for c in (P256, P384)}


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
