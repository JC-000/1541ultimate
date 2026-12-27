"""Plain integer P-256 arithmetic for the vector generators of ecc_fe_test.c.

A reference independent of ecc_fe.c: affine coordinates, textbook formulas, no
attempt at constant time. Never use it outside of tests.
"""
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def on_curve(point):
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x + 3 * x - B) % P == 0


def add(a, b):
    """None is the point at infinity."""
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


def mul(k, point):
    result = None
    for bit in bin(k)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, point)
    return result


def negate(point):
    return None if point is None else (point[0], (-point[1]) % P)


def lift_x(x):
    """A point with this x coordinate, or None. P = 3 mod 4."""
    w = (x * x * x - 3 * x + B) % P
    y = pow(w, (P + 1) // 4, P)
    return (x, y) if y * y % P == w else None


def sign(d, z, k):
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    return r, s


def verify(public, digest, r, s):
    if not (0 < r < N and 0 < s < N) or not on_curve(public):
        return False
    z = int.from_bytes(digest[:32], "big")
    w = pow(s, -1, N)
    point = add(mul(z * w % N, G), mul(r * w % N, public))
    return point is not None and point[0] % N == r


def h(value):
    return format(value, "064x")
