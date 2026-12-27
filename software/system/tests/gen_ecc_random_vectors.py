#!/usr/bin/env python3
"""Random cases for ecc_fe_test.c, in the format of gen_ecc_vectors.py.

The expected values come from OpenSSL through the 'cryptography' package when it is
installed, else from the integer arithmetic of ecc_ref.py.

usage: gen_ecc_random_vectors.py [count [seed]] > vectors.txt
For each curve: 'count' key generations and ECDH, count / 4 signatures (half of
them changed) and count / 4 public keys (half of them changed).
"""
import hashlib
import random
import sys

from ecc_ref import P256, P384

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def suite(C):
        curve, digest = {32: (ec.SECP256R1(), hashes.SHA256()), 48: (ec.SECP384R1(), hashes.SHA384())}[C.size]

        def public_of(d):
            n = ec.derive_private_key(d, curve).public_key().public_numbers()
            return n.x, n.y

        def shared(d, peer):
            other = ec.EllipticCurvePublicNumbers(peer[0], peer[1], curve).public_key()
            return int.from_bytes(ec.derive_private_key(d, curve).exchange(ec.ECDH(), other), "big")

        def signature(d, value, rng):
            key = ec.derive_private_key(d, curve)
            return utils.decode_dss_signature(key.sign(value, ec.ECDSA(utils.Prehashed(digest))))

        def valid(point):
            try:
                ec.EllipticCurvePublicNumbers(point[0], point[1], curve).public_key()
                return True
            except ValueError:
                return False

        return public_of, shared, signature, valid

    ORACLE = "OpenSSL"
except ImportError:
    def suite(C):
        def public_of(d):
            return C.mul(d, C.G)

        def shared(d, peer):
            return C.mul(d, peer)[0]

        def signature(d, value, rng):
            return C.sign(d, int.from_bytes(value, "big"), rng.randrange(1, C.N))

        return public_of, shared, signature, C.on_curve

    ORACLE = "ecc_ref.py"


def scalar(C, rng):
    bits = 8 * C.size
    kind = rng.randrange(8)
    if kind == 0:
        return rng.randrange(1, 64)
    if kind == 1:
        return C.N - rng.randrange(1, 64)
    if kind == 2:  # many zero digits
        return (rng.getrandbits(bits) & rng.getrandbits(bits) & rng.getrandbits(bits)) % C.N or 1
    return rng.randrange(1, C.N)


def curve_cases(C, count, rng):
    public_of, shared, signature, valid = suite(C)
    bits, h = 8 * C.size, C.h
    print("CURVE", C.name)
    for _ in range(count):
        d, e = scalar(C, rng), scalar(C, rng)
        mine, peer = public_of(d), public_of(e)
        print("KEY", 0, h(d), h(mine[0]), h(mine[1]))
        print("DH", 0, h(d), h(peer[0]), h(peer[1]), h(shared(d, peer)))
    for i in range(count // 4):
        d = scalar(C, rng)
        public = public_of(d)
        digest = hashlib.sha512(rng.randbytes(16)).digest()[:C.size]
        r, s = signature(d, digest, rng)
        result = 0
        if i % 2:  # one bit changed somewhere
            result = -4
            what, bit = rng.randrange(3), rng.randrange(bits)
            if what == 0:
                digest = (int.from_bytes(digest, "big") ^ (1 << bit)).to_bytes(C.size, "big")
            elif what == 1:
                r ^= 1 << bit
            else:
                s ^= 1 << bit
        print("VER", result, h(public[0]), h(public[1]), digest.hex(), h(r), h(s))
    for i in range(count // 4):
        x, y = public_of(scalar(C, rng))
        if i % 2:  # one bit changed, or two unrelated numbers
            what, bit = rng.randrange(3), rng.randrange(bits)
            if what == 0:
                x ^= 1 << bit
            elif what == 1:
                y ^= 1 << bit
            else:
                x, y = rng.randrange(C.P), rng.randrange(C.P)
        print("PUB", 0 if x < C.P and y < C.P and valid((x, y)) else -2, h(x), h(y))


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(seed)
    print("# %d random cases per curve, seed %d, oracle %s" % (count, seed, ORACLE))
    for C in (P256, P384):
        curve_cases(C, count, rng)


if __name__ == "__main__":
    main()
