#!/usr/bin/env python3
"""Random P-256 cases for ecc_fe_test.c, in the format of gen_ecc_vectors.py.

The expected values come from OpenSSL through the 'cryptography' package when it is
installed, else from the integer arithmetic of ecc_ref.py.

usage: gen_ecc_random_vectors.py [count [seed]] > vectors.txt
"""
import hashlib
import random
import sys

from ecc_ref import G, N, h, mul, sign

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def public_of(d):
        n = ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers()
        return n.x, n.y

    def shared(d, peer):
        key = ec.derive_private_key(d, ec.SECP256R1())
        other = ec.EllipticCurvePublicNumbers(peer[0], peer[1], ec.SECP256R1()).public_key()
        return int.from_bytes(key.exchange(ec.ECDH(), other), "big")

    def signature(d, digest, rng):
        key = ec.derive_private_key(d, ec.SECP256R1())
        return utils.decode_dss_signature(key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))

    ORACLE = "OpenSSL"
except ImportError:
    def public_of(d):
        return mul(d, G)

    def shared(d, peer):
        return mul(d, peer)[0]

    def signature(d, digest, rng):
        return sign(d, int.from_bytes(digest, "big"), rng.randrange(1, N))

    ORACLE = "ecc_ref.py"


def scalar(rng):
    kind = rng.randrange(8)
    if kind == 0:
        return rng.randrange(1, 64)
    if kind == 1:
        return N - rng.randrange(1, 64)
    if kind == 2:  # many zero digits
        return (rng.getrandbits(256) & rng.getrandbits(256) & rng.getrandbits(256)) % N or 1
    return rng.randrange(1, N)


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(seed)
    print("# %d random cases, seed %d, oracle %s" % (count, seed, ORACLE))
    for _ in range(count):
        d, e = scalar(rng), scalar(rng)
        mine, peer = public_of(d), public_of(e)
        print("KEY", 0, h(d), h(mine[0]), h(mine[1]))
        print("DH", 0, h(d), h(peer[0]), h(peer[1]), h(shared(d, peer)))
    for i in range(count // 4):
        d = scalar(rng)
        public = public_of(d)
        digest = hashlib.sha256(rng.randbytes(16)).digest()
        r, s = signature(d, digest, rng)
        result = 0
        if i % 2:  # one bit changed somewhere
            result = -4
            what, bit = rng.randrange(3), rng.randrange(256)
            if what == 0:
                digest = (int.from_bytes(digest, "big") ^ (1 << bit)).to_bytes(32, "big")
            elif what == 1:
                r ^= 1 << bit
            else:
                s ^= 1 << bit
        print("VER", result, h(public[0]), h(public[1]), digest.hex(), h(r), h(s))


if __name__ == "__main__":
    main()
