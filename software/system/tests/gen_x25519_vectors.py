#!/usr/bin/env python3
"""Vectors for x25519_fe_test.c.

usage: gen_x25519_vectors.py <mbedtls suites> <wycheproof directory>   fixed cases
       gen_x25519_vectors.py --random count [seed]                     random cases
       gen_x25519_vectors.py --attack                                  peers for faults

  mbedtls suites        test_suite_ecdh.data (RFC 7748 section 6.1)
  wycheproof directory  x25519_test.json (C2SP Wycheproof, Apache License 2.0)

Lines, byte strings in hexadecimal as in RFC 7748, <result> a value of
ecc_fe_result_t:
  PUB <result> private public           public key
  DH  <result> private peer shared      shared secret
  ITER count result                     the iteration of RFC 7748 section 5.2
  A24 <bit> peer                        peer of order 3 on the curve of a wrong a24:
                                        bit <bit> of 121665 flipped, or a24 = 0 (-1)

ladder() below is the reference: integer arithmetic from the text of RFC 7748,
independent of x25519_fe.c. Where the 'cryptography' package (OpenSSL) is installed
it must agree.
"""
import json
import os
import random
import sys

from ecc_ref import roots

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # order of the base point
OK, BAD_PUBLIC = 0, -2
BASE = (9).to_bytes(32, "little")

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
except ImportError:
    X25519PrivateKey = None


def ladder(scalar, u):
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = (int.from_bytes(u, "little") & ((1 << 255) - 1)) % P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a, b * b, d * a, c * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def x25519(scalar, u):
    value = ladder(scalar, u)
    if X25519PrivateKey:
        key = X25519PrivateKey.from_private_bytes(scalar)
        try:
            other = key.exchange(X25519PublicKey.from_public_bytes(u))
        except ValueError:  # OpenSSL refuses an all zero secret
            other = bytes(32)
        assert other == value, (scalar.hex(), u.hex())
        if u == BASE:
            assert key.public_key().public_bytes_raw() == value
    return value


def pub(scalar):
    print("PUB", OK, scalar.hex(), x25519(scalar, BASE).hex())


def dh(scalar, u, shared=None):
    value = x25519(scalar, u)
    assert shared is None or shared == value
    print("DH", OK if any(value) else BAD_PUBLIC, scalar.hex(), u.hex(), value.hex())


def rfc(directory):
    print("# RFC 7748 section 6.1, as quoted by the Mbed TLS test data")
    found = 0
    for text in open(directory + "/test_suite_ecdh.data"):
        f = text.strip().split(":")
        if f[0] == "ecdh_exchange_calc_secret" and f[1] == "MBEDTLS_ECP_DP_CURVE25519":
            d, peer, shared = (bytes.fromhex(f[i].strip('"')) for i in (2, 3, 5))
            pub(d)
            dh(d, peer, shared)
            found += 1
    assert found
    print("# RFC 7748 section 5.2: two inputs, then the iteration (1,000,000 is left out)")
    for d, u, out in (
            ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
             "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
            ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
             "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
             "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")):
        dh(bytes.fromhex(d), bytes.fromhex(u), bytes.fromhex(out))
    print("ITER 1 422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    print("ITER 1000 684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")


def wycheproof(directory):
    with open(os.path.join(directory, "x25519_test.json")) as f:
        data = json.load(f)
    print("# C2SP Wycheproof, x25519_test.json (Apache License 2.0)")
    used = 0
    for group in data["testGroups"]:
        for t in group["tests"]:
            d, u, shared = (bytes.fromhex(t[n]) for n in ("private", "public", "shared"))
            assert t["result"] != "invalid"
            dh(d, u, shared)
            used += 1
    print("x25519_test.json: %d used" % used, file=sys.stderr)


def edges():
    print("# Hand made edge cases")
    rng = random.Random(25519)
    keys = [bytes(32), b"\xff" * 32, b"\x01" + bytes(31), bytes(31) + b"\x80", rng.randbytes(32)]
    # the one clamped key k with (k + 1) B = infinity, so that k B = -B has u = 9
    k = 5 * L - 1
    assert k % 8 == 0 and k >> 254 == 1
    keys.append(k.to_bytes(32, "little"))
    for d in keys:
        pub(d)
    assert x25519(keys[-1], BASE) == BASE
    # small order (refused), non canonical and top bit set values
    values = [0, 1, P - 1, P, P + 1, P + 9, 2**255 - 1, 2**255, 2**255 + 9, 2**256 - 1, 2, 9, P - 2,
              325606250916557431795983626356110631294008115727848805560023387167927233504,
              39382357235489614581723060781553021112529911719440698176882885853963445705823]
    for v in values:
        for d in (keys[0], keys[1], keys[4], keys[5]):
            dh(d, v.to_bytes(32, "little"))


def randoms(count, seed):
    rng = random.Random(seed)
    print("# %d random cases, seed %d, oracle ladder()%s" % (count, seed, " and OpenSSL" if X25519PrivateKey else ""))
    for _ in range(count):
        d, e = rng.randbytes(32), rng.randbytes(32)
        pub(d)
        dh(d, x25519(e, BASE))
        dh(e, rng.randbytes(32))  # any string: curve or twist, maybe not below p


def attack():
    """Peers chosen to fit a wrong a24: the ladder then runs on the curve with
    A = 4 a24 + 2, and a point of order 3 there (or on its twist) makes the relation
    checked at the end hold. Its u is a root of 3u^4 + 4A u^3 + 6u^2 - 1."""
    third = pow(3, -1, P)
    for bit in list(range(0, 32, 3)) + [-1]:
        a24 = 0 if bit < 0 else 121665 ^ (1 << bit)
        a = (4 * a24 + 2) % P
        for u in roots([-third % P, 0, 2, 4 * a * third % P, 1], P)[:2]:
            # u = 1 is the point of order 4 of the singular curve, not one of order 3
            if u > 1:
                assert (3 * u**4 + 4 * a * u**3 + 6 * u**2 - 1) % P == 0
                print("A24", bit, u.to_bytes(32, "little").hex())


def main():
    if sys.argv[1:] == ["--attack"]:
        attack()
        return
    if len(sys.argv) >= 3 and sys.argv[1] == "--random":
        randoms(int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    elif len(sys.argv) == 3:
        rfc(sys.argv[1])
        wycheproof(sys.argv[2])
        edges()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
