#!/usr/bin/env python3
"""Writes ecc_fe_vectors.txt from published test vectors and hand made cases.

usage: gen_ecc_vectors.py <P-256|P-384> <cavp directory> <mbedtls suites> <wycheproof directory>...

  cavp directory        nist_p<bits>_ecdh.rsp (ECC CDH primitive, CAVS 14.1),
                        nist_p<bits>_sigver.rsp (FIPS 186-4 SigVer)
  mbedtls suites        test_suite_ecdh.data (RFC 5903), test_suite_ecdsa.data (RFC 4754)
  wycheproof directory  ecdh_secp<bits>r1_ecpoint_test.json and
                        ecdsa_secp<bits>r1_sha<size>_test.json (C2SP Wycheproof,
                        Apache License 2.0); each file from the first directory
                        that has it

Line formats, numbers in hexadecimal, "-" for an empty one. <result> is a value of
ecc_fe_result_t:
  CURVE name                       the curve of the lines that follow
  KEY <result> d x y               public key of d
  PUB <result> x y                 public key validation
  DH  <result> d x y z             shared secret z of d and the point (x, y)
  VER <result> x y hash r s        ECDSA verification
Cases whose encoding the byte array interface cannot express (compressed points,
malformed DER, integers above the size of the curve) are left out and counted on
stderr.
"""
import hashlib
import json
import os
import random
import re
import sys

from ecc_ref import CURVES

OK, BAD_PUBLIC, BAD_PRIVATE, BAD_SIGNATURE = 0, -2, -3, -4
C = None  # the curve, set by main()


def h(value):
    return C.h(value)


def line(*fields):
    print(*fields)


def key(result, d, point=None):
    line("KEY", result, h(d), h(point[0]) if point else "-", h(point[1]) if point else "-")


def pub(result, x, y):
    line("PUB", result, h(x), h(y))


def dh(result, d, x, y, z=None):
    line("DH", result, h(d), h(x), h(y), h(z) if z is not None else "-")


def ver(result, public, digest, r, s):
    line("VER", result, h(public[0]), h(public[1]), digest.hex() or "-", h(r), h(s))


def rsp_records(path):
    record = {}
    for text in open(path):
        match = re.match(r"(\w+)\s*=\s*(\S+)", text.strip())
        if match:
            record[match[1]] = match[2]
        elif not text.strip() and record:
            yield record
            record = {}
    if record:
        yield record


def cavp(directory):
    bits = 8 * C.size
    hasher = {256: hashlib.sha256, 384: hashlib.sha384}[bits]
    line("# NIST CAVP, ECC CDH primitive")
    for rec in rsp_records(directory + "/nist_p%d_ecdh.rsp" % bits):
        if "dIUT" in rec:
            d = int(rec["dIUT"], 16)
            key(OK, d, (int(rec["QIUTx"], 16), int(rec["QIUTy"], 16)))
            dh(OK, d, int(rec["QCAVSx"], 16), int(rec["QCAVSy"], 16), int(rec["ZIUT"], 16))
    line("# NIST CAVP, FIPS 186-4 SigVer, %s with SHA-%d" % (C.name, bits))
    for rec in rsp_records(directory + "/nist_p%d_sigver.rsp" % bits):
        if "Msg" in rec:
            public = (int(rec["Qx"], 16), int(rec["Qy"], 16))
            digest = hasher(bytes.fromhex(rec["Msg"])).digest()
            r, s = int(rec["R"], 16), int(rec["S"], 16)
            good = rec["Result"].startswith("P")
            assert C.verify(public, digest, r, s) == good
            ver(OK if good else (BAD_PUBLIC if not C.on_curve(public) else BAD_SIGNATURE), public, digest, r, s)


def rfc(directory):
    line("# RFC 5903 section 8.1 and RFC 4754 section 8.1, as quoted by the Mbed TLS test data")
    group = "MBEDTLS_ECP_DP_SECP%dR1" % (8 * C.size)
    w = 2 * C.size
    found = 0
    for text in open(directory + "/test_suite_ecdh.data"):
        f = text.strip().split(":")
        if f[0] == "ecdh_exchange_calc_secret" and f[1] == group:
            d, point, z = int(f[2].strip('"'), 16), f[3].strip('"'), int(f[5].strip('"'), 16)
            dh(OK, d, int(point[2:2 + w], 16), int(point[2 + w:], 16), z)
            found += 1
        elif f[0] == "ecdh_primitive_testvec" and f[1] == group:
            dA, xA, yA, dB, xB, yB, z = [int(v.strip('"'), 16) for v in f[2:9]]
            for d, mine, theirs in ((dA, (xA, yA), (xB, yB)), (dB, (xB, yB), (xA, yA))):
                key(OK, d, mine)
                dh(OK, d, theirs[0], theirs[1], z)
            found += 1
    assert found
    found = 0
    for text in open(directory + "/test_suite_ecdsa.data"):
        f = text.strip().split(":")
        # entries with an error code as the last field are cases of that library's API
        if f[0] == "ecdsa_prim_test_vectors" and f[1] == group and f[9] == "0":
            d, qx, qy, k, digest, r, s = [v.strip('"') for v in f[2:9]]
            public = (int(qx, 16), int(qy, 16))
            assert C.mul(int(d, 16), C.G) == public and C.verify(public, bytes.fromhex(digest), int(r, 16), int(s, 16))
            key(OK, int(d, 16), public)
            ver(OK, public, bytes.fromhex(digest), int(r, 16), int(s, 16))
            found += 1
    assert found


def der_integers(sig):
    """The two integers of a strictly encoded ECDSA-Sig-Value, else None."""
    def take(data, tag):
        if len(data) < 2 or data[0] != tag or data[1] > 127 or len(data) < 2 + data[1]:
            return None
        return data[2:2 + data[1]], data[2 + data[1]:]

    outer = take(sig, 0x30)
    if outer is None or outer[1]:
        return None
    body, values = outer[0], []
    for _ in range(2):
        item = take(body, 0x02)
        if item is None:
            return None
        value, body = item
        if not value or value[0] & 0x80 or (len(value) > 1 and value[0] == 0 and not value[1] & 0x80):
            return None
        values.append(int.from_bytes(value, "big"))
    if body or max(values) >= 2**(8 * C.size):
        return None
    return values


def wycheproof_file(directories, name):
    for directory in directories:
        if os.path.exists(os.path.join(directory, name)):
            with open(os.path.join(directory, name)) as f:
                return json.load(f)
    sys.exit("not found: " + name)


def wycheproof(directories):
    bits, size = 8 * C.size, C.size
    name = "ecdh_secp%dr1_ecpoint_test.json" % bits
    data = wycheproof_file(directories, name)
    line("# C2SP Wycheproof, %s (Apache License 2.0)" % name)
    used = left = 0
    for group in data["testGroups"]:
        for t in group["tests"]:
            public = bytes.fromhex(t["public"])
            d = int(t["private"], 16)
            if len(public) != 1 + 2 * size or public[0] != 4 or d >= 2**bits:
                left += 1
                continue
            x, y = int.from_bytes(public[1:1 + size], "big"), int.from_bytes(public[1 + size:], "big")
            if t["result"] == "invalid":
                assert not C.on_curve((x, y))
                dh(BAD_PUBLIC, d, x, y)
            else:
                dh(OK, d, x, y, int(t["shared"], 16))
            used += 1
    print("%s: %d used, %d left out" % (name, used, left), file=sys.stderr)

    for digest_bits in ([256] if bits == 256 else [384, 512]):
        name = "ecdsa_secp%dr1_sha%d_test.json" % (bits, digest_bits)
        data = wycheproof_file(directories, name)
        line("# C2SP Wycheproof, %s (Apache License 2.0)" % name)
        used = left = 0
        for group in data["testGroups"]:
            key_of_group = group.get("publicKey") or group["key"]
            u = bytes.fromhex(key_of_group["uncompressed"])
            public = (int.from_bytes(u[1:1 + size], "big"), int.from_bytes(u[1 + size:], "big"))
            for t in group["tests"]:
                values = der_integers(bytes.fromhex(t["sig"]))
                if values is None:
                    assert t["result"] != "valid"
                    left += 1
                    continue
                digest = hashlib.new("sha%d" % digest_bits, bytes.fromhex(t["msg"])).digest()
                good = C.verify(public, digest, *values)
                # "acceptable" cases may go either way; the reference decides
                assert t["result"] == "acceptable" or good == (t["result"] == "valid"), t["tcId"]
                ver(OK if good else BAD_SIGNATURE, public, digest, *values)
                used += 1
        print("%s: %d used, %d left out" % (name, used, left), file=sys.stderr)


def edges():
    line("# Hand made edge cases")
    rng = random.Random(8 * C.size)
    P, N, G, size, bits = C.P, C.N, C.G, C.size, 8 * C.size
    add, mul, negate, on_curve, sign, verify, lift_x, lift_y = (C.add, C.mul, C.negate, C.on_curve,
                                                              C.sign, C.verify, C.lift_x, C.lift_y)
    for d in (1, 2, 3, 15, 16, 17, 2**(bits // 2), 2**(bits - 1), N - 1, N - 2, N - 16, (N - 1) // 2,
              int("f0" * size, 16), int("0f" * size, 16)):
        key(OK, d, mul(d, G))
        dh(OK, d, G[0], G[1], mul(d, G)[0])
    for d in (0, N, N + 1, 2**bits - 1):
        key(BAD_PRIVATE, d)
        dh(BAD_PRIVATE, d, G[0], G[1])

    small = next(x for x in range(1, 100) if lift_x(x))  # x + p still fits
    point = lift_x(small)
    pub(OK, *point)
    pub(OK, *negate(point))
    for x, y in ((0, 0), (G[0], 0), (0, G[1]), (G[0], G[1] ^ 1), (G[0] ^ 1, G[1]), (G[1], G[0]),
                 (P, G[1]), (G[0], P), (point[0] + P, point[1]), (2**bits - 1, 2**bits - 1),
                 (G[0], (G[1] + 1) % P)):
        pub(BAD_PUBLIC, x, y)
        dh(BAD_PUBLIC, 5, x, y)
        line("VER", BAD_PUBLIC, h(x), h(y), "00" * size, h(1), h(1))
    # Range checks: each of these is rejected by the coordinate test alone, or
    # stands next to one that is (there is no point with y = 0 to give as y = p)
    zero_x = lift_x(0)
    low_y = next(point for point in map(lift_y, range(1, 100)) if point)
    assert on_curve(low_y) and low_y[1] + P < 2**bits
    for x, y in ((low_y[0], low_y[1] + P), (P, zero_x[1]), (P, low_y[1]), (low_y[0], P), (P, P)):
        pub(BAD_PUBLIC, x, y)
        dh(BAD_PUBLIC, 5, x, y)
        line("VER", BAD_PUBLIC, h(x), h(y), "00" * size, h(1), h(1))
    pub(OK, *low_y)
    if zero_x:
        pub(OK, *zero_x)
        dh(OK, 7, *zero_x, mul(7, zero_x)[0])

    d = rng.randrange(1, N)
    public = mul(d, G)
    digest = hashlib.sha512(b"edge").digest()[:size]
    z = int.from_bytes(digest, "big")
    r, s = sign(d, z, rng.randrange(1, N))
    ver(OK, public, digest, r, s)
    ver(OK, public, digest, r, N - s)
    ver(OK, public, digest + b"ignored", r, s)  # only the leftmost bytes count
    ver(BAD_SIGNATURE, public, digest[:size - 1], r, s)
    for bad_r, bad_s in ((0, s), (r, 0), (0, 0), (N, s), (r, N), (r + N if r + N < 2**bits else N + 1, s),
                         (2**bits - 1, s), (r, 2**bits - 1), (s, r), (r ^ 1, s), (r, s ^ 1)):
        ver(BAD_SIGNATURE, public, digest, bad_r, bad_s)
    ver(BAD_SIGNATURE, negate(public), digest, r, s)

    # short and empty hashes are padded on the left
    for short in (b"", b"\x01", digest[:20]):
        rr, ss = sign(d, int.from_bytes(short, "big"), rng.randrange(1, N))
        ver(OK, public, short, rr, ss)

    # u1 G + u2 Q = infinity: z + r d = 0
    r2 = rng.randrange(1, N)
    ver(BAD_SIGNATURE, public, h_bytes((-r2 * d) % N), r2, rng.randrange(1, N))

    # Q = G and Q = -G: the sum meets equal and opposite points
    for q, sk in ((G, 1), (negate(G), N - 1)):
        for k in (1, 2, 3, 17):
            rr, ss = sign(sk, z, k)
            ver(OK, q, digest, rr, ss)
        rr = mul(rng.randrange(1, N), G)[0] % N
        ver(BAD_SIGNATURE, q, h_bytes((-rr * sk) % N), rr, 1)
    # u1 = u2 with Q = G: z = r
    k = rng.randrange(1, N)
    rr = mul(k, G)[0] % N
    ss = pow(k, -1, N) * (rr + rr) % N
    ver(OK, G, h_bytes(rr), rr, ss)

    # x(R) >= n, so r = x(R) - n: choose R, then the public key that fits
    found = 0
    x = N
    while found < 3:
        point = lift_x(x)
        if point:
            rr, ss = x - N, rng.randrange(1, N)
            if rr:
                q = mul(pow(rr, -1, N), add(mul(ss, point), mul((-z) % N, G)))
                assert verify(q, digest, rr, ss)
                ver(OK, q, digest, rr, ss)
                ver(BAD_SIGNATURE, q, digest, rr + 1, ss)
                ver(BAD_SIGNATURE, q, digest, rr + N, ss)  # r = x(R), not reduced
                found += 1
        x += 1


def h_bytes(value):
    return value.to_bytes(32, "big")

    # s + n must be refused although it has the same inverse: take a small s
    k, ss = rng.randrange(1, N), 3
    rr = mul(k, G)[0] % N
    q = mul((ss * k - z) * pow(rr, -1, N) % N, G)
    assert verify(q, digest, rr, ss)
    ver(OK, q, digest, rr, ss)
    ver(BAD_SIGNATURE, q, digest, rr, ss + N)

    # x(R) equal to r + n - p, and to r + n - 2^bits: the second candidate r + n
    # must not be compared when it is not below p
    for modulus in (P, 2**bits):
        t = next(t for t in range(1, 1000) if lift_x(t))
        rr = t + modulus - N
        assert 0 < rr < N and rr + N >= P
        point = lift_x(t)
        ss = rng.randrange(1, N)
        q = mul(pow(rr, -1, N), add(mul(ss, point), mul((-z) % N, G)))
        assert not verify(q, digest, rr, ss)
        ver(BAD_SIGNATURE, q, digest, rr, ss)


def h_bytes(value):
    return value.to_bytes(C.size, "big")


def main():
    global C
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    C = CURVES[sys.argv[1]]
    assert C.on_curve(C.G) and C.mul(C.N, C.G) is None
    print("CURVE", C.name)
    cavp(sys.argv[2])
    rfc(sys.argv[3])
    wycheproof(sys.argv[4:])
    edges()


if __name__ == "__main__":
    main()
