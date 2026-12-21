#!/usr/bin/env python3
"""Generate core/vectors.h, the fixed test vectors of the benchmark kit.

The output is committed, so building the kit needs neither this script nor a
network connection. The script exists so every vector can be traced and
reproduced. Run it from anywhere:

    python3 tools/gen_vectors.py            # rewrites core/vectors.h

Sources (all pinned by commit, downloaded to a cache directory and checked
against the sha256 values below):

  NIST ACVP-Server   ML-KEM keyGen / encapDecap (FIPS 203), ML-DSA sigVer
                     (FIPS 204): the first suitable test case of the
                     ML-KEM-768, ML-DSA-65 and ML-DSA-87 groups.
  C2SP/wycheproof    ECDSA P-256/SHA-256, ECDSA P-384/SHA-384, ECDH P-256
                     (ecpoint format), X25519, RSA-3072 PKCS#1 v1.5 SHA-256
                     signature verify: the first test case with result
                     "valid" (RSA: with e = 65537).
  Generated here     SHA-256, SHA-384, AES-128-GCM, ChaCha20-Poly1305 over a
                     deterministic byte pattern, SHAKE256, Keccak-f[1600] and
                     the X25519 key generation vector. Expected values come
                     from Python's hashlib and the `cryptography` package
                     (OpenSSL), not from the code under test. Keccak-f[1600]
                     of the zero state is cross-checked against the published
                     first lane F1258F7940E1DDE7.

Only the Python standard library is needed, plus the `cryptography` package
for AES-GCM, ChaCha20-Poly1305 and X25519.
"""
import hashlib
import json
import os
import sys
import urllib.request

ACVP = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
WYCH = "cb2308fa39a7451e03405ef4796d62dc9924d82d"

FILES = {
    "mlkem_keygen": ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json" % ACVP, "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713"),
    "mlkem_encdec": ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json" % ACVP, "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055"),
    "mldsa_sigver": ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json" % ACVP, "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"),
    "ecdsa256": ("https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/ecdsa_secp256r1_sha256_test.json" % WYCH, "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332"),
    "ecdsa384": ("https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/ecdsa_secp384r1_sha384_test.json" % WYCH, "8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc"),
    "ecdh256": ("https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/ecdh_secp256r1_ecpoint_test.json" % WYCH, "648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886"),
    "x25519": ("https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/x25519_test.json" % WYCH, "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d"),
    "rsa3072": ("https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/rsa_signature_3072_sha256_test.json" % WYCH, "0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43"),
}


def fetch(cache, name):
    url = FILES[name][0]
    path = os.path.join(cache, name + ".json")
    if not os.path.exists(path):
        with urllib.request.urlopen(url) as r, open(path, "wb") as f:
            f.write(r.read())
    data = open(path, "rb").read()
    want = FILES[name][1]
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SystemExit("%s: sha256 %s does not match the pinned %s (delete %s to download again)" % (name, got, want, path))
    return json.loads(data), hashlib.sha256(data).hexdigest(), url


def pattern(n, seed):
    """Deterministic input bytes, mirrored by bench_pattern() in the C code."""
    return bytes((i * 251 + seed) & 0xFF for i in range(n))


# --- Keccak-f[1600] (pure Python, cross-checked against hashlib) -----------
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1


def rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def keccak_f(a):
    """a: list of 25 lanes, index x + 5*y."""
    a = list(a)
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], ROT[x][y])
        a = [b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
             for y in range(5) for x in range(5)]
        a[0] ^= RC[rnd]
    return a


def shake256_py(msg, outlen):
    rate = 136
    st = [0] * 25
    buf = bytearray(msg) + b"\x1f"
    while len(buf) % rate:
        buf += b"\x00"
    buf[-1] ^= 0x80
    for off in range(0, len(buf), rate):
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(buf[off + 8 * i:off + 8 * i + 8], "little")
        st = keccak_f(st)
    out = b""
    while len(out) < outlen:
        out += b"".join(st[i].to_bytes(8, "little") for i in range(rate // 8))
        if len(out) < outlen:
            st = keccak_f(st)
    return out[:outlen]


# --- C output helpers ------------------------------------------------------
out = []


def arr(name, data, comment=None):
    if comment:
        out.append("/* %s */" % comment)
    out.append("static const uint8_t %s[%d] = {" % (name, len(data)))
    for i in range(0, len(data), 16):
        out.append("    " + ", ".join("0x%02x" % b for b in data[i:i + 16]) + ",")
    out.append("};")
    out.append("")


def h(x):
    return bytes.fromhex(x)


def first(tests, pred):
    for t in tests:
        if pred(t):
            return t
    raise SystemExit("no suitable test case")


def main():
    cache = os.environ.get("BENCH_VECTOR_CACHE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "vector-cache"))
    os.makedirs(cache, exist_ok=True)
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization

    src = []

    def get(name):
        d, digest, url = fetch(cache, name)
        src.append((name, url, digest))
        return d

    # ECDSA verify
    for tag, name, hashfn in (("P256", "ecdsa256", hashlib.sha256), ("P384", "ecdsa384", hashlib.sha384)):
        d = get(name)
        for g in d["testGroups"]:
            t = next((t for t in g["tests"] if t["result"] == "valid"), None)
            if t:
                break
        pub = h(g["publicKey"]["uncompressed"])
        msg = h(t["msg"])
        arr("V_ECDSA_%s_PUB" % tag, pub, "Wycheproof %s tcId %d: uncompressed public key" % (name, t["tcId"]))
        arr("V_ECDSA_%s_DIGEST" % tag, hashfn(msg).digest(), "%s of the Wycheproof message (msg = %s)" % (hashfn().name, t["msg"] or "empty"))
        arr("V_ECDSA_%s_SIG" % tag, h(t["sig"]), "DER signature")

    # ECDH P-256 (ecpoint format)
    d = get("ecdh256")
    t = None
    for g in d["testGroups"]:
        t = next((t for t in g["tests"] if t["result"] == "valid"), None)
        if t:
            break
    arr("V_ECDH_P256_PEER", h(t["public"]), "Wycheproof ecdh_secp256r1_ecpoint tcId %d: peer point (uncompressed)" % t["tcId"])
    priv = h(t["private"])
    priv = priv[-32:].rjust(32, b"\x00") if len(priv) >= 32 else priv.rjust(32, b"\x00")
    arr("V_ECDH_P256_PRIV", priv, "own private scalar, 32 bytes big endian")
    arr("V_ECDH_P256_SHARED", h(t["shared"]), "expected shared secret (x coordinate)")
    # key generation companion: public = priv * G, from OpenSSL
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.derive_private_key(int.from_bytes(priv, "big"), ec.SECP256R1())
    arr("V_ECDH_P256_PUB", k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint),
        "priv * G computed with OpenSSL via the cryptography package")

    # X25519
    d = get("x25519")
    t = None
    for g in d["testGroups"]:
        t = next((t for t in g["tests"] if t["result"] == "valid"), None)
        if t:
            break
    arr("V_X25519_PEER", h(t["public"]), "Wycheproof x25519 tcId %d: peer u-coordinate" % t["tcId"])
    arr("V_X25519_PRIV", h(t["private"]), "own private key")
    arr("V_X25519_SHARED", h(t["shared"]), "expected shared secret")
    kg_priv = pattern(32, 9)
    kg = X25519PrivateKey.from_private_bytes(kg_priv)
    arr("V_X25519_KG_PRIV", kg_priv, "key generation input: pattern(32, 9)")
    arr("V_X25519_KG_PUB", kg.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
        "expected public key, computed with OpenSSL via the cryptography package")

    # RSA-3072
    d = get("rsa3072")
    for g in d["testGroups"]:
        if int(g["publicKey"]["publicExponent"], 16) == 65537 and g["keySize"] == 3072:
            t = next((t for t in g["tests"] if t["result"] == "valid"), None)
            if t:
                break
    n = h(g["publicKey"]["modulus"]).lstrip(b"\x00")
    assert len(n) == 384, len(n)
    arr("V_RSA3072_N", n, "Wycheproof rsa_signature_3072_sha256 tcId %d: modulus (e = 65537)" % t["tcId"])
    arr("V_RSA3072_DIGEST", hashlib.sha256(h(t["msg"])).digest(), "sha256 of the Wycheproof message")
    arr("V_RSA3072_SIG", h(t["sig"]), "PKCS#1 v1.5 signature")

    # hashes and AEAD over generated patterns
    arr("V_SHA256_1K", hashlib.sha256(pattern(1024, 1)).digest(), "sha256(pattern(1024, 1))")
    arr("V_SHA384_1K", hashlib.sha384(pattern(1024, 2)).digest(), "sha384(pattern(1024, 2))")
    key, iv, aad, pt = pattern(16, 3), pattern(12, 4), pattern(13, 5), pattern(16384, 6)
    ct = AESGCM(key).encrypt(iv, pt, aad)
    arr("V_AESGCM_TAG", ct[-16:], "AES-128-GCM key=pattern(16,3) iv=pattern(12,4) aad=pattern(13,5) pt=pattern(16384,6): tag")
    arr("V_AESGCM_CT_SHA256", hashlib.sha256(ct[:-16]).digest(), "sha256 of the 16384 ciphertext bytes")
    key, nonce, aad, pt = pattern(32, 7), pattern(12, 8), pattern(13, 10), pattern(16384, 11)
    ct = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    arr("V_CHACHA_TAG", ct[-16:], "ChaCha20-Poly1305 key=pattern(32,7) nonce=pattern(12,8) aad=pattern(13,10) pt=pattern(16384,11): tag")
    arr("V_CHACHA_CT_SHA256", hashlib.sha256(ct[:-16]).digest(), "sha256 of the 16384 ciphertext bytes")

    # Keccak
    z = keccak_f([0] * 25)
    assert z[0] == 0xF1258F7940E1DDE7, hex(z[0])
    assert shake256_py(b"abc", 32) == hashlib.shake_256(b"abc").digest(32)
    assert shake256_py(pattern(1024, 12), 32) == hashlib.shake_256(pattern(1024, 12)).digest(32)
    arr("V_KECCAK_ZERO_OUT", b"".join(l.to_bytes(8, "little") for l in z),
        "Keccak-f[1600] of the all-zero state, 25 lanes little endian (lane 0 = F1258F7940E1DDE7)")
    arr("V_SHAKE256_1K", hashlib.shake_256(pattern(1024, 12)).digest(32), "shake256(pattern(1024, 12)), 32 bytes")

    # ML-KEM-768
    d = get("mlkem_keygen")
    g = next(g for g in d["testGroups"] if g["parameterSet"] == "ML-KEM-768")
    t = g["tests"][0]
    arr("V_MLKEM768_KG_SEED", h(t["d"]) + h(t["z"]), "ACVP ML-KEM-keyGen tcId %d (ML-KEM-768): seed d || z" % t["tcId"])
    arr("V_MLKEM768_KG_EK", h(t["ek"]), "expected encapsulation key")
    arr("V_MLKEM768_KG_DK", h(t["dk"]), "expected decapsulation key")
    d = get("mlkem_encdec")
    g = next(g for g in d["testGroups"] if g["parameterSet"] == "ML-KEM-768" and g["function"] == "encapsulation")
    t = first(g["tests"], lambda t: t.get("ek") and t.get("dk") and t.get("c") and t.get("k") and t.get("m"))
    arr("V_MLKEM768_EK", h(t["ek"]), "ACVP ML-KEM-encapDecap encapsulation tcId %d (ML-KEM-768): ek" % t["tcId"])
    arr("V_MLKEM768_M", h(t["m"]), "message m (the randomness of encapsulation)")
    arr("V_MLKEM768_CT", h(t["c"]), "expected ciphertext")
    arr("V_MLKEM768_SS", h(t["k"]), "expected shared secret")
    arr("V_MLKEM768_DK", h(t["dk"]), "decapsulation key belonging to ek (same test case)")

    # ML-DSA verify, "external mu" interface: the verifier is given the 64-byte
    # message representative mu instead of the message. ACVP has no pure
    # (external, not pre-hash) passing case with a small message for both
    # parameter sets (smallest: ML-DSA-65 1-byte message with a 217-byte
    # context, ML-DSA-87 7096 bytes), so the externalMu groups are used: the
    # input is 64 bytes for both. The kit then does not time the hashing of
    # the message into mu (SHAKE256 over tr || 0x00 || ctxlen || ctx || msg).
    d = get("mldsa_sigver")
    for ps, tag in (("ML-DSA-65", "MLDSA65"), ("ML-DSA-87", "MLDSA87")):
        g = next(g for g in d["testGroups"] if g["parameterSet"] == ps and g["signatureInterface"] == "internal" and g["externalMu"] is True)
        t = first(g["tests"], lambda t: t["testPassed"] is True)
        arr("V_%s_PK" % tag, h(t["pk"]), "ACVP ML-DSA-sigVer tgId %d tcId %d (%s, internal interface, externalMu, testPassed): public key" % (g["tgId"], t["tcId"], ps))
        assert len(h(t["mu"])) == 64
        arr("V_%s_MU" % tag, h(t["mu"]), "mu, 64 bytes (the message representative; no message or context is used)")
        arr("V_%s_SIG" % tag, h(t["signature"]), "signature")

    hdr = [
        "/* Generated by tools/gen_vectors.py. Do not edit by hand.",
        " *",
        " * Sources and sha256 of the downloaded files:",
    ]
    for name, url, digest in src:
        hdr.append(" *   %s" % url)
        hdr.append(" *     sha256 %s" % digest)
    hdr += [" */", "#ifndef BENCH_VECTORS_H", "#define BENCH_VECTORS_H", "", "#include <stdint.h>", ""]
    body = "\n".join(hdr + out)
    # Zero-length arrays are not valid C: give empty contexts one dummy byte.
    body = body.replace("[0] = {\n};", "[1] = {0};")
    body += "\n#endif\n"
    path = os.path.join(root, "core", "vectors.h")
    with open(path, "w") as f:
        f.write(body)
    print("wrote", os.path.normpath(path), len(body), "bytes")


if __name__ == "__main__":
    main()
