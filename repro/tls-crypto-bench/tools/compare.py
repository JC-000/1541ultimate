#!/usr/bin/env python3
"""Merge result files of the benchmark kit into a markdown table and estimate
the crypto cost of a TLS 1.3 client handshake.

    tools/compare.py host-small.txt rv32-small.txt rv32-default.json
    tools/compare.py --cpi 7.4 --mhz 100 rv32-small.txt
    tools/compare.py --chain p384,p384,p256 --kex x25519 --cpi 2.1 --mhz 100 rv32-default.txt
    tools/compare.py --chain mldsa65,mldsa65,mldsa65 --kex x25519mlkem768 results/*.txt

Input: the text format (`op=... min=... median=...`) or the --json format.
Python standard library only.

Conversion to seconds (per input file, by its unit):
    ns      seconds = value / 1e9
    cycles  seconds = value / (mhz * 1e6)               needs --mhz
    instr   seconds = value * cpi / (mhz * 1e6)         needs --cpi and --mhz
Without --cpi/--mhz the table shows the raw values in the file's unit.

Handshake model (nothing else is counted): a client verifies one signature per
chain element and does one key exchange. --chain lists the algorithm of each
signature verify in order, for example p384,p384,p256 = intermediate signed by
root, leaf signed by intermediate, CertificateVerify signed by the leaf key.
The root certificate's own signature is not verified. Key exchange:
    x25519          x25519_keygen + x25519
    p256            ecdh_p256_keygen + ecdh_p256
    mlkem768        mlkem768_keygen + mlkem768_decaps
    x25519mlkem768  both of the above (hybrid)
Not counted: hashing of the transcript, HKDF, record protection, certificate
parsing, the network, memory allocation. The estimate is a sum of medians.
"""
import argparse
import json
import os
import re
import sys

SIG = {"p256": "ecdsa_verify_p256", "p384": "ecdsa_verify_p384", "rsa3072": "rsa3072_verify",
       "mldsa65": "mldsa65_verify", "mldsa87": "mldsa87_verify"}
KEX = {"x25519": ["x25519_keygen", "x25519"],
       "p256": ["ecdh_p256_keygen", "ecdh_p256"],
       "mlkem768": ["mlkem768_keygen", "mlkem768_decaps"],
       "x25519mlkem768": ["x25519_keygen", "x25519", "mlkem768_keygen", "mlkem768_decaps"]}


def parse(path):
    text = open(path).read()
    res = {"path": path, "header": {}, "ops": {}}
    if text.lstrip().startswith("{"):
        d = json.loads(text)
        res["header"] = {k: str(v) for k, v in d["header"].items()}
        for o in d["ops"]:
            res["ops"][o["op"]] = o
    else:
        for line in text.splitlines():
            if line.startswith("# ") and ": " in line:
                k, v = line[2:].split(": ", 1)
                res["header"][k] = v
            elif line.startswith("op="):
                f = dict(p.split("=", 1) for p in line.split())
                o = {"op": f["op"], "unit": f["unit"], "check": f["check"]}
                for k in ("n", "min", "median", "max"):
                    o[k] = int(f[k])
                res["ops"][f["op"]] = o
    h = res["header"]
    res["label"] = "%s/%s" % (h.get("port", "?"), h.get("config", "?"))
    res["unit"] = h.get("unit", "?")
    return res


# Header keys that must match for two columns to be comparable.
COMPARE_KEYS = [("mem", "C library memcpy/memset (rv32im)"), ("mbedtls", "Mbed TLS version or source"),
                ("mbedtls_ecp", "Mbed TLS ECP configuration"), ("config", "kit configuration"),
                ("unit", "unit"), ("kit", "kit commit")]


def mismatch_warnings(labels, results):
    """One line per header key whose value is not the same in all files."""
    out = []
    for key, what in COMPARE_KEYS:
        vals = [r["header"].get(key, "(absent)") for r in results]
        if len(set(vals)) > 1:
            out.append("%s (%s) differs: %s" % (what, key, "; ".join("%s=%s" % (l, v) for l, v in zip(labels, vals))))
    return out


def seconds(value, unit, cpi, mhz):
    if unit == "ns":
        return value / 1e9
    if unit == "cycles" and mhz:
        return value / (mhz * 1e6)
    if unit == "instr" and mhz and cpi:
        return value * cpi / (mhz * 1e6)
    return None


def fmt(value, unit, cpi, mhz):
    s = seconds(value, unit, cpi, mhz)
    if cpi or mhz:
        if s is None:
            return "n/a"
        return "%.3f s" % s if s >= 1 else "%.2f ms" % (s * 1e3) if s >= 1e-3 else "%.1f us" % (s * 1e6)
    return "{:,}".format(value)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--cpi", type=float, help="cycles per instruction, for instr results")
    ap.add_argument("--mhz", type=float, help="clock in MHz, for instr and cycles results")
    ap.add_argument("--chain", help="signature verifies of a handshake, e.g. p384,p384,p256")
    ap.add_argument("--kex", default="x25519", choices=sorted(KEX))
    a = ap.parse_args()

    results = [parse(f) for f in a.files]
    names = []
    for r in results:
        for n in r["ops"]:
            if n not in names:
                names.append(n)
    labels = []
    for r in results:
        lab = r["label"]
        if lab in labels:
            lab = "%s (%s)" % (lab, os.path.basename(r["path"]))
        labels.append(lab)

    warnings = mismatch_warnings(labels, results)
    for w in warnings:
        sys.stderr.write("WARNING: columns are not directly comparable: %s\n" % w)

    conv = a.cpi or a.mhz
    print("Median per operation%s. Unit per column: %s.\n" % (
        " converted to time (cpi=%s, mhz=%s)" % (a.cpi, a.mhz) if conv else ", raw",
        ", ".join("%s=%s" % (l, r["unit"]) for l, r in zip(labels, results))))
    for w in warnings:
        print("> **WARNING, not directly comparable:** %s\n" % w)
    print("| operation | " + " | ".join(labels) + " |")
    print("|---|" + "---:|" * len(labels))
    bad = 0
    for n in names:
        cells = []
        for r in results:
            o = r["ops"].get(n)
            if o is None:
                cells.append("-")
                continue
            c = fmt(o["median"], o["unit"], a.cpi, a.mhz)
            if o["check"] != "ok":
                c += " CHECK FAIL"
                bad += 1
            cells.append(c)
        print("| %s | %s |" % (n, " | ".join(cells)))

    if a.chain:
        chain = [c.strip() for c in a.chain.split(",")]
        for c in chain:
            if c not in SIG:
                sys.exit("unknown signature algorithm %r (choose from %s)" % (c, ", ".join(sorted(SIG))))
        need = [SIG[c] for c in chain] + KEX[a.kex]
        print("\nHandshake crypto estimate: verifies %s, key exchange %s (%s). Sum of medians; nothing else is counted.\n" % (
            "+".join(chain), a.kex, " + ".join(KEX[a.kex])))
        print("| file | total |")
        print("|---|---:|")
        for lab, r in zip(labels, results):
            if any(n not in r["ops"] for n in need):
                print("| %s | missing: %s |" % (lab, ", ".join(n for n in need if n not in r["ops"])))
                continue
            tot = sum(r["ops"][n]["median"] for n in need)
            failed = [n for n in need if r["ops"][n]["check"] != "ok"]
            mark = " CHECK FAIL (%s)" % ", ".join(failed) if failed else ""
            bad += len(failed)
            print("| %s | %s |" % (lab, fmt(tot, r["unit"], a.cpi, a.mhz) + ("" if conv or r["unit"] == "ns" else " " + r["unit"]) + mark))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
