#!/usr/bin/env python3
"""The trust roots of the soft-CPU TLS back ends, from the list the WiFi module builds its bundle from.

    gen_roots.py <cacert.pem>                    the C table on stdout
    gen_roots.py --check <cacert.pem> <table.c>  exit 1 when the committed table is not what the PEM gives
    gen_roots.py --size <cacert.pem>             what the table costs in flash

Standard library only; the few DER fields needed (subject name, subject key identifier) are read here. The output
depends on the set of certificates alone: not on their order, the comments, the date or the machine."""
import base64
import binascii
import re
import hashlib
import sys

ENTRY_BYTES = 16  # sizeof(root_entry_t), root_table.h
SKID_OID = b"\x55\x1d\x0e"
BASIC_CONSTRAINTS_OID = bytes((0x55, 0x1D, 0x13))
KEY_USAGE_OID = bytes((0x55, 0x1D, 0x0F))


class Bad(Exception):
    pass


def tlv(d, pos, end, tag=None):
    """(tag, start of the value, end of the value) of the DER element at pos, which must end by end."""
    if pos + 2 > end:
        raise Bad("truncated element")
    found, n, val = d[pos], d[pos + 1], pos + 2
    if found & 0x1F == 0x1F:
        raise Bad("long tag")
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 3 or val + k > end:
            raise Bad("bad length")
        n = int.from_bytes(d[val:val + k], "big")
        val += k
    if val + n > end:
        raise Bad("element longer than what holds it")
    if tag is not None and found != tag:
        raise Bad("tag %02x where %02x belongs" % (found, tag))
    return found, val, val + n


def fields(der):
    """(subject offset, subject length with its header, key id offset, key id length) of a certificate."""
    _, pos, end = tlv(der, 0, len(der), 0x30)
    if end != len(der):
        raise Bad("bytes after the certificate")
    _, pos, tbs_end = tlv(der, pos, end, 0x30)
    if der[pos] == 0xA0:
        pos = tlv(der, pos, tbs_end)[2]
    for tag in (0x02, 0x30, 0x30, 0x30):  # serial, signature algorithm, issuer, validity
        pos = tlv(der, pos, tbs_end, tag)[2]
    subject = pos
    pos = tlv(der, pos, tbs_end, 0x30)[2]
    subject_len = pos - subject
    pos = tlv(der, pos, tbs_end, 0x30)[2]  # public key
    skid, skid_len = 0, 0
    while pos < tbs_end:
        tag, val, next_pos = tlv(der, pos, tbs_end)
        pos = next_pos
        if tag != 0xA3:  # issuerUniqueID, subjectUniqueID
            continue
        _, ext, exts_end = tlv(der, val, next_pos, 0x30)
        while ext < exts_end:
            _, item, ext = tlv(der, ext, exts_end, 0x30)
            _, oid, item = tlv(der, item, ext, 0x06)
            is_skid = der[oid:item] == SKID_OID
            tag, v, v_end = tlv(der, item, ext)
            if tag == 0x01:  # critical
                tag, v, v_end = tlv(der, v_end, ext)
            if tag != 0x04:
                raise Bad("extension without a value")
            if is_skid:
                _, skid, k_end = tlv(der, v, v_end, 0x04)
                skid_len = k_end - skid
                if not 0 < skid_len < 256:
                    raise Bad("key identifier length %d" % skid_len)
    return subject, subject_len, skid, skid_len


def not_a_ca(der):
    """Why a certificate is no CA, or None. An X.509 v1 root has no extensions to say it, and is taken."""
    _, pos, end = tlv(der, 0, len(der), 0x30)
    _, pos, tbs_end = tlv(der, pos, end, 0x30)
    if der[pos] != 0xA0:
        return None
    _, v, v_end = tlv(der, pos, tbs_end)
    _, v, v_end = tlv(der, v, v_end, 0x02)
    if der[v:v_end] != b"\x02":
        return None
    ca = False
    while pos < tbs_end:
        tag, val, pos = tlv(der, pos, tbs_end)
        if tag != 0xA3:
            continue
        _, ext, exts_end = tlv(der, val, pos, 0x30)
        while ext < exts_end:
            _, item, ext = tlv(der, ext, exts_end, 0x30)
            _, oid, item = tlv(der, item, ext, 0x06)
            name = der[oid:item]
            tag, v, v_end = tlv(der, item, ext)
            if tag == 0x01:
                tag, v, v_end = tlv(der, v_end, ext)
            if name == BASIC_CONSTRAINTS_OID:
                _, v, v_end = tlv(der, v, v_end, 0x30)
                if v < v_end:
                    tag, flag, flag_end = tlv(der, v, v_end)
                    ca = tag == 0x01 and der[flag:flag_end] != b"\x00"
            elif name == KEY_USAGE_OID:
                _, v, v_end = tlv(der, v, v_end, 0x03)
                if v_end - v < 2 or not der[v + 1] & 0x04:
                    return "key usage without keyCertSign"
    return None if ca else "basicConstraints does not say CA"


def certificates(text):
    """The DER certificates of a PEM file that holds nothing else but comments."""
    ders, body = [], None
    for number, line in enumerate(text.split(b"\n"), 1):
        line = line.rstrip(b"\r")
        if line.startswith(b"-----"):
            if line == b"-----BEGIN CERTIFICATE-----" and body is None:
                body = []
            elif line == b"-----END CERTIFICATE-----" and body is not None:
                try:
                    ders.append(base64.b64decode(b"".join(body), validate=True))
                except binascii.Error as e:
                    raise Bad("line %d: %s" % (number, e))
                body = None
            else:
                raise Bad("line %d: unexpected %r" % (number, line))
        elif body is not None:
            body.append(line)
    if body is not None:
        raise Bad("the last block has no end")
    # A block whose first line is indented, quoted or misspelled would otherwise pass as a comment
    marked = text.count(b"BEGIN CERTIFICATE")
    if marked != len(ders):
        raise Bad("%d lines say BEGIN CERTIFICATE, %d certificates were read" % (marked, len(ders)))
    if not ders:
        raise Bad("no certificate")
    if len(set(ders)) != len(ders):
        raise Bad("the same certificate twice")
    return ders


def roots(pem_path):
    """(der, fields) sorted by subject name, roots that share one by their bytes: the order lookups rely on."""
    with open(pem_path, "rb") as f:
        ders = certificates(f.read())
    out = [(der, fields(der)) for der in ders]
    for der, _ in out:
        if len(der) > 0xFFFF:
            raise Bad("certificate over 65535 bytes")
        why = not_a_ca(der)
        if why:
            raise Bad("certificate %s is no CA: %s" % (hashlib.sha256(der).hexdigest()[:16], why))
    out.sort(key=lambda r: (r[0][r[1][0]:r[1][0] + r[1][1]], r[0]))
    return out


def table(rs):
    o = ["/* Generated by gen_roots.py from software/u64ctrl/ca/cacert.pem. Do not edit: see root_table.h. */",
         '#include "root_table.h"',
         "",
         "static const uint8_t bundle_der[] = {"]
    blob = b"".join(der for der, _ in rs)
    for i in range(0, len(blob), 16):
        o.append("    " + " ".join("0x%02x," % b for b in blob[i:i + 16]))
    o += ["};", "", "// der, der_len, subject, subject_len, skid, skid_len", "static const root_entry_t bundle_entries[] = {"]
    at = 0
    for der, (subject, subject_len, skid, skid_len) in rs:
        o.append("    { %d, %d, %d, %d, %d, %d }," % (at, len(der), subject, subject_len, skid, skid_len))
        at += len(der)
    o += ["};", "", "const root_table_t root_table_bundle = { bundle_der, bundle_entries, %d };" % len(rs), ""]
    return "\n".join(o).encode("ascii")


def main(argv):
    mode = argv.pop(0) if argv and argv[0] in ("--check", "--size") else None
    if len(argv) != (2 if mode == "--check" else 1):
        sys.stderr.write(__doc__ + "\n")
        return 2
    rs = roots(argv[0])
    if mode == "--size":
        der = sum(len(d) for d, _ in rs)
        entries = len(rs) * ENTRY_BYTES
        print("%d roots, DER %d bytes (largest %d), index %d bytes, %d bytes of flash"
              % (len(rs), der, max(len(d) for d, _ in rs), entries, der + entries + 12))
    elif mode == "--check":
        try:
            with open(argv[1], "rb") as f:
                committed = f.read()
        except OSError:
            committed = None
        if committed != table(rs):
            sys.stderr.write("%s is not what %s gives: run gen_roots.py again\n" % (argv[1], argv[0]))
            return 1
    else:
        sys.stdout.buffer.write(table(rs))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Bad, OSError) as e:
        sys.stderr.write("gen_roots: %s\n" % e)
        sys.exit(1)
