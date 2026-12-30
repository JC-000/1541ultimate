#!/usr/bin/env python3
"""Tests of gen_roots.py: the committed table, determinism, staleness and refused input. Standard library only."""
import base64
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GEN = os.path.join(HERE, "gen_roots.py")
PEM = os.path.join(HERE, "..", "..", "u64ctrl", "ca", "cacert.pem")
TABLE = os.path.join(HERE, "root_bundle.c")
BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", re.S)


def run(*args):
    return subprocess.run([sys.executable, "-B", GEN] + list(args), capture_output=True)


def read(path):
    with open(path, "rb") as f:
        return f.read()


class GenRoots(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.blocks = BLOCK.findall(read(PEM))

    def tearDown(self):
        self.dir.cleanup()

    def pem(self, data):
        path = os.path.join(self.dir.name, "in.pem")
        with open(path, "wb") as f:
            f.write(data)
        return path

    def table(self, path):
        r = run(path)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        return r.stdout

    def test_committed_table_is_current(self):
        self.assertEqual(self.table(PEM), read(TABLE))
        r = run("--check", PEM, TABLE)
        self.assertEqual(r.returncode, 0, r.stderr.decode())

    def test_same_input_same_bytes(self):
        self.assertEqual(self.table(PEM), self.table(PEM))

    def test_order_of_the_input_does_not_matter(self):
        self.assertEqual(self.table(PEM), self.table(self.pem(b"".join(reversed(self.blocks)))))

    def test_stale_table_is_refused(self):
        for data in (b"".join(self.blocks[1:]), b"".join(self.blocks) + b"\n"):
            r = run("--check", self.pem(data), TABLE)
            self.assertEqual(r.returncode, 1 if len(BLOCK.findall(data)) != len(self.blocks) else 0, r.stderr.decode())
        edited = os.path.join(self.dir.name, "t.c")
        with open(edited, "wb") as f:
            f.write(read(TABLE).replace(b"0x30,", b"0x31,", 1))
        self.assertEqual(run("--check", PEM, edited).returncode, 1)
        self.assertEqual(run("--check", PEM, os.path.join(self.dir.name, "none.c")).returncode, 1)

    def test_bad_input_is_refused(self):
        der = base64.b64decode(b"".join(self.blocks[0].split(b"\n")[1:-2]))

        def as_pem(d):
            return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(d) + b"-----END CERTIFICATE-----\n"

        cases = {
            "empty": b"",
            "truncated": as_pem(der[:-1]),
            "trailing bytes": as_pem(der + b"\x00"),
            "not a certificate": as_pem(b"\x30\x03\x02\x01\x00"),
            "indefinite length": as_pem(b"\x30\x80" + der[4:]),
            "twice the same root": self.blocks[0] + self.blocks[0],
            "a key among the roots": self.blocks[0] + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            "a block without its end": self.blocks[0] + b"-----BEGIN CERTIFICATE-----\nAAAA\n",
            "an indented block": self.blocks[0] + b"".join(b"  " + l + b"\n" for l in self.blocks[1].split(b"\n")),
            "misspelled dashes": self.blocks[0] + self.blocks[1].replace(b"-----", b"----"),
        }
        for name, data in cases.items():
            r = run(self.pem(data))
            self.assertEqual((r.returncode, r.stdout), (1, b""), name)
            self.assertNotIn(b"Traceback", r.stderr, name)

    def test_an_entry_that_is_no_ca_is_refused(self):
        # A root that says it is a CA with a key usage, edited without changing a length
        ders = [base64.b64decode(b"".join(b.split(b"\n")[1:-2])) for b in self.blocks]
        is_ca, usage = b"\x30\x03\x01\x01\xff", b"\x06\x03\x55\x1d\x0f"
        der = next(d for d in ders if d.count(is_ca) == 1 and usage in d and d[d.index(usage) + 5] == 0x01)
        at = der.index(b"\x03\x02", der.index(usage)) + 2
        edits = {
            "CA:FALSE": der.replace(is_ca, b"\x30\x03\x01\x01\x00"),
            "no basicConstraints": der.replace(b"\x55\x1d\x13", b"\x55\x1d\x63"),
            "no keyCertSign": der[:at] + b"\x07\x80" + der[at + 2:],
        }
        for name, edited in edits.items():
            pem = self.pem(b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(edited) + b"-----END CERTIFICATE-----\n")
            for args in ((pem,), ("--check", pem, TABLE)):
                r = run(*args)
                self.assertEqual((r.returncode, r.stdout), (1, b""), name)
                self.assertIn(b"is no CA", r.stderr, name)

    def test_size_report(self):
        out = run("--size", PEM).stdout.decode()
        ders = [base64.b64decode(b"".join(b.split(b"\n")[1:-2])) for b in self.blocks]
        self.assertIn("%d roots" % len(ders), out)
        self.assertIn("DER %d bytes" % sum(map(len, ders)), out)


if __name__ == "__main__":
    unittest.main()
