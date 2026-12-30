#!/usr/bin/env python3
"""Runs depth_rv32.c under QEMU, one connection per case, and carries its bytes to a server of the host tests.

usage: depth.py <elf> <result directory> <certificate directory>
"""
import os
import select
import socket
import struct
import subprocess
import sys

KEY_UPDATE, BUNDLE, REFUSED = 1, 2, 0x100
TIMEOUT = 120

# name, trust anchor, chain and key, flags, server: 1.3 group and suites, or the options of tls12_server
CASES = [
    ("1.3 P-256 chain", "p256-root", "p256", 0, ("any",)),
    ("1.3 X25519 server", "p256-root", "p256", KEY_UPDATE, ("x25519",)),
    ("1.3 P-384, a retry", "p384-root", "p384", 0, ("p384",)),
    ("1.3 AES-256, RSA chain", "rsa-root", "rsa", KEY_UPDATE, ("any", "TLS13-AES256-GCM-SHA384")),
    ("1.3 RSA-4096 chain", "rsa4096-root", "rsa4096", 0, ("any",)),
    ("1.3 bad cross certificate", "xnew-root", ("x-badcross", "x-leaf"), 0, ("any",)),
    ("1.2 X25519, AES-128", "p256-root", "p256", 0, ["groups=X25519", "cipher=ECDHE-ECDSA-AES128-GCM-SHA256"]),
    ("1.2 P-384, AES-256", "p384-root", "p384", 0, ["groups=P-384", "cipher=ECDHE-ECDSA-AES256-GCM-SHA384"]),
    ("1.2 P-256, ChaCha20", "p256-root", "p256", 0, ["groups=P-256"]),
    ("1.2 RSA chain", "rsa-root", "rsa", 0, ["groups=X25519"]),
    ("1.2 RSA-4096 chain", "rsa4096-root", "rsa4096", 0, ["groups=X25519"]),
    ("1.2 bad cross certificate", "xnew-root", ("x-badcross", "x-leaf"), 0, ["groups=X25519"]),
    ("1.2 four HelloRequests", "p256-root", "p256", 0, ["reneg=4"]),
    ("1.2 five HelloRequests", "p256-root", "p256", REFUSED, ["reneg=5"]),
    # The chain check of the client: the list cut to the path, roots picked from a
    # table, the path lengths under a renewed key
    ("1.3 BUNDLE, P-256 chain", "p256-root", "p256", BUNDLE, ("any",)),
    ("1.3 BUNDLE, RSA-4096 chain", "rsa4096-root", "rsa4096", BUNDLE, ("any",)),
    ("1.3 BUNDLE, a renewed key", "renew-root", "renew", BUNDLE, ("any",)),
    ("1.2 BUNDLE, a renewed key", "renew-root", "renew", BUNDLE, ["groups=X25519"]),
    ("1.2 BUNDLE, cross certificate", "xnew-root", ("x-badcross", "x-leaf"), BUNDLE, ["groups=X25519"]),
]


def run(elf, results, certs, case):
    name, root, chain, flags, server = case
    chain, leaf = chain if isinstance(chain, tuple) else (chain, chain + "-leaf")
    files = [f"{certs}/{chain}-chain.pem", f"{certs}/{leaf}.key"]
    if isinstance(server, list):
        command = [f"{results}/tls12_server", *files, *server]
    else:
        command = [f"{results}/test_server", *files, *server]
    with open(f"{certs}/{root}.der", "rb") as f:
        anchor = f.read()
    ours, theirs = socket.socketpair()
    peer = subprocess.Popen(command, stdin=theirs, stderr=subprocess.DEVNULL,
                            env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
    theirs.close()
    guest = subprocess.Popen(["qemu-system-riscv32", "-M", "virt", "-bios", "none", "-display", "none",
                              "-monitor", "none", "-serial", "stdio", "-kernel", elf],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    print(name)
    try:
        guest.stdin.write(struct.pack(">HH", flags, len(anchor)) + anchor)
        buffer = b""
        watched = [guest.stdout, ours]
        while True:
            ready = select.select(watched, [], [], TIMEOUT)[0]
            if not ready:
                print("  no byte for %d s" % TIMEOUT)
                return False
            if ours in ready:
                try:
                    data = ours.recv(65536)
                except ConnectionError:
                    data = b""
                if data:
                    guest.stdin.write(data)
                else:
                    watched.remove(ours)
            if guest.stdout in ready:
                data = os.read(guest.stdout.fileno(), 65536)
                if not data:
                    break
                buffer += data
                while len(buffer) >= 3 and len(buffer) >= 3 + int.from_bytes(buffer[1:3], "big"):
                    size = int.from_bytes(buffer[1:3], "big")
                    kind, body, buffer = buffer[:1], buffer[3:3 + size], buffer[3 + size:]
                    if kind == b"L":
                        sys.stdout.write(body.decode())
                    else:
                        try:
                            ours.sendall(body)
                        except (BrokenPipeError, ConnectionError):
                            pass  # the server has ended
        status = guest.wait(TIMEOUT)
        if status:
            print("  the image ended with status %d" % status)
        return status == 0
    finally:
        for process in (guest, peer):
            if process.poll() is None:
                process.kill()
            process.wait()
        ours.close()


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    failed = [case[0] for case in CASES if not run(*sys.argv[1:], case)]
    print("rv32 depth: %d connections, %d failures%s" % (len(CASES), len(failed), ": " + ", ".join(failed) if failed else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
