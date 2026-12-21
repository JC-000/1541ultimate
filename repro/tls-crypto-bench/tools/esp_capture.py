#!/usr/bin/env python3
"""Capture one complete result of the ESP-IDF port from its console UART.

    tools/esp_capture.py PORT OUTFILE [--baud 115200] [--timeout 300]

Opens the port (many USB-UART boards reset when it is opened, which starts a
run), sends a key press to start another run, keeps the first complete run
(from "# tls-crypto-bench" to "# result:") and writes it to OUTFILE in the
text format that tools/compare.py reads. Needs pyserial.
"""
import argparse
import sys
import time

import serial


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port")
    ap.add_argument("out")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args()
    ser = serial.Serial(a.port, a.baud, timeout=0.5, dsrdtr=False, rtscts=False)
    ser.dtr = False
    ser.rts = False
    time.sleep(0.3)
    ser.write(b"r")  # waits in the UART driver if a run is in progress
    lines, take, deadline = [], False, time.time() + a.timeout
    buf = b""
    while time.time() < deadline:
        buf += ser.read(4096)
        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            line = raw.decode("ascii", "replace").rstrip("\r")
            if line.startswith("# tls-crypto-bench"):
                take, lines = True, []
            if take:
                lines.append(line)
                if line.startswith("# result:"):
                    open(a.out, "w").write("\n".join(lines) + "\n")
                    print("\n".join(l for l in lines if l.startswith("op=") or l.startswith("# result")))
                    return 0 if line.endswith("ok") else 1
    sys.stderr.write("timeout: no complete run seen\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
