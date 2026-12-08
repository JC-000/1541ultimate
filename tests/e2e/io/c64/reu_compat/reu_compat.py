#!/usr/bin/env python3
"""Run the REU compatibility recorder, fetch its recording, compare two recordings.

reu_compat.tas is a plain C64 program that records how a REU behaves at 1 MHz:
cycle timing of every transfer mode and the register behaviour. The recording
format is in FORMAT.md. This script

  run vice      runs the program in VICE (x64sc, cycle exact) and saves the recording
  compare A B   prints every difference between two recordings in words
  show A        prints a summary of one recording
  selftest A    checks that compare notices deliberate changes to A

A recording saved on real hardware (press S at the end of the program, it writes
the file "REUREC" to device 8) is loaded in the same way as a file made here.

Standard library only; `run vice` needs c64-test-harness importable (PYTHONPATH, or
C64_HARNESS_SRC naming its src directory) and an assembler: REU_COMPAT_64TASS, or the
repository's tools/64tass/64tass when it runs on this machine.
"""

from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import pairwise

FORMAT_VERSION = 1
REC_ADDR = 0x3400
FINFLAG_ADDR = 0x03F1
RECPTR_ADDR = 0x03F2

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))

STANDARDS = {0: ("PAL", 63), 1: ("NTSC", 65), 2: ("old NTSC", 64)}
MODES = {0: "STASH", 1: "FETCH", 2: "SWAP", 3: "VERIFY",
         4: "STASH started by STA $FF00", 5: "STASH started by INC $FF00",
         6: "no transfer (CPU only)",
         7: "FETCH, then LDA $D012 and LDY $D012"}
CTX = {0: "screen off", 1: "normal line", 2: "bad line"}


def sprites(n: int) -> str:
    return "no sprites" if n == 0 else f"{n} sprite{'s' if n != 1 else ''}"


# ----------------------------------------------------------------------------
# recording
# ----------------------------------------------------------------------------

@dataclass
class Section:
    kind: int
    a: int
    b: int
    c: int
    d: int
    nrec: int
    recsize: int
    body: bytes
    offset: int = 0          # where the body starts in the recording


@dataclass
class Recording:
    version: int
    standard: int
    cycles_per_line: int
    sync_failed: int
    reu_banks: int           # 256 when the REU has 256 banks
    tuned_delay: int
    tuned_slots: int
    retried: int = 0         # cases taken again because the sync point of the raster had moved
    sections: list = field(default_factory=list)
    _cal: dict = field(default_factory=dict)

    @property
    def standard_name(self) -> str:
        return STANDARDS.get(self.standard, ("unknown", 0))[0]

    @property
    def reu_kb(self) -> int:
        return self.reu_banks * 64

    def find(self, kind, a=None, b=None, c=None, d=None):
        for s in self.sections:
            if s.kind == kind and all(x is None or x == y for x, y in zip((a, b, c, d), (s.a, s.b, s.c, s.d))):
                return s
        return None


def load(path: str) -> bytes:
    """A recording from a file: raw, or a PRG saved on a real machine."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] == b"REUC":
        return data
    if data[2:6] == b"REUC":
        return data[2:]
    raise SystemExit(f"{path}: not a REU compat recording (no REUC magic)")


def parse(data: bytes) -> Recording:
    if data[:4] != b"REUC":
        raise ValueError("no REUC magic")
    version, std, lcyc, syncfail, banks, banks256, delay, slots = struct.unpack_from("<8B", data, 4)
    if version != FORMAT_VERSION:
        raise ValueError(f"recording format version {version}, this script reads {FORMAT_VERSION}")
    retried = struct.unpack_from("<H", data, 12)[0]
    rec = Recording(version, std, lcyc, syncfail, 256 if banks256 else banks, delay, slots, retried)
    i = 16
    while True:
        if i + 8 > len(data):
            raise ValueError("recording ends without an end marker (truncated)")
        kind, a, b, c, d, nrec, recsize = struct.unpack_from("<5BHB", data, i)
        if kind == 0xFF:
            break
        # type 2 sections count payload bytes, not records
        size = nrec * recsize
        body = data[i + 8:i + 8 + size]
        if len(body) != size:
            raise ValueError("recording truncated inside a section")
        rec.sections.append(Section(kind, a, b, c, d, nrec, recsize, body, i + 8))
        i += 8 + size
    return rec


# ----------------------------------------------------------------------------
# timing sections
# ----------------------------------------------------------------------------

@dataclass(frozen=True)
class Pos:
    """A start position in the scan window: line 0 is the line before the target line."""
    line: int
    cycle: int      # 1-based VIC cycle of the CPU cycle that wrote the REU command


def scan_rows(s: Section) -> list:
    """[(el, ew, d0, g1, g2, g3)] of a type 1 section with the timer values unwrapped.

    The program keeps the low byte of the timer only. ew grows from one start
    position to the next by far less than 256, and the first one is below 256,
    so adding the byte differences gives the number of cycles since the timer
    was started. el, the stall, is exact below 256 cycles and at least 4.
    """
    rows, ew_abs, prev = [], 0, None
    for k in range(s.nrec):
        el, ew, *rest = struct.unpack_from(f"<{s.recsize}B", s.body, k * s.recsize)
        ew_abs = ew if prev is None else ew_abs + ((ew - prev) % 256)
        prev = ew
        rows.append((el if s.a == 7 else ((el - 4) % 256) + 4, ew_abs, *rest))
    return rows


FIRST_STALLED_WRITE = 8


def calibrate(rec: Recording) -> int:
    """The timer value `ew` of the first CPU write whose following LDA is held by the VIC.

    The VIC takes the bus in a bad line from cycle 12 (BA goes low, VIC-II article by
    Christian Bauer, 3.14.1), and the CPU stops at the first read cycle from then on. The
    control scan has `STA` write in cycle w, then `LDA abs` whose data read is its fourth
    cycle, w + 4: that read is the first one held when w + 4 = 12, so w = 8. That fixes
    cycle 8 of the target line, and every other start position follows from the timer values.
    (An earlier version took the first held write for cycle 11, which made every start cycle
    3 too high.)
    """
    if "ew1" in rec._cal:
        return rec._cal["ew1"]
    s = rec.find(1, 6, 2, 0)
    if s is None:
        raise ValueError("no bad-line control section; cannot number the start cycles")
    for el, ew, *_ in scan_rows(s):
        if el > 4:
            rec._cal["ew1"] = ew
            return ew
    raise ValueError("the bad-line control section shows no stall")


def abs_cycle(rec: Recording, ew: int) -> int:
    """0-based cycle in the window of two lines (line 1 = the target line) of a write with timer value ew."""
    return ew - calibrate(rec) + rec.cycles_per_line + FIRST_STALLED_WRITE - 1


def invalid_writes(rec: Recording, ctx: int, spr: int) -> set:
    """Timer values of start positions whose STA was itself held by the VIC.

    In the control scan of the same context, a run of consecutive held positions that starts
    right after a free one starts with the positions where the held read is in the LDA after
    the write. Once the STA's own read cycles reach the held cycles (from the sixth position
    of the run on) the write happens after the hold, not in the labelled cycle, and the hold
    is counted in el and d0. A run that starts after a jump of the timer (the positions
    before it were held too) has lost its start: all of it counts as invalid. Checked against
    VICE's own cycle counter at every STA in the control scans of both contexts.
    """
    s = rec.find(1, 6, ctx, spr)
    if s is None:
        return set()
    bad = set()
    run, run_ok, prev = [], False, None
    for el, ew, *_ in [*scan_rows(s), (4, -10)]:
        if el > 4 and run and ew == run[-1] + 1:
            run.append(ew)
            continue
        bad.update(run[5:] if run_ok else run)
        run = []
        if el > 4:
            run = [ew]
            run_ok = prev is not None and prev[0] == 4 and prev[1] + 1 == ew
        prev = (el, ew)
    return bad


def timing_records(rec: Recording, s: Section, keep_invalid: bool = False) -> dict:
    """{Pos: (el, d0, g1, g2, g3)} for a type 1 section; type 4 has g4..g6 as well.

    Positions where the STA itself was held by the VIC are left out (see invalid_writes),
    except in the control scans, where they are the stall being measured."""
    lcyc = rec.cycles_per_line
    out = {}
    bad = set() if keep_invalid or s.a == 6 else invalid_writes(rec, s.b, s.c)
    shift = 1 if s.a == 5 else 0          # INC writes 5 cycles after the read of the timer, not 4
    for el, ew, *rest in scan_rows(s):
        if ew - shift in bad:
            continue
        abs0 = abs_cycle(rec, ew)
        out[Pos(abs0 // lcyc, abs0 % lcyc + 1)] = (el, *rest)
    return out


def timing_name(s: Section) -> str:
    mode, ctx, spr, ln = s.a, s.b, s.c, s.d
    ctxname = CTX.get(ctx, f"context {ctx}")
    return f"{MODES.get(mode, f'mode {mode}')}, {sprites(spr)}, {ctxname}, length {ln}"


def line_name(line: int, ctx: int) -> str:
    target = "the bad line" if ctx == 2 else "the target line"
    if line < 0:
        return "two lines before the target line"
    if line == 0:
        return f"in the line before {target}"
    if line == 1:
        return f"in {target}"
    return "in the line after it"


def long_records(s: Section) -> dict:
    """The payload of a type 2 section. total is the exact number of cycles from the command
    write to the first read after the CPU runs again. For FETCH (mode 1) d0 is the status
    register and modal the number of bytes of the target that are wrong."""
    p = s.body
    el16, _ew, d0, modal, ln, ndev = struct.unpack_from("<H3BHH", p, 0)
    devs = [struct.unpack_from("<HB", p, 9 + 3 * k) for k in range(ndev)]
    return {"total": el16, "d0": d0, "modal": modal, "length": ln, "deviations": devs}


# ----------------------------------------------------------------------------
# register records
# ----------------------------------------------------------------------------

SNAP = ["status $DF00, first read", "status $DF00, second read", "command $DF01",
        "C64 address low $DF02", "C64 address high $DF03", "REU address low $DF04",
        "REU address middle $DF05", "REU bank $DF06", "length low $DF07",
        "length high $DF08", "interrupt mask $DF09", "address control $DF0A"]
MX = ["STASH", "STASH, autoload", "FETCH", "FETCH, autoload", "VERIFY, equal",
      "VERIFY, equal, autoload", "VERIFY, mismatch at byte 2", "VERIFY, mismatch at byte 2, autoload",
      "SWAP", "SWAP, autoload", "STASH, length 1", "VERIFY, equal, length 1",
      "VERIFY, mismatch at byte 0 (the first)", "VERIFY, mismatch at byte 0, autoload",
      "VERIFY, mismatch at byte 4 (the last of 5)", "VERIFY, mismatch at byte 4, autoload",
      "VERIFY, length 1, mismatch at byte 0", "VERIFY, length 1, mismatch at byte 0, autoload"]
IRQS = ["$00 STASH", "$40 STASH", "$80 STASH", "$C0 STASH", "$A0 STASH",
        "$80 VERIFY error", "$A0 VERIFY error", "$C0 VERIFY error", "$E0 VERIFY error", "$E0 STASH"]
FIXES = ["no fix", "C64 address fixed", "REU address fixed", "both fixed"]
FF00 = ["no access", "LDA $FF00 (read)", "STA $FF01 (other address)", "STA $FF00",
        "INC $FF00 (read, write, write)", "ASL $FF00 (read, write, write)"]


def snap_fields(aux=("aux 0", "aux 1", "aux 2")):
    return SNAP + list(aux)


def reg_catalog() -> dict:
    """{record id: (title, [field names], volatile)}"""
    cat = {}
    cat[0x01] = ("registers as found at program start, $DF00-$DF0E",
                 [f"$DF{i:02X}" for i in range(15)], True)
    cat[0x02] = ("registers as found at program start, $DF0F-$DF1B",
                 [f"$DF{15 + i:02X}" for i in range(13)] + ["-", "-"], True)
    for r in range(1, 11):
        names = []
        for i in range(4):
            names += [f"value {i + 1} written", f"value {i + 1} read back"]
        cat[0x10 + r] = (f"write and read back of register $DF{r:02X}", names, False)
    for k, name in enumerate(MX):
        cat[0x20 + k] = (f"after {name}", snap_fields(), False)
        cat[0x40 + k] = (f"data after {name}",
                         [f"C64 byte {i}" for i in range(8)] + [f"REU byte {i}" for i in range(7)], False)
    for j, name in enumerate(IRQS):
        cat[0x60 + j] = (f"interrupt mask {name}",
                         snap_fields(("IRQs taken in the CPU", "status the IRQ handler read", "aux 2")), False)
    for k in range(8):
        mode = "STASH" if k < 4 else "FETCH"
        what = "REU byte" if k < 4 else "C64 byte"
        cat[0x70 + k] = (f"{mode}, {FIXES[k % 4]}", snap_fields(), False)
        cat[0x80 + k] = (f"data after {mode}, {FIXES[k % 4]}", [f"{what} {i}" for i in range(8)] + ["-"] * 7, False)
    for j, name in enumerate(FF00):
        cat[0x90 + j] = (f"pending FETCH, then {name}", snap_fields(), False)
        cat[0xA0 + j] = (f"data after pending FETCH, then {name}", [f"C64 byte {i}" for i in range(8)] + ["-"] * 7, False)
    cat[0xB0] = ("length 0: cascaded CIA2 timers after the transfer",
                 ["timer B high", "timer B low", "timer A high", "timer A low",
                  "timer B high, read again", "timer B low, read again"] + ["-"] * 9, False)
    cat[0xB1] = ("after length 0", snap_fields(), False)
    for base, name in ((0xC0, "STASH 4 bytes from $FFFE, RAM visible"),
                       (0xC2, "STASH 4 bytes from $FFFE, kernal ROM visible")):
        # bytes 2 and 3 come from the RAM at $0000/$0001, which DMA reaches (not the CPU
        # port) and which no CPU access can set: whatever the RAM holds there
        cat[base] = (name, ["REU byte 0", "REU byte 1", "~REU byte 2 (from $0000)", "~REU byte 3 (from $0001)"] + ["-"] * 11, False)
        cat[base + 1] = (f"after {name}", snap_fields(), False)
    cat[0xC4] = ("FETCH 4 bytes to $FFFE, RAM visible",
                 ["byte at $FFFE", "byte at $FFFF", "byte at $0000", "byte at $0001"] + ["-"] * 11, False)
    cat[0xC5] = ("after FETCH 4 bytes to $FFFE", snap_fields(), False)
    cat[0xCA] = ("STASH back the 4 bytes just fetched to $FFFE (DMA access to $0000/$0001)",
                 ["REU byte 0 (from $FFFE)", "REU byte 1 (from $FFFF)", "REU byte 2 (from $0000)", "REU byte 3 (from $0001)"] + ["-"] * 11, False)
    for k, (reg, nm) in enumerate([(2, "C64 address low"), (3, "C64 address high"), (4, "REU address low"),
                                   (5, "REU address middle"), (7, "length low"), (8, "length high")]):
        cat[0xE0 + k] = (f"half autoload: write $DF{reg:02X} ({nm}) after a complete transfer",
                         ["register written", "value written"] + [f"$DF{r:02X} afterwards" for r in range(2, 9)] + ["-"] * 6, False)
    wrap = ["bank at $FFFE byte 0", "bank at $FFFE byte 1", "bank 0 offset 0 byte 0", "bank 0 offset 0 byte 1",
            "bank 1 offset 0 byte 0", "bank 1 offset 0 byte 1", "same bank offset 0 byte 0", "same bank offset 0 byte 1"]
    cat[0xC6] = ("STASH 4 bytes across the end of bank 0", wrap + ["-"] * 7, False)
    cat[0xC7] = ("after STASH across the end of bank 0", snap_fields(), False)
    cat[0xC8] = ("STASH 4 bytes across the end of the last bank", wrap + ["-"] * 7, False)
    cat[0xC9] = ("after STASH across the end of the last bank", snap_fields(), False)
    for k, name in enumerate(["$01=$35 (I/O)", "$01=$34 (RAM)", "$01=$33 (character ROM)"]):
        cat[0xD0 + k] = (f"STASH 4 bytes from $D000, {name}", [f"REU byte {i}" for i in range(4)] + ["-"] * 11, False)
    for k, name in enumerate(["$01=$35 (I/O)", "$01=$34 (RAM)"]):
        cat[0xD3 + k] = (f"FETCH 4 bytes to $D000, {name}",
                         [f"CPU reads $D00{i} with I/O" for i in range(4)] +
                         [f"CPU reads $D00{i} with RAM" for i in range(4)] + ["-"] * 7, False)
    return cat


CATALOG = reg_catalog()


def reg_records(s: Section) -> dict:
    return {s.body[k * 16]: s.body[k * 16 + 1:(k + 1) * 16] for k in range(s.nrec)}


def length0_cycles(p: bytes):
    """Elapsed cycles of the length 0 transfer from the cascaded CIA2 timers, or None."""
    bhi, blo, ahi, alo, bhi2, blo2 = p[:6]
    if (bhi, blo) != (bhi2, blo2):
        return None
    return ((0xFFFF - ((bhi << 8) | blo)) << 16) + (0xFFFF - ((ahi << 8) | alo))


# ----------------------------------------------------------------------------
# comparing
# ----------------------------------------------------------------------------

@dataclass
class Diff:
    group: str       # timing, long, register, header
    text: str
    volatile: bool = False
    detail: bool = False


def cyc(n: int) -> str:
    return f"{abs(n)} cycle{'s' if abs(n) != 1 else ''}"


def field_text(f: int, n: int, mode: int = 0) -> str:
    if mode == 7:
        what = "the first" if f == 0 else "the second"
        return f"{what} read of $D012 after the transfer returns the line number {abs(n)} {'higher' if n > 0 else 'lower'}"
    if f == 0:
        return f"the CPU runs again {cyc(n)} {'later' if n > 0 else 'earlier'}"
    if f == 1:
        return f"the first byte is transferred {cyc(n)} {'later' if n > 0 else 'earlier'}"
    return f"byte {f} follows byte {f - 1} {cyc(n)} {'later' if n > 0 else 'sooner'}"


# The published real-REU capture: reudiag reutiming.prg on a real C64 with a 1700/1750/1764,
# PAL (https://gitlab.com/camelot/reudiag/-/tree/main/reutiming, screen-reu-c64.png; the row
# also in GideonZ/1541ultimate PR 906). It shows seven timer stamps of a C64-to-REU transfer
# of 7 bytes from the fixed address $DC04, started just before the VIC takes the bus in a bad
# line. The label REAL/ULTIMATE REU DETECTED comes from the other direction (an REU-to-C64
# transfer started in the same cycle) and is not part of this reference.
REAL_REU_ROW = [0x0A, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B]
# Start cycle of reutiming.prg in our numbering. It writes $DF01 in cycle 9 counting from 0
# (its source comments), which is cycle 10 counting from 1 as this file does. Its stamps are
# 0x3F minus a CIA timer phase-locked to the raster, the first byte one cycle after the write:
# 0x0A, which is the row's own first value. No offset is applied (an earlier version fitted
# one of 3 to VICE; it was the start cycles that were 3 too high, see calibrate).
REUTIMING_START_CYCLE = 10


def reutiming(rec: Recording):
    """The reutiming.prg row derived from this recording, or a reason it cannot be."""
    if rec.standard != 0:
        return None, "reutiming.prg is a PAL program; this recording is " + rec.standard_name
    s4 = rec.find(4, 0, 2, 0, 7)
    sf = rec.find(1, 1, 2, 0, 7)
    if s4 is None:
        return None, "the recording has no 7-byte bad-line scan"
    lcyc = rec.cycles_per_line
    p = Pos(1, REUTIMING_START_CYCLE)
    r4 = timing_records(rec, s4).get(p)
    if r4 is None:
        return None, f"start cycle {REUTIMING_START_CYCLE} of the bad line is not reachable in this recording"
    t = REUTIMING_START_CYCLE - 1 + r4[1]
    row = [t % lcyc]
    for g in r4[2:8]:
        t += g
        row.append(t % lcyc)
    fetch_el = timing_records(rec, sf).get(p, (None,))[0] if sf is not None else None
    probe = rec.find(1, 7, 2, 0, 7)
    lines = None
    if probe is not None and p in timing_records(rec, probe):
        a, y = timing_records(rec, probe)[p][:2]
        lines = (a - 128, y - 128)           # relative to the target line (raster line 128)
    return {"row": row, "fetch_el": fetch_el, "probe": lines}, ""


def reutiming_text(rec: Recording, name: str) -> list:
    res, why = reutiming(rec)
    if res is None:
        return [f"{name}: published real-REU capture (reutiming.prg): not applicable ({why})"]
    row = " ".join(f"{v:02X}" for v in res["row"])
    ref = " ".join(f"{v:02X}" for v in REAL_REU_ROW)
    verdict = "matches" if res["row"] == REAL_REU_ROW else "differs from"
    extra = ""
    if res["fetch_el"] is not None:
        extra = f"; REU-to-C64 of 7 bytes from the same start: the CPU runs again after {res['fetch_el']} cycles"
    label = ""
    if res["probe"] is not None:
        a, y = res["probe"]
        # reutiming.prg: LDA = the next line means ULTIMATE; else LDY = the same line means no REU; else REAL
        lab = "ULTIMATE" if a >= 1 else ("NO REU" if y < 1 else "REAL")
        label = (f"; the label probe (FETCH 7, then LDA $D012, LDY $D012) reads lines +{a} and +{y} "
                 f"from the target line, which gives the label {lab} DETECTED")
    return [f"{name}: reutiming.prg row derived from this recording: {row}; published real-REU capture: {ref}: "
            f"{verdict} the published real-REU capture{extra}{label}"]


def compare(a: Recording, b: Recording, tolerance_len0: int = 100, detail: bool = False) -> list:
    """Every difference, grouped by behaviour. With detail, also each start cycle on its own."""
    diffs = []

    if a.standard != b.standard:
        diffs.append(Diff("header", f"video standard: A is {a.standard_name} ({a.cycles_per_line} cycles per line), "
                                    f"B is {b.standard_name} ({b.cycles_per_line} cycles per line); "
                                    "start cycles of the timing scans cannot be compared"))
    if a.reu_banks != b.reu_banks:
        diffs.append(Diff("header", f"REU size: A has {a.reu_kb} KB, B has {b.reu_kb} KB"))
    for name, y in (("A", a), ("B", b)):
        if y.sync_failed:
            diffs.append(Diff("header", f"{name}: no stable raster setting was found, its timing values are not reliable"))

    for name, y in (("A", a), ("B", b)):
        for kind, what, minimum in ((1, "timing scans", 40), (2, "long transfers", 8), (3, "register tests", 1),
                                    (4, "7-byte scans", 1)):
            n = sum(1 for sec in y.sections if sec.kind == kind)
            if n < minimum:
                diffs.append(Diff("header", f"{name} has only {n} of the {minimum} or more {what} a complete recording holds"))
        if y.retried:
            diffs.append(Diff("header", f"{name}: {y.retried} cases had to be taken again because the sync point of the raster "
                                        f"moved{'; some gave up' if y.sync_failed else ''}", volatile=not y.sync_failed))
    same_std = a.standard == b.standard
    sa = {(s.kind, s.a, s.b, s.c, s.d): s for s in a.sections}
    sb = {(s.kind, s.a, s.b, s.c, s.d): s for s in b.sections}
    scans = []
    longs = []
    for key in sorted(set(sa) | set(sb)):
        s = sa.get(key) or sb.get(key)
        if key not in sa or key not in sb:
            which = "B" if key not in sa else "A"
            what = timing_name(s) if s.kind in (1, 4) else f"section type {s.kind}"
            diffs.append(Diff("header", f"{what}: only recording {which} has it"))
        elif s.kind in (1, 4) and same_std:
            scans.append((sa[key], sb[key]))
        elif s.kind == 2 and same_std:
            longs.append((sa[key], sb[key]))
        elif s.kind == 3:
            diffs += compare_regs(sa[key], sb[key], tolerance_len0)
    diffs += compare_scans(a, b, scans, detail)
    diffs += compare_longs(longs, detail)
    return diffs


def scan_edges(rec: Recording, ctx: int, spr: int) -> set:
    """Start positions within 3 cycles of where the VIC starts or stops holding the CPU,
    from the control scan (no transfer) of the same context; None when there is none."""
    s = rec.find(1, 6, ctx, spr)
    if s is None:
        return None
    recs = timing_records(rec, s)
    lcyc = rec.cycles_per_line
    order = sorted(recs, key=lambda p: (p.line, p.cycle))
    idx = {p: p.line * lcyc + p.cycle for p in order}
    edges = set()
    for p, q in pairwise(order):
        if recs[p][0] != recs[q][0]:
            for r in order:
                if abs(idx[r] - idx[p]) <= 3 or abs(idx[r] - idx[q]) <= 3:
                    edges.add(r)
    return edges


def fields_of(s: Section) -> list:
    out = [0]
    if s.a == 7:
        return [0, 1]
    if s.a in (1, 3):
        return out
    if s.a in (0, 2, 4, 5):
        out += [1] + [f for f in range(2, 8 if s.kind == 4 else 5) if s.d >= f]
    return out


def check_data(s1, ra, rb, common) -> list:
    """FETCH: the data that arrived in the C64 (d0 holds the status register, g1 the number of
    wrong bytes); FETCH and VERIFY: the status register after the transfer."""
    out = []
    name = timing_name(s1)
    if s1.a in (1, 7):
        for who, recs in (("A", ra), ("B", rb)):
            wrong = [p for p, v in recs.items() if v[2] > 0]
            if wrong:
                out.append(Diff("timing", f"{name}: on {who} the FETCH target holds wrong data at {len(wrong)} of {len(recs)} "
                                          f"start cycles (e.g. start cycle {wrong[0].cycle}: {recs[wrong[0]][2]} bytes)"))
    if s1.a in (1, 3):
        diff = [p for p in common if ra[p][1] != rb[p][1]]
        if diff:
            p = diff[0]
            out.append(Diff("timing", f"{name}: the status register after the transfer differs at {len(diff)} start cycles "
                                      f"(e.g. start cycle {p.cycle}: ${ra[p][1]:02X} on A, ${rb[p][1]:02X} on B)"))
    return out


def compare_scans(a, b, scans, detail):
    """One line per behaviour. A change that is the same at (nearly) every start cycle is a
    shift; what differs from the shift is listed apart, singly when there are few."""
    out = []
    shifts = defaultdict(list)       # (mode, field, delta) -> [(section, positions, compared)]
    odds = []                        # (section, field, shift, [(pos, delta)], ra, rb, edges)
    stray = defaultdict(lambda: [0, 0, 0, defaultdict(int), []])   # mode -> [n, near edge, no control, deltas, examples]
    only = defaultdict(int)
    for s1, s2 in scans:
        ra, rb = timing_records(a, s1), timing_records(b, s2)
        name = timing_name(s1)
        edges = scan_edges(b, s1.b, s1.c)
        common = sorted(set(ra) & set(rb), key=lambda p: (p.line, p.cycle))
        for _pos in set(ra) ^ set(rb):
            only[s1.a] += 1
        if detail:
            for pos in sorted(set(ra) ^ set(rb), key=lambda p: (p.line, p.cycle)):
                out.append(Diff("timing", f"{name}, start cycle {pos.cycle} {line_name(pos.line, s1.b)}: "
                                          f"reachable only on {'A' if pos in ra else 'B'}", detail=True))
        out += check_data(s1, ra, rb, common)
        for f in fields_of(s1):
            deltas = {}
            for p in common:
                d = rb[p][f] - ra[p][f]
                deltas[p] = d if f == 0 else ((d + 128) % 256) - 128
            cnt = defaultdict(int)
            for d in deltas.values():
                cnt[d] += 1
            modal, n = max(cnt.items(), key=lambda kv: kv[1], default=(0, 0))
            shifted = modal != 0 and n * 2 > len(deltas)
            if shifted:
                shifts[(s1.a, f, modal)].append((s1, n, len(deltas)))
            base = modal if shifted else 0
            odd = [(p, d) for p, d in deltas.items() if d != base]
            if detail:
                for p, d in sorted(odd, key=lambda pd: (pd[0].line, pd[0].cycle)):
                    out.append(Diff("timing", f"{name}, start cycle {p.cycle} {line_name(p.line, s1.b)}: "
                                              f"{field_text(f, d, s1.a)} (A {ra[p][f]}, B {rb[p][f]})", detail=True))
            if odd:
                odds.append((s1, f, modal if shifted else None, odd, ra, rb, edges))
    total_odd = sum(len(o[3]) for o in odds)
    for s1, f, modal, odd, ra, rb, _edges in odds:
        if total_odd > 12:
            break
        for p, d in sorted(odd, key=lambda pd: (pd[0].line, pd[0].cycle)):
            why = f" (the usual shift is {modal:+d})" if modal else ""
            out.append(Diff("timing", f"{timing_name(s1)}, start cycle {p.cycle} {line_name(p.line, s1.b)}: "
                                      f"{field_text(f, d, s1.a)}{why} (A {ra[p][f]}, B {rb[p][f]})"))
    for s1, f, _modal, odd, _ra, _rb, edges in odds if total_odd > 12 else []:
        st = stray[s1.a]
        st[0] += len(odd)
        for p, d in odd:
            st[3][d] += 1
            if edges is None:
                st[2] += 1
            elif p in edges:
                st[1] += 1
        if len(st[4]) < 1:
            p, d = odd[0]
            st[4].append(f"{timing_name(s1)}, start cycle {p.cycle} {line_name(p.line, s1.b)}: {field_text(f, d, s1.a)}")
    for (mode, f, delta), items in sorted(shifts.items()):
        npos = sum(i[1] for i in items)
        tot = sum(i[2] for i in items)
        conds = sorted({f"{sprites(i[0].c)}, {CTX.get(i[0].b)}" for i in items})
        lens = sorted({i[0].d for i in items})
        text = field_text(f, delta, mode)
        out.append(Diff("timing", f"{MODES[mode]}, {len(items)} scans (lengths {', '.join(map(str, lens))}; "
                                  f"{len(conds)} line/sprite conditions): {text} at {npos} of {tot} start cycles"))
    for mode, (n, near, nocontrol, deltas, ex) in sorted(stray.items()):
        top = ", ".join(f"{d:+d}: {c}x" for d, c in sorted(deltas.items(), key=lambda kv: -kv[1])[:5])
        edge = (f"{near} of them within 3 cycles of where the VIC starts or stops holding the CPU in the control scan"
                if near else "none next to a VIC stall edge")
        if nocontrol:
            edge += f" ({nocontrol} in scans without a control scan)"
        out.append(Diff("timing", f"{MODES[mode]}: {n} more differences from those shifts, most common {top}; {edge}; "
                                  f"e.g. {ex[0]}"))
    for mode, n in sorted(only.items()):
        out.append(Diff("timing", f"{MODES[mode]}: {n} start cycles are reached on one machine only (the other holds the CPU there)"))
    return out


def compare_longs(longs, detail):
    out = []
    totals = defaultdict(list)
    for s1, s2 in longs:
        name = timing_name(s1).rsplit(", length", 1)[0]
        la, lb = long_records(s1), long_records(s2)
        name += f", length {la['length']}"
        if la["length"] != lb["length"]:
            out.append(Diff("long", f"{name}: transfer length A {la['length']}, B {lb['length']}"))
        if s1.a == 1:
            for who, lr in (("A", la), ("B", lb)):
                if lr["modal"]:
                    out.append(Diff("long", f"{name}: on {who} the FETCH target holds {lr['modal']} wrong bytes"))
            if la["d0"] != lb["d0"]:
                out.append(Diff("long", f"{name}: the status register after the transfer is ${la['d0']:02X} on A, ${lb['d0']:02X} on B"))
        elif la["modal"] != lb["modal"]:
            out.append(Diff("long", f"{name}: the usual gap between bytes is {la['modal']} cycles on A, {lb['modal']} on B"))
        if la["d0"] != lb["d0"] and s1.a != 1:
            totals[("d0", s1.a, la["d0"], lb["d0"])].append(name)
        if la["total"] != lb["total"]:
            n = lb["total"] - la["total"]
            out.append(Diff("long", f"{name}: the whole transfer takes {cyc(n)} {'longer' if n > 0 else 'less'} "
                                    f"(A {la['total']}, B {lb['total']})"))
        da = dict(la["deviations"])
        db = dict(lb["deviations"])
        if la["deviations"] != lb["deviations"]:
            best = None
            for shift in range(-3, 4):
                same = sum(1 for i in da if (i + shift) in db)
                if best is None or same > best[1]:
                    best = (shift, same)
            shift, same = best
            parts = [f"{len(da)} stalls on A, {len(db)} on B"]
            if shift:
                parts.append(f"{same} fall on the same byte when B is moved {shift:+d} byte(s)")
            elif same:
                parts.append(f"{same} fall on the same byte")
            rest = [(i, g, db[i + shift]) for i, g in sorted(da.items()) if (i + shift) in db and db[i + shift] != g]
            if rest:
                i, ga, gb = rest[0]
                parts.append(f"{len(rest)} stalls of different length (byte {i}: A {ga} cycles, B {gb}; "
                             f"on average {sum(g2 - g1 for _, g1, g2 in rest) / len(rest):+.1f})")
            out.append(Diff("long", f"{name}: " + "; ".join(parts)))
    for (_, mode, va, vb), names in sorted(totals.items()):
        out.append(Diff("long", f"{MODES[mode]}, {len(names)} long transfers: the first byte is read {cyc(va)} after the "
                                f"command on A, {cyc(vb)} on B"))
    return out


def compare_regs(s1, s2, tolerance_len0):
    out, found = [], []
    ra, rb = reg_records(s1), reg_records(s2)
    for tid in sorted(set(ra) | set(rb)):
        title, names, volatile = CATALOG.get(tid, (f"record ${tid:02X}", [f"byte {i}" for i in range(15)], False))
        if tid not in ra or tid not in rb:
            out.append(Diff("register", f"{title}: only recording {'B' if tid not in ra else 'A'} has this record"))
            continue
        if tid == 0xB0:
            ca, cb = length0_cycles(ra[tid]), length0_cycles(rb[tid])
            if ca is None or cb is None:
                out.append(Diff("register", f"{title}: a timer rolled over between the reads, not comparable"))
            elif abs(ca - cb) > tolerance_len0:
                out.append(Diff("register", f"length 0 transfer takes {ca} cycles on A and {cb} on B "
                                            f"(65536 bytes at 1 byte per cycle plus the bad-line stalls; "
                                            f"tolerance {tolerance_len0})"))
            continue
        for i, (x, y) in enumerate(zip(ra[tid], rb[tid])):
            if x != y and names[i] != "-":
                nm = names[i].lstrip("~")
                vol = volatile or names[i].startswith("~")
                found.append((nm, x, y, vol, title))
    # the same change in many records (status bit 4 with another REU size, say) is one line
    by_change = defaultdict(list)
    for nm, x, y, vol, title in found:
        by_change[(nm, x, y, vol)].append(title)
    for (nm, x, y, vol), titles in by_change.items():
        if len(titles) < 4:
            for title in titles:
                out.append(Diff("register", f"{title}: {nm} is ${x:02X} on A, ${y:02X} on B", vol))
        else:
            out.append(Diff("register", f"{nm} is ${x:02X} on A, ${y:02X} on B in {len(titles)} records "
                                        f"(first: {titles[0]}; last: {titles[-1]})", vol))
    return out


def report(diffs, out=sys.stdout, show_all=False):
    groups = defaultdict(list)
    for d in diffs:
        if show_all or not d.detail:
            groups[d.group].append(d)
    for g in ("header", "timing", "long", "register"):
        lst = groups.get(g, [])
        if not lst:
            continue
        print(f"== {g}: {len(lst)} difference(s)", file=out)
        for d in lst:
            print(("   (start state) " if d.volatile else "   ") + d.text, file=out)
    real = [d for d in diffs if not d.volatile and (show_all or not d.detail)]
    print("This lists differences only; documentation or a recording from a real REU says which side is right.", file=out)
    print(f"{len(real)} difference(s)" + (f" and {sum(1 for d in diffs if d.volatile)} of the start state" if any(d.volatile for d in diffs) else ""),
          file=out)
    return len(real)


def show(rec: Recording):
    print(f"video {rec.standard_name} ({rec.cycles_per_line} cycles per line), REU {rec.reu_kb} KB, "
          f"raster sync {'FAILED' if rec.sync_failed else 'ok'}, tuned delay {rec.tuned_delay}/{rec.tuned_slots}")
    kinds = defaultdict(int)
    for s in rec.sections:
        kinds[s.kind] += 1
    print("sections:", dict(kinds))
    try:
        ew1 = calibrate(rec)
        print(f"calibration: first bad-line stall at timer value {ew1}")
    except ValueError as e:
        print("calibration:", e)
        return
    # the control scans: where does the CPU alone get stalled
    for spr in (0, 8):
        for ctx in (1, 2):
            s = rec.find(1, 6, ctx, spr)
            if s is None:
                continue
            recs = timing_records(rec, s)
            stalled = [p for p, v in sorted(recs.items(), key=lambda kv: (kv[0].line, kv[0].cycle)) if v[0] > 4]
            if stalled:
                print(f"  CPU alone, {sprites(spr)}, {CTX[ctx]}: stalled when the write is in "
                      f"cycles {stalled[0].cycle}..{stalled[-1].cycle} (stall {max(recs[p][0] for p in stalled) - 4} cycles)")
    for mode in (0, 1, 2, 3):
        s = rec.find(1, mode, 1, 0, 4)
        if s is None:
            continue
        recs = timing_records(rec, s)
        v = sorted(set(r[0] for r in recs.values()))
        print(f"  {MODES[mode]}, 4 bytes, normal line, no sprites: CPU resumes after {v} cycles; "
              f"first byte {sorted(set(r[1] for r in recs.values()))}, gaps {sorted(set(r[2] for r in recs.values()))}")


# ----------------------------------------------------------------------------
# self test of compare: deliberate wrong values must be found and named
# ----------------------------------------------------------------------------

def mutate_timing(data: bytes, rec: Recording, mode, ctx, spr, ln, cycle, field_offset, delta) -> bytes:
    """Change one byte of the record that starts at `cycle` of the target line."""
    s = rec.find(1, mode, ctx, spr, ln)
    lcyc = rec.cycles_per_line
    for k, (_el, ew, *_) in enumerate(scan_rows(s)):
        abs0 = abs_cycle(rec, ew)
        if abs0 // lcyc == 1 and abs0 % lcyc + 1 == cycle:
            p = bytearray(data)
            at = s.offset + k * s.recsize + field_offset
            p[at] = (p[at] + delta) & 0xFF
            return bytes(p)
    raise ValueError("start cycle not found")


def mutate_reg(data: bytes, rec: Recording, tid, index, newval=None, xor=None) -> bytes:
    s = rec.find(3)
    for k in range(s.nrec):
        if s.body[k * 16] == tid:
            p = bytearray(data)
            at = s.offset + k * 16 + 1 + index
            p[at] = newval if newval is not None else p[at] ^ xor
            return bytes(p)
    raise ValueError("record not found")


def mutate_long(data: bytes, rec: Recording, mode, ctx, spr, field, delta) -> bytes:
    s = rec.find(2, mode, ctx, spr)
    p = bytearray(data)
    if field == "total":
        struct.pack_into("<H", p, s.offset, (struct.unpack_from("<H", p, s.offset)[0] + delta) & 0xFFFF)
    else:
        at = {"modal": 4, "deviation": 9 + 2}[field]
        p[s.offset + at] = (p[s.offset + at] + delta) & 0xFF
    return bytes(p)


def pick_cycle(rec: Recording, mode, ctx, spr, ln, want) -> int:
    """The first start cycle of the target line at or after `want` that the section reached."""
    got = sorted(p.cycle for p in timing_records(rec, rec.find(1, mode, ctx, spr, ln)) if p.line == 1)
    return next(c for c in got if c >= want)


def selftest(path: str) -> int:
    data = load(path)
    rec = parse(data)
    fails = 0

    def expect(label, mutant, needle, group, count=1):
        nonlocal fails
        diffs = compare(rec, parse(mutant))
        texts = [d.text for d in diffs]
        ok = any(needle in t for t in texts) and len(diffs) == count
        print(("ok    " if ok else "FAIL  ") + label)
        if not ok:
            fails += 1
            print("      wanted:", needle, f"(and exactly {count} difference)")
            for t in texts[:6]:
                print("      got:   ", t)

    print("nothing changed:")
    same = compare(rec, parse(data))
    print("ok    identical recordings give no difference" if not same else "FAIL  identical recordings differ")
    fails += bool(same)

    # timing: three single-field changes
    c1 = pick_cycle(rec, 1, 1, 8, 4, 14)
    expect(f"timing: FETCH 8 sprites, CPU resumes 3 cycles later at start cycle {c1}",
           mutate_timing(data, rec, 1, 1, 8, 4, c1, 0, 3), f"FETCH, 8 sprites, normal line, length 4, start cycle {c1} in the target line: "
           "the CPU runs again 3 cycles later", "timing")
    c2 = pick_cycle(rec, 0, 2, 0, 4, 20)
    expect(f"timing: STASH bad line, first byte 2 cycles later at start cycle {c2}",
           mutate_timing(data, rec, 0, 2, 0, 4, c2, 2, 2), f"STASH, no sprites, bad line, length 4, start cycle {c2} in the bad line: "
           "the first byte is transferred 2 cycles later", "timing")
    c3 = pick_cycle(rec, 2, 1, 0, 4, 5)
    expect(f"timing: SWAP normal line, byte 3 one cycle sooner at start cycle {c3}",
           mutate_timing(data, rec, 2, 1, 0, 4, c3, 4, -1), f"SWAP, no sprites, normal line, length 4, start cycle {c3} in the target line: "
           "byte 3 follows byte 2 1 cycle sooner", "timing")
    # long transfers
    expect("long: STASH 2400 bytes, total 50 cycles longer",
           mutate_long(data, rec, 0, 2, 8, "total", 50), "the whole transfer takes 50 cycles longer", "long")
    expect("long: SWAP 2400 bytes, usual gap changed",
           mutate_long(data, rec, 2, 1, 0, "modal", 1), "the usual gap between bytes", "long")
    expect("long: STASH 2400 bytes bad line, first stall one cycle longer",
           mutate_long(data, rec, 0, 2, 0, "deviation", 1), "stalls of different length", "long")
    # registers
    expect("register: status after VERIFY mismatch loses the error bit",
           mutate_reg(data, rec, 0x26, 0, xor=0x20), "after VERIFY, mismatch at byte 2: status $DF00, first read is $30 on A, $10 on B", "register")
    expect("register: autoload does not restore the length",
           mutate_reg(data, rec, 0x21, 8, newval=1), "after STASH, autoload: length low $DF07 is $05 on A, $01 on B", "register")
    expect("register: wrap at the end of C64 memory changes the second byte",
           mutate_reg(data, rec, 0xC0, 1, newval=0x77), "STASH 4 bytes from $FFFE, RAM visible: REU byte 1 is", "register")
    expect("register: IRQ not taken",
           mutate_reg(data, rec, 0x63, 12, newval=0), "interrupt mask $C0 STASH: IRQs taken in the CPU is $01 on A, $00 on B", "register")
    # header: another video standard or REU size is named, not hidden
    mut = bytearray(data)
    other = 1 if rec.standard == 0 else 0           # the other standard
    mut[5] = other
    mut[6] = STANDARDS[other][1]
    diffs = compare(rec, parse(bytes(mut)))
    ok = any("video standard" in d.text for d in diffs)
    print(("ok    " if ok else "FAIL  ") + "header: video standard change is reported")
    fails += not ok
    mut = bytearray(data)
    mut[8] = 2
    diffs = compare(rec, parse(bytes(mut)))
    ok = any("REU size" in d.text for d in diffs)
    print(("ok    " if ok else "FAIL  ") + "header: REU size change is reported")
    fails += not ok
    print("selftest:", "FAILED" if fails else "passed")
    return 1 if fails else 0


# ----------------------------------------------------------------------------
# running the program
# ----------------------------------------------------------------------------

def build_prg(out_prg: str) -> str:
    """Assemble reu_compat.tas. REU_COMPAT_64TASS names the assembler to use;
    otherwise the repository's tools/64tass/64tass, if it runs on this machine."""
    src = os.path.join(HERE, "reu_compat.tas")
    cands = [os.environ.get("REU_COMPAT_64TASS"), os.path.join(REPO_ROOT, "tools", "64tass", "64tass")]
    for exe in cands:
        if not exe:
            continue
        try:
            r = subprocess.run([exe, "-a", "-C", "-o", out_prg, src], capture_output=True, text=True, timeout=120, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            return out_prg
        raise SystemExit(f"{exe} failed:\n{r.stdout}{r.stderr}")
    raise SystemExit("no usable 64tass: set REU_COMPAT_64TASS to one that runs on this machine")


def read_recording_from(read, resume=None) -> bytes:
    """`read(addr, n)` reads C64 RAM. Returns the recording once the program says it is complete."""
    end = read(RECPTR_ADDR, 2)
    end = end[0] | end[1] << 8
    data = b""
    a = REC_ADDR
    while a < end:
        n = min(4096, end - a)
        data += read(a, n)
        a += n
    return data


def run_vice(prg: str, ntsc: bool, reu_kb: int, timeout: float, speed_warp: bool = True) -> bytes:
    if os.environ.get("C64_HARNESS_SRC"):
        sys.path.insert(0, os.environ["C64_HARNESS_SRC"])
    from c64_test_harness import ViceConfig, ViceInstanceManager
    from c64_test_harness.backends.vice_binary import CMD_MEM_GET
    cfg = ViceConfig(prg_path=prg, warp=speed_warp, ntsc=ntsc, sound=False, console=False,
                     extra_args=["-reu", "-reusize", str(reu_kb), "+reuimage"])
    with ViceInstanceManager(config=cfg) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        t0 = time.time()
        while True:
            time.sleep(1.0)
            flag = t.read_memory(FINFLAG_ADDR, 1)[0]
            t.resume()
            if flag == 0xA5:
                break
            if time.time() - t0 > timeout:
                raise SystemExit("the program did not finish in time")

        def read_ram(addr, n):
            # bank 1 is the RAM: the default view shows the ROMs where they are mapped
            resp = t._send_and_recv(CMD_MEM_GET, struct.pack("<BHHBH", 0, addr, addr + n - 1, 0, 1))
            return resp.body[2:2 + n]
        data = read_recording_from(read_ram)
        mgr.release(inst)
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the program and save the recording")
    r.add_argument("target", choices=["vice"])
    r.add_argument("-o", "--output", required=True)
    r.add_argument("--ntsc", action="store_true", help="VICE: NTSC instead of PAL")
    r.add_argument("--reu-kb", type=int, default=512, help="VICE: REU size (128, 256, 512, 1024, ...)")
    r.add_argument("--prg", help="use this assembled program instead of assembling reu_compat.tas")
    r.add_argument("--timeout", type=float, default=900)
    c = sub.add_parser("compare", help="print every difference between two recordings")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--all", action="store_true", help="every single difference, not one line per behaviour")
    s = sub.add_parser("show", help="summary of one recording")
    s.add_argument("a")
    t = sub.add_parser("selftest", help="check that compare finds deliberate changes")
    t.add_argument("a")
    args = ap.parse_args(argv)

    if args.cmd == "run":
        prg = args.prg or build_prg(os.path.join(os.environ.get("TMPDIR", "/tmp"), "reu_compat.prg"))
        if args.target == "vice":
            data = run_vice(prg, args.ntsc, args.reu_kb, args.timeout)

        parse(data)                              # refuses a truncated recording
        with open(args.output, "wb") as f:
            f.write(data)
        print(f"{len(data)} bytes written to {args.output}")
        return 0
    if args.cmd == "compare":
        ra, rb = parse(load(args.a)), parse(load(args.b))
        n = report(compare(ra, rb, detail=args.all), show_all=args.all)
        print("Reference (the one verdict this script gives):")
        for line in reutiming_text(ra, "A") + reutiming_text(rb, "B"):
            print("  " + line)
        return 1 if n else 0
    if args.cmd == "show":
        rec = parse(load(args.a))
        show(rec)
        for line in reutiming_text(rec, "this recording"):
            print(line)
        return 0
    if args.cmd == "selftest":
        return selftest(args.a)
    return 2


if __name__ == "__main__":
    sys.exit(main())
