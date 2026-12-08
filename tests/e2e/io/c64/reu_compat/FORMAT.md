# REU compatibility recording, format version 1

`reu_compat.tas` writes this recording into C64 RAM; `reu_compat.py` fetches it,
saves it and compares two of them. The program can also save it on a real
machine: press `S` at the end and it writes the file `REUREC` to device 8. That
file is a PRG, the recording preceded by the load address `$3400`; the script
accepts both forms.

Where the program leaves it, for tools that read memory directly:

| Address | Content |
| --- | --- |
| `$3400` | the recording |
| `$03F2/$03F3` | address one past its last byte (little endian) |
| `$03F1` | `$A5` when the program has finished, `$00` while it runs |

All numbers are little endian. A "cycle" is one PHI2 cycle at 1 MHz. Nothing in
the recording depends on the Ultimate; the same file comes out of VICE, of an
Ultimate and of a real C64.

## File header, 16 bytes

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `REUC` |
| 4 | 1 | format version (1) |
| 5 | 1 | video standard: 0 PAL (63 cycles per line), 1 NTSC (65), 2 old NTSC (64) |
| 6 | 1 | cycles per raster line |
| 7 | 1 | 1 if no stable raster setting was found, or a case still saw the sync point move after 8 tries: the timing sections are then not reliable |
| 8 | 1 | REU size in 64 KB banks (0 when the REU has 256 banks) |
| 9 | 1 | 1 if the REU has 256 banks |
| 10 | 1 | tuned double-IRQ delay loop count (information) |
| 11 | 1 | tuned double-IRQ extra cycles, 0 to 2 (information) |
| 12 | 2 | number of cases that were taken again because the sync point of the raster had moved (see Sync) |
| 14 | 2 | reserved, 0 |

## Sections

After the header come sections, each with an 8 byte header and a body, until
the end marker (a section header with type `$FF`).

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | type: 1 timing scan, 2 long transfer, 3 register tests, `$FF` end |
| 1-4 | 4 | parameters a, b, c, d (meaning per type, below) |
| 5 | 2 | record count (type 2: number of bytes in the body) |
| 7 | 1 | record size in bytes (type 2: 1) |

### Type 1: timing scan

Parameters: a = mode, b = context, c = sprites, d = transfer length.
Record size 6, one record per start position, in the order of the positions.

| a | mode |
| ---: | --- |
| 0 | STASH, command written by the timed `STA $DF01` |
| 1 | FETCH |
| 2 | SWAP |
| 3 | VERIFY (the C64 data equals the REU data, so it runs to the end) |
| 4 | STASH, armed with `$DF01 = $80`, started by `STA $FF00` |
| 5 | STASH, armed the same way, started by `INC $FF00` |
| 6 | control: no transfer, the CPU alone (`STA $DF00`, a read-only register) |
| 7 | FETCH of 7 bytes, then `LDA $D012` and `LDY $D012` as the first two instructions; `el` and `d0` hold the two raw `$D012` values (reudiag's label probe) |

| b | context |
| ---: | --- |
| 0 | screen off (`DEN` = 0): no bad lines |
| 1 | screen on, the target line is not a bad line |
| 2 | screen on, the target line is a bad line |

c is the number of enabled sprites (0, 1 or 8); their DMA starts in the line
before the target line, so the window's first cycles are free of it.

The program starts a CPU write at every cycle of a window of two raster lines:
the line before the target line (raster line 127) and the target line (128).
Sections with d = 4 cover every cycle; the length scans (d = 1, 2, 3, 5, 8, 17)
every 8th.

| Byte | Field | Meaning |
| ---: | --- | --- |
| 0 | `el` | cycles from the write cycle of the REU command to the first read cycle of the first instruction after the CPU runs again (`LDA $DC04`). 4 when nothing stops the CPU. Exact below 256; the host adds 256 where needed (it is at least 4) |
| 1 | `ew` | the low byte of the cycles since timer A was started at the stable raster point, at the write. Consecutive records differ by far less than 256, the first is below 256, so the host unwraps it to a position in the window (see below) |
| 2 | `d0` | STASH and SWAP: cycles from the write cycle to the cycle in which byte 1 is read from the C64. FETCH and VERIFY: the status register `$DF00` after the transfer, bits 7-5 (`$40` end of block, `$20` verify error). Mode 7: the second raw `$D012` value. 0 for the control |
| 3 | `g1` | STASH and SWAP: cycles between the C64 reads of byte 1 and byte 2 (needs d >= 2). FETCH (modes 1 and 7): the number of bytes of the C64 target that are not what the REU held (the target is filled with the complement first, so no byte can be right by chance); 0 is right |
| 4 | `g2` | byte 2 to byte 3 (d >= 3) |
| 5 | `g3` | byte 3 to byte 4 (d >= 4) |

`d0` and `g1`..`g3` as cycle counts exist only where the C64 side is read from
`$DC04`: STASH and SWAP. The REU receives one timer sample per byte; the program
fetches the first seven back (a normal FETCH, not timed) and subtracts them.
FETCH and VERIFY have no per-byte samples; their cost per byte shows as the
difference of `el` between the length scans.

How a record is made. Timer A of CIA1 counts PHI2 from `$FFFF`. It is started
at the stable raster point. After a computed delay the program runs

    LDX $DC04          ; read A: the timer value, 4 cycles before the write
    STA $DF01          ; (or STA $FF00 / STA $DF00; INC $FF00 writes 5 cycles after the read)
    LDA $DC04          ; first instruction after the CPU runs again

`el` is the first read minus the value at the write cycle. The write cycle is
four cycles after the first read (five for `INC $FF00`: the dummy write of its
read-modify-write is the one that starts the transfer).

Start position. The record's position is taken from the timer, not from the delay
that was asked for. The host numbers the cycles of a line from 1. It fixes cycle 1
from one observation per recording, and the arithmetic is from cycle counts, not
fitted to anything: in the control scan on a bad line the first write that is
followed by a held `LDA` is in cycle 8 of the target line. The VIC pulls BA low in
cycle 12 of a bad line (VIC-II article by Christian Bauer, 3.14.1) and the CPU stops
at the first read cycle from then on; the `LDA abs` after a write in cycle w reads
its data in cycle w + 4, so w + 4 = 12. Every other position follows from `ew`.
This was checked against VICE's own line/cycle counter at the `STA` of every case of
the control scans (all 126 positions, bad line and 1 and 8 sprites): the labels agree
at every position.

Where the VIC holds the CPU (bad line, sprites) some start cycles cannot be
reached and the others shift. A write may also be held inside the `STA` itself (its
three read cycles reach the held cycles) and then happens after the hold, not in the
cycle it is labelled with, and the hold is counted in `el` and `d0`. In the control
scan of the same context these are the positions of a run of held positions from the
sixth on, and all of a run that follows a jump of the timer. The script leaves them
out (`reu_compat.py show` says how many); the program records them.
`reu_compat.py show` prints where the control scans see sprite and bad-line stalls:
with 8 sprites the PAL stall starts with a write in cycle 51.

Sync. The double IRQ that puts the start on a fixed cycle of the line has to land
on the same cycle every time. The timer that measures a case starts at the sync
point, so it cannot show whether the sync point moved. A second timer, CIA2 timer A,
runs for the whole program with a period of one raster line, and its value at the
sync point (the phase) is read in every case. Autotune tries delay settings until the
phase is the same on 80 frames while the main loop is shifted against the line (so
that every phase of its loop meets the interrupt); during the run a case whose phase
differs is taken again, up to 8 times, and the number of such cases is in the header
(bytes 12-13; byte 7 is set when a case still failed). Idle cycles added anywhere
outside the timed part (`mutants_idle.py` in the lane notes: before the scans, at the
start, in the untimed code of each case) give identical recordings.

### Type 4: seven timestamps

Parameters as in type 1; record size 9: `el`, `ew`, `d0`, `g1` .. `g6`. The same
scan as a type 1 STASH of length 7 on the bad line, with all six gaps, so the
seven cycles in which the bytes were read can be put together. It exists so
that the row of reudiag's `reutiming.prg` can be derived (below).

### Type 2: long transfer

Parameters: a = mode (0 STASH, 1 FETCH, 2 SWAP), b = context, c = sprites, d = start
position as in type 1. The transfer is 2400 bytes. The body is

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | `el`: exact cycles from the write to the first read after the CPU runs again (low byte from the timer, high byte from a second read 14 cycles later) |
| 2 | 1 | `ew`, as above |
| 3 | 1 | `d0`: STASH, SWAP as above; FETCH: the status register |
| 4 | 1 | `modal`: the most common gap between two consecutive bytes; FETCH: the number of wrong bytes in the target |
| 5 | 2 | transfer length (2400) |
| 7 | 2 | `ndev`: number of bytes whose gap to the byte before differs from `modal` (0 for FETCH) |
| 9 | 3 * ndev | per deviation: byte index (2), gap (1) |

With 8 sprites and bad lines a transfer of this length crosses about 38 raster
lines. If a stall began between the two timer reads that make up `el` (14 cycles
apart) the value is wrong by up to 256; the low byte of the 6-byte records is
exact in any case.

### Type 3: register tests

Parameters 0. Records of 16 bytes: the first byte is a record id, the next
15 are its payload. There are two kinds. A snapshot has the payload

    status $DF00 (first read), status $DF00 (second read), $DF01 .. $DF0A,
    aux 0, aux 1, aux 2

The two reads of `$DF00` come first, one after the other: what the first read
clears shows in the second. The ten registers follow in address order. Unless
noted, the aux bytes are 0. A data record has 15 bytes of data.

| Id | Kind | Content |
| --- | --- | --- |
| `$01`, `$02` | data | `$DF00`-`$DF0E`, then `$DF0F`-`$DF1B`, read when the program starts, before it touches the REU. This is the state the machine was left in, not a power-on state: it differs with what ran before |
| `$11`-`$1A` | data | register `$DF01`-`$DF0A`: four values written and read back, as pairs (written, read). `$DF01`: `$00 $7F $55 $2A`, the others `$00 $FF $55 $AA`. Shows the unused bits |
| `$20`-`$31` | snapshot | after a transfer of 5 bytes (length 1 for `$2A`, `$2B`) between C64 and REU bank 1: STASH, STASH autoload, FETCH, FETCH autoload, VERIFY equal, VERIFY equal autoload, VERIFY with a mismatch in byte 2 (counting from 0), the same with autoload, SWAP, SWAP autoload, STASH length 1, VERIFY length 1, then VERIFY with a mismatch in byte 0 and in byte 4 (the last of 5), and of length 1, each without and with autoload. Shows the address and length registers after a complete transfer and after a verify error, and the status bits |
| `$40`-`$51` | data | the same transfers: 8 bytes of the C64 buffer, then 7 bytes of the REU, read back afterwards |
| `$60`-`$69` | snapshot | interrupt mask `$00`, `$40`, `$80`, `$C0`, `$A0` with STASH; `$80`, `$A0`, `$C0`, `$E0` with a VERIFY error; `$E0` with STASH. aux 0 = IRQs the CPU took during a window of 8 NOPs (the handler reads `$DF00`, which should release the line), aux 1 = the status the handler read |
| `$70`-`$77`, `$80`-`$87` | snapshot, data | STASH (`$70`-`$73`) and FETCH (`$74`-`$77`) of 6 bytes with no fix, the C64 address fixed, the REU address fixed, both fixed. The data record holds the 8 bytes of the REU (STASH) or of the C64 buffer (FETCH) afterwards |
| `$90`-`$95`, `$A0`-`$A5` | snapshot, data | a FETCH armed with `$DF01 = $81` (execute on the write of `$FF00`), then: no access, `LDA $FF00`, `STA $FF01`, `STA $FF00`, `INC $FF00`, `ASL $FF00`. The data record holds the 8 bytes of the C64 target afterwards |
| `$B0`, `$B1` | data, snapshot | FETCH with length 0 to a fixed C64 address. `$B0`: CIA2 timer B high, low, timer A high, low, then B high, low again; the timers are cascaded and started together with the command, so `$FFFF - B` times 65536 plus `$FFFF - A` is the elapsed cycles (about 65536 plus bad-line stalls). If the two reads of B differ the timers rolled over between them |
| `$C0`, `$C1` | data, snapshot | STASH 4 bytes from C64 `$FFFE` with `$01 = $35` (RAM): the 4 bytes arrived in the REU, then the registers: the C64 address wraps to `$0000`. Bytes 3 and 4 come from `$0000` and `$0001`: DMA reaches the RAM there, not the CPU port, and no CPU access can set that RAM, so they hold whatever the machine powered up with: volatile |
| `$C2`, `$C3` | data, snapshot | the same with `$01 = $37`: the kernal ROM is what DMA reads at `$FFFE` |
| `$C4`, `$C5`, `$CA` | data, snapshot, data | FETCH 4 bytes (`$11 $22 $2F $37`) to `$FFFE` with `$01 = $35`: `$C4` the bytes the CPU then reads at `$FFFE`, `$FFFF`, `$0000`, `$0001` (the CPU port: unchanged); `$CA` the same 4 addresses read back by DMA (STASH). The last byte written is `$37`, which the port itself would not hold (it holds `$35`): had the DMA write reached the port, `$01` would read `$37` in `$C4`, and the RAM under the port is what `$CA` shows |
| `$C6`, `$C7` | data, snapshot | STASH 4 bytes from `$FFFE` of REU bank 0: bytes read at (bank 0, `$FFFE`) 2, (bank 0, 0) 2, (bank 1, 0) 2 and (bank 0, 0) 2 again (the last two pairs tell a carry into the next bank from a wrap within the bank) |
| `$C8`, `$C9` | data, snapshot | the same at the last bank of the REU (the end of the REU) |
| `$E0`-`$E5` | data | the half autoload bug: after a complete transfer with the base registers `$23FE`, REU `$0150FE`, length `$0105`, one half of a register is written: register number, value, then `$DF02`-`$DF08` afterwards. The half not written comes from the base programmed before (e.g. writing `$DF02` gives `$2340`, not `$2440`) |
| `$D0`-`$D2` | data | STASH 4 bytes from `$D000` with `$01 = $35`, `$34`, `$33`: the REU bytes. The registers cannot be written with I/O hidden, so the transfer is started with `STA $FF00` |
| `$D3`, `$D4` | data | FETCH 4 bytes to `$D000` with `$01 = $35` and `$34`: then what the CPU reads at `$D000`-`$D003` with I/O visible (4) and with RAM visible (4) |

## The published real-REU capture

`reutiming.prg` by reudiag (https://gitlab.com/camelot/reudiag, directory
`reutiming`; the PRG's SHA-256 is `b96f3e62b2f352c56c9b67aeba4b69ff6373a44650ef37624423c7e53dc08f19`,
the same file pinned in GideonZ/1541ultimate PR 906 by barryw) was run on a real
C64 with a real REU. It starts a C64-to-REU transfer of 7 bytes from `$DC04`
just before a bad line and shows seven timer stamps: `0A 36 37 38 39 3A 3B`
on a real REU and on FPGA 122, `0B 0C 36 37 38 39 3A` on FPGA 125 and 126
(chrisgleissner, PR 906, 2026-11-09). One byte is read before the VIC takes the
bus on the real REU, two on today's cores. The script holds that row as the one
named reference and says "matches" or "differs from the published real-REU
capture"; everything else it prints is a comparison without a verdict.

The row is derived from the type 4 scan of a recording: write at start cycle 10
of the bad line (reutiming writes `$DF01` in cycle 9 counting from 0, its source
comments), the first byte is read `d0` cycles after the write and the others follow
by the gaps, and the stamps are those line cycles. There is no fitted number in it.
(An earlier version fitted an offset of 3 to the VICE result; the real cause was
that the start cycles were labelled 3 too high, see Start position.) Everything
rests on the cycle arithmetic of Start position, which was checked against VICE's
own cycle counter, and the real-REU row is then a result for the REU, not a
calibration: VICE's recording gives it, the pinned `reutiming.prg` in VICE gives it.
Applying the derivation to another machine assumes the same VIC timing, which the
control scans show (the CPU alone is stalled in the same cycles).

Direction REU to C64. The label `REAL/ULTIMATE REU DETECTED` of `reutiming.prg`
is not the row; it comes from an REU-to-C64 transfer of 7 bytes started in the
same cycle, after which the program reads `$D012` twice, 4 cycles apart, in its
first two instructions. Type 1 mode 7 does exactly that and records the two
values, so the label can be derived: the first read shows the next line number
on `ULTIMATE`, the second shows the old one on no REU, otherwise `REAL`. The
FETCH timing (type 1 mode 1, length 7) shows the same thing as `el`, the
cycles until the CPU runs again; both scans also check that the 7 bytes arrived
and report the status register. Type 2 FETCH of 2400 bytes covers the long case.

## How long a run takes

The program uses one raster frame per timing record: 5430 records on PAL, 5626
on NTSC, about 5700 and 5900 frames with the set-up between sections, plus about 20
seconds for tuning the sync (it tries up to 27 settings on 80 frames each; the PAL
and NTSC machines of VICE settle on 7/0 and 7/2). At 1 MHz that is about 150 seconds
on PAL (50 Hz) and 130 seconds on NTSC (60 Hz), plus a few seconds for the register
tests. The recording is 36 to 37 KB; saving it to a 1541 with the kernal routine takes
another one to two minutes.

## Determinism

Every field is meant to repeat exactly when the same program runs on the same
machine in the same state. Two VICE runs give identical files. Fields where
that is not guaranteed, and what the script does about them:

- Records `$01` and `$02`, and byte 3 and 4 of `$C0` and `$C2`: the state the
  machine was left in, and RAM at `$0000`/`$0001` that nothing sets (two VICE runs
  differed in `$0001`). The compare
  reports their differences separately and does not count them.
- `$B0`: the transfer of 65536 bytes starts at a line of the frame (the program
  waits for line `$F0`), not at a cycle, so the bad-line stalls it meets vary by a few
  cycles. Compared with a tolerance of 100 cycles.
- The tuned delay (header bytes 10, 11) depends on the interrupt latency of the
  machine; it is information, not compared.
- Timer rollovers: a timing record is exact below 256 cycles of stall plus
  transfer. The longest in the scans is under 150.

## What each method sees and cannot see

- STASH: the exact read cycle of every byte (the timer is read at the C64 side).
  The REU's own write timing is not visible.
- SWAP: the exact read cycle of every C64 byte. The write to the C64 (and the
  REU read and write) is not visible, only its effect on the following reads.
- FETCH and VERIFY: no per-byte cycle. The C64 sees only the total (`el`) and
  when the CPU runs again. The cost per byte comes from the difference of `el`
  between lengths 1, 2, 3, 5, 8 and 17 started at the same cycle.
- The cycle in which the REU asserts its IRQ is not visible; only that the CPU
  takes it and what the handler reads.
- The REU's internal registers during a transfer cannot be read (the CPU is
  stopped); only the state after it.
- Start position is the CPU's write cycle; the REU's first access is `d0` later
  for STASH and SWAP, not seen for FETCH and VERIFY.

## Version

The format version is in the header. A script refuses another version. Anything
that changes the meaning of a field, adds or removes a field of an existing
record or changes a record id raises it; adding a section type or a record id
does not (older scripts skip what they do not know and the host script names an
unknown record `record $xx`).

## Who is right

The program records and the script compares; neither says which machine is
right. When VICE, an Ultimate and the documentation differ, the comparison
reports the difference, and only documentation or a recording from a real REU
decides. Where this file states what VICE does, the source is VICE 3.10:
`vice/src/c64/cart/reu.c` reads and writes C64 memory through `mem_dma_read` and
`mem_dma_store` (`vice/src/c64/c64mem.c`). Those use the memory configuration
current at the moment of the access (the same read and write tables as the CPU,
so `$01` counts, and an `$FF00` trigger can start a transfer after `$01` was
changed), except that addresses `$0000` and `$0001` always reach the RAM and
never the CPU port, in both directions.

## Sources for what the real REU does

The register behaviour the tests probe is described in the register reference
`reu.registers` (zimmers.net, CBM documents, chipdata), derived from the 1764
and 1750 manual, and in Wolfgang Moser's `QuickReuTest` (in the VICE testprogs,
`REU/QuickReuTest-1.1.1`), which encodes findings about the REC chip such as the
half autoload bug and expects one cycle per byte for STASH and FETCH and two
for SWAP. VICE's `reu.c` credits Moser's hardware testing for part of its
behaviour. Start delay and the hold at a bad line of a real REU are published
as one capture: reudiag's `reutiming.prg` run on a real 1700 and 1764 (see above).
No document found gives them for other start cycles, for sprites, or for FETCH
per byte; those are what this recording is for.

For a VERIFY error the sources disagree and a recording from a real REU would
decide. The register reference says "upon finding a verify error, the REC halts the
DMA cycle and both address registers and the bank register point to one location above
the address that failed", and VICE does that. The Ultimate's own testbench
(`fpga/cart_slot/vhdl_sim/reu_tc_1.vhd`, "Verify operation 2": a 32-byte verify that
fails after 16 bytes leaves `$3010` and length `$10`) and `reu.vhd` leave the address
at the failing byte. QuickReuTest expects one past the last byte for an error on the
last byte; it does not say on which machine its values were taken. Whether
autoload reloads after an error is a separate question: the reference says that with
autoload "the address where the verify error occurred is lost", VICE reloads, the
testbench does not cover it. None of these says which machine produced the value.
