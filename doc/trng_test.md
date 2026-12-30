# TRNG driver and test program

The rvlite CPU has a true random number generator (`fpga/cpu_unit/rvlite/vhdl_source/trng.vhd`)
in the U2+L and U64E2 FPGAs, when built with `g_trng => true`.

## Driver

* `software/system/trng.c`: `trng_read(buffer, length)`. It needs no initialization, and can be
  called from any task. It polls: 128 bytes take 2.6 ms at 100 MHz and 5.2 ms at 50 MHz. It gives an
  error when the FPGA has no TRNG, or when its health tests keep failing.
* `software/system/trng_mbedtls.c`: `mbedtls_platform_get_entropy()`, the entropy callback of
  Mbed TLS 4. Build the library with `MBEDTLS_PSA_DRIVER_GET_ENTROPY`, without
  `MBEDTLS_PSA_BUILTIN_GET_ENTROPY`. When the TRNG fails, the callback fails, and with it the
  seeding of the library's random generator, so that no TLS connection is made with predictable
  keys.

The library accepts an answer only when 8 bits of entropy per byte are claimed for it. No figure
for the entropy of a TRNG word has been published, so the callback XORs
`TRNG_WORDS_PER_OUTPUT_WORD` (4) words into each word it returns. The claim rests on this margin
of 4, which has not been measured. What should set the number is the entropy per random word that
`analyze_raw.py` reports from the raw samples (below), an upper limit. 128 bytes then take about
10 ms at 100 MHz and 21 ms at 50 MHz.

A second generator, such as the one of the WiFi module, can be registered with
`trng_mbedtls_set_second_source()`. Its bytes are XORed over those of the TRNG; the entropy
estimate counts the TRNG only, a failing TRNG fails the callback, and a second source that is
absent or does not answer is skipped. It is asked only on a task that may wait, once per callback,
for 128 bytes at most; see `trng_mbedtls.h`. Nothing registers one yet.

The first seed of the library's generator is two callbacks: with a module that does not answer it
waits up to 440 ms, plus about 21 ms (100 MHz) or 42 ms (50 MHz) of TRNG polling. A reseed is one
callback. When the first seed got no byte of the second source,
`trng_mbedtls_make_up_second_source()` asks for a reseed once the source can be asked.

## Test program

    make -C target/u2plus_L/riscv/trngtest     # result/trngtest.u2l
    make -C target/u64ii/riscv/trngtest        # result/trngtest.cfw

1. Make sure that the FPGA runs a bitstream with the TRNG.
2. Connect a terminal to the UART: 115200 baud, 8N1.
3. Copy the file to a USB stick (or with FTP), select it in the file browser and choose
   'Run Update'. The program is only loaded into memory; nothing is written to flash.
4. Each pass collects 1 MB (21 s at 100 MHz, 43 s at 50 MHz), and then calculates.
   Passes repeat until the machine is switched off.

After the first pass, the program gives a hex dump of the raw samples (see below) and of the random
data. This takes 6 minutes, or 3 minutes when the FPGA does not have the raw samples. Log it, and
convert the random data with:

    sed -n '/BEGIN/,/END/p' log.txt | grep -v -- --- | tr -d '\r' | xxd -r -p > random.bin

This file can be tested with `ent`, or with `ea_iid` and `ea_non_iid` of the NIST SP 800-90B tool.

## What the result means

A failure means that something is wrong. All tests ok does **not** prove that the output is
unpredictable. The hardware compresses 4096 raw bits into each word with a CRC, which also makes
a predictable sequence look random. In a model with six ring oscillators without any jitter, thus
fully predictable, all these statistical tests pass.

One extra check is possible with this program: write down the 'First words' line after several
power cycles. It should be different each time.

## Raw samples

To measure the entropy itself, the raw samples of the ring oscillators are needed. Add
`g_trng_raw => true` below `g_trng => true` in `u2p_riscv_lattice.vhd` or `u64_mk2_artix.vhd`, and
build the FPGA. This is meant for tests only, and is off by default.

The samples are in the custom CSR 0x7C0. Writing it selects the source and starts the capture:
0 = XOR of all rings, 1 to 6 = one ring, 1 being the shortest. Reading gives:

| Bits  | Meaning |
|-------|---------|
| 31    | 30 new samples are available. Reading clears this bit. |
| 30    | Samples were lost before these ones, because the software was too late. |
| 29..0 | Samples of 30 consecutive clock cycles, the first one in bit 0. |

The test program captures 1 million samples of each source, and shows the percentage of ones and
toggles, and the number of gaps. They are dumped after the first pass. Then run on the PC (it needs
Python 3 with numpy):

    software/application/trng_test/analyze_raw.py log.txt raw

This follows the phase of each ring, calculates its jitter, and from that the entropy that goes into
each random word. The method is described in the script. It also writes `raw0.bin` to `raw6.bin`,
with one byte per bit, for `ea_non_iid raw0.bin 1` of the NIST SP 800-90B tool. Be careful with that
result: the tool can also take the regular pattern of a ring without jitter for noise.
