# UCI network target: GET_RANDOM

This note adds to `uci_network_target.docx`. The command is `$03 $20 <length lo> <length hi>`, with a length of 1 to 512.

## Answers

| Status | Reply | Meaning |
|---|---|---|
| `00,OK` | the bytes asked for, in one block | |
| `81,INVALID PARAMS` | none | the command is not four bytes long |
| `82,PARAMETER(S) OUT OF RANGE` | none | the length is 0 or more than 512 |
| `86,INTERNAL ERROR` | none | the WiFi module's answer made no sense |
| `87,NO ENTROPY SOURCE` | none | there is no source to draw from, or the TRNG has failed |
| `88,ENTROPY SOURCE BUSY` | none | the WiFi module did not answer in time; ask again |

A reply carries bytes only with `00,OK`. A program must not use anything as random after another status.

## Where the bytes come from

- **FPGA with a TRNG** (Ultimate 64 Elite II, C64 Ultimate and Ultimate II+L with a current FPGA image): the bytes come from the TRNG. Where the WiFi module answers with bytes from its hardware generator, they are XORed over them. Without such an answer (no module, busy, refused, too slow) the TRNG's bytes go out alone, with `00,OK`; `86` and `88` do not occur. A module that does not answer delays the reply by at most about 220 ms, as without the TRNG.
- **TRNG failed** (its health tests keep failing, or it is there and gives no words): `87`, even when the module could serve the request. The failure latched by the hardware ends only with a reset of the FPGA.
- **No TRNG** (Ultimate 64 and Ultimate 64 Elite, and older FPGA images of the products above): the bytes come from the WiFi module alone, with the statuses `86`, `87` and `88` for its answers. An Ultimate II+L in this case answers `87`. Ultimate II and II+ always answer `87`.

Whether there is a TRNG is decided at the first request and kept until the firmware restarts. The firmware touches no memory address for it: it reads the CPU's `seed` CSR, which reads as zero in an rvlite CPU built without the TRNG. Any other value, from a failed TRNG too, means there is one. That the released Ultimate 64 Elite II and C64 Ultimate images use this CPU is inferred; their top level is not in this repository.

## Time taken

With a TRNG the firmware waits for it word by word, in addition to the module's answer, as the two are asked one after the other. For 512 bytes the TRNG takes about 10.5 ms at 100 MHz (Ultimate 64 Elite II, C64 Ultimate) and 21 ms at 50 MHz (Ultimate II+L), from the figures in `trng_test.md`; the worst case is the module's 220 ms plus that. The TRNG is polled, so tasks of the lowest priority, the user interface among them, do not run during that time. Without a TRNG the first request spends 65,536 reads of the CSR looking for one (about 7 ms at 100 MHz by estimate, not measured).

No entropy figures for the TRNG have been published; see `trng_test.md`.
