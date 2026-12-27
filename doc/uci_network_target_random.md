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
- **TRNG failed** (its health tests keep failing, or it stops giving words after it has worked): `87`, even when the module could serve the request. The failure latched by the hardware ends only with a reset of the FPGA.
- **No TRNG** (Ultimate 64 and Ultimate 64 Elite, and older FPGA images of the products above): the bytes come from the WiFi module alone, with the statuses `86`, `87` and `88` for its answers. An Ultimate II+L in this case answers `87`. Ultimate II and II+ always answer `87`.

The firmware does not probe the FPGA for the TRNG's presence: it reads the `seed` CSR, which reads as zero in an rvlite CPU built without the TRNG.

No entropy figures for the TRNG have been published; see `trng_test.md`.
