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

- **FPGA with a TRNG** (Ultimate 64 Elite II, C64 Ultimate and Ultimate II+L with a current FPGA image): every 64 bytes of the reply are the SHA-512 of, in this order, the label `1541U GETRANDOM` and a zero byte, a 32-bit block number, a 64-byte pool, 128 words of the TRNG and, where there are any, bytes of the WiFi module (`software/system/trng_mbedtls.c`). The words themselves never leave the firmware.
  - **Pool.** The first request after the firmware starts makes it: the SHA-512 of the label `1541U GETRANDOM POOL`, a zero byte and 3,200 words, as many as the first seed of TLS in software takes, for the same reason (128 words are not counted on to carry 256 bits). It is never given out or logged, is only in RAM and stays as it is until the firmware restarts; every block still takes 128 words of its own. The words are health tested like all others. If the pool cannot be made, the request answers `87` and the next one tries again (after a failed health test there is no next try that succeeds, see below).
  - **Block number.** It goes up with every block, those of refused requests included, and is not reset while the firmware runs. It has 32 bits: among any 2^32 blocks in a row (256 GiB of replies) no two are the hash of the same input, even if the words repeat. After that the numbers come again, and two blocks with the same number hash different input only if their words or the module's bytes differ. A block of a TLS seed has neither label nor number, so it is the hash of such an input only if the TRNG's words happened to spell them. The number adds no entropy, and it does not separate replies of two runs of the firmware.
  - **WiFi module.** Where it answers with bytes from its hardware generator, it is asked once, for as many bytes as the request, and each block hashes, behind its words, the module's bytes of its own place in the reply. So every byte of a reply depends on both sources, and a weakness of the TRNG that nobody has found does not decide any of it while the module answers. Without such an answer (no module, busy, refused, too slow) the reply is made without them, with `00,OK`; `86` and `88` do not occur. A module that does not answer delays the reply by at most about 220 ms, as without the TRNG.
- **TRNG failed** (its health tests keep failing, it is there and gives no words, or its words fail a health test of the firmware): `87`, even when the module could serve the request. The failure latched by the hardware ends only with a reset of the FPGA; a failed health test of the firmware lasts until it restarts, and TLS in software is refused from then on too.
- **No TRNG** (Ultimate 64 and Ultimate 64 Elite, and older FPGA images of the products above): the bytes come from the WiFi module alone, with the statuses `86`, `87` and `88` for its answers. An Ultimate II+L in this case answers `87`. Ultimate II and II+ always answer `87`.

Whether there is a TRNG is decided at the first request and kept until the firmware restarts. The firmware touches no memory address for it: it reads the CPU's `seed` CSR, which reads as zero in an rvlite CPU built without the TRNG. Any other value, from a failed TRNG too, means there is one. That the released Ultimate 64 Elite II and C64 Ultimate images use this CPU is inferred; their top level is not in this repository.

## False alarms

A healthy source can fail the health tests. The figures below are calculated bounds for independent words, not measurements, at 4 bits of min-entropy per 16-bit word (the assumption the health tests are built on, not measured):

- A program that requests 512 bytes of GET_RANDOM non-stop for a whole day, at the speed measured below, has a chance of about 0.0009 (about 1 in 1,100) of a false alarm; at most about 0.0021 if words were taken at the TRNG's full rate.
- The first seed of TLS in software alone: about 3 in 1,000,000,000.

At 5 bits per word, a day of non-stop requests has less than 1 chance in 1,000,000. A false alarm is latched like any health failure and fails closed (see "TRNG failed" above).

## Time taken

With a TRNG the firmware waits for it word by word, in addition to the module's answer, as the two are asked one after the other. A request takes 128 words of 4,096 clock cycles for every 64 bytes or part of them, and the first request after the firmware starts another 3,200 words for the pool. The health tests and the hashing add to that, as the TRNG holds only one word while the CPU computes.

Measured on one C64 Ultimate (100 MHz CPU clock, the FPGA core with the TRNG, which reports version 1.51), from the C64 pushing the command to the reply data showing, with two builds that have TLS in software. The module was present; whether its bytes were in the replies cannot be seen from outside. The Mbed TLS build hashes with Mbed TLS's SHA-512, the wolfSSL build with the firmware's own, which the build without TLS in software uses too (that build was not measured). Median (minimum to maximum) in ms:

| Request | Mbed TLS build | wolfSSL build |
|---|---|---|
| First after the firmware starts, 1 byte (one sample) | 264 | 280 |
| First after the firmware starts, 512 bytes (one sample) | 355 | 377 |
| Later, 1 byte (20 requests) | 11.3 (11.2 to 16.1) | 12.6 (12.2 to 17.5) |
| Later, 64 bytes (20 requests) | 12.6 (12.3 to 17.4) | 14.0 (13.7 to 18.9) |
| Later, 65 bytes (20 requests) | 23.1 (22.9 to 27.8) | 25.8 (25.4 to 30.0) |
| Later, 512 bytes (20 requests) | 95.2 (94.7 to 100.0) | 106.7 (105.8 to 110.4) |

The times on the Ultimate 64 Elite II and on the Ultimate II+L, whose CPU runs at 50 MHz, are not measured.

The first request holds the network target's worker task for its whole duration, as every request does for its own: the next network command and the closing of sockets after a C64 reset wait until the reply is made. The TRNG is polled, so tasks of the lowest priority, the user interface among them, do not run during that time. A module that does not answer adds at most about 220 ms. Without a TRNG the first request spends 65,536 reads of the CSR looking for one (about 7 ms at 100 MHz by estimate, not measured).

No entropy figures for the TRNG have been published; see `trng_test.md`.
