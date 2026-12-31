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
  - **Block number.** It goes up with every block and is not reset while the firmware runs (it wraps after 2^32 blocks). So no two blocks are the hash of the same input even if the words repeat, and the label keeps every block apart from those of a TLS seed, which have none. This adds no entropy, and it does not separate replies of two runs of the firmware.
  - **WiFi module.** Where it answers with bytes from its hardware generator, it is asked once, for as many bytes as the request, and each block hashes, behind its words, the module's bytes of its own place in the reply. So every byte of a reply depends on both sources, and a weakness of the TRNG that nobody has found does not decide any of it while the module answers. Without such an answer (no module, busy, refused, too slow) the reply is made without them, with `00,OK`; `86` and `88` do not occur. A module that does not answer delays the reply by at most about 220 ms, as without the TRNG.
- **TRNG failed** (its health tests keep failing, it is there and gives no words, or its words fail a health test of the firmware): `87`, even when the module could serve the request. The failure latched by the hardware ends only with a reset of the FPGA; a failed health test of the firmware lasts until it restarts, and TLS in software is refused from then on too.
- **No TRNG** (Ultimate 64 and Ultimate 64 Elite, and older FPGA images of the products above): the bytes come from the WiFi module alone, with the statuses `86`, `87` and `88` for its answers. An Ultimate II+L in this case answers `87`. Ultimate II and II+ always answer `87`.

Whether there is a TRNG is decided at the first request and kept until the firmware restarts. The firmware touches no memory address for it: it reads the CPU's `seed` CSR, which reads as zero in an rvlite CPU built without the TRNG. Any other value, from a failed TRNG too, means there is one. That the released Ultimate 64 Elite II and C64 Ultimate images use this CPU is inferred; their top level is not in this repository.

## False alarms

A healthy source can fail the health tests. The figures below are calculated bounds for independent words, not
measurements. At 4 bits of min-entropy per 16-bit word (the assumption the health tests are built on, not measured):

- A program that requests GET_RANDOM non-stop for a whole day has a chance of about 0.0011 (about 1 in 900) of a false
  alarm; about 0.0021 if words were taken at the TRNG's full rate.
- The first seed of TLS in software alone: about 3 in 1,000,000,000.

At 5 bits per word: about 1 in 1,000,000 per day of non-stop requests.

A health failure is latched: GET_RANDOM answers `87` and TLS in software is refused until the firmware restarts. It
fails closed.

## Time taken

With a TRNG the firmware waits for it word by word, in addition to the module's answer, as the two are asked one after the other. A request takes 128 words of 4,096 clock cycles for every 64 bytes or part of them: from 5.2 ms (1 to 64 bytes) to 42 ms (512 bytes) at 100 MHz (Ultimate 64 Elite II, C64 Ultimate), and twice that at 50 MHz (Ultimate II+L), calculated from the figures in `trng_test.md`, not measured. The health tests and the hashing add to it, as the TRNG holds only one word while the CPU computes: about 2.6 million instructions for 512 bytes with the module's bytes, counted with the firmware's hash on an rv32 emulator, which makes roughly 65 to 90 ms at 100 MHz (estimate, not measured). The first request also makes the pool: 3,200 words (131 ms) and about 5.8 million instructions, roughly 180 to 220 ms more at 100 MHz and twice that at 50 MHz (estimate). The worst case is the module's 220 ms plus that. The TRNG is polled, so tasks of the lowest priority, the user interface among them, do not run during that time. Without a TRNG the first request spends 65,536 reads of the CSR looking for one (about 7 ms at 100 MHz by estimate, not measured).

No entropy figures for the TRNG have been published; see `trng_test.md`.
