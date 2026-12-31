# TLS sockets on the UCI network target

Commands `$21`-`$25` of network target 3 open TLS client connections. The WiFi module (ESP32) runs the TLS
sessions. The Ultimate keeps the TCP socket and carries the ciphertext between it and the module, so the C64 only ever
sees plaintext. Implementation: `software/io/network/network_target_tls.cc` (Ultimate side),
`software/wifi/tls/tls_engine.c` and `tls_rpc.c` (module side; the directory is shared by module firmware).

## Conventions

- Byte 0 of a command is the target (`$03`), byte 1 the command. A command is at most 895 bytes.
- Multi-byte integers in commands and replies are little endian, the IANA values too: TLS 1.3 (`0x0304`) travels as
  `04 03`.
- Hash bytes (the pin, the SPKI hash) are in digest order, as `openssl dgst` prints them.
- A reply is data (possibly empty) plus one status string `NN,TEXT`. Hex in status texts is upper case and zero
  padded: mbedTLS codes `-0x%04X`, flag words `0x%08X`, versions `0x%04X`.
- A TLS handle is an lwIP descriptor number, in the same space as TCP and UDP handles.
- `$21` and `$24` with the no-reply bit (`$80` in byte 0) are refused with 81 and open nothing. (A build without TLS
  answers them from their layout alone, 81 or 90.)
- TLS is built for the Ultimate 64 (Nios II) and for the Ultimate 64 Elite II and the C64 Ultimate, which run the
  session on their WiFi module. Every other build has the commands without TLS, see
  [Builds without TLS](#builds-without-tls).
- On the Ultimate 64 Elite II and the C64 Ultimate the WiFi module's radio may be off (WiFi disabled, wired network).
  The module then seeds TLS from its ADC entropy source, which counts: ready bit 1 is set and a handshake does not
  end in 87. The module reads its voltages with the same ADC: every 10 s from app_main, and for each CMD_GET_VOLTAGES on its dispatch task.
  With the radio on a read does not touch the source and no draw waits for it; a second read that overlaps one gets the cached
  values (up to 10 s old) instead of waiting. With the radio off a read switches the source off and holds the gate
  exclusively, and a draw that meets it waits (the wait is 60 ms; the read normally takes a few ms, but the app_main one runs at a
  low priority, so a preempted one can fail the draw). A radio
  start or stop holds the source longer. A draw that finds no source ends the handshake with `13,TLS HANDSHAKE FAILED:
  NO ENTROPY` (87 is answered only at the open).

## Commands

### `$21` OPEN_TLS

```
[2..3] port (LE)
[4]    trust: 0 BUNDLE, 1 CUSTOM, 2 PIN
[5]    flags: bit 0 REQUIRE_TLS13; bits 1-7 reserved (a set bit answers 82)
[6..37] pin, 32 bytes, only when trust = 2 (all zero answers 82)
tail   host [ $00 [ name [ $00 ] ] ]
```

`host` is 1..253 bytes without `$00` (a DNS name or an IPv4 literal). `name` is 1..253 bytes without `$00`: the server
name for SNI and certificate checking. `host`, or `host $00`, gives no explicit name. Anything else in the tail
(empty host, `host $00 $00`, `$00` inside a name, bytes after the name's `$00`, a host or name over 253 bytes)
answers 81.

The effective server name is the explicit name; else the host unless it is an IPv4 literal (anything lwIP's
`ip4addr_aton` accepts); else none.

| Trust | Effective name | Server name sent and checked |
|---|---|---|
| BUNDLE, CUSTOM | must exist and must not be an IPv4 literal, else 81 | SNI sent, certificate must carry the name |
| PIN | any; an IPv4 literal counts as none | SNI sent for a DNS name, name not checked; none: no SNI |

Success reply, 8 bytes, then `00,OK`:

| Byte | Content |
|---|---|
| 0 | handle |
| 1..2 | negotiated version (`04 03` TLS 1.3, `03 03` TLS 1.2) |
| 3..4 | cipher suite (`01 13` TLS_AES_128_GCM_SHA256) |
| 5..6 | key exchange group (`1D 00` x25519, `17 00` secp256r1); never 0 |
| 7 | bit 0 extended master secret used (TLS 1.2 only: 1 when the server took it, 0 when it has none; 0 on 1.3); other bits 0 |

A failure replies with no data and one status, and leaves nothing open. Refusals are applied in this order, and
nothing touches the network before step 5:

1. Layout, lengths and tail grammar: 81. Then the name rule for BUNDLE/CUSTOM: 81. Then trust > 2, reserved flag bits,
   all-zero pin: 82.
2. Module not available (no module, WiFi off, module image without TLS): 90.
3. No free table entry: 91.
4. CUSTOM and no CA loaded: 97 `NO CUSTOM CA`.
5. The module's open: 17, 87, 90, 92 or 97 (see the status table).
6. DNS: 84, or 17 if a C64 reset cut the wait short.
7. Socket and connect: 85, 11; 17 if a C64 reset cut the wait short; 86 if lwIP hands out a descriptor above 255.
8. Handshake: 13-19, 93-96.

### `$22` TLS_TRUST_CA

```
[2..3] offset (LE)   [4..5] total (LE)   [6..] DER bytes of this chunk (0..889)
```

Uploads the one custom CA that trust mode CUSTOM uses. At most one is held, not stored in flash, and cleared by a
C64 reset or a module restart.

| Command | Result |
|---|---|
| offset 0, total 1..1472 | starts an upload; any installed CA is dropped at once |
| offset 0, total 0, no data | clears the CA, `00,OK` |
| offset 0, total 0, with data | 81 |
| offset 0, total > 1472 | 82, no CA |
| offset > 0 | must continue the pending upload (offset = bytes so far, same total, not past total), else 81 and the upload is dropped. With no upload pending: 81, an installed CA untouched |
| intermediate chunk | empty reply, `00,OK` |
| final chunk | the module parses it: `00,OK` and the CA is LOADED, or one of the 97 texts below, or 90 / 17; the CA is then EMPTY |

Any other network target command while an upload is pending cancels it. An ABORT does not.

### `$23` TLS_INFO

`[2]` handle. The command must be exactly 3 bytes, else 81.

Handle `$FF`, the capability record, 16 bytes, `00,OK` (19 with a back end on this processor, see byte 16). It makes one module STATS call, waited for at most 1 s:

| Byte | Content |
|---|---|
| 0 | interface version, 1 |
| 1 | maximum sessions, 2 |
| 2 | table entries in use, including failed ones not yet closed |
| 3 | trust modes: bit 0 BUNDLE, bit 1 CUSTOM, bit 2 PIN (always `07`) |
| 4 | ready: bit 0 the module answered a STATS (kept while the module is merely busy, cleared when it stops, has no TLS or restarts); bit 1 entropy (the module has an entropy source on, the radio or the ADC source; never set without bit 0); bit 2 trusted time (SNTP time not before 2025-01-01, or the module's clock while bit 0); bit 3 custom CA LOADED |
| 5 | versions: bit 0 TLS 1.2, bit 1 TLS 1.3 (always `03`) |
| 6 | module major version (0 with no module). With a back end on this processor bytes 6..8 are that back end's own version in the same form, 0.1; it says nothing about a module or its features |
| 7..8 | module minor version (LE). 0 while no module application is detected, and on builds without TLS |
| 9..11 | `FF FF FF` while bit 0 of byte 4 is set (a bundle is present, the date is unknown; not a date), else 0 |
| 12..13 | the longest the module's dispatcher was blocked since boot, ms (LE); 0 while bit 0 is clear |
| 14 | entries not yet claimed (0 or 1; what `$25` would close) |
| 15 | the TLS back end, for diagnostics only: 0 the WiFi module (1 Mbed TLS, 2 wolfSSL on this processor, in bench builds) |
| 16..18 | only when byte 15 is not 0: how the random generator was seeded, for diagnostics only, see [the back end on this processor](#the-back-end-on-this-processor). The WiFi module's back end sends 16 bytes |

Bytes 2 and 14 are the Ultimate's own bookkeeping of its entries, not counts the module reported. A session whose CLOSE was sent and not answered (the cleanup after an abort, a CLOSE whose wait ended on an abort or a reset or timed out) is booked as freed, and the module may hold it until the next OPEN, which takes that slot first, or until a C64 reset.

A program reads the first 16 bytes and leaves what follows. A program sees the same commands and status codes whichever back end byte 15 names. One back end serves all handles: a change of back end takes effect only while no TLS entry is in use, and drops the custom CA. The command at which the change takes effect (`$21`, `$24`, the start of a `$22` upload, or `$23 $FF`) first tells the old back end to close everything, which adds up to 0.5 s to it, about 1 s if that request cannot be sent.

Bytes 3 and 5 do not say whether a device has TLS: test bit 0 of byte 4. A device where it never sets has none.

A TLS handle, 48 bytes, `00,OK`. A handle that failed after its handshake still reports the handshake's values:

| Byte | Content |
|---|---|
| 0..1 | TLS version (LE) |
| 2..3 | cipher suite (LE) |
| 4..5 | group (LE) |
| 6 | trust mode used |
| 7 | the same bits as byte 7 of the open reply |
| 8..39 | SHA-256 of the leaf certificate's SubjectPublicKeyInfo |
| 40..43 | handshake time, ms (LE) |
| 44 | the TLS back end of the session, for diagnostics only, as byte 15 of the capability record |
| 45..47 | 0 |

Any other handle: no data, 81.

### `$24` START_TLS

Starts TLS on a TCP socket this target already owns and has connected.

```
[2]    handle
[3]    trust        [4] flags        (as $21 [4] and [5])
[5..36] pin, only when trust = 2
tail   [ name ] [ $00 ]       name 1..253 bytes without $00; a lone $00 means no name
```

BUNDLE and CUSTOM need a name that is not an IPv4 literal (else 81). PIN with no name sends no SNI. The handle must
be an owned, not yet TLS, stream socket: the check comes first and a UDP handle, a TLS handle or an unowned number
answers 81 with the socket untouched. The TLS layer starts at the socket's current read position. Success replies like
`$21`, with the same handle.

On failure the code decides what the handle is:

| Codes | Handle afterwards |
|---|---|
| 81, 82, 87, 90, 91, 92, 97 | unchanged: still an open TCP handle, nothing was sent |
| every other code (11-19, 93-96, 17, 86) | gone: closed and untracked; do not close it |

### `$25` TLS_RELEASE

Exactly 2 bytes, else 81. Closes every TLS entry that is still unclaimed (see below) and replies one byte, the number
closed (0 or 1), `00,OK`. The no-reply bit is allowed. It is for one use only: as the next network target command
after an `$21` whose reply the program did not read, so that a session the abandoned open may have created is closed.

## Sessions after an ABORT

An ABORT cancels an `$21` or `$24` that is still in flight: the wait ends within about 100 ms and the session the
command had begun on the module is closed, so nothing is left behind and `$25` afterwards is harmless and answers 0.

<!-- begin: one-time cost of TLS on this processor (bench builds) -->
One exception, with a back end on this processor (byte 15 of `$23 $FF` is not 0): the first `$21`, `$24` or `$22`
upload after power-on tests the engine that computes the curves (about 190 ms) and takes the random generator's first
seed (about 0.13 s of the TRNG), once, which an ABORT cannot cut short. The same test runs again, once per command, at the next such command after an engine fault. The
ABORT takes effect right after the test.
<!-- end: one-time cost -->
<!-- begin: abort on this processor (bench builds) -->
A second one with such a back end: checking the server's certificates cannot be cut short either. An ABORT or a C64
reset during it takes effect when it ends, at most about 5 s later by estimate, nothing measured on a device (longer
while the menu keeps the processor busy).
Until then the next network command that needs the worker stays busy.
<!-- end: abort on this processor -->
An ABORT that arrives after the session was made does not close or free it. Every network target command except `$25` and `$23 $FF` (exactly 3 bytes)
marks all open entries as claimed, so only the entry the most recent `$21`/`$24` created can be unclaimed, and only
until the next command.

- After an ABORTed `$21`: treat any handle from it as gone and send `$25` next (it answers 0 if the abort cancelled the
  open, 1 if the session had been made already). `$23 $FF` is allowed in between.
- After an ABORTed `$24`: send CLOSE on the handle. It answers `12,ERROR ON CLOSE: 9` if the handle was already gone,
  which is harmless if nothing was opened in between.
- After an ABORT during a READ, or before all of a READ reply was read, plaintext is lost from the stream without an
  error: CLOSE the handle.
- After an ABORTed WRITE: it was carried out in full, or the handle is failed. Do not resend it.
- A program that exits without a C64 reset leaves its sessions behind, claimed. The next program finds them with
  `$23 $FF` (byte 2 is the count) and `$23 h` for each handle, and CLOSEs those that answer `00,OK`. A C64 reset
  closes everything.

## Existing commands on a TLS handle

| Command | Behaviour |
|---|---|
| `$10` READ_SOCKET `[2]h [3..4]maxlen` | maxlen 1..1472 (else 82). Reply: 2-byte count, then that much plaintext, in blocks as for TCP. Plaintext already received is returned first; otherwise the target steps the session, on the ciphertext it holds, until plaintext comes out, the stream ends, or the read budget is spent. The READ does not wait for the network: if no ciphertext is held and the module has nothing more, it answers `$FFFF` and `02,NO DATA: 11` at once; poll to wait. See the result table. |
| `$11` WRITE_SOCKET `[2]h [3..]data` | 0..892 bytes of plaintext. All or nothing: header `n` = bytes taken, then `00,OK`. 0 bytes: header 0, `00,OK`, nothing sent. A failure answers header `$FFFF`. Sent as TLS records; the plaintext never reaches the TCP socket. |
| `$16` WRITE_SOCKET_CHUNK `[2]h [3..4]offset [5..6]total [7..]data` | Where the firmware has it. The chunks are collected as for a plain socket (total at most 1472); the intermediate chunks answer an empty reply and `00,OK`, and the final chunk is written as one TLS write exactly as `$11` would, with header = total. |
| `$09` CLOSE_SOCKET `[2]h` | Sends close_notify (best effort, 100 ms) if the session is live, then closes the TCP socket. Always `00,OK`, failed or not. No module call if the session is already gone. |

A pending chunk of `$16` is dropped by any other command, as for plain sockets.

### READ and WRITE results

| Situation | READ header | WRITE header | Status | Handle afterwards |
|---|---|---|---|---|
| Data | n | n | `00,OK` | open |
| Nothing yet | `$FFFF` | | `02,NO DATA: 11` | open |
| close_notify from the peer, all delivered | `$0000` | | `01,CONNECTION CLOSED BY HOST` | gone |
| TCP end without close_notify, all delivered | `$0000` | | `05,TLS CLOSED WITHOUT NOTIFY` | gone |
| Fatal alert from the peer | `$0000` | `$FFFF` | `14,TLS ALERT RECEIVED: <n>` | failed, owned until CLOSE |
| Record or decode failure | `$0000` | `$FFFF` | `16,TLS SESSION FAILED: -0xNNNN` | failed |
| Module timeout, restart, bad reply, WRITE stall | `$0000` | `$FFFF` | `17,TLS MODULE NOT RESPONDING` | failed |
| TCP send failed | `$0000` (later READs) | `$FFFF` | `12,SEND ERROR: <errno>` | failed |
| TCP receive error (peer RST) | `$0000` | `$FFFF` | `12,RECEIVE ERROR: <errno>` | failed (see below) |

- A receive error fails the handle only when a READ ends in it, after all received plaintext was delivered. A WRITE
  that meets it answers `$FFFF` and the same 12 but sends nothing; the READs go on and end in that 12.
- `$0000` on READ means the stream is over. After 01 and 05 the handle is gone: do not CLOSE it, because the number
  may already belong to a newer socket. After 12, 14, 16 and 17 the handle is still owned: CLOSE it.
- `$FFFF` with `02,NO DATA: 9` means the number is not the program's handle any more; stop polling.
- 01, 05 and `12,RECEIVE ERROR` come only after every authenticated plaintext byte has been delivered. When a failure
  (12 SEND ERROR, 14, 16, 17) is recorded, plaintext received but not yet read is discarded.
- A WRITE ends only when the module has taken all the plaintext and has no more ciphertext to send. If it cannot
  within 4 module steps or 10 s, the handle fails with 17.
- Before a WRITE, READ until `$FFFF` with `02,NO DATA: 11` or `$0000`. If a WRITE still answers `$FFFF` with a `12`
  other than `RECEIVE ERROR`, CLOSE the handle at once.

## Status codes

| Code | Text | From | Meaning |
|---|---|---|---|
| 01 | CONNECTION CLOSED BY HOST | READ | clean close; handle gone |
| 05 | TLS CLOSED WITHOUT NOTIFY | READ | TCP end without close_notify, possible truncation; handle gone |
| 11 | ERROR ON CONNECT: errno | OPEN | as OPEN_TCP, including the connect timeout |
| 12 | SEND ERROR: errno, RECEIVE ERROR: errno | READ, WRITE | failed handle; never from `$21` or `$24` |
| 13 | TLS HANDSHAKE FAILED: -0xNNNN, or `: NO EMS`, `: NO ENTROPY`, `: PEER CLOSED`, `: PEER RESET: errno`, `: SEND ERROR: errno` | OPEN | a handshake failure that is none of 14, 15, 18, 19, 93-96 |
| 14 | TLS ALERT RECEIVED: n | OPEN, READ, WRITE | fatal alert n from the server; 70 is protocol_version |
| 15 | TLS HANDSHAKE TIMEOUT | OPEN | no established session in 15 s, or the 40 s open budget ran out in the handshake |
| 16 | TLS SESSION FAILED: -0xNNNN | READ, WRITE | bad record MAC, decode error, too many empty records, KeyUpdate |
| 17 | TLS MODULE NOT RESPONDING | any | module timeout, the module's TLS command queue full, malformed reply, restart or WRITE stall |
| 18 | TLS VERSION REFUSED: 0xNNNN | OPEN | the ServerHello chose a version not offered (TLS 1.2 under REQUIRE_TLS13, or below 1.2), or a TLS 1.2 ServerHello carried version 0x0304 (TLS 1.3 claimed through the 1.2 path) |
| 19 | TLS DOWNGRADE DETECTED | OPEN | a TLS 1.2 ServerHello carrying the RFC 8446 4.1.3 downgrade sentinel |
| 81 | INVALID PARAMS | all | layout, lengths, tail grammar, name rule, not a TLS handle for `$23`, bad handle for `$24`, `$22` sequence error, no-reply bit on `$21`/`$24` |
| 82 | PARAMETER(S) OUT OF RANGE | all | trust > 2, reserved flag bit, all-zero pin, READ maxlen 0 or > 1472, CA total > 1472 |
| 84 | UNRESOLVED HOST | OPEN | as OPEN_TCP, also a 10 s DNS timeout |
| 85 | ERROR OPENING SOCKET | OPEN | as OPEN_TCP |
| 86 | INTERNAL ERROR | any | |
| 87 | NO ENTROPY SOURCE | OPEN, START_TLS | no entropy source is on, so there is no random seed. Answered only at the module's OPEN (step 5), before anything is sent: the radio is off and the ADC source did not read back. The handle is always unchanged, so 87 never ends a handle. A source that is lost after the OPEN is answered as `13,TLS HANDSHAKE FAILED: NO ENTROPY` and the handle is gone, as for every 13: only a random draw that lands inside a radio change, or after a failed readback, finds no source (a finished radio stop leaves the ADC source on; a voltage read, on a product that has one, only delays a draw while its hold of the entropy gate stays under the 60 ms a draw waits, and a longer hold fails the draw. On the Ultimate 64 Elite II and the C64 Ultimate a read with the radio on holds the gate shared and delays no draw; only with the radio off, when the read switches the ADC source off, can a long hold fail one. `raw_u64` has no voltage read). A draw that finds the entropy gate busy for that whole wait, which on `raw_u64` means a radio change in progress, is answered the same way, `13,TLS HANDSHAKE FAILED: NO ENTROPY`, even with the source on. A radio change is also started implicitly, by a `CMD_WIFI_IS_CONNECTED` on an Ultimate without the radio switch and by the WiFi connector when it enables a disabled radio. A radio change or a voltage read never waits for the handshake's computing: each draw holds the source only for itself |
| 90 | TLS NOT AVAILABLE | OPEN, START_TLS, TRUST | the module's application has not been detected (no module, or it has not answered yet), a module image without TLS, or a build without TLS. A radio that is off is not a cause: the module answers then and seeds from its ADC source, and an OPEN succeeds; only an ADC source that failed its readback ends in 87 |
| 91 | TLS SESSIONS IN USE | OPEN, START_TLS | both table entries are used, failed ones included; none is ever evicted |
| 92 | NO TRUSTED TIME | OPEN, START_TLS | BUNDLE and CUSTOM need a trusted clock; PIN does not |
| 93 | CERTIFICATE NOT TRUSTED: 0xNNNNNNNN | OPEN | chain not trusted, bad signature, weak key or hash, bad key usage; `0xFFFFFFFF` when verification did not complete |
| 94 | CERTIFICATE NAME MISMATCH: 0xNNNNNNNN | OPEN | the certificate is not for the server name |
| 95 | CERTIFICATE EXPIRED: 0xNNNNNNNN | OPEN | expired or not yet valid by the trusted clock |
| 96 | PINNED KEY MISMATCH | OPEN | PIN only: the leaf key is not the pinned key |
| 97 | CUSTOM CA INVALID: -0xNNNN, CUSTOM CA REJECTED: RSA KEY < 2048, CURVE or NOT A CA, NO CUSTOM CA | TRUST, OPEN | the upload did not parse or was refused when uploaded, or CUSTOM without a loaded CA the module holds |

Where a chain is both untrusted and has the wrong name, the answer is 94. Only the first two digits are the code: a
client matches on those.

## Trust modes and flags

| Trust | Verifies against |
|---|---|
| 0 BUNDLE | the Mozilla root store built into the module (`software/u64ctrl/ca/cacert.pem`, the list the control module trusts too) |
| 1 CUSTOM | the one CA uploaded with `$22`, and nothing else |
| 2 PIN | the SHA-256 of the server leaf's SubjectPublicKeyInfo. The certificate chain and name are not checked; key usage and extended key usage still are |

There is no mode without verification. BUNDLE and CUSTOM need a trusted time, so 92 until the SNTP clock is set.

<!-- begin: the back end on this processor (bench builds) -->
### The back end on this processor

Notes on the engine that runs on the Ultimate itself (`software/system/tls_port`, back end
`software/io/wifi/tls_local.cc`; only a C64 Ultimate built with `TLS_SOFT=mbedtls`, `wolfssl` or `both` has it), where
it differs from the module's. It comes on two libraries: Mbed TLS (`tls_engine.c`) and wolfSSL (`tls_engine_wolf.c`).
Times are estimates: none has been measured on a device.

What a server's certificates may cost is limited (`software/system/tls_verify_guard.h`):

- The server's list may hold at most 6 certificates and 12 KiB of them. A longer list is
  `93,CERTIFICATE NOT TRUSTED: 0x00000100`, refused before the first certificate is parsed.
- One handshake verifies at most 16 signatures, and at most 4.5 s of them by estimate (an RSA-4096 signature counts
  0.85 s, so at most 5 of those). A signature past the limit counts as bad.
- The worst one call of the library can cost a server's choosing is so, by estimate, 4.5 s of signatures and the
  reading of a list within the limits (thousands of subject alternative names): about 4.5 s with Mbed TLS, up to 5.2 s
  with wolfSSL, which reads the names more often. Every signature tried also hashes what it signs again.
- No secp521r1 signature is verified. A secp521r1 certificate that the chain does not need is read and ignored. A
  chain that needs one is `93,CERTIFICATE NOT TRUSTED: 0x00000008` (`95` if a certificate on the way is also out of
  date). ecdsa_secp521r1_sha512 is not offered, so a server whose own key is secp521r1 answers with an alert
  (`14,TLS ALERT RECEIVED: 40`). `$22` refuses a secp521r1 CA (`97,CUSTOM CA REJECTED: CURVE`). The list offered is
  0403 0503 0806 0805 0804 0601 0501 0401; a TLS 1.2 server that signs with ECDSA and SHA-512 only does not connect.
- An RSA key of a server, an intermediate or a root, a pinned one included, has 2048 to 4096 bits and an odd public
  exponent from 3 to 65537; any other is not used (`93 ... 0x00010000` for the server's own). `$22` refuses such a CA
  (`97,CUSTOM CA REJECTED: RSA KEY < 2048`, the reason for every one of these rules).
- A CA below the trust anchor whose extended key usage names neither serverAuth nor anyExtendedKeyUsage is refused
  (`93 ... 0x00001000`).
- A wildcard directly under a top level name (`*.test`) covers no name.
- Name constraints are enforced, of every CA on the chain, the trust anchor included, for DNS names (and the common
  name of a certificate without one) and IP addresses (`93 ... 0x00000008`).
- None of this refuses any of the chains of the servers surveyed (at most 4 certificates, RSA up to 4096 bits,
  exponents 3 and 65537).

Times and codes:

- Verifying the server's chain happens in one call of the library, which cannot be cut short. An ABORT or a C64 reset
  takes effect when it returns. A handshake whose call ends past the 15 s limit answers 15 if the call succeeded, even
  though the server then has seen a complete handshake followed by a close; if the call ended in a refusal, the
  refusal's own code is answered.
- `$21` and `$24` can therefore take a few seconds longer than the [Timing](#timing) table says: wait 60 s before
  treating the interface as wedged.
- The first `$21`, `$24` or `$22` after power-on also tests the engine that computes the curves (about 190 ms).
- The library computes at the priority of the menu, so the menu goes on, more slowly, during a handshake; the UCI
  Server task and the network services come first.
- `87,NO ENTROPY SOURCE`: the TRNG gives nothing, or its words failed a health test (`software/system/trng_mbedtls.c`:
  one word over and over, a few values in turn, a counter, a cycle of up to 64 words). A failed health test lasts
  until the next start. The tests find a broken source; passing them says nothing about how much entropy a word has,
  which is not known: the words are the FPGA's CRC of its noise samples, and only those words have been
  measured.
- `17,TLS MODULE NOT RESPONDING`: also when there is no memory for the seed of a handshake, or the library or the
  engine's test failed.
- `90,TLS NOT AVAILABLE`: also on an FPGA without the field engine.

Random numbers (`software/system/trng_mbedtls.c`):

- UCI GET_RANDOM takes its bytes from the same source and hash, without a library: every 64 bytes of its reply are the
  SHA-512 of a label, a block number, a pool of 3,200 words made at its first request, 128 fresh words and the module's
  bytes of the block's own place in the reply, so that every byte depends on both sources
  ([`GET_RANDOM`](uci_network_target_random.md)). The blocks of a seed have no label, number or pool, and need the
  module's bytes in the first block only, as all of a seed goes into one generator. GET_RANDOM does not change what
  is known about that generator. The health tests are one for both: they judge the source, so a failure that
  GET_RANDOM meets stops TLS as well (bit 1 of byte 4 of `$23 $FF` goes to 0, while the refusals in byte 16 count
  only those of TLS), and the other way round.
- The SHA-512 is the library's in the Mbed TLS builds (`TLS_SOFT=mbedtls` or `both`) and the firmware's own
  (`software/system/trng_hash_builtin.c`) in all others: `none`, `wolfssl`, the Ultimate II+L and the TRNG test
  program. Both clear their state and working memory.
- The words of the TRNG are hashed with SHA-512, never combined otherwise, then go to the library's generator: with
  Mbed TLS through its SHA-512 entropy accumulator into its AES-256 CTR_DRBG, with wolfSSL into a Hash_DRBG
  that stays, from which the generator of each connection is seeded (`software/system/wolf_seed.c`).
- The first seed after power-on hashes 3,200 words (about 131 ms): 256 bits even at 0.1 bit of entropy per word.
  Before each handshake the generator is reseeded from 256 words (about 10 ms), which adds to its state.
- The WiFi module's random bytes, when it can be asked, are hashed in with the words. They are not counted: without
  them a handshake goes on and answers `00,OK`. Bytes 16..18 of `$23 $FF` show what happened:

| Byte of `$23 $FF` | Back end on this processor |
|---|---|
| 16 | bit 7: the generator holds bytes of the module; bits 0..6: refusals by a health test since power-on (127: or more) |
| 17 | TRNG words of the last seed or reseed, divided by 32 (8: a handshake's 256; 100: the first seed's 3,200) |
| 18 | bytes of the module in that seed or reseed (128, or 0 when the module was not there, busy or failed) |

All three are 0 before the first seed.

In both builds:

- BUNDLE checks the validity dates of the trust root too, which the module never does. This is deliberate and stricter.
  A root that is expired or not yet valid does not stand in the way of another path (a cross-signed certificate the
  server sends, or a second root of that name); 95 is answered only when no path within its dates exists.
- `$23 $FF` bytes 6-8 are 0.1, this back end's own version: there is no module application behind it. A test that
  expects a given module version does not apply to it.
  Bytes 12..13 are the longest single call of the engine since boot, ms, the start-up's test and the reseed included.
<!-- end: the back end on this processor -->

The Mbed TLS build:

- One reseed of the generator before each handshake, and every random draw first reads the TRNG, so a TRNG that stops
  is noticed by the next step that needs randomness (`13,TLS HANDSHAKE FAILED: NO ENTROPY`). A connection that is
  already up draws nothing. A TLS 1.3 handshake draws nothing after its ClientHello, so a TRNG that stops after that is
  not noticed by it.
- A certificate behind the server's own that the library cannot read (RSA over 4096 bits, a compressed EC point, a
  curve it was built without, an unknown critical extension) is left out; a chain that needs it is not trusted (`93`).
  The server's own, an unknown kind of key or two signature algorithms that differ refuse the list (`93`).
- A server name with an underscore or with a trailing dot does not match its certificate (94): Mbed TLS 4.1.2 is
  stricter than the module's 4.1.1.
- Name constraints on other forms (directory names, e-mail addresses, URIs) are not evaluated: a critical extension
  that holds one is refused, one that is not critical is passed over for that form. More than 128 permitted or excluded
  subtrees, or 16,384 comparisons of a name with a subtree, refuse the chain.
- A certificate of a CA's own name (a renewed key) counts against that CA's path length limit.

The wolfSSL build:

- One reseed of the connection's generator for a handshake, then a check before every later draw that the TRNG still
  gives words. Seeding it takes two batches of 256 words (at the open and at the first draw after it).
- A TLS 1.3 server whose own key is secp521r1 is `93,CERTIFICATE NOT TRUSTED: 0x00000008`, not an alert. A
  certificate with a compressed EC point that the chain does not need is left out.
- Only the certificates on the way from the server's certificate to its issuers are judged; others it sends (an expired
  one beside the good one, a duplicate) are left out. A certificate the library cannot decode at all (an Ed25519 key,
  say) refuses the list all the same (`93 ... 0xFFFFFFFF`).
- A certificate of a CA's own name (a renewed key) does not count against a path length limit, and the limit holds
  below it, a trusted root's own included. A CA of path length 0 with a renewed key of its own below it is refused,
  although RFC 5280 allows it.
- A root that has no subject key identifier is not found by a certificate that names its issuer's key by the usual
  SHA-1 identifier: the library derives a SHA-256 one (TWCA Global Root CA in the built-in table, and an uploaded CA
  of this kind).
- A server that splits the header of a handshake message across two records can fail the handshake (13).
- Name constraints on e-mail addresses, URIs and directory names are evaluated too.
- Server names: an IP address literal, a label ending in `-` or a last label of digits matches no certificate (94,
  nothing is sent). A wildcard does not cover a name that has a label in punycode (`xn--`) anywhere in it: such a
  server needs a certificate with the whole name.
- Unlike Mbed TLS it takes a trailing dot in the name asked or in the certificate, and an underscore.
- It refuses what Mbed TLS takes: an issuer name in another string type or letter case than the CA's subject, an
  authority key identifier that names another key, a serial number of 40 bytes, and a sent copy of a trusted RSA-4096
  root can use up the signature limit of a long RSA-4096 chain. SHA3 certificate signatures are the other way round.
- Of several certificates of one intermediate it picks one that can stand on the path; Mbed TLS takes the first of the
  name. An intermediate with the public key of the trusted CA itself is refused.

| Flag | Meaning |
|---|---|
| bit 0 REQUIRE_TLS13 | offer TLS 1.3 only. Clear: offer TLS 1.3 and hardened TLS 1.2 |
| bits 1-7 | reserved, answer 82 |

Policy of the module's client, for both versions:

- TLS 1.2 suites: ECDHE-ECDSA and ECDHE-RSA with AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 (`C02B C02C C02F C030
  CCA9 CCA8`). TLS 1.3 suites `1301 1302 1303`. No CBC, static key exchange, finite-field DH, PSK or SHA-1/MD5
  signatures.
- Key exchange groups, in order: x25519, secp256r1, secp384r1, secp521r1 (the engine on the Ultimate does not offer
  secp521r1 and verifies no secp521r1 signature, see above).
- TLS 1.2 offers the extended master secret and accepts a server without it; bit 0 of byte 7 tells which. No
  renegotiation, no client certificates, no session tickets or resumption: what the missing secret would matter for.
  `13,...: NO EMS` is answered only for a TLS 1.2 ServerHello that cannot be read for it.
- A TLS 1.3 KeyUpdate from the server is not supported (mbedTLS 4.1.1 treats it as an unexpected message): the READ or
  WRITE that meets it fails with `16,TLS SESSION FAILED: -0x7700` and the handle is closed. Servers send a KeyUpdate
  only near the record limit of the cipher, about 2^24 records, so a C64 transfer does not reach it.
- A ServerHello without `supported_versions` is 18 under REQUIRE_TLS13; in default mode it is 19 only when its random
  ends in the downgrade sentinel, else 13. A protocol_version alert is always 14 with 70.

## Timing

| Stage | Limit |
|---|---|
| module open | 5 s |
| DNS (inside `$21` only) | 10 s |
| TCP connect | 10 s |
| handshake | 15 s |
| `$21` or `$24` in total | 40 s; the command can take about 41 s before it answers |
| every other TLS command | 12 s at most |

A program waits at least 45 s for `$21` and `$24` and 12 s for the others before it treats the interface as wedged. Only
a C64 reset ends a command early.

## Builds without TLS

Builds other than those (the U2 family, and the RISC-V Ultimate 64 build, which has no WiFi module code) have the commands but no TLS:

- `$23 $FF` answers the 16-byte record with byte 4 = 0, byte 3 = `07` and byte 5 = `03`; byte 6..8 are 0.
- `$21` checks its layout (81) and otherwise answers 90, including trust > 2. `$24` answers 81 for a handle it does
  not own, else 90. `$22` answers 81 below 6 bytes, else 90 for every chunk, the clear included. `$25` answers one
  byte, 0, `00,OK`.
