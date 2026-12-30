/*
 * wolf_ecc_cb.h
 *
 * wolfCrypt crypto callback device for the field engine (ecc_fe.h, x25519_fe.h):
 * P-256 and P-384 key generation, ECDH and ECDSA verification, X25519 key
 * generation and shared secret. There is no ECDSA signing: the client has no
 * certificate of its own. It also takes AES-GCM, in software (wolf_gcm.h).
 *
 * Every failure of the engine code is an error of the wolfCrypt call. The build
 * has no software ECC (user_settings.h), so there is nothing to fall back to: an
 * operation that this device does not take, or that no device takes, fails with
 * NO_VALID_DEVID.
 *
 * RSA is done in software, but the device sees every RSA key first and refuses one
 * that has less than 2048 or more than 4096 bits in its modulus, or a public
 * exponent that is even, below 3 or above 65537 (3 and 65537 are what the 38
 * public servers looked at and the root table use, one root 43147). This holds for the keys of the leaf, of the
 * intermediates and of the trust anchors.
 *
 * All calls, wolfSSL's included, are made by one task. field_engine_lock() is a
 * mutex in a firmware with TLS in software (tls_platform.c) and empty elsewhere.
 */
#ifndef WOLF_ECC_CB_H
#define WOLF_ECC_CB_H

#include <stdint.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WOLF_ECC_DEVID 0x1541

#define WOLF_ECC_RSA_MAX_BITS     4096
#define WOLF_ECC_RSA_MAX_EXPONENT 65537

// What wolf_ecc_scrub_stack() clears below its caller. It has to reach further
// down than any connection call goes: the deepest one measured on rv32 (-Os) is
// wolf_ecc_read() with a KeyUpdate, 4,200 bytes; wolf_ecc_connect() with the roots
// of a table goes 3,864. 'make rv32depth' measures it again and fails when less
// than 512 bytes are left, 1,024 for the handshake with a table
#ifndef WOLF_ECC_SCRUB_BYTES
#define WOLF_ECC_SCRUB_BYTES 6144
#endif

enum { WOLF_ECC_P256, WOLF_ECC_P384, WOLF_ECC_CURVES };

// Operations that the engine completed. A signature that was checked and found
// wrong counts as completed.
typedef struct {
    uint32_t ec_keygen[WOLF_ECC_CURVES];
    uint32_t ecdh[WOLF_ECC_CURVES];
    uint32_t verify[WOLF_ECC_CURVES];
    uint32_t x25519_keygen;
    uint32_t x25519_shared;
    uint32_t failed; // operations taken by this device that returned an error
    int error;       // of the first of those, 0 when there was none
    uint32_t routed; // calls made without a device id that were sent here
    uint32_t aes_gcm; // AES-GCM done here, in software (wolf_gcm.h): a tag that
                      // did not match included
} wolf_ecc_stats_t;

// Enables the engine (known answer test) and registers the device. Call after
// wolfSSL_Init(). 'available' as for ecc_engine_enable(). Returns 0, or an error:
// then nothing is registered and no curve operation can succeed.
int wolf_ecc_register(int available);

// After an engine fault. The driver disables the engine for good when its status
// is wrong once, so from then on every handshake fails, and nothing here retries
// by itself. This call is the way back: it runs the known answer test again and,
// only when that passes, registers the device again. Call it on the task of the
// client, with no handshake under way. Returns 0, or an error: then nothing is
// registered. BAD_STATE_E before the first wolf_ecc_register().
int wolf_ecc_recover(void);
void wolf_ecc_unregister(void);

// Non zero while the device is registered and its engine has had no fault since its
// known answer test. No engine access.
int wolf_ecc_usable(void);

// Device id, cipher suites (TLS 1.3, then TLS 1.2 with ECDHE and AEAD; ChaCha20
// first in each), groups and verify callback of a context. TLS 1.2 is only
// offered by a context of wolfTLS_client_method(); one of
// wolfTLSv1_3_client_method() stays at 1.3. The callback passes over one kind of certificate only: an
// expired or badly signed (or signed with a hash this build lacks, SHA-1) CA certificate in the server's chain whose name and key
// a trusted CA has anyway, such as a cross certificate when both roots are loaded.
// Do not put another verify callback in its place.
int wolf_ecc_ctx_configure(WOLFSSL_CTX *ctx);
// After it, for a context of wolfTLSv1_3_client_method(): leaves the TLS 1.2 suites
// out of the ClientHello, which the library lists otherwise
int wolf_ecc_ctx_tls13_suites(WOLFSSL_CTX *ctx);

// Loads a trust anchor (one certificate, DER). Returns 0, or an error: one with an
// RSA key that the rule above does not allow is refused here (RSA_KEY_SIZE_E).
// Loaded by the library's own call, such an anchor is taken and verifies nothing.
// It first forgets the intermediates that earlier connections of the context
// brought: one of them with the key of this anchor would take its place and be
// forgotten later. The library cannot do that while a connection object of the
// context exists, under way or idle. Those connections are not touched: nothing
// is loaded and BAD_STATE_E is returned. Free them first.
int wolf_ecc_load_root(WOLFSSL_CTX *ctx, const unsigned char *der, long size);

// What a connection does when the certificates of the server are there, before
// any of them is verified. First the list is cut down to the way from the
// server's certificate to its issuers: a certificate that is not on it is not
// judged. Then choose(), if there is one, is called once with what is left (DER,
// the server's own first), to pick trust anchors for a context that holds none.
// The only thing it may do about trust is wolf_ecc_add_anchor(). The library
// then verifies the chain against the anchors, exactly as if they had been
// loaded at the start: no callback of this or of the application's says whether
// a chain is good. choose() returns 0, or an error, which fails the handshake.
// *anchors must outlive the handshake; ctx is filled in here.
typedef struct {
    int (*choose)(void *arg, const WOLFSSL_BUFFER_INFO *certs, int count);
    void *arg;
    WOLFSSL_CTX *ctx;
    int refused; // why the handshake was refused here: WOLF_ECC_CHAIN_*, 0: it was not
    // The one anchor of the context, DER, for its path length; NULL: not known (those that choose() adds are noted)
    const unsigned char *anchor;
    unsigned int anchor_len;
    unsigned char name_checked; // the connection has a name to match the server's certificate with
} wolf_ecc_anchors_t;

// A server's certificate list may hold this many certificates and bytes of them
// (the longest of the 38 public servers looked at: 4 and 6,577). A longer one is
// refused before the first of them is decoded, from the lengths in the message:
// TLS 1.3 by wolf_ecc_process_peer_certs() (status MAX_CHAIN_ERROR, a
// bad_certificate alert), TLS 1.2, where the message is in the clear, by the
// caller's wolf_ecc_list_walk() over what it receives. The chain check of the
// connection (anchors or pin) asks again
#define WOLF_ECC_CHAIN_MAX_CERTS 6
#define WOLF_ECC_CHAIN_MAX_BYTES 12288
#define WOLF_ECC_CHAIN_TOO_LONG  1
// A path length limit of a CA, a trust anchor's included, is exceeded on a way
// that holds a certificate of an issuer's own name (a renewed key), where the
// library loses the limit
#define WOLF_ECC_CHAIN_PATH_LENGTH 2
// The server's certificate has alternative names and no DNS name among them: the
// library would then match its common name
#define WOLF_ECC_CHAIN_NO_DNS_NAME 3
// A certificate on the way has a date that is none, a month 13 say: the
// library compares it all the same
#define WOLF_ECC_CHAIN_BAD_DATE 4
// The server's certificate says CA:TRUE and has no alternative names, and is not the trusted CA: the library would
// match its common name without holding it against name constraints
#define WOLF_ECC_CHAIN_CA_AS_SERVER 5

// Whether the body of a Certificate message (behind its handshake header) is
// over the limits. Reads nothing past len
int wolf_ecc_cert_list_too_long(const unsigned char *body, size_t len, int tls13);
// The same over the bytes a TLS 1.2 client receives, record by record, in pieces
// of any size, up to the ServerHelloDone. Zero it for a new connection. 1, from
// then on: over the limits, and the handshake is to be ended without giving the
// library the piece
typedef struct {
    uint32_t record;  // bytes left of the record
    uint32_t message; // of the handshake message
    uint32_t skip;    // of what is passed over
    uint32_t bytes;   // of the certificates so far
    uint8_t rec[5], head[4];
    uint8_t rec_got, got, rec_type, type, count, state, over, done, listed; // listed: a Certificate message began
} wolf_ecc_list_walk_t;
int wolf_ecc_list_walk(wolf_ecc_list_walk_t *walk, const unsigned char *data, size_t len);
// What tls13.c calls in place of ProcessPeerCerts(), see above
int wolf_ecc_process_peer_certs(WOLFSSL *ssl, byte *input, word32 *inOutIdx, word32 size);
// Whether it has been called since the last time this was asked
int wolf_ecc_list_seen(void);

// The check of a certificate's own signature that the library makes while it parses one is not made (wolf_ecc_cb.c,
// self_check()): it carries no trust, so it costs nothing here either.
//
// What one handshake may spend on signatures: this many verifications, and this
// many milliseconds by the estimates of wolf_ecc_cb.c. One more is refused
// (the verification fails) and 'refused' is set. Zero it for a new handshake
#define WOLF_ECC_VERIFY_MAX_COUNT   16
#define WOLF_ECC_VERIFY_MAX_COST_MS 4500 // and the rest of that call stays under 5 s, as for the Mbed TLS engine
typedef struct {
    uint16_t verifications;
    uint16_t cost_ms;
    uint8_t refused;
} wolf_ecc_budget_t;
// The verifications from now on are counted there, those of the certificate
// calls of this file included. NULL: none is counted or refused. One for all
// connections: set it around the calls of one handshake
void wolf_ecc_set_budget(wolf_ecc_budget_t *budget);

// After wolf_ecc_connection_new(ctx, &ssl), before the handshake. 0, or an error:
// then free the connection
int wolf_ecc_connection_anchors(WOLFSSL_CTX *ctx, WOLFSSL *ssl, wolf_ecc_anchors_t *anchors);
// From inside choose() only (BAD_STATE_E elsewhere): as wolf_ecc_load_root(), and
// refused for the same reasons, the dates included
int wolf_ecc_add_anchor(const unsigned char *der, long size);

// wolfSSL_new() for this client: use it for every connection. It first forgets the
// intermediates that earlier connections of the context brought, which would
// otherwise stand in for certificates that a later server does not send, past
// their expiry too, and stay on the heap.
//
// One connection object per context at a time. The library cannot forget them
// while another one exists, whether it is in its handshake, established and idle,
// or failed and not yet freed. wolfSSL_free() it first, or use a second context.
//
// It also makes the key shares of the first ClientHello, X25519MLKEM768 and then
// X25519 (WOLF_GLUE_NO_PQ: X25519 alone), so this is where the first engine
// operations of a connection run. The application does not choose key shares:
// wolfSSL_UseKeyShare() and wolfSSL_NoKeyShares() are poisoned below, so that no
// key is made outside this call and its scrub. (A second call for a group that
// has its share makes nothing: residue_test, mlkem_key_wiped().)
// The task needs 5.5 KB of stack below this call, as for the ones below.
//
// Returns 0 with the object in *ssl, or an error with NULL there:
//   BAD_STATE_E   another connection object of the context exists
//   MEMORY_E      wolfSSL_new() failed; it gives no reason, memory is the usual one
//   other         a key share was not made; wolf_ecc_stats()->error says why if
//                 it was the device
int wolf_ecc_connection_new(WOLFSSL_CTX *ctx, WOLFSSL **ssl);

// A connection on which a call has failed for good keeps what it had derived
// until it is freed: wolfSSL_free() it at once.
//
// wolfSSL_connect(), wolfSSL_read(), wolfSSL_write(), wolfSSL_shutdown() and
// wolfSSL_update_keys() of this client: use these. The AES key setup inside them (in the handshake, and on a KeyUpdate) leaves the
// GHASH key and round keys on the stack; these clear it on the way out. The task
// needs 5.5 KB of stack below the call. After another call that derives
// keys, call wolf_ecc_scrub_stack() from the same function. These also wipe the TLS 1.2 master secret that the library would keep
// in the session object once a handshake is done.
// TLS 1.2 renegotiation: every HelloRequest of the server after the handshake is
// answered with the no_renegotiation warning and the connection stays up, up to
// HELLO_REQUESTS_ALLOWED of them. The next one closes it: a fatal
// unexpected_message alert, and wolf_ecc_read() and wolf_ecc_write() fail with
// DUPLICATE_MSG_E from then on. This takes the last ex_data slot of the object
// (MAX_EX_DATA - 1), which the application leaves alone. One in the middle of the
// first handshake ends it (the library's refusal).
#define HELLO_REQUESTS_ALLOWED 4

int wolf_ecc_connect(WOLFSSL *ssl);
int wolf_ecc_read(WOLFSSL *ssl, void *data, int size);
int wolf_ecc_write(WOLFSSL *ssl, const void *data, int size);
// wolfSSL_shutdown() (sends close_notify) and wolfSSL_update_keys(), clearing the stack like the above
int wolf_ecc_shutdown(WOLFSSL *ssl);
int wolf_ecc_update_keys(WOLFSSL *ssl);
void wolf_ecc_scrub_stack(void);

// The group of the handshake as TLS numbers it (29 X25519, 4588 X25519MLKEM768),
// for both versions; 0 before the handshake is done, or for one not offered
int wolf_ecc_group(const WOLFSSL *ssl);

// Told about the certificates of a server as they are checked: what the check
// verdict is for the one at 'depth' (0 is the server's own), after the rule of
// wolf_ecc_ctx_configure() has had its say. certs[0..count-1] are the DER
// certificates the server sent, the server's own first. It is told, and cannot
// change the verdict. NULL: nobody is told. One for all connections: set it
// around the call that handshakes.
typedef void (*wolf_ecc_cert_observer_t)(void *arg, int accepted, int error, int depth,
                                         const WOLFSSL_BUFFER_INFO *certs, int count);
void wolf_ecc_set_cert_observer(wolf_ecc_cert_observer_t observer, void *arg);

// PIN: the key of the server's own certificate is its identity. For one connection, after wolf_ecc_connection_new()
// and before the first wolf_ecc_connect(), this takes the place of the context's verify callback. It accepts the
// server's certificate only when SHA-256 of its SubjectPublicKeyInfo is pin[] and its key usage and extended key usage
// allow a TLS server, and then although no root vouches for it (ASN_NO_SIGNER_E, the one finding passed over);
// anything else the library reports stays a failure. No name is to be checked (no wolfSSL_check_domain_name()), and
// no root needs to be loaded. The library still checks that the server holds the key: the handshake signature.
// The caller sets pin[] and zeroes the rest; *state must live as long as the connection object. After a handshake that
// succeeded, require leaf_seen: a certificate that the callback never saw was not compared
typedef struct {
    unsigned char pin[32];
    unsigned char spki[32]; // of the server's certificate
    unsigned char leaf_seen; // it was accepted
    unsigned char mismatch;  // another key than pin[]
    unsigned char usage;     // WOLF_ECC_CERT_KEY_USAGE | WOLF_ECC_CERT_EXT_KEY_USAGE
    int error;               // why the certificate was refused, 0: it was not
} wolf_ecc_pin_t;
int wolf_ecc_connection_pin(WOLFSSL *ssl, wolf_ecc_pin_t *state);

// For an application that reports on certificates. None of these verifies
// anything, and none may be taken as a reason to accept.

// Whether a certificate is fit to be given to wolf_ecc_load_root() as a trust
// anchor: WOLF_ECC_CA_OK, one of the reasons below, or a negative wolfCrypt
// error when it is no certificate. Its dates are not looked at
enum { WOLF_ECC_CA_OK, WOLF_ECC_CA_RSA_SHORT, WOLF_ECC_CA_CURVE, WOLF_ECC_CA_NOT_CA };
int wolf_ecc_ca_check(const unsigned char *der, unsigned int len);
// What is wrong with a server certificate by itself: a set of WOLF_ECC_CERT_*.
// name NULL: not asked. The time is wolf_glue_time(). -1: not read
#define WOLF_ECC_CERT_NAME    1
#define WOLF_ECC_CERT_EXPIRED 2
#define WOLF_ECC_CERT_FUTURE  4
// Key usage without digitalSignature, extended key usage without serverAuth: an extension that is absent allows both
#define WOLF_ECC_CERT_KEY_USAGE     8
#define WOLF_ECC_CERT_EXT_KEY_USAGE 16
int wolf_ecc_cert_faults(const unsigned char *der, unsigned int len, const char *name);
// Whether the anchor's key verifies the signature of the certificate, the dates of both aside: 1, or 0 also when it
// cannot be found out. For a chain that was refused because its anchor is out of date
int wolf_ecc_signed_by(const unsigned char *der, unsigned int len, const unsigned char *anchor,
                       unsigned int anchor_len);
// Whether the issuer name of a certificate is the subject name of an anchor
int wolf_ecc_names_issuer(const unsigned char *der, unsigned int len,
                          const unsigned char *anchor, unsigned int anchor_len);
// SHA-256 of the SubjectPublicKeyInfo of a certificate. 0, or an error
int wolf_ecc_spki_sha256(const unsigned char *der, unsigned int len, unsigned char out[32]);

// Whether the master secret of this connection is bound to its handshake: 1 for
// TLS 1.3, and for TLS 1.2 when the extended master secret (RFC 7627) was
// negotiated; 0 for TLS 1.2 without it, and before the handshake is done.
int wolf_ecc_ems(const WOLFSSL *ssl);

// To say why a handshake failed: wolfSSL reports any error in the check of a
// certificate as -155 (ASN_SIG_CONFIRM_E), a forged signature and a faulty engine
// alike. Clear before the handshake and read 'error' after it:
//   WC_HW_E          the engine: wolf_ecc_recover(). It gives this for every
//                    operation from then on
//   MEMORY_E         no memory for an operation
//   RSA_KEY_SIZE_E   an RSA key that the rule above does not allow
//   other            the device refused what the server sent
//   0                the device completed all it was given: the refusal is about
//                    what the server sent. A fault of the engine that no check of
//                    the driver sees also ends here
const wolf_ecc_stats_t *wolf_ecc_stats(void);
void wolf_ecc_stats_clear(void);

// The device function, for a test that puts itself in front of it
int wolf_ecc_cb(int devId, wc_CryptoInfo *info, void *ctx);

#ifdef __cplusplus
}
#endif

// A file that includes this header cannot name the functions that the wrappers
// and wolf_ecc_connection_new() stand for, nor their relatives, nor the calls
// that would keep secrets or reuse an object: the compiler stops at them. The
// device cannot clear for them, because the key setup runs after its last call
// of the operation. This does not reach a file that leaves this header out.
// CARRY-wolfssl.md lists every entry point of the library and why.
#ifndef WOLF_ECC_ALLOW_DIRECT_CALLS
#pragma GCC poison wolfSSL_connect wolfSSL_connect_TLSv13 wolfSSL_connect_cert wolfSSL_negotiate
#pragma GCC poison wolfSSL_read wolfSSL_write wolfSSL_read_ex wolfSSL_write_ex wolfSSL_peek wolfSSL_recv
#pragma GCC poison wolfSSL_send wolfSSL_shutdown wolfSSL_SendUserCanceled wolfSSL_update_keys
#pragma GCC poison wolfSSL_UseKeyShare wolfSSL_NoKeyShares wolfSSL_clear wolfSSL_make_eap_keys
#pragma GCC poison wolfSSL_KeepHandshakeResources wolfSSL_UseSecureRenegotiation
#pragma GCC poison wolfSSL_CTX_UseSecureRenegotiation
#pragma GCC poison wolfSSL_SetChainVerifyCb wolfSSL_CTX_SetChainVerifyCb
#endif

#endif
