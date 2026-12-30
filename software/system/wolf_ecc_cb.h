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
 * that has less than 2048 bits in its modulus, or a public exponent that is even,
 * below 3 or longer than 32 bits. This holds for the keys of the leaf, of the
 * intermediates and of the trust anchors.
 *
 * All calls, wolfSSL's included, are made by one task. field_engine_lock() is
 * still empty.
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

// What wolf_ecc_scrub_stack() clears below its caller. It has to reach further
// down than any connection call goes: the deepest one measured on rv32 (-Os) is
// wolf_ecc_read() with a HelloRequest, 4,024 bytes. 'make rv32depth' measures it
// again and fails when less than 512 bytes are left
#ifndef WOLF_ECC_SCRUB_BYTES
#define WOLF_ECC_SCRUB_BYTES 5120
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

// Device id, cipher suites (TLS 1.3, then TLS 1.2 with ECDHE and AEAD; ChaCha20
// first in each), groups and verify callback of a context. TLS 1.2 is only
// offered by a context of wolfTLS_client_method(); one of
// wolfTLSv1_3_client_method() stays at 1.3. The callback passes over one kind of certificate only: an
// expired or badly signed CA certificate in the server's chain whose name and key
// a trusted CA has anyway, such as a cross certificate when both roots are loaded.
// Do not put another verify callback in its place.
int wolf_ecc_ctx_configure(WOLFSSL_CTX *ctx);

// Loads a trust anchor (one certificate, DER). Returns 0, or an error: one with an
// RSA key that the rule above does not allow is refused here (RSA_KEY_SIZE_E).
// Loaded by the library's own call, such an anchor is taken and verifies nothing.
// It first forgets the intermediates that earlier connections of the context
// brought: one of them with the key of this anchor would take its place and be
// forgotten later. The library cannot do that while a connection object of the
// context exists, under way or idle. Those connections are not touched: nothing
// is loaded and BAD_STATE_E is returned. Free them first.
int wolf_ecc_load_root(WOLFSSL_CTX *ctx, const unsigned char *der, long size);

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
int wolf_ecc_shutdown(WOLFSSL *ssl);
int wolf_ecc_update_keys(WOLFSSL *ssl);
void wolf_ecc_scrub_stack(void);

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
#endif

#endif
