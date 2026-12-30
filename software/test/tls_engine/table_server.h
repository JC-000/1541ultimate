/* table_server.h: the local TLS server of engine_table.c, an OpenSSL one in the same process behind memory buffers, so
 * that it shares no code with the engine under test; and the certificates it and the table use, made at run time. */
#ifndef TABLE_SERVER_H
#define TABLE_SERVER_H

#include <stddef.h>
#include <stdint.h>

typedef enum { KEY_P256, KEY_P384, KEY_P521, KEY_RSA1024, KEY_RSA2048, KEY_RSA3072, KEY_RSA4096,
               KEY_RSA_LONG_E /* 2048 bits, public exponent 65539 */, KEY_TYPES } key_type_t;

typedef struct cert cert_t;

#define DAY 86400L

// A certificate for a fresh or cached key of this type. issuer NULL: self-signed. san NULL: none. Not before
// now + from_s, not after now + to_s. md: "SHA256", "SHA384" or "SHA512"; with "PSS-" before it, an RSA issuer signs
// with PSS instead of PKCS#1 v1.5
cert_t *cert_make(const char *cn, key_type_t key, const cert_t *issuer, const char *san, int is_ca, long from_s,
                  long to_s, const char *md);
void cert_next_serial(long serial); // the next cert_make() takes this serial number, 0 included
// The next cert_make() takes these in place of its own. NULL: as usual; "": the extension is left out
typedef struct {
    const char *constraints, *key_usage, *ext_key_usage; // OpenSSL's syntax
    int unknown_critical;                                // adds a critical extension nobody knows
    int v1;                                              // an X.509 v1 certificate, without extensions
} cert_shape_t;
void cert_next_shape(const cert_shape_t *shape);
int cert_der(const cert_t *c, uint8_t *out, int max);
void cert_spki_sha256(const cert_t *c, uint8_t out[32]);
// A small certificate with a compressed P-521 key and a signature of one byte: what costs a square root to parse
cert_t *cert_compressed_p521(void);
// A certificate the client's library refuses to parse (its version is 5)
cert_t *cert_unparseable(void);

typedef struct {
    int version_min, version_max; // 0x0303, 0x0304
    const cert_t *leaf, *inter;   // inter may be NULL
    const cert_t *more[8];        // sent after inter, in this order; each may be NULL
    const char *ciphers12;        // OpenSSL names; NULL: the default
    const char *suites13;
    const char *groups;           // NULL: the default
    const char *sigalgs;          // what the server may sign with; NULL: the default
    int no_ems;                   // TLS 1.2: does not echo extended_master_secret
    int server_order;             // the server's order of suites and signature algorithms wins, not the client's
} server_cfg_t;

typedef struct server server_t;

server_t *server_new(const server_cfg_t *cfg);
// One more certificate for the list, beyond what server_cfg_t holds; before the server answers
void server_chain_add(server_t *s, const cert_t *c);
void server_free(server_t *s);
void server_put(server_t *s, const uint8_t *data, int len); // ciphertext from the client
int server_get(server_t *s, uint8_t *out, int max);         // ciphertext for the client
// Handshakes, then reads what there is into plain. Returns the plaintext length, or -1 after an error
int server_run(server_t *s, uint8_t *plain, int max);
int server_write(server_t *s, const uint8_t *data, int len);
void server_close_notify(server_t *s);
int server_established(const server_t *s);
int server_got_close_notify(const server_t *s);
const char *server_sni(const server_t *s);
// What the server signed the handshake with. *hash: 256, 384 or 512; *pss: 1 for RSA-PSS. 0 when it did not sign
int server_signature(const server_t *s, int *hash, int *pss);
// TLS 1.2: sends a HelloRequest
int server_renegotiate(server_t *s);
int server_client_hellos(const server_t *s);   // how many the server has received
int server_got_no_renegotiation(const server_t *s);

// The two below change what the server signed, which a server cannot be told to do with SHA-1. flight is what it sent in
// answer to the ClientHello (hello: that record), *len its length, room for max. hash: "SHA1" or "SHA256". 0: not found
// TLS 1.2: signs the ServerKeyExchange again, with the leaf's key
int server_resign_key_exchange(const cert_t *leaf, const char *hash, const uint8_t *hello, uint8_t *flight, int *len,
                               int max);
// TLS 1.3 with TLS_AES_128_GCM_SHA256: signs CertificateVerify again and renews the Finished that follows it
int server_resign_certificate_verify(const server_t *s, const cert_t *leaf, const char *hash, const uint8_t *hello,
                                     int hello_len, uint8_t *flight, int *len, int max);

#endif
