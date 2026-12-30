/* table_server.c: see table_server.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "table_server.h"

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define HAS_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(HAS_ASAN)
#include <sanitizer/allocator_interface.h>
size_t server_heap_live(void) { return __sanitizer_get_current_allocated_bytes(); }
#else
size_t server_heap_live(void) { return 0; }
#endif

#define MUST(x) do { if (!(x)) { printf("server: %s:%d: %s\n", __FILE__, __LINE__, #x); \
                                 ERR_print_errors_fp(stdout); exit(2); } } while (0)

struct cert {
    X509 *x;
    EVP_PKEY *key;
};

struct server {
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *in, *out;
    int failed;
    int hellos, no_renegotiation;
    char sni[256];
    int repack, repacked;
    uint8_t secret[64]; // SERVER_HANDSHAKE_TRAFFIC_SECRET, for repack
    int secret_len;
};

// Keys are reused between certificates of a type: an RSA-4096 key takes a while. A self-signed root of another
// name with the same key is still another anchor, and "another root" uses slot 1. An intermediate has a key of its own
// (slot 2), as real ones do.
static EVP_PKEY *key_of(key_type_t type, int slot)
{
    static EVP_PKEY *keys[KEY_TYPES][16];
    if (!keys[type][slot]) {
        EVP_PKEY *k = NULL;
        switch (type) {
        case KEY_P256: k = EVP_EC_gen("P-256"); break;
        case KEY_P384: k = EVP_EC_gen("P-384"); break;
        case KEY_P521: k = EVP_EC_gen("P-521"); break;
        case KEY_BP256: k = EVP_EC_gen("brainpoolP256r1"); break;
        case KEY_RSA1024: k = EVP_RSA_gen(1024); break;
        case KEY_RSA2048: k = EVP_RSA_gen(2048); break;
        case KEY_RSA3072: k = EVP_RSA_gen(3072); break;
        default: k = EVP_RSA_gen(4096); break;
        }
        MUST(k);
        keys[type][slot] = k;
    }
    return keys[type][slot];
}

static void add_ext(X509 *x, X509 *issuer, int nid, const char *value)
{
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    MUST(e);
    MUST(X509_add_ext(x, e, -1));
    X509_EXTENSION_free(e);
}

static long forced_serial = -1;
static const char *forced_eku, *forced_ku, *forced_bc, *forced_nc;

void cert_next_constraints(const char *value)
{
    forced_bc = value;
}

void cert_next_name_constraints(const char *value)
{
    forced_nc = value;
}
static int forced_slot = -1, forced_ids;
static const char *forced_skid;

void cert_next_key_slot(int slot)
{
    MUST((slot >= 0) && (slot < 16));
    forced_slot = slot;
}

void cert_next_key_ids(const char *skid)
{
    forced_ids = 1;
    forced_skid = skid;
}

void cert_next_key_usage(const char *ku)
{
    forced_ku = ku;
}

void cert_next_eku(const char *eku)
{
    forced_eku = eku;
}

void cert_next_serial(long serial)
{
    forced_serial = serial;
}

cert_t *cert_make(const char *cn, key_type_t type, const cert_t *issuer, const char *san, int is_ca, long from_s,
                  long to_s, const char *md)
{
    static long serial = 1;
    cert_t *c = calloc(1, sizeof(*c));
    MUST(c);
    c->key = key_of(type, (forced_slot >= 0) ? forced_slot : strstr(cn, "other") ? 1 : strstr(cn, "inter") ? 2 : 0);
    forced_slot = -1;
    c->x = X509_new();
    MUST(c->x);
    X509_set_version(c->x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c->x), (forced_serial >= 0) ? forced_serial : serial++);
    forced_serial = -1;
    X509_gmtime_adj(X509_getm_notBefore(c->x), from_s);
    X509_gmtime_adj(X509_getm_notAfter(c->x), to_s);
    X509_NAME *name = X509_get_subject_name(c->x);
    MUST(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0));
    X509_set_issuer_name(c->x, issuer ? X509_get_subject_name(issuer->x) : name);
    MUST(X509_set_pubkey(c->x, c->key));
    X509 *signer = issuer ? issuer->x : c->x;
    add_ext(c->x, signer, NID_basic_constraints,
            forced_bc ? forced_bc : is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    forced_bc = NULL;
    if (forced_nc) {
        add_ext(c->x, signer, NID_name_constraints, forced_nc);
        forced_nc = NULL;
    }
    add_ext(c->x, signer, NID_key_usage,
            forced_ku ? forced_ku : is_ca ? "critical,keyCertSign" : "critical,digitalSignature");
    forced_ku = NULL;
    if (forced_ids) {
        add_ext(c->x, signer, NID_subject_key_identifier, forced_skid ? forced_skid : "hash");
        if (issuer && (X509_get_ext_by_NID(issuer->x, NID_subject_key_identifier, -1) >= 0)) {
            add_ext(c->x, signer, NID_authority_key_identifier, "keyid:always");
        }
        forced_ids = 0;
    }
    if (san) {
        char value[300];
        snprintf(value, sizeof(value), "DNS:%s", san);
        add_ext(c->x, signer, NID_subject_alt_name, value);
    }
    if (forced_eku) {
        add_ext(c->x, signer, NID_ext_key_usage, forced_eku);
        forced_eku = NULL;
    }
    EVP_PKEY *signer_key = issuer ? issuer->key : c->key;
    if (!strncmp(md, "PSS-", 4)) {
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        EVP_PKEY_CTX *p = NULL;
        MUST(m && EVP_DigestSignInit(m, &p, EVP_get_digestbyname(md + 4), NULL, signer_key) == 1);
        MUST(EVP_PKEY_CTX_set_rsa_padding(p, RSA_PKCS1_PSS_PADDING) == 1);
        MUST(EVP_PKEY_CTX_set_rsa_pss_saltlen(p, RSA_PSS_SALTLEN_DIGEST) == 1);
        MUST(X509_sign_ctx(c->x, m));
        EVP_MD_CTX_free(m);
    } else {
        MUST(X509_sign(c->x, signer_key, EVP_get_digestbyname(md)));
    }
    return c;
}

int cert_der(const cert_t *c, uint8_t *out, int max)
{
    int n = i2d_X509(c->x, NULL);
    MUST((n > 0) && (n <= max));
    unsigned char *p = out;
    return i2d_X509(c->x, &p);
}

int cert_der_subject(const uint8_t *der, int len, int *n)
{
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, len);
    MUST(x);
    unsigned char *name = NULL;
    *n = i2d_X509_NAME(X509_get_subject_name(x), &name);
    MUST(*n > 0);
    int at = -1;
    // The last match: of a self signed certificate the issuer comes first
    for (int i = 0; i + *n <= len; i++) {
        if (!memcmp(der + i, name, (size_t)*n)) {
            at = i;
        }
    }
    MUST(at >= 0);
    OPENSSL_free(name);
    X509_free(x);
    return at;
}

void cert_spki_sha256(const cert_t *c, uint8_t out[32])
{
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(c->key, &der);
    unsigned int len = 0;
    MUST((n > 0) && EVP_Digest(der, n, out, &len, EVP_sha256(), NULL));
    OPENSSL_free(der);
}

static int sni_seen(SSL *ssl, int *alert, void *arg)
{
    server_t *s = arg;
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    (void)alert;
    snprintf(s->sni, sizeof(s->sni), "%s", name ? name : "");
    return SSL_TLSEXT_ERR_OK;
}

static void message_seen(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                         void *arg)
{
    server_t *s = arg;
    const uint8_t *b = buf;
    (void)version;
    (void)ssl;
    if (!write_p && (content_type == SSL3_RT_HANDSHAKE) && len && (b[0] == SSL3_MT_CLIENT_HELLO)) {
        s->hellos++;
    } else if (!write_p && (content_type == SSL3_RT_ALERT) && (len == 2) && (b[0] == SSL3_AL_WARNING) &&
               (b[1] == SSL_AD_NO_RENEGOTIATION)) {
        s->no_renegotiation++;
    }
}

// ---- repack: the handshake messages of the flight with the certificates in records of a chosen size ----

static void keylog(const SSL *ssl, const char *line)
{
    server_t *s = SSL_get_app_data(ssl);
    static const char label[] = "SERVER_HANDSHAKE_TRAFFIC_SECRET ";
    if (strncmp(line, label, sizeof(label) - 1)) {
        return;
    }
    const char *hex = strrchr(line, ' ') + 1;
    for (s->secret_len = 0; hex[0] && hex[1] && (s->secret_len < 64); hex += 2) {
        unsigned v;
        MUST(sscanf(hex, "%2x", &v) == 1);
        s->secret[s->secret_len++] = (uint8_t)v;
    }
}

// HKDF-Expand-Label of RFC 8446 7.1, with an empty context
static void expand(const server_t *s, const EVP_MD *md, const char *label, uint8_t *out, int len)
{
    uint8_t info[32] = { 0, (uint8_t)len, (uint8_t)(6 + strlen(label)), 't', 'l', 's', '1', '3', ' ' };
    int n = 9 + (int)strlen(label);
    memcpy(info + 9, label, strlen(label));
    info[n++] = 0;
    EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t got = (size_t)len;
    MUST(p && EVP_PKEY_derive_init(p) == 1);
    MUST(EVP_PKEY_CTX_set_hkdf_mode(p, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) == 1);
    MUST(EVP_PKEY_CTX_set_hkdf_md(p, md) == 1);
    MUST(EVP_PKEY_CTX_set1_hkdf_key(p, s->secret, s->secret_len) == 1);
    MUST(EVP_PKEY_CTX_add1_hkdf_info(p, info, n) == 1);
    MUST(EVP_PKEY_derive(p, out, &got) == 1);
    EVP_PKEY_CTX_free(p);
}

// One TLS 1.3 record under the server's handshake keys; returns the length of what comes out
static int seal(const server_t *s, int seq, const uint8_t *in, int n, uint8_t *out, int encrypt)
{
    const SSL_CIPHER *suite = SSL_get_current_cipher(s->ssl);
    const EVP_MD *md = SSL_CIPHER_get_handshake_digest(suite);
    const EVP_CIPHER *cipher = EVP_get_cipherbynid(SSL_CIPHER_get_cipher_nid(suite));
    MUST(md && cipher && s->secret_len);
    uint8_t key[32], iv[12], aad[5] = { 23, 3, 3 };
    expand(s, md, "key", key, EVP_CIPHER_get_key_length(cipher));
    expand(s, md, "iv", iv, 12);
    for (int i = 0; i < 4; i++) {
        iv[11 - i] ^= (uint8_t)(seq >> (8 * i));
    }
    int body = encrypt ? n : n - 16, len = 0, tail = 0;
    int record = encrypt ? n + 16 : n;
    aad[3] = (uint8_t)(record >> 8);
    aad[4] = (uint8_t)record;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    MUST(c && EVP_CipherInit_ex(c, cipher, NULL, key, iv, encrypt) == 1);
    MUST(EVP_CipherUpdate(c, NULL, &len, aad, 5) == 1);
    MUST(EVP_CipherUpdate(c, out, &len, in, body) == 1);
    if (!encrypt) {
        MUST(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in + body)) == 1);
    }
    MUST(EVP_CipherFinal_ex(c, out + len, &tail) == 1);
    if (encrypt) {
        MUST(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out + body) == 1);
    }
    EVP_CIPHER_CTX_free(c);
    return encrypt ? body + 16 : body;
}

// Rewrites a flight in place. TLS 1.3: its encrypted records (ServerHello and ChangeCipherSpec stay); TLS 1.2: all of
// its handshake records
static int repack(server_t *s, uint8_t *data, int n, int max)
{
    static uint8_t in[1 << 17], messages[1 << 16], plain[(1 << 14) + 256];
    int tls13 = SSL_version(s->ssl) == TLS1_3_VERSION;
    int type = tls13 ? 23 : 22;
    MUST(n <= (int)sizeof(in));
    memcpy(in, data, (size_t)n);
    int out = 0, total = 0, seq = 0, p = 0;
    for (; p + 5 <= n; p += 5 + ((in[p + 3] << 8) | in[p + 4])) {
        int len = (in[p + 3] << 8) | in[p + 4];
        if (in[p] != type) {
            MUST(!total); // nothing comes between or after the handshake records of a first flight
            memcpy(data + out, in + p, (size_t)(5 + len));
            out += 5 + len;
            continue;
        }
        if (tls13) {
            len = seal(s, seq++, in + p + 5, len, plain, 0);
            while (len && !plain[len - 1]) {
                len--;
            }
            MUST(len && (plain[--len] == 22));
        }
        MUST(total + len <= (int)sizeof(messages));
        memcpy(messages + total, tls13 ? plain : in + p + 5, (size_t)len);
        total += len;
    }
    MUST(total);
    seq = 0;
    for (int at = 0; at < total; at += s->repack) {
        int len = (total - at < s->repack) ? total - at : s->repack;
        MUST(out + len + 64 <= max);
        data[out] = (uint8_t)type;
        data[out + 1] = 3;
        data[out + 2] = 3;
        if (tls13) {
            memcpy(plain, messages + at, (size_t)len);
            plain[len] = 22;
            len = seal(s, seq++, plain, len + 1, data + out + 5, 1);
        } else {
            memcpy(data + out + 5, messages + at, (size_t)len);
        }
        data[out + 3] = (uint8_t)(len >> 8);
        data[out + 4] = (uint8_t)len;
        out += 5 + len;
    }
    return out;
}

server_t *server_new(const server_cfg_t *cfg)
{
    server_t *s = calloc(1, sizeof(*s));
    MUST(s);
    s->ctx = SSL_CTX_new(TLS_server_method());
    MUST(s->ctx);
    SSL_CTX_set_security_level(s->ctx, 0); // the rows with what a client must refuse
    MUST(SSL_CTX_set_min_proto_version(s->ctx, cfg->version_min));
    MUST(SSL_CTX_set_max_proto_version(s->ctx, cfg->version_max));
    if (cfg->ciphers12) {
        MUST(SSL_CTX_set_cipher_list(s->ctx, cfg->ciphers12));
    }
    if (cfg->suites13) {
        MUST(SSL_CTX_set_ciphersuites(s->ctx, cfg->suites13));
    }
    if (cfg->groups) {
        MUST(SSL_CTX_set1_groups_list(s->ctx, cfg->groups));
    }
    if (cfg->sigalgs) {
        MUST(SSL_CTX_set1_sigalgs_list(s->ctx, cfg->sigalgs));
    }
    if (cfg->no_ems) {
        SSL_CTX_set_options(s->ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
    }
    if (cfg->server_order) {
        SSL_CTX_set_options(s->ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    }
    if (cfg->client_cert) {
        SSL_CTX_set_verify(s->ctx, SSL_VERIFY_PEER |
                           ((cfg->client_cert == CLIENT_CERT_MANDATORY) ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
    }
    SSL_CTX_set_dh_auto(s->ctx, 1); // for the row that offers finite-field DH only
    MUST(SSL_CTX_use_certificate(s->ctx, cfg->leaf->x) == 1);
    MUST(SSL_CTX_use_PrivateKey(s->ctx, cfg->leaf->key) == 1);
    if (cfg->inter) {
        MUST(SSL_CTX_add1_chain_cert(s->ctx, cfg->inter->x) == 1);
    }
    for (int i = 0; i < 10; i++) {
        if (cfg->more[i]) {
            MUST(SSL_CTX_add1_chain_cert(s->ctx, cfg->more[i]->x) == 1);
        }
    }
    if (cfg->shown_key) {
        // The context has taken certificate and key as a pair; now the certificate changes under it
        MUST(X509_set_pubkey(cfg->leaf->x, cfg->shown_key->key));
        MUST(X509_sign(cfg->leaf->x, cfg->leaf->key, EVP_sha256()));
    }
    SSL_CTX_set_tlsext_servername_callback(s->ctx, sni_seen);
    SSL_CTX_set_tlsext_servername_arg(s->ctx, s);
    s->repack = cfg->repack;
    if (cfg->repack) {
        SSL_CTX_set_keylog_callback(s->ctx, keylog);
    }
    s->ssl = SSL_new(s->ctx);
    SSL_set_app_data(s->ssl, s);
    s->in = BIO_new(BIO_s_mem());
    s->out = BIO_new(BIO_s_mem());
    MUST(s->ssl && s->in && s->out);
    BIO_set_mem_eof_return(s->in, -1);
    SSL_set_bio(s->ssl, s->in, s->out);
    SSL_set_accept_state(s->ssl);
    SSL_set_msg_callback(s->ssl, message_seen);
    SSL_set_msg_callback_arg(s->ssl, s);
    return s;
}

void server_free(server_t *s)
{
    if (s) {
        SSL_free(s->ssl);
        SSL_CTX_free(s->ctx);
        free(s);
    }
    ERR_clear_error();
}

void server_put(server_t *s, const uint8_t *data, int len)
{
    if (len) {
        MUST(BIO_write(s->in, data, len) == len);
    }
}

int server_get(server_t *s, uint8_t *out, int max)
{
    int n = BIO_read(s->out, out, max);
    if (n <= 0) {
        return 0;
    }
    if (s->repack && !s->repacked && (n > 5)) {
        // The flight with the certificates: not a HelloRetryRequest, and for TLS 1.3 the one with encrypted records
        int has23 = 0, has_cert = 0;
        for (int p = 0; p + 5 <= n; p += 5 + ((out[p + 3] << 8) | out[p + 4])) {
            has23 |= out[p] == 23;
            has_cert |= (out[p] == 22) && (out[p + 5] == 11);
        }
        if (has23 || has_cert) {
            n = repack(s, out, n, max);
            s->repacked = 1;
        }
    }
    return n;
}

int server_run(server_t *s, uint8_t *plain, int max)
{
    int total = 0;
    if (s->failed) {
        return -1;
    }
    ERR_clear_error();
    for (;;) {
        int n = SSL_read(s->ssl, plain + total, max - total);
        if (n > 0) {
            total += n;
            if (total == max) {
                return total;
            }
            continue;
        }
        int e = SSL_get_error(s->ssl, n);
        if ((e == SSL_ERROR_WANT_READ) || (e == SSL_ERROR_ZERO_RETURN)) {
            return total;
        }
        s->failed = 1;
        ERR_clear_error();
        return total ? total : -1;
    }
}

int server_write(server_t *s, const uint8_t *data, int len)
{
    return SSL_write(s->ssl, data, len);
}

void server_close_notify(server_t *s)
{
    SSL_shutdown(s->ssl);
}

int server_established(const server_t *s)
{
    return !s->failed && SSL_is_init_finished(s->ssl);
}

int server_got_close_notify(const server_t *s)
{
    return (SSL_get_shutdown(s->ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
}

const char *server_sni(const server_t *s)
{
    return s->sni;
}

int server_signature(const server_t *s, int *hash, int *pss)
{
    int md = 0, type = 0;
    if (!SSL_get_signature_nid(s->ssl, &md) || !SSL_get_signature_type_nid(s->ssl, &type)) {
        return 0;
    }
    *hash = (md == NID_sha256) ? 256 : (md == NID_sha384) ? 384 : (md == NID_sha512) ? 512 : 0;
    *pss = (type == EVP_PKEY_RSA_PSS);
    return 1;
}

int server_renegotiate(server_t *s)
{
    return (SSL_renegotiate(s->ssl) == 1) && (SSL_do_handshake(s->ssl) == 1);
}

int server_client_hellos(const server_t *s)
{
    return s->hellos;
}

int server_got_no_renegotiation(const server_t *s)
{
    return s->no_renegotiation;
}

int server_got_client_cert(const server_t *s)
{
    return SSL_get0_peer_certificate(s->ssl) != NULL;
}
