/* table_server.c: see table_server.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "table_server.h"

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
    uint8_t traffic[32]; // TLS 1.3: the server's handshake traffic secret, of a SHA-256 suite
};

// Keys are reused between certificates of a type: an RSA-4096 key takes a while. A self-signed root of another
// name with the same key is still another anchor, and "another root" uses slot 1.
static EVP_PKEY *key_of(key_type_t type, int slot)
{
    static EVP_PKEY *keys[KEY_TYPES][2];
    if (!keys[type][slot]) {
        EVP_PKEY *k = NULL;
        switch (type) {
        case KEY_P256: k = EVP_EC_gen("P-256"); break;
        case KEY_P384: k = EVP_EC_gen("P-384"); break;
        case KEY_P521: k = EVP_EC_gen("P-521"); break;
        case KEY_RSA1024: k = EVP_RSA_gen(1024); break;
        case KEY_RSA2048: k = EVP_RSA_gen(2048); break;
        case KEY_RSA3072: k = EVP_RSA_gen(3072); break;
        case KEY_RSA_LONG_E: {
            EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
            BIGNUM *e = BN_new();
            MUST(x && e && BN_set_word(e, 65539) && EVP_PKEY_keygen_init(x) == 1 &&
                 EVP_PKEY_CTX_set_rsa_keygen_bits(x, 2048) == 1 && EVP_PKEY_CTX_set1_rsa_keygen_pubexp(x, e) == 1 &&
                 EVP_PKEY_keygen(x, &k) == 1);
            BN_free(e);
            EVP_PKEY_CTX_free(x);
            break;
        }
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
static cert_shape_t shape;

void cert_next_shape(const cert_shape_t *next)
{
    shape = *next;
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
    c->key = key_of(type, strstr(cn, "other") != NULL);
    c->x = X509_new();
    MUST(c->x);
    cert_shape_t mine = shape;
    memset(&shape, 0, sizeof(shape));
    X509_set_version(c->x, mine.v1 ? 0 : 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c->x), (forced_serial >= 0) ? forced_serial : serial++);
    forced_serial = -1;
    X509_gmtime_adj(X509_getm_notBefore(c->x), from_s);
    X509_gmtime_adj(X509_getm_notAfter(c->x), to_s);
    X509_NAME *name = X509_get_subject_name(c->x);
    MUST(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0));
    X509_set_issuer_name(c->x, issuer ? X509_get_subject_name(issuer->x) : name);
    MUST(X509_set_pubkey(c->x, c->key));
    X509 *signer = issuer ? issuer->x : c->x;
    const char *bc = mine.constraints ? mine.constraints : is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE";
    const char *ku = mine.key_usage ? mine.key_usage : is_ca ? "critical,keyCertSign" : "critical,digitalSignature";
    if (!mine.v1 && *bc) {
        add_ext(c->x, signer, NID_basic_constraints, bc);
    }
    if (!mine.v1 && *ku) {
        add_ext(c->x, signer, NID_key_usage, ku);
    }
    if (!mine.v1 && mine.ext_key_usage) {
        add_ext(c->x, signer, NID_ext_key_usage, mine.ext_key_usage);
    }
    if (mine.unknown_critical) {
        ASN1_OBJECT *o = OBJ_txt2obj("1.2.3.4.5", 1);
        ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
        MUST(o && value && ASN1_OCTET_STRING_set(value, (const unsigned char *)"\x05\x00", 2));
        X509_EXTENSION *e = X509_EXTENSION_create_by_OBJ(NULL, o, 1, value);
        MUST(e && X509_add_ext(c->x, e, -1));
        X509_EXTENSION_free(e);
        ASN1_OBJECT_free(o);
        ASN1_OCTET_STRING_free(value);
    }
    if (!mine.v1 && san) {
        char value[300];
        snprintf(value, sizeof(value), "DNS:%s", san);
        add_ext(c->x, signer, NID_subject_alt_name, value);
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

// CN=a, a compressed P-521 key, a signature of one byte: under 200 bytes
static cert_t *small_cert(int version)
{
    cert_t *c = calloc(1, sizeof(*c));
    MUST(c && (c->key = EVP_EC_gen("P-521")));
    MUST(EVP_PKEY_set_utf8_string_param(c->key, "point-format", "compressed") == 1);
    EVP_PKEY *signer = EVP_EC_gen("P-256");
    MUST(signer && (c->x = X509_new()));
    X509_set_version(c->x, version);
    ASN1_INTEGER_set(X509_get_serialNumber(c->x), 1);
    X509_gmtime_adj(X509_getm_notBefore(c->x), -DAY);
    X509_gmtime_adj(X509_getm_notAfter(c->x), DAY);
    X509_NAME *name = X509_get_subject_name(c->x);
    MUST(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"a", -1, -1, 0));
    MUST(X509_set_issuer_name(c->x, name) && X509_set_pubkey(c->x, c->key) && X509_sign(c->x, signer, EVP_sha256()));
    const ASN1_BIT_STRING *signature;
    X509_get0_signature(&signature, NULL, c->x);
    MUST(ASN1_BIT_STRING_set((ASN1_BIT_STRING *)signature, (unsigned char *)"\x55", 1));
    EVP_PKEY_free(signer);
    return c;
}

cert_t *cert_compressed_p521(void)
{
    return small_cert(0);
}

cert_t *cert_unparseable(void)
{
    return small_cert(4);
}

int cert_der(const cert_t *c, uint8_t *out, int max)
{
    int n = i2d_X509(c->x, NULL);
    MUST((n > 0) && (n <= max));
    unsigned char *p = out;
    return i2d_X509(c->x, &p);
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

static void key_seen(const SSL *ssl, const char *line)
{
    server_t *s = SSL_get_app_data(ssl);
    static const char label[] = "SERVER_HANDSHAKE_TRAFFIC_SECRET ";
    if (strncmp(line, label, sizeof(label) - 1)) {
        return;
    }
    const char *hex = strchr(line + sizeof(label) - 1, ' ');
    if (hex && strlen(hex + 1) == 64) {
        for (int i = 0; i < 32; i++) {
            unsigned v = 0;
            MUST(sscanf(hex + 1 + 2 * i, "%2x", &v) == 1);
            s->traffic[i] = (uint8_t)v;
        }
    }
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
    SSL_CTX_set_dh_auto(s->ctx, 1); // for the row that offers finite-field DH only
    MUST(SSL_CTX_use_certificate(s->ctx, cfg->leaf->x) == 1);
    MUST(SSL_CTX_use_PrivateKey(s->ctx, cfg->leaf->key) == 1);
    if (cfg->inter) {
        MUST(SSL_CTX_add1_chain_cert(s->ctx, cfg->inter->x) == 1);
    }
    for (int i = 0; i < 8; i++) {
        if (cfg->more[i]) {
            MUST(SSL_CTX_add1_chain_cert(s->ctx, cfg->more[i]->x) == 1);
        }
    }
    SSL_CTX_set_keylog_callback(s->ctx, key_seen);
    SSL_CTX_set_tlsext_servername_callback(s->ctx, sni_seen);
    SSL_CTX_set_tlsext_servername_arg(s->ctx, s);
    s->ssl = SSL_new(s->ctx);
    s->in = BIO_new(BIO_s_mem());
    s->out = BIO_new(BIO_s_mem());
    MUST(s->ssl && s->in && s->out);
    BIO_set_mem_eof_return(s->in, -1);
    SSL_set_bio(s->ssl, s->in, s->out);
    SSL_set_accept_state(s->ssl);
    SSL_set_app_data(s->ssl, s);
    SSL_set_msg_callback(s->ssl, message_seen);
    SSL_set_msg_callback_arg(s->ssl, s);
    return s;
}

void server_chain_add(server_t *s, const cert_t *c)
{
    MUST(SSL_add1_chain_cert(s->ssl, c->x) == 1);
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
    return n > 0 ? n : 0;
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

// ---- signing again ----

static int sign(const cert_t *leaf, const char *hash, const uint8_t *data, size_t len, uint8_t *sig, size_t max)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *p = NULL;
    size_t n = max;
    MUST(m && EVP_DigestSignInit(m, &p, EVP_get_digestbyname(hash), NULL, leaf->key) == 1);
    if (EVP_PKEY_is_a(leaf->key, "RSA") && strcmp(hash, "SHA1")) { // PKCS#1 v1.5 with SHA-1, PSS otherwise
        MUST(EVP_PKEY_CTX_set_rsa_padding(p, RSA_PKCS1_PSS_PADDING) == 1);
        MUST(EVP_PKEY_CTX_set_rsa_pss_saltlen(p, RSA_PSS_SALTLEN_DIGEST) == 1);
    }
    MUST(EVP_DigestSign(m, sig, &n, data, len) == 1);
    EVP_MD_CTX_free(m);
    return (int)n;
}

// The SignatureScheme of a signature made by sign()
static int scheme(const cert_t *leaf, const char *hash)
{
    int sha1 = !strcmp(hash, "SHA1");
    if (EVP_PKEY_is_a(leaf->key, "RSA")) {
        return sha1 ? 0x0201 : 0x0804;
    }
    return sha1 ? 0x0203 : 0x0403;
}

static void put16(uint8_t *p, int v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

int server_resign_key_exchange(const cert_t *leaf, const char *hash, const uint8_t *hello, uint8_t *flight, int *len,
                               int max)
{
    static uint8_t out[1 << 16];
    uint8_t random[32] = { 0 };
    int n = 0, done = 0;
    for (int p = 0; p + 9 <= *len;) {
        int l = (flight[p + 3] << 8) | flight[p + 4];
        const uint8_t *h = flight + p + 5;
        if (flight[p] == 22 && h[0] == 2) {
            memcpy(random, h + 6, 32);
        }
        if (flight[p] == 22 && h[0] == 12) {
            int params = 4 + h[4 + 3]; // curve type, named curve, point length, point
            uint8_t signed_data[64 + 256], sig[600];
            memcpy(signed_data, hello + 11, 32);
            memcpy(signed_data + 32, random, 32);
            memcpy(signed_data + 64, h + 4, (size_t)params);
            int sl = sign(leaf, hash, signed_data, 64 + (size_t)params, sig, sizeof(sig));
            int body = params + 4 + sl;
            uint8_t *q = out + n;
            memcpy(q, flight + p, 3);
            put16(q + 3, body + 4);
            q[5] = 12;
            q[6] = 0;
            put16(q + 7, body);
            memcpy(q + 9, h + 4, (size_t)params);
            put16(q + 9 + params, scheme(leaf, hash));
            put16(q + 11 + params, sl);
            memcpy(q + 13 + params, sig, (size_t)sl);
            n += 9 + body;
            done = 1;
        } else {
            memcpy(out + n, flight + p, (size_t)(5 + l));
            n += 5 + l;
        }
        p += 5 + l;
    }
    MUST(n <= max);
    memcpy(flight, out, (size_t)n);
    *len = n;
    return done;
}

// HKDF-Expand-Label (RFC 8446 7.1) with SHA-256, one block at most, empty context
static void expand_label(const uint8_t secret[32], const char *label, uint8_t *out, int len)
{
    uint8_t info[64], block[32];
    unsigned n = 0;
    int l = (int)strlen(label), i = 0;
    put16(info, len);
    info[2] = (uint8_t)(6 + l);
    memcpy(info + 3, "tls13 ", 6);
    memcpy(info + 9, label, (size_t)l);
    i = 9 + l;
    info[i++] = 0; // context
    info[i++] = 1; // HKDF's block counter
    MUST(HMAC(EVP_sha256(), secret, 32, info, (size_t)i, block, &n));
    memcpy(out, block, (size_t)len);
}

// One TLS 1.3 record with AES-128-GCM, in place. Returns the plaintext (open) or ciphertext (seal) length with its tag
static int record(int seal, const uint8_t key[16], const uint8_t iv[12], int seq, uint8_t *rec, int len)
{
    uint8_t nonce[12];
    int n = 0, last = 0, body = seal ? len : len - 16;
    memcpy(nonce, iv, 12);
    nonce[11] ^= (uint8_t)seq;
    put16(rec + 3, seal ? len + 16 : len);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    MUST(c && EVP_CipherInit_ex(c, EVP_aes_128_gcm(), NULL, key, nonce, seal));
    MUST(EVP_CipherUpdate(c, NULL, &n, rec, 5));
    MUST(EVP_CipherUpdate(c, rec + 5, &n, rec + 5, body));
    if (!seal) {
        MUST(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, rec + 5 + body));
    }
    MUST(EVP_CipherFinal_ex(c, rec + 5 + n, &last) == 1);
    if (seal) {
        MUST(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, rec + 5 + body));
    }
    EVP_CIPHER_CTX_free(c);
    return seal ? len + 16 : body;
}

int server_resign_certificate_verify(const server_t *s, const cert_t *leaf, const char *hash, const uint8_t *hello,
                                     int hello_len, uint8_t *flight, int *len, int max)
{
    static uint8_t out[1 << 16], transcript[1 << 16], rec[1 << 15];
    uint8_t key[16], iv[12], finished[32];
    int n = 0, t = 0, in_seq = 0, out_seq = 0, done = 0;
    expand_label(s->traffic, "key", key, 16);
    expand_label(s->traffic, "iv", iv, 12);
    expand_label(s->traffic, "finished", finished, 32);
    memcpy(transcript, hello + 5, (size_t)(hello_len - 5));
    t = hello_len - 5;
    for (int p = 0; p + 5 <= *len;) {
        int l = (flight[p + 3] << 8) | flight[p + 4];
        if (flight[p] != 23) { // ServerHello, and the change_cipher_spec of the compatibility mode
            if (flight[p] == 22) {
                memcpy(transcript + t, flight + p + 5, (size_t)l);
                t += l;
            }
            memcpy(out + n, flight + p, (size_t)(5 + l));
            n += 5 + l;
            p += 5 + l;
            continue;
        }
        memcpy(rec, flight + p, (size_t)(5 + l));
        p += 5 + l;
        int plain = record(0, key, iv, in_seq++, rec, l) - 1; // without the content type
        MUST(rec[5 + plain] == 22);
        static uint8_t again[1 << 15];
        int m = 5;
        for (int q = 0; q < plain;) {
            uint8_t *msg = rec + 5 + q;
            int ml = 4 + ((msg[1] << 16) | (msg[2] << 8) | msg[3]);
            uint8_t *to = again + m;
            if (msg[0] == 15) { // CertificateVerify
                uint8_t data[64 + 34 + 32], sig[600];
                memset(data, ' ', 64);
                memcpy(data + 64, "TLS 1.3, server CertificateVerify", 34); // with its zero
                MUST(EVP_Digest(transcript, (size_t)t, data + 98, NULL, EVP_sha256(), NULL));
                int sl = sign(leaf, hash, data, sizeof(data), sig, sizeof(sig));
                to[0] = 15;
                to[1] = 0;
                put16(to + 2, 4 + sl);
                put16(to + 4, scheme(leaf, hash));
                put16(to + 6, sl);
                memcpy(to + 8, sig, (size_t)sl);
                done = 1;
            } else {
                memcpy(to, msg, (size_t)ml);
                if (msg[0] == 20) { // Finished
                    uint8_t th[32];
                    unsigned got = 0;
                    MUST(EVP_Digest(transcript, (size_t)t, th, NULL, EVP_sha256(), NULL));
                    MUST(HMAC(EVP_sha256(), finished, 32, th, 32, to + 4, &got));
                }
            }
            int tl = 4 + ((to[1] << 16) | (to[2] << 8) | to[3]);
            memcpy(transcript + t, to, (size_t)tl);
            t += tl;
            m += tl;
            q += ml;
        }
        memcpy(again, rec, 3);
        again[m++] = 22;
        int sealed = record(1, key, iv, out_seq++, again, m - 5);
        memcpy(out + n, again, (size_t)(5 + sealed));
        n += 5 + sealed;
    }
    MUST(n <= max);
    memcpy(flight, out, (size_t)n);
    *len = n;
    return done;
}
