/*
 * One connection on the socket at file descriptor 0, served by OpenSSL: the TLS
 * 1.2 cases of the client tests, against an implementation that is not wolfSSL.
 *
 *   tls12_server <chain.pem> <key.pem> [option ...]
 *
 *   cipher=<list>    TLS 1.2 suites, in the server's order
 *   groups=<list>    key exchange groups
 *   sigalgs=<list>   signature algorithms of the server
 *   noems            no extended master secret
 *   tls13            TLS 1.3 as well; without it TLS 1.2 is the highest version
 *   clientcert       ask for a client certificate and take none
 *   reneg=<n>        after "ping": n HelloRequests, one in each record, then "pong"
 *
 * Answers "ping" with "pong", then sends back what else comes until the client
 * closes. When file descriptor 3 is open, writes there what the server saw:
 * "master <hex>", "client_random <hex>" and "server_random <hex>" after the
 * handshake, "alert <level> <description>" for every
 * alert received, "hellos <n>" (ClientHellos received) at the end.
 */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int hellos;

static void message(int write_p, int version, int content_type, const void *buffer, size_t size, SSL *ssl, void *arg)
{
    const unsigned char *p = (const unsigned char *)buffer;

    (void)version;
    (void)ssl;
    (void)arg;
    if (write_p) {
        return;
    }
    if (content_type == SSL3_RT_HANDSHAKE && size && p[0] == SSL3_MT_CLIENT_HELLO) {
        hellos++;
    } else if (content_type == SSL3_RT_ALERT && size == 2) {
        dprintf(3, "alert %d %d\n", p[0], p[1]);
    }
}

static void report(const char *name, const unsigned char *value, size_t size)
{
    dprintf(3, "%s ", name);
    for (size_t i = 0; i < size; i++) {
        dprintf(3, "%02x", value[i]);
    }
    dprintf(3, "\n");
}

static int hello_requests(SSL *ssl, int n)
{
    for (int i = 0; i < n; i++) {
        if (SSL_renegotiate(ssl) != 1 || SSL_do_handshake(ssl) != 1) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    char request[16] = { 0 };
    int tls13 = 0, reneg = 0;

    if (argc < 3) {
        return 2;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || SSL_CTX_use_certificate_chain_file(ctx, argv[1]) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, argv[2], SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "server: cannot load %s / %s\n", argv[1], argv[2]);
        return 2;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        int ok = 1;
        if (!strncmp(a, "cipher=", 7)) {
            ok = SSL_CTX_set_cipher_list(ctx, a + 7);
            if (strstr(a, "DHE-RSA") == a + 7) {
                SSL_CTX_set_dh_auto(ctx, 1);
            }
        } else if (!strncmp(a, "groups=", 7)) {
            ok = SSL_CTX_set1_groups_list(ctx, a + 7);
        } else if (!strncmp(a, "sigalgs=", 8)) {
            ok = SSL_CTX_set1_sigalgs_list(ctx, a + 8);
        } else if (!strcmp(a, "noems")) {
            SSL_CTX_set_options(ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
        } else if (!strcmp(a, "tls13")) {
            tls13 = 1;
        } else if (!strcmp(a, "clientcert")) {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        } else if (!strncmp(a, "reneg=", 6)) {
            reneg = atoi(a + 6);
        } else {
            ok = 0;
        }
        if (ok != 1) {
            fprintf(stderr, "server: option %s\n", a);
            return 2;
        }
    }
    if (!tls13) {
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    }

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, 0);
    SSL_set_msg_callback(ssl, message);
    int ret = 1;
    if (SSL_accept(ssl) == 1) {
        unsigned char master[48];
        size_t size = SSL_SESSION_get_master_key(SSL_get_session(ssl), master, sizeof(master));
        report("master", master, size);
        unsigned char random[SSL3_RANDOM_SIZE];
        report("client_random", random, SSL_get_client_random(ssl, random, sizeof(random)));
        report("server_random", random, SSL_get_server_random(ssl, random, sizeof(random)));

        if (SSL_read(ssl, request, sizeof(request) - 1) == 4 && !strcmp(request, "ping") &&
            hello_requests(ssl, reneg) && SSL_write(ssl, "pong", 4) == 4) {
            static char more[16384];
            int n;
            while ((n = SSL_read(ssl, more, sizeof(more))) > 0 && SSL_write(ssl, more, n) == n) {
            }
            SSL_shutdown(ssl);
            ret = 0;
        }
    }
    dprintf(3, "hellos %d\n", hellos);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
}
