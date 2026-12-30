/*
 * One TLS 1.3 connection on the socket at file descriptor 0.
 *
 *   test_server <chain.pem> <key.pem> any|x25519|p256|p384|hybrid [suites [client-order]]
 *
 * 'suites' is the server's list, in its order of preference, which decides which
 * one is taken unless client-order is given.
 *
 * Answers the request "ping" with "pong", then sends back what else comes until
 * the client closes. "rekey" is not sent back: a KeyUpdate that asks for one
 * goes out instead, with nothing behind it.
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/socket.h>

time_t wolf_glue_time(time_t *t)
{
    return time(t);
}

int wolf_glue_seed(unsigned char *out, unsigned int size)
{
    while (size) {
        unsigned int n = size > 256 ? 256 : size;
        if (getentropy(out, n)) {
            return -1;
        }
        out += n;
        size -= n;
    }
    return 0;
}

static int receive(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    ssize_t n = recv(0, buffer, (size_t)size, 0);
    (void)ssl;
    (void)ctx;
    return n > 0 ? (int)n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

static int transmit(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    ssize_t n = send(0, buffer, (size_t)size, 0);
    (void)ssl;
    (void)ctx;
    return n > 0 ? (int)n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

int main(int argc, char **argv)
{
    char request[16] = { 0 };
    if (argc < 4 || argc > 6 || (argc == 6 && strcmp(argv[5], "client-order"))) {
        return 2;
    }
    wolfSSL_Init();
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx || wolfSSL_CTX_use_certificate_chain_file(ctx, argv[1]) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_file(ctx, argv[2], WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "server: cannot load %s / %s\n", argv[1], argv[2]);
        return 2;
    }
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);
    if (strcmp(argv[3], "any")) {
        int group = !strcmp(argv[3], "x25519") ? WOLFSSL_ECC_X25519
                    : !strcmp(argv[3], "p256") ? WOLFSSL_ECC_SECP256R1
                    : !strcmp(argv[3], "p384") ? WOLFSSL_ECC_SECP384R1
                                               : WOLFSSL_X25519MLKEM768;
        if (wolfSSL_CTX_set_groups(ctx, &group, 1) != WOLFSSL_SUCCESS) {
            return 2;
        }
    }
    if (argc > 4 && wolfSSL_CTX_set_cipher_list(ctx, argv[4]) != WOLFSSL_SUCCESS) {
        return 2;
    }
    if (argc > 5) {
        wolfSSL_CTX_UseClientSuites(ctx);
    }
    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS) {
        return 1;
    }
    if (wolfSSL_read(ssl, request, sizeof(request) - 1) != 4 || strcmp(request, "ping") ||
        wolfSSL_write(ssl, "pong", 4) != 4) {
        return 1;
    }
    static char more[16384];
    int n;
    while ((n = wolfSSL_read(ssl, more, sizeof(more))) > 0) {
        if (n == 5 && !memcmp(more, "rekey", 5)) {
            if (wolfSSL_update_keys(ssl) != WOLFSSL_SUCCESS) {
                return 1;
            }
        } else if (wolfSSL_write(ssl, more, n) != n) {
            return 1;
        }
    }
    wolfSSL_shutdown(ssl);
    return 0;
}
