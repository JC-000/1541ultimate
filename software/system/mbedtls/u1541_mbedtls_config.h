/* Mbed TLS 4.1.2 configuration: TLS client only. Crypto options are in
 * u1541_crypto_config.h. Do not name these files mbedtls_config.h: the include of
 * MBEDTLS_CONFIG_FILE is quoted, so the library's own file of that name, beside the
 * header that includes it, would be taken instead, without an error. */
#define MBEDTLS_CONFIG_VERSION 0x04000000

/* TLS core, client side only. */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C

/* Versions. TLS 1.3 middlebox compatibility mode is what public servers expect. */
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_COMPATIBILITY_MODE

/* Key exchange: certificate-authenticated ephemeral only. No PSK. */
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED

/* Extensions: SNI, extended master secret, specific alerts. */
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES

/* Required by the TLS 1.3 certificate path in 4.1.2: ssl_tls13_generic.c reads
 * session->peer_cert and does not compile without it. */
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE

/* Off: server, DTLS, renegotiation, session tickets, early data, ALPN,
 * context serialization, debug. */

/* Record buffers: a server may send 16 KiB records; we send at most 4 KiB.
 * MBEDTLS_SSL_VARIABLE_BUFFER_LENGTH stays off: with it a TLS 1.2 client shrinks its input buffer to the smaller of
 * the two sizes (4 KiB) after the handshake although it asked the server for nothing, and a larger record from the
 * server then ends the session (software/test/tls_engine, the 16 KiB record rows). */
#define MBEDTLS_SSL_IN_CONTENT_LEN              16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN             4096
#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH

/* X.509: parse and verify. The CA store is looked up per chain through a callback,
 * so the bundle stays in flash instead of being parsed into RAM. */
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_RSASSA_PSS_SUPPORT
#define MBEDTLS_X509_TRUSTED_CERTIFICATE_CALLBACK
#define MBEDTLS_X509_REMOVE_INFO

/* Off: ERROR_C (about 10 KB of strings; log the numbers), NET_C (we pass lwIP
 * socket callbacks to mbedtls_ssl_set_bio), TIMING_C (DTLS only). */
