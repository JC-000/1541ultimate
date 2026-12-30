#ifndef STUB_WOLFSSL_SSL_H
#define STUB_WOLFSSL_SSL_H
typedef struct WOLFSSL WOLFSSL;
typedef struct WOLFSSL_CTX WOLFSSL_CTX;
#define WOLFSSL_SUCCESS 1
int wolfSSL_Init(void);
int wolfSSL_Cleanup(void);
#endif
