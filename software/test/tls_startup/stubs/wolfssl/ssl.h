#ifndef STUB_WOLFSSL_SSL_H
#define STUB_WOLFSSL_SSL_H
typedef struct WOLFSSL WOLFSSL;
typedef struct WOLFSSL_CTX WOLFSSL_CTX;
// named by the declarations of wolf_ecc_cb.h
typedef struct WOLFSSL_BUFFER_INFO WOLFSSL_BUFFER_INFO;
typedef unsigned char byte;
typedef unsigned int word32;
#define WOLFSSL_SUCCESS 1
int wolfSSL_Init(void);
int wolfSSL_Cleanup(void);
#endif
