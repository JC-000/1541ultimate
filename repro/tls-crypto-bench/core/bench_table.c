#include "bench.h"

extern const bench_op bench_op_ecdsa_verify_p256, bench_op_ecdsa_verify_p384;
extern const bench_op bench_op_ecdh_p256, bench_op_ecdh_p256_keygen;
extern const bench_op bench_op_x25519, bench_op_x25519_keygen;
extern const bench_op bench_op_rsa3072_verify;
extern const bench_op bench_op_sha256_1k, bench_op_sha384_1k;
extern const bench_op bench_op_aes128gcm_16k, bench_op_chacha20poly1305_16k;
extern const bench_op bench_op_keccak_f1600, bench_op_keccak_f1600_compact, bench_op_shake256_1k;
extern const bench_op bench_op_mlkem768_keygen, bench_op_mlkem768_encaps, bench_op_mlkem768_decaps;
extern const bench_op bench_op_mldsa65_verify, bench_op_mldsa87_verify;

const bench_op *const bench_ops[] = {
    &bench_op_ecdsa_verify_p256, &bench_op_ecdsa_verify_p384,
    &bench_op_ecdh_p256, &bench_op_ecdh_p256_keygen,
    &bench_op_x25519, &bench_op_x25519_keygen,
    &bench_op_rsa3072_verify,
    &bench_op_sha256_1k, &bench_op_sha384_1k,
    &bench_op_aes128gcm_16k, &bench_op_chacha20poly1305_16k,
    &bench_op_keccak_f1600, &bench_op_keccak_f1600_compact, &bench_op_shake256_1k,
    &bench_op_mlkem768_keygen, &bench_op_mlkem768_encaps, &bench_op_mlkem768_decaps,
    &bench_op_mldsa65_verify, &bench_op_mldsa87_verify,
};
const size_t bench_ops_count = sizeof bench_ops / sizeof bench_ops[0];
