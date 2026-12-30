/*
 * ecc_psa_thread_test.c
 *
 * Several tasks use software/system/ecc_psa_driver.c while another enables the
 * engine again, on host threads and the engine model. No operation may fail and
 * none may be passed to software. Only the headers of TF-PSA-Crypto are needed.
 * Also built with -fsanitize=thread (make psa-tsan).
 */
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <unistd.h>
#include "psa/crypto.h"
#include "ecc_psa_driver.h"
#include "ecc_engine.h"
#include "field_engine_model.h"
#include "test_util.h"

#define WORKERS   6
#define ENABLES   20
#define MIN_ROUNDS 3 // of every worker, after the last enable

static field_engine_t fe;
static pthread_mutex_t mutex;

void ecc_psa_driver_lock(void)
{
    if (pthread_mutex_lock(&mutex)) {
        abort(); // taken twice
    }
}

void ecc_psa_driver_unlock(void)
{
    if (pthread_mutex_unlock(&mutex)) {
        abort();
    }
}

psa_status_t psa_generate_random(uint8_t *output, size_t size)
{
    memset(output, 0x5A, size);
    return PSA_SUCCESS;
}

// RFC 5903 section 8.1
static const char *const PRIVATE =
    "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53";
static const char *const PEER =
    "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
    "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
static const char *const SHARED =
    "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";

static uint8_t private_key[32], peer[65], shared[32];

static int stop, taking_away;
static unsigned long rounds, failed, refused, software, failed_enables;

static void count(psa_status_t status)
{
    if (status == PSA_ERROR_NOT_SUPPORTED) {
        __atomic_fetch_add(&software, 1, __ATOMIC_RELAXED);
    } else if (status == PSA_ERROR_HARDWARE_FAILURE && __atomic_load_n(&taking_away, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&refused, 1, __ATOMIC_RELAXED);
    } else if (status != PSA_SUCCESS) {
        __atomic_fetch_add(&failed, 1, __ATOMIC_RELAXED);
    }
}

static void *worker(void *argument)
{
    psa_key_attributes_t pair = PSA_KEY_ATTRIBUTES_INIT;
    uint8_t out[65];
    size_t length;
    unsigned long after = 0;
    (void)argument;

    psa_set_key_type(&pair, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&pair, 256);
    psa_set_key_usage_flags(&pair, PSA_KEY_USAGE_DERIVE);
    while (after < MIN_ROUNDS) {
        after += __atomic_load_n(&stop, __ATOMIC_ACQUIRE) != 0;
        count(u1541_ecc_transparent_export_public_key(&pair, private_key, 32, out, 65, &length));
        psa_status_t status = u1541_ecc_transparent_key_agreement(&pair, private_key, 32,
                PSA_ALG_ECDH, peer, 65, out, 32, &length);
        count(status);
        if (status == PSA_SUCCESS && memcmp(out, shared, 32)) {
            __atomic_fetch_add(&failed, 1, __ATOMIC_RELAXED);
        }
        (void)ecc_psa_driver_engine_errors();
        __atomic_fetch_add(&rounds, 1, __ATOMIC_RELAXED);
        usleep(1000); // a mutex need not be fair: leave it to the enabling thread
    }
    return NULL;
}

static void *toggler(void *argument)
{
    (void)argument;
    for (int i = 0; i < ENABLES; i++) {
        ecc_psa_driver_attach(NULL);
        sched_yield();
        if (ecc_psa_driver_enable(&fe, 1) != ECC_FE_OK) {
            __atomic_fetch_add(&failed_enables, 1, __ATOMIC_RELAXED);
        }
        sched_yield();
    }
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    return NULL;
}

int main(void)
{
    pthread_t thread[WORKERS];
    pthread_mutexattr_t attribute;
    unsigned long bad = 0;

    pthread_mutexattr_init(&attribute);
    pthread_mutexattr_settype(&attribute, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&mutex, &attribute);
    hex_to_bytes(PRIVATE, private_key, 32);
    hex_to_bytes(PEER, peer, 65);
    hex_to_bytes(SHARED, shared, 32);

    fem_init(32, 4);
    CHECK(ecc_psa_driver_enable(&fe, 1) == ECC_FE_OK, "engine enable");

    for (int i = 0; i < WORKERS; i++) {
        pthread_create(&thread[i], NULL, worker, NULL);
    }
    for (int i = 0; i < ENABLES; i++) {
        unsigned long seen = __atomic_load_n(&rounds, __ATOMIC_RELAXED);
        while (__atomic_load_n(&rounds, __ATOMIC_RELAXED) < seen + 2) {
            sched_yield();
        }
        bad += ecc_psa_driver_enable(&fe, 1) != ECC_FE_OK;
    }
    printf("%d enables: %lu failed, %lu failed operations, %lu passed to software\n",
           ENABLES, bad, __atomic_load_n(&failed, __ATOMIC_RELAXED),
           __atomic_load_n(&software, __ATOMIC_RELAXED));
    // then the engine is also taken away in between: an error, never software
    __atomic_store_n(&taking_away, 1, __ATOMIC_RELEASE);
    pthread_t toggle;
    pthread_create(&toggle, NULL, toggler, NULL);
    pthread_join(toggle, NULL);
    for (int i = 0; i < WORKERS; i++) {
        pthread_join(thread[i], NULL);
    }
    bad += failed_enables;
    printf("%lu rounds, %lu failed operations, %lu refused while taken away, %lu passed to software\n",
           rounds, failed, refused, software);
    CHECK(bad == 0, "%lu of %d enables failed", bad, ENABLES);
    CHECK(failed == 0, "%lu operations failed", failed);
    CHECK(software == 0, "%lu operations passed to software", software);
    return test_report("ecc_psa_thread");
}
