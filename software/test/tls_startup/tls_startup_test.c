/*
 * The start-up of TLS in software (system/tls_startup.c and its platform files) on
 * the host. Shipping: the start-up, platform and time files, trng.c,
 * engine_detect.c and field_engine.c. Doubles: FreeRTOS, the seed CSR, the engine's
 * registers (any access without an engine stops the test) and the calls into the
 * two libraries.
 *
 * What is decided is kept until reset, so each case is a process of its own:
 *   tls_startup_test <case>
 * Built with ENGINE_DETECT=1, and once without (cases "no_engine_build").
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "FreeRTOS.h"
#include "semphr.h"
#include "task.h"
#include "tls_startup.h"
#include "trng.h"
#include "field_engine.h"
#include "ecc_psa_driver.h"
#include "psa/crypto.h"
#include "mbedtls/threading.h"
#include "mbedtls/platform_time.h"
#include "wolfssl/ssl.h"

time_t u1541_tls_time(time_t *timer);
time_t wolf_glue_time(time_t *timer);
int wolf_ecc_register(int available);
void wolf_ecc_unregister(void);
extern uint32_t stub_sntp_now;

static int checks, failures;
#define CHECK(x) do { checks++; if (!(x)) { failures++; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

// ---- the record of what happened ----------------------------------------------
static char events[4096];
static void event(const char *name)
{
    if (strlen(events) + strlen(name) + 2 < sizeof(events)) {
        strcat(events, name);
        strcat(events, " ");
    }
}
static int count(const char *name)
{
    int n = 0;
    size_t len = strlen(name);
    for (const char *p = events; (p = strstr(p, name)) != NULL; p += len) {
        if ((p == events || p[-1] == ' ') && p[len] == ' ') {
            n++;
        }
    }
    return n;
}
// The names occur in this order (other events may lie between)
static int in_order(const char *names)
{
    char copy[512], word[64];
    const char *at = events;
    snprintf(copy, sizeof(copy), "%s", names);
    for (char *name = strtok(copy, " "); name; name = strtok(NULL, " ")) {
        snprintf(word, sizeof(word), "%s ", name);
        at = strstr(at, word);
        if (!at) {
            printf("  missing or out of order: %s in [%s]\n", name, events);
            return 0;
        }
        at += strlen(word);
    }
    return 1;
}

// ---- FreeRTOS -------------------------------------------------------------------
struct stub_mutex { int held; int deleted; char name[16]; };
static struct stub_mutex mutexes[32];
static int mutex_count, mutex_fail, give_fails;
static int mutex_asked, mutex_fail_at = -1; // the N-th creation, from 0, fails once
static TickType_t ticks;
static jmp_buf *assert_trap;

void stub_assert_failed(const char *what)
{
    if (assert_trap) {
        longjmp(*assert_trap, 1);
    }
    printf("FAIL: unexpected assert: %s\n", what);
    exit(1);
}
static int live_mutexes(void)
{
    int n = 0;
    for (int i = 0; i < mutex_count; i++) {
        n += !mutexes[i].deleted;
    }
    return n;
}
SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    if (mutex_asked++ == mutex_fail_at) {
        return NULL;
    }
    if (mutex_fail) {
        mutex_fail--;
        return NULL;
    }
    struct stub_mutex *m = &mutexes[mutex_count++];
    snprintf(m->name, sizeof(m->name), "mutex%d", mutex_count);
    event("mutex");
    return m;
}
BaseType_t xSemaphoreTake(SemaphoreHandle_t m, TickType_t wait)
{
    CHECK(wait == portMAX_DELAY);
    CHECK(!m->held && !m->deleted);
    m->held = 1;
    return pdTRUE;
}
BaseType_t xSemaphoreGive(SemaphoreHandle_t m)
{
    CHECK(m->held);
    if (give_fails) {
        return pdFALSE;
    }
    m->held = 0;
    return pdTRUE;
}
void vSemaphoreDelete(SemaphoreHandle_t m) { m->deleted = 1; }
TaskHandle_t xTaskGetCurrentTaskHandle(void) { return (TaskHandle_t)&ticks; }
TickType_t xTaskGetTickCount(void) { return ticks; }
void vTaskDelay(TickType_t n) { ticks += n; event("delay"); }
void vTaskGetInfo(TaskHandle_t task, TaskStatus_t *status, BaseType_t free_stack, eTaskState state)
{
    CHECK(task == (TaskHandle_t)&ticks && free_stack == pdTRUE);
    (void)state;
    status->usStackHighWaterMark = 1000;
}

// ---- seed CSR -------------------------------------------------------------------
enum { TRNG_GOOD, TRNG_NONE, TRNG_BROKEN, TRNG_SILENT };
static int trng_kind = TRNG_GOOD;
uint32_t trng_read_seed(void)
{
    static uint16_t word;
    if (!count("seed")) {
        event("seed");
    }
    switch (trng_kind) {
    case TRNG_NONE:   return 0;
    case TRNG_BROKEN: return (uint32_t)TRNG_DEAD << 30;
    case TRNG_SILENT: return (uint32_t)TRNG_WAIT << 30;
    default:          return ((uint32_t)TRNG_ES16 << 30) | ++word;
    }
}

// ---- engine registers ------------------------------------------------------------
static int engine_in_fpga = 1;
static void engine_access(void)
{
    if (!engine_in_fpga) {
        printf("FAIL: access to the engine of an FPGA without one [%s]\n", events);
        exit(1);
    }
    if (!count("engine-access")) {
        event("engine-access");
    }
}
uint32_t field_engine_io_read(uint32_t offset)
{
    engine_access();
    return (offset == FIELD_ENGINE_STATUS) ? ((32u << 8) | (4u << 16)) : 0;
}
void field_engine_io_write(uint32_t offset, uint32_t value) { (void)offset; (void)value; engine_access(); }

// ---- the libraries ----------------------------------------------------------------
static psa_status_t psa_init_result, wiring_result, reseed_result;
static int reseed_memory; // the reseed fails inside the library, not for want of entropy
static uint32_t refusals;
static int enable_fails, register_fails, wolf_init_fails, wolf_refs, make_up_result;
// the drivers' engines: enabled, and faulted since
static int mb_enabled, mb_faulted, wolf_registered, wolf_faulted;
static int (*alt_init)(mbedtls_platform_mutex_t *);
static void (*alt_destroy)(mbedtls_platform_mutex_t *);
static int (*alt_lock)(mbedtls_platform_mutex_t *);
static int (*alt_unlock)(mbedtls_platform_mutex_t *);
static int (*alt_cond_wait)(mbedtls_platform_condition_variable_t *, mbedtls_platform_mutex_t *);
static mbedtls_platform_mutex_t globals[3], rng_mutex[2];
static int global_made[3], rng_made[2], psa_up;

void mbedtls_threading_set_alt(int (*init)(mbedtls_platform_mutex_t *), void (*destroy)(mbedtls_platform_mutex_t *),
    int (*lock)(mbedtls_platform_mutex_t *), int (*unlock)(mbedtls_platform_mutex_t *),
    int (*ci)(mbedtls_platform_condition_variable_t *), void (*cd)(mbedtls_platform_condition_variable_t *),
    int (*cs)(mbedtls_platform_condition_variable_t *), int (*cb)(mbedtls_platform_condition_variable_t *),
    int (*cw)(mbedtls_platform_condition_variable_t *, mbedtls_platform_mutex_t *))
{
    alt_init = init; alt_destroy = destroy; alt_lock = lock; alt_unlock = unlock; alt_cond_wait = cw;
    CHECK(ci && cd && cs && cb);
    event("set_alt");
    // as the library: its global mutexes are made here, and a failure is not reported
    for (int i = 0; i < 3; i++) {
        global_made[i] = (init(&globals[i]) == 0);
    }
}
void mbedtls_threading_free_alt(void)
{
    event("free_alt");
    for (int i = 0; i < 3; i++) {
        if (global_made[i]) {
            alt_destroy(&globals[i]);
            global_made[i] = 0;
        }
    }
}
static void psa_drop(void)
{
    for (int i = 0; i < 2; i++) {
        if (rng_made[i]) {
            alt_destroy(&rng_mutex[i]);
            rng_made[i] = 0;
        }
    }
    psa_up = 0;
}
void mbedtls_psa_crypto_free(void)
{
    event("psa_crypto_free");
    psa_drop();
}
void trng_mbedtls_generator_dropped(void) { event("generator_dropped"); }
static int held;
void trng_mbedtls_hold_second_source(int hold)
{
    held = hold;
    event(hold ? "hold" : "release");
}
psa_status_t psa_crypto_init(void)
{
    CHECK(alt_init != NULL); // the threading functions come first
    event("psa_crypto_init");
    CHECK(held); // the first seed waits for no module
    if (psa_up) {
        return PSA_SUCCESS;
    }
    // the two mutexes of the generator; a failed one is not always reported
    for (int i = 0; i < 2; i++) {
        rng_made[i] = (alt_init(&rng_mutex[i]) == 0);
    }
    psa_up = 1;
    if (psa_init_result == PSA_ERROR_INSUFFICIENT_ENTROPY && !reseed_memory) {
        refusals++;
    }
    if (psa_init_result != PSA_SUCCESS) {
        psa_drop(); // the library frees what it had
    }
    return psa_init_result;
}
psa_status_t psa_random_reseed(const uint8_t *perso, size_t size)
{
    CHECK(perso == NULL && size == 0);
    event("reseed");
    if (reseed_result == PSA_ERROR_INSUFFICIENT_ENTROPY && !reseed_memory) {
        refusals++; // as the callback counts
    }
    return reseed_result;
}
uint32_t trng_mbedtls_failures(void) { return refusals; }
void trng_mbedtls_new_generator(void) { event("new_generator"); }
static int health_latched; // a health test has failed: the words still come
int trng_mbedtls_health(void)
{
    uint8_t word[2];
    return (!health_latched && trng_read(word, sizeof(word)) == TRNG_OK) ? 0 : -148;
}
static int wolf_seed_result, wolf_seeded;
int wolf_seed_start(void)
{
    CHECK(held && wolf_refs > 0); // the first seed waits for no module
    event("wolf_seed");
    if (wolf_seed_result == -148) {
        refusals++; // as the callback counts
    }
    wolf_seeded = (wolf_seed_result == 0);
    return wolf_seed_result;
}
void wolf_seed_stop(void)
{
    event("wolf_seed_stop");
    wolf_seeded = 0;
}
int trng_mbedtls_make_up_second_source(void (*reseed)(void))
{
    event("make_up");
    if (make_up_result) {
        reseed();
    }
    return make_up_result;
}
ecc_fe_result_t ecc_psa_driver_enable(field_engine_t *fe, int available)
{
    ecc_psa_driver_lock(); // as the driver does: the lock has to be there
    event("driver_enable");
    ecc_fe_result_t r = ECC_FE_UNAVAILABLE;
    field_engine_lock();
    if (field_engine_init(fe, available) == FIELD_ENGINE_OK) {
        r = enable_fails ? ECC_FE_ENGINE_ERROR : ECC_FE_OK;
    }
    mb_enabled = (r == ECC_FE_OK);
    if (mb_enabled) {
        mb_faulted = 0;
    }
    field_engine_unlock();
    ecc_psa_driver_unlock();
    return r;
}
psa_status_t ecc_psa_driver_check_wiring(void)
{
    event("wiring_check");
    return wiring_result;
}
int wolfSSL_Init(void)
{
    event("wolfSSL_Init");
    if (wolf_init_fails) {
        return 0;
    }
    wolf_refs++;
    return WOLFSSL_SUCCESS;
}
int wolfSSL_Cleanup(void)
{
    CHECK(!wolf_seeded); // the generator goes first
    event("wolfSSL_Cleanup");
    wolf_refs--;
    return WOLFSSL_SUCCESS;
}
int wolf_ecc_register(int available)
{
    field_engine_t fe;
    CHECK(wolf_refs > 0);
    event("wolf_register");
    field_engine_lock();
    field_engine_result_t r = field_engine_init(&fe, available);
    field_engine_unlock();
    wolf_registered = !(r != FIELD_ENGINE_OK || register_fails);
    if (wolf_registered) {
        wolf_faulted = 0;
    }
    return wolf_registered ? 0 : -248;
}
int ecc_psa_driver_ready(void) { return mb_enabled && !mb_faulted; }
int wolf_ecc_usable(void) { return wolf_registered && !wolf_faulted; }
int wolf_ecc_recover(void)
{
    event("wolf_recover");
    return wolf_ecc_register(1);
}
void wolf_ecc_unregister(void) { event("wolf_unregister"); }

// ---- cases --------------------------------------------------------------------
// The command's cancel predicate
static int aborted, asked;
static bool stop(void *context)
{
    (void)context;
    asked++;
    event("cancel?");
    return aborted;
}

#define MB TLS_SOFT_LIB_MBEDTLS
#define WO TLS_SOFT_LIB_WOLFSSL

static void nothing_started(void)
{
    CHECK(count("engine-access") == 0);
    CHECK(count("driver_enable") == 0 && count("wolf_register") == 0);
    CHECK(count("psa_crypto_init") == 0 && count("wolfSSL_Init") == 0);
}

static void order_mbedtls(void)
{
    make_up_result = 1;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    // locks, detection, library (the module held off), engine, wiring
    CHECK(in_order("mutex mutex set_alt seed new_generator hold psa_crypto_init release driver_enable engine-access wiring_check"));
    CHECK(count("make_up") == 0 && count("reseed") == 0); // that is before a handshake's
    CHECK(count("mutex") == 7);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK); // once only
    CHECK(count("psa_crypto_init") == 1 && count("driver_enable") == 1 && count("wiring_check") == 1);
    CHECK(count("set_alt") == 1 && count("mutex") == 7 && count("make_up") == 0);
    CHECK(count("wolfSSL_Init") == 0);
}
static void order_wolfssl(void)
{
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(in_order("mutex seed wolfSSL_Init hold wolf_seed release wolf_register engine-access"));
    CHECK(count("mutex") == 1);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("wolfSSL_Init") == 1 && count("wolf_register") == 1 && wolf_refs == 1);
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_OK);
    CHECK(count("make_up") == 0 && count("psa_crypto_init") == 0 && count("set_alt") == 0);
}
// The source fails a health test after the start-up: the next handshake of wolfSSL is told so
static void health_wolfssl(void)
{
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    health_latched = 1;
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_ENTROPY_LOST);
}
// Its generator cannot be seeded: no entropy when the callback refused, else failed, and the next open tries again
static void seed_fails_wolfssl(void)
{
    wolf_seed_result = -148;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_NO_ENTROPY);
    CHECK(wolf_refs == 0 && count("wolf_register") == 0 && count("release") == 1);
    wolf_seed_result = -125;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(wolf_refs == 0 && count("release") == 2);
    wolf_seed_result = 0;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(wolf_refs == 1 && wolf_seeded);
}
static void both_libraries(void)
{
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("psa_crypto_init") == 1 && count("wolfSSL_Init") == 1 && count("mutex") == 7);
}
static void not_built(void)
{
    CHECK(tls_soft_prepare(TLS_SOFT_LIB_COUNT, stop, NULL) == TLS_SOFT_NOT_AVAILABLE);
    CHECK(tls_soft_before_handshake(TLS_SOFT_LIB_COUNT) == TLS_SOFT_FAILED);
    CHECK(events[0] == 0);
}
static void no_engine_build(void) // built without ENGINE_DETECT: the default
{
    engine_in_fpga = 0;
    for (int i = 0; i < 2; i++) {
        CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NOT_AVAILABLE);
        CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_NOT_AVAILABLE);
    }
    nothing_started();
}
static void no_trng(void) // an FPGA with neither: a device without TLS, not a source that is off
{
    engine_in_fpga = 0;
    trng_kind = TRNG_NONE;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NOT_AVAILABLE);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_NOT_AVAILABLE);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NOT_AVAILABLE);
    nothing_started();
}
static void dead_trng(int kind)
{
    trng_kind = kind;
    for (int i = 0; i < 2; i++) {
        CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NO_ENTROPY);
        CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_NO_ENTROPY);
    }
    nothing_started();
}
static void dead_at_boot(void) { dead_trng(TRNG_BROKEN); }
static void silent_at_boot(void) { dead_trng(TRNG_SILENT); }
static void silent_then_good(void)
{
    trng_kind = TRNG_SILENT;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NO_ENTROPY);
    trng_kind = TRNG_GOOD;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
}
static void dies_later(void)
{
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_OK);
    CHECK(!tls_soft_entropy_lost());
    events[0] = 0;
    trng_kind = TRNG_BROKEN;
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_ENTROPY_LOST);
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_ENTROPY_LOST);
    CHECK(tls_soft_entropy_lost());
    CHECK(count("make_up") == 0);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NO_ENTROPY); // the next open
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_NO_ENTROPY);
}
// One full reseed for each handshake, whether or not the generator already holds bytes
// of the module; the draws in the handshake then only read the TRNG (tls_drbg_check.c)
static void reseed_each_handshake(void)
{
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("reseed") == 0);
    events[0] = 0;
    make_up_result = 0;
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_OK);
    CHECK(count("reseed") == 1);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_OK);
    CHECK(count("reseed") == 2);
    reseed_result = PSA_ERROR_INSUFFICIENT_ENTROPY; // the TRNG died inside the reseed
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_ENTROPY_LOST);
    reseed_memory = 1; // the library says the same when it has no memory: not for want of entropy
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
}
static void handshake_without_start(void)
{
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_FAILED);
}
static void no_mutex(void)
{
    extern int tls_platform_locks(void);
    mutex_fail = 1; // the engine's
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    nothing_started();
    CHECK(count("mutex") == 0 && count("set_alt") == 0 && count("seed") == 0);
    CHECK(tls_platform_locks() == 0); // the engine's comes through
    mutex_fail = 1; // the driver's
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    nothing_started();
    CHECK(count("set_alt") == 0);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("mutex") == 7);
}
static void init_fails(void)
{
    psa_init_result = PSA_ERROR_GENERIC_ERROR;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(count("driver_enable") == 0 && count("engine-access") == 0);
    psa_init_result = PSA_ERROR_INSUFFICIENT_ENTROPY;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NO_ENTROPY);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
    psa_init_result = PSA_SUCCESS;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("set_alt") == 1);

    wolf_init_fails = 1;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(count("wolf_register") == 0 && count("wolfSSL_Cleanup") == 0 && wolf_refs == 0);
    wolf_init_fails = 0;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
}
static void engine_test_fails(void)
{
    enable_fails = register_fails = 1;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(count("wiring_check") == 0);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(wolf_refs == 0 && count("wolfSSL_Cleanup") == 1);
    enable_fails = register_fails = 0;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("driver_enable") == 2 && wolf_refs == 1);
}
static void wiring_fails(void)
{
    wiring_result = PSA_ERROR_GENERIC_ERROR;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(count("wiring_check") == 2);
    wiring_result = PSA_SUCCESS;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
}
static void locks(void)
{
    jmp_buf trap;
    assert_trap = &trap;
    if (!setjmp(trap)) {
        field_engine_lock(); // before start-up there is no mutex
        CHECK(!"field_engine_lock() before start-up went through");
    }
    if (!setjmp(trap)) {
        ecc_psa_driver_lock();
        CHECK(!"ecc_psa_driver_lock() before start-up went through");
    }
    assert_trap = NULL;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    field_engine_lock();
    CHECK(mutexes[0].held && !mutexes[1].held);
    ecc_psa_driver_lock();
    CHECK(mutexes[1].held);
    ecc_psa_driver_unlock();
    field_engine_unlock();
    CHECK(!mutexes[0].held && !mutexes[1].held);

    // the library's mutexes
    mbedtls_platform_mutex_t a, b;
    int first = mutex_count;
    CHECK(alt_init(&a) == 0 && alt_init(&b) == 0);
    CHECK(alt_lock(&a) == 0 && alt_lock(&b) == 0);
    events[0] = 0;
    CHECK(alt_cond_wait(NULL, &a) == 0); // released, waited, taken again
    CHECK(count("delay") == 1);
    give_fails = 1; // a release that fails is the library's to know
    CHECK(alt_unlock(&a) == MBEDTLS_ERR_THREADING_USAGE_ERROR);
    give_fails = 0;
    CHECK(alt_unlock(&a) == 0 && alt_unlock(&b) == 0);
    alt_destroy(&a);
    CHECK(mutexes[first].deleted);
    alt_destroy(&a); // the library may free twice
    mutex_fail = 1;
    CHECK(alt_init(&a) == MBEDTLS_ERR_THREADING_USAGE_ERROR);
    CHECK(alt_lock(&a) == MBEDTLS_ERR_THREADING_USAGE_ERROR);
    CHECK(alt_unlock(&a) == MBEDTLS_ERR_THREADING_USAGE_ERROR);
}
// The N-th mutex creation of the whole start-up fails, once: that open is refused as
// an internal error, nothing of it stays, and the next open succeeds. Each N is a
// process of its own, "oom N"; 7 mutexes are made in all.
#define START_MUTEXES 7
static int oom_at;
static void oom(void)
{
    mutex_fail_at = oom_at;
    tls_soft_result_t first = tls_soft_prepare(MB, stop, NULL);
    CHECK(first == TLS_SOFT_FAILED);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_OK);
    CHECK(live_mutexes() == START_MUTEXES); // none lost on the way
    for (int i = 0; i < 3; i++) {
        CHECK(global_made[i]);
    }
    CHECK(rng_made[0] && rng_made[1]);
    if (oom_at >= 5) { // the generator was given up with what psa_crypto_init() made
        CHECK(count("generator_dropped") == 1);
    }
}
// L4: a failed psa_crypto_init() leaves no generator, so the second source is owed again
static void init_fails_drops_generator(void)
{
    psa_init_result = PSA_ERROR_GENERIC_ERROR;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
    CHECK(count("generator_dropped") == 1);
    CHECK(count("psa_crypto_free") == 0); // the library has freed it itself
}

// H1: after an engine fault the next open tries the engine again, once, and only
// that: the library is not initialised a second time
static void fault_mbedtls(void)
{
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    events[0] = 0;
    mb_faulted = 1;
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED); // the connection it happened on
    CHECK(count("driver_enable") == 0);
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_OK); // the other one is untouched
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("driver_enable") == 1 && count("wiring_check") == 1);
    CHECK(count("psa_crypto_init") == 0 && count("set_alt") == 0 && count("wolf_recover") == 0);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_OK);
}
static void fault_wolfssl(void)
{
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    events[0] = 0;
    wolf_faulted = 1;
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_FAILED);
    CHECK(count("wolf_recover") == 0);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("wolf_recover") == 1 && count("wolfSSL_Init") == 0 && count("wolfSSL_Cleanup") == 0);
    CHECK(wolf_refs == 1);
    CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_OK);
}
static void fault_stays(void)
{
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    events[0] = 0;
    mb_faulted = wolf_faulted = 1;
    enable_fails = register_fails = 1;
    for (int i = 0; i < 3; i++) {
        CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_FAILED);
        CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_FAILED);
        CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
        CHECK(tls_soft_before_handshake(WO) == TLS_SOFT_FAILED);
    }
    CHECK(count("driver_enable") == 3 && count("wolf_recover") == 3); // one for each open
    CHECK(wolf_refs == 1 && count("wolfSSL_Cleanup") == 0);
    enable_fails = register_fails = 0;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
}
static void fault_dead_trng(void)
{
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    events[0] = 0;
    mb_faulted = 1;
    trng_kind = TRNG_BROKEN;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_NO_ENTROPY);
    CHECK(count("driver_enable") == 0);
}

// M4: an abort during the start-up ends it after the engine's self test; what was
// done is kept, so the test is not paid for twice
static void abort_mbedtls(void)
{
    aborted = 1;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_CANCELLED);
    CHECK(in_order("driver_enable engine-access cancel?"));
    CHECK(count("wiring_check") == 0);
    CHECK(tls_soft_before_handshake(MB) == TLS_SOFT_FAILED);
    aborted = 0;
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("driver_enable") == 1 && count("psa_crypto_init") == 1 && count("wiring_check") == 1);
    aborted = 1; // also when there is nothing to start
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_CANCELLED);
    aborted = 0;
    CHECK(tls_soft_prepare(MB, NULL, NULL) == TLS_SOFT_OK); // no predicate
}
static void abort_wolfssl(void)
{
    aborted = 1;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_CANCELLED);
    CHECK(count("wolf_register") == 1);
    aborted = 0;
    CHECK(tls_soft_prepare(WO, stop, NULL) == TLS_SOFT_OK);
    CHECK(count("wolf_register") == 1 && count("wolfSSL_Init") == 1);
}

static void times(void)
{
    time_t t = 5;
    CHECK(u1541_tls_time(&t) == 0 && t == 0); // not set: 0, never -1
    CHECK(u1541_tls_time(NULL) == 0 && wolf_glue_time(NULL) == 0);
    stub_sntp_now = 0x80000001u; // past 2038
    CHECK(u1541_tls_time(NULL) == (time_t)0x80000001u);
    CHECK(wolf_glue_time(&t) == (time_t)0x80000001u && t == (time_t)0x80000001u);
    ticks = 0xFFFFFFFFu;
    CHECK(mbedtls_ms_time() == (mbedtls_ms_time_t)0xFFFFFFFFu * 5);
}
static void stack(void)
{
    CHECK(tls_soft_stack_free() == 0);
    CHECK(tls_soft_prepare(MB, stop, NULL) == TLS_SOFT_OK);
    CHECK(tls_soft_stack_free() == 4000);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } cases[] = {
#define CASE(x) { #x, x }
        CASE(order_mbedtls), CASE(order_wolfssl), CASE(health_wolfssl), CASE(seed_fails_wolfssl), CASE(both_libraries), CASE(not_built), CASE(no_engine_build),
        CASE(no_trng), CASE(dead_at_boot), CASE(silent_at_boot), CASE(silent_then_good), CASE(dies_later),
        CASE(reseed_each_handshake), CASE(handshake_without_start), CASE(no_mutex), CASE(init_fails),
        CASE(engine_test_fails), CASE(wiring_fails), CASE(init_fails_drops_generator), CASE(fault_mbedtls), CASE(fault_wolfssl),
        CASE(fault_stays), CASE(fault_dead_trng), CASE(abort_mbedtls), CASE(abort_wolfssl), CASE(locks), CASE(times), CASE(stack),
    };
    if (argc == 3 && !strcmp(argv[1], "oom")) {
        oom_at = atoi(argv[2]);
        oom();
        printf("oom %d: %d checks, %d failures\n", oom_at, checks, failures);
        return failures != 0;
    }
    for (unsigned i = 0; argc == 2 && i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (!strcmp(argv[1], cases[i].name)) {
            cases[i].run();
            printf("%s: %d checks, %d failures\n", cases[i].name, checks, failures);
            return failures != 0;
        }
    }
    printf("unknown case\n");
    return 2;
}
