// tls_local.cc: the TLS back end that runs on this processor (tls_backend.h). It does here what the ESP32 module does
// for the offload: it drives the session engine of tls_engine.h. The socket stays with the network target, which feeds
// the engine its ciphertext and sends what it returns, exactly as with the module.
//
// So that a program cannot tell the two apart, each call builds the reply the module would have sent (rpc_tls.h, as
// wifi/tls/tls_rpc.c does) and reads it with the module's own checks (wifi_tls_take_*, wifi_tls.cc). What is not in a
// reply is here: the start-up of TLS (tls_soft_gate.h), a handshake's reseed, and aborts.
//
// Every call runs on the "UCI Network" worker, start to end, and none waits for another task. One engine call cannot
// be cut short: an abort or a C64 reset is looked at before and after it. What a server can make one cost is bounded
// by tls_verify_guard.h. The longest such call since boot, the start-up's test and a reseed included, is what $23 $FF
// reports as block_max_ms.
//
// Only tls_engine.h names the engine, so a second engine is a build choice (TLS_LOCAL_* below, system/tls_soft.mk).

#include <string.h>
#include "rpc_calls.h" // the module's requests and answers (rpc_tls.h)
extern "C" {
#include "tls_engine.h"
}
#include "FreeRTOS.h"
#include "task.h"
#include "engine_detect.h"
#include "tls_backend.h"
#include "tls_soft_gate.h"
#include "trng_mbedtls.h"

#ifndef TLS_LOCAL_LIB
#if defined(TLS_SOFT_MBEDTLS)
#define TLS_LOCAL_LIB    TLS_SOFT_LIB_MBEDTLS
#define TLS_LOCAL_ID     TLS_BACKEND_ID_MBEDTLS
#define TLS_LOCAL_NAME   "Mbed TLS"
#define TLS_LOCAL_TABLE  tls_backend_mbedtls
#elif defined(TLS_SOFT_WOLFSSL)
#define TLS_LOCAL_LIB    TLS_SOFT_LIB_WOLFSSL
#define TLS_LOCAL_ID     TLS_BACKEND_ID_WOLFSSL
#define TLS_LOCAL_NAME   "wolfSSL"
#define TLS_LOCAL_TABLE  tls_backend_wolfssl
#else
#error "tls_local.cc is for a build with TLS_SOFT"
#endif
#endif

extern "C" int entropy_source(void); // the engine port's: 0 when the TRNG gives nothing

// The worker is the only caller, so one reply buffer serves every call. A step's reply is the largest.
#define REPLY_BYTES (sizeof(rpc_tls_step_resp) + TLS_STEP_OUT_MAX)
static_assert(sizeof(rpc_tls_stats_resp) <= REPLY_BYTES, "stats reply");
static_assert(sizeof(rpc_tls_close_resp) + TLS_STEP_OUT_MAX <= REPLY_BYTES, "close reply");
static uint32_t reply_words[(REPLY_BYTES + 3) / 4];
static uint8_t *const reply = (uint8_t *)reply_words;

static uint16_t longest_call_ms;

// An answer of 'size' bytes to 'command', all zero behind the header
template <class T> static T *answer(uint8_t command, size_t size)
{
    memset(reply, 0, size);
    ((rpc_header_t *)reply)->command = command;
    return (T *)reply;
}

static bool cancelled(const wifi_tls_cancel_t *cancel)
{
    return cancel && cancel->cancelled && cancel->cancelled(cancel->context);
}

// The worker's priority is above the menu's, the user interface's and the SD card's (0), and a handshake computes for
// seconds. While the library works it runs at theirs, so they share the processor with it instead of standing still; the
// UCI Server task, which lowers itself to this worker's priority for a command, then has nothing of this to share with.
// The locks taken underneath are FreeRTOS mutexes, which pass a waiter's priority on.
class AtIdlePriority
{
    UBaseType_t was;
public:
    AtIdlePriority() : was(uxTaskPriorityGet(NULL)) { vTaskPrioritySet(NULL, tskIDLE_PRIORITY); }
    ~AtIdlePriority() { vTaskPrioritySet(NULL, was); }
};

static void note_call(TickType_t start)
{
    uint32_t ms = (uint32_t)(xTaskGetTickCount() - start) * portTICK_PERIOD_MS;
    if (ms > longest_call_ms) {
        longest_call_ms = (ms > 0xFFFF) ? 0xFFFF : (uint16_t)ms;
    }
}

// What the FPGA has, never the start-up's result (tls_backend.h)
static bool local_available(void)
{
    return engine_available() != 0;
}

// $23 $FF bytes 6-8 are a version, and there is no module application behind this back end: it gives its own, in the
// same form. 0.0 would say that nothing has been detected.
#define TLS_LOCAL_VERSION_MAJOR 0
#define TLS_LOCAL_VERSION_MINOR 1

static void local_version(uint16_t *major, uint16_t *minor)
{
    *major = TLS_LOCAL_VERSION_MAJOR;
    *minor = TLS_LOCAL_VERSION_MINOR;
}

// $23 $FF bytes 16-18, appended for a back end on this processor only: how the generator was last seeded
// (doc/uci_tls.md). Byte 16: whether it holds bytes of the second source (bit 7) and the refusals by a health test
// (bits 0-6); byte 17: the TRNG words / 32; byte 18: the second source's bytes.
static void local_diagnostics(uint8_t *out)
{
    trng_seed_status_t seed;
    trng_mbedtls_seed_status(&seed);
    uint32_t refusals = (seed.health_refusals > 127) ? 127 : seed.health_refusals;
    uint32_t words = seed.words >> 5;
    out[0] = (uint8_t)((seed.holds_second ? 0x80 : 0) | refusals);
    out[1] = (uint8_t)((words > 255) ? 255 : words);
    out[2] = seed.second_bytes;
}

// Sessions and the CA are never lost behind the network target's back
static uint32_t local_generation(void)
{
    return 1;
}

static int local_open(const wifi_tls_open_t *open, uint32_t timeout_ms, const wifi_tls_cancel_t *cancel, int *esp_err,
                      uint8_t *reason)
{
    AtIdlePriority low;
    TickType_t start = xTaskGetTickCount();
    int refused = tls_soft_open_gate(TLS_LOCAL_LIB, cancel, esp_err, reason);
    note_call(start); // the engine's test, once, is in here
    if (refused) {
        return refused;
    }
    if ((open->sni_len > WIFI_TLS_MAX_SNI) || (open->sni_len && !open->sni)) {
        return WIFI_TLS_TOO_LONG;
    }
    if (cancelled(cancel)) {
        return WIFI_TLS_BUSY;
    }
    // The reseed of this handshake. It may wait for the module's random bytes, so the abort is asked on both sides
    start = xTaskGetTickCount();
    tls_soft_result_t seeded = tls_soft_before_handshake(TLS_LOCAL_LIB);
    note_call(start);
    if (cancelled(cancel)) {
        return WIFI_TLS_BUSY;
    }
    if (seeded != TLS_SOFT_OK) {
        bool no_entropy = (seeded == TLS_SOFT_ENTROPY_LOST);
        *reason = no_entropy ? WIFI_TLS_REASON_NO_ENTROPY : 0;
        *esp_err = no_entropy ? WIFI_TLS_ESP_INVALID_STATE : WIFI_TLS_ESP_FAIL;
        return WIFI_TLS_REFUSED;
    }

    tls_open_params_t params = {};
    params.trust = open->trust;
    params.opts = open->opts;
    params.time_source = open->time_source;
    params.ca_tag = open->ca_tag;
    params.unix_time = open->unix_time;
    params.pin = open->pin;
    params.sni = open->sni_len ? open->sni : "";
    params.sni_len = open->sni_len;

    uint8_t why = TLS_OPEN_REASON_NONE;
    int err = tls_open(open->slot, open->tag, &params, &why);
    if (err && (why == TLS_OPEN_REASON_NONE) && tls_soft_entropy_lost()) {
        why = TLS_OPEN_REASON_NO_ENTROPY; // the cause, whatever the library made of it
    }
    rpc_tls_open_resp *resp = answer<rpc_tls_open_resp>(CMD_TLS_OPEN, sizeof(rpc_tls_open_resp));
    resp->esp_err = err;
    resp->slot = err ? TLS_SLOT_GLOBAL : open->slot;
    resp->reason = why;
    return wifi_tls_take_open(reply, sizeof(rpc_tls_open_resp), 0, open->slot, esp_err, reason);
}

static int local_step(uint8_t slot, uint16_t tag, wifi_tls_step_t *step, uint32_t timeout_ms,
                      const wifi_tls_cancel_t *cancel)
{
    step->ct_out_len = 0;
    step->pt_out_len = 0;
    step->state = WIFI_TLS_UNKNOWN;
    step->esp_err = 0;
    step->alert_in = WIFI_TLS_ALERT_NONE;
    step->alert_out = WIFI_TLS_ALERT_NONE;
    step->fail_reason = WIFI_TLS_FAIL_NONE;
    step->verify_flags = 0;
    if ((int)step->ct_in_len + step->pt_in_len > WIFI_TLS_STEP_MAX_IN) {
        return WIFI_TLS_TOO_LONG;
    }
    // Aborted before the engine ran: nothing was taken, which is what UNSENT says. Past the caller's deadline is
    // BUSY, as a wait that ran out.
    if (cancelled(cancel)) {
        bool late = cancel->use_deadline && ((int32_t)(xTaskGetTickCount() - cancel->deadline) >= 0);
        return late ? WIFI_TLS_BUSY : WIFI_TLS_UNSENT;
    }

    rpc_tls_step_resp *resp = (rpc_tls_step_resp *)reply;
    tls_step_result_t result = { TLS_STATE_CLOSED, TLS_ALERT_NONE, TLS_ALERT_NONE, TLS_FAIL_NONE, 0 };
    uint16_t ct_len = 0;
    uint16_t pt_len = 0;
    TickType_t start = xTaskGetTickCount();
    int err;
    {
        AtIdlePriority low;
        err = tls_step(slot, tag, step->flags, step->ct_in, step->ct_in_len, step->pt_in, step->pt_in_len, resp->data,
                       &ct_len, &pt_len, &result);
    }
    note_call(start);
    // A failure with no other cause, and the TRNG is gone: that is the cause
    if ((result.state == TLS_STATE_FAILED) && (result.fail_reason == TLS_FAIL_NONE) &&
        (result.alert_in == TLS_ALERT_NONE) && tls_soft_entropy_lost()) {
        result.fail_reason = TLS_FAIL_NO_ENTROPY;
    }
    // the header only: the engine has written the data
    memset(resp, 0, sizeof(rpc_tls_step_resp));
    resp->hdr.command = CMD_TLS_STEP;
    resp->esp_err = err;
    resp->state = result.state;
    resp->alert_in = result.alert_in;
    resp->ct_out_len = ct_len;
    resp->pt_out_len = pt_len;
    resp->alert_out = result.alert_out;
    resp->fail_reason = result.fail_reason;
    resp->verify_flags = result.verify_flags;
    return wifi_tls_take_step(reply, sizeof(rpc_tls_step_resp) + ct_len + pt_len, 0, step);
}

// Ends the session. Never skipped for an abort: the module, too, acts on a CLOSE whose wait was cancelled.
static int local_close(uint8_t slot, uint16_t tag, uint8_t *ct_out, uint16_t room, uint16_t *ct_out_len, int *esp_err,
                       uint32_t timeout_ms, const wifi_tls_cancel_t *cancel)
{
    *esp_err = 0;
    *ct_out_len = 0;
    rpc_tls_close_resp *resp = answer<rpc_tls_close_resp>(CMD_TLS_CLOSE, sizeof(rpc_tls_close_resp));
    uint16_t len = 0;
    resp->esp_err = tls_close(slot, tag, resp->data, &len);
    resp->ct_out_len = len;
    return wifi_tls_take_close(reply, sizeof(rpc_tls_close_resp) + len, 0, ct_out, room, ct_out_len, esp_err);
}

static int local_close_send(uint8_t slot, uint16_t tag)
{
    uint16_t len = 0;
    tls_close(slot, tag, reply, &len); // the close_notify is not wanted
    return 0;
}

static int local_stats(uint8_t slot, uint16_t tag, wifi_tls_stats_t *stats, int *esp_err, uint32_t timeout_ms,
                       const wifi_tls_cancel_t *cancel)
{
    *esp_err = 0;
    if (cancelled(cancel)) {
        return WIFI_TLS_BUSY;
    }
    tls_session_stats_t s;
    int err = tls_get_stats(slot, tag, &s);
    rpc_tls_stats_resp *resp = answer<rpc_tls_stats_resp>(CMD_TLS_STATS, sizeof(rpc_tls_stats_resp));
    resp->esp_err = err;
    resp->heap_free = xPortGetFreeHeapSize();
    resp->ct_in_bytes = s.ct_in_bytes;
    resp->ct_out_bytes = s.ct_out_bytes;
    resp->pt_in_bytes = s.pt_in_bytes;
    resp->pt_out_bytes = s.pt_out_bytes;
    resp->handshake_us = s.handshake_us;
    resp->tls_version = s.tls_version;
    resp->ciphersuite = s.ciphersuite;
    resp->group = s.group;
    resp->state = s.state;
    resp->sessions_open = tls_sessions_open();
    resp->stack_free = tls_soft_stack_free();
    resp->esp_time = s.esp_time;
    resp->time_source = s.time_source;
    resp->entropy_source = entropy_source();
    resp->ems = s.ems;
    resp->block_max_ms = longest_call_ms;
    memcpy(resp->spki_sha256, s.spki_sha256, sizeof(resp->spki_sha256));
    return wifi_tls_take_stats(reply, sizeof(rpc_tls_stats_resp), 0, stats, esp_err);
}

// Frees the sessions and the CA. No start-up and no lock: with nothing started there is nothing to free.
static int local_close_all(int *esp_err, uint32_t timeout_ms)
{
    *esp_err = 0;
    tls_close_all();
    return 0;
}

static int local_set_ca(const uint8_t *der, uint16_t der_len, uint16_t ca_tag, int *esp_err, uint8_t *reject,
                        uint32_t timeout_ms, const wifi_tls_cancel_t *cancel)
{
    AtIdlePriority low;
    TickType_t gate = xTaskGetTickCount();
    int refused = tls_soft_ca_gate(TLS_LOCAL_LIB, cancel, esp_err, reject);
    note_call(gate);
    if (refused) {
        return refused;
    }
    if (der_len > WIFI_TLS_CA_MAX) {
        return WIFI_TLS_TOO_LONG;
    }
    if (cancelled(cancel)) {
        return WIFI_TLS_BUSY;
    }
    uint8_t why = TLS_CA_REJECT_NONE;
    TickType_t start = xTaskGetTickCount();
    int err = tls_set_ca(der, der_len, ca_tag, &why);
    note_call(start);
    rpc_tls_set_ca_resp *resp = answer<rpc_tls_set_ca_resp>(CMD_TLS_SET_CA, sizeof(rpc_tls_set_ca_resp));
    resp->esp_err = err;
    resp->reject = why;
    return wifi_tls_take_set_ca(reply, sizeof(rpc_tls_set_ca_resp), 0, esp_err, reject);
}

extern const tls_backend_t TLS_LOCAL_TABLE = {
    TLS_LOCAL_ID, TLS_LOCAL_NAME, local_available, local_version, local_generation, local_open, local_step,
    local_close, local_close_send, local_stats, local_close_all, local_set_ca, local_diagnostics
};
