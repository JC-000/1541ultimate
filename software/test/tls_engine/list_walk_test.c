/* list_walk_test.c: the walk that measures a certificate list before the library reads it (wolf_ecc_cb.h), on random,
 * cut and damaged input, in buffers of exactly their size. Built with the engine table (run_port_wolf.sh). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "wolf_ecc_cb.h"

#define ROUNDS 30000
#define MAX_STREAM 80000

static uint32_t state = 0x1541;
static uint32_t rnd(uint32_t n) // xorshift: the same run every time
{
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state % n;
}

static size_t put24(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
    return 3;
}

// The body of a Certificate message, now and then with a length that lies
static size_t certificate_body(uint8_t *out, int tls13)
{
    size_t n = 0, at_list, list;
    int count = (int)rnd(10);
    size_t each = rnd(3) ? rnd(2200) : rnd(200);

    if (tls13) {
        uint8_t ctx = rnd(4) ? 0 : (uint8_t)rnd(9);
        out[n++] = ctx;
        for (int i = 0; i < ctx; i++) {
            out[n++] = (uint8_t)rnd(256);
        }
    }
    at_list = n;
    n += 3;
    list = n;
    for (int i = 0; i < count; i++) {
        size_t cert = rnd(4) ? each : rnd(4000);
        n += put24(out + n, rnd(20) ? cert : cert + rnd(30000));
        memset(out + n, (int)rnd(256), cert);
        n += cert;
        if (tls13) {
            size_t ext = rnd(3) ? 0 : rnd(40);
            size_t said = rnd(30) ? ext : ext + rnd(60000);
            out[n++] = (uint8_t)(said >> 8);
            out[n++] = (uint8_t)said;
            memset(out + n, 0, ext);
            n += ext;
        }
    }
    put24(out + at_list, rnd(20) ? n - list : rnd(40000));
    return n;
}

// Exactly len bytes on the heap: AddressSanitizer sees a read past them
static uint8_t *exact(const uint8_t *data, size_t len)
{
    uint8_t *p = malloc(len ? len : 1);
    memcpy(p, data, len);
    return p;
}

int main(void)
{
    static uint8_t messages[MAX_STREAM], records[16 * MAX_STREAM] /* a record a byte */, body[MAX_STREAM];
    int failures = 0, over = 0, under = 0;

    for (int round = 0; round < ROUNDS; round++) {
        size_t n = 0, r = 0;
        int want = 0, ended = 0;
        int count = 1 + (int)rnd(4);

        for (int m = 0; m < count; m++) {
            uint8_t type = rnd(2) ? 11 : (rnd(3) ? (uint8_t)rnd(30) : (rnd(2) ? 14 : 2));
            size_t len;
            if (type == 11) {
                len = certificate_body(body, 0);
                if (!rnd(10) && len) {
                    len = rnd((uint32_t)len); // a message cut short: the lengths inside reach past it
                }
            } else {
                len = rnd(200);
                memset(body, (int)rnd(256), len);
            }
            if (n + 4 + len > sizeof(messages)) {
                break;
            }
            messages[n] = type;
            put24(messages + n + 1, len);
            memcpy(messages + n + 4, body, len);
            n += 4 + len;
            if (type == 11 && !ended) {
                uint8_t *p = exact(body, len);
                want |= wolf_ecc_cert_list_too_long(p, len, 0);
                free(p);
            }
            ended |= (type == 14);
        }
        uint32_t cut = 1 + rnd(rnd(2) ? 16 : 16384);
        for (size_t at = 0; at < n;) {
            size_t len = 1 + rnd(cut);
            len = (len > n - at) ? n - at : len;
            if (!rnd(12)) { // an alert or a ChangeCipherSpec between two handshake records
                const uint8_t other[] = { (uint8_t)(rnd(2) ? 20 : 21), 3, 3, 0, 2, 1, 0 };
                memcpy(records + r, other, sizeof(other));
                r += sizeof(other);
            }
            records[r++] = 22;
            records[r++] = 3;
            records[r++] = 3;
            records[r++] = (uint8_t)(len >> 8);
            records[r++] = (uint8_t)len;
            memcpy(records + r, messages + at, len);
            r += len;
            at += len;
        }
        wolf_ecc_list_walk_t walk;
        memset(&walk, 0, sizeof(walk));
        int got = 0;
        uint32_t piece = 1 + rnd(rnd(2) ? 8 : 4000);
        for (size_t at = 0; at < r;) {
            size_t len = 1 + rnd(piece);
            len = (len > r - at) ? r - at : len;
            uint8_t *p = exact(records + at, len);
            got = wolf_ecc_list_walk(&walk, p, len);
            free(p);
            at += len;
        }
        if (got != want) {
            printf("list_walk_test: round %d: walk %d, message %d\n", round, got, want);
            failures++;
        }
        want ? over++ : under++;

        // Noise, and a damaged stream: nothing but that it stays inside
        for (int i = 0; i < 8; i++) {
            records[rnd((uint32_t)r)] = (uint8_t)rnd(256);
        }
        uint8_t *p = exact(records, r);
        memset(&walk, 0, sizeof(walk));
        wolf_ecc_list_walk(&walk, p, r);
        free(p);
        size_t len = certificate_body(body, round & 1);
        for (int i = 0; i < 3 && len; i++) {
            body[rnd((uint32_t)len)] = (uint8_t)rnd(256);
        }
        len = rnd(2) ? len : rnd((uint32_t)len + 1);
        p = exact(body, len);
        wolf_ecc_cert_list_too_long(p, len, round & 1);
        free(p);
    }
    printf("list_walk_test: %d streams (%d over the limits), %d failures\n", over + under, over, failures);
    return (failures || !over || !under) ? 1 : 0;
}
