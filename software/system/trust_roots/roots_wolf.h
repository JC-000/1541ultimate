/*
 * roots_wolf.h: trust mode BUNDLE of the wolfSSL engine. The choose() of a wolf_ecc_anchors_t (wolf_ecc_cb.h) over a
 * root_table_t: every root of the table that a certificate of the server's names as its issuer is added as a trust
 * anchor. It decides nothing about the chain: the library verifies it against what was added, and a root that was not
 * picked can only make it refuse.
 */
#ifndef ROOTS_WOLF_H
#define ROOTS_WOLF_H

#include <stddef.h>
#include <stdint.h>
#include "root_table.h"
#include "wolf_ecc_cb.h"

#define ROOTS_WOLF_EXPIRED 1
#define ROOTS_WOLF_FUTURE  2

typedef struct {
    const root_table_t *table;
    // For the report on a refused chain
    uint8_t named; // a certificate names a root of the table as its issuer
    uint8_t dates; // ROOTS_WOLF_*: of roots left out for their dates whose key signed one of the certificates
} roots_wolf_t;

// The choose() of wolf_ecc_anchors_t; arg is a roots_wolf_t. 0, or MEMORY_E
int roots_wolf_choose(void *arg, const WOLFSSL_BUFFER_INFO *certs, int count);

// Whether the issuer of a certificate is a root of the table that is within its dates, by name: the way up from the
// server's certificate ends there
int roots_wolf_anchored(const root_table_t *table, const uint8_t *der, size_t len);

// The issuer Name of a DER certificate, its SEQUENCE header included, as root_table_find_subject() wants it; NULL
// when the bytes are no certificate. Reads nothing outside der[0..len)
const uint8_t *roots_wolf_issuer(const uint8_t *der, size_t len, size_t *name_len);

#endif
