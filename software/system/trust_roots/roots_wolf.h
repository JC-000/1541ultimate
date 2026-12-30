/*
 * roots_wolf.h: trust mode BUNDLE of the wolfSSL engine. The choose() of a wolf_ecc_anchors_t (wolf_ecc_cb.h) over a
 * root_table_t: every root of the table that a certificate of the server's names as its issuer is added as a trust
 * anchor. It decides nothing about the chain: the library verifies it against what was added, and a root that was not
 * picked can only make it refuse.
 *
 * Where several CAs share a name the library would ask one of them only when the certificate carries no key
 * identifier. So where the name of a root is also that of another root, or of a certificate with another key that the
 * server sent, the root is added only if it signed. Only then are signatures checked inside the handshake call: no two
 * roots of the shipped table share a name, and a cross-signed root has the root's own key.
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
} roots_wolf_t;

// The choose() of wolf_ecc_anchors_t; arg is a roots_wolf_t. 0, or MEMORY_E
int roots_wolf_choose(void *arg, const WOLFSSL_BUFFER_INFO *certs, int count);

// The roots of the table that carry the name of a certificate's issuer, by name alone: ROOTS_WOLF_* of those outside
// their dates, and ROOTS_WOLF_IN_DATE when one is within them (the way up from the server's certificate ends there)
#define ROOTS_WOLF_IN_DATE 4
int roots_wolf_issuers(const root_table_t *table, const uint8_t *der, size_t len);

// ROOTS_WOLF_EXPIRED and _FUTURE of the roots outside their dates whose key signed this certificate: for the report on
// a refused chain, never a reason to accept one. Verifies signatures: not for use inside a handshake call
int roots_wolf_dated_signer(const root_table_t *table, const uint8_t *der, size_t len);

// The issuer Name of a DER certificate, its SEQUENCE header included, as root_table_find_subject() wants it; NULL
// when the bytes are no certificate. Reads nothing outside der[0..len)
const uint8_t *roots_wolf_issuer(const uint8_t *der, size_t len, size_t *name_len);

// Whether the issuer Name of der is the subject Name of parent, byte for byte. Cheap: neither is parsed by the library
int roots_wolf_names_issuer(const uint8_t *der, size_t len, const uint8_t *parent, size_t parent_len);

#endif
