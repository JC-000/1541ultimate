/* root_table.c: the lookups of root_table.h. */
#include <string.h>
#include "root_table.h"

const uint8_t *root_table_der(const root_table_t *t, unsigned i, size_t *len)
{
    *len = t->entries[i].der_len;
    return t->der + t->entries[i].der;
}

// The order of the table: as byte strings, a prefix first
static int compare_subject(const root_table_t *t, unsigned i, const uint8_t *name, size_t len)
{
    const root_entry_t *e = &t->entries[i];
    size_t n = (e->subject_len < len) ? e->subject_len : len;
    int c = memcmp(t->der + e->der + e->subject, name, n);
    if (c != 0) {
        return c;
    }
    return (e->subject_len < len) ? -1 : (e->subject_len > len);
}

unsigned root_table_find_subject(const root_table_t *t, const uint8_t *name, size_t len, unsigned *first)
{
    unsigned low = 0, high = t->count;
    if (!name || !len) {
        return 0;
    }
    while (low < high) { // the first entry that is not before name
        unsigned mid = (low + high) >> 1;
        if (compare_subject(t, mid, name, len) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    for (high = low; (high < t->count) && (compare_subject(t, high, name, len) == 0); high++) {
    }
    *first = low;
    return high - low;
}

int root_table_find_skid(const root_table_t *t, const uint8_t *skid, size_t len, unsigned from)
{
    if (!skid || !len) {
        return -1;
    }
    for (unsigned i = from; i < t->count; i++) {
        const root_entry_t *e = &t->entries[i];
        if ((e->skid_len == len) && (memcmp(t->der + e->der + e->skid, skid, len) == 0)) {
            return (int)i;
        }
    }
    return -1;
}
