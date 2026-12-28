/*
 * fault_campaign.h
 *
 * Every single fault of the engine model at every index of one operation with a
 * private key. Too slow for make test: run a test program with FAULT_CAMPAIGN=1.
 */
#ifndef FAULT_CAMPAIGN_H
#define FAULT_CAMPAIGN_H

#include "field_engine_model.h"
#include "test_util.h"

// Runs the operation; 1 when it reports OK. 'out' gets 'length' bytes. A non zero
// 'first_use' drops the cached field constants before it.
typedef int (*campaign_op_t)(uint8_t *out, int first_use);

static void campaign(const char *name, campaign_op_t op, size_t length, int word_bits, field_engine_t *fe,
                     int first_use)
{
    static const char *const names[] = { "", "repeat", "lose", "result", "read", "write" };
    uint8_t good[96], out[96];
    unsigned long total = 0, total_wrong = 0;

    CHECK(op(good, 0), "%s", name);
    fem_stats_clear();
    CHECK(op(out, first_use) && !memcmp(out, good, length), "%s", name);
    const fem_stats_t stats = *fem_stats();
    uint64_t commands = 0;
    for (int i = 0; i < FEM_OPS; i++) {
        commands += stats.commands[i];
    }

    for (int kind = FEM_FAULT_REPEAT; kind <= FEM_FAULT_WRITE; kind++) {
        uint64_t count = kind == FEM_FAULT_REPEAT ? stats.own_source :
                         kind == FEM_FAULT_READ ? stats.data_reads :
                         kind == FEM_FAULT_WRITE ? stats.data_writes : commands;
        // on first use only the start differs: the field constants are computed
        if (first_use && count > 600) {
            count = 600;
        }
        // reads: the zero flag (bit 0) and a high bit; else one bit that moves with the index
        const int passes = kind == FEM_FAULT_READ ? 2 : 1;
        unsigned long wrong = 0;
        uint64_t first = 0, last = 0;
        int cached = 0;

        for (int pass = 0; pass < passes; pass++) {
            for (uint64_t n = 0; n < count; n++) {
                uint32_t bit = kind == FEM_FAULT_READ ? (pass ? (uint32_t)word_bits - 3 : 0)
                                                      : (uint32_t)(7 * n + 3) % (uint32_t)word_bits;
                if (!cached) {
                    fe->fault = 0; // sticky after a damaged status read
                    CHECK(op(out, 1), "%s: good engine", name); // constants computed again
                }
                fem_fault((fem_fault_t)kind, n, bit);
                int ok = op(out, first_use);
                fem_fault(FEM_FAULT_NONE, 0, 0);
                cached = ok && !memcmp(out, good, length);
                uint8_t any = 0;
                for (size_t i = 0; i < length; i++) {
                    any |= out[i];
                }
                if (ok ? memcmp(out, good, length) != 0 : any != 0) {
                    if (!wrong++) {
                        first = n;
                    }
                    last = n;
                }
                total++;
            }
        }
        total_wrong += wrong;
        if (wrong) {
            printf("  %s: %s: %lu wrong of %llu, index %llu .. %llu\n", name, names[kind], wrong,
                   (unsigned long long)count * passes, (unsigned long long)first, (unsigned long long)last);
        }
    }
    printf("%s: %lu single faults, %lu wrong (commands %llu, reads %llu, writes %llu)\n", name, total,
           total_wrong, (unsigned long long)commands, (unsigned long long)stats.data_reads,
           (unsigned long long)stats.data_writes);
    fflush(stdout);
}

#endif
