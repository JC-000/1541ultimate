/*
 * engine_detect_test.c
 *
 * The decision of engine_detect.c with stubbed register reads, and that the field
 * engine driver does not touch the engine when the answer is no. The Makefile
 * builds this once per method of engine_available().
 */
#include <stdio.h>

// Noted before the header gives ENGINE_DETECT its default
#ifdef ENGINE_DETECT
#define BUILT_WITHOUT_OPTION 0
#else
#define BUILT_WITHOUT_OPTION 1
#endif

#include "engine_detect.h"
#include "field_engine.h"
#include "test_util.h"

#define EXPECT(c) CHECK(c, "%s", #c)

static uint32_t seed_value;
static int seed_zeros;      // reads that return 0 before seed_value
static int seed_reads;
static int version_reads;
static uint8_t version_value;
static int engine_accesses;

uint32_t trng_read_seed(void)
{
    seed_reads++;
    if (seed_zeros > 0) {
        seed_zeros--;
        return 0;
    }
    return seed_value;
}

uint8_t engine_detect_core_version(void)
{
    version_reads++;
    return version_value;
}

// Instead of the engine: counts every access to its address range
uint32_t field_engine_io_read(uint32_t offset)
{
    (void)offset;
    engine_accesses++;
    return (32u << 8) | (4u << 16);
}

void field_engine_io_write(uint32_t offset, uint32_t value)
{
    (void)offset;
    (void)value;
    engine_accesses++;
}

static int decide_seed(uint32_t value, int zeros)
{
    engine_detect_probe_t probe = { trng_read_seed, 0 };
    seed_value = value;
    seed_zeros = zeros;
    seed_reads = 0;
    return engine_detect_decide(ENGINE_DETECT_TRNG, 0, &probe);
}

static int decide_version(uint8_t version, unsigned minimum)
{
    engine_detect_probe_t probe = { 0, engine_detect_core_version };
    version_value = version;
    return engine_detect_decide(ENGINE_DETECT_CORE_VERSION, minimum, &probe);
}

int main(void)
{
    // No TRNG: the CSR reads zero; give up after a bounded number of reads
    EXPECT(decide_seed(0, 0) == 0);
    EXPECT(seed_reads == ENGINE_DETECT_SEED_POLLS);

    // Every state other than the all zero start-up value proves a TRNG
    EXPECT(decide_seed(0x40000000u, 0) == 1);  // WAIT
    EXPECT(decide_seed(0x80000000u, 0) == 1);  // ES16, word 0
    EXPECT(decide_seed(0x80001234u, 0) == 1);  // ES16
    EXPECT(decide_seed(0xC0000000u, 0) == 1);  // DEAD: broken noise, engine still there
    EXPECT(seed_reads == 1);

    // Start-up: zero for a while first, up to the last read allowed
    EXPECT(decide_seed(0x40000000u, 3 * TRNG_CLOCKS_PER_WORD) == 1);
    EXPECT(decide_seed(0x40000000u, ENGINE_DETECT_SEED_POLLS - 1) == 1);
    EXPECT(seed_reads == ENGINE_DETECT_SEED_POLLS);
    EXPECT(decide_seed(0x40000000u, ENGINE_DETECT_SEED_POLLS) == 0);

    EXPECT(decide_version(0x52, 0x52) == 1);
    EXPECT(decide_version(0x60, 0x52) == 1);
    EXPECT(decide_version(0x51, 0x52) == 0);
    EXPECT(decide_version(0x51, 0) == 0);      // no minimum given

    engine_detect_probe_t none = { 0, 0 };
    seed_reads = version_reads = 0;
    EXPECT(engine_detect_decide(ENGINE_DETECT_NEVER, 1, &none) == 0);
    EXPECT(engine_detect_decide(ENGINE_DETECT_ALWAYS, 0, &none) == 1);
    EXPECT(engine_detect_decide(ENGINE_DETECT_TRNG, 0, &none) == 0);
    EXPECT(engine_detect_decide(ENGINE_DETECT_CORE_VERSION, 1, &none) == 0);
    EXPECT(engine_detect_decide(ENGINE_DETECT_TRNG, 0, 0) == 0);
    EXPECT(engine_detect_decide(99, 1, &none) == 0);
    EXPECT(engine_accesses == 0);

    // engine_available() for the method of this build: the stubs say yes
    seed_value = 0x40000000u;
    seed_zeros = 0;
    seed_reads = version_reads = 0;
    version_value = 0x52;
    // Without the option the answer is 'no', whatever the header's default says
    int expected = !BUILT_WITHOUT_OPTION && ENGINE_DETECT != ENGINE_DETECT_NEVER;
    EXPECT(engine_available() == expected);
    EXPECT(seed_reads == (ENGINE_DETECT == ENGINE_DETECT_TRNG));
    EXPECT(version_reads == (ENGINE_DETECT == ENGINE_DETECT_CORE_VERSION));

    // Recorded once: a later change of the registers is not looked at
    seed_value = 0;
    version_value = 0;
    EXPECT(engine_available() == expected);
    EXPECT(seed_reads == (ENGINE_DETECT == ENGINE_DETECT_TRNG));
    EXPECT(version_reads == (ENGINE_DETECT == ENGINE_DETECT_CORE_VERSION));
    EXPECT(engine_accesses == 0);

    // The driver's enable: a 'no' leaves the address range alone
    field_engine_t fe;
    EXPECT(field_engine_init(&fe, 0) == FIELD_ENGINE_UNAVAILABLE);
    EXPECT(field_engine_wipe(&fe) == FIELD_ENGINE_UNAVAILABLE);
    EXPECT(engine_accesses == 0);
    EXPECT(field_engine_init(&fe, engine_available()) ==
          (expected ? FIELD_ENGINE_OK : FIELD_ENGINE_UNAVAILABLE));
    EXPECT(engine_accesses == expected);

    return test_report("engine_detect_test");
}
