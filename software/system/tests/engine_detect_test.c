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
#include "trng_present_stub.h"
#include "field_engine.h"
#include "test_util.h"

#define EXPECT(c) CHECK(c, "%s", #c)

static int version_reads;
static uint8_t version_value;
static int engine_accesses;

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

static int decide_trng(int present)
{
    engine_detect_probe_t probe = { trng_present, 0 };
    trng_present_stub_answer = present;
    trng_present_stub_calls = 0;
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
    // The TRNG method is the answer of trng_present(), asked once
    EXPECT(decide_trng(0) == 0);
    EXPECT(trng_present_stub_calls == 1);
    EXPECT(decide_trng(1) == 1);
    EXPECT(trng_present_stub_calls == 1);
    EXPECT(decide_trng(-1) == 0);              // only a clear yes counts

    EXPECT(decide_version(0x52, 0x52) == 1);
    EXPECT(decide_version(0x60, 0x52) == 1);
    EXPECT(decide_version(0x51, 0x52) == 0);
    EXPECT(decide_version(0x51, 0) == 0);      // no minimum given

    engine_detect_probe_t none = { 0, 0 };
    version_reads = 0;
    EXPECT(engine_detect_decide(ENGINE_DETECT_NEVER, 1, &none) == 0);
    EXPECT(engine_detect_decide(ENGINE_DETECT_ALWAYS, 0, &none) == 1);
    EXPECT(engine_detect_decide(ENGINE_DETECT_TRNG, 0, &none) == 0);
    EXPECT(engine_detect_decide(ENGINE_DETECT_CORE_VERSION, 1, &none) == 0);
    EXPECT(engine_detect_decide(ENGINE_DETECT_TRNG, 0, 0) == 0);
    EXPECT(engine_detect_decide(99, 1, &none) == 0);
    EXPECT(engine_accesses == 0);

    // The start-up function for the method of this build: the stubs say yes
    trng_present_stub_answer = 1;
    trng_present_stub_calls = 0;
    version_reads = 0;
    version_value = 0x52;
    // Without the option the answer is 'no', whatever the header's default says
    int expected = !BUILT_WITHOUT_OPTION && ENGINE_DETECT != ENGINE_DETECT_NEVER;
    EXPECT(engine_detect_start() == expected);
    // trng_present() is asked at start-up by every build, so that later callers
    // find the answer
    EXPECT(trng_present_stub_calls >= 1);
    EXPECT(version_reads == (ENGINE_DETECT == ENGINE_DETECT_CORE_VERSION));

    // Recorded once: a later change is not looked at
    trng_present_stub_answer = 0;
    trng_present_stub_calls = 0;
    version_value = 0;
    EXPECT(engine_available() == expected);
    EXPECT(trng_present_stub_calls == 0);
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
