/*
 * trng_present_stub.c
 *
 * Stands in for trng_present() of trng.c in host tests of code that asks it: link
 * this file instead of trng.c and set the answer. The default is 'no TRNG'.
 */
#include "trng_present_stub.h"

int trng_present_stub_answer;
int trng_present_stub_calls;

int trng_present(void)
{
    trng_present_stub_calls++;
    return trng_present_stub_answer;
}
