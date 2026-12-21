/* RV32IM port for QEMU's "virt" machine.
 *
 * Unit = executed instructions, read from the instret CSR. QEMU is started
 * with -icount shift=0, which makes it count translated instructions
 * exactly; with that option the instret CSR is the number of RISC-V
 * instructions retired since reset (see README, "How instructions are
 * counted"). bench_now() is called immediately before and after run(); the
 * difference includes the few instructions of the call itself, which the
 * header reports as timer_overhead.
 */
#include "bench.h"

#define UART0 ((volatile unsigned char *)0x10000000u)
#define FINISHER ((volatile unsigned int *)0x00100000u)

uint64_t bench_now(void)
{
    unsigned hi, lo, hi2;
    do {
        __asm__ volatile(".option push\n.option arch, +zicsr\ncsrr %0, instreth\n.option pop" : "=r"(hi));
        __asm__ volatile(".option push\n.option arch, +zicsr\ncsrr %0, instret\n.option pop" : "=r"(lo));
        __asm__ volatile(".option push\n.option arch, +zicsr\ncsrr %0, instreth\n.option pop" : "=r"(hi2));
    } while (hi != hi2);
    return ((uint64_t)hi << 32) | lo;
}
const char *bench_unit(void) { return "instr"; }
const char *bench_port_name(void) { return "rv32im-qemu"; }
#ifndef BENCH_TOOLCHAIN
#define BENCH_TOOLCHAIN "unknown"
#endif
#ifdef BENCH_MEM_WORD
#define MEMINFO "mem: word-wise memcpy/memset (port/rv32im/fastmem.c)\n"
#else
#define MEMINFO "mem: C library memcpy/memset (picolibc, byte loops)\n"
#endif
const char *bench_port_info(void)
{
    return "sim: qemu-system-riscv32 -machine virt -icount shift=0\n"
           "toolchain: " BENCH_TOOLCHAIN "\n" MEMINFO;
}
void bench_puts(const char *s)
{
    while (*s) *UART0 = (unsigned char)*s++;
}

static int g_rc;
void bench_exit(int rc)
{
    /* sifive_test device: 0x5555 = pass, (code << 16) | 0x3333 = fail */
    *FINISHER = rc ? (((unsigned)rc << 16) | 0x3333u) : 0x5555u;
}
void bench_exit_code(void) { bench_exit(g_rc); }

#ifndef BENCH_ARGS
#define BENCH_ARGS ""
#endif

int main(void)
{
    static char args[] = BENCH_ARGS;
    static char *argv[16];
    int argc = 1;
    argv[0] = (char *)"bench";
    for (char *p = args; *p && argc < 15;) {
        while (*p == ' ') *p++ = 0;
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ') p++;
    }
    argv[argc] = 0;
    g_rc = bench_main(argc, argv);
    return g_rc;
}
