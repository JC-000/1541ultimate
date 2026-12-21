/* Calibration of the instruction counter, not part of the benchmark image.
 *
 * Prints two numbers: the instruction count between two back-to-back reads of
 * the instret CSR (4), and between the reads around a loop of exactly 100000
 * iterations of three instructions (addi, addi, bnez): 300006, that is 6 more
 * than the 300000 of the loop body. Both values were read on 2026-12-21 with
 * the command below (QEMU in the kit's container image).
 *
 *   docker run --rm -v "$PWD:/kit" -w /kit tls-crypto-bench:ubuntu24.04 sh -c '
 *     riscv64-unknown-elf-gcc -march=rv32im -mabi=ilp32 -Os -nostartfiles -nostdlib \
 *       -T port/rv32im/link.ld port/rv32im/crt0.S port/rv32im/calib.c -o /tmp/calib.elf &&
 *     qemu-system-riscv32 -machine virt -m 128M -nographic -monitor none -serial stdio \
 *       -bios none -icount shift=0 -kernel /tmp/calib.elf'
 */
#include <stdint.h>
#define UART0 ((volatile unsigned char *)0x10000000u)
#define FINISHER ((volatile unsigned int *)0x00100000u)
static inline uint32_t rd(void){uint32_t v;__asm__ volatile(".option push\n.option arch, +zicsr\ncsrr %0, instret\n.option pop":"=r"(v));return v;}
static void pu(uint32_t v){char b[12];int i=11;b[i]=0;do{b[--i]='0'+v%10;v/=10;}while(v);for(char*p=b+i;*p;p++)*UART0=*p;*UART0='\n';}
void bench_exit(int rc){*FINISHER=rc?(((unsigned)rc<<16)|0x3333u):0x5555u;}
void bench_exit_code(void){bench_exit(0);}
int main(void){
  uint32_t a=rd(), b=rd(); pu(b-a);                 /* back-to-back reads */
  a=rd();
  /* exactly N iterations of a 3-instruction loop: addi, addi, bnez */
  uint32_t n=100000, t;
  __asm__ volatile("1: addi %0,%0,-1\n addi %1,%1,1\n bnez %0,1b\n":"+r"(n),"=r"(t):: "memory");
  b=rd(); pu(b-a);
  return 0;}
