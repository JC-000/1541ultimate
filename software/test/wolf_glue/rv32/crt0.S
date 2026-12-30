// Start of residue_rv32.c on the 'virt' machine of QEMU
.section .init
.globl _start
_start:
  la sp, _stack_top
  .option push
  .option norelax
  la gp, __global_pointer$
  .option pop
  la t0, trap
  csrw mtvec, t0
  la t0, __bss_start
  la t1, __bss_end
1: bgeu t0, t1, 2f
  sw zero, 0(t0)
  addi t0, t0, 4
  j 1b
2: call main
  j quit          // a0 is the status
.align 4
trap:
  li a0, 2
// 0x100000 is the test device: 0x5555 ends QEMU with 0, status << 16 | 0x3333
// ends it with that status
quit:
  li t0, 0x100000
  li t1, 0x5555
  beqz a0, 3f
  slli a0, a0, 16
  li t1, 0x3333
  or t1, t1, a0
3: sw t1, 0(t0)
4: j 4b
