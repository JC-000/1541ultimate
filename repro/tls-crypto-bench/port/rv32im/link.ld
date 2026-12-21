/* QEMU "virt" machine: RAM starts at 0x80000000. */
OUTPUT_ARCH(riscv)
ENTRY(_start)
MEMORY { RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 128M }
STACK_SIZE = 1M;
SECTIONS
{
  .text : { *(.text.start) *(.text .text.*) } > RAM
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > RAM
  .data : { __global_pointer$ = . + 0x800; *(.data .data.* .sdata .sdata.*) } > RAM
  .bss (NOLOAD) : { _bss_start = .; *(.sbss .sbss.* .bss .bss.* COMMON) . = ALIGN(16); _bss_end = .; } > RAM
  . = ALIGN(16);
  _heap_start = .;
  _heap_end = ORIGIN(RAM) + LENGTH(RAM) - STACK_SIZE;
  _stack_top = ORIGIN(RAM) + LENGTH(RAM);
  /DISCARD/ : { *(.eh_frame*) *(.comment) }
}
