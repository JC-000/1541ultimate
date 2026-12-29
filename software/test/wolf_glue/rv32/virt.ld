ENTRY(_start)
SECTIONS { . = 0x80000000; .text : { *(.init) *(.text*) } .rodata : { *(.rodata*) *(.srodata*) }
 .data : { *(.data*) . = ALIGN(8); __global_pointer$ = . + 0x800; *(.sdata*) }
 . = ALIGN(16); __bss_start = .; .bss : { *(.sbss*) *(.bss*) *(COMMON) } . = ALIGN(16); __bss_end = .;
 . = . + 0x100000; _stack_top = .; . = ALIGN(16); end = .; _end = .; }
